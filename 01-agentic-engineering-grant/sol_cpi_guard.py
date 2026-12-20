#!/usr/bin/env python3
"""sol-cpi-guard: static scanner for risky Solana Anchor CPI patterns.

Rules (heuristic, line-based, no build required):
  CPI001 arbitrary CPI: invoke/invoke_signed where the target program comes
         from an account argument and no program-id equality check exists
         in the same function.
  CPI002 unchecked account forwarded: UncheckedAccount / AccountInfo fields
         in a context that also performs CPI, without a CHECK rationale.
  CPI003 remaining_accounts forwarded into a CPI call.
  CPI004 invoke_signed with signer seeds built from instruction input
         (seed material taken from a function argument).
  CPI005 state written after CPI in the same function (checks-effects-
         interactions smell: reentrancy / stale-state risk on callback).
  CPI006 CPI authority not constrained as signer in its Accounts struct.
  CPI007 PDA derived with a caller-supplied bump (create_program_address
         with an instruction-arg bump, no canonical find_program_address).
  CPI008 token account forwarded to CPI without an owner check
         (UncheckedAccount/AccountInfo named *token* with no owner
         constraint or CHECK rationale mentioning owner).
"""
import argparse, json, re, sys
from pathlib import Path

CPI_CALL = re.compile(r"\b(invoke|invoke_signed)\s*\(")
FN_START = re.compile(r"^\s*(pub\s+)?fn\s+(\w+)")
STRUCT_START = re.compile(r"^\s*pub\s+struct\s+(\w+)")

def functions(lines):
    """Yield (name, start_idx, end_idx) by brace counting."""
    i = 0
    while i < len(lines):
        m = FN_START.match(lines[i])
        if not m:
            i += 1; continue
        depth, j, started = 0, i, False
        while j < len(lines):
            depth += lines[j].count("{") - lines[j].count("}")
            if "{" in lines[j]: started = True
            if started and depth <= 0: break
            j += 1
        yield m.group(2), i, min(j, len(lines) - 1)
        i = j + 1

def scan(path):
    text = Path(path).read_text(errors="ignore")
    lines = text.splitlines()
    findings = []
    def add(rule, sev, idx, msg):
        findings.append({"rule": rule, "severity": sev, "file": str(path),
                         "line": idx + 1, "message": msg,
                         "snippet": lines[idx].strip()[:160]})
    # CPI006: authority fields in Accounts structs without signer constraint
    in_struct, struct_name = False, ""
    for idx, line in enumerate(lines):
        sm = STRUCT_START.match(line)
        if sm: in_struct, struct_name = True, sm.group(1)
        if in_struct and line.strip() == "}": in_struct = False
        if in_struct and re.search(r"\bauthority\s*:\s*(AccountInfo|UncheckedAccount)", line):
            window = "\n".join(lines[max(0, idx-3):idx])
            if "signer" not in window and "Signer" not in line:
                add("CPI006", "high", idx,
                    f"'authority' in {struct_name} is not a Signer; CPI signed for an unchecked authority")
    for name, s, e in functions(lines):
        body = lines[s:e+1]
        cpi_lines = [s+i for i, l in enumerate(body) if CPI_CALL.search(l)]
        if not cpi_lines:
            # CPI002 can still fire for unchecked accounts in CPI contexts;
            # handled below via whole-file check.
            continue
        joined = "\n".join(body)
        has_id_check = bool(re.search(r"(\.key\(\)\s*==|==\s*\w+::id\(\)|require_keys_eq!|constraint\s*=.*key|program_id\s*:\s*\w+::id\(\))", joined))
        for idx in cpi_lines:
            call_ctx = "\n".join(lines[idx:idx+4])
            if not has_id_check and re.search(r"ctx\.accounts\.\w+", call_ctx):
                add("CPI001", "critical", idx,
                    f"{name}(): CPI target taken from accounts with no program-id check in function (arbitrary CPI)")
            if "remaining_accounts" in call_ctx:
                add("CPI003", "high", idx,
                    f"{name}(): remaining_accounts forwarded into CPI without per-account validation")
            if "invoke_signed" in lines[idx]:
                seed_ctx = "\n".join(lines[max(s, idx-6):idx+2])
                if re.search(r"seeds?\s*[:=][^;\n]*\b(amount|input|arg|seed_input|user_seed)\b", seed_ctx) or \
                   re.search(r"&\[&\[.*\b\w+_input\b", seed_ctx):
                    add("CPI004", "high", idx,
                        f"{name}(): invoke_signed signer seeds derived from instruction input")
            # CPI005: account state assignment after the CPI call
            for k in range(idx+1, e+1):
                if re.search(r"ctx\.accounts\.\w+\.\w+\s*=[^=]", lines[k]):
                    add("CPI005", "medium", k,
                        f"{name}(): state written after CPI; move effects before the call")
                    break
    # CPI002: unchecked accounts in a file that performs CPI, no CHECK note
    if CPI_CALL.search(text):
        for idx, line in enumerate(lines):
            if re.search(r":\s*(UncheckedAccount|AccountInfo)\b", line) and "authority" not in line:
                window = "\n".join(lines[max(0, idx-4):idx])
                if "CHECK" not in window:
                    add("CPI002", "medium", idx,
                        "unchecked account in a CPI-performing program without a /// CHECK rationale")
    # CPI007: PDA from caller-supplied bump
    for name, s, e in functions(lines):
        joined = "\n".join(lines[s:e+1])
        if "find_program_address" in joined:
            continue
        for idx in range(s, e+1):
            if "create_program_address" in lines[idx] and re.search(r"\bbump\b", joined):
                add("CPI007", "high", idx,
                    f"{name}(): PDA built with caller-supplied bump; use canonical find_program_address bump")
    # CPI008: token account to CPI without owner check
    if CPI_CALL.search(text):
        for idx, line in enumerate(lines):
            if re.search(r"\w*token\w*\s*:\s*(UncheckedAccount|AccountInfo)\b", line):
                window = "\n".join(lines[max(0, idx-4):idx+1])
                if "owner" not in window:
                    add("CPI008", "high", idx,
                        "token account forwarded to CPI without owner check; constrain owner to the token program / expected authority")
    findings.sort(key=lambda f: (f["file"], f["line"], f["rule"]))
    return findings

def main(argv=None):
    ap = argparse.ArgumentParser(prog="sol-cpi-guard")
    ap.add_argument("paths", nargs="+", help="Rust files or directories")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    files = []
    for p in args.paths:
        p = Path(p)
        files += sorted(p.rglob("*.rs")) if p.is_dir() else [p]
    all_f = [f for fp in files for f in scan(fp)]
    if args.json:
        print(json.dumps({"files_scanned": len(files), "findings": all_f}, indent=2))
    else:
        for f in all_f:
            print(f"{f['severity'].upper():8} {f['rule']} {f['file']}:{f['line']}  {f['message']}")
            print(f"         {f['snippet']}")
        print(f"\n{len(files)} file(s) scanned, {len(all_f)} finding(s).")
    return 1 if any(f["severity"] in ("critical", "high") for f in all_f) else 0

if __name__ == "__main__":
    sys.exit(main())
