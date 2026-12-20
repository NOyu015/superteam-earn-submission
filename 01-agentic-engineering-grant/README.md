# sol-cpi-guard

Static scanner for risky Cross-Program Invocation (CPI) patterns in Solana
Anchor/Rust programs. Built for Superteam Vietnam Build Station: Winter
Challenge (Demo Day 2027-01-16). No build step: point it at Rust sources.

## Run

    python3 sol_cpi_guard.py path/to/program/src
    python3 sol_cpi_guard.py examples/vulnerable.rs   # 3 findings, exit 1
    python3 sol_cpi_guard.py examples/safe.rs         # 0 findings, exit 0
    python3 sol_cpi_guard.py --json src/              # machine-readable

Exit code is 1 when any critical/high finding exists, so it drops into CI.

## Rules

| Rule | Severity | Pattern |
|---|---|---|
| CPI001 | critical | CPI target taken from accounts, no program-id check in function (arbitrary CPI) |
| CPI002 | medium | UncheckedAccount/AccountInfo in a CPI program without `/// CHECK` rationale |
| CPI003 | high | `remaining_accounts` forwarded into CPI unvalidated |
| CPI004 | high | `invoke_signed` seeds derived from instruction input |
| CPI005 | medium | state written after CPI (checks-effects-interactions) |
| CPI006 | high | CPI `authority` not constrained as `Signer` |
| CPI007 | high | PDA built with caller-supplied bump instead of canonical `find_program_address` |
| CPI008 | high | token account forwarded to CPI without owner check |

## Status / next

Heuristic scanner, 8 rules, verified 2026-12-20 on the bundled examples:
`vulnerable.rs` 3 findings (CPI001/005/006), `vulnerable2.rs` 2 findings
(CPI007/008), `safe.rs` 0 findings.
Next: syn-based AST pass, GitHub repo made public for the submission link.
