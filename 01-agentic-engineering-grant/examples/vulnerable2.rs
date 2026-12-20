// Deliberately vulnerable: expect CPI007 + CPI008 (plus CPI002 noise is
// suppressed by the CHECK note; owner is still unchecked, which is the point).
use anchor_lang::prelude::*;
use anchor_lang::solana_program::program::invoke_signed;

#[derive(Accounts)]
pub struct Payout<'info> {
    pub authority: Signer<'info>,
    /// CHECK: forwarded to token CPI
    pub user_token_account: UncheckedAccount<'info>,
}

pub fn payout(ctx: Context<Payout>, bump: u8) -> Result<()> {
    let seeds: &[&[u8]] = &[b"vault", &[bump]];
    let (pda, _) = Pubkey::create_program_address(seeds, ctx.program_id).unwrap();
    let ix = anchor_lang::solana_program::instruction::Instruction {
        program_id: spl_token::id(),
        accounts: vec![],
        data: vec![],
    };
    invoke_signed(&ix, &[ctx.accounts.user_token_account.clone()], &[seeds])?;
    let _ = pda;
    Ok(())
}
