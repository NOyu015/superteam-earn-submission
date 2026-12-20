use anchor_lang::prelude::*;
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::solana_program::program::invoke;

#[derive(Accounts)]
pub struct Forward<'info> {
    /// CHECK: forwarded as-is
    pub target_program: AccountInfo<'info>,
    pub authority: AccountInfo<'info>,
    pub vault: Account<'info, Vault>,
}

pub fn forward(ctx: Context<Forward>, data: Vec<u8>) -> Result<()> {
    let ix = Instruction {
        program_id: ctx.accounts.target_program.key(),
        accounts: vec![],
        data,
    };
    invoke(&ix, &[ctx.accounts.target_program.clone()])?;
    ctx.accounts.vault.total_forwarded = 1;
    Ok(())
}
