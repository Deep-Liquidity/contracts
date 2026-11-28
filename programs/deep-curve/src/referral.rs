//! On-chain referral share (docs/REFERRALS.md).
//!
//! A partner app (the referrer) passes its referral account on a trade. A share of DEEP's OWN
//! protocol fee on that trade, `Config.referral_share_bps` (at most
//! `math::MAX_REFERRAL_SHARE_BPS`, changed only through the config timelock), is paid to the
//! referrer instead of DEEP. The trader pays exactly the same with or without a referrer; the
//! reward fee (creator or holders) is never touched. The referral payout is separate from the
//! fee vault's 90/10 split: only what is left of DEEP's fee reaches the vault and is split there.
//!
//! Approved partners only (owner decision 2026-10-12): a referral account earns only while the
//! Config admin has marked it approved (`set_referral_approved`). `init_referral` creates it
//! unapproved. Unapproved or revoked, a trade ignores it and the whole fee stays DEEP's; what
//! it already accrued stays claimable and `close_referral` still returns everything.
//!
//! Pull, not push: the referrer's part accrues in a program-owned PDA `["referral", referrer]`
//! that only the referrer can create (`init_referral`, signed, so the key is one that can sign)
//! and only the referrer can empty (`claim_referral`, exactly what is above the account's rent
//! minimum) or close (`close_referral`, everything including the rent). A trade never fails
//! because of a referral: an account that is missing, closed, not writable, not a Referral or
//! not at its own PDA is ignored and the whole protocol fee stays DEEP's.

use crate::*;

pub const REFERRAL_SEED: &[u8] = b"referral";

/// One referrer's accrued share. Lamports above the rent minimum are the referrer's.
#[account]
#[derive(InitSpace)]
pub struct Referral {
    pub referrer: Pubkey,
    pub bump: u8,
    /// Set by the Config admin (`set_referral_approved`). Only an approved referral earns.
    pub approved: bool,
    /// Lamports credited by trades since creation (reporting only).
    pub earned_total: u64,
    /// Lamports paid out by `claim_referral` since creation (reporting only).
    pub claimed_total: u64,
}

/// Byte offsets (with the 8-byte discriminator) for the raw reads/writes on the trade path.
pub const REFERRAL_REFERRER_OFFSET: usize = 8;
pub const REFERRAL_BUMP_OFFSET: usize = 40;
pub const REFERRAL_APPROVED_OFFSET: usize = 41;
pub const REFERRAL_EARNED_OFFSET: usize = 42;
pub const REFERRAL_SIZE: usize = 8 + 32 + 1 + 1 + 8 + 8;

#[derive(Accounts)]
pub struct InitReferral<'info> {
    /// The referrer signs: a referral can only exist for a key that can claim from it.
    #[account(mut)]
    pub referrer: Signer<'info>,
    #[account(
        init,
        payer = referrer,
        space = REFERRAL_SIZE,
        seeds = [REFERRAL_SEED, referrer.key().as_ref()],
        bump,
    )]
    pub referral: Account<'info, Referral>,
    pub system_program: Program<'info, System>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct ClaimReferral<'info> {
    #[account(mut)]
    pub referrer: Signer<'info>,
    #[account(
        mut,
        seeds = [REFERRAL_SEED, referrer.key().as_ref()],
        bump = referral.bump,
        has_one = referrer @ DeepError::Unauthorized,
    )]
    pub referral: Account<'info, Referral>,
}

#[derive(Accounts)]
pub struct CloseReferral<'info> {
    #[account(mut)]
    pub referrer: Signer<'info>,
    #[account(
        mut,
        close = referrer,
        seeds = [REFERRAL_SEED, referrer.key().as_ref()],
        bump = referral.bump,
        has_one = referrer @ DeepError::Unauthorized,
    )]
    pub referral: Account<'info, Referral>,
}

#[event_cpi]
#[derive(Accounts)]
#[instruction(referrer: Pubkey)]
pub struct SetReferralApproved<'info> {
    pub admin: Signer<'info>,
    #[account(seeds = [CONFIG_SEED], bump = config.bump, has_one = admin @ DeepError::Unauthorized)]
    pub config: Account<'info, Config>,
    #[account(
        mut,
        seeds = [REFERRAL_SEED, referrer.as_ref()],
        bump = referral.bump,
    )]
    pub referral: Account<'info, Referral>,
}

#[event]
pub struct ReferralApprovalChanged {
    pub referrer: Pubkey,
    pub approved: bool,
}

#[event]
pub struct ReferralFee {
    pub referrer: Pubkey,
    pub mint: Pubkey,
    pub trader: Pubkey,
    pub is_buy: bool,
    /// DEEP's whole protocol fee of the trade (what the trader paid DEEP).
    pub protocol_fee: u64,
    /// The referrer's part of it; `protocol_fee - amount` stayed DEEP's.
    pub amount: u64,
    /// Appended (multi-quote): the asset of both amounts; `Pubkey::default()` = native SOL.
    pub quote_mint: Pubkey,
}

#[event]
pub struct ReferralClaimed {
    pub referrer: Pubkey,
    pub amount: u64,
}

/// The referral account of a trade, if `remaining_accounts[0]` is a usable one: owned by this
/// program, writable, an APPROVED `Referral` at its own PDA. Anything else returns `None` (no
/// referral).
pub fn usable_referral<'a, 'info>(
    remaining: &'a [AccountInfo<'info>],
) -> Option<(&'a AccountInfo<'info>, Pubkey)> {
    let a = remaining.first()?;
    if a.owner != &crate::ID || !a.is_writable {
        return None;
    }
    let data = a.try_borrow_data().ok()?;
    if data.len() < REFERRAL_SIZE || data[..8] != *Referral::DISCRIMINATOR {
        return None;
    }
    let referrer = Pubkey::try_from(&data[REFERRAL_REFERRER_OFFSET..REFERRAL_BUMP_OFFSET]).ok()?;
    let bump = data[REFERRAL_BUMP_OFFSET];
    if data[REFERRAL_APPROVED_OFFSET] != 1 {
        return None;
    }
    let expected =
        Pubkey::create_program_address(&[REFERRAL_SEED, referrer.as_ref(), &[bump]], &crate::ID)
            .ok()?;
    (expected == *a.key).then_some((a, referrer))
}

/// Pays a trade's referral, if any: `referral_split(protocol_fee, share_bps).referral` moves
/// from the curve PDA to the referral account. Returns the amount (0 = no referral), which the
/// caller takes off the curve's `protocol_fees_unclaimed`. A referrer that is the trader itself
/// gets nothing (no self-rebate through the same key).
pub fn pay_referral<'info>(
    curve: &AccountInfo<'info>,
    event_authority: &AccountInfo<'info>,
    remaining: &[AccountInfo<'info>],
    share_bps: u16,
    protocol_fee: u64,
    trader: &Pubkey,
    mint: &Pubkey,
    is_buy: bool,
) -> Result<u64> {
    if share_bps == 0 || protocol_fee == 0 {
        return Ok(0);
    }
    let Some((referral, referrer)) = usable_referral(remaining) else {
        return Ok(0);
    };
    if referrer == *trader {
        return Ok(0);
    }
    let split = math::referral_split(protocol_fee, share_bps).map_err(DeepError::from)?;
    if split.referral == 0 {
        return Ok(0);
    }
    curve.sub_lamports(split.referral)?;
    referral.add_lamports(split.referral)?;
    {
        let mut d = referral.try_borrow_mut_data()?;
        let o = REFERRAL_EARNED_OFFSET;
        let earned = u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
            .checked_add(split.referral)
            .ok_or(DeepError::Overflow)?;
        d[o..o + 8].copy_from_slice(&earned.to_le_bytes());
    }
    let event = ReferralFee {
        referrer,
        mint: *mint,
        trader: *trader,
        is_buy,
        protocol_fee,
        amount: split.referral,
        quote_mint: Pubkey::default(),
    };
    emit!(event);
    crate::emit_event_cpi(&event, event_authority)?;
    Ok(split.referral)
}

/// `claim_referral`: everything above the account's rent minimum goes to the referrer.
pub fn claim(ctx: Context<ClaimReferral>) -> Result<()> {
    let info = ctx.accounts.referral.to_account_info();
    let rent = Rent::get()?.minimum_balance(info.data_len());
    let amount = info.lamports().saturating_sub(rent);
    require!(amount > 0, DeepError::ZeroAmount);
    info.sub_lamports(amount)?;
    ctx.accounts
        .referrer
        .to_account_info()
        .add_lamports(amount)?;
    let r = &mut ctx.accounts.referral;
    r.claimed_total = r
        .claimed_total
        .checked_add(amount)
        .ok_or(DeepError::Overflow)?;
    crate::emit_both!(
        ctx,
        ReferralClaimed {
            referrer: r.referrer,
            amount,
        }
    );
    Ok(())
}
