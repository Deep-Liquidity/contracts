//! DEEP (docs/REFERRALS.md): the referral share of DEEP's protocol fee on V1 swaps.
//!
//! A swap that passes `[referral_vault, referral_token, curve_referral]` as its FIRST three
//! remaining accounts pays `AmmConfig::referral_share_bps` of DEEP's protocol fee (rounded
//! down) to that referrer's token account instead of accruing it for DEEP. The trader pays the
//! same either way; the LP and reward fees are never touched. A referral that is not usable
//! (wrong owner or mint, not writable, the trader itself, a quote token that is not a plain SPL
//! Token mint) is ignored and the swap goes on with the whole protocol fee DEEP's.
//! Transfer-hook accounts, if any, follow the referral accounts.
//!
//! One approval for both venues (owner decision 2026-10-16, option B): `curve_referral` is the
//! referrer's deep-curve `Referral` (`["referral", referrer]`, read-only) and the vault earns
//! only while that account is approved, i.e. while deep-curve's Config admin (the DEEP Pause
//! safe on mainnet) has approved the partner. Missing, wrong or unapproved: no referral.

use crate::error::ErrorCode;
use crate::states::*;
use crate::utils::token::transfer_from_pool_vault_to_user;
use anchor_lang::prelude::*;
use anchor_spl::token_interface::{
    self, CloseAccount, Mint, TokenAccount, TokenInterface, TransferChecked,
};

#[derive(Accounts)]
pub struct InitReferralVault<'info> {
    /// The referrer signs: a vault can only exist for a key that can claim from it.
    #[account(mut)]
    pub referrer: Signer<'info>,
    /// A plain SPL Token quote mint (WSOL, USDC, ...). Token-2022 quote tokens get no referral.
    #[account(mint::token_program = token_program)]
    pub mint: Box<InterfaceAccount<'info, Mint>>,
    #[account(
        init,
        payer = referrer,
        space = ReferralVault::LEN,
        seeds = [REFERRAL_VAULT_SEED.as_bytes(), referrer.key().as_ref(), mint.key().as_ref()],
        bump,
    )]
    pub referral_vault: Box<Account<'info, ReferralVault>>,
    #[account(
        init,
        payer = referrer,
        seeds = [REFERRAL_TOKEN_SEED.as_bytes(), referral_vault.key().as_ref()],
        bump,
        token::mint = mint,
        token::authority = referral_vault,
        token::token_program = token_program,
    )]
    pub referral_token: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(address = anchor_spl::token::ID @ ErrorCode::InvalidInput)]
    pub token_program: Interface<'info, TokenInterface>,
    pub system_program: Program<'info, System>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct ClaimReferralVault<'info> {
    pub referrer: Signer<'info>,
    #[account(
        mut,
        seeds = [REFERRAL_VAULT_SEED.as_bytes(), referrer.key().as_ref(), referral_vault.mint.as_ref()],
        bump = referral_vault.bump,
        has_one = referrer @ ErrorCode::InvalidOwner,
        has_one = token_account @ ErrorCode::InvalidInput,
        has_one = mint @ ErrorCode::InvalidInput,
    )]
    pub referral_vault: Box<Account<'info, ReferralVault>>,
    #[account(mut)]
    pub token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    pub mint: Box<InterfaceAccount<'info, Mint>>,
    /// Any token account of the mint; the referrer chooses where its share goes.
    #[account(mut, token::mint = mint)]
    pub destination: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(address = anchor_spl::token::ID @ ErrorCode::InvalidInput)]
    pub token_program: Interface<'info, TokenInterface>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct CloseReferralVault<'info> {
    #[account(mut)]
    pub referrer: Signer<'info>,
    #[account(
        mut,
        close = referrer,
        seeds = [REFERRAL_VAULT_SEED.as_bytes(), referrer.key().as_ref(), referral_vault.mint.as_ref()],
        bump = referral_vault.bump,
        has_one = referrer @ ErrorCode::InvalidOwner,
        has_one = token_account @ ErrorCode::InvalidInput,
        has_one = mint @ ErrorCode::InvalidInput,
    )]
    pub referral_vault: Box<Account<'info, ReferralVault>>,
    #[account(mut)]
    pub token_account: Box<InterfaceAccount<'info, TokenAccount>>,
    pub mint: Box<InterfaceAccount<'info, Mint>>,
    /// Receives whatever is still unclaimed before the token account closes.
    #[account(mut, token::mint = mint)]
    pub destination: Box<InterfaceAccount<'info, TokenAccount>>,
    #[account(address = anchor_spl::token::ID @ ErrorCode::InvalidInput)]
    pub token_program: Interface<'info, TokenInterface>,
}

pub fn init_referral_vault(ctx: Context<InitReferralVault>) -> Result<()> {
    let v = &mut ctx.accounts.referral_vault;
    v.referrer = ctx.accounts.referrer.key();
    v.mint = ctx.accounts.mint.key();
    v.token_account = ctx.accounts.referral_token.key();
    v.bump = ctx.bumps.referral_vault;
    v.reserved = false;
    v.earned_total = 0;
    v.claimed_total = 0;
    Ok(())
}

fn send_all<'info>(
    vault: &Account<'info, ReferralVault>,
    from: &InterfaceAccount<'info, TokenAccount>,
    mint: &InterfaceAccount<'info, Mint>,
    to: &InterfaceAccount<'info, TokenAccount>,
    token_program: &Interface<'info, TokenInterface>,
) -> Result<u64> {
    let amount = from.amount;
    if amount == 0 {
        return Ok(0);
    }
    let bump = [vault.bump];
    let seeds: &[&[u8]] = &[
        REFERRAL_VAULT_SEED.as_bytes(),
        vault.referrer.as_ref(),
        vault.mint.as_ref(),
        &bump,
    ];
    token_interface::transfer_checked(
        CpiContext::new_with_signer(
            token_program.key(),
            TransferChecked {
                from: from.to_account_info(),
                mint: mint.to_account_info(),
                to: to.to_account_info(),
                authority: vault.to_account_info(),
            },
            &[seeds],
        ),
        amount,
        mint.decimals,
    )?;
    Ok(amount)
}

/// Everything in the referral token account goes to the referrer's chosen account.
pub fn claim_referral_vault(ctx: Context<ClaimReferralVault>) -> Result<()> {
    let a = &ctx.accounts;
    let amount = send_all(
        &a.referral_vault,
        &a.token_account,
        &a.mint,
        &a.destination,
        &a.token_program,
    )?;
    require_gt!(amount, 0, ErrorCode::InvalidInput);
    let v = &mut ctx.accounts.referral_vault;
    v.claimed_total = v
        .claimed_total
        .checked_add(amount)
        .ok_or(ErrorCode::MathOverflow)?;
    crate::emit_both!(
        ctx,
        ReferralClaimed {
            referrer: v.referrer,
            mint: v.mint,
            amount,
        }
    );
    Ok(())
}

/// Pays out what is left, closes the token account (rent to the referrer) and the vault.
pub fn close_referral_vault(ctx: Context<CloseReferralVault>) -> Result<()> {
    let a = &ctx.accounts;
    let amount = send_all(
        &a.referral_vault,
        &a.token_account,
        &a.mint,
        &a.destination,
        &a.token_program,
    )?;
    let v = &a.referral_vault;
    let bump = [v.bump];
    let seeds: &[&[u8]] = &[
        REFERRAL_VAULT_SEED.as_bytes(),
        v.referrer.as_ref(),
        v.mint.as_ref(),
        &bump,
    ];
    token_interface::close_account(CpiContext::new_with_signer(
        a.token_program.key(),
        CloseAccount {
            account: a.token_account.to_account_info(),
            destination: a.referrer.to_account_info(),
            authority: v.to_account_info(),
        },
        &[seeds],
    ))?;
    if amount > 0 {
        crate::emit_both!(
            ctx,
            ReferralClaimed {
                referrer: v.referrer,
                mint: v.mint,
                amount,
            }
        );
    }
    Ok(())
}

/// The referral accounts of a swap: the vault, its token account and (when present) the
/// referrer's deep-curve `Referral` that carries the approval.
pub struct ReferralAccounts<'a, 'info> {
    pub vault: &'a AccountInfo<'info>,
    pub token: &'a AccountInfo<'info>,
    pub approval: Option<&'a AccountInfo<'info>>,
}

/// The remaining accounts of a swap: the referral accounts when the first account is a
/// `ReferralVault` of this program (owner AND discriminator), and the rest (transfer-hook
/// accounts). Checking the discriminator, not only the owner, means a hook's extra-account list
/// that happens to start with another deep-amm account (a pool, a config) is never mistaken for
/// a referral pair and stripped, which would make the hooked transfer fail. The third account
/// is taken as the approval only when it is a deep-curve `Referral` (owner AND discriminator),
/// for the same reason; without it the referral earns nothing.
pub fn split_referral_accounts<'a, 'info>(
    remaining: &'a [AccountInfo<'info>],
) -> (Option<ReferralAccounts<'a, 'info>>, &'a [AccountInfo<'info>]) {
    if remaining.len() < 2 || !is_referral_vault(&remaining[0]) {
        return (None, remaining);
    }
    let approval = remaining
        .get(2)
        .filter(|a| crate::deep_keys::is_curve_referral(a));
    let rest = if approval.is_some() {
        &remaining[3..]
    } else {
        &remaining[2..]
    };
    (
        Some(ReferralAccounts {
            vault: &remaining[0],
            token: &remaining[1],
            approval,
        }),
        rest,
    )
}

fn is_referral_vault(a: &AccountInfo) -> bool {
    if a.owner != &crate::id() {
        return false;
    }
    let Ok(data) = a.try_borrow_data() else {
        return false;
    };
    data.len() >= 8 && data[..8] == *ReferralVault::DISCRIMINATOR
}

/// SPL Token account state byte (`AccountState`: 1 = initialized, 2 = frozen).
const TOKEN_ACCOUNT_STATE_OFFSET: usize = 108;

/// True when a plain SPL Token account can receive: initialized and not frozen. A referral
/// token account frozen by the quote mint's freeze authority (e.g. USDC) must not make the
/// swap fail: the referral is skipped and the fee stays DEEP's.
fn token_account_can_receive(a: &AccountInfo) -> bool {
    let Ok(data) = a.try_borrow_data() else {
        return false;
    };
    data.len() > TOKEN_ACCOUNT_STATE_OFFSET && data[TOKEN_ACCOUNT_STATE_OFFSET] == 1
}

/// A referral a swap will pay.
pub struct SwapReferral<'a, 'info> {
    pub token_account: &'a AccountInfo<'info>,
    pub vault: &'a AccountInfo<'info>,
    pub referrer: Pubkey,
    pub amount: u64,
}

/// Checks the referral accounts and computes the referrer's part. `None` = no referral (the
/// swap never fails because of one).
pub fn resolve_swap_referral<'a, 'info>(
    accounts: Option<ReferralAccounts<'a, 'info>>,
    quote_mint: &Pubkey,
    quote_token_program: &Pubkey,
    share_bps: u64,
    protocol_fee: u64,
    trader: &Pubkey,
) -> Option<SwapReferral<'a, 'info>> {
    let ReferralAccounts {
        vault,
        token,
        approval,
    } = accounts?;
    if share_bps == 0 || protocol_fee == 0 || *quote_token_program != anchor_spl::token::ID {
        return None;
    }
    if !vault.is_writable
        || !token.is_writable
        || token.owner != &anchor_spl::token::ID
        || !token_account_can_receive(token)
    {
        return None;
    }
    let v = {
        let data = vault.try_borrow_data().ok()?;
        ReferralVault::try_deserialize(&mut &data[..]).ok()?
    };
    if v.mint != *quote_mint
        || v.token_account != *token.key
        || v.referrer == *trader
    {
        return None;
    }
    let expected = Pubkey::create_program_address(
        &[
            REFERRAL_VAULT_SEED.as_bytes(),
            v.referrer.as_ref(),
            v.mint.as_ref(),
            &[v.bump],
        ],
        &crate::id(),
    )
    .ok()?;
    if expected != *vault.key {
        return None;
    }
    // The one approval for both venues: the referrer's deep-curve Referral.
    if !crate::deep_keys::curve_referral_approved(approval?, &v.referrer) {
        return None;
    }
    let amount = referral_amount(protocol_fee, share_bps)?;
    (amount > 0).then_some(SwapReferral {
        token_account: token,
        vault,
        referrer: v.referrer,
        amount,
    })
}

/// Moves the referrer's part from the pool's quote vault to its referral token account and
/// books it. Call after the swap's own transfers. Returns the swap's `ReferralFee`, which the
/// caller emits with the swap's other events once every fallible step is done (review DTA-07).
#[allow(clippy::too_many_arguments)]
pub fn pay_swap_referral<'info>(
    r: &SwapReferral<'_, 'info>,
    authority: AccountInfo<'info>,
    quote_vault: AccountInfo<'info>,
    quote_mint: AccountInfo<'info>,
    quote_token_program: AccountInfo<'info>,
    quote_decimals: u8,
    auth_bump: u8,
    pool_id: Pubkey,
    trader: Pubkey,
    is_buy: bool,
    protocol_fee: u64,
) -> Result<ReferralFee> {
    let quote_mint_key = quote_mint.key();
    transfer_from_pool_vault_to_user(
        authority,
        quote_vault,
        r.token_account.clone(),
        quote_mint,
        quote_token_program,
        r.amount,
        quote_decimals,
        &[&[crate::AUTH_SEED.as_bytes(), &[auth_bump]]],
        &[],
    )?;
    {
        let mut d = r.vault.try_borrow_mut_data()?;
        let o = ReferralVault::EARNED_OFFSET;
        let earned = u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
            .checked_add(r.amount)
            .ok_or(ErrorCode::MathOverflow)?;
        d[o..o + 8].copy_from_slice(&earned.to_le_bytes());
    }
    Ok(ReferralFee {
        pool_id,
        referrer: r.referrer,
        trader,
        quote_mint: quote_mint_key,
        is_buy,
        protocol_fee,
        amount: r.amount,
    })
}
