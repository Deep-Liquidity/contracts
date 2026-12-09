use crate::curve::calculator::CurveCalculator;
use crate::error::ErrorCode;
use crate::states::*;
use crate::utils::token::*;
use anchor_lang::prelude::*;
use anchor_lang::solana_program;
use anchor_spl::token_interface::{Mint, TokenAccount, TokenInterface};

#[event_cpi]
#[derive(Accounts)]
pub struct Swap<'info> {
    /// The user performing the swap
    pub payer: Signer<'info>,

    /// CHECK: pool vault and lp mint authority
    #[account(
        seeds = [
            crate::AUTH_SEED.as_bytes(),
        ],
        bump,
    )]
    pub authority: UncheckedAccount<'info>,

    /// The factory state to read protocol fees
    #[account(address = pool_state.load()?.amm_config)]
    pub amm_config: Box<Account<'info, AmmConfig>>,

    /// The program account of the pool in which the swap will be performed
    #[account(mut)]
    pub pool_state: AccountLoader<'info, PoolState>,

    /// The user token account for input token
    #[account(mut)]
    pub input_token_account: Box<InterfaceAccount<'info, TokenAccount>>,

    /// The user token account for output token
    #[account(mut)]
    pub output_token_account: Box<InterfaceAccount<'info, TokenAccount>>,

    /// The vault token account for input token
    #[account(
        mut,
        constraint = input_vault.key() == pool_state.load()?.token_0_vault || input_vault.key() == pool_state.load()?.token_1_vault
    )]
    pub input_vault: Box<InterfaceAccount<'info, TokenAccount>>,

    /// The vault token account for output token
    #[account(
        mut,
        constraint = output_vault.key() == pool_state.load()?.token_0_vault || output_vault.key() == pool_state.load()?.token_1_vault
    )]
    pub output_vault: Box<InterfaceAccount<'info, TokenAccount>>,

    /// SPL program for input token transfers
    pub input_token_program: Interface<'info, TokenInterface>,

    /// SPL program for output token transfers
    pub output_token_program: Interface<'info, TokenInterface>,

    /// The mint of input token
    #[account(
        address = input_vault.mint
    )]
    pub input_token_mint: Box<InterfaceAccount<'info, Mint>>,

    /// The mint of output token
    #[account(
        address = output_vault.mint
    )]
    pub output_token_mint: Box<InterfaceAccount<'info, Mint>>,
    /// The program account for the most recent oracle observation
    #[account(mut, address = pool_state.load()?.observation_key)]
    pub observation_state: AccountLoader<'info, ObservationState>,
}

/// DEEP V1: the fee model a swap is priced with. The pool and its AmmConfig must agree (a
/// config's model never changes and a pool takes it at creation, so a mismatch means
/// corrupted state): a legacy pool is never priced with V1 rates and vice versa.
pub fn swap_fee_model(pool_state: &PoolState, amm_config: &AmmConfig) -> Result<u8> {
    let fee_model = pool_state.fee_model;
    require_eq!(
        fee_model,
        amm_config.fee_model,
        ErrorCode::FeeModelMismatch
    );
    require!(
        fee_model == FEE_MODEL_LEGACY || fee_model == FEE_MODEL_V1,
        ErrorCode::FeeModelMismatch
    );
    Ok(fee_model)
}

/// DEEP V1: the fee parts of one V1 swap, all in the quote token (see `SwapFeesV1`).
pub fn swap_fees_v1(
    pool_id: Pubkey,
    pool_state: &PoolState,
    result: &crate::curve::calculator::SwapResult,
    is_buy: bool,
    quote_mint: Pubkey,
) -> Result<SwapFeesV1> {
    Ok(SwapFeesV1 {
        pool_id,
        is_buy,
        quote_mint,
        lp_fee: swap_amount_u64(
            result
                .trade_fee
                .checked_sub(result.protocol_fee)
                .ok_or(ErrorCode::MathOverflow)?,
        )?,
        protocol_fee: swap_amount_u64(result.protocol_fee)?,
        reward_fee: swap_amount_u64(result.creator_fee)?,
        reward_model: pool_state.reward_model,
    })
}

/// DEEP (review DTA-03): a curve amount as `u64`, `MathOverflow` instead of an `unwrap` panic.
pub fn swap_amount_u64(x: u128) -> Result<u64> {
    u64::try_from(x).map_err(|_| error!(ErrorCode::MathOverflow))
}

/// DEEP (review DTA-01): the creator rate a LEGACY pool swaps with (the config's, or 0 when
/// the pool has the creator fee off), after checking that the trade fee plus it is within the
/// 10% hard cap per side, as `v1_rates` does for V1 pools. Config creation and updates enforce
/// the cap too; this keeps a swap from charging above it whatever the config holds.
pub fn legacy_creator_fee_rate(pool_state: &PoolState, amm_config: &AmmConfig) -> Result<u64> {
    let creator_fee_rate = pool_state.adjust_creator_fee_rate(amm_config.creator_fee_rate);
    crate::instructions::check_total_fee_cap(amm_config.trade_fee_rate, creator_fee_rate)?;
    Ok(creator_fee_rate)
}

/// DEEP: a swap's events, as log lines first (`SwapEvent` then, for a V1 pool, its
/// `SwapFeesV1`, back to back as before, then a referred swap's `ReferralFee`) and then the
/// same again through the event CPI in the same order. Log readers that pair the lines keep
/// working; the CPI copies are never truncated. review DTA-07: called as the swap's very last
/// step, after the invariant check, both transfers, the referral payout and the oracle
/// update, so nothing fallible follows an emitted event. (Before, `ReferralFee` went out with
/// its payout, log and CPI together, after the two others; the log copies now come first.)
pub fn emit_swap_events(
    ctx_event_authority: &AccountInfo<'_>,
    swap: SwapEvent,
    fees: Option<SwapFeesV1>,
    referral: Option<ReferralFee>,
) -> Result<()> {
    emit!(swap);
    if let Some(f) = &fees {
        emit!(*f);
    }
    if let Some(r) = &referral {
        emit!(*r);
    }
    crate::emit_event_cpi(&swap, ctx_event_authority)?;
    if let Some(f) = &fees {
        crate::emit_event_cpi(f, ctx_event_authority)?;
    }
    if let Some(r) = &referral {
        crate::emit_event_cpi(r, ctx_event_authority)?;
    }
    Ok(())
}

pub fn swap_base_input<'info>(
    ctx: Context<'info, Swap<'info>>,
    amount_in: u64,
    minimum_amount_out: u64,
) -> Result<()> {
    let block_timestamp = solana_program::clock::Clock::get()?.unix_timestamp as u64;
    let pool_id = ctx.accounts.pool_state.key();
    let pool_state = &mut ctx.accounts.pool_state.load_mut()?;
    if !pool_state.get_status_by_bit(PoolStatusBitIndex::Swap)
        || block_timestamp < pool_state.open_time
    {
        return err!(ErrorCode::NotApproved);
    }

    let transfer_fee =
        get_transfer_fee(&ctx.accounts.input_token_mint.to_account_info(), amount_in)?;
    // Take transfer fees into account for actual amount transferred in
    let actual_amount_in = amount_in.saturating_sub(transfer_fee);
    require_gt!(actual_amount_in, 0);

    let SwapParams {
        trade_direction,
        total_input_token_amount,
        total_output_token_amount,
        token_0_price_x64,
        token_1_price_x64,
        is_creator_fee_on_input,
    } = pool_state.get_swap_params(
        ctx.accounts.input_vault.key(),
        ctx.accounts.output_vault.key(),
        ctx.accounts.input_vault.amount,
        ctx.accounts.output_vault.amount,
    )?;
    let constant_before = u128::from(total_input_token_amount)
        .checked_mul(u128::from(total_output_token_amount))
        .ok_or(ErrorCode::MathOverflow)?;

    // DEEP V1: a pool is priced with the fee model it was created under, and only by a
    // config of that same model. A V1 pool's fee side is its quote token, so "creator fee on
    // input" reads "the input is the quote token": a buy.
    let is_v1 = swap_fee_model(pool_state, &ctx.accounts.amm_config)? == FEE_MODEL_V1;
    let result = if is_v1 {
        let rates = pool_state.v1_rates(&ctx.accounts.amm_config, is_creator_fee_on_input)?;
        crate::curve::v1::swap_base_input_v1(
            u128::from(actual_amount_in),
            u128::from(total_input_token_amount),
            u128::from(total_output_token_amount),
            rates.lp,
            rates.protocol,
            rates.reward,
            is_creator_fee_on_input,
        )
    } else {
        // review DTA-01: the legacy rates are held to the 10% cap here too
        let creator_fee_rate = legacy_creator_fee_rate(pool_state, &ctx.accounts.amm_config)?;
        CurveCalculator::swap_base_input(
            u128::from(actual_amount_in),
            u128::from(total_input_token_amount),
            u128::from(total_output_token_amount),
            ctx.accounts.amm_config.trade_fee_rate,
            creator_fee_rate,
            ctx.accounts.amm_config.protocol_fee_rate,
            ctx.accounts.amm_config.fund_fee_rate,
            is_creator_fee_on_input,
        )
    }
    .ok_or(ErrorCode::ZeroTradingTokens)?;

    let constant_after = u128::from(result.new_input_vault_amount)
        .checked_mul(u128::from(result.new_output_vault_amount))
        .ok_or(ErrorCode::MathOverflow)?;
    #[cfg(feature = "enable-log")]
    msg!(
        "input_amount:{}, output_amount:{}, trade_fee:{}, input_transfer_fee:{}, constant_before:{},constant_after:{}, is_creator_fee_on_input:{}, creator_fee:{}",
        result.input_amount,
        result.output_amount,
        result.trade_fee,
        transfer_fee,
        constant_before,
        constant_after,
        is_creator_fee_on_input,
        result.creator_fee,
    );
    require_eq!(swap_amount_u64(result.input_amount)?, actual_amount_in);
    let (input_transfer_amount, input_transfer_fee) = (amount_in, transfer_fee);
    let (output_transfer_amount, output_transfer_fee) = {
        let amount_out = swap_amount_u64(result.output_amount)?;
        let transfer_fee = get_transfer_fee(
            &ctx.accounts.output_token_mint.to_account_info(),
            amount_out,
        )?;
        let amount_received = amount_out
            .checked_sub(transfer_fee)
            .ok_or(ErrorCode::MathOverflow)?;
        require_gt!(amount_received, 0);
        require_gte!(
            amount_received,
            minimum_amount_out,
            ErrorCode::ExceededSlippage
        );
        (amount_out, transfer_fee)
    };

    // DEEP (docs/REFERRALS.md): referral accounts, when present, come first in the remaining
    // accounts; the rest are transfer-hook accounts. On a V1 swap a usable referral takes its
    // share of DEEP's protocol fee (quote token) before the rest accrues for DEEP.
    let (referral_accounts, hook_accounts) =
        crate::instructions::split_referral_accounts(ctx.remaining_accounts);
    let protocol_fee_total = swap_amount_u64(result.protocol_fee)?;
    let (quote_mint_info, quote_program_info, quote_vault_info, quote_decimals) =
        if is_creator_fee_on_input {
            (
                ctx.accounts.input_token_mint.to_account_info(),
                ctx.accounts.input_token_program.to_account_info(),
                ctx.accounts.input_vault.to_account_info(),
                ctx.accounts.input_token_mint.decimals,
            )
        } else {
            (
                ctx.accounts.output_token_mint.to_account_info(),
                ctx.accounts.output_token_program.to_account_info(),
                ctx.accounts.output_vault.to_account_info(),
                ctx.accounts.output_token_mint.decimals,
            )
        };
    let referral = if is_v1 {
        crate::instructions::resolve_swap_referral(
            referral_accounts,
            quote_mint_info.key,
            quote_program_info.key,
            ctx.accounts.amm_config.referral_share_bps,
            protocol_fee_total,
            ctx.accounts.payer.key,
        )
    } else {
        None
    };
    let referral_amount = referral.as_ref().map_or(0, |r| r.amount);

    if is_v1 {
        pool_state.update_fees_v1(
            protocol_fee_total
                .checked_sub(referral_amount)
                .ok_or(ErrorCode::MathOverflow)?,
            swap_amount_u64(result.creator_fee)?,
            trade_direction,
            is_creator_fee_on_input,
        )?;
    } else {
        pool_state.update_fees(
            swap_amount_u64(result.protocol_fee)?,
            swap_amount_u64(result.fund_fee)?,
            swap_amount_u64(result.creator_fee)?,
            trade_direction,
        )?;
    }

    // The events' content is fixed here, from the curve result and the pre-swap reserves (no
    // later step changes either); they are emitted at the very end (review DTA-07).
    let swap_event = SwapEvent {
        pool_id,
        input_vault_before: total_input_token_amount,
        output_vault_before: total_output_token_amount,
        input_amount: swap_amount_u64(result.input_amount)?,
        output_amount: swap_amount_u64(result.output_amount)?,
        input_transfer_fee,
        output_transfer_fee,
        base_input: true,
        input_mint: ctx.accounts.input_token_mint.key(),
        output_mint: ctx.accounts.output_token_mint.key(),
        trade_fee: swap_amount_u64(result.trade_fee)?,
        creator_fee: swap_amount_u64(result.creator_fee)?,
        creator_fee_on_input: is_creator_fee_on_input,
    };
    let fees_v1 = if is_v1 {
        Some(swap_fees_v1(
            pool_id,
            pool_state,
            &result,
            is_creator_fee_on_input,
            if is_creator_fee_on_input {
                ctx.accounts.input_token_mint.key()
            } else {
                ctx.accounts.output_token_mint.key()
            },
        )?)
    } else {
        None
    };
    require_gte!(constant_after, constant_before);

    transfer_from_user_to_pool_vault(
        ctx.accounts.payer.to_account_info(),
        ctx.accounts.input_token_account.to_account_info(),
        ctx.accounts.input_vault.to_account_info(),
        ctx.accounts.input_token_mint.to_account_info(),
        ctx.accounts.input_token_program.to_account_info(),
        input_transfer_amount,
        ctx.accounts.input_token_mint.decimals,
        hook_accounts,
    )?;

    transfer_from_pool_vault_to_user(
        ctx.accounts.authority.to_account_info(),
        ctx.accounts.output_vault.to_account_info(),
        ctx.accounts.output_token_account.to_account_info(),
        ctx.accounts.output_token_mint.to_account_info(),
        ctx.accounts.output_token_program.to_account_info(),
        output_transfer_amount,
        ctx.accounts.output_token_mint.decimals,
        &[&[crate::AUTH_SEED.as_bytes(), &[pool_state.auth_bump]]],
        hook_accounts,
    )?;

    let referral_event = if let Some(r) = &referral {
        Some(crate::instructions::pay_swap_referral(
            r,
            ctx.accounts.authority.to_account_info(),
            quote_vault_info,
            quote_mint_info,
            quote_program_info,
            quote_decimals,
            pool_state.auth_bump,
            pool_id,
            ctx.accounts.payer.key(),
            is_creator_fee_on_input,
            protocol_fee_total,
        )?)
    } else {
        None
    };

    // update the previous price to the observation
    ctx.accounts.observation_state.load_mut()?.update(
        oracle::block_timestamp(),
        token_0_price_x64,
        token_1_price_x64,
    )?;
    pool_state.recent_epoch = Clock::get()?.epoch;

    // review DTA-07: every fallible step is done; only now do the events go out.
    emit_swap_events(
        &ctx.accounts.event_authority.to_account_info(),
        swap_event,
        fees_v1,
        referral_event,
    )?;

    Ok(())
}
