use anchor_lang::prelude::*;

/// Emitted when deposit and withdraw
#[event]
#[cfg_attr(feature = "client", derive(Debug))]
pub struct LpChangeEvent {
    pub pool_id: Pubkey,
    /// `PoolState::lp_supply` before this deposit or withdrawal.
    pub lp_amount_before: u64,
    /// pool vault sub trade fees
    pub token_0_vault_before: u64,
    /// pool vault sub trade fees
    pub token_1_vault_before: u64,
    /// GROSS pro-rata amount of token_0, excluding the Token-2022 transfer fee, on both
    /// paths: deposit, the amount that enters the vault (the user pays
    /// `token_0_amount + token_0_transfer_fee`); withdraw, the amount that leaves the vault
    /// (the user receives the NET `token_0_amount - token_0_transfer_fee`). May be 0 on a
    /// withdrawal whose share of token_0 rounds down to nothing (nothing is transferred).
    pub token_0_amount: u64,
    /// GROSS pro-rata amount of token_1; the same rules as `token_0_amount`.
    pub token_1_amount: u64,
    /// Token-2022 transfer fee of token_0 (0 for SPL Token): paid on top on a deposit,
    /// deducted from the user's receipt on a withdrawal.
    pub token_0_transfer_fee: u64,
    /// Token-2022 transfer fee of token_1; the same rules as `token_0_transfer_fee`.
    pub token_1_transfer_fee: u64,
    /// 0: deposit, 1: withdraw. Emitted only after the LP mint/burn and every transfer
    /// succeeded.
    pub change_type: u8,
}

/// Emitted when swap
#[event]
#[cfg_attr(feature = "client", derive(Debug))]
pub struct SwapEvent {
    pub pool_id: Pubkey,
    /// pool vault sub trade fees
    pub input_vault_before: u64,
    /// pool vault sub trade fees
    pub output_vault_before: u64,
    /// calculate result without transfer fee
    pub input_amount: u64,
    /// calculate result without transfer fee
    pub output_amount: u64,
    pub input_transfer_fee: u64,
    pub output_transfer_fee: u64,
    pub base_input: bool,
    pub input_mint: Pubkey,
    pub output_mint: Pubkey,
    pub trade_fee: u64,
    /// Amount of fee tokens going to creator
    pub creator_fee: u64,
    pub creator_fee_on_input: bool,
}

/// DEEP V1: emitted right after `SwapEvent` by every swap of a V1 pool (`fee_model == 1`)
/// (both, and a referred swap's `ReferralFee` after them, as the swap's last step, once every
/// check, transfer, referral payout and the oracle update succeeded),
/// with the exact fee parts of that swap. All three amounts are in `quote_mint` (the input
/// token of a buy, the output token of a sell). `SwapEvent` itself is unchanged; for a V1
/// swap its `trade_fee` is `lp_fee + protocol_fee`, its `creator_fee` is `reward_fee` and its
/// `creator_fee_on_input` is `is_buy`.
#[event]
#[cfg_attr(feature = "client", derive(Debug))]
pub struct SwapFeesV1 {
    pub pool_id: Pubkey,
    /// true: quote token in (the fee came off the input); false: quote token out (the fee
    /// came off the output, and `SwapEvent::output_amount` is already net of it).
    pub is_buy: bool,
    /// The token all three fee amounts are in.
    pub quote_mint: Pubkey,
    /// Stays in the pool as reserve (liquidity providers).
    pub lp_fee: u64,
    /// DEEP's part, GROSS: the whole protocol fee the trader paid, before the referral
    /// share. On a referred swap the pool accrues `protocol_fee - ReferralFee.amount`
    /// in `protocol_fees_token_<quote>` (it leaves through `collect_protocol_fee_to_vault` to
    /// the DEEP fee vault) and the referrer receives `ReferralFee.amount`; DEEP's net revenue
    /// is this value minus that amount. Without a referral the two are equal.
    pub protocol_fee: u64,
    /// The reward part, accrued in `creator_fees_token_<quote>` for `pool_creator`; 0 for a
    /// Standard pool.
    pub reward_fee: u64,
    /// 0 Standard, 1 Creator, 2 Holder.
    pub reward_model: u8,
}
