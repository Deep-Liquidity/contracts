//! Swap-side fixes for the preliminary review findings, checked against the library (no SBF
//! build needed). The LiteSVM tests (`tests/litesvm.rs`, `review_*`) run the same cases
//! through the compiled program.

use anchor_lang::prelude::Pubkey;
use deep_amm::curve::calculator::CurveCalculator;
use deep_amm::curve::fees::Fees;
use deep_amm::deep_keys::MAX_TOTAL_FEE_RATE;
use deep_amm::error::ErrorCode;
use deep_amm::instructions::check_total_fee_cap;
use deep_amm::states::PoolState;

fn is_err<T>(r: anchor_lang::Result<T>, e: ErrorCode) -> bool {
    match r {
        Err(anchor_lang::error::Error::AnchorError(a)) => a.error_code_number == 6000 + e as u32,
        _ => false,
    }
}

/// DTA-01: the cap check is a checked sum; nothing wraps under it.
#[test]
fn dta01_total_fee_cap_is_checked() {
    assert!(check_total_fee_cap(0, 0).is_ok());
    assert!(check_total_fee_cap(MAX_TOTAL_FEE_RATE, 0).is_ok());
    assert!(check_total_fee_cap(2_500, MAX_TOTAL_FEE_RATE - 2_500).is_ok());
    assert!(is_err(check_total_fee_cap(MAX_TOTAL_FEE_RATE, 1), ErrorCode::FeeRateAboveCap));
    // a pair whose u64 sum wraps to something small
    assert!(is_err(check_total_fee_cap(u64::MAX, 2), ErrorCode::FeeRateAboveCap));
    assert!(is_err(check_total_fee_cap(999_999, u64::MAX - 999_998), ErrorCode::FeeRateAboveCap));
}

/// DTA-02: the zero-fee split, as V1's `split_fee` does it.
#[test]
fn dta02_zero_rates_split_to_zero() {
    assert_eq!(Fees::split_creator_fee(0, 0, 0), Some(0));
    assert_eq!(Fees::split_creator_fee(0, 2_500, 0), Some(0));
    assert_eq!(Fees::split_creator_fee(100, 2_500, 2_500), Some(50));
    assert!(CurveCalculator::swap_base_input(10, 100, 100, 0, 0, 0, 0, true).is_some());
    assert!(CurveCalculator::swap_base_output(10, 100, 100, 0, 0, 0, 0, true).is_some());
}

/// DTA-04: an empty fee-excluded side is `EmptySupply` from the price and the swap
/// parameters, in both directions, instead of a division by zero.
#[test]
fn dta04_empty_side_is_an_error_not_a_panic() {
    let v0 = Pubkey::new_unique();
    let v1 = Pubkey::new_unique();
    let mut p = PoolState::default();
    p.token_0_vault = v0;
    p.token_1_vault = v1;
    assert!(p.token_price_x32(1_000, 1_000).is_ok());
    assert!(is_err(p.token_price_x32(0, 1_000), ErrorCode::EmptySupply));
    assert!(is_err(p.token_price_x32(1_000, 0), ErrorCode::EmptySupply));
    // a vault that holds only accrued fees
    p.protocol_fees_token_1 = 400;
    p.creator_fees_token_1 = 600;
    assert!(is_err(p.token_price_x32(1_000, 1_000), ErrorCode::EmptySupply));
    assert!(is_err(p.get_swap_params(v0, v1, 1_000, 1_000), ErrorCode::EmptySupply));
    assert!(is_err(p.get_swap_params(v1, v0, 1_000, 1_000), ErrorCode::EmptySupply));
    assert!(p.get_swap_params(v0, v1, 1_000, 1_001).is_ok());
}
