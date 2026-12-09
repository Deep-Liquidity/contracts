use anchor_lang::prelude::*;

pub const REFERRAL_VAULT_SEED: &str = "referral";
pub const REFERRAL_TOKEN_SEED: &str = "referral_token";
/// Hard ceiling of `AmmConfig::referral_share_bps`: 50% of DEEP's protocol fee. Mirrors
/// deep-curve `math::MAX_REFERRAL_SHARE_BPS`.
pub const MAX_REFERRAL_SHARE_BPS: u64 = 5_000;
/// The owner's referral share (2026-10-12): 20% of DEEP's protocol fee. A new V1 config starts
/// with it.
pub const DEFAULT_REFERRAL_SHARE_BPS: u64 = 2_000;

/// DEEP (docs/REFERRALS.md): one referrer's accrued share of DEEP's protocol fee in one quote
/// token. The tokens sit in `token_account` (a token account owned by this PDA, at the PDA
/// `[REFERRAL_TOKEN_SEED, referral_vault]`), and only the referrer can move them
/// (`claim_referral_vault`) or close both (`close_referral_vault`). Approved partners only (owner
/// decisions 2026-10-12 and 2026-10-16): it earns only while the referrer's deep-curve
/// `Referral` is approved, the one approval for both venues; revoking never touches what the
/// vault already holds.
#[account]
#[derive(Default, Debug)]
pub struct ReferralVault {
    pub referrer: Pubkey,
    pub mint: Pubkey,
    pub token_account: Pubkey,
    pub bump: u8,
    /// Unused since 2026-10-16 (was the vault's own approval flag; the approval now lives in
    /// the referrer's deep-curve `Referral`). Kept so the layout and `EARNED_OFFSET` stay put.
    pub reserved: bool,
    /// Credited by swaps since creation, base units (reporting only).
    pub earned_total: u64,
    /// Paid out by claims since creation, base units (reporting only).
    pub claimed_total: u64,
}

impl ReferralVault {
    pub const LEN: usize = 8 + 32 * 3 + 1 + 1 + 8 + 8;
    pub const EARNED_OFFSET: usize = 8 + 32 * 3 + 2;
}

/// The referrer's part of DEEP's protocol fee: `protocol_fee × share / 10_000`, rounded DOWN
/// (the rest stays DEEP's). Same as deep-curve `math::referral_split` (fixture-tested).
pub fn referral_amount(protocol_fee: u64, share_bps: u64) -> Option<u64> {
    if share_bps > MAX_REFERRAL_SHARE_BPS {
        return None;
    }
    let r = (protocol_fee as u128).checked_mul(share_bps as u128)? / 10_000u128;
    u64::try_from(r).ok()
}

#[event]
pub struct ReferralFee {
    pub pool_id: Pubkey,
    pub referrer: Pubkey,
    pub trader: Pubkey,
    pub quote_mint: Pubkey,
    pub is_buy: bool,
    /// DEEP's whole protocol fee of the swap, quote token: GROSS, before the referral share,
    /// the same value as the swap's `SwapFeesV1.protocol_fee`. The pool
    /// accrues `protocol_fee - amount` for DEEP.
    pub protocol_fee: u64,
    /// The referrer's part; `protocol_fee - amount` stays DEEP's.
    pub amount: u64,
}

#[event]
pub struct ReferralClaimed {
    pub referrer: Pubkey,
    pub mint: Pubkey,
    pub amount: u64,
}

#[cfg(test)]
mod referral_test {
    use super::*;

    /// Same rows as deep-curve's `math::referral_split` (fixtures/curve-vectors.json).
    #[test]
    fn referral_amount_matches_the_shared_fixtures() {
        let raw = include_str!("../../../../fixtures/curve-vectors.json");
        let v: serde_json::Value = serde_json::from_str(raw).unwrap();
        let rows = v["referral"].as_array().unwrap();
        assert!(rows.len() >= 40);
        for r in rows {
            let fee: u64 = r["protocolFee"].as_str().unwrap().parse().unwrap();
            let share = r["shareBps"].as_u64().unwrap();
            let got = referral_amount(fee, share);
            if r["ok"].as_bool().unwrap() {
                assert_eq!(got.unwrap().to_string(), r["referral"].as_str().unwrap(), "{r}");
            } else {
                assert!(got.is_none(), "{r}");
            }
        }
    }
}
