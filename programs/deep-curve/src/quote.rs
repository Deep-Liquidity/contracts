//! Multi-quote curves (docs/MULTI_QUOTE.md, sections 1-4).
//!
//! A curve is quoted either in native SOL (the original curves: `BondingCurve` v3, 196 bytes,
//! every SOL instruction unchanged) or in an approved SPL token (DEEP first, then USDC/USDT):
//! such a curve is created by `create_token_v2` with 236 bytes, the v3 struct followed by two
//! raw trailing fields (`quote_mint` at 196, `rent_quote_spent` at 228). The trailing fields are
//! NOT part of the Anchor struct on purpose: a v3 curve (196 bytes, every live mainnet curve)
//! still deserializes as `BondingCurve`, needs no migration, and reads as SOL.
//!
//! For a token-quoted curve the `*_sol_*` fields of `BondingCurve` hold quote base units and the
//! quote sits in `ATA(quote_mint, curve)` (the quote vault). Same math, same rounding, same fee
//! routing as SOL. Token-quoted curves use their own instructions (`*_v2`, `fund_graduation`):
//! the SOL instructions keep their account lists for integrators and refuse a token curve
//! (`require_sol_curve`). See docs/MULTI_QUOTE.md "Instruction shape" for why.
//!
//! Every approved quote has a `QuoteConfig` (`["quote_config", quote_mint]`, fixed layout
//! pinned by `quote_layout_tests`). Its first creation is a direct Config-admin instruction
//! (owner decision 2026-11-24: the mainnet admin is the Squads vault with its own time lock);
//! every later change goes through the Config timelock (queue / apply / cancel).

use crate::*;
use anchor_lang::InstructionData;
use anchor_spl::associated_token::get_associated_token_address_with_program_id;
use anchor_spl::token_2022::spl_token_2022::{
    self,
    extension::{
        permanent_delegate::PermanentDelegate, transfer_fee::TransferFeeConfig,
        transfer_hook::TransferHook, BaseStateWithExtensions, ExtensionType, StateWithExtensions,
    },
};
use anchor_spl::token_interface::{
    self, Mint as QuoteMint, TokenAccount as QuoteTokenAccount, TokenInterface,
};

pub const QUOTE_CONFIG_SEED: &[u8] = b"quote_config";
pub const PENDING_QUOTE_CONFIG_SEED: &[u8] = b"pending_quote_config";
/// Per-curve, system-owned, data-less PDA `["grad_rent", mint]`: holds the SOL that
/// `fund_graduation` bought for a token curve's graduation rent until `graduate_v2` spends it.
/// Per curve (not the shared `pool_creator`), so no other graduation can sweep it.
pub const GRAD_RENT_SEED: &[u8] = b"grad_rent";
/// Data-less PDA `["referral_quote", referrer]`: the authority of a referrer's quote-token
/// referral vaults (`ATA(quote, this)`). Derived from the referrer alone, so closing the
/// lamport `Referral` account never strands a token balance.
pub const REFERRAL_QUOTE_SEED: &[u8] = b"referral_quote";

pub const QUOTE_CONFIG_VERSION: u8 = 1;
/// `8 + QuoteConfig::INIT_SPACE` (pinned by `quote_layout_tests`).
pub const QUOTE_CONFIG_SIZE: usize = 182;
/// Upper bound of `QuoteConfig.max_rent_slippage_bps` (10%; security review L-1, was 50%).
pub const MAX_RENT_SLIPPAGE_BPS: u16 = 1_000;
/// `QuoteConfig.issuer_controlled_ok`: 0 = no issuer control accepted; 1 = a freeze authority
/// (and a DefaultAccountState extension) accepted: USDC / USDT, owner accepts the issuer risk;
/// 2 = additionally PermanentDelegate and Pausable (stock tokens; needs counsel's sign-off).
pub const ISSUER_CONTROL_NONE: u8 = 0;
pub const ISSUER_CONTROL_FREEZE: u8 = 1;
pub const ISSUER_CONTROL_FULL: u8 = 2;
/// Minimum window of the route pool's TWAP that `fund_graduation` accepts, seconds (review
/// N-1: 900, was 300, so a price held off-market for a few minutes moves the bound little).
pub const MIN_TWAP_WINDOW_SECONDS: u64 = 900;
/// The TWAP window starts at the OLDEST observation at least `MIN_TWAP_WINDOW_SECONDS` and at
/// most this old (security review L-1: an unbounded window let a stale average stand in for
/// today's price; review N-1: starting at the newest such observation collapsed the window to
/// the minimum on an active pool).
pub const MAX_TWAP_WINDOW_SECONDS: u64 = 3_600;
/// `fund_graduation` refuses a route pool whose last observation update is older than this
/// (`StaleRoutePool`). After such a quiet hour the pool needs TWO swaps at least
/// `MIN_TWAP_WINDOW_SECONDS` apart before `fund_graduation` works again: the first only
/// refreshes the ring (then `NoTwap`), the second gives a window. Anyone can send them, or top
/// up `["grad_rent", mint]` in SOL instead (the API crank's fallback).
pub const MAX_TWAP_STALENESS_SECONDS: u64 = 3_600;

/// BondingCurve v4 (token-quoted curves only): v3 + `quote_mint` + `rent_quote_spent`.
pub const BONDING_CURVE_V4_SIZE: usize = BONDING_CURVE_V3_SIZE + 32 + 8;
pub const CURVE_QUOTE_MINT_OFFSET: usize = BONDING_CURVE_V3_SIZE;
pub const CURVE_RENT_QUOTE_SPENT_OFFSET: usize = BONDING_CURVE_V3_SIZE + 32;

// deep-amm raw layouts read here (with the 8-byte discriminator; pinned by deep-amm's own
// layout tests and by `quote_layout_tests`).
const POOL_TOKEN_0_VAULT: usize = 72;
const POOL_TOKEN_1_VAULT: usize = 104;
const POOL_TOKEN_0_MINT: usize = 168;
const POOL_TOKEN_1_MINT: usize = 200;
const POOL_OBSERVATION_KEY: usize = 296;
const OBS_INITIALIZED: usize = 8;
const OBS_INDEX: usize = 9;
const OBS_START: usize = 43;
const OBS_ENTRY_LEN: usize = 40;
const OBS_NUM: usize = deep_amm::states::OBSERVATION_NUM;
const OBS_LAST_UPDATE: usize = OBS_START + OBS_ENTRY_LEN * OBS_NUM;

const WSOL: Pubkey = anchor_spl::token::spl_token::native_mint::ID;

// ───────────────────────────── state ─────────────────────────────

/// One approved quote asset. FIXED LAYOUT (other programs and the indexer read it by offset):
/// disc 0 | version 8 | bump 9 | quote_mint 10 | token_program 42 | decimals 74 |
/// launches_enabled 75 | initial_virtual_quote 76 | sol_route_pool 84 |
/// max_rent_slippage_bps 116 | issuer_controlled_ok 118 | reserved 119..182.
#[account]
#[derive(InitSpace)]
pub struct QuoteConfig {
    pub version: u8,
    pub bump: u8,
    pub quote_mint: Pubkey,
    /// The mint's owner at creation (SPL Token or Token-2022).
    pub token_program: Pubkey,
    /// Copied from the mint at creation, re-checked at every launch.
    pub decimals: u8,
    /// New launches only; existing curves always trade and graduate.
    pub launches_enabled: bool,
    /// Quote-side virtual reserve of a new curve, quote base units.
    pub initial_virtual_quote: u64,
    /// DeepSwap pool quote/WSOL used to buy a graduation's rent (`fund_graduation`).
    pub sol_route_pool: Pubkey,
    /// Bound of that swap vs the pool's TWAP, bps.
    pub max_rent_slippage_bps: u16,
    /// `ISSUER_CONTROL_*`.
    pub issuer_controlled_ok: u8,
    pub reserved: [u8; 63],
}

#[derive(AnchorSerialize, AnchorDeserialize, Clone, InitSpace, Debug, PartialEq, Eq)]
pub struct QuoteConfigParams {
    pub launches_enabled: bool,
    pub initial_virtual_quote: u64,
    pub sol_route_pool: Pubkey,
    pub max_rent_slippage_bps: u16,
    pub issuer_controlled_ok: u8,
}

/// The single queued change of one QuoteConfig (same timelock rules as `PendingConfig`).
#[account]
#[derive(InitSpace)]
pub struct PendingQuoteConfig {
    pub active: bool,
    pub eta: i64,
    pub queued_at: i64,
    pub quote_mint: Pubkey,
    pub params: QuoteConfigParams,
    pub bump: u8,
}

impl QuoteConfig {
    fn apply(&mut self, p: &QuoteConfigParams) {
        self.launches_enabled = p.launches_enabled;
        self.initial_virtual_quote = p.initial_virtual_quote;
        self.sol_route_pool = p.sol_route_pool;
        self.max_rent_slippage_bps = p.max_rent_slippage_bps;
        self.issuer_controlled_ok = p.issuer_controlled_ok;
    }
}

impl QuoteConfigParams {
    /// Every rule a QuoteConfig must satisfy; returns the mint's decimals.
    pub fn validate<'info>(
        &self,
        quote_mint: &AccountInfo<'info>,
        route_pool: &AccountInfo<'info>,
        cfg: &Config,
    ) -> Result<u8> {
        require!(
            self.max_rent_slippage_bps <= MAX_RENT_SLIPPAGE_BPS,
            DeepError::RentSlippageAboveCap
        );
        require!(
            self.issuer_controlled_ok <= ISSUER_CONTROL_FULL,
            DeepError::InvalidParams
        );
        require_keys_eq!(
            *route_pool.key,
            self.sol_route_pool,
            DeepError::InvalidRoutePool
        );
        check_route_pool(route_pool, quote_mint.key)?;
        // the quote side of a curve under the current Config can always graduate
        math::validate_graduation_params(
            self.initial_virtual_quote,
            cfg.initial_virtual_token,
            cfg.curve_supply,
            cfg.token_total_supply,
            cfg.migration_fee_bps,
        )
        .map_err(|_| DeepError::GraduationImpossible)?;
        check_quote_mint(quote_mint, self.issuer_controlled_ok)
    }
}

// ─────────────────────────── helpers ───────────────────────────

/// The quote asset of a curve account: the trailing v4 field, `Pubkey::default()` (SOL) for a
/// v1-v3 curve.
pub fn curve_quote_mint(curve: &AccountInfo) -> Result<Pubkey> {
    let d = curve.try_borrow_data()?;
    if d.len() < BONDING_CURVE_V4_SIZE {
        return Ok(Pubkey::default());
    }
    Ok(Pubkey::new_from_array(
        d[CURVE_QUOTE_MINT_OFFSET..CURVE_QUOTE_MINT_OFFSET + 32]
            .try_into()
            .unwrap(),
    ))
}

/// The SOL instructions call this first: a token-quoted curve is refused.
pub fn require_sol_curve(curve: &AccountInfo) -> Result<()> {
    require!(
        curve_quote_mint(curve)? == Pubkey::default(),
        DeepError::WrongQuote
    );
    Ok(())
}

/// The token instructions call this first: the curve is token-quoted in `quote_mint`.
fn require_token_curve(curve: &AccountInfo, quote_mint: &Pubkey) -> Result<()> {
    let q = curve_quote_mint(curve)?;
    require!(
        q != Pubkey::default() && q == *quote_mint,
        DeepError::WrongQuote
    );
    Ok(())
}

pub fn rent_quote_spent(curve: &AccountInfo) -> Result<u64> {
    Ok(rent_quote_spent_of(&curve.try_borrow_data()?))
}

/// `rent_quote_spent` of raw curve account data (0 for a v1-v3 curve).
pub fn rent_quote_spent_of(d: &[u8]) -> u64 {
    if d.len() < BONDING_CURVE_V4_SIZE {
        return 0;
    }
    let o = CURVE_RENT_QUOTE_SPENT_OFFSET;
    u64::from_le_bytes(d[o..o + 8].try_into().unwrap())
}

fn set_rent_quote_spent(curve: &AccountInfo, v: u64) -> Result<()> {
    let mut d = curve.try_borrow_mut_data()?;
    require!(d.len() >= BONDING_CURVE_V4_SIZE, DeepError::WrongQuote);
    let o = CURVE_RENT_QUOTE_SPENT_OFFSET;
    d[o..o + 8].copy_from_slice(&v.to_le_bytes());
    Ok(())
}

/// What a token curve's quote vault owes: the real reserves (minus what `fund_graduation`
/// already spent of the migration fee; 0 after graduation, when `real_sol_reserves` is 0) plus
/// every unclaimed counter.
fn quote_owed(curve: &Account<BondingCurve>) -> Result<u128> {
    let info = curve.to_account_info();
    let spent = if curve.graduated {
        0
    } else {
        rent_quote_spent(&info)?
    };
    let reserves = (curve.real_sol_reserves as u128)
        .checked_sub(spent as u128)
        .ok_or(DeepError::InsolventCurve)?;
    Ok(reserves
        + (curve.creator_fees_unclaimed as u128)
        + (curve.holder_fees_unclaimed as u128)
        + (curve.protocol_fees_unclaimed as u128))
}

/// Token-curve solvency: the curve keeps its rent in lamports, and its quote vault holds
/// `quote_owed`.
fn assert_quote_solvent(curve: &Account<BondingCurve>, quote_vault_amount: u64) -> Result<()> {
    let info = curve.to_account_info();
    let rent = Rent::get()?.minimum_balance(info.data_len());
    require!(info.lamports() >= rent, DeepError::InsolventCurve);
    require!(
        (quote_vault_amount as u128) >= quote_owed(curve)?,
        DeepError::InsolventCurve
    );
    Ok(())
}

/// The mint policy (docs/MULTI_QUOTE.md 1). Returns the decimals.
///
/// SPL Token, or Token-2022 without: a transfer fee (or an authority that could set one), an
/// active transfer hook (or an authority that could set one), NonTransferable, confidential
/// transfers. A freeze authority or DefaultAccountState needs `issuer_level >= 1`;
/// PermanentDelegate and Pausable need `issuer_level >= 2`. Native SOL (WSOL) is the default
/// quote and never gets a QuoteConfig.
pub fn check_quote_mint(mint: &AccountInfo, issuer_level: u8) -> Result<u8> {
    require!(*mint.key != WSOL, DeepError::QuoteMintNotAllowed);
    require!(
        *mint.owner == anchor_spl::token::ID || *mint.owner == spl_token_2022::ID,
        DeepError::QuoteMintNotAllowed
    );
    let data = mint.try_borrow_data()?;
    let st = StateWithExtensions::<spl_token_2022::state::Mint>::unpack(&data)
        .map_err(|_| DeepError::QuoteMintNotAllowed)?;
    require!(st.base.is_initialized, DeepError::QuoteMintNotAllowed);
    if st.base.freeze_authority.is_some() {
        require!(
            issuer_level >= ISSUER_CONTROL_FREEZE,
            DeepError::QuoteMintNotAllowed
        );
    }
    if *mint.owner == anchor_spl::token::ID {
        return Ok(st.base.decimals);
    }
    let exts = st
        .get_extension_types()
        .map_err(|_| DeepError::QuoteMintNotAllowed)?;
    for ext in exts {
        match ext {
            ExtensionType::TransferFeeConfig => {
                let c = st
                    .get_extension::<TransferFeeConfig>()
                    .map_err(|_| DeepError::QuoteMintNotAllowed)?;
                let authority: Option<Pubkey> = c.transfer_fee_config_authority.into();
                require!(
                    authority.is_none()
                        && u16::from(c.older_transfer_fee.transfer_fee_basis_points) == 0
                        && u16::from(c.newer_transfer_fee.transfer_fee_basis_points) == 0,
                    DeepError::QuoteMintNotAllowed
                );
            }
            ExtensionType::TransferHook => {
                let h = st
                    .get_extension::<TransferHook>()
                    .map_err(|_| DeepError::QuoteMintNotAllowed)?;
                let program: Option<Pubkey> = h.program_id.into();
                let authority: Option<Pubkey> = h.authority.into();
                require!(
                    program.is_none() && authority.is_none(),
                    DeepError::QuoteMintNotAllowed
                );
            }
            ExtensionType::NonTransferable
            | ExtensionType::ConfidentialTransferMint
            | ExtensionType::ConfidentialTransferFeeConfig
            | ExtensionType::ConfidentialMintBurn => {
                return err!(DeepError::QuoteMintNotAllowed);
            }
            ExtensionType::PermanentDelegate => {
                let d = st
                    .get_extension::<PermanentDelegate>()
                    .map_err(|_| DeepError::QuoteMintNotAllowed)?;
                let delegate: Option<Pubkey> = d.delegate.into();
                if delegate.is_some() {
                    require!(
                        issuer_level >= ISSUER_CONTROL_FULL,
                        DeepError::QuoteMintNotAllowed
                    );
                }
            }
            ExtensionType::Pausable => {
                require!(
                    issuer_level >= ISSUER_CONTROL_FULL,
                    DeepError::QuoteMintNotAllowed
                );
            }
            ExtensionType::DefaultAccountState => {
                require!(
                    issuer_level >= ISSUER_CONTROL_FREEZE,
                    DeepError::QuoteMintNotAllowed
                );
            }
            _ => {}
        }
    }
    Ok(st.base.decimals)
}

fn read_pubkey(d: &[u8], o: usize) -> Pubkey {
    Pubkey::new_from_array(d[o..o + 32].try_into().unwrap())
}

/// The route pool is a deep-amm pool of exactly {quote_mint, WSOL}.
fn check_route_pool(pool: &AccountInfo, quote_mint: &Pubkey) -> Result<()> {
    require_keys_eq!(*pool.owner, deep_amm::ID, DeepError::InvalidRoutePool);
    let d = pool.try_borrow_data()?;
    require!(
        d.len() >= deep_amm::states::PoolState::LEN
            && d[..8] == *deep_amm::states::PoolState::DISCRIMINATOR,
        DeepError::InvalidRoutePool
    );
    let (m0, m1) = (
        read_pubkey(&d, POOL_TOKEN_0_MINT),
        read_pubkey(&d, POOL_TOKEN_1_MINT),
    );
    require!(
        (m0 == *quote_mint && m1 == WSOL) || (m0 == WSOL && m1 == *quote_mint),
        DeepError::InvalidRoutePool
    );
    Ok(())
}

fn obs_at(d: &[u8], i: usize) -> (u64, u128, u128) {
    let o = OBS_START + i * OBS_ENTRY_LEN;
    (
        u64::from_le_bytes(d[o..o + 8].try_into().unwrap()),
        u128::from_le_bytes(d[o + 8..o + 24].try_into().unwrap()),
        u128::from_le_bytes(d[o + 24..o + 40].try_into().unwrap()),
    )
}

/// Time-weighted price of ONE WSOL base unit in quote base units, Q32.32, from the deep-amm
/// observation ring (security review L-1):
/// * the ring must be fresh: `now - last_update_timestamp <= MAX_TWAP_STALENESS_SECONDS`, else
///   `StaleRoutePool` (a swap on the pool refreshes it);
/// * the window ends at the last update (the current slot's cumulative) and starts at the
///   OLDEST finished observation that is between `MIN_TWAP_WINDOW_SECONDS` and
///   `MAX_TWAP_WINDOW_SECONDS` older than that update (so up to an hour on an active pool);
///   none in that range: `NoTwap` (the pool needs two swaps at least `MIN_TWAP_WINDOW_SECONDS`
///   apart within the hour).
///
/// deep-amm accumulates into the current slot for up to 15 s after its timestamp, so a start
/// slot's cumulative can include a little time after its own timestamp: that only makes the
/// measured average LOWER (the bound tighter), never looser.
pub fn twap_sol_price_x32(obs: &[u8], wsol_is_token_0: bool, now: i64) -> Result<u128> {
    require!(
        obs.len() >= OBS_LAST_UPDATE + 8
            && obs[..8] == *deep_amm::states::ObservationState::DISCRIMINATOR
            && obs[OBS_INITIALIZED] == 1,
        DeepError::NoTwap
    );
    let idx = u16::from_le_bytes([obs[OBS_INDEX], obs[OBS_INDEX + 1]]) as usize;
    require!(idx < OBS_NUM, DeepError::NoTwap);
    let (_, n0, n1) = obs_at(obs, idx);
    let last = u64::from_le_bytes(obs[OBS_LAST_UPDATE..OBS_LAST_UPDATE + 8].try_into().unwrap());
    let now = u64::try_from(now).map_err(|_| error!(DeepError::StaleRoutePool))?;
    require!(
        last <= now && now - last <= MAX_TWAP_STALENESS_SECONDS,
        DeepError::StaleRoutePool
    );
    // the oldest finished slot (never the current one: its cumulative moves in place) whose
    // age at the last update is within [MIN, MAX]
    let mut start: Option<(u64, u128, u128)> = None;
    for i in 0..OBS_NUM {
        if i == idx {
            continue;
        }
        let (t, c0, c1) = obs_at(obs, i);
        if t == 0 || t > last {
            continue;
        }
        let age = last - t;
        if !(MIN_TWAP_WINDOW_SECONDS..=MAX_TWAP_WINDOW_SECONDS).contains(&age) {
            continue;
        }
        if start.is_none_or(|(best, _, _)| t < best) {
            start = Some((t, c0, c1));
        }
    }
    let (t_old, o0, o1) = start.ok_or(DeepError::NoTwap)?;
    let window = last - t_old;
    // token_0_price_x32 = price of token 0 in token 1 (deep-amm `token_price_x32`)
    let diff = if wsol_is_token_0 {
        n0.wrapping_sub(o0)
    } else {
        n1.wrapping_sub(o1)
    };
    let price = diff / window as u128;
    require!(price > 0, DeepError::NoTwap);
    Ok(price)
}

/// Most quote base units `fund_graduation` may pay for `sol_out` lamports:
/// `ceil(ceil(sol_out * twap) * (10_000 + slippage) / 10_000)`.
pub fn max_rent_quote_in(sol_out: u64, twap_x32: u128, slippage_bps: u16) -> Result<u64> {
    let at_twap = math::ceil_div(
        (sol_out as u128)
            .checked_mul(twap_x32)
            .ok_or(DeepError::Overflow)?,
        1u128 << 32,
    )
    .map_err(DeepError::from)?;
    let bounded = math::ceil_div(
        at_twap
            .checked_mul(10_000 + slippage_bps as u128)
            .ok_or(DeepError::Overflow)?,
        10_000,
    )
    .map_err(DeepError::from)?;
    u64::try_from(bounded).map_err(|_| error!(DeepError::Overflow))
}

/// Length of a token account of `mint` as deep-amm (`create_token_account`) and the ATA
/// program (`ata = true`: plus ImmutableOwner on Token-2022) create it.
fn token_account_len(mint: &AccountInfo, ata: bool) -> Result<usize> {
    if *mint.owner != spl_token_2022::ID {
        return Ok(TokenAccount::LEN);
    }
    let data = mint.try_borrow_data()?;
    let st = StateWithExtensions::<spl_token_2022::state::Mint>::unpack(&data)
        .map_err(|_| DeepError::QuoteMintNotAllowed)?;
    let mut exts = ExtensionType::get_required_init_account_extensions(
        &st.get_extension_types()
            .map_err(|_| DeepError::QuoteMintNotAllowed)?,
    );
    if ata && !exts.contains(&ExtensionType::ImmutableOwner) {
        exts.push(ExtensionType::ImmutableOwner);
    }
    ExtensionType::try_calculate_account_len::<spl_token_2022::state::Account>(&exts)
        .map_err(|_| error!(DeepError::QuoteMintNotAllowed))
}

/// Lamports a token curve's graduation spends on rent, computed from the account sizes: the
/// pool state, its observation account, the LP mint, the two pool vaults, and the pool
/// creator's LP, token and quote accounts (those three are closed again in `graduate_v2`, so
/// their rent ends in the fee vault). deep-amm waives the create-pool fee for a graduation of
/// a pair without WSOL (Phase 2, feat/mq2-amm-rewards), so it is not included.
pub fn graduation_rent_lamports(quote_mint: &AccountInfo) -> Result<u64> {
    let rent = Rent::get()?;
    let sizes = [
        deep_amm::states::PoolState::LEN,
        deep_amm::states::ObservationState::LEN,
        Mint::LEN,
        TokenAccount::LEN,                     // pool vault of the launched token
        token_account_len(quote_mint, false)?, // pool vault of the quote
        TokenAccount::LEN,                     // pool creator's LP ATA
        TokenAccount::LEN,                     // pool creator's token ATA
        token_account_len(quote_mint, true)?,  // pool creator's quote ATA
    ];
    sizes.iter().try_fold(0u64, |acc, &len| {
        acc.checked_add(rent.minimum_balance(len))
            .ok_or_else(|| error!(DeepError::Overflow))
    })
}

#[allow(clippy::too_many_arguments)]
fn quote_transfer<'info>(
    token_program: &AccountInfo<'info>,
    from: &AccountInfo<'info>,
    mint: &AccountInfo<'info>,
    to: &AccountInfo<'info>,
    authority: &AccountInfo<'info>,
    signer: &[&[&[u8]]],
    amount: u64,
    decimals: u8,
) -> Result<()> {
    token_interface::transfer_checked(
        CpiContext::new_with_signer(
            token_program.key(),
            token_interface::TransferChecked {
                from: from.clone(),
                mint: mint.clone(),
                to: to.clone(),
                authority: authority.clone(),
            },
            signer,
        ),
        amount,
        decimals,
    )
}

fn token_amount(account: &AccountInfo) -> Result<u64> {
    let d = account.try_borrow_data()?;
    require!(d.len() >= 72, DeepError::InvalidParams);
    Ok(u64::from_le_bytes(d[64..72].try_into().unwrap()))
}

pub fn referral_quote_authority(referrer: &Pubkey) -> (Pubkey, u8) {
    Pubkey::find_program_address(&[REFERRAL_QUOTE_SEED, referrer.as_ref()], &crate::ID)
}

pub fn grad_rent_address(mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[GRAD_RENT_SEED, mint.as_ref()], &crate::ID).0
}

pub fn distributor_address(mint: &Pubkey, quote_mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[b"distributor", mint.as_ref(), quote_mint.as_ref()],
        &DEEP_REWARDS_PROGRAM_ID,
    )
    .0
}

/// The (mint, quote) deep-rewards distributor exists (owned by deep-rewards, has data).
fn distributor_exists(d: &AccountInfo, mint: &Pubkey, quote_mint: &Pubkey) -> bool {
    *d.key == distributor_address(mint, quote_mint)
        && *d.owner == DEEP_REWARDS_PROGRAM_ID
        && !d.data_is_empty()
}

/// Token-curve referral: `remaining[0]` an approved `Referral` (as on SOL curves),
/// `remaining[1]` the referrer's quote vault `ATA(quote, ["referral_quote", referrer])`, an
/// initialized, not frozen token account of the quote. Anything else: no referral, the whole
/// fee stays DEEP's and the trade goes on.
#[allow(clippy::too_many_arguments)]
fn pay_referral_quote<'info>(
    a: &TradeV2<'info>,
    remaining: &[AccountInfo<'info>],
    curve_seeds: &[&[u8]],
    protocol_fee: u64,
    is_buy: bool,
) -> Result<u64> {
    let share_bps = a.config.referral_share_bps;
    if share_bps == 0 || protocol_fee == 0 {
        return Ok(0);
    }
    let Some((_, referrer)) = referral::usable_referral(remaining) else {
        return Ok(0);
    };
    if referrer == a.user.key() {
        return Ok(0);
    }
    let Some(dest) = remaining.get(1) else {
        return Ok(0);
    };
    let quote_mint = a.quote_mint.key();
    let tp = a.quote_token_program.key();
    let expected = get_associated_token_address_with_program_id(
        &referral_quote_authority(&referrer).0,
        &quote_mint,
        &tp,
    );
    if *dest.key != expected || !dest.is_writable || *dest.owner != tp {
        return Ok(0);
    }
    {
        let d = dest.try_borrow_data()?;
        match StateWithExtensions::<spl_token_2022::state::Account>::unpack(&d) {
            Ok(acc)
                if acc.base.mint == quote_mint
                    && acc.base.state == spl_token_2022::state::AccountState::Initialized => {}
            _ => return Ok(0),
        }
    }
    let split = math::referral_split(protocol_fee, share_bps).map_err(DeepError::from)?;
    if split.referral == 0 {
        return Ok(0);
    }
    quote_transfer(
        &a.quote_token_program.to_account_info(),
        &a.quote_vault.to_account_info(),
        &a.quote_mint.to_account_info(),
        dest,
        &a.curve.to_account_info(),
        &[curve_seeds],
        split.referral,
        a.quote_mint.decimals,
    )?;
    let event = ReferralFee {
        referrer,
        mint: a.mint.key(),
        trader: a.user.key(),
        is_buy,
        protocol_fee,
        amount: split.referral,
        quote_mint,
    };
    emit!(event);
    crate::emit_event_cpi(&event, &a.event_authority.to_account_info())?;
    Ok(split.referral)
}

// ───────────────────────── QuoteConfig admin ─────────────────────────

pub fn create_quote_config_handler(
    ctx: Context<CreateQuoteConfig>,
    params: QuoteConfigParams,
) -> Result<()> {
    let decimals = params.validate(
        &ctx.accounts.quote_mint.to_account_info(),
        &ctx.accounts.sol_route_pool.to_account_info(),
        &ctx.accounts.config,
    )?;
    let q = &mut ctx.accounts.quote_config;
    q.version = QUOTE_CONFIG_VERSION;
    q.bump = ctx.bumps.quote_config;
    q.quote_mint = ctx.accounts.quote_mint.key();
    q.token_program = *ctx.accounts.quote_mint.to_account_info().owner;
    q.decimals = decimals;
    q.reserved = [0; 63];
    q.apply(&params);
    crate::emit_both!(
        ctx,
        QuoteConfigUpdated {
            quote_mint: q.quote_mint,
            params,
        }
    );
    Ok(())
}

pub fn queue_quote_config_update_handler(
    ctx: Context<QueueQuoteConfigUpdate>,
    params: QuoteConfigParams,
) -> Result<()> {
    params.validate(
        &ctx.accounts.quote_mint.to_account_info(),
        &ctx.accounts.sol_route_pool.to_account_info(),
        &ctx.accounts.config,
    )?;
    let pending = &mut ctx.accounts.pending;
    require!(!pending.active, DeepError::ConfigUpdatePending);
    let now = Clock::get()?.unix_timestamp;
    let eta = now
        .checked_add(ctx.accounts.config.timelock_seconds as i64)
        .ok_or(DeepError::Overflow)?;
    pending.active = true;
    pending.eta = eta;
    pending.queued_at = now;
    pending.quote_mint = ctx.accounts.quote_mint.key();
    pending.params = params.clone();
    pending.bump = ctx.bumps.pending;
    crate::emit_both!(
        ctx,
        QuoteConfigUpdateQueued {
            quote_mint: pending.quote_mint,
            eta,
            queued_at: now,
            params,
        }
    );
    Ok(())
}

pub fn apply_quote_config_update_handler(ctx: Context<ApplyQuoteConfigUpdate>) -> Result<()> {
    let pending = &mut ctx.accounts.pending;
    require!(pending.active, DeepError::NoPendingConfigUpdate);
    let now = Clock::get()?.unix_timestamp;
    require!(now >= pending.eta, DeepError::TimelockNotElapsed);
    require!(
        now <= pending.eta.saturating_add(CONFIG_UPDATE_GRACE_SECONDS),
        DeepError::ConfigUpdateExpired
    );
    let params = pending.params.clone();
    let decimals = params.validate(
        &ctx.accounts.quote_mint.to_account_info(),
        &ctx.accounts.sol_route_pool.to_account_info(),
        &ctx.accounts.config,
    )?;
    let q = &mut ctx.accounts.quote_config;
    require!(
        decimals == q.decimals
            && *ctx.accounts.quote_mint.to_account_info().owner == q.token_program,
        DeepError::QuoteMintChanged
    );
    pending.active = false;
    q.apply(&params);
    crate::emit_both!(
        ctx,
        QuoteConfigUpdated {
            quote_mint: q.quote_mint,
            params,
        }
    );
    Ok(())
}

pub fn cancel_quote_config_update_handler(ctx: Context<CancelQuoteConfigUpdate>) -> Result<()> {
    let pending = &mut ctx.accounts.pending;
    require!(pending.active, DeepError::NoPendingConfigUpdate);
    pending.active = false;
    crate::emit_both!(
        ctx,
        QuoteConfigUpdateCancelled {
            quote_mint: pending.quote_mint,
            eta: pending.eta,
        }
    );
    Ok(())
}

// ───────────────────────────── launch ─────────────────────────────

pub fn create_token_v2_handler(
    ctx: Context<CreateTokenV2>,
    name: String,
    symbol: String,
    uri: String,
    reward_model: u8,
    reward_bps: u16,
    max_launch_fee_lamports: u64,
) -> Result<()> {
    let cfg = &ctx.accounts.config;
    let qc = &ctx.accounts.quote_config;
    require!(!cfg.paused, DeepError::Paused);
    require!(qc.launches_enabled, DeepError::QuoteLaunchesDisabled);
    // re-checked on use: same decimals, and the mint still passes the policy
    let decimals = check_quote_mint(
        &ctx.accounts.quote_mint.to_account_info(),
        qc.issuer_controlled_ok,
    )?;
    require!(decimals == qc.decimals, DeepError::QuoteMintChanged);
    math::validate_graduation_params(
        qc.initial_virtual_quote,
        cfg.initial_virtual_token,
        cfg.curve_supply,
        cfg.token_total_supply,
        cfg.migration_fee_bps,
    )
    .map_err(|_| DeepError::GraduationImpossible)?;
    require!(
        reward_model <= math::REWARD_MODEL_HOLDER,
        DeepError::InvalidRewardModel
    );
    require!(
        math::validate_launch_reward(reward_model, reward_bps).is_ok(),
        DeepError::InvalidRewardRate
    );
    require!(
        reward_bps <= cfg.max_reward_bps,
        DeepError::RewardRateAboveMax
    );
    math::validate_fees_v1(&FeesV1 {
        buy_protocol_fee_bps: cfg.protocol_fee_bps,
        sell_protocol_fee_bps: cfg.sell_protocol_fee_bps,
        reward_bps,
        reward_model,
    })
    .map_err(DeepError::from)?;
    require!(
        name.len() <= MAX_NAME_LEN && !name.is_empty(),
        DeepError::InvalidMetadata
    );
    require!(
        symbol.len() <= MAX_SYMBOL_LEN && !symbol.is_empty(),
        DeepError::InvalidMetadata
    );
    require!(uri.len() <= MAX_URI_LEN, DeepError::InvalidMetadata);

    // Launch fee: USD via Pyth SOL/USD, paid in SOL straight to the fee vault (it never
    // touches the token curve's counters, which are in quote units).
    let now = Clock::get()?.unix_timestamp;
    let mint_key = ctx.accounts.mint.key();
    let quote_mint = ctx.accounts.quote_mint.key();
    if cfg.launch_fee_usd_cents > 0 {
        let info = &ctx.accounts.price_update;
        require_keys_eq!(
            *info.owner,
            pyth::RECEIVER_PROGRAM_ID,
            DeepError::PriceFeedInvalid
        );
        let p = pyth::decode_price_update(&info.try_borrow_data()?).map_err(DeepError::from)?;
        pyth::validate(&p, now).map_err(DeepError::from)?;
        #[cfg(feature = "devnet")]
        msg!(pyth::DEVNET_BUILD_MARKER);
        let launch_fee = pyth::launch_fee_lamports(cfg.launch_fee_usd_cents, p.price, p.exponent)
            .map_err(DeepError::from)?;
        require!(
            launch_fee <= max_launch_fee_lamports,
            DeepError::LaunchFeeAboveMax
        );
        if launch_fee > 0 {
            system_program::transfer(
                CpiContext::new(
                    ctx.accounts.system_program.key(),
                    system_program::Transfer {
                        from: ctx.accounts.creator.to_account_info(),
                        to: ctx.accounts.fee_vault.to_account_info(),
                    },
                ),
                launch_fee,
            )?;
        }
        crate::emit_both!(
            ctx,
            LaunchFeeCharged {
                mint: mint_key,
                creator: ctx.accounts.creator.key(),
                usd_cents: cfg.launch_fee_usd_cents,
                lamports: launch_fee,
                price: p.price,
                exponent: p.exponent,
                publish_time: p.publish_time,
            }
        );
    }

    let cfg = &ctx.accounts.config;
    let initial_virtual_quote = ctx.accounts.quote_config.initial_virtual_quote;
    let curve = &mut ctx.accounts.curve;
    curve.mint = mint_key;
    curve.creator = ctx.accounts.creator.key();
    curve.virtual_sol_reserves = initial_virtual_quote;
    curve.virtual_token_reserves = cfg.initial_virtual_token;
    curve.real_sol_reserves = 0;
    curve.real_token_reserves = cfg.curve_supply;
    curve.curve_supply = cfg.curve_supply;
    curve.token_total_supply = cfg.token_total_supply;
    curve.protocol_fee_bps = cfg.protocol_fee_bps;
    curve.sell_protocol_fee_bps = cfg.sell_protocol_fee_bps;
    curve.creator_fee_bps = reward_bps;
    curve.reward_model = reward_model;
    curve.holder_fees_unclaimed = 0;
    curve.migration_fee_bps = cfg.migration_fee_bps;
    curve.creator_fees_unclaimed = 0;
    curve.complete = false;
    curve.graduated = false;
    curve.created_at = now;
    curve.bump = ctx.bumps.curve;
    curve.pool = Pubkey::default();
    curve.protocol_fees_unclaimed = 0;
    {
        // the v4 trailing fields (outside the Anchor struct; see the module doc)
        let info = curve.to_account_info();
        let mut d = info.try_borrow_mut_data()?;
        require!(d.len() == BONDING_CURVE_V4_SIZE, DeepError::InvalidParams);
        d[CURVE_QUOTE_MINT_OFFSET..CURVE_QUOTE_MINT_OFFSET + 32]
            .copy_from_slice(quote_mint.as_ref());
        d[CURVE_RENT_QUOTE_SPENT_OFFSET..CURVE_RENT_QUOTE_SPENT_OFFSET + 8].fill(0);
    }

    let bump = [curve.bump];
    let seeds: &[&[u8]] = &[CURVE_SEED, mint_key.as_ref(), &bump];
    let signer = &[seeds];
    token::mint_to(
        CpiContext::new_with_signer(
            ctx.accounts.token_program.key(),
            MintTo {
                mint: ctx.accounts.mint.to_account_info(),
                to: ctx.accounts.vault.to_account_info(),
                authority: ctx.accounts.curve.to_account_info(),
            },
            signer,
        ),
        cfg.token_total_supply,
    )?;
    create_metadata_accounts_v3(
        CpiContext::new_with_signer(
            ctx.accounts.token_metadata_program.key(),
            CreateMetadataAccountsV3 {
                metadata: ctx.accounts.metadata.to_account_info(),
                mint: ctx.accounts.mint.to_account_info(),
                mint_authority: ctx.accounts.curve.to_account_info(),
                payer: ctx.accounts.creator.to_account_info(),
                update_authority: ctx.accounts.curve.to_account_info(),
                system_program: ctx.accounts.system_program.to_account_info(),
                rent: ctx.accounts.rent.to_account_info(),
            },
            signer,
        ),
        DataV2 {
            name: name.clone(),
            symbol: symbol.clone(),
            uri: uri.clone(),
            seller_fee_basis_points: 0,
            creators: None,
            collection: None,
            uses: None,
        },
        false,
        true,
        None,
    )?;
    token::set_authority(
        CpiContext::new_with_signer(
            ctx.accounts.token_program.key(),
            SetAuthority {
                current_authority: ctx.accounts.curve.to_account_info(),
                account_or_mint: ctx.accounts.mint.to_account_info(),
            },
            signer,
        ),
        anchor_spl::token::spl_token::instruction::AuthorityType::MintTokens,
        None,
    )?;

    crate::emit_both!(
        ctx,
        TokenCreated {
            mint: mint_key,
            creator: ctx.accounts.creator.key(),
            name,
            symbol,
            uri,
            curve_supply: cfg.curve_supply,
            token_total_supply: cfg.token_total_supply,
            reward_model,
            reward_bps,
            quote_mint,
        }
    );
    Ok(())
}

// ───────────────────────────── trades ─────────────────────────────

pub fn buy_v2_handler<'info>(
    ctx: Context<'info, TradeV2<'info>>,
    quote_in: u64,
    min_tokens_out: u64,
    deadline: i64,
) -> Result<()> {
    require!(!ctx.accounts.config.paused, DeepError::Paused);
    check_deadline(deadline)?;
    let quote_mint = ctx.accounts.quote_mint.key();
    require_token_curve(&ctx.accounts.curve.to_account_info(), &quote_mint)?;

    let curve = &ctx.accounts.curve;
    let q = math::quote_buy(&curve.to_math(), quote_in, &curve.fees(true), min_tokens_out)
        .map_err(DeepError::from)?;
    let a = &ctx.accounts;
    let decimals = a.quote_mint.decimals;
    // user → quote vault: net + reward fee + protocol fee (as on SOL curves)
    quote_transfer(
        &a.quote_token_program.to_account_info(),
        &a.user_quote.to_account_info(),
        &a.quote_mint.to_account_info(),
        &a.quote_vault.to_account_info(),
        &a.user.to_account_info(),
        &[],
        q.sol_to_curve
            .checked_add(q.fees.creator)
            .and_then(|v| v.checked_add(q.fees.protocol))
            .ok_or(DeepError::Overflow)?,
        decimals,
    )?;
    let mint_key = a.mint.key();
    let bump = [a.curve.bump];
    let seeds: &[&[u8]] = &[CURVE_SEED, mint_key.as_ref(), &bump];
    token::transfer(
        CpiContext::new_with_signer(
            a.token_program.key(),
            Transfer {
                from: a.vault.to_account_info(),
                to: a.user_token.to_account_info(),
                authority: a.curve.to_account_info(),
            },
            &[seeds],
        ),
        q.tokens_out,
    )?;
    let referral_paid =
        pay_referral_quote(a, ctx.remaining_accounts, seeds, q.fees.protocol, true)?;

    let curve = &mut ctx.accounts.curve;
    curve.set_from_math(&q.next);
    let routed = curve.accrue_fees(&q.fees)?;
    curve.protocol_fees_unclaimed = curve
        .protocol_fees_unclaimed
        .checked_sub(referral_paid)
        .ok_or(DeepError::Overflow)?;
    ctx.accounts.quote_vault.reload()?;
    assert_quote_solvent(&ctx.accounts.curve, ctx.accounts.quote_vault.amount)?;

    let curve = &ctx.accounts.curve;
    crate::emit_both!(
        ctx,
        TradeEvent {
            mint: mint_key,
            trader: ctx.accounts.user.key(),
            is_buy: true,
            sol_amount: q.sol_in,
            token_amount: q.tokens_out,
            protocol_fee: routed.protocol,
            creator_fee: routed.creator,
            virtual_sol_reserves: curve.virtual_sol_reserves,
            virtual_token_reserves: curve.virtual_token_reserves,
            real_sol_reserves: curve.real_sol_reserves,
            real_token_reserves: curve.real_token_reserves,
            timestamp: Clock::get()?.unix_timestamp,
            reward_model: curve.reward_model,
            holder_fee: routed.holder,
            quote_mint,
        }
    );
    if curve.complete {
        crate::emit_both!(
            ctx,
            CurveCompleted {
                mint: mint_key,
                real_sol_reserves: curve.real_sol_reserves,
                quote_mint,
            }
        );
    }
    Ok(())
}

pub fn sell_v2_handler<'info>(
    ctx: Context<'info, TradeV2<'info>>,
    tokens_in: u64,
    min_quote_out: u64,
    deadline: i64,
) -> Result<()> {
    require!(!ctx.accounts.config.paused, DeepError::Paused);
    check_deadline(deadline)?;
    let quote_mint = ctx.accounts.quote_mint.key();
    require_token_curve(&ctx.accounts.curve.to_account_info(), &quote_mint)?;

    let curve = &ctx.accounts.curve;
    let q = math::quote_sell(&curve.to_math(), tokens_in, &curve.fees(false), min_quote_out)
        .map_err(DeepError::from)?;
    let a = &ctx.accounts;
    token::transfer(
        CpiContext::new(
            a.token_program.key(),
            Transfer {
                from: a.user_token.to_account_info(),
                to: a.vault.to_account_info(),
                authority: a.user.to_account_info(),
            },
        ),
        tokens_in,
    )?;
    let mint_key = a.mint.key();
    let bump = [a.curve.bump];
    let seeds: &[&[u8]] = &[CURVE_SEED, mint_key.as_ref(), &bump];
    // quote vault → user: sol_out; both fee parts stay in the vault
    quote_transfer(
        &a.quote_token_program.to_account_info(),
        &a.quote_vault.to_account_info(),
        &a.quote_mint.to_account_info(),
        &a.user_quote.to_account_info(),
        &a.curve.to_account_info(),
        &[seeds],
        q.sol_out,
        a.quote_mint.decimals,
    )?;
    let referral_paid =
        pay_referral_quote(a, ctx.remaining_accounts, seeds, q.fees.protocol, false)?;

    let curve = &mut ctx.accounts.curve;
    curve.set_from_math(&q.next);
    let routed = curve.accrue_fees(&q.fees)?;
    curve.protocol_fees_unclaimed = curve
        .protocol_fees_unclaimed
        .checked_sub(referral_paid)
        .ok_or(DeepError::Overflow)?;
    ctx.accounts.quote_vault.reload()?;
    assert_quote_solvent(&ctx.accounts.curve, ctx.accounts.quote_vault.amount)?;

    let curve = &ctx.accounts.curve;
    crate::emit_both!(
        ctx,
        TradeEvent {
            mint: mint_key,
            trader: ctx.accounts.user.key(),
            is_buy: false,
            sol_amount: q.sol_out,
            token_amount: tokens_in,
            protocol_fee: routed.protocol,
            creator_fee: routed.creator,
            virtual_sol_reserves: curve.virtual_sol_reserves,
            virtual_token_reserves: curve.virtual_token_reserves,
            real_sol_reserves: curve.real_sol_reserves,
            real_token_reserves: curve.real_token_reserves,
            timestamp: Clock::get()?.unix_timestamp,
            reward_model: curve.reward_model,
            holder_fee: routed.holder,
            quote_mint,
        }
    );
    Ok(())
}

// ───────────────────────── claims and sweeps ─────────────────────────

pub fn claim_creator_fees_v2_handler(ctx: Context<ClaimCreatorFeesV2>) -> Result<()> {
    let quote_mint = ctx.accounts.quote_mint.key();
    require_token_curve(&ctx.accounts.curve.to_account_info(), &quote_mint)?;
    let amount = ctx.accounts.curve.creator_fees_unclaimed;
    require!(amount > 0, DeepError::ZeroAmount);
    ctx.accounts.curve.creator_fees_unclaimed = 0;
    let a = &ctx.accounts;
    let mint = a.curve.mint;
    let bump = [a.curve.bump];
    let seeds: &[&[u8]] = &[CURVE_SEED, mint.as_ref(), &bump];
    quote_transfer(
        &a.quote_token_program.to_account_info(),
        &a.quote_vault.to_account_info(),
        &a.quote_mint.to_account_info(),
        &a.creator_quote.to_account_info(),
        &a.curve.to_account_info(),
        &[seeds],
        amount,
        a.quote_mint.decimals,
    )?;
    ctx.accounts.quote_vault.reload()?;
    assert_quote_solvent(&ctx.accounts.curve, ctx.accounts.quote_vault.amount)?;
    crate::emit_both!(
        ctx,
        CreatorFeesClaimed {
            mint,
            creator: ctx.accounts.creator.key(),
            amount,
            quote_mint,
        }
    );
    Ok(())
}

pub fn sweep_protocol_fees_v2_handler(ctx: Context<SweepProtocolFeesV2>) -> Result<()> {
    let quote_mint = ctx.accounts.quote_mint.key();
    require_token_curve(&ctx.accounts.curve.to_account_info(), &quote_mint)?;
    let amount = ctx.accounts.curve.protocol_fees_unclaimed;
    require!(amount > 0, DeepError::ZeroAmount);
    ctx.accounts.curve.protocol_fees_unclaimed = 0;
    let a = &ctx.accounts;
    let mint = a.curve.mint;
    let bump = [a.curve.bump];
    let seeds: &[&[u8]] = &[CURVE_SEED, mint.as_ref(), &bump];
    quote_transfer(
        &a.quote_token_program.to_account_info(),
        &a.quote_vault.to_account_info(),
        &a.quote_mint.to_account_info(),
        &a.fee_vault_quote.to_account_info(),
        &a.curve.to_account_info(),
        &[seeds],
        amount,
        a.quote_mint.decimals,
    )?;
    ctx.accounts.quote_vault.reload()?;
    assert_quote_solvent(&ctx.accounts.curve, ctx.accounts.quote_vault.amount)?;
    crate::emit_both!(
        ctx,
        ProtocolFeesSwept {
            mint,
            amount,
            quote_mint,
        }
    );
    Ok(())
}

pub fn sweep_holder_fees_v2_handler(ctx: Context<SweepHolderFeesV2>) -> Result<()> {
    let quote_mint = ctx.accounts.quote_mint.key();
    require_token_curve(&ctx.accounts.curve.to_account_info(), &quote_mint)?;
    require!(
        ctx.accounts.curve.reward_model == math::REWARD_MODEL_HOLDER,
        DeepError::InvalidRewardModel
    );
    let amount = ctx.accounts.curve.holder_fees_unclaimed;
    require!(amount > 0, DeepError::ZeroAmount);
    // Only once the (mint, quote) distributor exists: before that, deep-rewards would treat
    // this quote in the holder vault as stray (`recover_stray`).
    require!(
        distributor_exists(
            &ctx.accounts.distributor.to_account_info(),
            &ctx.accounts.curve.mint,
            &quote_mint
        ),
        DeepError::DistributorMissing
    );
    ctx.accounts.curve.holder_fees_unclaimed = 0;
    let a = &ctx.accounts;
    let mint = a.curve.mint;
    let bump = [a.curve.bump];
    let seeds: &[&[u8]] = &[CURVE_SEED, mint.as_ref(), &bump];
    quote_transfer(
        &a.quote_token_program.to_account_info(),
        &a.quote_vault.to_account_info(),
        &a.quote_mint.to_account_info(),
        &a.holder_vault_quote.to_account_info(),
        &a.curve.to_account_info(),
        &[seeds],
        amount,
        a.quote_mint.decimals,
    )?;
    ctx.accounts.quote_vault.reload()?;
    assert_quote_solvent(&ctx.accounts.curve, ctx.accounts.quote_vault.amount)?;
    crate::emit_both!(
        ctx,
        HolderFeesSwept {
            mint,
            holder_vault: ctx.accounts.holder_vault.key(),
            amount,
            quote_mint,
        }
    );
    Ok(())
}

/// PERMISSIONLESS `sweep_quote_excess` (security review L-4): quote in a token curve's quote
/// vault above `quote_owed` (a direct transfer to the vault, by mistake or as a donation) is
/// owed to nobody, so it is DEEP revenue: moved to `ATA(quote, fee vault)`, where it is split
/// 90/10 by `distribute_token`. Callable at any time, before and after graduation (after it the
/// owed part is only the unclaimed counters). Leaves the vault exactly solvent.
pub fn sweep_quote_excess_handler(ctx: Context<SweepQuoteExcess>) -> Result<()> {
    let quote_mint = ctx.accounts.quote_mint.key();
    require_token_curve(&ctx.accounts.curve.to_account_info(), &quote_mint)?;
    let owed = quote_owed(&ctx.accounts.curve)?;
    let amount = (ctx.accounts.quote_vault.amount as u128)
        .checked_sub(owed)
        .ok_or(DeepError::InsolventCurve)?;
    let amount = u64::try_from(amount).map_err(|_| error!(DeepError::Overflow))?;
    require!(amount > 0, DeepError::ZeroAmount);
    let a = &ctx.accounts;
    let mint = a.curve.mint;
    let bump = [a.curve.bump];
    let seeds: &[&[u8]] = &[CURVE_SEED, mint.as_ref(), &bump];
    quote_transfer(
        &a.quote_token_program.to_account_info(),
        &a.quote_vault.to_account_info(),
        &a.quote_mint.to_account_info(),
        &a.fee_vault_quote.to_account_info(),
        &a.curve.to_account_info(),
        &[seeds],
        amount,
        a.quote_mint.decimals,
    )?;
    ctx.accounts.quote_vault.reload()?;
    require!(
        ctx.accounts.quote_vault.amount as u128 == owed,
        DeepError::InsolventCurve
    );
    assert_quote_solvent(&ctx.accounts.curve, ctx.accounts.quote_vault.amount)?;
    crate::emit_both!(
        ctx,
        QuoteExcessSwept {
            mint,
            quote_mint,
            amount,
        }
    );
    Ok(())
}

pub fn init_referral_quote_vault_handler(ctx: Context<InitReferralQuoteVault>) -> Result<()> {
    let a = &ctx.accounts;
    associated_token::create_idempotent(CpiContext::new(
        a.associated_token_program.key(),
        associated_token::Create {
            payer: a.referrer.to_account_info(),
            associated_token: a.referral_quote_vault.to_account_info(),
            authority: a.referral_quote_authority.to_account_info(),
            mint: a.quote_mint.to_account_info(),
            system_program: a.system_program.to_account_info(),
            token_program: a.quote_token_program.to_account_info(),
        },
    ))
}

pub fn claim_referral_quote_handler(ctx: Context<ClaimReferralQuote>, close: bool) -> Result<()> {
    let a = &ctx.accounts;
    let amount = a.referral_quote_vault.amount;
    require!(amount > 0 || close, DeepError::ZeroAmount);
    let referrer = a.referrer.key();
    let bump = [ctx.bumps.referral_quote_authority];
    let seeds: &[&[u8]] = &[REFERRAL_QUOTE_SEED, referrer.as_ref(), &bump];
    if amount > 0 {
        quote_transfer(
            &a.quote_token_program.to_account_info(),
            &a.referral_quote_vault.to_account_info(),
            &a.quote_mint.to_account_info(),
            &a.referrer_quote.to_account_info(),
            &a.referral_quote_authority.to_account_info(),
            &[seeds],
            amount,
            a.quote_mint.decimals,
        )?;
    }
    if close {
        token_interface::close_account(CpiContext::new_with_signer(
            a.quote_token_program.key(),
            token_interface::CloseAccount {
                account: a.referral_quote_vault.to_account_info(),
                destination: a.referrer.to_account_info(),
                authority: a.referral_quote_authority.to_account_info(),
            },
            &[seeds],
        ))?;
    }
    crate::emit_both!(
        ctx,
        ReferralQuoteClaimed {
            referrer,
            quote_mint: ctx.accounts.quote_mint.key(),
            amount,
        }
    );
    Ok(())
}

// ─────────────────────────── graduation ───────────────────────────

pub fn fund_graduation_handler(ctx: Context<FundGraduation>) -> Result<()> {
    let quote_mint = ctx.accounts.quote_mint.key();
    let curve_info = ctx.accounts.curve.to_account_info();
    require_token_curve(&curve_info, &quote_mint)?;
    let curve = &ctx.accounts.curve;
    require!(curve.complete, DeepError::CurveNotComplete);
    require!(!curve.graduated, DeepError::AlreadyGraduated);
    let alloc = math::graduation_allocation(&curve.to_math(), curve.migration_fee_bps)
        .map_err(DeepError::from)?;

    let needed = graduation_rent_lamports(&ctx.accounts.quote_mint.to_account_info())?;
    let have = ctx.accounts.grad_rent.lamports();
    if have >= needed {
        // already funded (by an earlier call or by anyone's SOL): nothing to buy
        return Ok(());
    }
    let sol_out = needed - have;

    // the route pool: {quote, WSOL}, its vaults and its observation account
    let a = &ctx.accounts;
    let (wsol_is_token_0, quote_vault_key, wsol_vault_key, observation_key) = {
        let pool = a.route_pool.to_account_info();
        check_route_pool(&pool, &quote_mint)?;
        let d = pool.try_borrow_data()?;
        let wsol_is_token_0 = read_pubkey(&d, POOL_TOKEN_0_MINT) == WSOL;
        let (v0, v1) = (
            read_pubkey(&d, POOL_TOKEN_0_VAULT),
            read_pubkey(&d, POOL_TOKEN_1_VAULT),
        );
        let (qv, wv) = if wsol_is_token_0 { (v1, v0) } else { (v0, v1) };
        (wsol_is_token_0, qv, wv, read_pubkey(&d, POOL_OBSERVATION_KEY))
    };
    require_keys_eq!(
        a.route_quote_vault.key(),
        quote_vault_key,
        DeepError::InvalidRoutePool
    );
    require_keys_eq!(
        a.route_wsol_vault.key(),
        wsol_vault_key,
        DeepError::InvalidRoutePool
    );
    require_keys_eq!(
        a.route_observation.key(),
        observation_key,
        DeepError::InvalidRoutePool
    );
    let twap = {
        let obs = a.route_observation.to_account_info();
        require_keys_eq!(*obs.owner, deep_amm::ID, DeepError::InvalidRoutePool);
        let d = obs.try_borrow_data()?;
        twap_sol_price_x32(&d, wsol_is_token_0, Clock::get()?.unix_timestamp)?
    };
    let bound = max_rent_quote_in(sol_out, twap, a.quote_config.max_rent_slippage_bps)?;
    let spent_before = rent_quote_spent(&curve_info)?;
    let fee_left = alloc
        .migration_fee
        .checked_sub(spent_before)
        .ok_or(DeepError::Overflow)?;
    let max_in = bound.min(fee_left);
    require!(max_in > 0, DeepError::MigrationFeeBelowRent);

    // temporary WSOL account of grad_rent (payer fronts its rent; refunded below)
    let payer_before = a.payer.lamports();
    associated_token::create_idempotent(CpiContext::new(
        a.associated_token_program.key(),
        associated_token::Create {
            payer: a.payer.to_account_info(),
            associated_token: a.grad_rent_wsol.to_account_info(),
            authority: a.grad_rent.to_account_info(),
            mint: a.wsol_mint.to_account_info(),
            system_program: a.system_program.to_account_info(),
            token_program: a.token_program.to_account_info(),
        },
    ))?;
    let fronted = payer_before.saturating_sub(a.payer.lamports());

    let vault_before = a.quote_vault.amount;
    let mint_key = a.curve.mint;
    let curve_bump = [a.curve.bump];
    let curve_seeds: &[&[u8]] = &[CURVE_SEED, mint_key.as_ref(), &curve_bump];
    let ix = Instruction {
        program_id: raydium::CP_SWAP_PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(a.curve.key(), true),
            AccountMeta::new_readonly(a.amm_authority.key(), false),
            AccountMeta::new_readonly(a.route_amm_config.key(), false),
            AccountMeta::new(a.route_pool.key(), false),
            AccountMeta::new(a.quote_vault.key(), false),
            AccountMeta::new(a.grad_rent_wsol.key(), false),
            AccountMeta::new(a.route_quote_vault.key(), false),
            AccountMeta::new(a.route_wsol_vault.key(), false),
            AccountMeta::new_readonly(a.quote_token_program.key(), false),
            AccountMeta::new_readonly(a.token_program.key(), false),
            AccountMeta::new_readonly(quote_mint, false),
            AccountMeta::new_readonly(a.wsol_mint.key(), false),
            AccountMeta::new(a.route_observation.key(), false),
            AccountMeta::new_readonly(a.amm_event_authority.key(), false),
            AccountMeta::new_readonly(a.cp_swap_program.key(), false),
        ],
        data: deep_amm::instruction::SwapBaseOutput {
            max_amount_in: max_in,
            amount_out: sol_out,
        }
        .data(),
    };
    invoke_signed(
        &ix,
        &[
            a.curve.to_account_info(),
            a.amm_authority.to_account_info(),
            a.route_amm_config.to_account_info(),
            a.route_pool.to_account_info(),
            a.quote_vault.to_account_info(),
            a.grad_rent_wsol.to_account_info(),
            a.route_quote_vault.to_account_info(),
            a.route_wsol_vault.to_account_info(),
            a.quote_token_program.to_account_info(),
            a.token_program.to_account_info(),
            a.quote_mint.to_account_info(),
            a.wsol_mint.to_account_info(),
            a.route_observation.to_account_info(),
            a.amm_event_authority.to_account_info(),
            a.cp_swap_program.to_account_info(),
        ],
        &[curve_seeds],
    )?;

    // unwrap: close the temporary account into grad_rent, refund the payer's rent
    let gr_bump = [ctx.bumps.grad_rent];
    let gr_seeds: &[&[u8]] = &[GRAD_RENT_SEED, mint_key.as_ref(), &gr_bump];
    close_token_account(
        a.token_program.key(),
        a.grad_rent_wsol.to_account_info(),
        a.grad_rent.to_account_info(),
        a.grad_rent.to_account_info(),
        &[gr_seeds],
    )?;
    if fronted > 0 {
        system_program::transfer(
            CpiContext::new_with_signer(
                a.system_program.key(),
                system_program::Transfer {
                    from: a.grad_rent.to_account_info(),
                    to: a.payer.to_account_info(),
                },
                &[gr_seeds],
            ),
            fronted,
        )?;
    }

    ctx.accounts.quote_vault.reload()?;
    let spent_now = vault_before
        .checked_sub(ctx.accounts.quote_vault.amount)
        .ok_or(DeepError::Overflow)?;
    let spent_total = spent_before
        .checked_add(spent_now)
        .ok_or(DeepError::Overflow)?;
    require!(
        spent_total <= alloc.migration_fee,
        DeepError::MigrationFeeBelowRent
    );
    set_rent_quote_spent(&curve_info, spent_total)?;
    assert_quote_solvent(&ctx.accounts.curve, ctx.accounts.quote_vault.amount)?;
    require!(
        ctx.accounts.grad_rent.lamports() >= needed,
        DeepError::MigrationFeeBelowRent
    );
    crate::emit_both!(
        ctx,
        GraduationFunded {
            mint: mint_key,
            quote_mint,
            quote_spent: spent_now,
            lamports: sol_out,
        }
    );
    Ok(())
}

/// PERMISSIONLESS: moves every lamport on a curve's `["grad_rent", mint]` PDA to the fee vault
/// whenever nobody needs it: the curve is not complete yet (`fund_graduation` only runs on a
/// complete curve, so SOL sent earlier is nobody's rent; security review L-3), it has graduated
/// (`graduate_v2` already moved the rent it held), or it is SOL-quoted (its `graduate` never
/// uses the PDA). Only between completion and graduation of a token-quoted curve is the PDA's
/// SOL its graduation rent, refused here (`GradRentInUse`). The PDA is system-owned and holds
/// no data, so it can be emptied to 0.
pub fn sweep_grad_rent_handler(ctx: Context<SweepGradRent>) -> Result<()> {
    let curve_info = ctx.accounts.curve.to_account_info();
    let sol_quoted = curve_quote_mint(&curve_info)? == Pubkey::default();
    let c = &ctx.accounts.curve;
    require!(
        !c.complete || c.graduated || sol_quoted,
        DeepError::GradRentInUse
    );
    let lamports = ctx.accounts.grad_rent.lamports();
    require!(lamports > 0, DeepError::ZeroAmount);
    let mint = ctx.accounts.curve.mint;
    let gr_bump = [ctx.bumps.grad_rent];
    let gr_seeds: &[&[u8]] = &[GRAD_RENT_SEED, mint.as_ref(), &gr_bump];
    system_program::transfer(
        CpiContext::new_with_signer(
            ctx.accounts.system_program.key(),
            system_program::Transfer {
                from: ctx.accounts.grad_rent.to_account_info(),
                to: ctx.accounts.fee_vault.to_account_info(),
            },
            &[gr_seeds],
        ),
        lamports,
    )?;
    crate::emit_both!(ctx, GradRentSwept { mint, lamports });
    Ok(())
}

/// The address checks of `graduate_v2` that run in the handler (kept out of the account
/// validation for stack size).
fn check_graduate_v2_addresses(a: &GraduateV2) -> Result<()> {
    let quote_tp = a.quote_token_program.key();
    let pc = a.pool_creator.key();
    require_keys_eq!(
        a.reward_recipient.key(),
        reward_recipient_address(&a.curve),
        DeepError::InvalidPool
    );
    require_keys_eq!(
        a.creator_token.key(),
        get_associated_token_address(&pc, &a.mint.key()),
        DeepError::InvalidPool
    );
    require_keys_eq!(
        a.creator_quote.key(),
        get_associated_token_address_with_program_id(&pc, &a.quote_mint.key(), &quote_tp),
        DeepError::InvalidPool
    );
    require_keys_eq!(
        a.fee_vault_quote.key(),
        get_associated_token_address_with_program_id(
            &a.fee_vault.key(),
            &a.quote_mint.key(),
            &quote_tp
        ),
        DeepError::InvalidFeeVault
    );
    require_keys_eq!(
        a.amm.amm_config.key(),
        a.config.raydium_amm_config,
        DeepError::InvalidPool
    );
    Ok(())
}

pub fn graduate_v2_handler<'info>(ctx: Context<'info, GraduateV2<'info>>) -> Result<()> {
    let quote_mint = ctx.accounts.quote_mint.key();
    require_token_curve(&ctx.accounts.curve.to_account_info(), &quote_mint)?;
    let curve = &ctx.accounts.curve;
    require!(curve.complete, DeepError::CurveNotComplete);
    require!(!curve.graduated, DeepError::AlreadyGraduated);
    let alloc = math::graduation_allocation(&curve.to_math(), curve.migration_fee_bps)
        .map_err(DeepError::from)?;
    let spent = rent_quote_spent(&curve.to_account_info())?;
    let fee_rest = alloc
        .migration_fee
        .checked_sub(spent)
        .ok_or(DeepError::Overflow)?;
    let reward_model = curve.reward_model;
    let mint_key = ctx.accounts.mint.key();
    if reward_model == math::REWARD_MODEL_HOLDER {
        require!(
            ctx.remaining_accounts
                .first()
                .is_some_and(|d| distributor_exists(d, &mint_key, &quote_mint)),
            DeepError::DistributorMissing
        );
    }

    check_graduate_v2_addresses(&ctx.accounts)?;
    let pool_key = ctx.accounts.pool_state.key();
    ctx.accounts.curve.graduated = true;
    ctx.accounts.curve.real_sol_reserves = 0;
    ctx.accounts.curve.pool = pool_key;

    let curve_bump = [ctx.accounts.curve.bump];
    let curve_seeds: &[&[u8]] = &[CURVE_SEED, mint_key.as_ref(), &curve_bump];
    let pc_bump = [ctx.bumps.pool_creator];
    let pc_seeds: &[&[u8]] = &[POOL_CREATOR_SEED, &pc_bump];
    let pc_signer: &[&[&[u8]]] = &[pc_seeds];
    let gr_bump = [ctx.bumps.grad_rent];
    let gr_seeds: &[&[u8]] = &[GRAD_RENT_SEED, mint_key.as_ref(), &gr_bump];
    let pool_bump = [ctx.bumps.pool_state];
    let pool_seeds: &[&[u8]] = &[RAYDIUM_POOL_SEED, mint_key.as_ref(), &pool_bump];
    let a = &ctx.accounts;
    let event_authority = a.event_authority.to_account_info();
    let token_program = a.token_program.key();
    let quote_tp = a.quote_token_program.key();
    let decimals = a.quote_mint.decimals;

    // 1. the rent SOL bought by `fund_graduation` (and any top-up): grad_rent → pool creator
    let rent_sol = a.grad_rent.lamports();
    if rent_sol > 0 {
        system_program::transfer(
            CpiContext::new_with_signer(
                a.system_program.key(),
                system_program::Transfer {
                    from: a.grad_rent.to_account_info(),
                    to: a.pool_creator.to_account_info(),
                },
                &[gr_seeds],
            ),
            rent_sol,
        )?;
    }

    // 2. the pool creator's temporary quote and token accounts
    for (ata, mint, tp) in [
        (
            &a.creator_quote,
            a.quote_mint.to_account_info(),
            a.quote_token_program.to_account_info(),
        ),
        (
            &a.creator_token,
            a.mint.to_account_info(),
            a.token_program.to_account_info(),
        ),
    ] {
        associated_token::create_idempotent(CpiContext::new_with_signer(
            a.associated_token_program.key(),
            associated_token::Create {
                payer: a.pool_creator.to_account_info(),
                associated_token: ata.to_account_info(),
                authority: a.pool_creator.to_account_info(),
                mint,
                system_program: a.system_program.to_account_info(),
                token_program: tp,
            },
            pc_signer,
        ))?;
    }
    // lp_quote: quote vault → pool creator; lp_tokens likewise; burn the unneeded reserve
    quote_transfer(
        &a.quote_token_program.to_account_info(),
        &a.quote_vault.to_account_info(),
        &a.quote_mint.to_account_info(),
        &a.creator_quote.to_account_info(),
        &a.curve.to_account_info(),
        &[curve_seeds],
        alloc.lp_sol,
        decimals,
    )?;
    token::transfer(
        CpiContext::new_with_signer(
            token_program,
            Transfer {
                from: a.vault.to_account_info(),
                to: a.creator_token.to_account_info(),
                authority: a.curve.to_account_info(),
            },
            &[curve_seeds],
        ),
        alloc.lp_tokens,
    )?;
    if alloc.burn_tokens > 0 {
        token::burn(
            CpiContext::new_with_signer(
                token_program,
                Burn {
                    mint: a.mint.to_account_info(),
                    from: a.vault.to_account_info(),
                    authority: a.curve.to_account_info(),
                },
                &[curve_seeds],
            ),
            alloc.burn_tokens,
        )?;
    }

    // 3. deep-amm initialize_with_permission[_v1]: token_0 < token_1; every fee in the quote
    let amm_fee_model = {
        let cfg = a.amm.amm_config.to_account_info();
        require_keys_eq!(
            *cfg.owner,
            raydium::CP_SWAP_PROGRAM_ID,
            DeepError::InvalidPool
        );
        let data = cfg.try_borrow_data()?;
        *data
            .get(raydium::AMM_CONFIG_FEE_MODEL_OFFSET)
            .ok_or(DeepError::InvalidPool)?
    };
    let reward_rate = if reward_model == math::REWARD_MODEL_STANDARD {
        0
    } else {
        u64::from(a.curve.creator_fee_bps.min(math::MAX_REWARD_BPS)) * raydium::RATE_PER_BPS
    };
    let quote_first = quote_mint < mint_key;
    let creator_fee_on = if quote_first {
        raydium::CREATOR_FEE_ON_ONLY_TOKEN_0
    } else {
        raydium::CREATOR_FEE_ON_ONLY_TOKEN_1
    };
    let quote_side = (
        a.quote_mint.to_account_info(),
        a.creator_quote.to_account_info(),
        alloc.lp_sol,
        a.quote_token_program.to_account_info(),
    );
    let token_side = (
        a.mint.to_account_info(),
        a.creator_token.to_account_info(),
        alloc.lp_tokens,
        a.token_program.to_account_info(),
    );
    let (s0, s1) = if quote_first {
        (quote_side, token_side)
    } else {
        (token_side, quote_side)
    };
    let mut data = Vec::with_capacity(42);
    match amm_fee_model {
        raydium::FEE_MODEL_V1 => {
            data.extend_from_slice(&raydium::INITIALIZE_WITH_PERMISSION_V1_DISCRIMINATOR)
        }
        raydium::FEE_MODEL_LEGACY => {
            data.extend_from_slice(&raydium::INITIALIZE_WITH_PERMISSION_DISCRIMINATOR)
        }
        _ => return err!(DeepError::InvalidPool),
    }
    data.extend_from_slice(&s0.2.to_le_bytes());
    data.extend_from_slice(&s1.2.to_le_bytes());
    data.extend_from_slice(&0u64.to_le_bytes());
    data.push(creator_fee_on);
    if amm_fee_model == raydium::FEE_MODEL_V1 {
        data.push(reward_model);
        data.extend_from_slice(&reward_rate.to_le_bytes());
    }
    let mut metas = vec![
        AccountMeta::new(a.pool_creator.key(), true),
        AccountMeta::new_readonly(a.reward_recipient.key(), false),
        AccountMeta::new_readonly(a.amm.amm_config.key(), false),
        AccountMeta::new_readonly(a.amm.raydium_authority.key(), false),
        AccountMeta::new(pool_key, true),
        AccountMeta::new_readonly(s0.0.key(), false),
        AccountMeta::new_readonly(s1.0.key(), false),
        AccountMeta::new(a.amm.lp_mint.key(), false),
        AccountMeta::new(s0.1.key(), false),
        AccountMeta::new(s1.1.key(), false),
        AccountMeta::new(a.amm.creator_lp_token.key(), false),
        AccountMeta::new(a.amm.token_0_vault.key(), false),
        AccountMeta::new(a.amm.token_1_vault.key(), false),
        AccountMeta::new(a.amm.create_pool_fee.key(), false),
        AccountMeta::new(a.amm.observation_state.key(), false),
        AccountMeta::new_readonly(a.amm.permission.key(), false),
        AccountMeta::new_readonly(token_program, false),
        AccountMeta::new_readonly(s0.3.key(), false),
        AccountMeta::new_readonly(s1.3.key(), false),
        AccountMeta::new_readonly(a.associated_token_program.key(), false),
        AccountMeta::new_readonly(a.system_program.key(), false),
    ];
    let mut infos = vec![
        a.pool_creator.to_account_info(),
        a.reward_recipient.to_account_info(),
        a.amm.amm_config.to_account_info(),
        a.amm.raydium_authority.to_account_info(),
        a.pool_state.to_account_info(),
        s0.0.clone(),
        s1.0.clone(),
        a.amm.lp_mint.to_account_info(),
        s0.1.clone(),
        s1.1.clone(),
        a.amm.creator_lp_token.to_account_info(),
        a.amm.token_0_vault.to_account_info(),
        a.amm.token_1_vault.to_account_info(),
        a.amm.create_pool_fee.to_account_info(),
        a.amm.observation_state.to_account_info(),
        a.amm.permission.to_account_info(),
        a.token_program.to_account_info(),
        a.quote_token_program.to_account_info(),
        a.associated_token_program.to_account_info(),
        a.system_program.to_account_info(),
        a.amm.cp_swap_program.to_account_info(),
    ];
    // the (mint, quote) distributor of a Holder token, read-only (deep-amm `has_distributor`)
    if let Some(d) = ctx.remaining_accounts.first() {
        metas.push(AccountMeta::new_readonly(*d.key, false));
        infos.push(d.clone());
    }
    let ix = Instruction {
        program_id: raydium::CP_SWAP_PROGRAM_ID,
        accounts: metas,
        data,
    };
    invoke_signed(&ix, &infos, &[pc_seeds, pool_seeds])?;

    // 4. burn every LP token received (permanent lock) and close the LP account
    let lp = {
        let data = a.amm.creator_lp_token.try_borrow_data()?;
        TokenAccount::try_deserialize(&mut &data[..])?
    };
    require_keys_eq!(lp.mint, a.amm.lp_mint.key(), DeepError::InvalidPool);
    require_keys_eq!(lp.owner, a.pool_creator.key(), DeepError::InvalidPool);
    if lp.amount > 0 {
        token::burn(
            CpiContext::new_with_signer(
                token_program,
                Burn {
                    mint: a.amm.lp_mint.to_account_info(),
                    from: a.amm.creator_lp_token.to_account_info(),
                    authority: a.pool_creator.to_account_info(),
                },
                pc_signer,
            ),
            lp.amount,
        )?;
    }
    close_token_account(
        token_program,
        a.amm.creator_lp_token.to_account_info(),
        a.pool_creator.to_account_info(),
        a.pool_creator.to_account_info(),
        pc_signer,
    )?;

    // 5. temporary accounts: leftover launched tokens are burned; leftover quote (donations)
    //    is DEEP revenue (→ ATA(quote, fee vault)); both accounts closed to the pool creator
    let leftover = token_amount(&a.creator_token.to_account_info())?;
    if leftover > 0 {
        token::burn(
            CpiContext::new_with_signer(
                token_program,
                Burn {
                    mint: a.mint.to_account_info(),
                    from: a.creator_token.to_account_info(),
                    authority: a.pool_creator.to_account_info(),
                },
                pc_signer,
            ),
            leftover,
        )?;
    }
    close_token_account(
        token_program,
        a.creator_token.to_account_info(),
        a.pool_creator.to_account_info(),
        a.pool_creator.to_account_info(),
        pc_signer,
    )?;
    let quote_left = token_amount(&a.creator_quote.to_account_info())?;
    if quote_left > 0 {
        quote_transfer(
            &a.quote_token_program.to_account_info(),
            &a.creator_quote.to_account_info(),
            &a.quote_mint.to_account_info(),
            &a.fee_vault_quote.to_account_info(),
            &a.pool_creator.to_account_info(),
            pc_signer,
            quote_left,
            decimals,
        )?;
    }
    token_interface::close_account(CpiContext::new_with_signer(
        quote_tp,
        token_interface::CloseAccount {
            account: a.creator_quote.to_account_info(),
            destination: a.pool_creator.to_account_info(),
            authority: a.pool_creator.to_account_info(),
        },
        pc_signer,
    ))?;

    // 6. SOL left with the pool creator (rent of the closed accounts, rent bought above what
    //    the pool cost, top-ups) → fee vault
    let rest = a.pool_creator.lamports();
    if rest > 0 {
        system_program::transfer(
            CpiContext::new_with_signer(
                a.system_program.key(),
                system_program::Transfer {
                    from: a.pool_creator.to_account_info(),
                    to: a.fee_vault.to_account_info(),
                },
                pc_signer,
            ),
            rest,
        )?;
    }

    // 7. the migration fee left after the rent swap, and the curve's protocol fees, in quote
    //    → ATA(quote, fee vault)
    let swept = a.curve.protocol_fees_unclaimed;
    let to_vault = fee_rest.checked_add(swept).ok_or(DeepError::Overflow)?;
    if to_vault > 0 {
        quote_transfer(
            &a.quote_token_program.to_account_info(),
            &a.quote_vault.to_account_info(),
            &a.quote_mint.to_account_info(),
            &a.fee_vault_quote.to_account_info(),
            &a.curve.to_account_info(),
            &[curve_seeds],
            to_vault,
            decimals,
        )?;
    }
    ctx.accounts.curve.protocol_fees_unclaimed = 0;
    if swept > 0 {
        crate::emit_both!(
            auth = &event_authority,
            ProtocolFeesSwept {
                mint: mint_key,
                amount: swept,
                quote_mint,
            }
        );
    }
    // A Holder token's curve reward fees stay counted on the curve; `sweep_holder_fees_v2`
    // moves them (the distributor exists, checked above).
    ctx.accounts.quote_vault.reload()?;
    assert_quote_solvent(&ctx.accounts.curve, ctx.accounts.quote_vault.amount)?;

    crate::emit_both!(
        auth = &event_authority,
        Graduated {
            mint: mint_key,
            lp_sol: alloc.lp_sol,
            lp_tokens: alloc.lp_tokens,
            burned_tokens: alloc.burn_tokens,
            migration_fee: alloc.migration_fee,
            timestamp: Clock::get()?.unix_timestamp,
            quote_mint,
        }
    );
    Ok(())
}

// ─────────────────────────── accounts ───────────────────────────

#[event_cpi]
#[derive(Accounts)]
pub struct CreateQuoteConfig<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,
    #[account(seeds = [CONFIG_SEED], bump = config.bump, has_one = admin @ DeepError::Unauthorized)]
    pub config: Box<Account<'info, Config>>,
    /// CHECK: owner, layout and extensions checked by `check_quote_mint`.
    pub quote_mint: UncheckedAccount<'info>,
    /// `init`: a second creation for the same mint fails (already in use); changes go through
    /// the timelock.
    #[account(
        init,
        payer = admin,
        space = 8 + QuoteConfig::INIT_SPACE,
        seeds = [QUOTE_CONFIG_SEED, quote_mint.key().as_ref()],
        bump,
    )]
    pub quote_config: Box<Account<'info, QuoteConfig>>,
    /// CHECK: deep-amm pool {quote, WSOL}; checked by `check_route_pool`.
    pub sol_route_pool: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct QueueQuoteConfigUpdate<'info> {
    #[account(mut)]
    pub admin: Signer<'info>,
    #[account(seeds = [CONFIG_SEED], bump = config.bump, has_one = admin @ DeepError::Unauthorized)]
    pub config: Box<Account<'info, Config>>,
    /// CHECK: the QuoteConfig's mint (address checked); policy checked by `check_quote_mint`.
    #[account(address = quote_config.quote_mint @ DeepError::WrongQuote)]
    pub quote_mint: UncheckedAccount<'info>,
    #[account(seeds = [QUOTE_CONFIG_SEED, quote_mint.key().as_ref()], bump = quote_config.bump)]
    pub quote_config: Box<Account<'info, QuoteConfig>>,
    #[account(
        init_if_needed,
        payer = admin,
        space = 8 + PendingQuoteConfig::INIT_SPACE,
        seeds = [PENDING_QUOTE_CONFIG_SEED, quote_mint.key().as_ref()],
        bump,
    )]
    pub pending: Box<Account<'info, PendingQuoteConfig>>,
    /// CHECK: checked by `check_route_pool`.
    pub sol_route_pool: UncheckedAccount<'info>,
    pub system_program: Program<'info, System>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct ApplyQuoteConfigUpdate<'info> {
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
    /// CHECK: the QuoteConfig's mint (address checked).
    #[account(address = quote_config.quote_mint @ DeepError::WrongQuote)]
    pub quote_mint: UncheckedAccount<'info>,
    #[account(mut, seeds = [QUOTE_CONFIG_SEED, quote_mint.key().as_ref()], bump = quote_config.bump)]
    pub quote_config: Box<Account<'info, QuoteConfig>>,
    #[account(mut, seeds = [PENDING_QUOTE_CONFIG_SEED, quote_mint.key().as_ref()], bump = pending.bump)]
    pub pending: Box<Account<'info, PendingQuoteConfig>>,
    /// CHECK: must equal the queued `sol_route_pool`; checked by `check_route_pool`.
    pub sol_route_pool: UncheckedAccount<'info>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct CancelQuoteConfigUpdate<'info> {
    pub admin: Signer<'info>,
    #[account(seeds = [CONFIG_SEED], bump = config.bump, has_one = admin @ DeepError::Unauthorized)]
    pub config: Box<Account<'info, Config>>,
    #[account(mut, seeds = [PENDING_QUOTE_CONFIG_SEED, pending.quote_mint.as_ref()], bump = pending.bump)]
    pub pending: Box<Account<'info, PendingQuoteConfig>>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct CreateTokenV2<'info> {
    #[account(mut)]
    pub creator: Signer<'info>,
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
    #[account(seeds = [QUOTE_CONFIG_SEED, quote_mint.key().as_ref()], bump = quote_config.bump)]
    pub quote_config: Box<Account<'info, QuoteConfig>>,
    #[account(mint::token_program = quote_token_program)]
    pub quote_mint: Box<InterfaceAccount<'info, QuoteMint>>,
    #[account(
        init,
        payer = creator,
        mint::decimals = config.decimals,
        mint::authority = curve,
    )]
    pub mint: Box<Account<'info, Mint>>,
    #[account(
        init,
        payer = creator,
        space = BONDING_CURVE_V4_SIZE,
        seeds = [CURVE_SEED, mint.key().as_ref()],
        bump,
    )]
    pub curve: Box<Account<'info, BondingCurve>>,
    #[account(
        init,
        payer = creator,
        associated_token::mint = mint,
        associated_token::authority = curve,
    )]
    pub vault: Box<Account<'info, TokenAccount>>,
    /// The curve's quote vault ATA(quote_mint, curve).
    #[account(
        init,
        payer = creator,
        associated_token::mint = quote_mint,
        associated_token::authority = curve,
        associated_token::token_program = quote_token_program,
    )]
    pub quote_vault: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    /// CHECK: created by the Metaplex program; address verified via seeds.
    #[account(
        mut,
        seeds = [b"metadata", token_metadata_program.key().as_ref(), mint.key().as_ref()],
        bump,
        seeds::program = token_metadata_program.key(),
    )]
    pub metadata: UncheckedAccount<'info>,
    /// CHECK: Pyth SOL/USD PriceUpdateV2 (address pinned; checked in the handler).
    #[account(address = pyth::SOL_USD_PRICE_UPDATE @ DeepError::PriceFeedInvalid)]
    pub price_update: UncheckedAccount<'info>,
    /// The DEEP fee vault: receives the SOL launch fee directly.
    #[account(mut, seeds = [FEE_VAULT_SEED], bump)]
    pub fee_vault: SystemAccount<'info>,
    pub token_program: Program<'info, Token>,
    #[account(address = quote_config.token_program @ DeepError::QuoteMintChanged)]
    pub quote_token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub token_metadata_program: Program<'info, Metadata>,
    pub system_program: Program<'info, System>,
    pub rent: Sysvar<'info, Rent>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct TradeV2<'info> {
    #[account(mut)]
    pub user: Signer<'info>,
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
    pub mint: Box<Account<'info, Mint>>,
    #[account(
        mut,
        seeds = [CURVE_SEED, mint.key().as_ref()],
        bump = curve.bump,
        has_one = mint,
    )]
    pub curve: Box<Account<'info, BondingCurve>>,
    #[account(mut, associated_token::mint = mint, associated_token::authority = curve)]
    pub vault: Box<Account<'info, TokenAccount>>,
    #[account(
        init_if_needed,
        payer = user,
        associated_token::mint = mint,
        associated_token::authority = user,
    )]
    pub user_token: Box<Account<'info, TokenAccount>>,
    /// Must be the curve's quote (checked in the handler).
    #[account(mint::token_program = quote_token_program)]
    pub quote_mint: Box<InterfaceAccount<'info, QuoteMint>>,
    #[account(
        mut,
        associated_token::mint = quote_mint,
        associated_token::authority = curve,
        associated_token::token_program = quote_token_program,
    )]
    pub quote_vault: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    /// Any quote token account of the user (pays a buy, receives a sell).
    #[account(
        mut,
        token::mint = quote_mint,
        token::authority = user,
        token::token_program = quote_token_program,
    )]
    pub user_quote: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    pub token_program: Program<'info, Token>,
    pub quote_token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct ClaimCreatorFeesV2<'info> {
    pub creator: Signer<'info>,
    #[account(
        mut,
        seeds = [CURVE_SEED, curve.mint.as_ref()],
        bump = curve.bump,
        has_one = creator @ DeepError::Unauthorized,
    )]
    pub curve: Box<Account<'info, BondingCurve>>,
    #[account(mint::token_program = quote_token_program)]
    pub quote_mint: Box<InterfaceAccount<'info, QuoteMint>>,
    #[account(
        mut,
        associated_token::mint = quote_mint,
        associated_token::authority = curve,
        associated_token::token_program = quote_token_program,
    )]
    pub quote_vault: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    #[account(
        mut,
        token::mint = quote_mint,
        token::authority = creator,
        token::token_program = quote_token_program,
    )]
    pub creator_quote: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    pub quote_token_program: Interface<'info, TokenInterface>,
}

/// PERMISSIONLESS. ATA(quote, fee vault) must exist (anyone can create it idempotently).
#[event_cpi]
#[derive(Accounts)]
pub struct SweepProtocolFeesV2<'info> {
    #[account(mut, seeds = [CURVE_SEED, curve.mint.as_ref()], bump = curve.bump)]
    pub curve: Box<Account<'info, BondingCurve>>,
    #[account(mint::token_program = quote_token_program)]
    pub quote_mint: Box<InterfaceAccount<'info, QuoteMint>>,
    #[account(
        mut,
        associated_token::mint = quote_mint,
        associated_token::authority = curve,
        associated_token::token_program = quote_token_program,
    )]
    pub quote_vault: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    #[account(seeds = [FEE_VAULT_SEED], bump)]
    pub fee_vault: SystemAccount<'info>,
    #[account(
        mut,
        associated_token::mint = quote_mint,
        associated_token::authority = fee_vault,
        associated_token::token_program = quote_token_program,
    )]
    pub fee_vault_quote: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    pub quote_token_program: Interface<'info, TokenInterface>,
}

/// PERMISSIONLESS (security review L-4): see `sweep_quote_excess_handler`. ATA(quote, fee vault)
/// must exist (anyone can create it idempotently). The curve is read only.
#[event_cpi]
#[derive(Accounts)]
pub struct SweepQuoteExcess<'info> {
    #[account(seeds = [CURVE_SEED, curve.mint.as_ref()], bump = curve.bump)]
    pub curve: Box<Account<'info, BondingCurve>>,
    #[account(mint::token_program = quote_token_program)]
    pub quote_mint: Box<InterfaceAccount<'info, QuoteMint>>,
    #[account(
        mut,
        associated_token::mint = quote_mint,
        associated_token::authority = curve,
        associated_token::token_program = quote_token_program,
    )]
    pub quote_vault: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    #[account(seeds = [FEE_VAULT_SEED], bump)]
    pub fee_vault: SystemAccount<'info>,
    #[account(
        mut,
        associated_token::mint = quote_mint,
        associated_token::authority = fee_vault,
        associated_token::token_program = quote_token_program,
    )]
    pub fee_vault_quote: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    pub quote_token_program: Interface<'info, TokenInterface>,
}

/// PERMISSIONLESS. The (mint, quote) distributor must exist; it created ATA(quote, holder vault).
#[event_cpi]
#[derive(Accounts)]
pub struct SweepHolderFeesV2<'info> {
    #[account(mut, seeds = [CURVE_SEED, curve.mint.as_ref()], bump = curve.bump)]
    pub curve: Box<Account<'info, BondingCurve>>,
    #[account(mint::token_program = quote_token_program)]
    pub quote_mint: Box<InterfaceAccount<'info, QuoteMint>>,
    #[account(
        mut,
        associated_token::mint = quote_mint,
        associated_token::authority = curve,
        associated_token::token_program = quote_token_program,
    )]
    pub quote_vault: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    #[account(
        seeds = [HOLDER_VAULT_SEED, curve.mint.as_ref()],
        bump,
        seeds::program = DEEP_REWARDS_PROGRAM_ID,
    )]
    pub holder_vault: SystemAccount<'info>,
    /// CHECK: deep-rewards distributor PDA (mint, quote); existence checked in the handler.
    pub distributor: UncheckedAccount<'info>,
    #[account(
        mut,
        associated_token::mint = quote_mint,
        associated_token::authority = holder_vault,
        associated_token::token_program = quote_token_program,
    )]
    pub holder_vault_quote: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    pub quote_token_program: Interface<'info, TokenInterface>,
}

#[derive(Accounts)]
pub struct InitReferralQuoteVault<'info> {
    #[account(mut)]
    pub referrer: Signer<'info>,
    /// CHECK: data-less PDA ["referral_quote", referrer]; only the authority of the vault.
    #[account(seeds = [REFERRAL_QUOTE_SEED, referrer.key().as_ref()], bump)]
    pub referral_quote_authority: UncheckedAccount<'info>,
    /// Approved quotes only.
    #[account(seeds = [QUOTE_CONFIG_SEED, quote_mint.key().as_ref()], bump = quote_config.bump)]
    pub quote_config: Box<Account<'info, QuoteConfig>>,
    #[account(mint::token_program = quote_token_program)]
    pub quote_mint: Box<InterfaceAccount<'info, QuoteMint>>,
    /// CHECK: ATA(quote, referral_quote_authority) (address checked), created idempotently.
    #[account(
        mut,
        address = get_associated_token_address_with_program_id(
            &referral_quote_authority.key(), &quote_mint.key(), &quote_token_program.key()
        ) @ DeepError::InvalidParams,
    )]
    pub referral_quote_vault: UncheckedAccount<'info>,
    pub quote_token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

#[event_cpi]
#[derive(Accounts)]
pub struct ClaimReferralQuote<'info> {
    #[account(mut)]
    pub referrer: Signer<'info>,
    /// CHECK: data-less PDA ["referral_quote", referrer]; signs the transfer.
    #[account(seeds = [REFERRAL_QUOTE_SEED, referrer.key().as_ref()], bump)]
    pub referral_quote_authority: UncheckedAccount<'info>,
    #[account(mint::token_program = quote_token_program)]
    pub quote_mint: Box<InterfaceAccount<'info, QuoteMint>>,
    #[account(
        mut,
        associated_token::mint = quote_mint,
        associated_token::authority = referral_quote_authority,
        associated_token::token_program = quote_token_program,
    )]
    pub referral_quote_vault: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    #[account(
        mut,
        token::mint = quote_mint,
        token::authority = referrer,
        token::token_program = quote_token_program,
    )]
    pub referrer_quote: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    pub quote_token_program: Interface<'info, TokenInterface>,
}

/// PERMISSIONLESS: `payer` only fronts the temporary WSOL account's rent (refunded).
#[event_cpi]
#[derive(Accounts)]
pub struct FundGraduation<'info> {
    #[account(mut)]
    pub payer: Signer<'info>,
    #[account(mut, seeds = [CURVE_SEED, curve.mint.as_ref()], bump = curve.bump)]
    pub curve: Box<Account<'info, BondingCurve>>,
    #[account(seeds = [QUOTE_CONFIG_SEED, quote_mint.key().as_ref()], bump = quote_config.bump)]
    pub quote_config: Box<Account<'info, QuoteConfig>>,
    #[account(mint::token_program = quote_token_program)]
    pub quote_mint: Box<InterfaceAccount<'info, QuoteMint>>,
    #[account(
        mut,
        associated_token::mint = quote_mint,
        associated_token::authority = curve,
        associated_token::token_program = quote_token_program,
    )]
    pub quote_vault: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    #[account(mut, seeds = [GRAD_RENT_SEED, curve.mint.as_ref()], bump)]
    pub grad_rent: SystemAccount<'info>,
    /// CHECK: ATA(WSOL, grad_rent) (address checked): created and closed here.
    #[account(
        mut,
        address = get_associated_token_address(&grad_rent.key(), &wsol_mint.key()) @ DeepError::InvalidPool,
    )]
    pub grad_rent_wsol: UncheckedAccount<'info>,
    #[account(address = WSOL @ DeepError::InvalidPool)]
    pub wsol_mint: Box<Account<'info, Mint>>,
    /// CHECK: `QuoteConfig.sol_route_pool` (address checked); layout checked in the handler.
    #[account(mut, address = quote_config.sol_route_pool @ DeepError::InvalidRoutePool)]
    pub route_pool: UncheckedAccount<'info>,
    /// CHECK: the route pool's AmmConfig; deep-amm verifies it.
    pub route_amm_config: UncheckedAccount<'info>,
    /// CHECK: deep-amm vault authority; deep-amm verifies it.
    pub amm_authority: UncheckedAccount<'info>,
    /// CHECK: the route pool's quote vault (checked against the pool).
    #[account(mut)]
    pub route_quote_vault: UncheckedAccount<'info>,
    /// CHECK: the route pool's WSOL vault (checked against the pool).
    #[account(mut)]
    pub route_wsol_vault: UncheckedAccount<'info>,
    /// CHECK: the route pool's observation account (checked against the pool).
    #[account(mut)]
    pub route_observation: UncheckedAccount<'info>,
    /// CHECK: deep-amm's `#[event_cpi]` authority (its swap emits through it; address checked).
    #[account(address = deep_amm::EVENT_AUTHORITY_AND_BUMP.0 @ DeepError::InvalidPool)]
    pub amm_event_authority: UncheckedAccount<'info>,
    /// CHECK: executable; address pinned to deep-amm.
    #[account(address = raydium::CP_SWAP_PROGRAM_ID @ DeepError::InvalidPool)]
    pub cp_swap_program: UncheckedAccount<'info>,
    pub token_program: Program<'info, Token>,
    #[account(address = quote_config.token_program @ DeepError::QuoteMintChanged)]
    pub quote_token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

/// PERMISSIONLESS: no signer account; see `sweep_grad_rent_handler`.
#[event_cpi]
#[derive(Accounts)]
pub struct SweepGradRent<'info> {
    #[account(seeds = [CURVE_SEED, curve.mint.as_ref()], bump = curve.bump)]
    pub curve: Box<Account<'info, BondingCurve>>,
    #[account(mut, seeds = [GRAD_RENT_SEED, curve.mint.as_ref()], bump)]
    pub grad_rent: SystemAccount<'info>,
    #[account(mut, seeds = [FEE_VAULT_SEED], bump)]
    pub fee_vault: SystemAccount<'info>,
    pub system_program: Program<'info, System>,
}

/// PERMISSIONLESS: no signer account (as `graduate`). The deep-amm pool accounts are a nested
/// struct and several address checks run in the handler (`check_graduate_v2_addresses`), so the
/// account validation fits the SBF stack frame.
#[event_cpi]
#[derive(Accounts)]
pub struct GraduateV2<'info> {
    #[account(seeds = [CONFIG_SEED], bump = config.bump)]
    pub config: Box<Account<'info, Config>>,
    #[account(mut, seeds = [FEE_VAULT_SEED], bump)]
    pub fee_vault: SystemAccount<'info>,
    /// CHECK: ATA(quote, fee_vault) (address checked in the handler; must exist).
    #[account(mut)]
    pub fee_vault_quote: UncheckedAccount<'info>,
    #[account(mut)]
    pub mint: Box<Account<'info, Mint>>,
    #[account(
        mut,
        seeds = [CURVE_SEED, mint.key().as_ref()],
        bump = curve.bump,
        has_one = mint,
    )]
    pub curve: Box<Account<'info, BondingCurve>>,
    #[account(mut, associated_token::mint = mint, associated_token::authority = curve)]
    pub vault: Box<Account<'info, TokenAccount>>,
    #[account(mint::token_program = quote_token_program)]
    pub quote_mint: Box<InterfaceAccount<'info, QuoteMint>>,
    #[account(
        mut,
        associated_token::mint = quote_mint,
        associated_token::authority = curve,
        associated_token::token_program = quote_token_program,
    )]
    pub quote_vault: Box<InterfaceAccount<'info, QuoteTokenAccount>>,
    /// CHECK: `reward_recipient_address(curve)` (checked in the handler); recorded as the
    /// pool's `pool_creator`; never signs, receives nothing here.
    pub reward_recipient: UncheckedAccount<'info>,
    #[account(mut, seeds = [POOL_CREATOR_SEED], bump)]
    pub pool_creator: SystemAccount<'info>,
    #[account(mut, seeds = [GRAD_RENT_SEED, mint.key().as_ref()], bump)]
    pub grad_rent: SystemAccount<'info>,
    /// CHECK: ATA(mint, pool_creator) (checked in the handler); temporary.
    #[account(mut)]
    pub creator_token: UncheckedAccount<'info>,
    /// CHECK: ATA(quote, pool_creator) (checked in the handler); temporary.
    #[account(mut)]
    pub creator_quote: UncheckedAccount<'info>,
    /// CHECK: deep_curve PDA used as the deep-amm pool_state.
    #[account(mut, seeds = [RAYDIUM_POOL_SEED, mint.key().as_ref()], bump)]
    pub pool_state: UncheckedAccount<'info>,
    pub amm: GraduateAmmAccounts<'info>,
    pub token_program: Program<'info, Token>,
    pub quote_token_program: Interface<'info, TokenInterface>,
    pub associated_token_program: Program<'info, AssociatedToken>,
    pub system_program: Program<'info, System>,
}

/// The deep-amm accounts of `graduate_v2` (verified by deep-amm; `amm_config` is checked
/// against `Config.raydium_amm_config` in the handler).
#[derive(Accounts)]
pub struct GraduateAmmAccounts<'info> {
    /// CHECK: must be `Config.raydium_amm_config` (handler); validated by deep-amm.
    pub amm_config: UncheckedAccount<'info>,
    /// CHECK: deep-amm `Permission` PDA of `pool_creator` (need not exist).
    pub permission: UncheckedAccount<'info>,
    /// CHECK: deep-amm authority PDA; verified by deep-amm.
    pub raydium_authority: UncheckedAccount<'info>,
    /// CHECK: verified and initialized by deep-amm.
    #[account(mut)]
    pub lp_mint: UncheckedAccount<'info>,
    /// CHECK: verified by deep-amm.
    #[account(mut)]
    pub token_0_vault: UncheckedAccount<'info>,
    /// CHECK: verified by deep-amm.
    #[account(mut)]
    pub token_1_vault: UncheckedAccount<'info>,
    /// CHECK: deep-amm create-pool fee account (waived for this payer on a non-WSOL pair).
    #[account(mut, address = raydium::CREATE_POOL_FEE_RECEIVER @ DeepError::InvalidPool)]
    pub create_pool_fee: UncheckedAccount<'info>,
    /// CHECK: verified and initialized by deep-amm.
    #[account(mut)]
    pub observation_state: UncheckedAccount<'info>,
    /// CHECK: ATA(pool_creator, lp_mint); created by deep-amm, verified after the CPI.
    #[account(mut)]
    pub creator_lp_token: UncheckedAccount<'info>,
    /// CHECK: executable; address pinned to deep-amm.
    #[account(address = raydium::CP_SWAP_PROGRAM_ID @ DeepError::InvalidPool)]
    pub cp_swap_program: UncheckedAccount<'info>,
}

// ──────────────────────────── events ────────────────────────────

#[event]
pub struct QuoteConfigUpdated {
    pub quote_mint: Pubkey,
    pub params: QuoteConfigParams,
}

#[event]
pub struct QuoteConfigUpdateQueued {
    pub quote_mint: Pubkey,
    pub eta: i64,
    pub queued_at: i64,
    pub params: QuoteConfigParams,
}

#[event]
pub struct QuoteConfigUpdateCancelled {
    pub quote_mint: Pubkey,
    pub eta: i64,
}

#[event]
pub struct GraduationFunded {
    pub mint: Pubkey,
    pub quote_mint: Pubkey,
    /// Quote base units this call took out of the migration fee.
    pub quote_spent: u64,
    /// Lamports bought into `["grad_rent", mint]`.
    pub lamports: u64,
}

/// `sweep_grad_rent` moved `lamports` from `["grad_rent", mint]` to the fee vault.
#[event]
pub struct GradRentSwept {
    pub mint: Pubkey,
    pub lamports: u64,
}

/// `sweep_quote_excess` moved `amount` of `quote_mint` that `mint`'s curve owed nobody from its
/// quote vault to ATA(quote, fee vault).
#[event]
pub struct QuoteExcessSwept {
    pub mint: Pubkey,
    pub quote_mint: Pubkey,
    pub amount: u64,
}

#[event]
pub struct ReferralQuoteClaimed {
    pub referrer: Pubkey,
    pub quote_mint: Pubkey,
    pub amount: u64,
}

#[cfg(test)]
mod quote_layout_tests {
    use super::*;

    #[test]
    fn quote_config_layout_is_pinned() {
        assert_eq!(8 + QuoteConfig::INIT_SPACE, QUOTE_CONFIG_SIZE);
        let k = |n: u8| Pubkey::new_from_array([n; 32]);
        let q = QuoteConfig {
            version: 1,
            bump: 0xfe,
            quote_mint: k(1),
            token_program: k(2),
            decimals: 6,
            launches_enabled: true,
            initial_virtual_quote: 0x0807_0605_0403_0201,
            sol_route_pool: k(3),
            max_rent_slippage_bps: 0x1234,
            issuer_controlled_ok: 2,
            reserved: [0; 63],
        };
        let mut d = Vec::new();
        q.try_serialize(&mut d).unwrap();
        assert_eq!(d.len(), QUOTE_CONFIG_SIZE);
        assert_eq!(d[..8], *QuoteConfig::DISCRIMINATOR);
        assert_eq!(d[8], 1);
        assert_eq!(d[9], 0xfe);
        assert_eq!(d[10..42], [1; 32]);
        assert_eq!(d[42..74], [2; 32]);
        assert_eq!(d[74], 6);
        assert_eq!(d[75], 1);
        assert_eq!(d[76..84], [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(d[84..116], [3; 32]);
        assert_eq!(d[116..118], [0x34, 0x12]);
        assert_eq!(d[118], 2);
        assert!(d[119..].iter().all(|b| *b == 0));
    }

    #[test]
    fn curve_v4_appends_to_v3() {
        assert_eq!(BONDING_CURVE_V4_SIZE, 236);
        assert_eq!(CURVE_QUOTE_MINT_OFFSET, 8 + BondingCurve::INIT_SPACE);
        assert_eq!(CURVE_RENT_QUOTE_SPENT_OFFSET, 228);
    }

    #[test]
    fn deep_amm_offsets_match_its_layout() {
        // PoolState: disc, amm_config, pool_creator, token_0_vault, token_1_vault, lp_mint,
        // token_0_mint, token_1_mint, token_0_program, token_1_program, observation_key
        assert_eq!(POOL_TOKEN_0_VAULT, 8 + 2 * 32);
        assert_eq!(POOL_TOKEN_1_VAULT, 8 + 3 * 32);
        assert_eq!(POOL_TOKEN_0_MINT, 8 + 5 * 32);
        assert_eq!(POOL_TOKEN_1_MINT, 8 + 6 * 32);
        assert_eq!(POOL_OBSERVATION_KEY, 8 + 9 * 32);
        assert_eq!(OBS_LAST_UPDATE + 8 + 24, deep_amm::states::ObservationState::LEN);
        let p = deep_amm::states::PoolState {
            token_0_vault: k(1),
            token_1_vault: k(2),
            token_0_mint: k(3),
            token_1_mint: k(4),
            observation_key: k(5),
            ..Default::default()
        };
        let bytes = unsafe {
            std::slice::from_raw_parts(
                &p as *const deep_amm::states::PoolState as *const u8,
                std::mem::size_of::<deep_amm::states::PoolState>(),
            )
        };
        let at = |o: usize| Pubkey::new_from_array(bytes[o - 8..o + 24].try_into().unwrap());
        assert_eq!(at(POOL_TOKEN_0_VAULT), k(1));
        assert_eq!(at(POOL_TOKEN_1_VAULT), k(2));
        assert_eq!(at(POOL_TOKEN_0_MINT), k(3));
        assert_eq!(at(POOL_TOKEN_1_MINT), k(4));
        assert_eq!(at(POOL_OBSERVATION_KEY), k(5));
        fn k(n: u8) -> Pubkey {
            Pubkey::new_from_array([n; 32])
        }
    }

    fn obs_account(entries: &[(usize, u64, u128, u128)], index: u16, last: u64) -> Vec<u8> {
        let mut d = vec![0u8; deep_amm::states::ObservationState::LEN];
        d[..8].copy_from_slice(deep_amm::states::ObservationState::DISCRIMINATOR);
        d[OBS_INITIALIZED] = 1;
        d[OBS_INDEX..OBS_INDEX + 2].copy_from_slice(&index.to_le_bytes());
        for &(i, ts, c0, c1) in entries {
            let o = OBS_START + i * OBS_ENTRY_LEN;
            d[o..o + 8].copy_from_slice(&ts.to_le_bytes());
            d[o + 8..o + 24].copy_from_slice(&c0.to_le_bytes());
            d[o + 24..o + 40].copy_from_slice(&c1.to_le_bytes());
        }
        d[OBS_LAST_UPDATE..OBS_LAST_UPDATE + 8].copy_from_slice(&last.to_le_bytes());
        d
    }

    fn twap(d: &[u8], wsol0: bool, now: i64) -> std::result::Result<u128, u32> {
        twap_sol_price_x32(d, wsol0, now).map_err(|e| match e {
            anchor_lang::error::Error::AnchorError(a) => a.error_code_number,
            _ => 0,
        })
    }
    fn code(e: DeepError) -> u32 {
        anchor_lang::error::ERROR_CODE_OFFSET + e as u32
    }

    #[test]
    fn twap_reads_a_bounded_window_and_refuses_a_short_one() {
        let q32 = 1u128 << 32;
        // price of token 0 = 2.0 token 1, token 1 = 0.5 token 0, constant for 900 s
        let d = obs_account(
            &[(0, 1_000, 0, 0), (1, 1_900, 2 * q32 * 900, q32 / 2 * 900)],
            1,
            1_900,
        );
        assert_eq!(twap(&d, true, 1_900).unwrap(), 2 * q32);
        assert_eq!(twap(&d, false, 2_000).unwrap(), q32 / 2);
        // 600 s: below the 900 s minimum (review N-1, was 300)
        let d = obs_account(&[(0, 1_000, 0, 0), (1, 1_600, q32 * 600, q32 * 600)], 1, 1_600);
        assert_eq!(twap(&d, true, 1_600), Err(code(DeepError::NoTwap)));
        // only the current slot: no window
        let d = obs_account(&[(0, 1_000, 5, 5)], 0, 1_600);
        assert_eq!(twap(&d, true, 1_600), Err(code(DeepError::NoTwap)));
        // window below the minimum
        let d = obs_account(&[(0, 1_000, 0, 0), (1, 1_100, q32 * 100, q32 * 100)], 1, 1_100);
        assert_eq!(twap(&d, true, 1_100), Err(code(DeepError::NoTwap)));
        // wrapped ring: the slot after the current one is the oldest
        let mut e: Vec<(usize, u64, u128, u128)> = (0..OBS_NUM)
            .map(|i| {
                let t = if i <= 4 { 10_000 + (i as u64 + 95) * 15 } else { 10_000 + (i as u64 - 5) * 15 };
                (i, t, q32 * t as u128, q32 * t as u128)
            })
            .collect();
        e[4].1 = 10_000 + 99 * 15;
        let last = e[4].1;
        let d = obs_account(&e, 4, last);
        assert_eq!(twap(&d, true, last as i64).unwrap(), q32);
    }

    /// Security review L-1: a stale ring is refused, and an old ring is read over a bounded
    /// window (the oldest slot 900..=3600 s before the last update), never older.
    #[test]
    fn twap_refuses_a_stale_pool_and_bounds_an_old_ring() {
        let q32 = 1u128 << 32;
        let d = obs_account(&[(0, 1_000, 0, 0), (1, 1_900, q32 * 900, q32 * 900)], 1, 1_900);
        assert!(twap(&d, true, 1_900 + 3_600).is_ok());
        assert_eq!(twap(&d, true, 1_900 + 3_601), Err(code(DeepError::StaleRoutePool)));
        assert_eq!(twap(&d, true, 1_899), Err(code(DeepError::StaleRoutePool)), "clock behind");
        // a ring whose only start candidate is older than the maximum window: refused
        let d = obs_account(&[(0, 1_000, 0, 0), (1, 1_000 + 7_200, q32 * 7_200, q32 * 7_200)], 1, 8_200);
        assert_eq!(twap(&d, true, 8_200), Err(code(DeepError::NoTwap)));
        // an old ring: price 1.0 for 10 hours, then 3.0 for the last 30 minutes. The old,
        // unbounded window averaged 10.5 h (about 1.1); the bounded one starts at the oldest
        // slot 900..=3600 s old (here 1,800 s before the end) and sees the recent price.
        let mut e = vec![(0usize, 10_000u64, 0u128, 0u128)];
        let mut t = 10_000u64;
        let mut c = 0u128;
        for i in 1..=10usize {
            t += 3_600;
            c += q32 * 3_600;
            e.push((i, t, c, c));
        }
        for i in 11..=12usize {
            t += 900;
            c += 3 * q32 * 900;
            e.push((i, t, c, c));
        }
        let d = obs_account(&e, 12, t);
        assert_eq!(twap(&d, true, t as i64).unwrap(), 3 * q32);
    }

    /// Review N-1: on an active ring the window starts at the OLDEST slot within 3,600 s, not
    /// the newest one past the minimum. Price 1.0 for 3,000 s, then held at 3.0 for 300 s, a
    /// slot every 300 s: the TWAP is (3,000 x 1 + 300 x 3) / 3,300, about 1.18 (starting at the
    /// newest slot >= 900 s old would give (600 + 900) / 900, about 1.67).
    #[test]
    fn twap_window_starts_at_the_oldest_slot_within_the_hour() {
        let q32 = 1u128 << 32;
        let mut e = vec![];
        let (mut t, mut c) = (10_000u64, 0u128);
        // an hour-old slot just outside the window, then one slot every 300 s
        e.push((0usize, t - 600, 0u128, 0u128));
        e.push((1, t, q32 * 600, q32 * 600));
        c += q32 * 600;
        for i in 2..=11usize {
            t += 300;
            c += q32 * 300;
            e.push((i, t, c, c));
        }
        t += 300;
        c += 3 * q32 * 300;
        e.push((12, t, c, c));
        assert_eq!(t - 10_000, 3_300);
        let d = obs_account(&e, 12, t);
        let got = twap(&d, true, t as i64).unwrap();
        assert_eq!(got, q32 * 3_900 / 3_300);
        assert!(got * 10 <= q32 * 12, "within 1.2 x the honest 1.0");
    }

    #[test]
    fn rent_bound_rounds_up() {
        let q32 = 1u128 << 32;
        // 1 lamport at 0.5 quote/lamport → 1 (ceil), +10% → 2 (ceil)
        assert_eq!(max_rent_quote_in(1, q32 / 2, 1_000).unwrap(), 2);
        assert_eq!(max_rent_quote_in(1_000, q32, 0).unwrap(), 1_000);
        assert_eq!(max_rent_quote_in(1_000, q32, 1_000).unwrap(), 1_100);
    }
}
