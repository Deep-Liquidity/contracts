//! The multi-quote instructions and accounts of the suite (docs/MULTI_QUOTE.md), built from the
//! programs' own types: every instruction is `deep_curve::accounts::X { .. }.to_account_metas()`
//! plus `deep_curve::instruction::X { .. }.data()`, and every seed / offset / size is the
//! program's constant. Written before the feat/mq2-* program code was merged (with assumed
//! names), aligned to the merged programs on feat/mq2-int-programs:
//!
//! - token-quoted curves use their own `_v2` instructions (`create_token_v2`, `buy_v2`,
//!   `sell_v2`, `claim_creator_fees_v2`, `sweep_protocol_fees_v2`, `sweep_holder_fees_v2`,
//!   `claim_referral_quote`, `graduate_v2`); the SOL instructions are unchanged and refuse a
//!   token curve. The `*_quoted(ix, ..)` helpers keep their signatures for the harness: they
//!   take the SOL instruction the harness built and return the `_v2` one (same arguments);
//! - `fund_graduation` buys the rent into the per-curve PDA `["grad_rent", mint]` (not the
//!   shared `pool_creator`, which `graduate_v2` still uses as the pool payer);
//! - `QuoteConfig.issuer_controlled_ok` is a u8 level (0 none, 1 freeze authority, 2 full);
//! - a referrer's token share accrues in ATA(quote, ["referral_quote", referrer]), opened by the
//!   referrer with `init_referral_quote_vault`.

#![allow(dead_code)]

use anchor_lang::prelude::{AccountMeta, Pubkey};
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::{Discriminator, InstructionData, ToAccountMetas};
use anchor_spl::associated_token::get_associated_token_address;

pub use deep_curve::QuoteConfigParams;

pub const SPL_TOKEN: Pubkey = anchor_spl::token::ID;
pub const ATA_PROGRAM: Pubkey = anchor_spl::associated_token::ID;
pub const SYSTEM: Pubkey = anchor_lang::system_program::ID;
pub const NATIVE_MINT: Pubkey =
    Pubkey::from_str_const("So11111111111111111111111111111111111111112");

fn r(k: Pubkey) -> AccountMeta {
    AccountMeta::new_readonly(k, false)
}

pub fn curve_event_authority() -> Pubkey {
    Pubkey::find_program_address(&[b"__event_authority"], &deep_curve::ID).0
}

fn ix(accounts: Vec<AccountMeta>, data: Vec<u8>) -> Instruction {
    Instruction {
        program_id: deep_curve::ID,
        accounts,
        data,
    }
}

// ───────────────────────────── seeds and PDAs ─────────────────────────────

pub fn quote_config_pda(quote_mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[deep_curve::QUOTE_CONFIG_SEED, quote_mint.as_ref()],
        &deep_curve::ID,
    )
    .0
}
pub fn pending_quote_config_pda(quote_mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[deep_curve::PENDING_QUOTE_CONFIG_SEED, quote_mint.as_ref()],
        &deep_curve::ID,
    )
    .0
}
pub fn splitter_mint_pda(mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[deep_curve::SPLITTER_MINT_SEED, mint.as_ref()], &deep_curve::ID)
        .0
}
pub fn config_pda() -> Pubkey {
    Pubkey::find_program_address(&[deep_curve::CONFIG_SEED], &deep_curve::ID).0
}
pub fn curve_pda(mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[deep_curve::CURVE_SEED, mint.as_ref()], &deep_curve::ID).0
}
pub fn fee_vault_pda() -> Pubkey {
    Pubkey::find_program_address(&[deep_curve::FEE_VAULT_SEED], &deep_curve::ID).0
}
pub fn splitter_pda() -> Pubkey {
    Pubkey::find_program_address(&[deep_curve::SPLITTER_SEED], &deep_curve::ID).0
}
/// deep-curve's graduation pool payer (deep-amm `GRADUATION_PAYER`).
pub fn pool_creator_pda() -> Pubkey {
    Pubkey::find_program_address(&[deep_curve::POOL_CREATOR_SEED], &deep_curve::ID).0
}
/// The per-curve PDA that holds the SOL `fund_graduation` bought for the graduation rent.
pub fn grad_rent_pda(mint: &Pubkey) -> Pubkey {
    deep_curve::grad_rent_address(mint)
}
pub fn referral_pda(referrer: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(&[deep_curve::REFERRAL_SEED, referrer.as_ref()], &deep_curve::ID)
        .0
}
/// The curve's quote vault: `ATA(quote_mint, curve)`.
pub fn curve_quote_vault(mint: &Pubkey, quote_mint: &Pubkey) -> Pubkey {
    get_associated_token_address(&curve_pda(mint), quote_mint)
}
/// DEEP revenue in a quote token: `ATA(quote_mint, fee_vault)`.
pub fn fee_vault_quote(quote_mint: &Pubkey) -> Pubkey {
    get_associated_token_address(&fee_vault_pda(), quote_mint)
}
pub fn referral_quote_authority(referrer: &Pubkey) -> Pubkey {
    deep_curve::referral_quote_authority(referrer).0
}
/// A referrer's token-quote share: `ATA(quote_mint, ["referral_quote", referrer])`.
pub fn referral_quote_vault(referrer: &Pubkey, quote_mint: &Pubkey) -> Pubkey {
    get_associated_token_address(&referral_quote_authority(referrer), quote_mint)
}
pub fn holder_vault(mint: &Pubkey) -> Pubkey {
    deep_curve::holder_vault_address(mint)
}
pub fn holder_vault_quote(mint: &Pubkey, quote_mint: &Pubkey) -> Pubkey {
    get_associated_token_address(&holder_vault(mint), quote_mint)
}
pub fn rewards_distributor(mint: &Pubkey, reward_mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[deep_rewards::DISTRIBUTOR_SEED, mint.as_ref(), reward_mint.as_ref()],
        &deep_rewards::ID,
    )
    .0
}
pub fn rewards_config_pda() -> Pubkey {
    Pubkey::find_program_address(&[deep_rewards::REWARDS_CONFIG_SEED], &deep_rewards::ID).0
}

// ───────────────────────────── account layouts ─────────────────────────────

/// `QuoteConfig` byte offsets (pinned by deep-curve's `quote_config_layout_is_pinned`).
pub mod qc {
    pub const VERSION: usize = 8;
    pub const BUMP: usize = 9;
    pub const QUOTE_MINT: usize = 10;
    pub const TOKEN_PROGRAM: usize = 42;
    pub const DECIMALS: usize = 74;
    pub const LAUNCHES_ENABLED: usize = 75;
    pub const INITIAL_VIRTUAL_QUOTE: usize = 76;
    pub const SOL_ROUTE_POOL: usize = 84;
    pub const MAX_RENT_SLIPPAGE_BPS: usize = 116;
    pub const ISSUER_CONTROLLED_OK: usize = 118;
    pub const RESERVED: usize = 119;
    pub const LEN: usize = deep_curve::QUOTE_CONFIG_SIZE;
}

/// BondingCurve v4 (token curves): v3 + raw `quote_mint` + `rent_quote_spent`.
pub const CURVE_QUOTE_MINT_OFFSET: usize = deep_curve::CURVE_QUOTE_MINT_OFFSET;
pub const BONDING_CURVE_V4_SIZE: usize = deep_curve::BONDING_CURVE_V4_SIZE;

/// The decoded QuoteConfig, read by offset.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct QuoteConfigRaw {
    pub version: u8,
    pub quote_mint: Pubkey,
    pub token_program: Pubkey,
    pub decimals: u8,
    pub launches_enabled: bool,
    pub initial_virtual_quote: u64,
    pub sol_route_pool: Pubkey,
    pub max_rent_slippage_bps: u16,
    pub issuer_controlled_ok: u8,
}

pub fn read_quote_config(d: &[u8]) -> QuoteConfigRaw {
    let pk = |o: usize| Pubkey::new_from_array(d[o..o + 32].try_into().unwrap());
    QuoteConfigRaw {
        version: d[qc::VERSION],
        quote_mint: pk(qc::QUOTE_MINT),
        token_program: pk(qc::TOKEN_PROGRAM),
        decimals: d[qc::DECIMALS],
        launches_enabled: d[qc::LAUNCHES_ENABLED] == 1,
        initial_virtual_quote: u64::from_le_bytes(
            d[qc::INITIAL_VIRTUAL_QUOTE..qc::INITIAL_VIRTUAL_QUOTE + 8]
                .try_into()
                .unwrap(),
        ),
        sol_route_pool: pk(qc::SOL_ROUTE_POOL),
        max_rent_slippage_bps: u16::from_le_bytes(
            d[qc::MAX_RENT_SLIPPAGE_BPS..qc::MAX_RENT_SLIPPAGE_BPS + 2]
                .try_into()
                .unwrap(),
        ),
        issuer_controlled_ok: d[qc::ISSUER_CONTROLLED_OK],
    }
}

// ───────────────────────────── deep-curve: QuoteConfig ─────────────────────────────

/// `create_quote_config(params)`: the Config admin creates the FIRST QuoteConfig of a mint
/// directly (owner decision); later changes go through the timelock. `token_program` is read
/// from the mint by the program (kept in the signature for the harness).
pub fn ix_create_quote_config(
    admin: &Pubkey,
    quote_mint: &Pubkey,
    _token_program: &Pubkey,
    p: &QuoteConfigParams,
) -> Instruction {
    ix(
        deep_curve::accounts::CreateQuoteConfig {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            admin: *admin,
            config: config_pda(),
            quote_mint: *quote_mint,
            quote_config: quote_config_pda(quote_mint),
            sol_route_pool: p.sol_route_pool,
            system_program: SYSTEM,
        }
        .to_account_metas(None),
        deep_curve::instruction::CreateQuoteConfig { params: p.clone() }.data(),
    )
}

pub fn ix_queue_quote_config_update(
    admin: &Pubkey,
    quote_mint: &Pubkey,
    p: &QuoteConfigParams,
) -> Instruction {
    ix(
        deep_curve::accounts::QueueQuoteConfigUpdate {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            admin: *admin,
            config: config_pda(),
            quote_mint: *quote_mint,
            quote_config: quote_config_pda(quote_mint),
            pending: pending_quote_config_pda(quote_mint),
            sol_route_pool: p.sol_route_pool,
            system_program: SYSTEM,
        }
        .to_account_metas(None),
        deep_curve::instruction::QueueQuoteConfigUpdate { params: p.clone() }.data(),
    )
}

/// `apply_quote_config_update()` (permissionless after the eta); `sol_route_pool` = the queued
/// route pool (the program checks it against the queue).
pub fn ix_apply_quote_config_update(quote_mint: &Pubkey, sol_route_pool: &Pubkey) -> Instruction {
    ix(
        deep_curve::accounts::ApplyQuoteConfigUpdate {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            config: config_pda(),
            quote_mint: *quote_mint,
            quote_config: quote_config_pda(quote_mint),
            pending: pending_quote_config_pda(quote_mint),
            sol_route_pool: *sol_route_pool,
        }
        .to_account_metas(None),
        deep_curve::instruction::ApplyQuoteConfigUpdate {}.data(),
    )
}

// ───────────────────────────── deep-curve: token paths ─────────────────────────────

/// The SOL `create_token` the harness built → `create_token_v2` (same arguments; the creator is
/// the SOL instruction's first account).
pub fn create_token_quoted(sol: Instruction, mint: &Pubkey, quote_mint: &Pubkey) -> Instruction {
    let creator = sol.accounts[0].pubkey;
    let curve = curve_pda(mint);
    let mpl = anchor_spl::metadata::ID;
    let mut data = deep_curve::instruction::CreateTokenV2::DISCRIMINATOR.to_vec();
    data.extend_from_slice(&sol.data[8..]);
    ix(
        deep_curve::accounts::CreateTokenV2 {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            creator,
            config: config_pda(),
            quote_config: quote_config_pda(quote_mint),
            quote_mint: *quote_mint,
            mint: *mint,
            curve,
            vault: get_associated_token_address(&curve, mint),
            quote_vault: curve_quote_vault(mint, quote_mint),
            metadata: Pubkey::find_program_address(&[b"metadata", mpl.as_ref(), mint.as_ref()], &mpl).0,
            price_update: deep_curve::pyth::SOL_USD_PRICE_UPDATE,
            fee_vault: fee_vault_pda(),
            token_program: SPL_TOKEN,
            quote_token_program: SPL_TOKEN,
            associated_token_program: ATA_PROGRAM,
            token_metadata_program: mpl,
            system_program: SYSTEM,
            rent: Pubkey::from_str_const("SysvarRent111111111111111111111111111111111"),
        }
        .to_account_metas(None),
        data,
    )
}

/// The `quote_config` account slot of `create_token_v2` (for the fake-QuoteConfig checks).
pub const CREATE_TOKEN_V2_QUOTE_CONFIG_INDEX: usize = 2;

/// The SOL `buy` / `sell` the harness built → `buy_v2` / `sell_v2` (same argument layout), with
/// the optional referral slot [referral (w), ATA(quote, referral_quote authority) (w)].
pub fn trade_quoted(
    sol: Instruction,
    mint: &Pubkey,
    quote_mint: &Pubkey,
    user: &Pubkey,
    referrer: Option<&Pubkey>,
) -> Instruction {
    let disc: &[u8] = if sol.data[..8] == *deep_curve::instruction::Buy::DISCRIMINATOR {
        deep_curve::instruction::BuyV2::DISCRIMINATOR
    } else {
        assert_eq!(sol.data[..8], *deep_curve::instruction::Sell::DISCRIMINATOR);
        deep_curve::instruction::SellV2::DISCRIMINATOR
    };
    let mut data = disc.to_vec();
    data.extend_from_slice(&sol.data[8..]);
    let curve = curve_pda(mint);
    let mut accounts = deep_curve::accounts::TradeV2 {
        event_authority: curve_event_authority(),
        program: deep_curve::ID,
        user: *user,
        config: config_pda(),
        mint: *mint,
        curve,
        vault: get_associated_token_address(&curve, mint),
        user_token: get_associated_token_address(user, mint),
        quote_mint: *quote_mint,
        quote_vault: curve_quote_vault(mint, quote_mint),
        user_quote: get_associated_token_address(user, quote_mint),
        token_program: SPL_TOKEN,
        quote_token_program: SPL_TOKEN,
        associated_token_program: ATA_PROGRAM,
        system_program: SYSTEM,
    }
    .to_account_metas(None);
    if let Some(rf) = referrer {
        accounts.push(AccountMeta::new(referral_pda(rf), false));
        accounts.push(AccountMeta::new(referral_quote_vault(rf, quote_mint), false));
    }
    ix(accounts, data)
}

/// The `quote_vault` slot of `buy_v2` / `sell_v2` (for the wrong-vault checks).
pub const TRADE_V2_QUOTE_VAULT_INDEX: usize = 7;

/// `claim_creator_fees_v2` to ATA(quote, creator).
pub fn claim_creator_quoted(
    _sol: Instruction,
    mint: &Pubkey,
    quote_mint: &Pubkey,
    creator: &Pubkey,
) -> Instruction {
    ix(
        deep_curve::accounts::ClaimCreatorFeesV2 {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            creator: *creator,
            curve: curve_pda(mint),
            quote_mint: *quote_mint,
            quote_vault: curve_quote_vault(mint, quote_mint),
            creator_quote: get_associated_token_address(creator, quote_mint),
            quote_token_program: SPL_TOKEN,
        }
        .to_account_metas(None),
        deep_curve::instruction::ClaimCreatorFeesV2 {}.data(),
    )
}

/// `sweep_protocol_fees_v2` to ATA(quote, fee_vault).
pub fn sweep_protocol_quoted(_sol: Instruction, mint: &Pubkey, quote_mint: &Pubkey) -> Instruction {
    ix(
        deep_curve::accounts::SweepProtocolFeesV2 {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            curve: curve_pda(mint),
            quote_mint: *quote_mint,
            quote_vault: curve_quote_vault(mint, quote_mint),
            fee_vault: fee_vault_pda(),
            fee_vault_quote: fee_vault_quote(quote_mint),
            quote_token_program: SPL_TOKEN,
        }
        .to_account_metas(None),
        deep_curve::instruction::SweepProtocolFeesV2 {}.data(),
    )
}

/// `sweep_holder_fees_v2` to ATA(quote, holder_vault); refused while the (mint, quote)
/// distributor does not exist.
pub fn sweep_holder_quoted(_sol: Instruction, mint: &Pubkey, quote_mint: &Pubkey) -> Instruction {
    ix(
        deep_curve::accounts::SweepHolderFeesV2 {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            curve: curve_pda(mint),
            quote_mint: *quote_mint,
            quote_vault: curve_quote_vault(mint, quote_mint),
            holder_vault: holder_vault(mint),
            distributor: rewards_distributor(mint, quote_mint),
            holder_vault_quote: holder_vault_quote(mint, quote_mint),
            quote_token_program: SPL_TOKEN,
        }
        .to_account_metas(None),
        deep_curve::instruction::SweepHolderFeesV2 {}.data(),
    )
}

/// `init_referral_quote_vault`: the referrer opens its vault for one quote mint.
pub fn ix_init_referral_quote_vault(referrer: &Pubkey, quote_mint: &Pubkey) -> Instruction {
    let a = referral_quote_authority(referrer);
    ix(
        deep_curve::accounts::InitReferralQuoteVault {
            referrer: *referrer,
            referral_quote_authority: a,
            quote_config: quote_config_pda(quote_mint),
            quote_mint: *quote_mint,
            referral_quote_vault: referral_quote_vault(referrer, quote_mint),
            quote_token_program: SPL_TOKEN,
            associated_token_program: ATA_PROGRAM,
            system_program: SYSTEM,
        }
        .to_account_metas(None),
        deep_curve::instruction::InitReferralQuoteVault {}.data(),
    )
}

/// `claim_referral_quote(close = false)`: the referrer takes its whole quote balance to
/// ATA(quote, referrer) (the vault stays open for further referrals).
pub fn claim_referral_quoted(_sol: Instruction, referrer: &Pubkey, quote_mint: &Pubkey) -> Instruction {
    ix(
        deep_curve::accounts::ClaimReferralQuote {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            referrer: *referrer,
            referral_quote_authority: referral_quote_authority(referrer),
            quote_mint: *quote_mint,
            referral_quote_vault: referral_quote_vault(referrer, quote_mint),
            referrer_quote: get_associated_token_address(referrer, quote_mint),
            quote_token_program: SPL_TOKEN,
        }
        .to_account_metas(None),
        deep_curve::instruction::ClaimReferralQuote { close: false }.data(),
    )
}

/// The DeepSwap pool `QuoteConfig.sol_route_pool` points at, as `fund_graduation` needs it.
pub struct RoutePool {
    pub pool_state: Pubkey,
    pub amm_config: Pubkey,
    pub authority: Pubkey,
    pub quote_vault: Pubkey,
    pub wsol_vault: Pubkey,
    pub observation: Pubkey,
}

/// `fund_graduation()` (permissionless): buys the graduation rent in SOL out of the migration
/// fee into `["grad_rent", mint]`; `payer` fronts the temporary WSOL account's rent (refunded).
pub fn ix_fund_graduation(
    payer: &Pubkey,
    mint: &Pubkey,
    quote_mint: &Pubkey,
    route: &RoutePool,
) -> Instruction {
    let gr = grad_rent_pda(mint);
    ix(
        deep_curve::accounts::FundGraduation {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            payer: *payer,
            curve: curve_pda(mint),
            quote_config: quote_config_pda(quote_mint),
            quote_mint: *quote_mint,
            quote_vault: curve_quote_vault(mint, quote_mint),
            grad_rent: gr,
            grad_rent_wsol: get_associated_token_address(&gr, &NATIVE_MINT),
            wsol_mint: NATIVE_MINT,
            route_pool: route.pool_state,
            route_amm_config: route.amm_config,
            amm_authority: route.authority,
            route_quote_vault: route.quote_vault,
            route_wsol_vault: route.wsol_vault,
            route_observation: route.observation,
            amm_event_authority: Pubkey::find_program_address(&[b"__event_authority"], &deep_amm::ID).0,
            cp_swap_program: deep_amm::ID,
            token_program: SPL_TOKEN,
            quote_token_program: SPL_TOKEN,
            associated_token_program: ATA_PROGRAM,
            system_program: SYSTEM,
        }
        .to_account_metas(None),
        deep_curve::instruction::FundGraduation {}.data(),
    )
}

/// `graduate_v2()` (permissionless): the (token, quote) DeepSwap pool, paid by `pool_creator`
/// with the SOL of `grad_rent`; for a Holder token the (mint, quote) distributor is the first
/// remaining account.
#[allow(clippy::too_many_arguments)]
pub fn ix_graduate_quoted(
    mint: &Pubkey,
    quote_mint: &Pubkey,
    reward_recipient: Pubkey,
    holder: bool,
    amm_config: Pubkey,
    pool_state: Pubkey,
    lp_mint: Pubkey,
    token_vault: Pubkey,
    pool_quote_vault: Pubkey,
    observation: Pubkey,
    amm_authority: Pubkey,
) -> Instruction {
    let pc = pool_creator_pda();
    let curve = curve_pda(mint);
    let (v0, v1) = if quote_mint < mint {
        (pool_quote_vault, token_vault)
    } else {
        (token_vault, pool_quote_vault)
    };
    let mut accounts = deep_curve::accounts::GraduateV2 {
        event_authority: curve_event_authority(),
        program: deep_curve::ID,
        config: config_pda(),
        fee_vault: fee_vault_pda(),
        fee_vault_quote: fee_vault_quote(quote_mint),
        mint: *mint,
        curve,
        vault: get_associated_token_address(&curve, mint),
        quote_mint: *quote_mint,
        quote_vault: curve_quote_vault(mint, quote_mint),
        reward_recipient,
        pool_creator: pc,
        grad_rent: grad_rent_pda(mint),
        creator_token: get_associated_token_address(&pc, mint),
        creator_quote: get_associated_token_address(&pc, quote_mint),
        pool_state,
        amm: deep_curve::accounts::GraduateAmmAccounts {
            amm_config,
            permission: Pubkey::find_program_address(
                &[deep_curve::raydium::PERMISSION_SEED, pc.as_ref()],
                &deep_amm::ID,
            )
            .0,
            raydium_authority: amm_authority,
            lp_mint,
            token_0_vault: v0,
            token_1_vault: v1,
            create_pool_fee: deep_curve::raydium::CREATE_POOL_FEE_RECEIVER,
            observation_state: observation,
            creator_lp_token: get_associated_token_address(&pc, &lp_mint),
            cp_swap_program: deep_amm::ID,
        },
        token_program: SPL_TOKEN,
        quote_token_program: SPL_TOKEN,
        associated_token_program: ATA_PROGRAM,
        system_program: SYSTEM,
    }
    .to_account_metas(None);
    if holder {
        accounts.push(r(rewards_distributor(mint, quote_mint)));
    }
    ix(accounts, deep_curve::instruction::GraduateV2 {}.data())
}

/// `sweep_grad_rent()` (permissionless): SOL on a used `grad_rent` PDA → fee vault.
pub fn ix_sweep_grad_rent(mint: &Pubkey) -> Instruction {
    ix(
        deep_curve::accounts::SweepGradRent {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            curve: curve_pda(mint),
            grad_rent: grad_rent_pda(mint),
            fee_vault: fee_vault_pda(),
            system_program: SYSTEM,
        }
        .to_account_metas(None),
        deep_curve::instruction::SweepGradRent {}.data(),
    )
}

// ───────────────────────────── deep-curve: splitter ─────────────────────────────

/// `distribute_token()` (permissionless, for a mint with a QuoteConfig); remaining:
/// ATA(mint, destination) (w) for each destination, in config order.
pub fn ix_distribute_token(payer: &Pubkey, mint: &Pubkey, dest_wallets: &[Pubkey]) -> Instruction {
    let mut accounts = deep_curve::accounts::DistributeToken {
        event_authority: curve_event_authority(),
        program: deep_curve::ID,
        payer: *payer,
        splitter: splitter_pda(),
        mint: *mint,
        quote_config: quote_config_pda(mint),
        splitter_mint: splitter_mint_pda(mint),
        fee_vault: fee_vault_pda(),
        vault_token: fee_vault_quote(mint),
        builder_token: get_associated_token_address(&deep_curve::BUILDER_WALLET, mint),
        token_program: SPL_TOKEN,
        system_program: SYSTEM,
    }
    .to_account_metas(None);
    accounts.extend(
        dest_wallets
            .iter()
            .map(|d| AccountMeta::new(get_associated_token_address(d, mint), false)),
    );
    ix(accounts, deep_curve::instruction::DistributeToken {}.data())
}

// ───────────────────────────── deep-rewards ─────────────────────────────

/// `init_distributor` is permissionless when `mint` was launched on deep-curve with
/// `reward_mint` as its quote: its `BondingCurve` is ONE trailing account after the
/// `InitDistributor` list (security review M-2).
pub fn ix_init_distributor_permissionless(
    authority: &Pubkey,
    mint: &Pubkey,
    reward_mint: &Pubkey,
) -> Instruction {
    let hv = holder_vault(mint);
    let mut accounts = deep_rewards::accounts::InitDistributor {
        authority: *authority,
        config: rewards_config_pda(),
        mint: *mint,
        reward_mint: *reward_mint,
        holder_vault: hv,
        distributor: rewards_distributor(mint, reward_mint),
        vault_token_account: get_associated_token_address(&hv, reward_mint),
        reward_token_program: SPL_TOKEN,
        associated_token_program: ATA_PROGRAM,
        system_program: SYSTEM,
    }
    .to_account_metas(None);
    accounts.push(r(curve_pda(mint)));
    Instruction {
        program_id: deep_rewards::ID,
        accounts,
        data: deep_rewards::instruction::InitDistributor {}.data(),
    }
}
