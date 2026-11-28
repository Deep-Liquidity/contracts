//! Harness for the multi-quote end-to-end suite (`litesvm_multi_quote_e2e.rs`).
//!
//! Every instruction is built from the programs' own `#[derive(Accounts)]` structs: the SOL
//! paths here, the multi-quote ones (`_v2`, QuoteConfig, fund_graduation, distribute_token)
//! in `names.rs`. Every step that moves value is checked against an independent expectation
//! (`deep_curve::math` for the curve, an independent V1 swap model for DeepSwap) and is
//! followed by `assert_solvent`: the curve holds EXACTLY its real reserves plus every unclaimed
//! counter (quote vault for a token curve, lamports above rent for a SOL curve).

#![allow(dead_code)]

pub mod graduation;
pub mod names;

use anchor_lang::prelude::{AccountDeserialize, AccountMeta, Pubkey};
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::{InstructionData, ToAccountMetas};
use anchor_spl::associated_token::get_associated_token_address;
use anchor_spl::token::spl_token;
use deep_curve::math::{self, REWARD_MODEL_CREATOR, REWARD_MODEL_HOLDER, REWARD_MODEL_STANDARD};
use deep_curve::{BondingCurve, ConfigParams, DestinationParams, SplitterParams};
use litesvm::types::TransactionMetadata;
use litesvm::LiteSVM;
use names::*;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

pub const SOL: u64 = 1_000_000_000;
pub const UNIT: u64 = 1_000_000;
pub const NO_DEADLINE: i64 = i64::MAX;
/// Network fee of one signature.
pub const SIG_FEE: u64 = 5_000;
pub const NOW: i64 = 1_900_000_000;
pub const START_SLOT: u64 = 50_000;
/// SOL/USD reading used for the launch fee ($120.30243981, expo -8).
pub const PYTH_PRICE: i64 = 12_030_243_981;
pub const PYTH_EXPO: i32 = -8;
pub const LAUNCH_FEE_CENTS: u16 = 200;
/// DeepSwap V1 AmmConfig #1 rates per 1e6: buy LP, buy DEEP, sell LP, sell DEEP.
pub const V1_RATES: [u64; 4] = [1_000, 2_500, 1_000, 6_500];
pub const AMM_CREATE_POOL_FEE: u64 = 150_000_000;
pub const REFERRAL_SHARE_BPS: u16 = 2_000;
pub const GRADUATE_CU: u32 = 1_400_000;
pub const MODELS: [u8; 3] = [REWARD_MODEL_STANDARD, REWARD_MODEL_CREATOR, REWARD_MODEL_HOLDER];

const BPF_LOADER_UPGRADEABLE: Pubkey =
    Pubkey::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
const COMPUTE_BUDGET: Pubkey = Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");

pub fn so_path(var: &str) -> String {
    std::env::var(var)
        .unwrap_or_else(|_| panic!("{var} is not set; run `node scripts/programs-test.mjs --sbf`"))
}

pub fn load_keypair(var: &str) -> Keypair {
    let bytes: Vec<u8> =
        serde_json::from_str(&std::fs::read_to_string(so_path(var)).expect("read keypair"))
            .unwrap();
    Keypair::try_from(bytes.as_slice()).expect("keypair")
}

pub fn cu_limit_ix(units: u32) -> Instruction {
    let mut data = vec![2u8];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction {
        program_id: COMPUTE_BUDGET,
        accounts: vec![],
        data,
    }
}

pub fn create_ata_ix(payer: &Pubkey, owner: &Pubkey, mint: &Pubkey) -> Instruction {
    Instruction {
        program_id: ATA_PROGRAM,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(get_associated_token_address(owner, mint), false),
            AccountMeta::new_readonly(*owner, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(SYSTEM, false),
            AccountMeta::new_readonly(SPL_TOKEN, false),
        ],
        data: vec![1], // CreateIdempotent
    }
}

pub fn amm_config_n(index: u16) -> Pubkey {
    Pubkey::find_program_address(&[b"amm_config", &index.to_be_bytes()], &deep_amm::ID).0
}
pub fn amm_authority() -> Pubkey {
    Pubkey::find_program_address(&[deep_curve::raydium::AUTH_SEED], &deep_amm::ID).0
}
pub fn amm_event_authority() -> Pubkey {
    Pubkey::find_program_address(&[b"__event_authority"], &deep_amm::ID).0
}
pub fn permission_pda(authority: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[deep_curve::raydium::PERMISSION_SEED, authority.as_ref()],
        &deep_amm::ID,
    )
    .0
}

/// The price account the launch fee reads (synthetic PriceUpdateV2, fully verified).
fn price_update_data(publish: i64) -> Vec<u8> {
    let mut d = deep_curve::pyth::PRICE_UPDATE_V2_DISCRIMINATOR.to_vec();
    d.extend_from_slice(&[9u8; 32]);
    d.push(1); // Full verification
    d.extend_from_slice(&deep_curve::pyth::SOL_USD_FEED_ID);
    d.extend_from_slice(&PYTH_PRICE.to_le_bytes());
    d.extend_from_slice(&1_196_361u64.to_le_bytes());
    d.extend_from_slice(&PYTH_EXPO.to_le_bytes());
    d.extend_from_slice(&publish.to_le_bytes());
    d.extend_from_slice(&(publish - 1).to_le_bytes());
    d.extend_from_slice(&PYTH_PRICE.to_le_bytes());
    d.extend_from_slice(&1_196_361u64.to_le_bytes());
    d.extend_from_slice(&1234u64.to_le_bytes());
    d.push(0);
    d
}

pub fn launch_fee() -> u64 {
    deep_curve::pyth::launch_fee_lamports(LAUNCH_FEE_CENTS, PYTH_PRICE, PYTH_EXPO).unwrap()
}

/// A launched token. `quote` is None for a SOL curve.
#[derive(Clone, Copy, Debug)]
pub struct Tok {
    pub mint: Pubkey,
    pub curve: Pubkey,
    pub vault: Pubkey,
    pub quote: Option<Pubkey>,
    pub model: u8,
}

impl Tok {
    pub fn quote_mint(&self) -> Pubkey {
        self.quote.unwrap_or(NATIVE_MINT)
    }
    pub fn quote_vault(&self) -> Pubkey {
        curve_quote_vault(&self.mint, &self.quote.expect("token-quoted curve"))
    }
}

/// A synthetic SPL quote mint whose authorities the test holds.
pub struct QuoteAsset {
    pub mint: Pubkey,
    pub mint_authority: Keypair,
    pub freeze_authority: Option<Keypair>,
    pub decimals: u8,
}

/// Every address the DeepSwap pool of a graduated token uses.
#[derive(Clone, Copy, Debug)]
pub struct PoolKeys {
    pub pool_state: Pubkey,
    pub authority: Pubkey,
    pub lp_mint: Pubkey,
    pub token_vault: Pubkey,
    pub quote_vault: Pubkey,
    pub observation: Pubkey,
    pub amm_config: Pubkey,
}

/// The graduation pool of `mint` against `quote` (WSOL for a SOL curve).
pub fn grad_pool_keys(mint: &Pubkey, quote: &Pubkey) -> PoolKeys {
    let pool_state = Pubkey::find_program_address(
        &[deep_curve::RAYDIUM_POOL_SEED, mint.as_ref()],
        &deep_curve::ID,
    )
    .0;
    amm_pool_keys(pool_state, mint, quote, amm_config_n(1))
}

pub fn amm_pool_keys(pool_state: Pubkey, mint: &Pubkey, quote: &Pubkey, cfg: Pubkey) -> PoolKeys {
    let pda = |seeds: &[&[u8]]| Pubkey::find_program_address(seeds, &deep_amm::ID).0;
    let r = deep_curve::raydium::POOL_VAULT_SEED;
    PoolKeys {
        pool_state,
        authority: amm_authority(),
        lp_mint: pda(&[deep_curve::raydium::POOL_LP_MINT_SEED, pool_state.as_ref()]),
        token_vault: pda(&[r, pool_state.as_ref(), mint.as_ref()]),
        quote_vault: pda(&[r, pool_state.as_ref(), quote.as_ref()]),
        observation: pda(&[deep_curve::raydium::OBSERVATION_SEED, pool_state.as_ref()]),
        amm_config: cfg,
    }
}

/// Fields of a deep-amm PoolState (states/pool.rs offsets).
#[derive(Clone, Copy, Debug)]
pub struct AmmPool {
    pub amm_config: Pubkey,
    pub pool_creator: Pubkey,
    pub token_0_vault: Pubkey,
    pub token_1_vault: Pubkey,
    pub lp_mint: Pubkey,
    pub token_0_mint: Pubkey,
    pub token_1_mint: Pubkey,
    pub observation: Pubkey,
    pub fees_0: u64,
    pub fees_1: u64,
    pub fee_parts: [u64; 6],
    pub creator_fee_on: u8,
    pub reward_model: u8,
    pub reward_rate: u64,
    pub fee_model: u8,
}

/// [protocol_0, protocol_1, fund_0, fund_1, creator_0, creator_1]
const POOL_FEE_OFFSETS: [usize; 6] = [341, 349, 357, 365, 397, 405];

pub fn read_pool(d: &[u8]) -> AmmPool {
    let pk = |o: usize| Pubkey::new_from_array(d[o..o + 32].try_into().unwrap());
    let u = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    let parts = POOL_FEE_OFFSETS.map(u);
    AmmPool {
        amm_config: pk(8),
        pool_creator: pk(40),
        token_0_vault: pk(72),
        token_1_vault: pk(104),
        lp_mint: pk(136),
        token_0_mint: pk(168),
        token_1_mint: pk(200),
        observation: pk(296),
        fees_0: parts[0] + parts[2] + parts[4],
        fees_1: parts[1] + parts[3] + parts[5],
        fee_parts: parts,
        creator_fee_on: d[389],
        reward_model: d[deep_amm::states::POOL_STATE_REWARD_MODEL_OFFSET],
        reward_rate: u(deep_amm::states::POOL_STATE_REWARD_RATE_SNAPSHOT_OFFSET),
        fee_model: d[deep_amm::states::POOL_STATE_FEE_MODEL_OFFSET],
    }
}

/// What one V1 swap must do, from an independent model of the V1 rules: one total fee at
/// `lp + deep + reward` (per 1e6) rounded up, taken in the QUOTE (input of a buy, output of a
/// sell); LP and reward parts floored, DEEP keeps the remainder.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct V1Expect {
    pub amount_in: u64,
    pub amount_out: u64,
    pub lp: u64,
    pub deep: u64,
    pub reward: u64,
}

pub fn v1_expect(
    base_output: bool,
    is_buy: bool,
    amount: u64,
    ri: u64,
    ro: u64,
    (l, d, r): (u64, u64, u64),
) -> V1Expect {
    let den = 1_000_000u128;
    let t = (l + d + r) as u128;
    let (a, ri, ro) = (amount as u128, ri as u128, ro as u128);
    let ceil = |n: u128, m: u128| n.div_ceil(m);
    let (amount_in, amount_out, total) = match (base_output, is_buy) {
        (false, true) => {
            let total = ceil(a * t, den);
            let net = a - total;
            (a, net * ro / (ri + net), total)
        }
        (false, false) => {
            let gross = a * ro / (ri + a);
            let total = ceil(gross * t, den);
            (a, gross - total, total)
        }
        (true, true) => {
            let swapped = ceil(ri * a, ro - a);
            let gross_in = ceil(swapped * den, den - t);
            (gross_in, a, gross_in - swapped)
        }
        (true, false) => {
            let gross = ceil(a * den, den - t);
            (ceil(ri * gross, ro - gross), a, gross - a)
        }
    };
    let lp = (total * l as u128).checked_div(t).unwrap_or(0);
    let reward = (total * r as u128).checked_div(t).unwrap_or(0);
    V1Expect {
        amount_in: amount_in as u64,
        amount_out: amount_out as u64,
        lp: lp as u64,
        deep: (total - lp - reward) as u64,
        reward: reward as u64,
    }
}

/// Everything a single test needs: the three programs, Config on the V1 schedule pointed at
/// DeepSwap AmmConfig #1 (V1), the splitter with one 100% destination, deep-rewards with a
/// root authority the test holds, a $2 launch fee and a 20% referral share.
pub struct Env {
    pub svm: LiteSVM,
    pub admin: Keypair,
    pub migration: Keypair,
    pub creator: Keypair,
    pub treasury_wallet: Keypair,
    pub fee_recipient: Keypair,
    pub rewards_admin: Keypair,
    pub root_authority: Keypair,
    pub now: i64,
    pub slot: u64,
    /// The builder's cumulative SOL total so far (for the exact 10% check).
    pub sol_distributed: u64,
}

pub fn config_params(fee_recipient: Pubkey, migration: Pubkey, amm_config: Pubkey) -> ConfigParams {
    ConfigParams {
        fee_recipient,
        migration_authority: migration,
        protocol_fee_bps: 125,
        creator_fee_bps: 0,
        migration_fee_bps: 100,
        initial_virtual_sol: 45 * SOL,
        initial_virtual_token: 1_000_000_000 * UNIT,
        curve_supply: 800_000_000 * UNIT,
        token_total_supply: 1_000_000_000 * UNIT,
        decimals: 6,
        raydium_amm_config: amm_config,
        timelock_seconds: 0,
        launch_fee_usd_cents: LAUNCH_FEE_CENTS,
        sell_protocol_fee_bps: 125,
        max_reward_bps: 500,
        referral_share_bps: REFERRAL_SHARE_BPS,
    }
}

impl Env {
    pub fn new() -> Self {
        let admin = Keypair::new();
        let mut svm = LiteSVM::new();
        svm.add_program_from_file(deep_curve::ID, so_path("DEEP_CURVE_SO"))
            .expect("load deep_curve.so");
        svm.add_program_from_file(anchor_spl::metadata::ID, so_path("MPL_TOKEN_METADATA_SO"))
            .expect("load mpl_token_metadata.so");
        svm.add_program_from_file(deep_amm::ID, so_path("DEEP_AMM_SO"))
            .expect("load deep_amm.so");
        svm.add_program_from_file(deep_rewards::ID, so_path("DEEP_REWARDS_SO"))
            .expect("load deep_rewards.so");
        // upgrade authorities: deep-curve -> admin, deep-rewards -> rewards admin
        let rewards_admin = Keypair::new();
        for (prog, auth) in [
            (deep_curve::ID, admin.pubkey()),
            (deep_rewards::ID, rewards_admin.pubkey()),
        ] {
            let pd = Pubkey::find_program_address(&[prog.as_ref()], &BPF_LOADER_UPGRADEABLE).0;
            let mut acc = svm.get_account(&pd).expect("programdata");
            acc.data[12] = 1;
            acc.data[13..45].copy_from_slice(auth.as_ref());
            svm.set_account(pd, acc).unwrap();
        }
        // WSOL native mint
        let mut mint = vec![0u8; 82];
        mint[44] = 9;
        mint[45] = 1;
        let rent = svm.minimum_balance_for_rent_exemption(82);
        svm.set_account(
            NATIVE_MINT,
            solana_account::Account {
                lamports: rent,
                data: mint,
                owner: SPL_TOKEN,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        let builder = load_keypair("BUILDER_KEYPAIR");
        assert_eq!(builder.pubkey(), deep_curve::BUILDER_WALLET);
        let rent0 = svm.minimum_balance_for_rent_exemption(0);
        svm.airdrop(&builder.pubkey(), rent0).unwrap();

        let migration = Keypair::new();
        let creator = Keypair::new();
        let treasury_wallet = Keypair::new();
        let root_authority = Keypair::new();
        for k in [&admin, &migration, &creator, &rewards_admin, &root_authority] {
            svm.airdrop(&k.pubkey(), 100 * SOL).unwrap();
        }
        svm.airdrop(&treasury_wallet.pubkey(), SOL).unwrap();
        let mut env = Env {
            svm,
            admin,
            migration,
            creator,
            treasury_wallet,
            fee_recipient: Keypair::new(),
            rewards_admin,
            root_authority,
            now: NOW,
            slot: START_SLOT,
            sol_distributed: 0,
        };
        env.warp(0);
        env.setup_deep_amm();
        let admin = env.admin.insecure_clone();
        // initialize under #0, then the V1 rollout: point at the V1 AmmConfig #1
        let p0 = config_params(env.fee_recipient.pubkey(), env.migration.pubkey(), amm_config_n(0));
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::InitializeConfig {
                admin: admin.pubkey(),
                config: config_pda(),
                treasury: Pubkey::find_program_address(&[deep_curve::TREASURY_SEED], &deep_curve::ID).0,
                program: deep_curve::ID,
                program_data: Pubkey::find_program_address(
                    &[deep_curve::ID.as_ref()],
                    &BPF_LOADER_UPGRADEABLE,
                )
                .0,
                system_program: SYSTEM,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::InitializeConfig { params: p0 }.data(),
        };
        env.send(ix, &[&admin]).expect("initialize_config");
        let p1 = config_params(env.fee_recipient.pubkey(), env.migration.pubkey(), amm_config_n(1));
        env.update_config_now(p1).expect("V1 config");
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::InitializeSplitter {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                admin: admin.pubkey(),
                config: config_pda(),
                splitter: splitter_pda(),
                fee_vault: fee_vault_pda(),
                fee_vault_wsol: get_associated_token_address(&fee_vault_pda(), &NATIVE_MINT),
                wsol_mint: NATIVE_MINT,
                token_program: SPL_TOKEN,
                associated_token_program: ATA_PROGRAM,
                system_program: SYSTEM,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::InitializeSplitter {
                params: SplitterParams {
                    destinations: vec![DestinationParams {
                        wallet: env.treasury_wallet.pubkey(),
                        bps: 10_000,
                    }],
                    min_distribute_lamports: deep_curve::DEFAULT_MIN_DISTRIBUTE_LAMPORTS,
                },
            }
            .data(),
        };
        env.send(ix, &[&admin]).expect("initialize_splitter");
        env.setup_deep_rewards();
        env
    }

    fn setup_deep_amm(&mut self) {
        let amm_admin = load_keypair("AMM_ADMIN_KEYPAIR");
        assert_eq!(amm_admin.pubkey(), deep_amm::admin::ID);
        assert_eq!(deep_amm::deep_keys::FEE_VAULT, fee_vault_pda());
        self.svm.airdrop(&amm_admin.pubkey(), 10 * SOL).unwrap();
        let cfg0 = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::CreateAmmConfig {
                owner: amm_admin.pubkey(),
                amm_config: amm_config_n(0),
                system_program: SYSTEM,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::CreateAmmConfig {
                index: 0,
                trade_fee_rate: 3_000,
                protocol_fee_rate: 333_333,
                fund_fee_rate: deep_amm::deep_keys::BUILDER_FUND_FEE_RATE,
                create_pool_fee: AMM_CREATE_POOL_FEE,
                creator_fee_rate: 0,
            }
            .data(),
        };
        let cfg1 = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::CreateAmmConfig {
                owner: amm_admin.pubkey(),
                amm_config: amm_config_n(1),
                system_program: SYSTEM,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::CreateAmmConfigV1 {
                index: 1,
                create_pool_fee: AMM_CREATE_POOL_FEE,
                buy_lp_fee_rate: V1_RATES[0],
                buy_protocol_fee_rate: V1_RATES[1],
                sell_lp_fee_rate: V1_RATES[2],
                sell_protocol_fee_rate: V1_RATES[3],
            }
            .data(),
        };
        let pc = pool_creator_pda();
        let perm = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::CreatePermissionPda {
                owner: amm_admin.pubkey(),
                permission_authority: pc,
                permission: permission_pda(&pc),
                system_program: SYSTEM,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::CreatePermissionPda {}.data(),
        };
        self.send_ixs(vec![cfg0, cfg1, perm], &[&amm_admin])
            .expect("deep-amm setup");
    }

    fn setup_deep_rewards(&mut self) {
        let admin = self.rewards_admin.insecure_clone();
        let pd = Pubkey::find_program_address(&[deep_rewards::ID.as_ref()], &BPF_LOADER_UPGRADEABLE).0;
        let ix = Instruction {
            program_id: deep_rewards::ID,
            accounts: deep_rewards::accounts::Initialize {
                admin: admin.pubkey(),
                config: rewards_config_pda(),
                pending_config: Pubkey::find_program_address(
                    &[deep_rewards::PENDING_CONFIG_SEED],
                    &deep_rewards::ID,
                )
                .0,
                program: deep_rewards::ID,
                program_data: pd,
                system_program: SYSTEM,
            }
            .to_account_metas(None),
            data: deep_rewards::instruction::Initialize {
                params: deep_rewards::RewardsConfigParams {
                    root_authority: self.root_authority.pubkey(),
                    payout_mode: deep_rewards::PAYOUT_MODE_CLAIM,
                    root_delay_seconds: deep_rewards::MIN_ROOT_DELAY_SECONDS,
                    max_proof_len: 24,
                    push_min_usd_micros: deep_rewards::DEFAULT_PUSH_MIN_USD_MICROS,
                    min_holding_usd_micros: deep_rewards::DEFAULT_MIN_HOLDING_USD_MICROS,
                    max_price_age_seconds: 120,
                    sol_usd_price_update: deep_curve::pyth::SOL_USD_PRICE_UPDATE,
                    stable_mints: vec![],
                    stray_recipient: fee_vault_pda(),
                    guardian: admin.pubkey(),
                },
            }
            .data(),
        };
        self.send(ix, &[&admin]).expect("deep-rewards initialize");
    }

    // ── time ──

    /// Moves the clock (and the slot) forward and keeps the Pyth price fresh.
    pub fn warp(&mut self, secs: i64) {
        self.now += secs;
        self.slot += (secs as u64).max(1) * 2;
        self.svm.warp_to_slot(self.slot);
        let mut clock: anchor_lang::prelude::Clock = self.svm.get_sysvar();
        clock.unix_timestamp = self.now;
        self.svm.set_sysvar(&clock);
        let data = price_update_data(self.now - 5);
        let lamports = self.svm.minimum_balance_for_rent_exemption(data.len());
        self.svm
            .set_account(
                deep_curve::pyth::SOL_USD_PRICE_UPDATE,
                solana_account::Account {
                    lamports,
                    data,
                    owner: deep_curve::pyth::RECEIVER_PROGRAM_ID,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
    }

    // ── transactions ──

    pub fn send(&mut self, ix: Instruction, signers: &[&Keypair]) -> Result<TransactionMetadata, u32> {
        self.send_ixs(vec![ix], signers)
    }

    /// Sends a transaction; on failure returns the custom error code (or u32::MAX).
    pub fn send_ixs(&mut self, ixs: Vec<Instruction>, signers: &[&Keypair]) -> Result<TransactionMetadata, u32> {
        let tx = Transaction::new_signed_with_payer(
            &ixs,
            Some(&signers[0].pubkey()),
            signers,
            self.svm.latest_blockhash(),
        );
        let r = self.svm.send_transaction(tx);
        self.svm.expire_blockhash();
        r.map_err(|f| match f.err {
            TransactionError::InstructionError(_, InstructionError::Custom(c)) => c,
            other => {
                eprintln!("non-custom failure: {other:?}\n{}", f.meta.logs.join("\n"));
                u32::MAX
            }
        })
    }

    /// Sends `ixs` expecting a failure, and checks that NOTHING moved: every account the
    /// transaction names is byte-for-byte and lamport-for-lamport unchanged, except the fee
    /// payer, which paid exactly the network fee.
    pub fn send_refused(&mut self, ixs: Vec<Instruction>, signers: &[&Keypair], what: &str) -> u32 {
        let payer = signers[0].pubkey();
        let mut keys: Vec<Pubkey> = ixs
            .iter()
            .flat_map(|i| i.accounts.iter().map(|a| a.pubkey))
            .filter(|k| *k != payer)
            .collect();
        keys.sort();
        keys.dedup();
        let before: Vec<_> = keys.iter().map(|k| self.svm.get_account(k)).collect();
        let p0 = self.lamports(&payer);
        let code = match self.send_ixs(ixs, signers) {
            Ok(_) => panic!("{what}: expected a refusal, it went through"),
            Err(c) => c,
        };
        for (k, b) in keys.iter().zip(before) {
            let a = self.svm.get_account(k);
            let same = match (&a, &b) {
                (Some(a), Some(b)) => a.lamports == b.lamports && a.data == b.data && a.owner == b.owner,
                (None, None) => true,
                (Some(a), None) | (None, Some(a)) => a.lamports == 0 && a.data.is_empty(),
            };
            assert!(same, "{what}: account {k} changed although the transaction failed");
        }
        // a failed transaction costs its payer at most the network fee
        assert!(p0 - self.lamports(&payer) <= SIG_FEE * signers.len() as u64, "{what}: fee only");
        code
    }

    pub fn update_config_now(&mut self, p: ConfigParams) -> Result<TransactionMetadata, u32> {
        let admin = self.admin.insecure_clone();
        let queue = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::QueueConfigUpdate {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                admin: admin.pubkey(),
                config: config_pda(),
                pending_config: Pubkey::find_program_address(
                    &[deep_curve::PENDING_CONFIG_SEED],
                    &deep_curve::ID,
                )
                .0,
                system_program: SYSTEM,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::QueueConfigUpdate { params: p }.data(),
        };
        let apply = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::ApplyConfigUpdate {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                config: config_pda(),
                pending_config: Pubkey::find_program_address(
                    &[deep_curve::PENDING_CONFIG_SEED],
                    &deep_curve::ID,
                )
                .0,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::ApplyConfigUpdate {}.data(),
        };
        self.send_ixs(vec![queue, apply], &[&admin])
    }

    pub fn current_params(&self) -> ConfigParams {
        config_params(self.fee_recipient.pubkey(), self.migration.pubkey(), amm_config_n(1))
    }

    pub fn user(&mut self, lamports: u64) -> Keypair {
        let k = Keypair::new();
        self.svm.airdrop(&k.pubkey(), lamports).unwrap();
        k
    }

    // ── reads ──

    pub fn lamports(&self, k: &Pubkey) -> u64 {
        self.svm.get_balance(k).unwrap_or(0)
    }

    pub fn rent_of(&self, k: &Pubkey) -> u64 {
        let len = self.svm.get_account(k).map(|a| a.data.len()).unwrap_or(0);
        self.svm.minimum_balance_for_rent_exemption(len)
    }

    pub fn exists(&self, k: &Pubkey) -> bool {
        self.svm.get_account(k).is_some_and(|a| a.lamports > 0)
    }

    pub fn load<T: AccountDeserialize>(&self, k: &Pubkey) -> T {
        let acc = self.svm.get_account(k).expect("account exists");
        T::try_deserialize(&mut acc.data.as_slice()).expect("deserialize")
    }

    /// SPL token amount at `account` (0 when it does not exist).
    pub fn amount(&self, account: &Pubkey) -> u64 {
        match self.svm.get_account(account) {
            Some(a) if a.data.len() >= 72 => u64::from_le_bytes(a.data[64..72].try_into().unwrap()),
            _ => 0,
        }
    }

    pub fn ata_amount(&self, owner: &Pubkey, mint: &Pubkey) -> u64 {
        self.amount(&get_associated_token_address(owner, mint))
    }

    pub fn mint_supply(&self, mint: &Pubkey) -> u64 {
        let d = self.svm.get_account(mint).unwrap().data;
        u64::from_le_bytes(d[36..44].try_into().unwrap())
    }

    pub fn curve(&self, t: &Tok) -> BondingCurve {
        self.load(&t.curve)
    }

    /// BondingCurve v4 `quote_mint` (default = SOL; a pre-v4 account reads as SOL).
    pub fn curve_quote_mint(&self, t: &Tok) -> Pubkey {
        let d = self.svm.get_account(&t.curve).unwrap().data;
        if d.len() >= CURVE_QUOTE_MINT_OFFSET + 32 {
            Pubkey::new_from_array(d[CURVE_QUOTE_MINT_OFFSET..CURVE_QUOTE_MINT_OFFSET + 32].try_into().unwrap())
        } else {
            Pubkey::default()
        }
    }

    pub fn quote_config(&self, quote_mint: &Pubkey) -> QuoteConfigRaw {
        let acc = self.svm.get_account(&quote_config_pda(quote_mint)).expect("QuoteConfig");
        assert_eq!(acc.owner, deep_curve::ID);
        assert_eq!(acc.data.len(), qc::LEN, "QuoteConfig size");
        read_quote_config(&acc.data)
    }

    pub fn fee_vault_revenue(&self) -> u64 {
        self.lamports(&fee_vault_pda()) - self.svm.minimum_balance_for_rent_exemption(0)
    }

    pub fn builder_paid_sol(&self) -> u64 {
        self.lamports(&deep_curve::BUILDER_WALLET) - self.svm.minimum_balance_for_rent_exemption(0)
    }

    pub fn pool(&self, k: &PoolKeys) -> AmmPool {
        read_pool(&self.svm.get_account(&k.pool_state).unwrap().data)
    }

    /// Pool reserves without accrued fees, ordered (input side, output side).
    pub fn reserves(&self, pool: &AmmPool, input_mint: &Pubkey) -> (u64, u64) {
        let v0 = self.amount(&pool.token_0_vault) - pool.fees_0;
        let v1 = self.amount(&pool.token_1_vault) - pool.fees_1;
        if *input_mint == pool.token_0_mint {
            (v0, v1)
        } else {
            (v1, v0)
        }
    }

    // ── the solvency invariant ──

    /// What a curve owes: real reserves + unclaimed creator, holder and protocol fees.
    pub fn owed(&self, t: &Tok) -> u128 {
        let c = self.curve(t);
        c.real_sol_reserves as u128
            + c.creator_fees_unclaimed as u128
            + c.holder_fees_unclaimed as u128
            + c.protocol_fees_unclaimed as u128
    }

    /// The curve holds EXACTLY what it owes: a token curve in its quote vault (and only its
    /// rent in lamports, the launch fee went straight to the fee vault), a SOL curve in
    /// lamports above its rent. Exactly, not just >=: nothing unaccounted either way.
    pub fn assert_solvent(&self, t: &Tok, step: &str) {
        let rent = self.rent_of(&t.curve);
        match t.quote {
            Some(_) => {
                assert_eq!(
                    self.amount(&t.quote_vault()) as u128,
                    self.owed(t),
                    "{step}: quote vault == real reserves + unclaimed counters"
                );
                assert_eq!(self.lamports(&t.curve), rent, "{step}: a token curve holds only its rent");
            }
            None => assert_eq!(
                self.lamports(&t.curve) as u128,
                rent as u128 + self.owed(t),
                "{step}: curve lamports == rent + real reserves + unclaimed counters"
            ),
        }
    }

    /// The weak form for steps between `fund_graduation` and `graduate`, where the curve has
    /// spent part of its migration fee: the vault still covers the pool's quote and every
    /// counter.
    pub fn assert_covers(&self, t: &Tok, lp_quote: u64, step: &str) {
        let c = self.curve(t);
        let counters = c.creator_fees_unclaimed as u128
            + c.holder_fees_unclaimed as u128
            + c.protocol_fees_unclaimed as u128;
        assert!(
            self.amount(&t.quote_vault()) as u128 >= lp_quote as u128 + counters,
            "{step}: quote vault covers the pool's quote and every counter"
        );
    }

    // ── quote assets ──

    /// A synthetic SPL quote mint (`decimals`), with a freeze authority when `freezable`.
    pub fn new_quote(&mut self, decimals: u8, freezable: bool) -> QuoteAsset {
        let mint = Keypair::new().pubkey();
        let mint_authority = Keypair::new();
        let freeze_authority = freezable.then(Keypair::new);
        let mut d = vec![0u8; 82];
        d[0..4].copy_from_slice(&1u32.to_le_bytes());
        d[4..36].copy_from_slice(mint_authority.pubkey().as_ref());
        d[44] = decimals;
        d[45] = 1;
        if let Some(f) = &freeze_authority {
            d[46..50].copy_from_slice(&1u32.to_le_bytes());
            d[50..82].copy_from_slice(f.pubkey().as_ref());
        }
        let lamports = self.svm.minimum_balance_for_rent_exemption(82);
        self.svm
            .set_account(
                mint,
                solana_account::Account {
                    lamports,
                    data: d,
                    owner: SPL_TOKEN,
                    executable: false,
                    rent_epoch: 0,
                },
            )
            .unwrap();
        self.svm.airdrop(&mint_authority.pubkey(), SOL).unwrap();
        if let Some(f) = &freeze_authority {
            self.svm.airdrop(&f.pubkey(), SOL).unwrap();
        }
        QuoteAsset {
            mint,
            mint_authority,
            freeze_authority,
            decimals,
        }
    }

    /// Mints `amount` of `q` to `owner`'s ATA (created if needed).
    pub fn fund_quote(&mut self, q: &QuoteAsset, owner: &Pubkey, amount: u64) {
        let auth = q.mint_authority.insecure_clone();
        let ata = get_associated_token_address(owner, &q.mint);
        let ixs = vec![
            create_ata_ix(&auth.pubkey(), owner, &q.mint),
            spl_token::instruction::mint_to(&SPL_TOKEN, &q.mint, &ata, &auth.pubkey(), &[], amount).unwrap(),
        ];
        self.send_ixs(ixs, &[&auth]).expect("mint quote");
    }

    /// Creates `owner`'s ATA of `mint` (idempotent), paid by a fresh funder.
    pub fn ensure_ata(&mut self, owner: &Pubkey, mint: &Pubkey) -> Pubkey {
        let funder = self.user(SOL);
        self.send(create_ata_ix(&funder.pubkey(), owner, mint), &[&funder])
            .expect("create ATA");
        get_associated_token_address(owner, mint)
    }

    pub fn wrap(&mut self, owner: &Keypair, lamports: u64) {
        let o = owner.pubkey();
        let ata = get_associated_token_address(&o, &NATIVE_MINT);
        let ixs = vec![
            create_ata_ix(&o, &o, &NATIVE_MINT),
            anchor_lang::solana_program::system_instruction::transfer(&o, &ata, lamports),
            spl_token::instruction::sync_native(&SPL_TOKEN, &ata).unwrap(),
        ];
        self.send_ixs(ixs, &[owner]).expect("wrap SOL");
    }

    /// The default DEEP-like QuoteConfig params (route pool filled in by the caller).
    pub fn quote_params(&self, route: Pubkey, initial_virtual_quote: u64) -> QuoteConfigParams {
        QuoteConfigParams {
            launches_enabled: true,
            initial_virtual_quote,
            sol_route_pool: route,
            max_rent_slippage_bps: 500,
            issuer_controlled_ok: 0,
        }
    }

    pub fn create_quote_config(&mut self, q: &Pubkey, p: &QuoteConfigParams) -> Result<TransactionMetadata, u32> {
        let admin = self.admin.insecure_clone();
        self.send(ix_create_quote_config(&admin.pubkey(), q, &SPL_TOKEN, p), &[&admin])
    }

    // ── curve instructions (SOL account lists from the program's own structs) ──

    pub fn ix_create_token(&self, creator: &Pubkey, mint: &Pubkey, model: u8, reward_bps: u16) -> Instruction {
        let curve = curve_pda(mint);
        let mpl = anchor_spl::metadata::ID;
        Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::CreateToken {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                creator: *creator,
                config: config_pda(),
                mint: *mint,
                curve,
                vault: get_associated_token_address(&curve, mint),
                metadata: Pubkey::find_program_address(&[b"metadata", mpl.as_ref(), mint.as_ref()], &mpl).0,
                price_update: deep_curve::pyth::SOL_USD_PRICE_UPDATE,
                token_program: SPL_TOKEN,
                associated_token_program: ATA_PROGRAM,
                token_metadata_program: mpl,
                system_program: SYSTEM,
                rent: "SysvarRent111111111111111111111111111111111".parse().unwrap(),
            }
            .to_account_metas(None),
            data: deep_curve::instruction::CreateToken {
                name: "Deep Quote".to_string(),
                symbol: "DQ".to_string(),
                uri: "https://example.invalid/deep.json".to_string(),
                reward_model: model,
                reward_bps,
                max_launch_fee_lamports: u64::MAX,
            }
            .data(),
        }
    }

    /// Launches a token of `model` (Standard: 0 bps, else `reward_bps`) on `quote` (None = SOL)
    /// and checks the launch: the launch fee is charged in SOL exactly once (accrued on a SOL
    /// curve; paid straight to the fee vault for a token curve, whose counters stay at 0), the
    /// curve records its quote and starts at the quote's initial virtual reserve.
    pub fn launch(&mut self, quote: Option<&Pubkey>, model: u8, reward_bps: u16) -> Tok {
        let mint = Keypair::new();
        let creator = self.creator.insecure_clone();
        let bps = if model == REWARD_MODEL_STANDARD { 0 } else { reward_bps };
        let mut ix = self.ix_create_token(&creator.pubkey(), &mint.pubkey(), model, bps);
        if let Some(q) = quote {
            ix = create_token_quoted(ix, &mint.pubkey(), q);
        }
        let v0 = self.lamports(&fee_vault_pda());
        self.send_ixs(vec![cu_limit_ix(400_000), ix], &[&creator, &mint])
            .expect("create_token");
        let curve = curve_pda(&mint.pubkey());
        let t = Tok {
            mint: mint.pubkey(),
            curve,
            vault: get_associated_token_address(&curve, &mint.pubkey()),
            quote: quote.copied(),
            model,
        };
        let c = self.curve(&t);
        assert_eq!((c.reward_model, c.creator_fee_bps), (model, bps));
        match quote {
            None => {
                assert_eq!(c.protocol_fees_unclaimed, launch_fee(), "SOL curve accrues the launch fee");
                assert_eq!(self.lamports(&fee_vault_pda()), v0);
                assert_eq!(c.virtual_sol_reserves, 45 * SOL);
                assert_eq!(self.curve_quote_mint(&t), Pubkey::default(), "SOL curve quote_mint");
            }
            Some(q) => {
                assert_eq!(c.protocol_fees_unclaimed, 0, "the SOL launch fee never touches a token curve");
                assert_eq!(self.lamports(&fee_vault_pda()) - v0, launch_fee(), "launch fee in SOL to the fee vault");
                assert_eq!(self.curve_quote_mint(&t), *q);
                assert_eq!(c.virtual_sol_reserves, self.quote_config(q).initial_virtual_quote);
                assert_eq!(self.svm.get_account(&curve).unwrap().data.len(), BONDING_CURVE_V4_SIZE);
                let vault: anchor_spl::token::TokenAccount = self.load(&t.quote_vault());
                assert_eq!((vault.mint, vault.owner, vault.amount), (*q, curve, 0));
            }
        }
        self.assert_solvent(&t, "launch");
        t
    }

    fn trade_accounts(&self, t: &Tok, user: &Pubkey) -> Vec<AccountMeta> {
        deep_curve::accounts::Trade {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            user: *user,
            config: config_pda(),
            mint: t.mint,
            curve: t.curve,
            vault: t.vault,
            user_token: get_associated_token_address(user, &t.mint),
            token_program: SPL_TOKEN,
            associated_token_program: ATA_PROGRAM,
            system_program: SYSTEM,
        }
        .to_account_metas(None)
    }

    /// buy (is_buy) or sell instruction, with the quote accounts and the referral slot.
    pub fn ix_trade(&self, t: &Tok, user: &Pubkey, is_buy: bool, amount: u64, referrer: Option<&Pubkey>) -> Instruction {
        let data = if is_buy {
            deep_curve::instruction::Buy { sol_in: amount, min_tokens_out: 0, deadline: NO_DEADLINE }.data()
        } else {
            deep_curve::instruction::Sell { tokens_in: amount, min_sol_out: 0, deadline: NO_DEADLINE }.data()
        };
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts: self.trade_accounts(t, user),
            data,
        };
        match t.quote {
            Some(q) => trade_quoted(ix, &t.mint, &q, user, referrer),
            None => {
                let mut ix = ix;
                if let Some(rf) = referrer {
                    ix.accounts.push(AccountMeta::new(referral_pda(rf), false));
                }
                ix
            }
        }
    }

    /// A trader with SOL for fees, `quote` of the curve's quote (SOL or tokens) and an empty
    /// token ATA (so later trades cost exactly the network fee in SOL).
    pub fn trader(&mut self, t: &Tok, quote_amount: u64, qa: Option<&QuoteAsset>) -> Keypair {
        let k = match t.quote {
            None => self.user(quote_amount + 10 * SOL),
            Some(_) => self.user(10 * SOL),
        };
        if let Some(q) = qa {
            self.fund_quote(q, &k.pubkey(), quote_amount);
        }
        self.send(create_ata_ix(&k.pubkey(), &k.pubkey(), &t.mint), &[&k])
            .expect("token ATA");
        k
    }

    /// What the referral account of `referrer` holds for this quote (claimable).
    pub fn referral_balance(&self, referrer: &Pubkey, t: &Tok) -> u64 {
        match t.quote {
            Some(q) => self.amount(&referral_quote_vault(referrer, &q)),
            None => {
                let rent = self.svm.minimum_balance_for_rent_exemption(deep_curve::REFERRAL_SIZE);
                self.lamports(&referral_pda(referrer)).saturating_sub(rent)
            }
        }
    }

    fn quote_balance(&self, owner: &Pubkey, t: &Tok) -> u64 {
        match t.quote {
            Some(q) => self.ata_amount(owner, &q),
            None => self.lamports(owner),
        }
    }

    /// One curve trade at the exact `deep_curve::math` quote: the trader pays / receives
    /// exactly the quote (and nothing else; on a token curve SOL moves only for the network
    /// fee), the reserves move to the quoted next state, the fee is routed by the token's
    /// reward model, an approved referrer gets exactly its share of DEEP's part, and the curve
    /// stays exactly solvent. Returns (quote amount moved, tokens moved).
    pub fn trade(&mut self, t: &Tok, user: &Keypair, is_buy: bool, amount: u64, referrer: Option<&Pubkey>) -> (u64, u64) {
        let c = self.curve(t);
        let share = self.load::<deep_curve::Config>(&config_pda()).referral_share_bps;
        let (fees, next, quote_moved, tokens_moved) = if is_buy {
            let q = math::quote_buy(&c.to_math(), amount, &c.fees(true), 0).expect("quote_buy");
            (q.fees, q.next, q.sol_in, q.tokens_out)
        } else {
            let q = math::quote_sell(&c.to_math(), amount, &c.fees(false), 0).expect("quote_sell");
            (q.fees, q.next, q.sol_out, amount)
        };
        let routing = math::route_fees(c.reward_model, &fees).unwrap();
        let referral = match referrer {
            Some(_) => math::referral_split(fees.protocol, share).unwrap().referral,
            None => 0,
        };
        let u = user.pubkey();
        let (q0, tok0, sol0) = (self.quote_balance(&u, t), self.ata_amount(&u, &t.mint), self.lamports(&u));
        let ref0 = referrer.map(|r| self.referral_balance(r, t)).unwrap_or(0);
        let ix = self.ix_trade(t, &u, is_buy, amount, referrer);
        self.send(ix, &[user]).expect("curve trade at the exact quote");

        let (q1, tok1, sol1) = (self.quote_balance(&u, t), self.ata_amount(&u, &t.mint), self.lamports(&u));
        match (t.quote.is_some(), is_buy) {
            (true, true) => assert_eq!(q0 - q1, quote_moved, "quote paid"),
            (true, false) => assert_eq!(q1 - q0, quote_moved, "quote received"),
            (false, true) => assert_eq!(q0 - q1, quote_moved + SIG_FEE, "SOL paid"),
            (false, false) => assert_eq!(q1 + SIG_FEE - q0, quote_moved, "SOL received"),
        }
        if t.quote.is_some() {
            assert_eq!(sol0 - sol1, SIG_FEE, "a token-curve trade costs only the network fee in SOL");
        }
        if is_buy {
            assert_eq!(tok1 - tok0, tokens_moved, "tokens received");
        } else {
            assert_eq!(tok0 - tok1, tokens_moved, "tokens paid");
        }
        let a = self.curve(t);
        assert_eq!(
            (a.virtual_sol_reserves, a.virtual_token_reserves, a.real_sol_reserves, a.real_token_reserves, a.complete),
            (next.virtual_sol_reserves, next.virtual_token_reserves, next.real_sol_reserves, next.real_token_reserves, next.complete),
            "reserves"
        );
        assert_eq!(a.creator_fees_unclaimed - c.creator_fees_unclaimed, routing.creator, "creator part");
        assert_eq!(a.holder_fees_unclaimed - c.holder_fees_unclaimed, routing.holder, "holder part");
        assert_eq!(
            a.protocol_fees_unclaimed - c.protocol_fees_unclaimed,
            routing.protocol - referral,
            "DEEP part net of the referral"
        );
        if let Some(r) = referrer {
            assert_eq!(self.referral_balance(r, t) - ref0, referral, "referral share");
        }
        self.assert_solvent(t, if is_buy { "buy" } else { "sell" });
        (quote_moved, tokens_moved)
    }

    // ── claims and sweeps ──

    pub fn ix_claim_creator(&self, t: &Tok) -> Instruction {
        let creator = self.creator.pubkey();
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::ClaimCreatorFees {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                creator,
                curve: t.curve,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::ClaimCreatorFees {}.data(),
        };
        match t.quote {
            Some(q) => claim_creator_quoted(ix, &t.mint, &q, &creator),
            None => ix,
        }
    }

    pub fn ix_sweep_protocol(&self, t: &Tok) -> Instruction {
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::SweepProtocolFees {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                curve: t.curve,
                fee_vault: fee_vault_pda(),
            }
            .to_account_metas(None),
            data: deep_curve::instruction::SweepProtocolFees {}.data(),
        };
        match t.quote {
            Some(q) => sweep_protocol_quoted(ix, &t.mint, &q),
            None => ix,
        }
    }

    pub fn ix_sweep_holder(&self, t: &Tok) -> Instruction {
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::SweepHolderFees {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                curve: t.curve,
                holder_vault: holder_vault(&t.mint),
            }
            .to_account_metas(None),
            data: deep_curve::instruction::SweepHolderFees {}.data(),
        };
        match t.quote {
            Some(q) => sweep_holder_quoted(ix, &t.mint, &q),
            None => ix,
        }
    }

    /// The creator claims; exactly the counter moves to the creator. Returns the amount.
    pub fn claim_creator(&mut self, t: &Tok) -> u64 {
        let owed = self.curve(t).creator_fees_unclaimed;
        let creator = self.creator.insecure_clone();
        let b0 = self.quote_balance(&creator.pubkey(), t);
        let ix = self.ix_claim_creator(t);
        self.send(ix, &[&creator]).expect("claim_creator_fees");
        let got = self.quote_balance(&creator.pubkey(), t) + if t.quote.is_none() { SIG_FEE } else { 0 } - b0;
        assert_eq!(got, owed, "the creator gets exactly the counter");
        assert_eq!(self.curve(t).creator_fees_unclaimed, 0);
        self.assert_solvent(t, "claim_creator_fees");
        owed
    }

    /// A stranger sweeps DEEP's part to the fee vault (SOL) or ATA(quote, fee_vault).
    pub fn sweep_protocol(&mut self, t: &Tok) -> u64 {
        let owed = self.curve(t).protocol_fees_unclaimed;
        let dest = match t.quote {
            Some(q) => fee_vault_quote(&q),
            None => fee_vault_pda(),
        };
        let read = |e: &Env| if t.quote.is_some() { e.amount(&dest) } else { e.lamports(&dest) };
        let b0 = read(self);
        let anyone = self.user(SOL);
        let ix = self.ix_sweep_protocol(t);
        self.send(ix, &[&anyone]).expect("sweep_protocol_fees");
        assert_eq!(read(self) - b0, owed, "DEEP's part reaches the fee vault exactly");
        assert_eq!(self.curve(t).protocol_fees_unclaimed, 0);
        self.assert_solvent(t, "sweep_protocol_fees");
        owed
    }

    /// A stranger sweeps the holders' part to the holder vault (SOL) or ATA(quote, holder_vault).
    pub fn sweep_holder(&mut self, t: &Tok) -> u64 {
        let owed = self.curve(t).holder_fees_unclaimed;
        let dest = match t.quote {
            Some(q) => holder_vault_quote(&t.mint, &q),
            None => holder_vault(&t.mint),
        };
        let read = |e: &Env| if t.quote.is_some() { e.amount(&dest) } else { e.lamports(&dest) };
        let b0 = read(self);
        let anyone = self.user(SOL);
        let ix = self.ix_sweep_holder(t);
        self.send(ix, &[&anyone]).expect("sweep_holder_fees");
        assert_eq!(read(self) - b0, owed, "the holders' part reaches the holder vault exactly");
        assert_eq!(self.curve(t).holder_fees_unclaimed, 0);
        self.assert_solvent(t, "sweep_holder_fees");
        owed
    }

    // ── referral ──

    /// Opens and approves `referrer`'s referral account (and, for a token quote, its quote
    /// vault ATA, created permissionlessly).
    pub fn approved_referrer(&mut self, quote: Option<&Pubkey>) -> Keypair {
        let referrer = self.user(SOL);
        let rp = referrer.pubkey();
        let init = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::InitReferral {
                referrer: rp,
                referral: referral_pda(&rp),
                system_program: SYSTEM,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::InitReferral {}.data(),
        };
        self.send(init, &[&referrer]).expect("init_referral");
        let admin = self.admin.insecure_clone();
        let approve = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::SetReferralApproved {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                admin: admin.pubkey(),
                config: config_pda(),
                referral: referral_pda(&rp),
            }
            .to_account_metas(None),
            data: deep_curve::instruction::SetReferralApproved { referrer: rp, approved: true }.data(),
        };
        self.send(approve, &[&admin]).expect("approve referral");
        if let Some(q) = quote {
            self.send(ix_init_referral_quote_vault(&rp, q), &[&referrer])
                .expect("init_referral_quote_vault");
            self.ensure_ata(&rp, q);
        }
        referrer
    }

    /// The referrer claims everything its referral account holds for this quote.
    pub fn claim_referral(&mut self, referrer: &Keypair, t: &Tok) -> u64 {
        let rp = referrer.pubkey();
        let owed = self.referral_balance(&rp, t);
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::ClaimReferral {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                referrer: rp,
                referral: referral_pda(&rp),
            }
            .to_account_metas(None),
            data: deep_curve::instruction::ClaimReferral {}.data(),
        };
        let ix = match t.quote {
            Some(q) => claim_referral_quoted(ix, &rp, &q),
            None => ix,
        };
        let b0 = self.quote_balance(&rp, t);
        self.send(ix, &[referrer]).expect("claim_referral");
        let got = self.quote_balance(&rp, t) + if t.quote.is_none() { SIG_FEE } else { 0 } - b0;
        assert_eq!(got, owed, "the referrer gets exactly what accrued");
        assert_eq!(self.referral_balance(&rp, t), 0, "nothing left behind");
        owed
    }

    // ── graduation ──

    /// Buys the rest of the curve (capped by the program) so it completes.
    pub fn complete(&mut self, t: &Tok, qa: Option<&QuoteAsset>) -> Keypair {
        let budget = match t.quote {
            None => 1_000 * SOL,
            Some(_) => self.quote_config(&t.quote.unwrap()).initial_virtual_quote * 30,
        };
        let whale = self.trader(t, budget * 2, qa);
        self.trade(t, &whale, true, budget, None);
        assert!(self.curve(t).complete, "curve complete");
        whale
    }

    /// Graduates a completed SOL curve (unchanged path) and checks it exactly as before the
    /// multi-quote work: pool funded with the allocation, LP burned, temporary accounts closed,
    /// the 0.15 SOL create-pool fee charged to the fee vault's WSOL ATA, the rest of the
    /// migration fee to the fee vault. Counters must have been swept/claimed first.
    pub fn graduate_sol(&mut self, t: &Tok) -> PoolKeys {
        let c = self.curve(t);
        assert_eq!((c.protocol_fees_unclaimed, c.holder_fees_unclaimed), (0, 0), "sweep first");
        let alloc = math::graduation_allocation(&c.to_math(), c.migration_fee_bps).unwrap();
        let k = grad_pool_keys(&t.mint, &NATIVE_MINT);
        let pc = pool_creator_pda();
        let recipient = deep_curve::reward_recipient_address(&c);
        let (v0, v1) = if NATIVE_MINT < t.mint { (k.quote_vault, k.token_vault) } else { (k.token_vault, k.quote_vault) };
        let mut accounts = deep_curve::accounts::Graduate {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            config: config_pda(),
            fee_vault: fee_vault_pda(),
            mint: t.mint,
            curve: t.curve,
            vault: t.vault,
            reward_recipient: recipient,
            pool_creator: pc,
            creator_token: get_associated_token_address(&pc, &t.mint),
            wsol_mint: NATIVE_MINT,
            creator_wsol: get_associated_token_address(&pc, &NATIVE_MINT),
            creator_lp_token: get_associated_token_address(&pc, &k.lp_mint),
            pool_state: k.pool_state,
            amm_config: amm_config_n(1),
            permission: permission_pda(&pc),
            raydium_authority: k.authority,
            lp_mint: k.lp_mint,
            token_0_vault: v0,
            token_1_vault: v1,
            create_pool_fee: deep_curve::raydium::CREATE_POOL_FEE_RECEIVER,
            observation_state: k.observation,
            cp_swap_program: deep_amm::ID,
            token_program: SPL_TOKEN,
            associated_token_program: ATA_PROGRAM,
            system_program: SYSTEM,
        }
        .to_account_metas(None);
        if c.reward_model == REWARD_MODEL_HOLDER {
            accounts[5].is_writable = true; // reward_recipient = holder vault
        }
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts,
            data: deep_curve::instruction::Graduate {}.data(),
        };
        let fee0 = self.amount(&deep_curve::raydium::CREATE_POOL_FEE_RECEIVER);
        let rev0 = self.fee_vault_revenue();
        let cranker = self.user(SOL);
        self.send_ixs(vec![cu_limit_ix(GRADUATE_CU), ix], &[&cranker])
            .expect("graduate (SOL)");
        assert_eq!(self.lamports(&cranker.pubkey()), SOL - SIG_FEE, "the sender pays the network fee only");
        let create_fee = self.amount(&deep_curve::raydium::CREATE_POOL_FEE_RECEIVER) - fee0;
        assert_eq!(create_fee, AMM_CREATE_POOL_FEE, "a SOL graduation still pays the create-pool fee");
        self.check_pool_after_graduation(t, &k, &alloc, recipient);
        let costs = create_fee
            + self.rent_of(&k.pool_state)
            + self.rent_of(&k.observation)
            + self.rent_of(&k.lp_mint)
            + self.rent_of(&k.token_vault)
            + self.rent_of(&k.quote_vault);
        assert_eq!(
            self.fee_vault_revenue() - rev0,
            alloc.migration_fee - costs,
            "the migration fee minus the pool costs reaches the fee vault, to the lamport"
        );
        self.assert_solvent(t, "graduate");
        self.warp(1);
        k
    }

    /// The parts of a graduation that are the same for every quote.
    pub fn check_pool_after_graduation(
        &self,
        t: &Tok,
        k: &PoolKeys,
        alloc: &math::GraduationAllocation,
        recipient: Pubkey,
    ) {
        let pc = pool_creator_pda();
        let c = self.curve(t);
        assert!(c.graduated && c.complete);
        assert_eq!(c.pool, k.pool_state);
        assert_eq!(c.real_sol_reserves, 0);
        assert_eq!(
            (self.amount(&k.token_vault), self.amount(&k.quote_vault)),
            (alloc.lp_tokens, alloc.lp_sol),
            "the pool holds exactly the allocation"
        );
        assert_eq!(self.mint_supply(&k.lp_mint), 0, "LP burned");
        assert_eq!(self.amount(&t.vault), 0, "no token left in the curve vault");
        for temp in [
            get_associated_token_address(&pc, &t.mint),
            get_associated_token_address(&pc, &t.quote_mint()),
            get_associated_token_address(&pc, &NATIVE_MINT),
            get_associated_token_address(&pc, &k.lp_mint),
        ] {
            assert!(!self.exists(&temp), "temporary account {temp} closed");
        }
        assert_eq!(self.lamports(&pc), 0, "the pool payer is empty");
        let pool = self.pool(k);
        assert_eq!(pool.amm_config, amm_config_n(1));
        assert_eq!(pool.fee_model, 1, "a V1 pool");
        assert_eq!(pool.reward_model, t.model);
        assert_eq!(pool.pool_creator, recipient);
        let quote_is_0 = pool.token_0_mint == t.quote_mint();
        assert_eq!(pool.creator_fee_on, if quote_is_0 { 1 } else { 2 }, "fees taken in the quote");
        let bps = c.creator_fee_bps as u64;
        assert_eq!(pool.reward_rate, if t.model == REWARD_MODEL_STANDARD { 0 } else { bps * 100 });
    }

    // ── DeepSwap ──

    pub fn ix_swap(&self, base_output: bool, trader: &Pubkey, k: &PoolKeys, pool: &AmmPool, input_mint: &Pubkey, a: u64, b: u64) -> Instruction {
        let zero_for_one = *input_mint == pool.token_0_mint;
        let (im, om, iv, ov) = if zero_for_one {
            (pool.token_0_mint, pool.token_1_mint, pool.token_0_vault, pool.token_1_vault)
        } else {
            (pool.token_1_mint, pool.token_0_mint, pool.token_1_vault, pool.token_0_vault)
        };
        Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::Swap {
                event_authority: amm_event_authority(),
                program: deep_amm::ID,
                payer: *trader,
                authority: k.authority,
                amm_config: pool.amm_config,
                pool_state: k.pool_state,
                input_token_account: get_associated_token_address(trader, &im),
                output_token_account: get_associated_token_address(trader, &om),
                input_vault: iv,
                output_vault: ov,
                input_token_program: SPL_TOKEN,
                output_token_program: SPL_TOKEN,
                input_token_mint: im,
                output_token_mint: om,
                observation_state: pool.observation,
            }
            .to_account_metas(None),
            data: if base_output {
                deep_amm::instruction::SwapBaseOutput { max_amount_in: a, amount_out: b }.data()
            } else {
                deep_amm::instruction::SwapBaseInput { amount_in: a, minimum_amount_out: b }.data()
            },
        }
    }

    /// The rates the pool charges on this side: the config's LP and DEEP rates and the
    /// pool's own reward rate.
    fn live_rates(&self, k: &PoolKeys, is_buy: bool) -> (u64, u64, u64) {
        let pool = self.pool(k);
        let cfg: deep_amm::states::AmmConfig = self.load(&pool.amm_config);
        let (l, d) = if is_buy {
            (cfg.buy_lp_fee_rate, cfg.buy_protocol_fee_rate)
        } else {
            (cfg.sell_lp_fee_rate, cfg.sell_protocol_fee_rate)
        };
        let r = if pool.reward_model == REWARD_MODEL_STANDARD { 0 } else { pool.reward_rate };
        (l, d, r)
    }

    /// One swap on a V1 pool whose quote is `quote` at the exact independent quote; checks the
    /// trader's balances, the fee accumulators (DEEP and reward on the quote side only), the
    /// reserves and `k`. A `buy` pays the quote.
    pub fn checked_swap(&mut self, trader: &Keypair, k: &PoolKeys, token: &Pubkey, quote: &Pubkey, base_output: bool, is_buy: bool, amount: u64) -> V1Expect {
        let tp = trader.pubkey();
        let input = if is_buy { *quote } else { *token };
        let pool = self.pool(k);
        let (ri, ro) = self.reserves(&pool, &input);
        let e = v1_expect(base_output, is_buy, amount, ri, ro, self.live_rates(k, is_buy));
        let (q0, t0) = (self.ata_amount(&tp, quote), self.ata_amount(&tp, token));
        let ix = if base_output {
            self.ix_swap(true, &tp, k, &pool, &input, e.amount_in, amount)
        } else {
            self.ix_swap(false, &tp, k, &pool, &input, amount, e.amount_out)
        };
        self.send(ix, &[trader]).expect("V1 swap at the exact quote");
        let (q1, t1) = (self.ata_amount(&tp, quote), self.ata_amount(&tp, token));
        if is_buy {
            assert_eq!((q0 - q1, t1 - t0), (e.amount_in, e.amount_out), "buy amounts");
        } else {
            assert_eq!((t0 - t1, q1 - q0), (e.amount_in, e.amount_out), "sell amounts");
        }
        let after = self.pool(k);
        let (qp, qc, tp_, tc) = if pool.token_0_mint == *quote { (0, 4, 1, 5) } else { (1, 5, 0, 4) };
        assert_eq!(after.fee_parts[qp] - pool.fee_parts[qp], e.deep, "DEEP part in the quote");
        assert_eq!(after.fee_parts[qc] - pool.fee_parts[qc], e.reward, "reward part in the quote");
        assert_eq!((after.fee_parts[tp_], after.fee_parts[tc]), (0, 0), "no fee in the token");
        assert_eq!((after.fee_parts[2], after.fee_parts[3]), (0, 0), "no fund fee");
        let (ri2, ro2) = self.reserves(&after, &input);
        if is_buy {
            assert_eq!((ri2, ro2), (ri + e.amount_in - e.deep - e.reward, ro - e.amount_out));
        } else {
            assert_eq!((ri2, ro2), (ri + e.amount_in, ro - e.amount_out - e.deep - e.reward));
        }
        assert!(ri2 as u128 * ro2 as u128 >= ri as u128 * ro as u128, "k never decreases");
        e
    }

    /// `collect_protocol_fee_to_vault`: DEEP's pool fees go to the fee vault's ATAs; returns
    /// the quote-side amount (checked exactly).
    pub fn collect_protocol_to_vault(&mut self, k: &PoolKeys, quote: &Pubkey) -> u64 {
        let pool = self.pool(k);
        let fv = fee_vault_pda();
        let (r0, r1) = (
            self.ensure_ata(&fv, &pool.token_0_mint),
            self.ensure_ata(&fv, &pool.token_1_mint),
        );
        let owed = if pool.token_0_mint == *quote { pool.fee_parts[0] } else { pool.fee_parts[1] };
        let dest = fee_vault_quote(quote);
        let b0 = self.amount(&dest);
        let ix = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::CollectProtocolFeeToVault {
                authority: k.authority,
                pool_state: k.pool_state,
                amm_config: pool.amm_config,
                token_0_vault: pool.token_0_vault,
                token_1_vault: pool.token_1_vault,
                vault_0_mint: pool.token_0_mint,
                vault_1_mint: pool.token_1_mint,
                recipient_token_0_account: r0,
                recipient_token_1_account: r1,
                token_program: SPL_TOKEN,
                token_program_2022: anchor_spl::token_2022::ID,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::CollectProtocolFeeToVault {}.data(),
        };
        let anyone = self.user(SOL);
        self.send(ix, &[&anyone]).expect("collect_protocol_fee_to_vault");
        assert_eq!(self.amount(&dest) - b0, owed, "DEEP's pool fees reach the vault exactly");
        let after = self.pool(k);
        assert_eq!((after.fee_parts[0], after.fee_parts[1]), (0, 0));
        owed
    }

    /// `collect_creator_fee_permissionless`: the pool's reward part goes to its recorded
    /// recipient's quote ATA (the holder vault's = the distributor's token vault for a Holder
    /// pool). Returns the amount (checked exactly).
    pub fn collect_reward(&mut self, k: &PoolKeys, quote: &Pubkey) -> u64 {
        let pool = self.pool(k);
        let recipient = pool.pool_creator;
        let owed = if pool.token_0_mint == *quote { pool.fee_parts[4] } else { pool.fee_parts[5] };
        let b0 = self.ata_amount(&recipient, quote);
        let payer = self.user(SOL);
        let (m0, m1) = (pool.token_0_mint, pool.token_1_mint);
        let ix = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::CollectCreatorFeePermissionless {
                payer: payer.pubkey(),
                creator: recipient,
                authority: k.authority,
                pool_state: k.pool_state,
                token_0_vault: pool.token_0_vault,
                token_1_vault: pool.token_1_vault,
                vault_0_mint: m0,
                vault_1_mint: m1,
                creator_token_0: get_associated_token_address(&recipient, &m0),
                creator_token_1: get_associated_token_address(&recipient, &m1),
                token_0_program: SPL_TOKEN,
                token_1_program: SPL_TOKEN,
                associated_token_program: ATA_PROGRAM,
                system_program: SYSTEM,
                amm_config: pool.amm_config,
                creator_fee_share: Pubkey::find_program_address(
                    &[b"creator_fee_share", recipient.as_ref(), pool.amm_config.as_ref()],
                    &deep_amm::ID,
                )
                .0,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::CollectCreatorFeePermissionless {}.data(),
        };
        self.send_ixs(vec![cu_limit_ix(400_000), ix], &[&payer])
            .expect("collect the reward");
        assert_eq!(self.ata_amount(&recipient, quote) - b0, owed, "reward collected exactly");
        let after = self.pool(k);
        assert_eq!((after.fee_parts[4], after.fee_parts[5]), (0, 0));
        owed
    }

    // ── deep-rewards ──

    /// One round for `holders` (claimant, share): propose (root authority), wait the root
    /// delay, activate (anyone), every holder claims; the distributor's balance drains to
    /// exactly 0 and each holder receives exactly its leaf.
    pub fn rewards_round(&mut self, mint: &Pubkey, reward_mint: &Pubkey, holders: &[(Keypair, u64)]) {
        use deep_rewards::merkle::{leaf_hash, proof_of, root_of};
        let dist = rewards_distributor(mint, reward_mint);
        let hv = holder_vault(mint);
        let token_vault = get_associated_token_address(&hv, reward_mint);
        let d: deep_rewards::Distributor = self.load(&dist);
        let is_sol = *reward_mint == NATIVE_MINT;
        let available = if is_sol { self.lamports(&hv) - d.vault_reserve } else { self.amount(&token_vault) };
        let total: u64 = holders.iter().map(|h| h.1).sum();
        assert_eq!(total, available, "the round distributes exactly the vault's balance");
        let base = d.max_total_claim;
        let entries: Vec<(Pubkey, u64)> = holders.iter().map(|(k, a)| (k.pubkey(), base + a)).collect();
        let leaves: Vec<[u8; 32]> = entries.iter().map(|(c, a)| leaf_hash(&dist, c, *a)).collect();
        let root = root_of(&leaves).unwrap();
        let ra = self.root_authority.insecure_clone();
        let propose = Instruction {
            program_id: deep_rewards::ID,
            accounts: deep_rewards::accounts::ProposeRoot {
                root_authority: ra.pubkey(),
                config: rewards_config_pda(),
                distributor: dist,
                holder_vault: hv,
                token_vault,
            }
            .to_account_metas(None),
            data: deep_rewards::instruction::ProposeRoot {
                root,
                max_total_claim: base + total,
                snapshot_slot: self.slot,
                data_hash: [7; 32],
            }
            .data(),
        };
        self.send(propose, &[&ra]).expect("propose_root");
        self.warp(deep_rewards::MIN_ROOT_DELAY_SECONDS as i64);
        let activate = Instruction {
            program_id: deep_rewards::ID,
            accounts: deep_rewards::accounts::ActivateRoot { distributor: dist, holder_vault: hv, token_vault }
                .to_account_metas(None),
            data: deep_rewards::instruction::ActivateRoot {}.data(),
        };
        let anyone = self.user(SOL);
        self.send(activate, &[&anyone]).expect("activate_root");
        for (i, (holder, amount)) in holders.iter().enumerate() {
            let h = holder.pubkey();
            let status = Pubkey::find_program_address(&[deep_rewards::CLAIM_SEED, dist.as_ref(), h.as_ref()], &deep_rewards::ID).0;
            let proof = proof_of(&leaves, i);
            let ix = if is_sol {
                Instruction {
                    program_id: deep_rewards::ID,
                    accounts: deep_rewards::accounts::ClaimSol {
                        claimant: h,
                        config: rewards_config_pda(),
                        distributor: dist,
                        holder_vault: hv,
                        claim_status: status,
                        system_program: SYSTEM,
                    }
                    .to_account_metas(None),
                    data: deep_rewards::instruction::ClaimSol { cumulative_amount: entries[i].1, proof }.data(),
                }
            } else {
                self.ensure_ata(&h, reward_mint);
                Instruction {
                    program_id: deep_rewards::ID,
                    accounts: deep_rewards::accounts::ClaimToken {
                        claimant: h,
                        config: rewards_config_pda(),
                        distributor: dist,
                        holder_vault: hv,
                        reward_mint: *reward_mint,
                        token_vault,
                        claimant_token: get_associated_token_address(&h, reward_mint),
                        claim_status: status,
                        token_program: SPL_TOKEN,
                        system_program: SYSTEM,
                    }
                    .to_account_metas(None),
                    data: deep_rewards::instruction::ClaimToken { cumulative_amount: entries[i].1, proof }.data(),
                }
            };
            let before = if is_sol { self.lamports(&hv) } else { self.amount(&token_vault) };
            let got0 = if is_sol { 0 } else { self.ata_amount(&h, reward_mint) };
            self.send(ix, &[holder]).expect("claim");
            let after = if is_sol { self.lamports(&hv) } else { self.amount(&token_vault) };
            assert_eq!(before - after, *amount, "the vault pays exactly the leaf");
            if !is_sol {
                assert_eq!(self.ata_amount(&h, reward_mint) - got0, *amount, "the holder receives exactly the leaf");
            }
        }
        let left = if is_sol { self.lamports(&hv) - d.vault_reserve } else { self.amount(&token_vault) };
        assert_eq!(left, 0, "the distributor drained to exactly 0");
    }

    // ── splitter ──

    /// SOL `distribute`: the builder gets exactly floor(10% of the cumulative total) minus
    /// what it already had, the destination the rest, and the vault (with its WSOL ATA) is
    /// empty afterwards.
    pub fn distribute_sol(&mut self) {
        let wsol = get_associated_token_address(&fee_vault_pda(), &NATIVE_MINT);
        let rev = self.fee_vault_revenue() + self.amount(&wsol);
        let b0 = self.builder_paid_sol();
        let t0 = self.lamports(&self.treasury_wallet.pubkey());
        let cranker = self.user(SOL);
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts: {
                let mut a = deep_curve::accounts::Distribute {
                    event_authority: curve_event_authority(),
                    program: deep_curve::ID,
                    payer: cranker.pubkey(),
                    splitter: splitter_pda(),
                    fee_vault: fee_vault_pda(),
                    fee_vault_wsol: wsol,
                    wsol_unwrap: Pubkey::find_program_address(&[deep_curve::WSOL_UNWRAP_SEED], &deep_curve::ID).0,
                    wsol_mint: NATIVE_MINT,
                    builder: deep_curve::BUILDER_WALLET,
                    token_program: SPL_TOKEN,
                    system_program: SYSTEM,
                }
                .to_account_metas(None);
                a.push(AccountMeta::new(self.treasury_wallet.pubkey(), false));
                a
            },
            data: deep_curve::instruction::Distribute {}.data(),
        };
        self.send_ixs(vec![cu_limit_ix(400_000), ix], &[&cranker]).expect("distribute");
        let cum = self.sol_distributed + rev;
        let builder = cum / 10 - self.sol_distributed / 10;
        assert_eq!(self.builder_paid_sol() - b0, builder, "builder exactly 10% (cumulative floor)");
        assert_eq!(self.lamports(&self.treasury_wallet.pubkey()) - t0, rev - builder, "90% to the destination");
        assert_eq!((self.fee_vault_revenue(), self.amount(&wsol)), (0, 0), "the vault is empty");
        self.sol_distributed = cum;
    }

    /// `distribute_token(mint)`: same rule per mint. `distributed_before` is this mint's
    /// cumulative total before the call; returns the new cumulative total.
    pub fn distribute_token(&mut self, mint: &Pubkey, distributed_before: u64) -> u64 {
        let rev = self.amount(&fee_vault_quote(mint));
        let builder_ata = get_associated_token_address(&deep_curve::BUILDER_WALLET, mint);
        let dest = self.treasury_wallet.pubkey();
        let (b0, t0) = (self.amount(&builder_ata), self.ata_amount(&dest, mint));
        let cranker = self.user(SOL);
        let ix = ix_distribute_token(&cranker.pubkey(), mint, &[dest]);
        self.send_ixs(vec![cu_limit_ix(400_000), ix], &[&cranker]).expect("distribute_token");
        let cum = distributed_before + rev;
        let builder = cum / 10 - distributed_before / 10;
        assert_eq!(self.amount(&builder_ata) - b0, builder, "builder exactly 10% (cumulative floor per mint)");
        assert_eq!(self.ata_amount(&dest, mint) - t0, rev - builder, "90% to the destination's ATA");
        assert_eq!(self.amount(&fee_vault_quote(mint)), 0, "ATA(mint, fee_vault) is empty");
        let sm = self.svm.get_account(&splitter_mint_pda(mint)).expect("SplitterMint");
        assert_eq!(sm.owner, deep_curve::ID);
        let paid = self.load::<deep_curve::SplitterMint>(&splitter_mint_pda(mint)).builder_paid_total;
        assert_eq!(paid, cum / 10, "SplitterMint tracks the cumulative builder total");
        cum
    }
}

pub fn holder_pick(model: u8) -> u16 {
    match model {
        REWARD_MODEL_STANDARD => 0,
        REWARD_MODEL_CREATOR => 100,
        _ => 150,
    }
}
