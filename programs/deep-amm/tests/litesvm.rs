//! LiteSVM integration tests of deep-amm's multi-quote paths (docs/MULTI_QUOTE.md section 5):
//! the compiled `deep_amm.so` and `deep_rewards.so` with SPL Token and the ATA program
//! (bundled with LiteSVM).
//!
//! * the 0.15 SOL create-pool fee is waived for deep-curve's graduation payer on a pair
//!   without WSOL, and only then;
//! * `initialize_v1` opens a Holder pool on a token quote (DEEP) once the (token, quote)
//!   deep-rewards distributor exists, created permissionlessly through deep-curve's
//!   `QuoteConfig` of the quote.
//!
//! deep-curve itself is not loaded: its graduation payer is a PDA only deep-curve signs for,
//! so these tests turn signature verification off and send as that address; its
//! `QuoteConfig` is written with the documented layout (owner deep-curve).
//!
//! Requires the `litesvm-tests` feature and DEEP_AMM_SO / DEEP_REWARDS_SO /
//! AMM_ADMIN_KEYPAIR (the throwaway admin compiled into deep_amm.so);
//! `node scripts/programs-test.mjs --sbf` sets this up inside Docker.

use anchor_lang::prelude::Pubkey;
use anchor_lang::solana_program::instruction::{AccountMeta, Instruction};
use anchor_lang::solana_program::system_instruction;
use anchor_lang::{InstructionData, ToAccountMetas};
use anchor_spl::associated_token::get_associated_token_address_with_program_id;
use anchor_spl::token::spl_token;
use deep_amm::deep_keys::{GRADUATION_PAYER, MAX_CREATE_POOL_FEE};
use deep_amm::states::CreatorFeeOn;
use litesvm::types::TransactionMetadata;
use litesvm::LiteSVM;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_message::Message;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

const SOL: u64 = 1_000_000_000;
const UNIT: u64 = 1_000_000;
const TOKEN: Pubkey = anchor_spl::token::ID;
const ATA_PROGRAM: Pubkey = anchor_spl::associated_token::ID;
const SYSTEM: Pubkey = anchor_lang::system_program::ID;
const WSOL: Pubkey = spl_token::native_mint::ID;
const RENT_SYSVAR: Pubkey = Pubkey::from_str_const("SysvarRent111111111111111111111111111111111");
const COMPUTE_BUDGET: Pubkey = Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");
const BPF_LOADER_UPGRADEABLE: Pubkey =
    Pubkey::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
const V1_RATES: [u64; 4] = [1_000, 2_500, 1_000, 6_500];
const CONFIG_INDEX: u16 = 1;
const REWARD_MODEL_STANDARD: u8 = 0;
const REWARD_MODEL_HOLDER: u8 = 2;

fn code(e: deep_amm::error::ErrorCode) -> u32 {
    6000 + e as u32
}

fn env_path(var: &str) -> String {
    std::env::var(var)
        .unwrap_or_else(|_| panic!("{var} is not set; run `node scripts/programs-test.mjs --sbf`"))
}

fn load_keypair(var: &str) -> Keypair {
    let bytes: Vec<u8> =
        serde_json::from_str(&std::fs::read_to_string(env_path(var)).expect("read keypair")).unwrap();
    Keypair::try_from(bytes.as_slice()).expect("keypair")
}

fn ata(owner: &Pubkey, mint: &Pubkey) -> Pubkey {
    get_associated_token_address_with_program_id(owner, mint, &TOKEN)
}

fn amm_pda(seeds: &[&[u8]]) -> Pubkey {
    Pubkey::find_program_address(seeds, &deep_amm::ID).0
}

fn amm_config() -> Pubkey {
    amm_pda(&[b"amm_config", &CONFIG_INDEX.to_be_bytes()])
}

fn cu_limit_ix(units: u32) -> Instruction {
    let mut data = vec![2u8];
    data.extend_from_slice(&units.to_le_bytes());
    Instruction {
        program_id: COMPUTE_BUDGET,
        accounts: vec![],
        data,
    }
}

/// Every address of the pool of (`a`, `b`) under the test AmmConfig.
struct Pool {
    m0: Pubkey,
    m1: Pubkey,
    state: Pubkey,
    lp_mint: Pubkey,
    v0: Pubkey,
    v1: Pubkey,
    observation: Pubkey,
}

impl Pool {
    fn of(a: &Pubkey, b: &Pubkey) -> Self {
        let (m0, m1) = if a < b { (*a, *b) } else { (*b, *a) };
        let cfg = amm_config();
        let state = amm_pda(&[b"pool", cfg.as_ref(), m0.as_ref(), m1.as_ref()]);
        Pool {
            m0,
            m1,
            state,
            lp_mint: amm_pda(&[b"pool_lp_mint", state.as_ref()]),
            v0: amm_pda(&[b"pool_vault", state.as_ref(), m0.as_ref()]),
            v1: amm_pda(&[b"pool_vault", state.as_ref(), m1.as_ref()]),
            observation: amm_pda(&[b"observation", state.as_ref()]),
        }
    }

    /// The `creator_fee_on` that names `quote` as the quote side.
    fn quote_on(&self, quote: &Pubkey) -> CreatorFeeOn {
        if *quote == self.m0 {
            CreatorFeeOn::OnlyToken0
        } else {
            CreatorFeeOn::OnlyToken1
        }
    }

    /// Initial amounts in (m0, m1) order from the amounts of `a` and `b`.
    fn amounts(&self, a: (&Pubkey, u64), b: (&Pubkey, u64)) -> (u64, u64) {
        if *a.0 == self.m0 {
            (a.1, b.1)
        } else {
            (b.1, a.1)
        }
    }

    /// deep-amm `initialize_with_permission_v1` (the graduation instruction) paid by `payer`.
    fn with_permission_v1_ix(
        &self,
        payer: &Pubkey,
        creator: &Pubkey,
        amounts: (u64, u64),
        on: CreatorFeeOn,
        reward_model: u8,
        reward_rate: u64,
    ) -> Instruction {
        Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::InitializeWithPermission {
                payer: *payer,
                creator: *creator,
                amm_config: amm_config(),
                authority: amm_pda(&[deep_amm::AUTH_SEED.as_bytes()]),
                pool_state: self.state,
                token_0_mint: self.m0,
                token_1_mint: self.m1,
                lp_mint: self.lp_mint,
                payer_token_0: ata(payer, &self.m0),
                payer_token_1: ata(payer, &self.m1),
                payer_lp_token: ata(payer, &self.lp_mint),
                token_0_vault: self.v0,
                token_1_vault: self.v1,
                create_pool_fee: deep_amm::create_pool_fee_reveiver::ID,
                observation_state: self.observation,
                permission: amm_pda(&[b"permission", payer.as_ref()]),
                token_program: TOKEN,
                token_0_program: TOKEN,
                token_1_program: TOKEN,
                associated_token_program: ATA_PROGRAM,
                system_program: SYSTEM,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::InitializeWithPermissionV1 {
                init_amount_0: amounts.0,
                init_amount_1: amounts.1,
                open_time: 0,
                creator_fee_on: on,
                reward_model,
                reward_rate,
            }
            .data(),
        }
    }

    /// deep-amm `initialize_v1` (permissionless) by `creator`.
    fn initialize_v1_ix(
        &self,
        creator: &Pubkey,
        amounts: (u64, u64),
        on: CreatorFeeOn,
        reward_model: u8,
        reward_rate: u64,
    ) -> Instruction {
        Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::Initialize {
                creator: *creator,
                amm_config: amm_config(),
                authority: amm_pda(&[deep_amm::AUTH_SEED.as_bytes()]),
                pool_state: self.state,
                token_0_mint: self.m0,
                token_1_mint: self.m1,
                lp_mint: self.lp_mint,
                creator_token_0: ata(creator, &self.m0),
                creator_token_1: ata(creator, &self.m1),
                creator_lp_token: ata(creator, &self.lp_mint),
                token_0_vault: self.v0,
                token_1_vault: self.v1,
                create_pool_fee: deep_amm::create_pool_fee_reveiver::ID,
                observation_state: self.observation,
                token_program: TOKEN,
                token_0_program: TOKEN,
                token_1_program: TOKEN,
                associated_token_program: ATA_PROGRAM,
                system_program: SYSTEM,
                rent: RENT_SYSVAR,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::InitializeV1 {
                init_amount_0: amounts.0,
                init_amount_1: amounts.1,
                open_time: 0,
                creator_fee_on: on,
                reward_model,
                reward_rate,
            }
            .data(),
        }
    }
}

/// The V1 fields of a PoolState, read at the published offsets.
fn read_pool(env: &Env, pool: &Pool) -> (Pubkey, u8, u8, u8, u64) {
    let d = env.svm.get_account(&pool.state).expect("pool exists").data;
    assert_eq!(d.len(), deep_amm::states::PoolState::LEN);
    let rate = deep_amm::states::POOL_STATE_REWARD_RATE_SNAPSHOT_OFFSET;
    (
        Pubkey::new_from_array(d[40..72].try_into().unwrap()),
        d[389],
        d[deep_amm::states::POOL_STATE_FEE_MODEL_OFFSET],
        d[deep_amm::states::POOL_STATE_REWARD_MODEL_OFFSET],
        u64::from_le_bytes(d[rate..rate + 8].try_into().unwrap()),
    )
}

struct Env {
    svm: LiteSVM,
    /// Mint authority of every test mint; pays setup transactions.
    payer: Keypair,
}

impl Env {
    /// deep_amm.so and deep_rewards.so loaded, the WSOL mint, a V1 AmmConfig with the
    /// 0.15 SOL create-pool fee and the create-pool fee receiver (the fee vault's WSOL ATA).
    /// Signature verification is OFF, so a transaction can be sent as the graduation payer.
    fn new() -> Self {
        let mut svm = LiteSVM::new().with_sigverify(false);
        svm.add_program_from_file(deep_amm::ID, env_path("DEEP_AMM_SO"))
            .expect("load deep_amm.so");
        svm.add_program_from_file(deep_rewards::ID, env_path("DEEP_REWARDS_SO"))
            .expect("load deep_rewards.so");
        let mut mint = vec![0u8; 82];
        mint[44] = 9;
        mint[45] = 1;
        let rent = svm.minimum_balance_for_rent_exemption(82);
        svm.set_account(
            WSOL,
            solana_account::Account {
                lamports: rent,
                data: mint,
                owner: TOKEN,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        let mut clock: anchor_lang::prelude::Clock = svm.get_sysvar();
        clock.unix_timestamp = 1_800_000_000;
        svm.set_sysvar(&clock);
        let payer = Keypair::new();
        svm.airdrop(&payer.pubkey(), 100 * SOL).unwrap();
        let mut env = Env { svm, payer };

        let admin = load_keypair("AMM_ADMIN_KEYPAIR");
        assert_eq!(admin.pubkey(), deep_amm::admin::ID);
        env.svm.airdrop(&admin.pubkey(), 10 * SOL).unwrap();
        let ix = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::CreateAmmConfig {
                owner: admin.pubkey(),
                amm_config: amm_config(),
                system_program: SYSTEM,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::CreateAmmConfigV1 {
                index: CONFIG_INDEX,
                create_pool_fee: MAX_CREATE_POOL_FEE,
                buy_lp_fee_rate: V1_RATES[0],
                buy_protocol_fee_rate: V1_RATES[1],
                sell_lp_fee_rate: V1_RATES[2],
                sell_protocol_fee_rate: V1_RATES[3],
            }
            .data(),
        };
        env.send(vec![ix], &[&admin]).expect("create the V1 AmmConfig");
        // the create-pool fee receiver: ATA(WSOL, fee vault), compiled into deep_amm.so
        let receiver = ata(&deep_amm::deep_keys::FEE_VAULT, &WSOL);
        assert_eq!(receiver, deep_amm::create_pool_fee_reveiver::ID);
        let p = env.payer.insecure_clone();
        let ix = env.ix_create_ata(&deep_amm::deep_keys::FEE_VAULT, &WSOL);
        env.send(vec![ix], &[&p]).expect("fee receiver");
        env
    }

    fn send(&mut self, ixs: Vec<Instruction>, signers: &[&Keypair]) -> Result<TransactionMetadata, u32> {
        let tx = Transaction::new_signed_with_payer(
            &ixs,
            Some(&signers[0].pubkey()),
            signers,
            self.svm.latest_blockhash(),
        );
        self.submit(tx)
    }

    /// Sends `ixs` with `payer` as fee payer and only signer, without a signature (the VM
    /// does not verify them): how a test acts as deep-curve's graduation PDA.
    fn send_as(&mut self, payer: &Pubkey, ixs: Vec<Instruction>) -> Result<TransactionMetadata, u32> {
        let msg = Message::new_with_blockhash(&ixs, Some(payer), &self.svm.latest_blockhash());
        let mut tx = Transaction::new_unsigned(msg);
        tx.signatures = vec![Default::default(); tx.message.header.num_required_signatures as usize];
        self.submit(tx)
    }

    fn submit(&mut self, tx: Transaction) -> Result<TransactionMetadata, u32> {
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

    fn lamports(&self, k: &Pubkey) -> u64 {
        self.svm.get_balance(k).unwrap_or(0)
    }

    fn token_amount(&self, account: &Pubkey) -> u64 {
        match self.svm.get_account(account) {
            Some(a) if a.data.len() >= 72 => u64::from_le_bytes(a.data[64..72].try_into().unwrap()),
            _ => 0,
        }
    }

    fn ix_create_ata(&self, owner: &Pubkey, mint: &Pubkey) -> Instruction {
        Instruction {
            program_id: ATA_PROGRAM,
            accounts: vec![
                AccountMeta::new(self.payer.pubkey(), true),
                AccountMeta::new(ata(owner, mint), false),
                AccountMeta::new_readonly(*owner, false),
                AccountMeta::new_readonly(*mint, false),
                AccountMeta::new_readonly(SYSTEM, false),
                AccountMeta::new_readonly(TOKEN, false),
            ],
            data: vec![1], // CreateIdempotent
        }
    }

    fn create_mint(&mut self) -> Pubkey {
        let mint = Keypair::new();
        let p = self.payer.insecure_clone();
        let rent = self.svm.minimum_balance_for_rent_exemption(82);
        let ixs = vec![
            system_instruction::create_account(&p.pubkey(), &mint.pubkey(), rent, 82, &TOKEN),
            spl_token::instruction::initialize_mint2(&TOKEN, &mint.pubkey(), &p.pubkey(), None, 6)
                .unwrap(),
        ];
        self.send(ixs, &[&p, &mint]).expect("create mint");
        mint.pubkey()
    }

    /// Mints `amount` of `mint` to `owner`'s ATA (created if needed).
    fn fund(&mut self, owner: &Pubkey, mint: &Pubkey, amount: u64) {
        let p = self.payer.insecure_clone();
        let ixs = vec![
            self.ix_create_ata(owner, mint),
            spl_token::instruction::mint_to(&TOKEN, mint, &ata(owner, mint), &p.pubkey(), &[], amount)
                .unwrap(),
        ];
        self.send(ixs, &[&p]).expect("fund tokens");
    }

    /// Wraps `lamports` into `owner`'s WSOL ATA (created if needed), paid by the setup payer.
    fn fund_wsol(&mut self, owner: &Pubkey, lamports: u64) {
        let p = self.payer.insecure_clone();
        let to = ata(owner, &WSOL);
        let ixs = vec![
            self.ix_create_ata(owner, &WSOL),
            system_instruction::transfer(&p.pubkey(), &to, lamports),
            spl_token::instruction::sync_native(&TOKEN, &to).unwrap(),
        ];
        self.send(ixs, &[&p]).expect("fund WSOL");
    }

    /// The create-pool fee receiver's lamports and WSOL balance.
    fn fee_receiver(&self) -> (u64, u64) {
        let r = deep_amm::create_pool_fee_reveiver::ID;
        (self.lamports(&r), self.token_amount(&r))
    }
}

/// Multi-quote curves (docs/MULTI_QUOTE.md section 4): the graduation of a token-quoted curve
/// (deep-curve's graduation payer, a pair with no WSOL side) pays no create-pool fee. A SOL
/// graduation pays the 0.15 SOL as before, and so does every other pool creation of a pair
/// without WSOL: a permissioned payer and the permissionless `initialize_v1`.
#[test]
fn create_pool_fee_is_waived_only_for_a_graduation_without_wsol() {
    let mut env = Env::new();
    let deep = env.create_mint();
    let fee = MAX_CREATE_POOL_FEE;
    let amounts = |pool: &Pool, base: &Pubkey, quote: &Pubkey, quote_amount: u64| {
        pool.amounts((base, 200_000_000 * UNIT), (quote, quote_amount))
    };
    env.svm.airdrop(&GRADUATION_PAYER, 10 * SOL).unwrap();

    // 1. graduation of a DEEP-quoted token: waived. The payer only funds rent.
    let t1 = env.create_mint();
    env.fund(&GRADUATION_PAYER, &t1, 200_000_000 * UNIT);
    env.fund(&GRADUATION_PAYER, &deep, 50_000 * UNIT);
    let p1 = Pool::of(&t1, &deep);
    let (r0, w0) = env.fee_receiver();
    let g0 = env.lamports(&GRADUATION_PAYER);
    let ix = p1.with_permission_v1_ix(
        &GRADUATION_PAYER,
        &Pubkey::new_unique(),
        amounts(&p1, &t1, &deep, 50_000 * UNIT),
        p1.quote_on(&deep),
        REWARD_MODEL_STANDARD,
        0,
    );
    env.send_as(&GRADUATION_PAYER, vec![cu_limit_ix(400_000), ix])
        .expect("graduation of a DEEP-quoted token");
    assert_eq!(env.fee_receiver(), (r0, w0), "no create-pool fee");
    let spent = g0 - env.lamports(&GRADUATION_PAYER);
    assert!(spent < fee, "only rent and the network fee ({spent} lamports)");
    assert_eq!(read_pool(&env, &p1).2, 1, "a V1 pool");

    // 2. a SOL graduation still pays exactly the fee
    let t2 = env.create_mint();
    env.fund(&GRADUATION_PAYER, &t2, 200_000_000 * UNIT);
    env.fund_wsol(&GRADUATION_PAYER, 2 * SOL);
    let p2 = Pool::of(&t2, &WSOL);
    let ix = p2.with_permission_v1_ix(
        &GRADUATION_PAYER,
        &Pubkey::new_unique(),
        amounts(&p2, &t2, &WSOL, 2 * SOL),
        p2.quote_on(&WSOL),
        REWARD_MODEL_STANDARD,
        0,
    );
    env.send_as(&GRADUATION_PAYER, vec![cu_limit_ix(400_000), ix])
        .expect("SOL graduation");
    assert_eq!(env.fee_receiver(), (r0 + fee, w0 + fee), "a SOL graduation pays 0.15 SOL");

    // 3. any other permissioned payer pays on a pair without WSOL
    let admin = load_keypair("AMM_ADMIN_KEYPAIR");
    let user = Keypair::new();
    env.svm.airdrop(&user.pubkey(), 10 * SOL).unwrap();
    let ix = Instruction {
        program_id: deep_amm::ID,
        accounts: deep_amm::accounts::CreatePermissionPda {
            owner: admin.pubkey(),
            permission_authority: user.pubkey(),
            permission: amm_pda(&[b"permission", user.pubkey().as_ref()]),
            system_program: SYSTEM,
        }
        .to_account_metas(None),
        data: deep_amm::instruction::CreatePermissionPda {}.data(),
    };
    env.send(vec![ix], &[&admin]).expect("permission for the user");
    let t3 = env.create_mint();
    env.fund(&user.pubkey(), &t3, 200_000_000 * UNIT);
    env.fund(&user.pubkey(), &deep, 100_000 * UNIT);
    let p3 = Pool::of(&t3, &deep);
    let ix = p3.with_permission_v1_ix(
        &user.pubkey(),
        &user.pubkey(),
        amounts(&p3, &t3, &deep, 50_000 * UNIT),
        p3.quote_on(&deep),
        REWARD_MODEL_STANDARD,
        0,
    );
    env.send(vec![cu_limit_ix(400_000), ix], &[&user])
        .expect("permissioned pool of a DEEP pair");
    assert_eq!(env.fee_receiver(), (r0 + 2 * fee, w0 + 2 * fee), "a permissioned payer pays");

    // 4. and the permissionless initialize_v1 pays on a pair without WSOL
    let t4 = env.create_mint();
    env.fund(&user.pubkey(), &t4, 200_000_000 * UNIT);
    let p4 = Pool::of(&t4, &deep);
    let ix = p4.initialize_v1_ix(
        &user.pubkey(),
        amounts(&p4, &t4, &deep, 50_000 * UNIT),
        p4.quote_on(&deep),
        REWARD_MODEL_STANDARD,
        0,
    );
    env.send(vec![cu_limit_ix(400_000), ix], &[&user])
        .expect("initialize_v1 of a DEEP pair");
    assert_eq!(env.fee_receiver(), (r0 + 3 * fee, w0 + 3 * fee), "initialize_v1 pays");
}

// ───────────── Holder Rewards on a token quote ─────────────

fn rewards_config_pda() -> Pubkey {
    Pubkey::find_program_address(&[deep_rewards::REWARDS_CONFIG_SEED], &deep_rewards::ID).0
}

fn rewards_distributor(mint: &Pubkey, reward_mint: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(
        &[deep_rewards::DISTRIBUTOR_SEED, mint.as_ref(), reward_mint.as_ref()],
        &deep_rewards::ID,
    )
    .0
}

/// Initializes deep-rewards' RewardsConfig (its upgrade authority set to a fresh admin).
fn setup_deep_rewards(env: &mut Env) {
    let admin = Keypair::new();
    env.svm.airdrop(&admin.pubkey(), 10 * SOL).unwrap();
    let pd = Pubkey::find_program_address(&[deep_rewards::ID.as_ref()], &BPF_LOADER_UPGRADEABLE).0;
    let mut acc = env.svm.get_account(&pd).expect("deep-rewards programdata");
    acc.data[12] = 1;
    acc.data[13..45].copy_from_slice(admin.pubkey().as_ref());
    env.svm.set_account(pd, acc).unwrap();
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
                root_authority: Keypair::new().pubkey(),
                payout_mode: deep_rewards::PAYOUT_MODE_CLAIM,
                root_delay_seconds: deep_rewards::MIN_ROOT_DELAY_SECONDS,
                max_proof_len: 24,
                push_min_usd_micros: deep_rewards::DEFAULT_PUSH_MIN_USD_MICROS,
                min_holding_usd_micros: deep_rewards::DEFAULT_MIN_HOLDING_USD_MICROS,
                max_price_age_seconds: 120,
                sol_usd_price_update: deep_rewards::pyth::SOL_USD_PRICE_UPDATE,
                stable_mints: vec![],
                stray_recipient: deep_amm::deep_keys::FEE_VAULT,
                guardian: admin.pubkey(),
            },
        }
        .data(),
    };
    env.send(vec![ix], &[&admin]).expect("deep-rewards initialize");
}

/// deep-curve's v4 `BondingCurve` of `mint` quoted in `quote_mint` (docs/MULTI_QUOTE.md
/// section 2 layout: mint at 8, raw quote mint at 196, 236 bytes), written at its PDA and owned
/// by deep-curve, as `create_token_v2` on an approved quote leaves it.
fn launch_on_deep_curve(env: &mut Env, mint: &Pubkey, quote_mint: &Pubkey) -> Pubkey {
    let key = Pubkey::find_program_address(
        &[deep_rewards::BONDING_CURVE_SEED, mint.as_ref()],
        &deep_rewards::DEEP_CURVE_PROGRAM_ID,
    )
    .0;
    assert_eq!(deep_rewards::DEEP_CURVE_PROGRAM_ID, deep_amm::deep_keys::DEEP_CURVE_PROGRAM_ID);
    let mut data = vec![0u8; deep_rewards::BONDING_CURVE_V4_SIZE];
    data[..8].copy_from_slice(&deep_rewards::BONDING_CURVE_DISCRIMINATOR);
    data[8..40].copy_from_slice(mint.as_ref());
    data[196..228].copy_from_slice(quote_mint.as_ref());
    let lamports = env.svm.minimum_balance_for_rent_exemption(data.len());
    env.svm
        .set_account(
            key,
            solana_account::Account {
                lamports,
                data,
                owner: deep_rewards::DEEP_CURVE_PROGRAM_ID,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    key
}

/// deep-rewards `init_distributor(mint, reward_mint)` by `authority`, with deep-curve's
/// `BondingCurve` of `mint` as the remaining account (the permissionless path).
fn init_distributor_ix(authority: &Pubkey, mint: &Pubkey, reward_mint: &Pubkey, curve: Pubkey) -> Instruction {
    let hv = deep_amm::deep_keys::holder_vault_address(mint);
    let mut accounts = deep_rewards::accounts::InitDistributor {
        authority: *authority,
        config: rewards_config_pda(),
        mint: *mint,
        reward_mint: *reward_mint,
        holder_vault: hv,
        distributor: rewards_distributor(mint, reward_mint),
        vault_token_account: ata(&hv, reward_mint),
        reward_token_program: TOKEN,
        associated_token_program: ATA_PROGRAM,
        system_program: SYSTEM,
    }
    .to_account_metas(None);
    accounts.push(AccountMeta::new_readonly(curve, false));
    Instruction {
        program_id: deep_rewards::ID,
        accounts,
        data: deep_rewards::instruction::InitDistributor {}.data(),
    }
}

/// Multi-quote curves (docs/MULTI_QUOTE.md sections 5 and 6): anyone opens a Holder Rewards
/// pool quoted in DEEP once the (token, DEEP) distributor exists, and anyone can create that
/// distributor because the token was launched on deep-curve with DEEP as its quote (its
/// `BondingCurve`). Without the
/// distributor, or with another token's, the pool is refused, exactly as before.
#[test]
fn holder_pool_on_a_deep_quote_needs_its_distributor() {
    let mut env = Env::new();
    setup_deep_rewards(&mut env);
    let deep = env.create_mint();
    let token = env.create_mint();
    let user = Keypair::new();
    env.svm.airdrop(&user.pubkey(), 10 * SOL).unwrap();
    env.fund(&user.pubkey(), &token, 200_000_000 * UNIT);
    env.fund(&user.pubkey(), &deep, 100_000 * UNIT);
    let pool = Pool::of(&token, &deep);
    let amounts = pool.amounts((&token, 100_000_000 * UNIT), (&deep, 50_000 * UNIT));
    let holder_ix = |extra: Option<Pubkey>| {
        let mut ix = pool.initialize_v1_ix(&user.pubkey(), amounts, pool.quote_on(&deep), REWARD_MODEL_HOLDER, 10_000);
        if let Some(k) = extra {
            ix.accounts.push(AccountMeta::new_readonly(k, false));
        }
        vec![cu_limit_ix(400_000), ix]
    };
    let dist = rewards_distributor(&token, &deep);
    let refused = Err(code(deep_amm::error::ErrorCode::HolderRewardsNeedSolQuote));

    // no distributor: refused, whether or not its (empty) address is passed
    assert_eq!(env.send(holder_ix(None), &[&user]).map(|_| ()), refused);
    assert_eq!(env.send(holder_ix(Some(dist)), &[&user]).map(|_| ()), refused);

    // launched on deep-curve quoted in DEEP: a stranger creates the (token, DEEP) distributor
    let curve = launch_on_deep_curve(&mut env, &token, &deep);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), SOL).unwrap();
    env.send(vec![init_distributor_ix(&stranger.pubkey(), &token, &deep, curve)], &[&stranger])
        .expect("permissionless init_distributor for DEEP");

    // another token's distributor does not count
    let other = env.create_mint();
    // the first token's curve does not open a distributor for another mint
    assert!(env
        .send(vec![init_distributor_ix(&stranger.pubkey(), &other, &deep, curve)], &[&stranger])
        .is_err());
    let other_curve = launch_on_deep_curve(&mut env, &other, &deep);
    env.send(vec![init_distributor_ix(&stranger.pubkey(), &other, &deep, other_curve)], &[&stranger])
        .expect("distributor of another token");
    assert_eq!(
        env.send(holder_ix(Some(rewards_distributor(&other, &deep))), &[&user]).map(|_| ()),
        refused
    );
    // the distributor exists but is not passed
    assert_eq!(env.send(holder_ix(None), &[&user]).map(|_| ()), refused);

    // with it: the pool opens, its reward goes to the token's holder vault in DEEP
    let (r0, w0) = env.fee_receiver();
    env.send(holder_ix(Some(dist)), &[&user])
        .expect("Holder pool quoted in DEEP");
    let (creator, creator_fee_on, fee_model, reward_model, rate) = read_pool(&env, &pool);
    assert_eq!(creator, deep_amm::deep_keys::holder_vault_address(&token));
    assert_eq!(
        creator_fee_on,
        if pool.m0 == deep { 1 } else { 2 },
        "the quote side is DEEP"
    );
    assert_eq!((fee_model, reward_model, rate), (1, REWARD_MODEL_HOLDER, 10_000));
    // the distributor's token vault is the ATA the pool's reward fees are collected into
    let d: deep_rewards::Distributor = {
        let acc = env.svm.get_account(&dist).unwrap();
        anchor_lang::AccountDeserialize::try_deserialize(&mut acc.data.as_slice()).unwrap()
    };
    assert_eq!(d.token_vault, ata(&creator, &deep));
    // a permissionless pool still pays the create-pool fee
    let fee = MAX_CREATE_POOL_FEE;
    assert_eq!(env.fee_receiver(), (r0 + fee, w0 + fee));

    // a SOL-quoted Holder pool without its distributor keeps its own error
    env.fund_wsol(&user.pubkey(), 2 * SOL);
    let sol_pool = Pool::of(&token, &WSOL);
    let ix = sol_pool.initialize_v1_ix(
        &user.pubkey(),
        sol_pool.amounts((&token, 50_000_000 * UNIT), (&WSOL, SOL)),
        sol_pool.quote_on(&WSOL),
        REWARD_MODEL_HOLDER,
        10_000,
    );
    assert_eq!(
        env.send(vec![cu_limit_ix(400_000), ix], &[&user]).map(|_| ()),
        Err(code(deep_amm::error::ErrorCode::HolderRewardsNeedDistributor))
    );
}
