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

// ───────────── review DTA-05: reward recipient and reward-rate rule ─────────────

const REWARD_MODEL_CREATOR: u8 = 1;

/// Grants `user` a deep-amm `Permission` (admin-signed), so it can send
/// `initialize_with_permission_v1`.
fn grant_permission(env: &mut Env, user: &Pubkey) {
    let admin = load_keypair("AMM_ADMIN_KEYPAIR");
    let ix = Instruction {
        program_id: deep_amm::ID,
        accounts: deep_amm::accounts::CreatePermissionPda {
            owner: admin.pubkey(),
            permission_authority: *user,
            permission: amm_pda(&[b"permission", user.as_ref()]),
            system_program: SYSTEM,
        }
        .to_account_metas(None),
        data: deep_amm::instruction::CreatePermissionPda {}.data(),
    };
    env.send(vec![ix], &[&admin]).expect("permission");
}

/// review DTA-05: whoever opens a Holder pool with `initialize_with_permission_v1` (a
/// permissioned payer or deep-curve's graduation payer, on a SOL or a token quote), the pool's
/// reward recipient is the deep-rewards holder vault of its non-quote token. Any other
/// `creator` (an arbitrary key, the payer, the quote token's holder vault) is refused before
/// anything is created; the right vault is accepted and recorded. A graduation-style Holder
/// init (the graduation payer passing `holder_vault_address(mint)`, what deep-curve's
/// `reward_recipient_address` passes) keeps working on both quotes.
#[test]
fn permissioned_holder_pool_records_only_the_tokens_holder_vault() {
    let mut env = Env::new();
    setup_deep_rewards(&mut env);
    let wrong_recipient = Err(code(deep_amm::error::ErrorCode::InvalidRewardRecipient));
    let hv = deep_amm::deep_keys::holder_vault_address;

    // 1. a permissioned payer, SOL quote
    let user = Keypair::new();
    env.svm.airdrop(&user.pubkey(), 20 * SOL).unwrap();
    grant_permission(&mut env, &user.pubkey());
    let token = env.create_mint();
    env.fund(&user.pubkey(), &token, 200_000_000 * UNIT);
    env.fund_wsol(&user.pubkey(), 4 * SOL);
    let pool = Pool::of(&token, &WSOL);
    let amounts = pool.amounts((&token, 100_000_000 * UNIT), (&WSOL, 2 * SOL));
    let ix = |creator: &Pubkey, model: u8, rate: u64| {
        vec![
            cu_limit_ix(400_000),
            pool.with_permission_v1_ix(&user.pubkey(), creator, amounts, pool.quote_on(&WSOL), model, rate),
        ]
    };
    for wrong in [Pubkey::new_unique(), user.pubkey(), hv(&WSOL)] {
        assert_eq!(
            env.send(ix(&wrong, REWARD_MODEL_HOLDER, 10_000), &[&user]).map(|_| ()),
            wrong_recipient,
            "{wrong}"
        );
        assert!(env.svm.get_account(&pool.state).is_none(), "nothing was created");
    }
    // the right vault, but a Holder pool with no reward rate: the rate rule
    assert_eq!(
        env.send(ix(&hv(&token), REWARD_MODEL_HOLDER, 0), &[&user]).map(|_| ()),
        Err(code(deep_amm::error::ErrorCode::InvalidRewardRate))
    );
    env.send(ix(&hv(&token), REWARD_MODEL_HOLDER, 10_000), &[&user])
        .expect("Holder pool with the token's holder vault");
    let (creator, _, fee_model, reward_model, rate) = read_pool(&env, &pool);
    assert_eq!(creator, hv(&token));
    assert_eq!((fee_model, reward_model, rate), (1, REWARD_MODEL_HOLDER, 10_000));

    // 2. graduation-style, SOL quote: deep-curve's graduation payer, no distributor needed
    env.svm.airdrop(&GRADUATION_PAYER, 20 * SOL).unwrap();
    let t2 = env.create_mint();
    env.fund(&GRADUATION_PAYER, &t2, 200_000_000 * UNIT);
    env.fund_wsol(&GRADUATION_PAYER, 4 * SOL);
    let p2 = Pool::of(&t2, &WSOL);
    let a2 = p2.amounts((&t2, 200_000_000 * UNIT), (&WSOL, 2 * SOL));
    let grad = |creator: &Pubkey| {
        vec![
            cu_limit_ix(400_000),
            p2.with_permission_v1_ix(&GRADUATION_PAYER, creator, a2, p2.quote_on(&WSOL), REWARD_MODEL_HOLDER, 10_000),
        ]
    };
    assert_eq!(
        env.send_as(&GRADUATION_PAYER, grad(&Pubkey::new_unique())).map(|_| ()),
        wrong_recipient
    );
    env.send_as(&GRADUATION_PAYER, grad(&hv(&t2)))
        .expect("graduation of a Holder token on SOL");
    let (creator, _, fee_model, reward_model, rate) = read_pool(&env, &p2);
    assert_eq!(creator, hv(&t2));
    assert_eq!((fee_model, reward_model, rate), (1, REWARD_MODEL_HOLDER, 10_000));

    // 3. graduation-style, token quote (DEEP): with the (token, DEEP) distributor, as
    //    deep-curve's graduate_v2 requires
    let deep = env.create_mint();
    let t3 = env.create_mint();
    let curve = launch_on_deep_curve(&mut env, &t3, &deep);
    let stranger = Keypair::new();
    env.svm.airdrop(&stranger.pubkey(), SOL).unwrap();
    env.send(vec![init_distributor_ix(&stranger.pubkey(), &t3, &deep, curve)], &[&stranger])
        .expect("distributor");
    env.fund(&GRADUATION_PAYER, &t3, 200_000_000 * UNIT);
    env.fund(&GRADUATION_PAYER, &deep, 50_000 * UNIT);
    let p3 = Pool::of(&t3, &deep);
    let a3 = p3.amounts((&t3, 200_000_000 * UNIT), (&deep, 50_000 * UNIT));
    let grad3 = |creator: &Pubkey| {
        let mut ix =
            p3.with_permission_v1_ix(&GRADUATION_PAYER, creator, a3, p3.quote_on(&deep), REWARD_MODEL_HOLDER, 10_000);
        ix.accounts.push(AccountMeta::new_readonly(rewards_distributor(&t3, &deep), false));
        vec![cu_limit_ix(400_000), ix]
    };
    for wrong in [Pubkey::new_unique(), hv(&deep)] {
        assert_eq!(env.send_as(&GRADUATION_PAYER, grad3(&wrong)).map(|_| ()), wrong_recipient);
    }
    env.send_as(&GRADUATION_PAYER, grad3(&hv(&t3)))
        .expect("graduation of a Holder token on DEEP");
    let (creator, _, fee_model, reward_model, rate) = read_pool(&env, &p3);
    assert_eq!(creator, hv(&t3));
    assert_eq!((fee_model, reward_model, rate), (1, REWARD_MODEL_HOLDER, 10_000));

    // 4. a Creator pool still records whatever recipient is named (deep-curve: the token's
    //    creator)
    let t4 = env.create_mint();
    env.fund(&user.pubkey(), &t4, 200_000_000 * UNIT);
    let p4 = Pool::of(&t4, &WSOL);
    let named = Pubkey::new_unique();
    let ix = p4.with_permission_v1_ix(
        &user.pubkey(),
        &named,
        p4.amounts((&t4, 100_000_000 * UNIT), (&WSOL, SOL)),
        p4.quote_on(&WSOL),
        REWARD_MODEL_CREATOR,
        10_000,
    );
    env.send(vec![cu_limit_ix(400_000), ix], &[&user])
        .expect("Creator pool");
    assert_eq!(read_pool(&env, &p4).0, named);
}

/// review DTA-05: ONE reward-rate rule in every initializer (and in `PoolState::set_v1`, which
/// both run; its unit test is `set_v1_enforces_one_rate_rule_and_the_holder_vault`): Standard
/// has rate 0, Creator and Holder 1..=MAX_REWARD_RATE. `initialize_v1` and
/// `initialize_with_permission_v1` give the same answer for every case.
#[test]
fn reward_rate_rule_is_the_same_in_every_initializer() {
    let mut env = Env::new();
    let user = Keypair::new();
    env.svm.airdrop(&user.pubkey(), 50 * SOL).unwrap();
    grant_permission(&mut env, &user.pubkey());
    env.fund_wsol(&user.pubkey(), 20 * SOL);
    let invalid = Err(code(deep_amm::error::ErrorCode::InvalidRewardRate));
    let max = deep_amm::deep_keys::MAX_REWARD_RATE;
    // (model, rate, accepted). Holder needs its recipient and (initialize_v1) a distributor,
    // so its accepted case is covered above; its refusals are checked here.
    let cases: [(u8, u64, bool); 9] = [
        (REWARD_MODEL_STANDARD, 0, true),
        (REWARD_MODEL_STANDARD, 1, false),
        (REWARD_MODEL_STANDARD, max, false),
        (REWARD_MODEL_CREATOR, 0, false),
        (REWARD_MODEL_CREATOR, 1, true),
        (REWARD_MODEL_CREATOR, max, true),
        (REWARD_MODEL_CREATOR, max + 1, false),
        (REWARD_MODEL_HOLDER, 0, false),
        (REWARD_MODEL_HOLDER, max + 1, false),
    ];
    for (model, rate, accepted) in cases {
        for permissioned in [false, true] {
            let token = env.create_mint();
            env.fund(&user.pubkey(), &token, 200_000_000 * UNIT);
            let pool = Pool::of(&token, &WSOL);
            let amounts = pool.amounts((&token, 100_000_000 * UNIT), (&WSOL, SOL / 2));
            let on = pool.quote_on(&WSOL);
            // a Holder case names the right vault, so only the rate can refuse it
            let recipient = if model == REWARD_MODEL_HOLDER {
                deep_amm::deep_keys::holder_vault_address(&token)
            } else {
                user.pubkey()
            };
            let ix = if permissioned {
                pool.with_permission_v1_ix(&user.pubkey(), &recipient, amounts, on, model, rate)
            } else {
                pool.initialize_v1_ix(&user.pubkey(), amounts, on, model, rate)
            };
            let r = env.send(vec![cu_limit_ix(400_000), ix], &[&user]).map(|_| ());
            let what = format!("model {model} rate {rate} permissioned {permissioned}");
            if accepted {
                r.unwrap_or_else(|c| panic!("{what}: refused with {c}"));
                let (_, _, fee_model, reward_model, stored) = read_pool(&env, &pool);
                assert_eq!((fee_model, reward_model, stored), (1, model, rate), "{what}");
            } else {
                assert_eq!(r, invalid, "{what}");
            }
        }
    }
}

// ───────────── review findings, swap side (DTA-01/02/03/04/07) ─────────────

fn amm_config_at(index: u16) -> Pubkey {
    amm_pda(&[b"amm_config", &index.to_be_bytes()])
}

fn event_authority() -> Pubkey {
    amm_pda(&[b"__event_authority"])
}

impl Pool {
    /// The pool of (`a`, `b`) under the AmmConfig at `cfg`.
    fn under(cfg: &Pubkey, a: &Pubkey, b: &Pubkey) -> Self {
        let (m0, m1) = if a < b { (*a, *b) } else { (*b, *a) };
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

    /// Upstream `initialize` (a legacy pool under a legacy config) by `creator`.
    fn initialize_ix(&self, cfg: &Pubkey, creator: &Pubkey, amounts: (u64, u64)) -> Instruction {
        Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::Initialize {
                creator: *creator,
                amm_config: *cfg,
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
            data: deep_amm::instruction::Initialize {
                init_amount_0: amounts.0,
                init_amount_1: amounts.1,
                open_time: 0,
            }
            .data(),
        }
    }

    /// `swap_base_input` (`exact_out` false: `amount` in, `limit` the minimum out) or
    /// `swap_base_output` (`exact_out` true: `amount` out, `limit` the maximum in), paying
    /// `input`, by `user`.
    fn swap_ix(
        &self,
        cfg: &Pubkey,
        user: &Pubkey,
        input: &Pubkey,
        amount: u64,
        limit: u64,
        exact_out: bool,
    ) -> Instruction {
        let output = if *input == self.m0 { self.m1 } else { self.m0 };
        let (iv, ov) = if *input == self.m0 { (self.v0, self.v1) } else { (self.v1, self.v0) };
        Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::Swap {
                payer: *user,
                authority: amm_pda(&[deep_amm::AUTH_SEED.as_bytes()]),
                amm_config: *cfg,
                pool_state: self.state,
                input_token_account: ata(user, input),
                output_token_account: ata(user, &output),
                input_vault: iv,
                output_vault: ov,
                input_token_program: TOKEN,
                output_token_program: TOKEN,
                input_token_mint: *input,
                output_token_mint: output,
                observation_state: self.observation,
                event_authority: event_authority(),
                program: deep_amm::ID,
            }
            .to_account_metas(None),
            data: if exact_out {
                deep_amm::instruction::SwapBaseOutput {
                    max_amount_in: limit,
                    amount_out: amount,
                }
                .data()
            } else {
                deep_amm::instruction::SwapBaseInput {
                    amount_in: amount,
                    minimum_amount_out: limit,
                }
                .data()
            },
        }
    }
}

impl Env {
    /// A LEGACY AmmConfig at `index` (no create-pool fee).
    fn create_legacy_config(&mut self, index: u16, trade_fee_rate: u64, creator_fee_rate: u64) -> Pubkey {
        let admin = load_keypair("AMM_ADMIN_KEYPAIR");
        let ix = legacy_config_ix(&admin.pubkey(), index, trade_fee_rate, 120_000, creator_fee_rate);
        self.send(vec![ix], &[&admin]).expect("create a legacy AmmConfig");
        amm_config_at(index)
    }

    fn update_config(&mut self, cfg: &Pubkey, param: u8, value: u64) -> Result<(), u32> {
        let admin = load_keypair("AMM_ADMIN_KEYPAIR");
        let ix = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::UpdateAmmConfig {
                owner: admin.pubkey(),
                amm_config: *cfg,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::UpdateAmmConfig { param, value }.data(),
        };
        self.send(vec![ix], &[&admin]).map(|_| ())
    }

    fn read_config(&self, cfg: &Pubkey) -> deep_amm::states::AmmConfig {
        let acc = self.svm.get_account(cfg).expect("config exists");
        anchor_lang::AccountDeserialize::try_deserialize(&mut acc.data.as_slice()).unwrap()
    }

    /// Rewrites an AmmConfig in place (a config as an older binary could have left it).
    fn patch_config(&mut self, cfg: &Pubkey, f: impl FnOnce(&mut deep_amm::states::AmmConfig)) {
        let mut c = self.read_config(cfg);
        f(&mut c);
        let mut acc = self.svm.get_account(cfg).unwrap();
        let mut data = Vec::new();
        anchor_lang::AccountSerialize::try_serialize(&c, &mut data).unwrap();
        acc.data[..data.len()].copy_from_slice(&data);
        self.svm.set_account(*cfg, acc).unwrap();
    }

    fn read_pool_state(&self, pool: &Pool) -> deep_amm::states::PoolState {
        let d = self.svm.get_account(&pool.state).unwrap().data;
        bytemuck::pod_read_unaligned(&d[8..8 + std::mem::size_of::<deep_amm::states::PoolState>()])
    }

    /// Rewrites a PoolState in place.
    fn patch_pool(&mut self, pool: &Pool, f: impl FnOnce(&mut deep_amm::states::PoolState)) {
        let mut p = self.read_pool_state(pool);
        f(&mut p);
        let mut acc = self.svm.get_account(&pool.state).unwrap();
        let bytes = bytemuck::bytes_of(&p);
        acc.data[8..8 + bytes.len()].copy_from_slice(bytes);
        self.svm.set_account(pool.state, acc).unwrap();
    }

    fn warp(&mut self, seconds: i64) {
        let mut clock: anchor_lang::prelude::Clock = self.svm.get_sysvar();
        clock.unix_timestamp += seconds;
        self.svm.set_sysvar(&clock);
    }

    /// A user holding twice the seed of a new mint A and of a new mint B, and an open legacy
    /// pool of (A, B) under `cfg` seeded with (`seed_a`, `seed_b`) by that user.
    fn legacy_pool(&mut self, cfg: &Pubkey, seed_a: u64, seed_b: u64) -> (Keypair, Pool, Pubkey, Pubkey) {
        let a = self.create_mint();
        let b = self.create_mint();
        let user = Keypair::new();
        self.svm.airdrop(&user.pubkey(), 10 * SOL).unwrap();
        self.fund(&user.pubkey(), &a, seed_a.saturating_mul(2));
        self.fund(&user.pubkey(), &b, seed_b.saturating_mul(2));
        let pool = Pool::under(cfg, &a, &b);
        let amounts = pool.amounts((&a, seed_a), (&b, seed_b));
        let ix = pool.initialize_ix(cfg, &user.pubkey(), amounts);
        self.send(vec![cu_limit_ix(400_000), ix], &[&user]).expect("legacy pool");
        let fee_model = self.read_pool_state(&pool).fee_model;
        assert_eq!(fee_model, 0, "a legacy pool");
        self.warp(10); // past open_time
        (user, pool, a, b)
    }

    #[allow(clippy::too_many_arguments)]
    fn swap(
        &mut self,
        cfg: &Pubkey,
        pool: &Pool,
        user: &Keypair,
        input: &Pubkey,
        amount: u64,
        limit: u64,
        exact_out: bool,
    ) -> Result<TransactionMetadata, u32> {
        let ix = pool.swap_ix(cfg, &user.pubkey(), input, amount, limit, exact_out);
        self.send(vec![cu_limit_ix(400_000), ix], &[user])
    }
}

fn legacy_config_ix(admin: &Pubkey, index: u16, trade: u64, protocol: u64, creator: u64) -> Instruction {
    Instruction {
        program_id: deep_amm::ID,
        accounts: deep_amm::accounts::CreateAmmConfig {
            owner: *admin,
            amm_config: amm_config_at(index),
            system_program: SYSTEM,
        }
        .to_account_metas(None),
        data: deep_amm::instruction::CreateAmmConfig {
            index,
            trade_fee_rate: trade,
            protocol_fee_rate: protocol,
            fund_fee_rate: deep_amm::deep_keys::BUILDER_FUND_FEE_RATE,
            create_pool_fee: 0,
            creator_fee_rate: creator,
        }
        .data(),
    }
}

/// DTA-01: update_amm_config's per-field checks and the final cap are checked sums. A value
/// that would overflow is refused with an error (before: an overflow panic in the asserts),
/// and no sequence of updates lifts trade + creator above the 10% cap.
#[test]
fn review_dta01_update_config_cannot_wrap_or_pass_the_cap() {
    use deep_amm::error::ErrorCode as E;
    let mut env = Env::new();
    let cfg = env.create_legacy_config(20, 2_500, 0);
    let max = deep_amm::deep_keys::MAX_TOTAL_FEE_RATE;

    // values that overflow a u64 sum: an error, not a panic
    assert_eq!(env.update_config(&cfg, 0, u64::MAX), Err(code(E::InvalidInput)));
    assert_eq!(env.update_config(&cfg, 7, u64::MAX), Err(code(E::InvalidInput)));
    assert_eq!(env.update_config(&cfg, 1, u64::MAX), Err(code(E::InvalidInput)));
    // alternating the two rates: up to the cap works, one unit over it does not
    env.update_config(&cfg, 7, max - 2_500).expect("creator rate up to the cap");
    assert_eq!(env.update_config(&cfg, 0, 2_501), Err(code(E::FeeRateAboveCap)));
    env.update_config(&cfg, 0, 0).expect("trade rate down");
    assert_eq!(env.update_config(&cfg, 7, max + 1), Err(code(E::FeeRateAboveCap)));
    env.update_config(&cfg, 7, max).expect("creator rate alone at the cap");
    assert_eq!(env.update_config(&cfg, 0, 1), Err(code(E::FeeRateAboveCap)));
    assert_eq!(env.update_config(&cfg, 0, 999_999), Err(code(E::InvalidInput)));
    let c = env.read_config(&cfg);
    assert_eq!((c.trade_fee_rate, c.creator_fee_rate), (0, max));

    // create_amm_config: the same cap, and DEEP's share of the trade fee at most all of it
    let admin = load_keypair("AMM_ADMIN_KEYPAIR");
    let ix = legacy_config_ix(&admin.pubkey(), 21, u64::MAX, 0, 2);
    assert_eq!(env.send(vec![ix], &[&admin]).map(|_| ()), Err(code(E::FeeRateAboveCap)));
    let ix = legacy_config_ix(&admin.pubkey(), 21, 2_500, 1_000_001, 0);
    assert_eq!(env.send(vec![ix], &[&admin]).map(|_| ()), Err(code(E::InvalidInput)));
}

/// DTA-01: a legacy pool never charges above the cap, whatever its config holds (here a
/// config rewritten as an older binary could have left it): its swaps fail with
/// `FeeRateAboveCap` (before: they charged the 20%).
#[test]
fn review_dta01_legacy_swap_rejects_rates_above_the_cap() {
    use deep_amm::error::ErrorCode as E;
    let mut env = Env::new();
    let cfg = env.create_legacy_config(22, 2_500, 0);
    let (user, pool, a, b) = env.legacy_pool(&cfg, 1_000_000 * UNIT, 1_000_000 * UNIT);
    env.swap(&cfg, &pool, &user, &a, 1_000 * UNIT, 0, false).expect("swap at 0.25%");
    env.patch_config(&cfg, |c| c.trade_fee_rate = 200_000);
    let r = env.swap(&cfg, &pool, &user, &a, 1_000 * UNIT, 0, false).map(|_| ());
    assert_eq!(r, Err(code(E::FeeRateAboveCap)));
    let r = env.swap(&cfg, &pool, &user, &b, 1_000 * UNIT, u64::MAX, true).map(|_| ());
    assert_eq!(r, Err(code(E::FeeRateAboveCap)));
    // exactly at the cap still trades
    env.patch_config(&cfg, |c| c.trade_fee_rate = deep_amm::deep_keys::MAX_TOTAL_FEE_RATE);
    env.swap(&cfg, &pool, &user, &a, 1_000 * UNIT, 0, false).expect("swap at the cap");
    // the cap counts the creator rate, once the pool has the creator fee on
    env.patch_config(&cfg, |c| {
        c.trade_fee_rate = 60_000;
        c.creator_fee_rate = 50_000;
    });
    env.swap(&cfg, &pool, &user, &a, 1_000 * UNIT, 0, false).expect("creator fee off: 6%");
    env.patch_pool(&pool, |p| p.enable_creator_fee = true);
    let r = env.swap(&cfg, &pool, &user, &a, 1_000 * UNIT, 0, false).map(|_| ());
    assert_eq!(r, Err(code(E::FeeRateAboveCap)));
}

/// DTA-02: a legacy pool with every fee rate 0 swaps both ways, exact input and exact output
/// (before: every swap failed with `ZeroTradingTokens`, a division by zero in the creator
/// fee split).
#[test]
fn review_dta02_zero_fee_legacy_pool_swaps() {
    let mut env = Env::new();
    let cfg = env.create_legacy_config(23, 0, 0);
    let (user, pool, a, b) = env.legacy_pool(&cfg, 1_000_000 * UNIT, 1_000_000 * UNIT);
    let (ua, ub) = (ata(&user.pubkey(), &a), ata(&user.pubkey(), &b));
    for (input, output_account) in [(a, ub), (b, ua)] {
        let before = env.token_amount(&output_account);
        env.swap(&cfg, &pool, &user, &input, 1_000 * UNIT, 1, false)
            .expect("exact input on a zero-fee pool");
        assert!(env.token_amount(&output_account) > before);
        let before = env.token_amount(&output_account);
        env.swap(&cfg, &pool, &user, &input, 500 * UNIT, u64::MAX, true)
            .expect("exact output on a zero-fee pool");
        assert_eq!(env.token_amount(&output_account), before + 500 * UNIT);
    }
    let p = env.read_pool_state(&pool);
    let fees = (
        p.protocol_fees_token_0,
        p.protocol_fees_token_1,
        p.fund_fees_token_0,
        p.fund_fees_token_1,
    );
    assert_eq!(fees, (0, 0, 0, 0), "no fee accrued");
}

/// DTA-03: exact-output boundaries fail with errors, not panics.
/// (a) a legacy creator fee on the output grossed up to the reserve or past it:
///     `InsufficientVault` (before: the curve's unwrap panicked);
/// (b) an input the curve asks for that does not fit a u64: `ExceededSlippage` (before: an
///     unwrap panic).
#[test]
fn review_dta03_exact_output_boundaries_error_instead_of_panicking() {
    use deep_amm::error::ErrorCode as E;
    let mut env = Env::new();
    let cfg = env.create_legacy_config(24, 2_500, 50_000);
    let (user, pool, _a, _b) = env.legacy_pool(&cfg, 1_000_000 * UNIT, 1_000_000 * UNIT);
    // creator fee on, on token 0 only: a token1 -> token0 swap pays it on the output
    env.patch_pool(&pool, |p| {
        p.enable_creator_fee = true;
        p.creator_fee_on = CreatorFeeOn::OnlyToken0.to_u8();
    });
    let (m0, m1) = (pool.m0, pool.m1);
    let reserve0 = env.token_amount(&pool.v0);
    // 96% of the reserve grosses up past it at 5%
    let r = env.swap(&cfg, &pool, &user, &m1, reserve0 / 100 * 96, u64::MAX, true).map(|_| ());
    assert_eq!(r, Err(code(E::InsufficientVault)));
    // 95% grosses up to exactly the reserve
    let r = env.swap(&cfg, &pool, &user, &m1, reserve0 / 100 * 95, u64::MAX, true).map(|_| ());
    assert_eq!(r, Err(code(E::InsufficientVault)));
    // a small exact output on that side still works, and so does the other side
    env.swap(&cfg, &pool, &user, &m1, 1_000 * UNIT, u64::MAX, true).expect("small exact output");
    env.swap(&cfg, &pool, &user, &m0, 1_000 * UNIT, u64::MAX, true).expect("other side");

    // (b) reserves (1e18, 1e6): taking 999_999 of the small side needs about 1e24 in
    let cfg2 = env.create_legacy_config(25, 2_500, 0);
    let (user2, pool2, big, small) = env.legacy_pool(&cfg2, 1_000_000_000_000_000_000, 1_000_000);
    let big_vault = if pool2.m0 == big { pool2.v0 } else { pool2.v1 };
    let small_vault = if pool2.m0 == small { pool2.v0 } else { pool2.v1 };
    assert_eq!(env.token_amount(&big_vault), 1_000_000_000_000_000_000);
    assert_eq!(env.token_amount(&small_vault), 1_000_000);
    let r = env.swap(&cfg2, &pool2, &user2, &big, 999_999, u64::MAX, true).map(|_| ());
    assert_eq!(r, Err(code(E::ExceededSlippage)));
}

/// DTA-04 (swap side): a pool whose fee-excluded reserve on one side is 0 (its vault holds
/// only accrued fees) refuses swaps with `EmptySupply` in both directions and both modes
/// (before: a division-by-zero panic in the price).
#[test]
fn review_dta04_zero_reserve_swap_errors_cleanly() {
    use deep_amm::error::ErrorCode as E;
    let mut env = Env::new();
    let cfg = env.create_legacy_config(26, 2_500, 0);
    let (user, pool, a, b) = env.legacy_pool(&cfg, 1_000_000 * UNIT, 1_000_000 * UNIT);
    let v0 = env.token_amount(&pool.v0);
    env.patch_pool(&pool, |p| p.protocol_fees_token_0 = v0);
    for input in [a, b] {
        let r = env.swap(&cfg, &pool, &user, &input, 1_000 * UNIT, 0, false).map(|_| ());
        assert_eq!(r, Err(code(E::EmptySupply)));
        let r = env.swap(&cfg, &pool, &user, &input, 1_000, u64::MAX, true).map(|_| ());
        assert_eq!(r, Err(code(E::EmptySupply)));
    }
}

/// DTA-07: a swap's events are its last step. Every `Program data:` line of deep-amm's own
/// invocation comes after both token transfers, and the two event CPIs after those lines.
/// Shown on a V1 pool (`SwapEvent` and `SwapFeesV1`), exact input and exact output.
#[test]
fn review_dta07_swap_events_follow_every_transfer() {
    let mut env = Env::new();
    let deep = env.create_mint();
    let token = env.create_mint();
    let user = Keypair::new();
    env.svm.airdrop(&user.pubkey(), 10 * SOL).unwrap();
    env.fund(&user.pubkey(), &token, 200_000_000 * UNIT);
    env.fund(&user.pubkey(), &deep, 100_000 * UNIT);
    let pool = Pool::of(&token, &deep);
    let ix = pool.initialize_v1_ix(
        &user.pubkey(),
        pool.amounts((&token, 100_000_000 * UNIT), (&deep, 50_000 * UNIT)),
        pool.quote_on(&deep),
        REWARD_MODEL_STANDARD,
        0,
    );
    env.send(vec![cu_limit_ix(400_000), ix], &[&user]).expect("V1 pool");
    env.warp(10);
    let pid = deep_amm::ID.to_string();
    for exact_out in [false, true] {
        let (amount, limit) = if exact_out { (1_000 * UNIT, u64::MAX) } else { (10 * UNIT, 0) };
        let meta = env
            .swap(&amm_config(), &pool, &user, &deep, amount, limit, exact_out)
            .expect("V1 buy");
        let logs = &meta.logs;
        let at = |pred: &dyn Fn(&str) -> bool| -> Vec<usize> {
            logs.iter().enumerate().filter(|(_, l)| pred(l)).map(|(i, _)| i).collect()
        };
        let token_invokes = at(&|l| l.starts_with(&format!("Program {TOKEN} invoke")));
        let data = at(&|l| l.starts_with("Program data: "));
        let self_cpis = at(&|l| l == format!("Program {pid} invoke [2]"));
        let all = logs.join("\n");
        assert_eq!(token_invokes.len(), 2, "two transfers:\n{all}");
        assert_eq!(data.len(), 2, "SwapEvent and SwapFeesV1 log lines:\n{all}");
        assert_eq!(self_cpis.len(), 2, "two event CPIs:\n{all}");
        assert!(data[0] > token_invokes[1], "events after the transfers:\n{all}");
        assert!(self_cpis[0] > data[1], "CPIs after the log lines:\n{all}");
    }
}

// ───────────── Liquidity: review DTA-04 / DTA-06 / DTA-07 / DTA-08 ─────────────

/// PoolState offsets (8-byte discriminator + packed fields; see `POOL_STATE_*_OFFSET`).
const POOL_LP_SUPPLY_OFFSET: usize = 333;
const POOL_PROTOCOL_FEES_TOKEN_0_OFFSET: usize = 341;
const POOL_PROTOCOL_FEES_TOKEN_1_OFFSET: usize = 349;

fn pool_u64(env: &Env, pool: &Pool, at: usize) -> u64 {
    let d = env.svm.get_account(&pool.state).expect("pool exists").data;
    u64::from_le_bytes(d[at..at + 8].try_into().unwrap())
}

fn mint_supply(env: &Env, mint: &Pubkey) -> u64 {
    let d = env.svm.get_account(mint).expect("mint exists").data;
    u64::from_le_bytes(d[36..44].try_into().unwrap())
}

impl Pool {
    fn withdraw_ix(&self, owner: &Pubkey, lp: u64, min0: u64, min1: u64) -> Instruction {
        Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::Withdraw {
                owner: *owner,
                authority: amm_pda(&[deep_amm::AUTH_SEED.as_bytes()]),
                pool_state: self.state,
                owner_lp_token: ata(owner, &self.lp_mint),
                token_0_account: ata(owner, &self.m0),
                token_1_account: ata(owner, &self.m1),
                token_0_vault: self.v0,
                token_1_vault: self.v1,
                token_program: TOKEN,
                token_program_2022: anchor_spl::token_2022::ID,
                vault_0_mint: self.m0,
                vault_1_mint: self.m1,
                lp_mint: self.lp_mint,
                memo_program: anchor_spl::memo::ID,
                event_authority: amm_pda(&[b"__event_authority"]),
                program: deep_amm::ID,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::Withdraw {
                lp_token_amount: lp,
                minimum_token_0_amount: min0,
                minimum_token_1_amount: min1,
            }
            .data(),
        }
    }

    fn deposit_ix(&self, owner: &Pubkey, lp: u64, max0: u64, max1: u64) -> Instruction {
        Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::Deposit {
                owner: *owner,
                authority: amm_pda(&[deep_amm::AUTH_SEED.as_bytes()]),
                pool_state: self.state,
                owner_lp_token: ata(owner, &self.lp_mint),
                token_0_account: ata(owner, &self.m0),
                token_1_account: ata(owner, &self.m1),
                token_0_vault: self.v0,
                token_1_vault: self.v1,
                token_program: TOKEN,
                token_program_2022: anchor_spl::token_2022::ID,
                vault_0_mint: self.m0,
                vault_1_mint: self.m1,
                lp_mint: self.lp_mint,
                event_authority: amm_pda(&[b"__event_authority"]),
                program: deep_amm::ID,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::Deposit {
                lp_token_amount: lp,
                maximum_token_0_amount: max0,
                maximum_token_1_amount: max1,
            }
            .data(),
        }
    }
}

/// Every balance a withdrawal or deposit touches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LiqSnap {
    user0: u64,
    user1: u64,
    user_lp: u64,
    vault0: u64,
    vault1: u64,
    lp_supply: u64,
    lp_mint_supply: u64,
}

fn liq_snap(env: &Env, pool: &Pool, owner: &Pubkey) -> LiqSnap {
    LiqSnap {
        user0: env.token_amount(&ata(owner, &pool.m0)),
        user1: env.token_amount(&ata(owner, &pool.m1)),
        user_lp: env.token_amount(&ata(owner, &pool.lp_mint)),
        vault0: env.token_amount(&pool.v0),
        vault1: env.token_amount(&pool.v1),
        lp_supply: pool_u64(env, pool, POOL_LP_SUPPLY_OFFSET),
        lp_mint_supply: mint_supply(env, &pool.lp_mint),
    }
}

type LpEvents = Vec<deep_amm::states::LpChangeEvent>;

/// Sends `ix` signed by `owner`. On success: the LpChangeEvents it emitted through the
/// self-CPI. On failure: the custom error code and whether the failed transaction logged any
/// event (`Program data:`), which must never happen (DTA-07).
fn send_liq(env: &mut Env, owner: &Keypair, ix: Instruction) -> Result<LpEvents, (u32, bool)> {
    use anchor_lang::{AnchorDeserialize, Discriminator};
    let ixs = vec![cu_limit_ix(400_000), ix];
    let tx = Transaction::new_signed_with_payer(
        &ixs,
        Some(&owner.pubkey()),
        &[owner],
        env.svm.latest_blockhash(),
    );
    let r = env.svm.send_transaction(tx);
    env.svm.expire_blockhash();
    match r {
        Ok(meta) => {
            let keys = Message::new(&ixs, Some(&owner.pubkey())).account_keys;
            let tag = anchor_lang::event::EVENT_IX_TAG_LE;
            let disc = deep_amm::states::LpChangeEvent::DISCRIMINATOR;
            let mut out = Vec::new();
            for group in &meta.inner_instructions {
                for inner in group {
                    let ix = &inner.instruction;
                    if keys[ix.program_id_index as usize] != deep_amm::ID
                        || !ix.data.starts_with(tag)
                    {
                        continue;
                    }
                    let body = &ix.data[tag.len()..];
                    assert!(body.starts_with(disc), "only LpChangeEvent here");
                    out.push(
                        deep_amm::states::LpChangeEvent::try_from_slice(&body[disc.len()..])
                            .unwrap(),
                    );
                }
            }
            Ok(out)
        }
        Err(f) => {
            let logged = f.meta.logs.iter().any(|l| l.starts_with("Program data:"));
            match f.err {
                TransactionError::InstructionError(_, InstructionError::Custom(c)) => {
                    Err((c, logged))
                }
                other => panic!("non-custom failure: {other:?}\n{}", f.meta.logs.join("\n")),
            }
        }
    }
}

/// An unbalanced Standard pool: 100,000,000 UNIT of `big` against 1 UNIT of `small` (base
/// units 1e14 vs 1e6, LP supply sqrt = 1e10). One LP token is worth 10,000 base units of
/// `big` and 0.0001 of `small`, so a 1-LP withdrawal rounds the `small` side down to 0.
/// Returns the pool, its creator (holding all LP but the 100 locked) and whether `big` is m0.
fn unbalanced_pool(env: &mut Env) -> (Pool, Keypair, bool) {
    let user = Keypair::new();
    env.svm.airdrop(&user.pubkey(), 10 * SOL).unwrap();
    let big = env.create_mint();
    let small = env.create_mint();
    env.fund(&user.pubkey(), &big, 100_000_000 * UNIT);
    env.fund(&user.pubkey(), &small, 10 * UNIT);
    let pool = Pool::of(&big, &small);
    let amounts = pool.amounts((&big, 100_000_000 * UNIT), (&small, UNIT));
    let ix = pool.initialize_v1_ix(
        &user.pubkey(),
        amounts,
        pool.quote_on(&small),
        REWARD_MODEL_STANDARD,
        0,
    );
    env.send(vec![cu_limit_ix(400_000), ix], &[&user])
        .expect("unbalanced pool");
    assert_eq!(pool_u64(env, &pool, POOL_LP_SUPPLY_OFFSET), 10_000_000_000);
    let big_is_0 = pool.m0 == big;
    (pool, user, big_is_0)
}

/// Fee-excluded reserves, as `withdraw` computes them (no fund or creator fees accrue in
/// these pools: no swaps).
fn reserves(env: &Env, pool: &Pool) -> (u64, u64) {
    let p0 = pool_u64(env, pool, POOL_PROTOCOL_FEES_TOKEN_0_OFFSET);
    let p1 = pool_u64(env, pool, POOL_PROTOCOL_FEES_TOKEN_1_OFFSET);
    (
        env.token_amount(&pool.v0) - p0,
        env.token_amount(&pool.v1) - p1,
    )
}

/// Checks one successful withdrawal of `lp`: each side paid exactly the floor of its pro-rata
/// share (never more), moved vault -> user to the base unit, the LP was burned from the user,
/// the LP mint and `lp_supply`, and the single event says exactly that (gross amounts).
fn assert_withdrawal(
    before: LiqSnap,
    after: LiqSnap,
    reserves_before: (u64, u64),
    lp: u64,
    events: &[deep_amm::states::LpChangeEvent],
) -> (u64, u64) {
    let paid0 = after.user0 - before.user0;
    let paid1 = after.user1 - before.user1;
    let s = before.lp_supply as u128;
    let share0 = lp as u128 * reserves_before.0 as u128;
    let share1 = lp as u128 * reserves_before.1 as u128;
    assert_eq!(paid0 as u128, share0 / s, "token_0 = floor of the share");
    assert_eq!(paid1 as u128, share1 / s, "token_1 = floor of the share");
    assert!(paid0 as u128 * s <= share0 && paid1 as u128 * s <= share1);
    assert_eq!(before.vault0 - after.vault0, paid0, "vault 0 reconciles");
    assert_eq!(before.vault1 - after.vault1, paid1, "vault 1 reconciles");
    assert_eq!(before.user_lp - after.user_lp, lp, "LP burned from the user");
    assert_eq!(before.lp_supply - after.lp_supply, lp, "lp_supply");
    assert_eq!(before.lp_mint_supply - after.lp_mint_supply, lp, "LP mint supply");
    assert_eq!(events.len(), 1, "one LpChangeEvent");
    let e = &events[0];
    assert_eq!(e.change_type, 1);
    assert_eq!(e.lp_amount_before, before.lp_supply);
    assert_eq!((e.token_0_vault_before, e.token_1_vault_before), reserves_before);
    // DTA-06: the gross amounts out of the vault (SPL Token: no transfer fee)
    assert_eq!((e.token_0_amount, e.token_1_amount), (paid0, paid1));
    assert_eq!((e.token_0_transfer_fee, e.token_1_transfer_fee), (0, 0));
    (paid0, paid1)
}

/// review DTA-08 / DTA-04 (withdraw) and DTA-07: a small withdrawal whose share of one side
/// rounds down to 0 burns the LP and pays the other side; the minimum-output checks still
/// apply to both sides (a refused withdrawal moves nothing and logs no event); repeated tiny
/// withdrawals pay only floors, so the remaining LPs' reserves per LP token never fall.
#[test]
fn withdraw_pays_the_other_side_when_one_rounds_to_zero() {
    use deep_amm::error::ErrorCode as E;
    let mut env = Env::new();
    let (pool, user, big_is_0) = unbalanced_pool(&mut env);
    let o = user.pubkey();
    let big_share = 10_000u64; // 1 LP * 1e14 / 1e10
    let in_order = |big: u64, small: u64| if big_is_0 { (big, small) } else { (small, big) };

    // minimum-output checks still apply, to the paid side and to the zero side
    for (m0, m1) in [in_order(big_share + 1, 0), in_order(0, 1)] {
        let before = liq_snap(&env, &pool, &o);
        assert_eq!(
            send_liq(&mut env, &user, pool.withdraw_ix(&o, 1, m0, m1)).map(|_| ()),
            Err((code(E::ExceededSlippage), false)),
            "slippage refused, and no event logged (DTA-07)"
        );
        assert_eq!(liq_snap(&env, &pool, &o), before, "nothing moved");
    }

    // 1 LP: the small side rounds to 0, the big side pays 10,000 (refused before DTA-08)
    let r = reserves(&env, &pool);
    let before = liq_snap(&env, &pool, &o);
    let (m0, m1) = in_order(big_share, 0);
    let ev = send_liq(&mut env, &user, pool.withdraw_ix(&o, 1, m0, m1)).expect("1-LP withdrawal");
    let after = liq_snap(&env, &pool, &o);
    assert_eq!(assert_withdrawal(before, after, r, 1, &ev), in_order(big_share, 0));

    // griefing: tiny withdrawals in a row. Only floors are paid, so reserve / lp_supply
    // never decreases on either side (cross-multiplied, exact).
    for lp in [1u64, 2, 3, 7, 99, 1, 1, 5, 13, 1, 2, 1, 1, 50, 1, 9, 1, 1, 4, 1] {
        let r = reserves(&env, &pool);
        let before = liq_snap(&env, &pool, &o);
        let ev = send_liq(&mut env, &user, pool.withdraw_ix(&o, lp, 0, 0)).expect("tiny withdrawal");
        let after = liq_snap(&env, &pool, &o);
        assert_withdrawal(before, after, r, lp, &ev);
        let r2 = reserves(&env, &pool);
        assert!(r2.0 as u128 * before.lp_supply as u128 >= r.0 as u128 * after.lp_supply as u128);
        assert!(r2.1 as u128 * before.lp_supply as u128 >= r.1 as u128 * after.lp_supply as u128);
    }
}

/// review DTA-08 / DTA-04: with one fee-excluded reserve at 0 (the vault balance equals its
/// tracked protocol fees), deposits are refused with their own error, a withdrawal worth
/// nothing on either side is still refused (no LP burned for nothing), and LPs exit with the
/// other side, to the base unit. The fee liability is never touched.
#[test]
fn lps_withdraw_the_other_side_when_one_reserve_is_empty() {
    use deep_amm::error::ErrorCode as E;
    let mut env = Env::new();
    let (pool, user, big_is_0) = unbalanced_pool(&mut env);
    let o = user.pubkey();
    let in_order = |big: u64, small: u64| if big_is_0 { (big, small) } else { (small, big) };
    let small_of = |pair: (u64, u64)| if big_is_0 { pair.1 } else { pair.0 };
    // the big side's whole vault balance becomes tracked protocol fees: its reserve is 0
    let (big_vault, fee_off) = if big_is_0 {
        (pool.v0, POOL_PROTOCOL_FEES_TOKEN_0_OFFSET)
    } else {
        (pool.v1, POOL_PROTOCOL_FEES_TOKEN_1_OFFSET)
    };
    let owed = env.token_amount(&big_vault);
    let mut acc = env.svm.get_account(&pool.state).unwrap();
    acc.data[fee_off..fee_off + 8].copy_from_slice(&owed.to_le_bytes());
    env.svm.set_account(pool.state, acc).unwrap();
    assert_eq!(reserves(&env, &pool), in_order(0, UNIT), "the big reserve is empty");

    // deposits: refused with the specific error, nothing moved, no event
    let before = liq_snap(&env, &pool, &o);
    assert_eq!(
        send_liq(&mut env, &user, pool.deposit_ix(&o, 1_000_000, u64::MAX, u64::MAX)).map(|_| ()),
        Err((code(E::DepositIntoEmptyReserve), false))
    );
    assert_eq!(liq_snap(&env, &pool, &o), before);

    // 1 LP is worth 0 of both sides: still refused, the LP is not burned
    assert_eq!(
        send_liq(&mut env, &user, pool.withdraw_ix(&o, 1, 0, 0)).map(|_| ()),
        Err((code(E::ZeroTradingTokens), false))
    );
    assert_eq!(liq_snap(&env, &pool, &o), before);

    // 1e8 LP pays 1e8 * 1e6 / 1e10 = 10,000 of the small side (refused before DTA-08)
    let r = reserves(&env, &pool);
    let ev = send_liq(&mut env, &user, pool.withdraw_ix(&o, 100_000_000, 0, 0))
        .expect("withdraw the side that is left");
    let after = liq_snap(&env, &pool, &o);
    assert_eq!(assert_withdrawal(before, after, r, 100_000_000, &ev), in_order(0, 10_000));

    // the rest of the user's LP (all but the 100 locked at creation): exact to the base unit
    let r = reserves(&env, &pool);
    let before = after;
    let lp = before.user_lp;
    let ev = send_liq(&mut env, &user, pool.withdraw_ix(&o, lp, 0, 0)).expect("full exit");
    let after = liq_snap(&env, &pool, &o);
    assert_withdrawal(before, after, r, lp, &ev);
    assert_eq!(after.user_lp, 0);
    assert_eq!(after.lp_supply, 100, "only the locked LP is left");
    // the locked LP keeps at least its pro-rata share of what was left
    let left = small_of(reserves(&env, &pool)) as u128;
    assert!(left * before.lp_supply as u128 >= small_of(r) as u128 * 100);
    // the protocol-fee liability is intact
    assert_eq!(env.token_amount(&big_vault), owed);
    assert_eq!(pool_u64(&env, &pool, fee_off), owed);
}

/// review DTA-07 (deposit): a deposit refused by its maximum-input check moves nothing and
/// logs no event; a successful one emits one LpChangeEvent with the pre-deposit `lp_supply`
/// and the amounts that entered the vaults.
#[test]
fn deposit_event_only_after_a_successful_deposit() {
    use deep_amm::error::ErrorCode as E;
    let mut env = Env::new();
    let (pool, user, _) = unbalanced_pool(&mut env);
    let o = user.pubkey();
    // the creation spent all of the big side: top both sides up for the deposit
    env.fund(&o, &pool.m0, 20_000_000 * UNIT);
    env.fund(&o, &pool.m1, 20_000_000 * UNIT);
    let lp = 1_000_000_000u64; // 10% of the supply
    let r = reserves(&env, &pool);
    let supply = 10_000_000_000u128;
    let need0 = (lp as u128 * r.0 as u128).div_ceil(supply) as u64;
    let need1 = (lp as u128 * r.1 as u128).div_ceil(supply) as u64;
    let before = liq_snap(&env, &pool, &o);
    assert_eq!(
        send_liq(&mut env, &user, pool.deposit_ix(&o, lp, need0, need1 - 1)).map(|_| ()),
        Err((code(E::ExceededSlippage), false))
    );
    assert_eq!(liq_snap(&env, &pool, &o), before);

    let ev = send_liq(&mut env, &user, pool.deposit_ix(&o, lp, need0, need1)).expect("deposit");
    let after = liq_snap(&env, &pool, &o);
    assert_eq!((before.user0 - after.user0, before.user1 - after.user1), (need0, need1));
    assert_eq!((after.vault0 - before.vault0, after.vault1 - before.vault1), (need0, need1));
    assert_eq!(after.user_lp - before.user_lp, lp);
    assert_eq!(after.lp_supply - before.lp_supply, lp);
    assert_eq!(after.lp_mint_supply - before.lp_mint_supply, lp);
    assert_eq!(ev.len(), 1);
    let e = &ev[0];
    assert_eq!((e.change_type, e.lp_amount_before), (0, before.lp_supply));
    assert_eq!((e.token_0_vault_before, e.token_1_vault_before), r);
    assert_eq!((e.token_0_amount, e.token_1_amount), (need0, need1));
    assert_eq!((e.token_0_transfer_fee, e.token_1_transfer_fee), (0, 0));
}
