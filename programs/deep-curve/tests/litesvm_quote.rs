//! LiteSVM integration tests for multi-quote curves (docs/MULTI_QUOTE.md, programs/deep-curve
//! src/quote.rs): a curve quoted in an SPL token (DEEP first: SPL Token, 6 decimals; USDC/USDT:
//! the same plus a freeze authority) instead of native SOL.
//!
//! Same binaries and env as tests/litesvm.rs (`node scripts/programs-test.mjs --sbf`).
//!
//! Every test reconciles the quote to the base unit: what traders paid in equals what sits in
//! the curve's quote vault plus what left it (creator, referrer, fee vault, route pool, DeepSwap
//! pool), and every new balance (quote vault counters, grad_rent, the temporary accounts, the
//! referral vault) is drained exactly by its instruction.

use anchor_lang::prelude::{AccountDeserialize, AccountMeta, Pubkey};
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::{InstructionData, ToAccountMetas};
use deep_curve::math;
use deep_curve::{
    BondingCurve, ConfigParams, DeepError, DestinationParams, QuoteConfig, QuoteConfigParams,
    SplitterParams, CONFIG_SEED, CURVE_SEED, FEE_VAULT_SEED, POOL_CREATOR_SEED,
    RAYDIUM_POOL_SEED, SPLITTER_SEED, TREASURY_SEED,
};
use litesvm::types::TransactionMetadata;
use litesvm::LiteSVM;
use solana_instruction_error::InstructionError;
use solana_keypair::Keypair;
use solana_signer::Signer;
use solana_transaction::Transaction;
use solana_transaction_error::TransactionError;

const SOL: u64 = 1_000_000_000;
const UNIT: u64 = 1_000_000;
/// One whole 6-decimal quote (DEEP, USDC, USDT).
const Q: u64 = 1_000_000;
const NO_DEADLINE: i64 = i64::MAX;
const NATIVE_MINT: Pubkey = Pubkey::from_str_const("So11111111111111111111111111111111111111112");
const TOKEN: Pubkey = anchor_spl::token::ID;
const COMPUTE_BUDGET: Pubkey =
    Pubkey::from_str_const("ComputeBudget111111111111111111111111111111");
const BPF_LOADER_UPGRADEABLE: Pubkey =
    Pubkey::from_str_const("BPFLoaderUpgradeab1e11111111111111111111111");
const RENT_SYSVAR: Pubkey = Pubkey::from_str_const("SysvarRent111111111111111111111111111111111");
/// The quote-side virtual reserve used for the DEEP-quoted test curves (45,000 DEEP); the
/// owner sets the real value through `create_quote_config`.
const VIRTUAL_QUOTE: u64 = 45_000 * Q;
const TX_FEE: u64 = 5_000;

fn so_path(var: &str) -> String {
    std::env::var(var)
        .unwrap_or_else(|_| panic!("{var} is not set; run `node scripts/programs-test.mjs --sbf`"))
}

fn load_keypair(var: &str) -> Keypair {
    let bytes: Vec<u8> =
        serde_json::from_str(&std::fs::read_to_string(so_path(var)).expect("read keypair"))
            .unwrap();
    Keypair::try_from(bytes.as_slice()).expect("keypair")
}

fn pda(seeds: &[&[u8]], program: &Pubkey) -> Pubkey {
    Pubkey::find_program_address(seeds, program).0
}
fn config_pda() -> Pubkey {
    pda(&[CONFIG_SEED], &deep_curve::ID)
}
fn pending_config_pda() -> Pubkey {
    pda(&[deep_curve::PENDING_CONFIG_SEED], &deep_curve::ID)
}
fn curve_pda(mint: &Pubkey) -> Pubkey {
    pda(&[CURVE_SEED, mint.as_ref()], &deep_curve::ID)
}
fn fee_vault() -> Pubkey {
    pda(&[FEE_VAULT_SEED], &deep_curve::ID)
}
fn quote_config_pda(q: &Pubkey) -> Pubkey {
    pda(&[deep_curve::QUOTE_CONFIG_SEED, q.as_ref()], &deep_curve::ID)
}
fn pending_quote_pda(q: &Pubkey) -> Pubkey {
    pda(&[deep_curve::PENDING_QUOTE_CONFIG_SEED, q.as_ref()], &deep_curve::ID)
}
fn grad_rent(mint: &Pubkey) -> Pubkey {
    deep_curve::grad_rent_address(mint)
}
fn pool_creator() -> Pubkey {
    pda(&[POOL_CREATOR_SEED], &deep_curve::ID)
}
fn metadata_pda(mint: &Pubkey) -> Pubkey {
    let mpl = anchor_spl::metadata::ID;
    pda(&[b"metadata", mpl.as_ref(), mint.as_ref()], &mpl)
}
fn curve_event_authority() -> Pubkey {
    pda(&[b"__event_authority"], &deep_curve::ID)
}
fn amm_event_authority() -> Pubkey {
    pda(&[b"__event_authority"], &deep_amm::ID)
}
fn amm_authority() -> Pubkey {
    pda(&[b"vault_and_lp_mint_auth_seed"], &deep_amm::ID)
}
fn amm_config(index: u16) -> Pubkey {
    pda(&[b"amm_config", &index.to_be_bytes()], &deep_amm::ID)
}
const TOKEN_2022: Pubkey = anchor_spl::token_2022::ID;

thread_local! {
    /// The quote mint of this test thread's Env when it is a Token-2022 mint (security review
    /// I-4); every helper picks the token program by mint through `tp_of`.
    static QUOTE_T22: std::cell::Cell<Option<Pubkey>> = const { std::cell::Cell::new(None) };
}

/// Token program of `mint`: Token-2022 for this thread's Token-2022 quote, SPL Token otherwise.
fn tp_of(mint: &Pubkey) -> Pubkey {
    if QUOTE_T22.with(|q| q.get()) == Some(*mint) {
        TOKEN_2022
    } else {
        TOKEN
    }
}

fn ata(owner: &Pubkey, mint: &Pubkey) -> Pubkey {
    anchor_spl::associated_token::get_associated_token_address_with_program_id(owner, mint, &tp_of(mint))
}
fn custom(e: DeepError) -> u32 {
    anchor_lang::error::ERROR_CODE_OFFSET + e as u32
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

// ───────────── raw SPL Token instructions ─────────────

fn create_ata_ix(payer: &Pubkey, owner: &Pubkey, mint: &Pubkey) -> Instruction {
    Instruction {
        program_id: anchor_spl::associated_token::ID,
        accounts: vec![
            AccountMeta::new(*payer, true),
            AccountMeta::new(ata(owner, mint), false),
            AccountMeta::new_readonly(*owner, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(anchor_lang::system_program::ID, false),
            AccountMeta::new_readonly(tp_of(mint), false),
        ],
        data: vec![1],
    }
}

fn mint_to_ix(mint: &Pubkey, dest: &Pubkey, authority: &Pubkey, amount: u64) -> Instruction {
    let mut data = vec![7u8];
    data.extend_from_slice(&amount.to_le_bytes());
    Instruction {
        program_id: tp_of(mint),
        accounts: vec![
            AccountMeta::new(*mint, false),
            AccountMeta::new(*dest, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data,
    }
}

fn freeze_ix(account: &Pubkey, mint: &Pubkey, authority: &Pubkey, thaw: bool) -> Instruction {
    Instruction {
        program_id: tp_of(mint),
        accounts: vec![
            AccountMeta::new(*account, false),
            AccountMeta::new_readonly(*mint, false),
            AccountMeta::new_readonly(*authority, true),
        ],
        data: vec![if thaw { 11 } else { 10 }],
    }
}

fn sync_native_ix(account: &Pubkey) -> Instruction {
    Instruction {
        program_id: TOKEN,
        accounts: vec![AccountMeta::new(*account, false)],
        data: vec![17],
    }
}

/// A raw SPL Token mint account (82 bytes).
fn mint_account_data(authority: &Pubkey, decimals: u8, freeze: Option<&Pubkey>) -> Vec<u8> {
    let mut d = vec![0u8; 82];
    d[0..4].copy_from_slice(&1u32.to_le_bytes());
    d[4..36].copy_from_slice(authority.as_ref());
    d[44] = decimals;
    d[45] = 1;
    if let Some(f) = freeze {
        d[46..50].copy_from_slice(&1u32.to_le_bytes());
        d[50..82].copy_from_slice(f.as_ref());
    }
    d
}

// ───────────── environment ─────────────

struct Env {
    svm: LiteSVM,
    admin: Keypair,
    creator: Keypair,
    /// mint authority (and, for a stablecoin-like quote, freeze authority) of the quote
    issuer: Keypair,
    quote: Pubkey,
    /// DeepSwap quote/WSOL route pool (legacy AmmConfig #0, opened permissionlessly)
    route_pool: Pubkey,
}

#[derive(Debug)]
struct Token {
    mint: Pubkey,
    curve: Pubkey,
    vault: Pubkey,
    quote_vault: Pubkey,
}

fn base_params(fee_recipient: Pubkey, migration: Pubkey) -> ConfigParams {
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
        // V1 AmmConfig #1 (create-pool fee 0 here; see `graduate_v2_with_create_pool_fee…`)
        raydium_amm_config: amm_config(1),
        timelock_seconds: 0,
        launch_fee_usd_cents: 0,
        sell_protocol_fee_bps: 125,
        max_reward_bps: 500,
        referral_share_bps: 2_000,
    }
}

fn quote_params(route_pool: Pubkey, issuer_level: u8) -> QuoteConfigParams {
    QuoteConfigParams {
        launches_enabled: true,
        initial_virtual_quote: VIRTUAL_QUOTE,
        sol_route_pool: route_pool,
        max_rent_slippage_bps: 1_000,
        issuer_controlled_ok: issuer_level,
    }
}

const NOW: i64 = 1_900_000_000;

impl Env {
    /// deep-curve + deep-amm + Metaplex, Config, splitter, AmmConfig #0 (legacy, route pools)
    /// and #1 (V1, graduations, create-pool fee `grad_pool_fee`), a 6-decimal SPL quote mint
    /// (with a freeze authority when `freeze`), and its DeepSwap quote/WSOL route pool with a
    /// TWAP history of 600 s. No QuoteConfig yet.
    fn new(freeze: bool, grad_pool_fee: u64) -> Self {
        Self::new_with(freeze, grad_pool_fee, false)
    }

    /// As `new`, with the quote a Token-2022 mint (no extensions) when `t22`.
    fn new_with(freeze: bool, grad_pool_fee: u64, t22: bool) -> Self {
        QUOTE_T22.with(|q| q.set(None));
        let admin = Keypair::new();
        let mut svm = LiteSVM::new();
        svm.add_program_from_file(deep_curve::ID, so_path("DEEP_CURVE_SO"))
            .unwrap();
        svm.add_program_from_file(anchor_spl::metadata::ID, so_path("MPL_TOKEN_METADATA_SO"))
            .unwrap();
        svm.add_program_from_file(deep_amm::ID, so_path("DEEP_AMM_SO"))
            .unwrap();
        // the upgrade authority initialize_config checks
        let pd = pda(&[deep_curve::ID.as_ref()], &BPF_LOADER_UPGRADEABLE);
        let mut acc = svm.get_account(&pd).unwrap();
        acc.data[12] = 1;
        acc.data[13..45].copy_from_slice(admin.pubkey().as_ref());
        svm.set_account(pd, acc).unwrap();
        let rent82 = svm.minimum_balance_for_rent_exemption(82);
        svm.set_account(
            NATIVE_MINT,
            solana_account::Account {
                lamports: rent82,
                data: {
                    let mut m = vec![0u8; 82];
                    m[44] = 9;
                    m[45] = 1;
                    m
                },
                owner: TOKEN,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        let mut clock: anchor_lang::prelude::Clock = svm.get_sysvar();
        clock.unix_timestamp = NOW;
        svm.set_sysvar(&clock);
        let builder = load_keypair("BUILDER_KEYPAIR");
        let rent0 = svm.minimum_balance_for_rent_exemption(0);
        svm.airdrop(&builder.pubkey(), rent0).unwrap();

        let creator = Keypair::new();
        let issuer = Keypair::new();
        for k in [&admin, &creator, &issuer] {
            svm.airdrop(&k.pubkey(), 100 * SOL).unwrap();
        }
        let quote_kp = Keypair::new();
        let quote = quote_kp.pubkey();
        if t22 {
            QUOTE_T22.with(|q| q.set(Some(quote)));
        }
        svm.set_account(
            quote,
            solana_account::Account {
                lamports: rent82,
                data: mint_account_data(
                    &issuer.pubkey(),
                    6,
                    freeze.then(|| issuer.pubkey()).as_ref(),
                ),
                owner: tp_of(&quote),
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
        let mut env = Env {
            svm,
            admin,
            creator,
            issuer,
            quote,
            route_pool: Pubkey::default(),
        };

        // deep-curve Config + splitter (creates the fee vault's WSOL ATA)
        let fee_recipient = Keypair::new().pubkey();
        let migration = Keypair::new().pubkey();
        let admin_k = env.admin.insecure_clone();
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::InitializeConfig {
                admin: admin_k.pubkey(),
                config: config_pda(),
                treasury: pda(&[TREASURY_SEED], &deep_curve::ID),
                program: deep_curve::ID,
                program_data: pd,
                system_program: anchor_lang::system_program::ID,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::InitializeConfig {
                params: base_params(fee_recipient, migration),
            }
            .data(),
        };
        env.send(vec![ix], &[&admin_k]).expect("initialize_config");
        let treasury_wallet = env.user(SOL);
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::InitializeSplitter {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                admin: admin_k.pubkey(),
                config: config_pda(),
                splitter: pda(&[SPLITTER_SEED], &deep_curve::ID),
                fee_vault: fee_vault(),
                fee_vault_wsol: ata(&fee_vault(), &NATIVE_MINT),
                wsol_mint: NATIVE_MINT,
                token_program: TOKEN,
                associated_token_program: anchor_spl::associated_token::ID,
                system_program: anchor_lang::system_program::ID,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::InitializeSplitter {
                params: SplitterParams {
                    destinations: vec![DestinationParams {
                        wallet: treasury_wallet.pubkey(),
                        bps: 10_000,
                    }],
                    min_distribute_lamports: deep_curve::DEFAULT_MIN_DISTRIBUTE_LAMPORTS,
                },
            }
            .data(),
        };
        env.send(vec![ix], &[&admin_k]).expect("initialize_splitter");

        // deep-amm: #0 legacy (route pools), #1 V1 (graduations)
        let amm_admin = load_keypair("AMM_ADMIN_KEYPAIR");
        env.svm.airdrop(&amm_admin.pubkey(), 10 * SOL).unwrap();
        let cfg0 = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::CreateAmmConfig {
                owner: amm_admin.pubkey(),
                amm_config: amm_config(0),
                system_program: anchor_lang::system_program::ID,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::CreateAmmConfig {
                index: 0,
                trade_fee_rate: 2_500,
                protocol_fee_rate: 0,
                fund_fee_rate: deep_amm::deep_keys::BUILDER_FUND_FEE_RATE,
                create_pool_fee: 0,
                creator_fee_rate: 0,
            }
            .data(),
        };
        let cfg1 = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::CreateAmmConfig {
                owner: amm_admin.pubkey(),
                amm_config: amm_config(1),
                system_program: anchor_lang::system_program::ID,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::CreateAmmConfigV1 {
                index: 1,
                create_pool_fee: grad_pool_fee,
                buy_lp_fee_rate: 1_000,
                buy_protocol_fee_rate: 2_500,
                sell_lp_fee_rate: 1_000,
                sell_protocol_fee_rate: 6_500,
            }
            .data(),
        };
        env.send(vec![cfg0, cfg1], &[&amm_admin])
            .expect("deep-amm configs");

        // the quote/WSOL route pool: 1,000,000 quote : 100 SOL (10,000 quote per SOL)
        let lp = env.user(1_000 * SOL);
        env.fund_quote(&lp.pubkey(), 2_000_000 * Q);
        let wsol = ata(&lp.pubkey(), &NATIVE_MINT);
        let mut ixs = vec![create_ata_ix(&lp.pubkey(), &lp.pubkey(), &NATIVE_MINT)];
        ixs.push(anchor_lang::solana_program::system_instruction::transfer(
            &lp.pubkey(),
            &wsol,
            200 * SOL,
        ));
        ixs.push(sync_native_ix(&wsol));
        env.send(ixs, &[&lp]).expect("lp wsol");
        let pool = Keypair::new();
        let (m0, m1) = if env.quote < NATIVE_MINT {
            (env.quote, NATIVE_MINT)
        } else {
            (NATIVE_MINT, env.quote)
        };
        let amount = |m: &Pubkey| if *m == NATIVE_MINT { 100 * SOL } else { 1_000_000 * Q };
        let lp_mint = pda(&[b"pool_lp_mint", pool.pubkey().as_ref()], &deep_amm::ID);
        let ix = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::Initialize {
                creator: lp.pubkey(),
                amm_config: amm_config(0),
                authority: amm_authority(),
                pool_state: pool.pubkey(),
                token_0_mint: m0,
                token_1_mint: m1,
                lp_mint,
                creator_token_0: ata(&lp.pubkey(), &m0),
                creator_token_1: ata(&lp.pubkey(), &m1),
                creator_lp_token: ata(&lp.pubkey(), &lp_mint),
                token_0_vault: pda(
                    &[b"pool_vault", pool.pubkey().as_ref(), m0.as_ref()],
                    &deep_amm::ID,
                ),
                token_1_vault: pda(
                    &[b"pool_vault", pool.pubkey().as_ref(), m1.as_ref()],
                    &deep_amm::ID,
                ),
                create_pool_fee: deep_amm::create_pool_fee_reveiver::ID,
                observation_state: pda(
                    &[b"observation", pool.pubkey().as_ref()],
                    &deep_amm::ID,
                ),
                token_program: TOKEN,
                token_0_program: tp_of(&m0),
                token_1_program: tp_of(&m1),
                associated_token_program: anchor_spl::associated_token::ID,
                system_program: anchor_lang::system_program::ID,
                rent: RENT_SYSVAR,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::Initialize {
                init_amount_0: amount(&m0),
                init_amount_1: amount(&m1),
                open_time: 0,
            }
            .data(),
        };
        // a random (non-PDA) pool_state account must sign its creation
        let mut ix = ix;
        for m in ix.accounts.iter_mut() {
            if m.pubkey == pool.pubkey() {
                m.is_signer = true;
            }
        }
        env.send(vec![cu_limit_ix(400_000), ix], &[&lp, &pool])
            .expect("route pool");
        env.route_pool = pool.pubkey();
        // TWAP history: the first swap initializes the observation ring, the next ones add
        // slots; 1,000 s of history at a constant price (tiny swaps), above the 900 s minimum
        for dt in [10, 510, 1_010] {
            env.set_time(NOW + dt);
            env.route_swap(&lp, NATIVE_MINT, 1_000).expect("twap swap");
        }
        env
    }

    fn send(
        &mut self,
        ixs: Vec<Instruction>,
        signers: &[&Keypair],
    ) -> Result<TransactionMetadata, u32> {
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

    fn user(&mut self, lamports: u64) -> Keypair {
        let k = Keypair::new();
        self.svm.airdrop(&k.pubkey(), lamports).unwrap();
        k
    }

    fn set_time(&mut self, t: i64) {
        let mut clock: anchor_lang::prelude::Clock = self.svm.get_sysvar();
        clock.unix_timestamp = t;
        self.svm.set_sysvar(&clock);
    }

    fn now(&self) -> i64 {
        let clock: anchor_lang::prelude::Clock = self.svm.get_sysvar();
        clock.unix_timestamp
    }

    fn lamports(&self, k: &Pubkey) -> u64 {
        self.svm.get_balance(k).unwrap_or(0)
    }

    fn load<T: AccountDeserialize>(&self, k: &Pubkey) -> T {
        let acc = self.svm.get_account(k).expect("account exists");
        T::try_deserialize(&mut acc.data.as_slice()).expect("deserialize")
    }

    fn exists(&self, k: &Pubkey) -> bool {
        self.svm
            .get_account(k)
            .is_some_and(|a| a.lamports > 0 || !a.data.is_empty())
    }

    fn balance(&self, token_account: &Pubkey) -> u64 {
        match self.svm.get_account(token_account) {
            Some(a) if a.data.len() >= 72 => u64::from_le_bytes(a.data[64..72].try_into().unwrap()),
            _ => 0,
        }
    }

    fn qbal(&self, owner: &Pubkey) -> u64 {
        self.balance(&ata(owner, &self.quote))
    }

    fn curve(&self, t: &Token) -> BondingCurve {
        self.load(&t.curve)
    }

    fn fund_quote(&mut self, owner: &Pubkey, amount: u64) {
        let issuer = self.issuer.insecure_clone();
        let ixs = vec![
            create_ata_ix(&issuer.pubkey(), owner, &self.quote),
            mint_to_ix(&self.quote, &ata(owner, &self.quote), &issuer.pubkey(), amount),
        ];
        self.send(ixs, &[&issuer]).expect("fund quote");
    }

    fn route_swap(
        &mut self,
        trader: &Keypair,
        input: Pubkey,
        amount_in: u64,
    ) -> Result<TransactionMetadata, u32> {
        let d = self.svm.get_account(&self.route_pool).unwrap().data;
        let pk = |o: usize| Pubkey::new_from_array(d[o..o + 32].try_into().unwrap());
        let (v0, v1, m0, m1, obs) = (pk(72), pk(104), pk(168), pk(200), pk(296));
        let (in_v, out_v, in_m, out_m) = if input == m0 {
            (v0, v1, m0, m1)
        } else {
            (v1, v0, m1, m0)
        };
        let ix = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::Swap {
                payer: trader.pubkey(),
                authority: amm_authority(),
                amm_config: amm_config(0),
                pool_state: self.route_pool,
                input_token_account: ata(&trader.pubkey(), &in_m),
                output_token_account: ata(&trader.pubkey(), &out_m),
                input_vault: in_v,
                output_vault: out_v,
                input_token_program: tp_of(&in_m),
                output_token_program: tp_of(&out_m),
                input_token_mint: in_m,
                output_token_mint: out_m,
                observation_state: obs,
                event_authority: amm_event_authority(),
                program: deep_amm::ID,
            }
            .to_account_metas(None),
            data: deep_amm::instruction::SwapBaseInput {
                amount_in,
                minimum_amount_out: 0,
            }
            .data(),
        };
        self.send(vec![ix], &[trader])
    }

    // ── QuoteConfig ──

    fn ix_create_quote_config(&self, admin: &Pubkey, p: QuoteConfigParams) -> Instruction {
        Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::CreateQuoteConfig {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                admin: *admin,
                config: config_pda(),
                quote_mint: self.quote,
                quote_config: quote_config_pda(&self.quote),
                sol_route_pool: p.sol_route_pool,
                system_program: anchor_lang::system_program::ID,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::CreateQuoteConfig { params: p }.data(),
        }
    }

    fn ix_queue_quote(&self, admin: &Pubkey, p: QuoteConfigParams) -> Instruction {
        Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::QueueQuoteConfigUpdate {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                admin: *admin,
                config: config_pda(),
                quote_mint: self.quote,
                quote_config: quote_config_pda(&self.quote),
                pending: pending_quote_pda(&self.quote),
                sol_route_pool: p.sol_route_pool,
                system_program: anchor_lang::system_program::ID,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::QueueQuoteConfigUpdate { params: p }.data(),
        }
    }

    fn ix_apply_quote(&self, route: Pubkey) -> Instruction {
        Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::ApplyQuoteConfigUpdate {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                config: config_pda(),
                quote_mint: self.quote,
                quote_config: quote_config_pda(&self.quote),
                pending: pending_quote_pda(&self.quote),
                sol_route_pool: route,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::ApplyQuoteConfigUpdate {}.data(),
        }
    }

    fn create_quote_config(&mut self, issuer_level: u8) {
        let admin = self.admin.insecure_clone();
        let ix = self.ix_create_quote_config(&admin.pubkey(), quote_params(self.route_pool, issuer_level));
        self.send(vec![ix], &[&admin]).expect("create_quote_config");
    }

    fn update_config(&mut self, f: impl FnOnce(&mut ConfigParams)) {
        let cfg: deep_curve::Config = self.load(&config_pda());
        let mut p = base_params(cfg.fee_recipient, cfg.migration_authority);
        p.timelock_seconds = cfg.timelock_seconds;
        f(&mut p);
        let admin = self.admin.insecure_clone();
        let q = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::QueueConfigUpdate {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                admin: admin.pubkey(),
                config: config_pda(),
                pending_config: pending_config_pda(),
                system_program: anchor_lang::system_program::ID,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::QueueConfigUpdate { params: p }.data(),
        };
        let a = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::ApplyConfigUpdate {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                config: config_pda(),
                pending_config: pending_config_pda(),
            }
            .to_account_metas(None),
            data: deep_curve::instruction::ApplyConfigUpdate {}.data(),
        };
        self.send(vec![q, a], &[&admin]).expect("config update");
    }

    // ── token curves ──

    fn ix_create_token_v2(&self, mint: &Pubkey, model: u8, bps: u16) -> Instruction {
        let curve = curve_pda(mint);
        Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::CreateTokenV2 {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                creator: self.creator.pubkey(),
                config: config_pda(),
                quote_config: quote_config_pda(&self.quote),
                quote_mint: self.quote,
                mint: *mint,
                curve,
                vault: ata(&curve, mint),
                quote_vault: ata(&curve, &self.quote),
                metadata: metadata_pda(mint),
                price_update: deep_curve::pyth::SOL_USD_PRICE_UPDATE,
                fee_vault: fee_vault(),
                token_program: TOKEN,
                quote_token_program: tp_of(&self.quote),
                associated_token_program: anchor_spl::associated_token::ID,
                token_metadata_program: anchor_spl::metadata::ID,
                system_program: anchor_lang::system_program::ID,
                rent: RENT_SYSVAR,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::CreateTokenV2 {
                name: "Deep Quote".into(),
                symbol: "DQ".into(),
                uri: "https://example.invalid/q.json".into(),
                reward_model: model,
                reward_bps: bps,
                max_launch_fee_lamports: u64::MAX,
            }
            .data(),
        }
    }

    fn create_token(&mut self, model: u8, bps: u16) -> Result<Token, u32> {
        let mint = Keypair::new();
        let creator = self.creator.insecure_clone();
        let ix = self.ix_create_token_v2(&mint.pubkey(), model, bps);
        self.send(vec![cu_limit_ix(400_000), ix], &[&creator, &mint])?;
        let curve = curve_pda(&mint.pubkey());
        Ok(Token {
            mint: mint.pubkey(),
            curve,
            vault: ata(&curve, &mint.pubkey()),
            quote_vault: ata(&curve, &self.quote),
        })
    }

    fn trade_v2_accounts(&self, t: &Token, user: &Pubkey) -> Vec<AccountMeta> {
        deep_curve::accounts::TradeV2 {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            user: *user,
            config: config_pda(),
            mint: t.mint,
            curve: t.curve,
            vault: t.vault,
            user_token: ata(user, &t.mint),
            quote_mint: self.quote,
            quote_vault: t.quote_vault,
            user_quote: ata(user, &self.quote),
            token_program: TOKEN,
            quote_token_program: tp_of(&self.quote),
            associated_token_program: anchor_spl::associated_token::ID,
            system_program: anchor_lang::system_program::ID,
        }
        .to_account_metas(None)
    }

    fn ix_buy_v2(&self, t: &Token, user: &Pubkey, quote_in: u64, referrer: Option<&Pubkey>) -> Instruction {
        let mut accounts = self.trade_v2_accounts(t, user);
        if let Some(r) = referrer {
            accounts.push(AccountMeta::new(referral_pda(r), false));
            accounts.push(AccountMeta::new(
                ata(&deep_curve::referral_quote_authority(r).0, &self.quote),
                false,
            ));
        }
        Instruction {
            program_id: deep_curve::ID,
            accounts,
            data: deep_curve::instruction::BuyV2 {
                quote_in,
                min_tokens_out: 0,
                deadline: NO_DEADLINE,
            }
            .data(),
        }
    }

    fn ix_sell_v2(&self, t: &Token, user: &Pubkey, tokens_in: u64) -> Instruction {
        Instruction {
            program_id: deep_curve::ID,
            accounts: self.trade_v2_accounts(t, user),
            data: deep_curve::instruction::SellV2 {
                tokens_in,
                min_quote_out: 0,
                deadline: NO_DEADLINE,
            }
            .data(),
        }
    }

    fn buy(&mut self, t: &Token, user: &Keypair, quote_in: u64) -> Result<TransactionMetadata, u32> {
        let ix = self.ix_buy_v2(t, &user.pubkey(), quote_in, None);
        self.send(vec![ix], &[user])
    }

    fn sell(&mut self, t: &Token, user: &Keypair, tokens_in: u64) -> Result<TransactionMetadata, u32> {
        let ix = self.ix_sell_v2(t, &user.pubkey(), tokens_in);
        self.send(vec![ix], &[user])
    }

    /// A trader with `quote` units of the quote and some SOL for fees and rent.
    fn trader(&mut self, quote: u64) -> Keypair {
        let k = self.user(SOL);
        self.fund_quote(&k.pubkey(), quote);
        k
    }

    fn ix_claim_creator(&self, t: &Token) -> Instruction {
        Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::ClaimCreatorFeesV2 {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                creator: self.creator.pubkey(),
                curve: t.curve,
                quote_mint: self.quote,
                quote_vault: t.quote_vault,
                creator_quote: ata(&self.creator.pubkey(), &self.quote),
                quote_token_program: tp_of(&self.quote),
            }
            .to_account_metas(None),
            data: deep_curve::instruction::ClaimCreatorFeesV2 {}.data(),
        }
    }

    fn ix_sweep_protocol(&self, t: &Token) -> Instruction {
        Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::SweepProtocolFeesV2 {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                curve: t.curve,
                quote_mint: self.quote,
                quote_vault: t.quote_vault,
                fee_vault: fee_vault(),
                fee_vault_quote: ata(&fee_vault(), &self.quote),
                quote_token_program: tp_of(&self.quote),
            }
            .to_account_metas(None),
            data: deep_curve::instruction::SweepProtocolFeesV2 {}.data(),
        }
    }

    fn ix_sweep_holder(&self, t: &Token) -> Instruction {
        let hv = deep_curve::holder_vault_address(&t.mint);
        Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::SweepHolderFeesV2 {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                curve: t.curve,
                quote_mint: self.quote,
                quote_vault: t.quote_vault,
                holder_vault: hv,
                distributor: deep_curve::distributor_address(&t.mint, &self.quote),
                holder_vault_quote: ata(&hv, &self.quote),
                quote_token_program: tp_of(&self.quote),
            }
            .to_account_metas(None),
            data: deep_curve::instruction::SweepHolderFeesV2 {}.data(),
        }
    }

    fn ix_fund_graduation(&self, t: &Token, payer: &Pubkey) -> Instruction {
        let d = self.svm.get_account(&self.route_pool).unwrap().data;
        let pk = |o: usize| Pubkey::new_from_array(d[o..o + 32].try_into().unwrap());
        let quote_is_0 = pk(168) == self.quote;
        let (qv, wv) = if quote_is_0 { (pk(72), pk(104)) } else { (pk(104), pk(72)) };
        let gr = grad_rent(&t.mint);
        Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::FundGraduation {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                payer: *payer,
                curve: t.curve,
                quote_config: quote_config_pda(&self.quote),
                quote_mint: self.quote,
                quote_vault: t.quote_vault,
                grad_rent: gr,
                grad_rent_wsol: ata(&gr, &NATIVE_MINT),
                wsol_mint: NATIVE_MINT,
                route_pool: self.route_pool,
                route_amm_config: amm_config(0),
                amm_authority: amm_authority(),
                route_quote_vault: qv,
                route_wsol_vault: wv,
                route_observation: pk(296),
                amm_event_authority: amm_event_authority(),
                cp_swap_program: deep_amm::ID,
                token_program: TOKEN,
                quote_token_program: tp_of(&self.quote),
                associated_token_program: anchor_spl::associated_token::ID,
                system_program: anchor_lang::system_program::ID,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::FundGraduation {}.data(),
        }
    }

    fn graduate_accounts(&self, t: &Token) -> deep_curve::accounts::GraduateV2 {
        let c = self.curve(t);
        let pc = pool_creator();
        let pool_state = pda(&[RAYDIUM_POOL_SEED, t.mint.as_ref()], &deep_curve::ID);
        let lp_mint = pda(&[b"pool_lp_mint", pool_state.as_ref()], &deep_amm::ID);
        let (m0, m1) = if self.quote < t.mint {
            (self.quote, t.mint)
        } else {
            (t.mint, self.quote)
        };
        let cfg: deep_curve::Config = self.load(&config_pda());
        deep_curve::accounts::GraduateV2 {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            config: config_pda(),
            fee_vault: fee_vault(),
            fee_vault_quote: ata(&fee_vault(), &self.quote),
            mint: t.mint,
            curve: t.curve,
            vault: t.vault,
            quote_mint: self.quote,
            quote_vault: t.quote_vault,
            reward_recipient: deep_curve::reward_recipient_address(&c),
            pool_creator: pc,
            grad_rent: grad_rent(&t.mint),
            creator_token: ata(&pc, &t.mint),
            creator_quote: ata(&pc, &self.quote),
            pool_state,
            amm: deep_curve::accounts::GraduateAmmAccounts {
                amm_config: cfg.raydium_amm_config,
                permission: pda(&[b"permission", pc.as_ref()], &deep_amm::ID),
                raydium_authority: amm_authority(),
                lp_mint,
                token_0_vault: pda(&[b"pool_vault", pool_state.as_ref(), m0.as_ref()], &deep_amm::ID),
                token_1_vault: pda(&[b"pool_vault", pool_state.as_ref(), m1.as_ref()], &deep_amm::ID),
                create_pool_fee: deep_amm::create_pool_fee_reveiver::ID,
                observation_state: pda(&[b"observation", pool_state.as_ref()], &deep_amm::ID),
                creator_lp_token: ata(&pc, &lp_mint),
                cp_swap_program: deep_amm::ID,
            },
            token_program: TOKEN,
            quote_token_program: tp_of(&self.quote),
            associated_token_program: anchor_spl::associated_token::ID,
            system_program: anchor_lang::system_program::ID,
        }
    }

    fn ix_graduate_v2(&self, t: &Token) -> Instruction {
        Instruction {
            program_id: deep_curve::ID,
            accounts: self.graduate_accounts(t).to_account_metas(None),
            data: deep_curve::instruction::GraduateV2 {}.data(),
        }
    }

    fn graduate(&mut self, t: &Token, sender: &Keypair) -> Result<TransactionMetadata, u32> {
        let ix = self.ix_graduate_v2(t);
        self.send(vec![cu_limit_ix(600_000), ix], &[sender])
    }

    fn fund(&mut self, t: &Token, payer: &Keypair) -> Result<TransactionMetadata, u32> {
        let ix = self.ix_fund_graduation(t, &payer.pubkey());
        self.send(vec![cu_limit_ix(400_000), ix], &[payer])
    }

    /// Token-curve solvency, exact: the quote vault holds the real reserves (minus what the
    /// rent swap took) and every counter, and nothing else.
    fn assert_exact_vault(&self, t: &Token) {
        let c = self.curve(t);
        let raw = self.svm.get_account(&t.curve).unwrap().data;
        let spent = deep_curve::rent_quote_spent_of(&raw);
        let reserves = if c.graduated { 0 } else { c.real_sol_reserves - spent };
        assert_eq!(
            self.balance(&t.quote_vault),
            reserves + c.creator_fees_unclaimed + c.holder_fees_unclaimed + c.protocol_fees_unclaimed,
            "quote vault = reserves + counters, to the unit"
        );
        let rent = self.svm.minimum_balance_for_rent_exemption(raw.len());
        assert_eq!(self.lamports(&t.curve), rent, "a token curve holds only its rent in SOL");
    }
}

fn referral_pda(referrer: &Pubkey) -> Pubkey {
    pda(&[deep_curve::REFERRAL_SEED, referrer.as_ref()], &deep_curve::ID)
}

// ───────────────────────────── tests ─────────────────────────────

/// Owner decision 2026-11-24: the first QuoteConfig is a direct admin instruction (no
/// timelock); a second creation fails; every change afterwards goes through the timelock.
#[test]
fn quote_config_is_created_once_by_the_admin_and_changed_only_through_the_timelock() {
    let mut env = Env::new(false, 0);
    let admin = env.admin.insecure_clone();
    let stranger = env.user(SOL);

    // not the admin
    let ix = env.ix_create_quote_config(&stranger.pubkey(), quote_params(env.route_pool, 0));
    assert_eq!(env.send(vec![ix], &[&stranger]).unwrap_err(), custom(DeepError::Unauthorized));
    // a route pool that is not {quote, WSOL}
    let ix = env.ix_create_quote_config(&admin.pubkey(), quote_params(amm_config(0), 0));
    assert!(env.send(vec![ix], &[&admin]).is_err());
    // slippage above the cap
    let mut p = quote_params(env.route_pool, 0);
    p.max_rent_slippage_bps = deep_curve::MAX_RENT_SLIPPAGE_BPS + 1;
    let ix = env.ix_create_quote_config(&admin.pubkey(), p);
    assert_eq!(env.send(vec![ix], &[&admin]).unwrap_err(), custom(DeepError::RentSlippageAboveCap));
    // a quote side under which a curve could not graduate
    let mut p = quote_params(env.route_pool, 0);
    p.initial_virtual_quote = 0;
    let ix = env.ix_create_quote_config(&admin.pubkey(), p);
    assert_eq!(env.send(vec![ix], &[&admin]).unwrap_err(), custom(DeepError::GraduationImpossible));

    // the admin creates it directly, no queue
    env.create_quote_config(0);
    let q: QuoteConfig = env.load(&quote_config_pda(&env.quote));
    assert_eq!(q.version, 1);
    assert_eq!(q.quote_mint, env.quote);
    assert_eq!(q.token_program, TOKEN);
    assert_eq!(q.decimals, 6);
    assert!(q.launches_enabled);
    assert_eq!(q.initial_virtual_quote, VIRTUAL_QUOTE);
    assert_eq!(q.sol_route_pool, env.route_pool);
    assert_eq!(q.max_rent_slippage_bps, 1_000);
    assert_eq!(q.issuer_controlled_ok, 0);
    assert_eq!(
        env.svm.get_account(&quote_config_pda(&env.quote)).unwrap().data.len(),
        deep_curve::QUOTE_CONFIG_SIZE
    );

    // a second creation fails (account already in use), nothing changes
    let mut p = quote_params(env.route_pool, 0);
    p.launches_enabled = false;
    let ix = env.ix_create_quote_config(&admin.pubkey(), p.clone());
    assert!(env.send(vec![ix], &[&admin]).is_err());
    assert!(env.load::<QuoteConfig>(&quote_config_pda(&env.quote)).launches_enabled);

    // updates: the Config timelock (1 h), queued by the admin only, applied by anyone after eta
    env.update_config(|p| p.timelock_seconds = 3_600);
    let ix = env.ix_queue_quote(&stranger.pubkey(), p.clone());
    assert_eq!(env.send(vec![ix], &[&stranger]).unwrap_err(), custom(DeepError::Unauthorized));
    let ix = env.ix_queue_quote(&admin.pubkey(), p.clone());
    env.send(vec![ix], &[&admin]).expect("queue");
    let ix = env.ix_apply_quote(env.route_pool);
    assert_eq!(env.send(vec![ix], &[&stranger]).unwrap_err(), custom(DeepError::TimelockNotElapsed));
    assert!(env.load::<QuoteConfig>(&quote_config_pda(&env.quote)).launches_enabled);
    // launches still enabled until applied
    env.create_token(0, 0).expect("launch before the change applies");
    let now = env.now();
    env.set_time(now + 3_600);
    let ix = env.ix_apply_quote(env.route_pool);
    env.send(vec![ix], &[&stranger]).expect("apply after eta");
    assert!(!env.load::<QuoteConfig>(&quote_config_pda(&env.quote)).launches_enabled);
    assert_eq!(env.create_token(0, 0).unwrap_err(), custom(DeepError::QuoteLaunchesDisabled));
    // applied once only
    let ix = env.ix_apply_quote(env.route_pool);
    assert_eq!(env.send(vec![ix], &[&stranger]).unwrap_err(), custom(DeepError::NoPendingConfigUpdate));
}

/// USDC / USDT carry a freeze authority: refused unless `issuer_controlled_ok >= 1`.
#[test]
fn a_freeze_authority_needs_issuer_controlled_ok() {
    let mut env = Env::new(true, 0);
    let admin = env.admin.insecure_clone();
    let ix = env.ix_create_quote_config(&admin.pubkey(), quote_params(env.route_pool, 0));
    assert_eq!(env.send(vec![ix], &[&admin]).unwrap_err(), custom(DeepError::QuoteMintNotAllowed));
    assert!(!env.exists(&quote_config_pda(&env.quote)));
    env.create_quote_config(deep_curve::ISSUER_CONTROL_FREEZE);
    assert_eq!(
        env.load::<QuoteConfig>(&quote_config_pda(&env.quote)).issuer_controlled_ok,
        1
    );
}

/// The whole DEEP path: launch, trades (with a referrer), claims and sweeps, completion,
/// fund_graduation, graduate_v2; every quote unit reconciled, every new balance drained.
fn full_lifecycle(freeze: bool) {
    full_lifecycle_with(freeze, false)
}

fn full_lifecycle_with(freeze: bool, t22: bool) {
    let mut env = Env::new_with(freeze, 0, t22);
    env.create_quote_config(if freeze { 1 } else { 0 });
    let t = env
        .create_token(math::REWARD_MODEL_CREATOR, 100)
        .expect("create_token_v2");

    // launch state
    let raw = env.svm.get_account(&t.curve).unwrap().data;
    assert_eq!(raw.len(), deep_curve::BONDING_CURVE_V4_SIZE);
    assert_eq!(
        Pubkey::new_from_array(raw[196..228].try_into().unwrap()),
        env.quote
    );
    let c = env.curve(&t);
    assert_eq!(c.virtual_sol_reserves, VIRTUAL_QUOTE);
    assert_eq!(c.real_sol_reserves, 0);
    assert_eq!(c.protocol_fees_unclaimed, 0, "no SOL launch fee on the quote counters");
    assert_eq!(env.balance(&t.quote_vault), 0);
    env.assert_exact_vault(&t);

    // the referrer (approved partner) and its quote vault
    let referrer = env.user(SOL);
    let admin = env.admin.insecure_clone();
    let init_ref = Instruction {
        program_id: deep_curve::ID,
        accounts: deep_curve::accounts::InitReferral {
            referrer: referrer.pubkey(),
            referral: referral_pda(&referrer.pubkey()),
            system_program: anchor_lang::system_program::ID,
        }
        .to_account_metas(None),
        data: deep_curve::instruction::InitReferral {}.data(),
    };
    let rqa = deep_curve::referral_quote_authority(&referrer.pubkey()).0;
    let init_rq = Instruction {
        program_id: deep_curve::ID,
        accounts: deep_curve::accounts::InitReferralQuoteVault {
            referrer: referrer.pubkey(),
            referral_quote_authority: rqa,
            quote_config: quote_config_pda(&env.quote),
            quote_mint: env.quote,
            referral_quote_vault: ata(&rqa, &env.quote),
            quote_token_program: tp_of(&env.quote),
            associated_token_program: anchor_spl::associated_token::ID,
            system_program: anchor_lang::system_program::ID,
        }
        .to_account_metas(None),
        data: deep_curve::instruction::InitReferralQuoteVault {}.data(),
    };
    env.send(vec![init_ref, init_rq], &[&referrer]).expect("referral setup");
    let approve = Instruction {
        program_id: deep_curve::ID,
        accounts: deep_curve::accounts::SetReferralApproved {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            admin: admin.pubkey(),
            config: config_pda(),
            referral: referral_pda(&referrer.pubkey()),
        }
        .to_account_metas(None),
        data: deep_curve::instruction::SetReferralApproved {
            referrer: referrer.pubkey(),
            approved: true,
        }
        .data(),
    };
    env.send(vec![approve], &[&admin]).expect("approve");

    // trades, each checked against the math and the exact vault
    let mut paid_in: u128 = 0; // quote that entered from traders
    let mut paid_out: u128 = 0; // quote that left to traders
    let alice = env.trader(500_000 * Q);
    let bob = env.trader(500_000 * Q);
    for (who, amount, with_ref) in [(&alice, 1_000 * Q + 7, true), (&bob, 79, false), (&bob, 12_345 * Q, true)] {
        let before = env.curve(&t);
        let q = math::quote_buy(&before.to_math(), amount, &before.fees(true), 0).unwrap();
        let ref_before = env.balance(&ata(&rqa, &env.quote));
        let ix = env.ix_buy_v2(&t, &who.pubkey(), amount, with_ref.then(|| referrer.pubkey()).as_ref());
        env.send(vec![ix], &[who]).expect("buy_v2");
        paid_in += q.sol_in as u128;
        let after = env.curve(&t);
        assert_eq!(after.real_sol_reserves, q.next.real_sol_reserves);
        assert_eq!(env.balance(&ata(&who.pubkey(), &t.mint)) >= q.tokens_out, true);
        let ref_paid = env.balance(&ata(&rqa, &env.quote)) - ref_before;
        if with_ref {
            assert_eq!(
                ref_paid,
                math::referral_split(q.fees.protocol, 2_000).unwrap().referral
            );
        } else {
            assert_eq!(ref_paid, 0);
        }
        env.assert_exact_vault(&t);
    }
    // a sell
    let tokens = env.balance(&ata(&alice.pubkey(), &t.mint)) / 3;
    let before = env.curve(&t);
    let q = math::quote_sell(&before.to_math(), tokens, &before.fees(false), 0).unwrap();
    let alice_q = env.qbal(&alice.pubkey());
    env.sell(&t, &alice, tokens).expect("sell_v2");
    assert_eq!(env.qbal(&alice.pubkey()) - alice_q, q.sol_out);
    paid_out += q.sol_out as u128;
    env.assert_exact_vault(&t);

    // the SOL instructions refuse a token curve
    let sweep_sol = Instruction {
        program_id: deep_curve::ID,
        accounts: deep_curve::accounts::SweepProtocolFees {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            curve: t.curve,
            fee_vault: fee_vault(),
        }
        .to_account_metas(None),
        data: deep_curve::instruction::SweepProtocolFees {}.data(),
    };
    let s = env.user(SOL);
    assert_eq!(env.send(vec![sweep_sol], &[&s]).unwrap_err(), custom(DeepError::WrongQuote));
    let claim_sol = Instruction {
        program_id: deep_curve::ID,
        accounts: deep_curve::accounts::ClaimCreatorFees {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            creator: env.creator.pubkey(),
            curve: t.curve,
        }
        .to_account_metas(None),
        data: deep_curve::instruction::ClaimCreatorFees {}.data(),
    };
    let creator = env.creator.insecure_clone();
    assert_eq!(env.send(vec![claim_sol], &[&creator]).unwrap_err(), custom(DeepError::WrongQuote));

    // claims and sweeps drain their counters exactly
    let c = env.curve(&t);
    assert!(c.creator_fees_unclaimed > 0 && c.protocol_fees_unclaimed > 0);
    let create_creator_ata = create_ata_ix(&creator.pubkey(), &creator.pubkey(), &env.quote);
    let ix = env.ix_claim_creator(&t);
    env.send(vec![create_creator_ata, ix], &[&creator]).expect("claim_creator_fees_v2");
    assert_eq!(env.qbal(&creator.pubkey()), c.creator_fees_unclaimed);
    assert_eq!(env.curve(&t).creator_fees_unclaimed, 0);
    let ix = env.ix_sweep_protocol(&t);
    assert!(env.send(vec![ix], &[&s]).is_err(), "ATA(quote, fee vault) does not exist yet");
    let mk = create_ata_ix(&s.pubkey(), &fee_vault(), &env.quote);
    let ix = env.ix_sweep_protocol(&t);
    env.send(vec![mk, ix], &[&s]).expect("sweep_protocol_fees_v2");
    assert_eq!(env.qbal(&fee_vault()), c.protocol_fees_unclaimed);
    assert_eq!(env.curve(&t).protocol_fees_unclaimed, 0);
    let ix = env.ix_sweep_protocol(&t);
    assert_eq!(env.send(vec![ix], &[&s]).unwrap_err(), custom(DeepError::ZeroAmount));
    // not a Holder token
    let ix = env.ix_sweep_holder(&t);
    assert!(env.send(vec![ix], &[&s]).is_err());
    env.assert_exact_vault(&t);

    // the referrer claims everything and closes its vault (rent back)
    let referred = env.balance(&ata(&rqa, &env.quote));
    assert!(referred > 0);
    let mk = create_ata_ix(&referrer.pubkey(), &referrer.pubkey(), &env.quote);
    let claim = Instruction {
        program_id: deep_curve::ID,
        accounts: deep_curve::accounts::ClaimReferralQuote {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            referrer: referrer.pubkey(),
            referral_quote_authority: rqa,
            quote_mint: env.quote,
            referral_quote_vault: ata(&rqa, &env.quote),
            referrer_quote: ata(&referrer.pubkey(), &env.quote),
            quote_token_program: tp_of(&env.quote),
        }
        .to_account_metas(None),
        data: deep_curve::instruction::ClaimReferralQuote { close: true }.data(),
    };
    env.send(vec![mk, claim], &[&referrer]).expect("claim_referral_quote");
    assert_eq!(env.qbal(&referrer.pubkey()), referred);
    assert!(!env.exists(&ata(&rqa, &env.quote)), "vault closed, rent returned");

    // fund_graduation before completion: refused
    let cranker = env.user(10 * SOL);
    assert_eq!(env.fund(&t, &cranker).unwrap_err(), custom(DeepError::CurveNotComplete));

    // complete the curve
    let whale = env.trader(1_000_000 * Q);
    let before = env.curve(&t);
    let q = math::quote_buy(&before.to_math(), 400_000 * Q, &before.fees(true), 0).unwrap();
    env.buy(&t, &whale, 400_000 * Q).expect("whale");
    paid_in += q.sol_in as u128;
    let c = env.curve(&t);
    assert!(c.complete);
    env.assert_exact_vault(&t);
    // graduate before funding: the pool creator has no SOL for the rent
    assert!(env.graduate(&t, &cranker).is_err());
    assert!(!env.curve(&t).graduated);

    // fund_graduation: exact rent bought out of the migration fee, payer refunded exactly
    let alloc = math::graduation_allocation(&c.to_math(), c.migration_fee_bps).unwrap();
    let route_quote_before = env.route_quote_balance();
    let payer_before = env.lamports(&cranker.pubkey());
    let meta = env.fund(&t, &cranker).expect("fund_graduation");
    assert_eq!(env.lamports(&cranker.pubkey()), payer_before - TX_FEE, "payer fronts nothing net");
    let raw = env.svm.get_account(&t.curve).unwrap().data;
    let spent = deep_curve::rent_quote_spent_of(&raw);
    assert!(spent > 0 && spent < alloc.migration_fee);
    assert_eq!(env.route_quote_balance() - route_quote_before, spent, "the swap took exactly `spent`");
    let needed = env.grad_rent_needed();
    assert_eq!(env.lamports(&grad_rent(&t.mint)), needed, "exactly the rent, in grad_rent");
    assert!(!env.exists(&ata(&grad_rent(&t.mint), &NATIVE_MINT)), "temporary WSOL closed");
    env.assert_exact_vault(&t);
    eprintln!("fund_graduation: {} CU, {} quote units for {} lamports", meta.compute_units_consumed, spent, needed);
    // a second call buys nothing
    let payer_before = env.lamports(&cranker.pubkey());
    env.fund(&t, &cranker).expect("already funded: no-op");
    assert_eq!(env.lamports(&cranker.pubkey()), payer_before - TX_FEE);
    assert_eq!(deep_curve::rent_quote_spent_of(&env.svm.get_account(&t.curve).unwrap().data), spent);

    // graduate_v2
    let fee_vault_sol = env.lamports(&fee_vault());
    let fee_vault_q = env.qbal(&fee_vault());
    let tx_len = env.graduate_tx_len(&t, &cranker);
    assert!(tx_len <= 1_232, "graduate_v2 fits a legacy transaction: {tx_len} bytes");
    let meta = env.graduate(&t, &cranker).expect("graduate_v2");
    eprintln!("graduate_v2: {} CU, {} bytes", meta.compute_units_consumed, tx_len);
    let g = env.curve(&t);
    assert!(g.graduated);
    assert_eq!(g.real_sol_reserves, 0);
    assert_eq!(g.protocol_fees_unclaimed, 0);
    let pool_state = pda(&[RAYDIUM_POOL_SEED, t.mint.as_ref()], &deep_curve::ID);
    assert_eq!(g.pool, pool_state);
    let k = env.graduate_accounts(&t);
    let (pool_quote_vault, pool_token_vault) = if env.quote < t.mint {
        (k.amm.token_0_vault, k.amm.token_1_vault)
    } else {
        (k.amm.token_1_vault, k.amm.token_0_vault)
    };
    assert_eq!(env.balance(&pool_quote_vault), alloc.lp_sol, "the pool got lp_quote");
    assert_eq!(env.balance(&pool_token_vault), alloc.lp_tokens);
    assert_eq!(env.balance(&t.vault), 0, "reserve tokens burned");
    // the migration-fee rest and the protocol fees since the sweep → ATA(quote, fee vault)
    assert_eq!(
        env.qbal(&fee_vault()) - fee_vault_q,
        (alloc.migration_fee - spent) + c.protocol_fees_unclaimed
    );
    // every temporary balance drained
    assert_eq!(env.lamports(&grad_rent(&t.mint)), 0);
    assert_eq!(env.lamports(&pool_creator()), 0);
    assert!(!env.exists(&ata(&pool_creator(), &env.quote)));
    assert!(!env.exists(&ata(&pool_creator(), &t.mint)));
    assert!(!env.exists(&k.amm.creator_lp_token));
    // SOL left after the pool's rent (the closed temporary accounts' rent) → fee vault
    assert!(env.lamports(&fee_vault()) > fee_vault_sol);
    // only the reward counters remain in the quote vault (creator's since the last claim)
    env.assert_exact_vault(&t);
    assert_eq!(env.balance(&t.quote_vault), g.creator_fees_unclaimed);
    // the pool is a V1 pool quoted in the quote, carrying the token's reward rate
    let p = env.svm.get_account(&pool_state).unwrap().data;
    assert_eq!(p[deep_amm::states::POOL_STATE_REWARD_MODEL_OFFSET], math::REWARD_MODEL_CREATOR);
    assert_eq!(
        u64::from_le_bytes(p[421..429].try_into().unwrap()),
        100 * deep_curve::raydium::RATE_PER_BPS
    );
    // a second graduation fails
    assert_eq!(env.graduate(&t, &cranker).unwrap_err(), custom(DeepError::AlreadyGraduated));
    // the creator's last reward fees are still claimable, exactly
    let left = g.creator_fees_unclaimed;
    let before = env.qbal(&creator.pubkey());
    let ix = env.ix_claim_creator(&t);
    env.send(vec![ix], &[&creator]).expect("claim after graduation");
    assert_eq!(env.qbal(&creator.pubkey()) - before, left);
    assert_eq!(env.balance(&t.quote_vault), 0, "quote vault drained to the unit");

    // reconciliation: everything traders put in (net of what they took out) is now in the
    // pool, the fee vault, the creator's, the referrer's and the route pool's hands
    let total_out = env.balance(&pool_quote_vault) as u128
        + env.qbal(&fee_vault()) as u128
        + env.qbal(&creator.pubkey()) as u128
        + referred as u128
        + spent as u128;
    assert_eq!(paid_in - paid_out, total_out, "every quote unit accounted for");
}

impl Env {
    fn route_quote_balance(&self) -> u64 {
        let d = self.svm.get_account(&self.route_pool).unwrap().data;
        let pk = |o: usize| Pubkey::new_from_array(d[o..o + 32].try_into().unwrap());
        let v = if pk(168) == self.quote { pk(72) } else { pk(104) };
        self.balance(&v)
    }

    /// `graduation_rent_lamports`, recomputed here (a Token-2022 quote without extensions:
    /// its pool vault is 165 bytes, the pool creator's ATA 170 with ImmutableOwner).
    fn grad_rent_needed(&self) -> u64 {
        let quote_ata = if tp_of(&self.quote) == TOKEN_2022 { 170 } else { 165 };
        [
            deep_amm::states::PoolState::LEN,
            deep_amm::states::ObservationState::LEN,
            82,
            165,
            165,
            165,
            165,
            quote_ata,
        ]
        .iter()
        .map(|l| self.svm.minimum_balance_for_rent_exemption(*l))
        .sum()
    }

    fn graduate_tx_len(&self, t: &Token, payer: &Keypair) -> usize {
        let tx = Transaction::new_signed_with_payer(
            &[cu_limit_ix(600_000), self.ix_graduate_v2(t)],
            Some(&payer.pubkey()),
            &[payer],
            self.svm.latest_blockhash(),
        );
        bincode_len(&tx)
    }
}

fn bincode_len(tx: &Transaction) -> usize {
    // signatures (short-vec) + message
    let msg = tx.message.serialize();
    1 + 64 * tx.signatures.len() + msg.len()
}

#[test]
fn deep_quote_launch_trade_claims_sweeps_fund_and_graduate() {
    full_lifecycle(false);
}

/// USDC / USDT: a 6-decimal quote with a freeze authority, accepted with
/// `issuer_controlled_ok = 1`; the same lifecycle.
/// Security review I-4: a Token-2022 quote (no extensions) through the whole lifecycle: launch,
/// trades, claims, sweeps, referral, the rent swap through a Token-2022/WSOL route pool, and
/// `graduate_v2` into a DeepSwap pool with a Token-2022 quote vault, every quote unit accounted.
#[test]
fn token_2022_quote_full_lifecycle() {
    full_lifecycle_with(false, true);
}

#[test]
fn stablecoin_like_quote_with_freeze_authority_full_lifecycle() {
    full_lifecycle(true);
}

/// The issuer freezes the curve's quote vault: buys, sells, claims and sweeps fail and move
/// nothing; after the thaw everything works and nothing was stranded.
#[test]
fn a_frozen_quote_vault_fails_safely_and_recovers_on_thaw() {
    let mut env = Env::new(true, 0);
    env.create_quote_config(deep_curve::ISSUER_CONTROL_FREEZE);
    let t = env.create_token(math::REWARD_MODEL_CREATOR, 100).unwrap();
    let alice = env.trader(100_000 * Q);
    env.buy(&t, &alice, 10_000 * Q).expect("buy");
    let issuer = env.issuer.insecure_clone();
    let ix = freeze_ix(&t.quote_vault, &env.quote, &issuer.pubkey(), false);
    env.send(vec![ix], &[&issuer]).expect("freeze the curve's quote vault");

    let snapshot = |env: &Env| {
        (
            env.svm.get_account(&t.curve).unwrap().data,
            env.balance(&t.quote_vault),
            env.qbal(&alice.pubkey()),
            env.balance(&ata(&alice.pubkey(), &t.mint)),
        )
    };
    let before = snapshot(&env);
    assert!(env.buy(&t, &alice, 1_000 * Q).is_err());
    let tokens = env.balance(&ata(&alice.pubkey(), &t.mint)) / 2;
    assert!(env.sell(&t, &alice, tokens).is_err());
    let creator = env.creator.insecure_clone();
    let mk = create_ata_ix(&creator.pubkey(), &creator.pubkey(), &env.quote);
    env.send(vec![mk], &[&creator]).unwrap();
    let ix = env.ix_claim_creator(&t);
    assert!(env.send(vec![ix], &[&creator]).is_err());
    let s = env.user(SOL);
    let mk = create_ata_ix(&s.pubkey(), &fee_vault(), &env.quote);
    env.send(vec![mk], &[&s]).unwrap();
    let ix = env.ix_sweep_protocol(&t);
    assert!(env.send(vec![ix], &[&s]).is_err());
    assert_eq!(snapshot(&env), before, "nothing moved while frozen");

    let ix = freeze_ix(&t.quote_vault, &env.quote, &issuer.pubkey(), true);
    env.send(vec![ix], &[&issuer]).expect("thaw");
    env.sell(&t, &alice, tokens).expect("sell after thaw");
    let c = env.curve(&t);
    let ix = env.ix_claim_creator(&t);
    env.send(vec![ix], &[&creator]).expect("claim after thaw");
    assert_eq!(env.qbal(&creator.pubkey()), c.creator_fees_unclaimed);
    let ix = env.ix_sweep_protocol(&t);
    env.send(vec![ix], &[&s]).expect("sweep after thaw");
    assert_eq!(env.qbal(&fee_vault()), c.protocol_fees_unclaimed);
    env.assert_exact_vault(&t);
}

/// SOL curves are untouched: still 196 bytes, the SOL instructions work as before on them,
/// and every token-quote instruction refuses them (and vice versa).
#[test]
fn sol_curves_are_unchanged_and_the_two_kinds_never_mix() {
    let mut env = Env::new(false, 0);
    env.create_quote_config(0);
    // a SOL curve through the unchanged create_token
    let mint = Keypair::new();
    let curve = curve_pda(&mint.pubkey());
    let creator = env.creator.insecure_clone();
    let ix = Instruction {
        program_id: deep_curve::ID,
        accounts: deep_curve::accounts::CreateToken {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            creator: creator.pubkey(),
            config: config_pda(),
            mint: mint.pubkey(),
            curve,
            vault: ata(&curve, &mint.pubkey()),
            metadata: metadata_pda(&mint.pubkey()),
            price_update: deep_curve::pyth::SOL_USD_PRICE_UPDATE,
            token_program: TOKEN,
            associated_token_program: anchor_spl::associated_token::ID,
            token_metadata_program: anchor_spl::metadata::ID,
            system_program: anchor_lang::system_program::ID,
            rent: RENT_SYSVAR,
        }
        .to_account_metas(None),
        data: deep_curve::instruction::CreateToken {
            name: "Sol".into(),
            symbol: "S".into(),
            uri: "https://example.invalid/s.json".into(),
            reward_model: 0,
            reward_bps: 0,
            max_launch_fee_lamports: u64::MAX,
        }
        .data(),
    };
    env.send(vec![ix], &[&creator, &mint]).expect("SOL create_token");
    assert_eq!(
        env.svm.get_account(&curve).unwrap().data.len(),
        deep_curve::BONDING_CURVE_V3_SIZE,
        "a SOL curve is still a 196-byte v3 curve"
    );
    let sol_t = Token {
        mint: mint.pubkey(),
        curve,
        vault: ata(&curve, &mint.pubkey()),
        quote_vault: ata(&curve, &env.quote),
    };
    // a SOL buy works and matches the math
    let user = env.user(10 * SOL);
    let before: BondingCurve = env.load(&curve);
    let q = math::quote_buy(&before.to_math(), SOL, &before.fees(true), 0).unwrap();
    let buy = Instruction {
        program_id: deep_curve::ID,
        accounts: deep_curve::accounts::Trade {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            user: user.pubkey(),
            config: config_pda(),
            mint: mint.pubkey(),
            curve,
            vault: ata(&curve, &mint.pubkey()),
            user_token: ata(&user.pubkey(), &mint.pubkey()),
            token_program: TOKEN,
            associated_token_program: anchor_spl::associated_token::ID,
            system_program: anchor_lang::system_program::ID,
        }
        .to_account_metas(None),
        data: deep_curve::instruction::Buy {
            sol_in: SOL,
            min_tokens_out: 0,
            deadline: NO_DEADLINE,
        }
        .data(),
    };
    env.send(vec![buy.clone()], &[&user]).expect("SOL buy");
    assert_eq!(env.balance(&ata(&user.pubkey(), &mint.pubkey())), q.tokens_out);
    // buy_v2 on a SOL curve: refused (its quote vault does not even exist)
    let ix = env.ix_buy_v2(&sol_t, &user.pubkey(), 10 * Q, None);
    assert!(env.send(vec![ix], &[&user]).is_err());
    // the SOL buy on a token curve: refused
    let tok = env.create_token(0, 0).unwrap();
    let mut b = buy.clone();
    for m in b.accounts.iter_mut() {
        if m.pubkey == mint.pubkey() {
            m.pubkey = tok.mint;
        } else if m.pubkey == curve {
            m.pubkey = tok.curve;
        } else if m.pubkey == ata(&curve, &mint.pubkey()) {
            m.pubkey = tok.vault;
        } else if m.pubkey == ata(&user.pubkey(), &mint.pubkey()) {
            m.pubkey = ata(&user.pubkey(), &tok.mint);
        }
    }
    let lamports = env.lamports(&tok.curve);
    assert_eq!(env.send(vec![b], &[&user]).unwrap_err(), custom(DeepError::WrongQuote));
    assert_eq!(env.lamports(&tok.curve), lamports);
    // the SOL graduate on a token curve: refused (checked before anything else)
    let whale = env.trader(1_000_000 * Q);
    env.buy(&tok, &whale, 400_000 * Q).unwrap();
    assert!(env.curve(&tok).complete);
    let k = env.graduate_accounts(&tok);
    let sol_grad = Instruction {
        program_id: deep_curve::ID,
        accounts: deep_curve::accounts::Graduate {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            config: config_pda(),
            fee_vault: fee_vault(),
            mint: tok.mint,
            curve: tok.curve,
            vault: tok.vault,
            reward_recipient: k.reward_recipient,
            pool_creator: pool_creator(),
            creator_token: k.creator_token,
            wsol_mint: NATIVE_MINT,
            creator_wsol: ata(&pool_creator(), &NATIVE_MINT),
            creator_lp_token: k.amm.creator_lp_token,
            pool_state: k.pool_state,
            amm_config: k.amm.amm_config,
            permission: k.amm.permission,
            raydium_authority: k.amm.raydium_authority,
            lp_mint: k.amm.lp_mint,
            token_0_vault: k.amm.token_0_vault,
            token_1_vault: k.amm.token_1_vault,
            create_pool_fee: k.amm.create_pool_fee,
            observation_state: k.amm.observation_state,
            cp_swap_program: deep_amm::ID,
            token_program: TOKEN,
            associated_token_program: anchor_spl::associated_token::ID,
            system_program: anchor_lang::system_program::ID,
        }
        .to_account_metas(None),
        data: deep_curve::instruction::Graduate {}.data(),
    };
    let s = env.user(SOL);
    assert_eq!(
        env.send(vec![cu_limit_ix(400_000), sol_grad], &[&s]).unwrap_err(),
        custom(DeepError::WrongQuote)
    );
    // migrate_curve does not touch a token curve
    let mig = Instruction {
        program_id: deep_curve::ID,
        accounts: deep_curve::accounts::MigrateCurve {
            payer: s.pubkey(),
            mint: tok.mint,
            curve: tok.curve,
            system_program: anchor_lang::system_program::ID,
        }
        .to_account_metas(None),
        data: deep_curve::instruction::MigrateCurve {}.data(),
    };
    assert_eq!(env.send(vec![mig], &[&s]).unwrap_err(), custom(DeepError::InvalidParams));
}

/// fund_graduation bounds: the TWAP window, the slippage bound (nothing moves when the pool
/// asks for more), a top-up in SOL instead of a swap, and a migration fee too small.
#[test]
fn fund_graduation_is_bounded_by_the_twap_and_never_strands_funds() {
    let mut env = Env::new(false, 0);
    // 0 slippage: the pool's own fee alone exceeds the bound
    let admin = env.admin.insecure_clone();
    let mut p = quote_params(env.route_pool, 0);
    p.max_rent_slippage_bps = 0;
    let ix = env.ix_create_quote_config(&admin.pubkey(), p);
    env.send(vec![ix], &[&admin]).unwrap();
    let t = env.create_token(0, 0).unwrap();
    let whale = env.trader(1_000_000 * Q);
    env.buy(&t, &whale, 400_000 * Q).unwrap();
    let cranker = env.user(10 * SOL);
    let before = (
        env.balance(&t.quote_vault),
        env.lamports(&grad_rent(&t.mint)),
        env.svm.get_account(&t.curve).unwrap().data,
    );
    assert!(env.fund(&t, &cranker).is_err(), "pool asks above TWAP x (1 + 0)");
    assert_eq!(
        (
            env.balance(&t.quote_vault),
            env.lamports(&grad_rent(&t.mint)),
            env.svm.get_account(&t.curve).unwrap().data,
        ),
        before,
        "a failed fund moves nothing"
    );

    // anyone can top up grad_rent in SOL instead; fund then buys nothing, graduate works
    let needed = env.grad_rent_needed();
    env.svm.airdrop(&grad_rent(&t.mint), needed).unwrap();
    env.fund(&t, &cranker).expect("already funded: no-op");
    assert_eq!(deep_curve::rent_quote_spent_of(&env.svm.get_account(&t.curve).unwrap().data), 0);
    let c = env.curve(&t);
    let alloc = math::graduation_allocation(&c.to_math(), c.migration_fee_bps).unwrap();
    let mk = create_ata_ix(&cranker.pubkey(), &fee_vault(), &env.quote);
    env.send(vec![mk], &[&cranker]).unwrap();
    env.graduate(&t, &cranker).expect("graduate on donated rent");
    // the whole migration fee (nothing spent on rent) went to the fee vault in quote
    assert_eq!(env.qbal(&fee_vault()), alloc.migration_fee + c.protocol_fees_unclaimed);
    assert_eq!(env.lamports(&grad_rent(&t.mint)), 0);
    env.assert_exact_vault(&t);
}

/// Holder tokens on a token quote: the (mint, quote) deep-rewards distributor must exist before
/// a holder sweep or a graduation (otherwise the reward could land where deep-rewards'
/// `recover_stray` would sweep it). Without it both are refused and the fees stay counted.
#[test]
fn holder_quote_tokens_need_their_distributor() {
    let mut env = Env::new(false, 0);
    env.create_quote_config(0);
    let t = env.create_token(math::REWARD_MODEL_HOLDER, 100).unwrap();
    let whale = env.trader(1_000_000 * Q);
    env.buy(&t, &whale, 400_000 * Q).unwrap();
    let c = env.curve(&t);
    assert!(c.holder_fees_unclaimed > 0);
    let s = env.user(10 * SOL);
    let hv = deep_curve::holder_vault_address(&t.mint);
    let mk = create_ata_ix(&s.pubkey(), &hv, &env.quote);
    let ix = env.ix_sweep_holder(&t);
    assert_eq!(env.send(vec![mk, ix], &[&s]).unwrap_err(), custom(DeepError::DistributorMissing));
    env.fund(&t, &s).expect("fund");
    let mk = create_ata_ix(&s.pubkey(), &fee_vault(), &env.quote);
    env.send(vec![mk], &[&s]).unwrap();
    assert_eq!(env.graduate(&t, &s).unwrap_err(), custom(DeepError::DistributorMissing));
    assert_eq!(env.curve(&t).holder_fees_unclaimed, c.holder_fees_unclaimed);
    env.assert_exact_vault(&t);
}

/// deep-amm (feat/mq2-amm-rewards) waives the 0.15 SOL create-pool fee for `GRADUATION_PAYER`
/// on a pair without WSOL, so a token graduation succeeds under a config that charges it (the
/// rent `fund_graduation` buys does not include the fee).
#[test]
fn graduate_v2_with_create_pool_fee_needs_the_deep_amm_waiver() {
    let mut env = Env::new(false, deep_amm::deep_keys::MAX_CREATE_POOL_FEE);
    env.create_quote_config(0);
    let t = env.create_token(0, 0).unwrap();
    let whale = env.trader(1_000_000 * Q);
    env.buy(&t, &whale, 400_000 * Q).unwrap();
    let s = env.user(10 * SOL);
    env.fund(&t, &s).expect("fund");
    let mk = create_ata_ix(&s.pubkey(), &fee_vault(), &env.quote);
    env.send(vec![mk], &[&s]).unwrap();
    env.graduate(&t, &s).expect("graduate with the waiver");
    assert_eq!(env.lamports(&pool_creator()), 0);
    env.assert_exact_vault(&t);
}

// ───────────── grad_rent sweep and Holder graduation ─────────────

impl Env {
    fn ix_sweep_grad_rent(&self, mint: &Pubkey) -> Instruction {
        Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::SweepGradRent {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                curve: curve_pda(mint),
                grad_rent: grad_rent(mint),
                fee_vault: fee_vault(),
                system_program: anchor_lang::system_program::ID,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::SweepGradRent {}.data(),
        }
    }

    /// A SOL curve through the unchanged `create_token`; returns its mint.
    fn create_sol_curve(&mut self) -> Pubkey {
        let mint = Keypair::new();
        let curve = curve_pda(&mint.pubkey());
        let creator = self.creator.insecure_clone();
        let ix = Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::CreateToken {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                creator: creator.pubkey(),
                config: config_pda(),
                mint: mint.pubkey(),
                curve,
                vault: ata(&curve, &mint.pubkey()),
                metadata: metadata_pda(&mint.pubkey()),
                price_update: deep_curve::pyth::SOL_USD_PRICE_UPDATE,
                token_program: TOKEN,
                associated_token_program: anchor_spl::associated_token::ID,
                token_metadata_program: anchor_spl::metadata::ID,
                system_program: anchor_lang::system_program::ID,
                rent: RENT_SYSVAR,
            }
            .to_account_metas(None),
            data: deep_curve::instruction::CreateToken {
                name: "Sol".into(),
                symbol: "S".into(),
                uri: "https://example.invalid/s.json".into(),
                reward_model: 0,
                reward_bps: 0,
                max_launch_fee_lamports: u64::MAX,
            }
            .data(),
        };
        self.send(vec![ix], &[&creator, &mint]).expect("SOL create_token");
        mint.pubkey()
    }

    /// Loads deep_rewards.so and initializes its RewardsConfig (as tests/litesvm.rs does).
    fn setup_deep_rewards(&mut self) {
        let admin = self.user(10 * SOL);
        self.svm
            .add_program_from_file(deep_rewards::ID, so_path("DEEP_REWARDS_SO"))
            .expect("load deep_rewards.so");
        let pd = pda(&[deep_rewards::ID.as_ref()], &BPF_LOADER_UPGRADEABLE);
        let mut acc = self.svm.get_account(&pd).expect("deep-rewards programdata");
        acc.data[12] = 1;
        acc.data[13..45].copy_from_slice(admin.pubkey().as_ref());
        self.svm.set_account(pd, acc).unwrap();
        let ix = Instruction {
            program_id: deep_rewards::ID,
            accounts: deep_rewards::accounts::Initialize {
                admin: admin.pubkey(),
                config: pda(&[deep_rewards::REWARDS_CONFIG_SEED], &deep_rewards::ID),
                pending_config: pda(&[deep_rewards::PENDING_CONFIG_SEED], &deep_rewards::ID),
                program: deep_rewards::ID,
                program_data: pd,
                system_program: anchor_lang::system_program::ID,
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
                    sol_usd_price_update: deep_curve::pyth::SOL_USD_PRICE_UPDATE,
                    stable_mints: vec![],
                    stray_recipient: fee_vault(),
                    guardian: admin.pubkey(),
                },
            }
            .data(),
        };
        self.send(vec![ix], &[&admin]).expect("deep-rewards initialize");
    }

    /// Permissionless deep-rewards `init_distributor(mint, quote)`: the token's deep-curve
    /// `BondingCurve` is the one remaining account (security review M-2).
    fn init_quote_distributor(&mut self, payer: &Keypair, mint: &Pubkey) -> Result<TransactionMetadata, u32> {
        self.init_quote_distributor_with(payer, mint, curve_pda(mint))
    }

    fn init_quote_distributor_with(
        &mut self,
        payer: &Keypair,
        mint: &Pubkey,
        proof: Pubkey,
    ) -> Result<TransactionMetadata, u32> {
        let hv = deep_curve::holder_vault_address(mint);
        let mut accounts = deep_rewards::accounts::InitDistributor {
            authority: payer.pubkey(),
            config: pda(&[deep_rewards::REWARDS_CONFIG_SEED], &deep_rewards::ID),
            mint: *mint,
            reward_mint: self.quote,
            holder_vault: hv,
            distributor: deep_curve::distributor_address(mint, &self.quote),
            vault_token_account: ata(&hv, &self.quote),
            reward_token_program: tp_of(&self.quote),
            associated_token_program: anchor_spl::associated_token::ID,
            system_program: anchor_lang::system_program::ID,
        }
        .to_account_metas(None);
        accounts.push(AccountMeta::new_readonly(proof, false));
        let ix = Instruction {
            program_id: deep_rewards::ID,
            accounts,
            data: deep_rewards::instruction::InitDistributor {}.data(),
        };
        self.send(vec![cu_limit_ix(400_000), ix], &[payer])
    }
}

/// Owner rule (no stuck funds): SOL that reaches a curve's `["grad_rent", mint]` PDA once it has
/// no further use (after graduation; any time for a SOL curve) leaves through the
/// permissionless `sweep_grad_rent`, exactly, to the fee vault. Before a token curve graduates
/// that SOL is its graduation rent and stays put.
#[test]
fn sweep_grad_rent_moves_late_sol_to_the_fee_vault_exactly() {
    let mut env = Env::new(false, 0);
    env.create_quote_config(0);
    let t = env.create_token(0, 0).unwrap();
    let gr = grad_rent(&t.mint);
    let s = env.user(10 * SOL);

    // nothing there yet: nothing to sweep
    let ix = env.ix_sweep_grad_rent(&t.mint);
    assert_eq!(env.send(vec![ix], &[&s]).unwrap_err(), custom(DeepError::ZeroAmount));

    let whale = env.trader(1_000_000 * Q);
    env.buy(&t, &whale, 400_000 * Q).unwrap();
    env.fund(&t, &s).expect("fund");
    let held = env.lamports(&gr);
    assert_eq!(held, env.grad_rent_needed());
    // the graduation rent of a token curve that has not graduated: refused, nothing moves
    let fv = env.lamports(&fee_vault());
    let ix = env.ix_sweep_grad_rent(&t.mint);
    assert_eq!(env.send(vec![ix], &[&s]).unwrap_err(), custom(DeepError::GradRentInUse));
    assert_eq!(env.lamports(&gr), held);
    assert_eq!(env.lamports(&fee_vault()), fv);

    let mk = create_ata_ix(&s.pubkey(), &fee_vault(), &env.quote);
    env.send(vec![mk], &[&s]).unwrap();
    env.graduate(&t, &s).expect("graduate_v2");
    assert_eq!(env.lamports(&gr), 0, "graduate_v2 drained grad_rent");
    let ix = env.ix_sweep_grad_rent(&t.mint);
    assert_eq!(env.send(vec![ix], &[&s]).unwrap_err(), custom(DeepError::ZeroAmount));

    // SOL sent after graduation (by mistake, or a late top-up) has a way out, exactly
    for late in [SOL + 7, 2 * SOL + 1] {
        let tx = anchor_lang::solana_program::system_instruction::transfer(&s.pubkey(), &gr, late);
        env.send(vec![tx], &[&s]).unwrap();
        let fv = env.lamports(&fee_vault());
        let cranker = env.user(SOL);
        let ix = env.ix_sweep_grad_rent(&t.mint);
        let meta = env.send(vec![ix], &[&cranker]).expect("sweep_grad_rent");
        eprintln!("sweep_grad_rent: {} CU", meta.compute_units_consumed);
        assert_eq!(env.lamports(&fee_vault()) - fv, late, "every lamport to the fee vault");
        assert_eq!(env.lamports(&gr), 0, "grad_rent emptied to 0");
        assert_eq!(env.lamports(&cranker.pubkey()), SOL - TX_FEE, "the cranker pays only the tx fee");
    }
    env.assert_exact_vault(&t);

    // a SOL curve never uses its grad_rent PDA: swept at any time (not graduated here)
    let sol_mint = env.create_sol_curve();
    let sol_gr = grad_rent(&sol_mint);
    let tx = anchor_lang::solana_program::system_instruction::transfer(&s.pubkey(), &sol_gr, SOL + 3);
    env.send(vec![tx], &[&s]).unwrap();
    let fv = env.lamports(&fee_vault());
    let ix = env.ix_sweep_grad_rent(&sol_mint);
    env.send(vec![ix], &[&s]).expect("sweep_grad_rent of a SOL curve");
    assert_eq!(env.lamports(&fee_vault()) - fv, SOL + 3);
    assert_eq!(env.lamports(&sol_gr), 0);
    // a grad_rent PDA of another mint cannot be passed for this curve (seeds)
    let mut ix = env.ix_sweep_grad_rent(&sol_mint);
    ix.accounts[1].pubkey = gr;
    assert!(env.send(vec![ix], &[&s]).is_err());
}

/// A Holder token on a token quote with a REAL deep-rewards (mint, quote) distributor, created
/// permissionlessly for the approved quote: holder fees sweep into the distributor's vault,
/// graduate_v2 opens a Holder pool paying that vault, and every quote unit is accounted for.
#[test]
fn holder_quote_token_graduates_with_a_real_distributor() {
    let mut env = Env::new(false, 0);
    env.create_quote_config(0);
    env.setup_deep_rewards();
    let t = env.create_token(math::REWARD_MODEL_HOLDER, 100).unwrap();
    let hv = deep_curve::holder_vault_address(&t.mint);
    let hvq = ata(&hv, &env.quote);
    let dist = deep_curve::distributor_address(&t.mint, &env.quote);

    let alice = env.trader(500_000 * Q);
    env.buy(&t, &alice, 10_000 * Q + 3).unwrap();
    let c = env.curve(&t);
    assert!(c.holder_fees_unclaimed > 0);
    let s = env.user(10 * SOL);
    // security review M-2: the quote's QuoteConfig alone no longer opens it (that let anyone
    // open a DEEP distributor for any mint), nor does a SOL curve's or another token's curve
    let unauthorized =
        anchor_lang::error::ERROR_CODE_OFFSET + deep_rewards::RewardsError::Unauthorized as u32;
    let qc = quote_config_pda(&env.quote);
    assert_eq!(env.init_quote_distributor_with(&s, &t.mint, qc).unwrap_err(), unauthorized);
    let sol_mint = env.create_sol_curve();
    assert_eq!(env.init_quote_distributor(&s, &sol_mint).unwrap_err(), unauthorized, "SOL curve");
    let other = env.create_token(0, 0).unwrap();
    assert_eq!(
        env.init_quote_distributor_with(&s, &t.mint, curve_pda(&other.mint)).unwrap_err(),
        unauthorized,
        "another token's curve"
    );
    let arbitrary = Keypair::new().pubkey();
    let rent82 = env.svm.minimum_balance_for_rent_exemption(82);
    env.svm
        .set_account(
            arbitrary,
            solana_account::Account {
                lamports: rent82,
                data: mint_account_data(&s.pubkey(), 6, None),
                owner: TOKEN,
                executable: false,
                rent_epoch: 0,
            },
        )
        .unwrap();
    assert_eq!(
        env.init_quote_distributor(&s, &arbitrary).unwrap_err(),
        unauthorized,
        "arbitrary mint"
    );
    // the token's own DEEP-quoted curve: anyone opens the (mint, quote) distributor
    env.init_quote_distributor(&s, &t.mint)
        .expect("init_distributor (deep-curve token on that quote)");
    assert!(env.exists(&dist));
    assert_eq!(env.balance(&hvq), 0);
    // holder fees go to the distributor's vault, exactly
    let ix = env.ix_sweep_holder(&t);
    env.send(vec![ix], &[&s]).expect("sweep_holder_fees_v2");
    assert_eq!(env.balance(&hvq), c.holder_fees_unclaimed);
    assert_eq!(env.curve(&t).holder_fees_unclaimed, 0);
    env.assert_exact_vault(&t);
    let swept_before = c.holder_fees_unclaimed;

    // complete, fund, graduate with the distributor
    let whale = env.trader(1_000_000 * Q);
    env.buy(&t, &whale, 400_000 * Q).unwrap();
    let c = env.curve(&t);
    assert!(c.complete && c.holder_fees_unclaimed > 0);
    env.fund(&t, &s).expect("fund");
    let mk = create_ata_ix(&s.pubkey(), &fee_vault(), &env.quote);
    env.send(vec![mk], &[&s]).unwrap();
    // without the distributor: refused
    assert_eq!(env.graduate(&t, &s).unwrap_err(), custom(DeepError::DistributorMissing));
    // a distributor of another (mint, quote): refused
    let mut ix = env.ix_graduate_v2(&t);
    ix.accounts.push(AccountMeta::new_readonly(deep_curve::distributor_address(&t.mint, &NATIVE_MINT), false));
    assert_eq!(
        env.send(vec![cu_limit_ix(600_000), ix], &[&s]).unwrap_err(),
        custom(DeepError::DistributorMissing)
    );
    let mut ix = env.ix_graduate_v2(&t);
    ix.accounts.push(AccountMeta::new_readonly(dist, false));
    let meta = env.send(vec![cu_limit_ix(600_000), ix], &[&s]).expect("graduate_v2 (Holder)");
    eprintln!("graduate_v2 (Holder): {} CU", meta.compute_units_consumed);
    let g = env.curve(&t);
    assert!(g.graduated);
    assert_eq!(g.holder_fees_unclaimed, c.holder_fees_unclaimed, "stays counted until swept");
    env.assert_exact_vault(&t);

    // the pool is a Holder pool whose reward recipient is the holder vault
    let pool_state = pda(&[RAYDIUM_POOL_SEED, t.mint.as_ref()], &deep_curve::ID);
    let p = env.svm.get_account(&pool_state).unwrap().data;
    assert_eq!(p[deep_amm::states::POOL_STATE_REWARD_MODEL_OFFSET], math::REWARD_MODEL_HOLDER);
    assert_eq!(Pubkey::new_from_array(p[40..72].try_into().unwrap()), deep_curve::reward_recipient_address(&g));
    assert_eq!(deep_curve::reward_recipient_address(&g), hv);

    // the curve's last holder fees: swept into the distributor's vault, the quote vault empties
    let ix = env.ix_sweep_holder(&t);
    env.send(vec![ix], &[&s]).expect("sweep_holder_fees_v2 after graduation");
    assert_eq!(env.balance(&hvq), swept_before + c.holder_fees_unclaimed);
    assert_eq!(env.curve(&t).holder_fees_unclaimed, 0);
    assert_eq!(env.balance(&t.quote_vault), 0, "quote vault drained to the unit");
    assert_eq!(env.lamports(&grad_rent(&t.mint)), 0);
    assert_eq!(env.lamports(&pool_creator()), 0);
}

// ───────────── security review 2026-11-25, L-1: a fresh, bounded TWAP ─────────────

impl Env {
    /// A trader with WSOL and quote ATAs on the route pool (1,000 SOL, 2,000,000 quote).
    fn route_trader(&mut self) -> Keypair {
        let k = self.user(2_000 * SOL);
        self.fund_quote(&k.pubkey(), 2_000_000 * Q);
        let wsol = ata(&k.pubkey(), &NATIVE_MINT);
        let ixs = vec![
            create_ata_ix(&k.pubkey(), &k.pubkey(), &NATIVE_MINT),
            anchor_lang::solana_program::system_instruction::transfer(&k.pubkey(), &wsol, 1_000 * SOL),
            sync_native_ix(&wsol),
        ];
        self.send(ixs, &[&k]).expect("route trader");
        k
    }

    /// The TWAP `fund_graduation` would read now (WSOL price in quote, Q32.32).
    fn route_twap(&self) -> Result<u128, u32> {
        let d = self.svm.get_account(&self.route_pool).unwrap().data;
        let obs = Pubkey::new_from_array(d[296..328].try_into().unwrap());
        let wsol_is_token_0 =
            Pubkey::new_from_array(d[168..200].try_into().unwrap()) == NATIVE_MINT;
        let o = self.svm.get_account(&obs).unwrap().data;
        deep_curve::twap_sol_price_x32(&o, wsol_is_token_0, self.now()).map_err(|e| match e {
            anchor_lang::error::Error::AnchorError(a) => a.error_code_number,
            _ => u32::MAX,
        })
    }

    fn spent(&self, t: &Token) -> u64 {
        deep_curve::rent_quote_spent_of(&self.svm.get_account(&t.curve).unwrap().data)
    }

    /// A completed DEEP curve with ATA(quote, fee vault) created; returns (token, cranker).
    fn completed_token(&mut self) -> (Token, Keypair) {
        let t = self.create_token(0, 0).unwrap();
        let whale = self.trader(1_000_000 * Q);
        self.buy(&t, &whale, 400_000 * Q).unwrap();
        assert!(self.curve(&t).complete);
        let cranker = self.user(10 * SOL);
        let mk = create_ata_ix(&cranker.pubkey(), &fee_vault(), &self.quote);
        self.send(vec![mk], &[&cranker]).unwrap();
        (t, cranker)
    }
}

/// Security review L-1: `fund_graduation` refuses a route pool whose TWAP was last updated more
/// than an hour ago (`StaleRoutePool`, nothing moves); a swap on the pool refreshes it, and the
/// window then needs a start 900..=3600 s before the last update (review N-1): `NoTwap` after
/// one poke, still `NoTwap` five minutes later, and a window only with a second poke at least
/// 900 s after the first.
#[test]
fn fund_graduation_refuses_a_stale_route_pool_until_it_is_poked() {
    let mut env = Env::new(false, 0);
    env.create_quote_config(0);
    let (t, cranker) = env.completed_token();
    let last = NOW + 1_010; // the route pool's last observation update (Env::new)
    let before = (env.balance(&t.quote_vault), env.lamports(&grad_rent(&t.mint)), env.spent(&t));

    env.set_time(last + 3_601);
    assert_eq!(env.fund(&t, &cranker).unwrap_err(), custom(DeepError::StaleRoutePool));
    assert_eq!(
        (env.balance(&t.quote_vault), env.lamports(&grad_rent(&t.mint)), env.spent(&t)),
        before,
        "a refused fund moves nothing"
    );
    // anyone pokes the pool: fresh, but the only older slots are now more than an hour back
    let poker = env.route_trader();
    env.route_swap(&poker, NATIVE_MINT, 1_000).expect("poke");
    assert_eq!(env.fund(&t, &cranker).unwrap_err(), custom(DeepError::NoTwap));
    // five minutes and a second poke later: still under the 900 s minimum
    env.set_time(last + 3_601 + 300);
    env.route_swap(&poker, NATIVE_MINT, 1_000).expect("poke");
    assert_eq!(env.fund(&t, &cranker).unwrap_err(), custom(DeepError::NoTwap));
    assert_eq!(
        (env.balance(&t.quote_vault), env.lamports(&grad_rent(&t.mint)), env.spent(&t)),
        before
    );
    // a poke 900 s after the first gives a bounded window again
    env.set_time(last + 3_601 + 900);
    env.route_swap(&poker, NATIVE_MINT, 1_000).expect("poke");
    env.fund(&t, &cranker).expect("fund on a fresh, bounded TWAP");
    assert_eq!(env.lamports(&grad_rent(&t.mint)), env.grad_rent_needed());
    env.assert_exact_vault(&t);
}

/// Security review L-1: a long observation ring is read over a bounded window. Ten hours at
/// 10,000 quote per SOL, then an honest move to about 15,600: the bound follows the recent
/// price (the oldest slot 900..=3600 s before the last update), where the old unbounded window
/// averaged ten hours and could no longer pay the rent at today's price.
#[test]
fn fund_graduation_reads_a_bounded_window_of_an_old_ring() {
    let mut env = Env::new(false, 0);
    env.create_quote_config(0); // 10% slippage
    let (t, cranker) = env.completed_token();
    let trader = env.route_trader();
    let mut now = NOW + 1_010;
    for _ in 0..10 {
        now += 3_600;
        env.set_time(now);
        env.route_swap(&trader, NATIVE_MINT, 1_000).expect("hourly tick");
    }
    // the move: quote in for SOL out (1,250,000 quote : 80 SOL, about 15,600 quote per SOL)
    now += 60;
    env.set_time(now);
    env.route_swap(&trader, env.quote, 250_000 * Q).expect("price move");
    // 1,000 s after the last hourly tick: the window starts there (the tick before is more
    // than an hour back), 60 s at 10,000 and 940 s at about 15,600
    now += 940;
    env.set_time(now);
    env.route_swap(&trader, NATIVE_MINT, 1_000).expect("tick");
    let twap = env.route_twap().expect("bounded window");
    assert!(twap >= 15u128 << 32 && twap <= 16u128 << 32, "twap {}", twap >> 32);
    let needed = env.grad_rent_needed();
    env.fund(&t, &cranker).expect("bounded window at the recent price");
    let spent = env.spent(&t);
    // paid at about 15,600 quote per SOL (15.6 base units per lamport), never at the ten-hour
    // average, and within TWAP x 1.1
    assert!(spent >= needed * 15, "spent {spent} for {needed} lamports");
    assert!(spent <= needed * 18, "within the 10% bound of the recent TWAP");
    env.assert_exact_vault(&t);
}

/// Security review L-1 / review N-1: a manipulation inside the window is still bounded. The
/// route pool trades at 10,000 quote per SOL for about an hour; an attacker then pushes its SOL
/// price up 56% and HOLDS it for 300 s (a tick records those 300 s in the ring). Under the old
/// rule (window from the NEWEST slot >= 300 s old) the window would be exactly those 300 s and
/// the bound 1.1 x 15,600. Now the window starts at the OLDEST slot 900..=3600 s old, so the held
/// price weighs 300 s out of about 3,300: the TWAP stays within 1.1 x the honest price,
/// `fund_graduation` is refused while the price is held (nothing moves), and after the unwind
/// it pays no more than 1.1 x (1.1 x the honest price).
#[test]
fn fund_graduation_stays_bounded_under_a_manipulated_route_pool() {
    let mut env = Env::new(false, 0);
    env.create_quote_config(0); // 10% slippage
    let (t, cranker) = env.completed_token();
    let attacker = env.route_trader();
    // an active pool: honest ticks every 300 s for 2,100 s after Env::new's history
    let mut now = NOW + 1_010;
    for _ in 0..7 {
        now += 300;
        env.set_time(now);
        env.route_swap(&attacker, NATIVE_MINT, 1_000).expect("honest tick");
    }
    let honest = env.route_twap().expect("honest window");
    let ten = 10u128 << 32;
    assert!(honest >= ten - ten / 100 && honest <= ten + ten / 100, "honest {}", honest >> 32);

    // the attacker moves the price and holds it for 300 s
    now += 1;
    env.set_time(now);
    let wsol_before = env.balance(&ata(&attacker.pubkey(), &NATIVE_MINT));
    env.route_swap(&attacker, env.quote, 250_000 * Q).expect("manipulate");
    now += 300;
    env.set_time(now);
    env.route_swap(&attacker, NATIVE_MINT, 1_000).expect("tick at the held price");
    let held = env.route_twap().expect("window while held");
    assert!(held * 10 <= honest * 11, "held twap {} within 1.1 x honest", held >> 32);
    let before = (env.balance(&t.quote_vault), env.lamports(&grad_rent(&t.mint)), env.spent(&t));
    assert!(env.fund(&t, &cranker).is_err(), "spot (about 15,600) far above the TWAP x 1.1");
    assert_eq!(
        (env.balance(&t.quote_vault), env.lamports(&grad_rent(&t.mint)), env.spent(&t)),
        before,
        "a refused fund moves nothing"
    );

    // the attacker unwinds (same second: no new observation); the swap pays within the bound
    let got = env.balance(&ata(&attacker.pubkey(), &NATIVE_MINT)) - wsol_before;
    env.route_swap(&attacker, NATIVE_MINT, got).expect("unwind");
    let needed = env.grad_rent_needed();
    env.fund(&t, &cranker).expect("fund at an honest price");
    let spent = env.spent(&t);
    let bound = deep_curve::max_rent_quote_in(needed, held, 1_000).unwrap();
    assert!(spent <= bound, "spent {spent} <= bound {bound}");
    let worst = deep_curve::max_rent_quote_in(needed, honest * 11 / 10, 1_000).unwrap();
    assert!(bound <= worst, "bound {bound} <= 1.1 x 1.1 x honest {worst}");
    env.assert_exact_vault(&t);
}

/// Security review L-1: `max_rent_slippage_bps` is capped at 1,000 (10%) at creation and at
/// every queued change.
#[test]
fn rent_slippage_is_capped_at_ten_percent() {
    assert_eq!(deep_curve::MAX_RENT_SLIPPAGE_BPS, 1_000);
    let mut env = Env::new(false, 0);
    let admin = env.admin.insecure_clone();
    let mut p = quote_params(env.route_pool, 0);
    p.max_rent_slippage_bps = 1_001;
    let ix = env.ix_create_quote_config(&admin.pubkey(), p.clone());
    assert_eq!(env.send(vec![ix], &[&admin]).unwrap_err(), custom(DeepError::RentSlippageAboveCap));
    p.max_rent_slippage_bps = 1_000;
    let ix = env.ix_create_quote_config(&admin.pubkey(), p.clone());
    env.send(vec![ix], &[&admin]).expect("10% is allowed");
    p.max_rent_slippage_bps = 5_000;
    let ix = env.ix_queue_quote(&admin.pubkey(), p);
    assert_eq!(env.send(vec![ix], &[&admin]).unwrap_err(), custom(DeepError::RentSlippageAboveCap));
}

// ───────────── security review 2026-11-25, L-3: grad_rent before completion ─────────────

/// Security review L-3: SOL sent to a token curve's `grad_rent` PDA before the curve completes
/// is nobody's graduation rent (`fund_graduation` needs a complete curve), so it leaves through
/// `sweep_grad_rent` exactly; only between completion and graduation is it refused.
#[test]
fn sweep_grad_rent_works_before_completion() {
    let mut env = Env::new(false, 0);
    env.create_quote_config(0);
    let t = env.create_token(0, 0).unwrap();
    let gr = grad_rent(&t.mint);
    let s = env.user(10 * SOL);
    let alice = env.trader(50_000 * Q);
    env.buy(&t, &alice, 10_000 * Q).unwrap();
    assert!(!env.curve(&t).complete);
    let early = 3 * SOL + 11;
    let tx = anchor_lang::solana_program::system_instruction::transfer(&s.pubkey(), &gr, early);
    env.send(vec![tx], &[&s]).unwrap();
    let fv = env.lamports(&fee_vault());
    let cranker = env.user(SOL);
    let ix = env.ix_sweep_grad_rent(&t.mint);
    env.send(vec![ix], &[&cranker]).expect("sweep before completion");
    assert_eq!(env.lamports(&fee_vault()) - fv, early, "every lamport to the fee vault");
    assert_eq!(env.lamports(&gr), 0);
    env.assert_exact_vault(&t);

    // complete: from now until graduation the PDA is the graduation rent
    let whale = env.trader(1_000_000 * Q);
    env.buy(&t, &whale, 400_000 * Q).unwrap();
    assert!(env.curve(&t).complete);
    let tx = anchor_lang::solana_program::system_instruction::transfer(&s.pubkey(), &gr, SOL);
    env.send(vec![tx], &[&s]).unwrap();
    let ix = env.ix_sweep_grad_rent(&t.mint);
    assert_eq!(env.send(vec![ix], &[&s]).unwrap_err(), custom(DeepError::GradRentInUse));
    assert_eq!(env.lamports(&gr), SOL);
    // that SOL covers the rent: fund buys nothing
    assert!(SOL >= env.grad_rent_needed());
    env.fund(&t, &s).expect("already funded");
    assert_eq!(env.lamports(&gr), SOL);
}

// ───────────── security review 2026-11-25, L-4: quote above what a curve owes ─────────────

impl Env {
    fn ix_sweep_quote_excess(&self, t: &Token) -> Instruction {
        Instruction {
            program_id: deep_curve::ID,
            accounts: deep_curve::accounts::SweepQuoteExcess {
                event_authority: curve_event_authority(),
                program: deep_curve::ID,
                curve: t.curve,
                quote_mint: self.quote,
                quote_vault: t.quote_vault,
                fee_vault: fee_vault(),
                fee_vault_quote: ata(&fee_vault(), &self.quote),
                quote_token_program: tp_of(&self.quote),
            }
            .to_account_metas(None),
            data: deep_curve::instruction::SweepQuoteExcess {}.data(),
        }
    }

    /// Quote minted straight into a token account (a donation / mistaken transfer).
    fn donate_quote(&mut self, to: &Pubkey, amount: u64) {
        let issuer = self.issuer.insecure_clone();
        let ix = mint_to_ix(&self.quote, to, &issuer.pubkey(), amount);
        self.send(vec![ix], &[&issuer]).expect("donate quote");
    }
}

/// Security review L-4: quote sent straight to a token curve's quote vault, above everything
/// the curve owes, is owed to nobody: the permissionless `sweep_quote_excess` moves exactly that
/// excess to ATA(quote, fee vault), any time before or after graduation, and leaves the vault
/// exactly solvent (vault = reserves - rent spent + counters). With no excess it is refused; a
/// SOL curve is refused.
#[test]
fn sweep_quote_excess_drains_exactly_the_excess() {
    let mut env = Env::new(false, 0);
    env.create_quote_config(0);
    let t = env.create_token(1, 100).unwrap(); // Creator Rewards: creator counter > 0
    let s = env.user(10 * SOL);
    let mk = create_ata_ix(&s.pubkey(), &fee_vault(), &env.quote);
    env.send(vec![mk], &[&s]).unwrap();
    let fvq = ata(&fee_vault(), &env.quote);
    let alice = env.trader(100_000 * Q);
    env.buy(&t, &alice, 20_000 * Q + 7).unwrap();
    env.assert_exact_vault(&t);

    // nothing above what is owed: refused, nothing moves
    let ix = env.ix_sweep_quote_excess(&t);
    assert_eq!(env.send(vec![ix], &[&s]).unwrap_err(), custom(DeepError::ZeroAmount));

    // a donation while bonding: swept exactly, the curve trades on unchanged
    let donated = 1_234_567;
    env.donate_quote(&t.quote_vault, donated);
    let fv0 = env.balance(&fvq);
    let c0 = env.curve(&t);
    let cranker = env.user(SOL);
    let ix = env.ix_sweep_quote_excess(&t);
    let meta = env.send(vec![ix], &[&cranker]).expect("sweep_quote_excess");
    eprintln!("sweep_quote_excess: {} CU", meta.compute_units_consumed);
    assert_eq!(env.balance(&fvq) - fv0, donated, "exactly the excess to the fee vault");
    env.assert_exact_vault(&t);
    let c1 = env.curve(&t);
    assert_eq!(
        (c1.real_sol_reserves, c1.creator_fees_unclaimed, c1.protocol_fees_unclaimed),
        (c0.real_sol_reserves, c0.creator_fees_unclaimed, c0.protocol_fees_unclaimed),
        "no counter moves"
    );
    assert_eq!(env.lamports(&cranker.pubkey()), SOL - TX_FEE, "the cranker pays only the tx fee");
    let ix = env.ix_sweep_quote_excess(&t);
    assert_eq!(env.send(vec![ix], &[&s]).unwrap_err(), custom(DeepError::ZeroAmount));
    let alice_tokens = env.balance(&ata(&alice.pubkey(), &t.mint));
    env.sell(&t, &alice, alice_tokens / 3).expect("sells still work");
    env.assert_exact_vault(&t);

    // complete, fund the rent, a donation between funding and graduation: swept exactly
    let whale = env.trader(1_000_000 * Q);
    env.buy(&t, &whale, 400_000 * Q).unwrap();
    env.fund(&t, &s).expect("fund");
    env.donate_quote(&t.quote_vault, 999);
    let fv0 = env.balance(&fvq);
    let ix = env.ix_sweep_quote_excess(&t);
    env.send(vec![ix], &[&s]).expect("excess after funding");
    assert_eq!(env.balance(&fvq) - fv0, 999);
    env.assert_exact_vault(&t);

    // after graduation: everything but the unclaimed counters
    env.graduate(&t, &s).expect("graduate_v2");
    env.assert_exact_vault(&t);
    env.donate_quote(&t.quote_vault, 777);
    let fv0 = env.balance(&fvq);
    let ix = env.ix_sweep_quote_excess(&t);
    env.send(vec![ix], &[&s]).expect("excess after graduation");
    assert_eq!(env.balance(&fvq) - fv0, 777);
    env.assert_exact_vault(&t);
    // the creator still gets every counted unit; the vault then empties to the unit
    let owed = env.curve(&t).creator_fees_unclaimed;
    assert!(owed > 0);
    let creator = env.creator.insecure_clone();
    let mk = create_ata_ix(&creator.pubkey(), &creator.pubkey(), &env.quote);
    let ix = env.ix_claim_creator(&t);
    env.send(vec![mk, ix], &[&creator]).expect("claim after the sweep");
    assert_eq!(env.qbal(&creator.pubkey()), owed);
    assert_eq!(env.balance(&t.quote_vault), 0);

    // a SOL curve has no quote vault to sweep: refused
    let sol_mint = env.create_sol_curve();
    let sol_curve = curve_pda(&sol_mint);
    let mk = create_ata_ix(&s.pubkey(), &sol_curve, &env.quote);
    env.send(vec![mk], &[&s]).unwrap();
    let sol_t = Token {
        mint: sol_mint,
        curve: sol_curve,
        vault: ata(&sol_curve, &sol_mint),
        quote_vault: ata(&sol_curve, &env.quote),
    };
    env.donate_quote(&sol_t.quote_vault, 5);
    let ix = env.ix_sweep_quote_excess(&sol_t);
    assert_eq!(env.send(vec![ix], &[&s]).unwrap_err(), custom(DeepError::WrongQuote));
    // the fee vault's ATA is the only destination
    let mut ix = env.ix_sweep_quote_excess(&t);
    env.donate_quote(&t.quote_vault, 1);
    let other = env.trader(0);
    ix.accounts[4].pubkey = ata(&other.pubkey(), &env.quote); // fee_vault_quote
    assert!(env.send(vec![ix], &[&s]).is_err());
}
