//! Multi-quote curves, Phase 5 (docs/MULTI_QUOTE.md): end-to-end LiteSVM scenarios across
//! deep-curve, deep-amm (DeepSwap) and deep-rewards:
//!
//!   launch -> trade (Creator / Holder / Standard, with and without an approved referrer)
//!   -> claims and sweeps -> curve completes -> fund_graduation (TWAP-bounded rent swap)
//!   -> graduate (no create-pool fee, LP burned) -> DeepSwap swaps -> holder rewards
//!   -> distribute_token (builder exactly 10%, the rest 90%) -> every new balance drained to 0.
//!
//! Every step checks exact balances against an independent model, the solvency invariant
//! (`Env::assert_solvent`: the curve holds exactly its real reserves plus every unclaimed
//! counter), and refused calls move nothing (`Env::send_refused`).
//!
//! Every multi-quote instruction is built from the programs' own types in
//! `multi_quote/names.rs`. All four scenarios run in every `--sbf` run:
//!
//!   node scripts/programs-test.mjs --sbf --test litesvm_multi_quote_e2e
//!
//! `sol_curve_flow_is_unchanged` uses only the SOL instructions: it pins the SOL path before
//! and after the multi-quote upgrade.

mod multi_quote;

use anchor_lang::prelude::Pubkey;
use anchor_lang::solana_program::instruction::Instruction;
use anchor_lang::{InstructionData, ToAccountMetas};
use anchor_spl::associated_token::get_associated_token_address;
use anchor_spl::token::spl_token;
use deep_curve::math::{REWARD_MODEL_CREATOR, REWARD_MODEL_HOLDER, REWARD_MODEL_STANDARD};
use multi_quote::graduation::route_of;
use multi_quote::names::*;
use multi_quote::*;
use solana_keypair::Keypair;
use solana_signer::Signer;

/// DEEP-like quote: 6 decimals. Price in the route pool: 1 SOL = 100_000 DEEP, so the
/// SOL curve's 45 SOL initial virtual reserve is 4.5M DEEP.
const DEEP_PER_SOL: u64 = 100_000;
const ROUTE_SOL: u64 = 100 * SOL;
const ROUTE_DEEP: u64 = 100 * DEEP_PER_SOL * UNIT;
const INITIAL_VIRTUAL_DEEP: u64 = 45 * DEEP_PER_SOL * UNIT;

/// A quote asset with its route pool (4 h of keeper trades, every 5 min) and its QuoteConfig.
fn approved_quote(env: &mut Env, freezable: bool, issuer_ok: bool) -> (QuoteAsset, PoolKeys) {
    let q = env.new_quote(6, freezable);
    let route = env.seed_route_pool(&q, ROUTE_DEEP, ROUTE_SOL, amm_config_n(1));
    env.keeper_ticks(&route, &q, 48, 300);
    let mut p = env.quote_params(route.pool_state, INITIAL_VIRTUAL_DEEP);
    p.issuer_controlled_ok = issuer_ok as u8;
    env.create_quote_config(&q.mint, &p).expect("create_quote_config");
    // DEEP revenue in this quote lands in ATA(quote, fee_vault); anyone may create it
    env.ensure_ata(&fee_vault_pda(), &q.mint);
    let creator = env.creator.pubkey();
    env.ensure_ata(&creator, &q.mint);
    (q, route)
}

// ─────────────────────────── 1. DEEP-like quote, end to end ───────────────────────────

#[test]
fn deep_quote_launch_trade_graduate_swap_reward_and_split_end_to_end() {
    let mut env = Env::new();
    let deep = env.new_quote(6, false);
    let route = env.seed_route_pool(&deep, ROUTE_DEEP, ROUTE_SOL, amm_config_n(1));
    env.keeper_ticks(&route, &deep, 48, 300);

    // ── QuoteConfig: admin only, once; layout pinned ──
    let p = env.quote_params(route.pool_state, INITIAL_VIRTUAL_DEEP);
    let stranger = env.user(10 * SOL);
    env.send_refused(
        vec![ix_create_quote_config(&stranger.pubkey(), &deep.mint, &SPL_TOKEN, &p)],
        &[&stranger],
        "create_quote_config by a non-admin",
    );
    env.create_quote_config(&deep.mint, &p).expect("create_quote_config");
    let qcfg = env.quote_config(&deep.mint);
    assert_eq!(
        qcfg,
        QuoteConfigRaw {
            version: 1,
            quote_mint: deep.mint,
            token_program: SPL_TOKEN,
            decimals: 6,
            launches_enabled: true,
            initial_virtual_quote: INITIAL_VIRTUAL_DEEP,
            sol_route_pool: route.pool_state,
            max_rent_slippage_bps: 500,
            issuer_controlled_ok: 0,
        }
    );
    let admin = env.admin.insecure_clone();
    env.send_refused(
        vec![ix_create_quote_config(&admin.pubkey(), &deep.mint, &SPL_TOKEN, &p)],
        &[&admin],
        "a second create_quote_config (later changes go through the timelock)",
    );
    env.ensure_ata(&fee_vault_pda(), &deep.mint);
    let creator = env.creator.pubkey();
    env.ensure_ata(&creator, &deep.mint);

    // ── launch: one token per reward model ──
    let fee_vault_sol0 = env.fee_vault_revenue();
    let tc = env.launch(Some(&deep.mint), REWARD_MODEL_CREATOR, 100);
    let th = env.launch(Some(&deep.mint), REWARD_MODEL_HOLDER, 150);
    let ts = env.launch(Some(&deep.mint), REWARD_MODEL_STANDARD, 0);
    assert_eq!(env.fee_vault_revenue() - fee_vault_sol0, 3 * launch_fee(), "three SOL launch fees");
    let referrer = env.approved_referrer(Some(&deep.mint));
    let rp = referrer.pubkey();

    // ── trades: odd amounts, both sides, with and without the referrer ──
    let mut holders_of_h: Vec<Keypair> = Vec::new();
    for t in [tc, th, ts] {
        let a = env.trader(&t, 3_000_000 * UNIT, Some(&deep));
        let b = env.trader(&t, 3_000_000 * UNIT, Some(&deep));
        let (_, ta) = env.trade(&t, &a, true, 123_456 * UNIT + 789, Some(&rp));
        let (_, tb) = env.trade(&t, &b, true, 250_000 * UNIT, None);
        env.trade(&t, &a, false, ta / 2 + 1, Some(&rp));
        env.trade(&t, &b, false, tb / 3, None);
        env.trade(&t, &a, true, 33_333_333_333, None);
        env.trade(&t, &b, true, 1_001, Some(&rp)); // dust buy: fees round up, nothing lost
        let rest = env.ata_amount(&a.pubkey(), &t.mint) / 7;
        env.trade(&t, &a, false, rest, Some(&rp));
        if t.model == REWARD_MODEL_HOLDER {
            holders_of_h.push(a);
            holders_of_h.push(b);
        }
    }

    // ── Holder fees need the (mint, quote) distributor first ──
    let anyone = env.user(SOL);
    let ix = env.ix_sweep_holder(&th);
    env.send_refused(vec![ix], &[&anyone], "sweep_holder_fees without the distributor");
    // a reward mint that is not this token's quote keeps the admin-only distributor rule
    let other = env.new_quote(6, false);
    env.send_refused(
        vec![cu_limit_ix(400_000), ix_init_distributor_permissionless(&anyone.pubkey(), &th.mint, &other.mint)],
        &[&anyone],
        "permissionless init_distributor for a mint that is not the curve's quote",
    );
    // security review M-2: DEEP is approved, but an arbitrary mint (no deep-curve launch) does
    // not get a permissionless DEEP distributor
    let stray = env.new_quote(6, false);
    env.send_refused(
        vec![cu_limit_ix(400_000), ix_init_distributor_permissionless(&anyone.pubkey(), &stray.mint, &deep.mint)],
        &[&anyone],
        "permissionless DEEP distributor for an arbitrary mint",
    );
    env.send_ixs(
        vec![cu_limit_ix(400_000), ix_init_distributor_permissionless(&anyone.pubkey(), &th.mint, &deep.mint)],
        &[&anyone],
    )
    .expect("permissionless init_distributor for an approved quote");

    // ── claims and sweeps, each exact ──
    let creator_paid = env.claim_creator(&tc);
    assert!(creator_paid > 0);
    assert_eq!(env.curve(&ts).creator_fees_unclaimed, 0, "Standard: no reward");
    let mut deep_revenue = 0u64;
    for t in [tc, th, ts] {
        deep_revenue += env.sweep_protocol(&t);
    }
    let holder_curve_fees = env.sweep_holder(&th);
    assert!(holder_curve_fees > 0);
    let ref_paid = env.claim_referral(&referrer, &tc);
    assert!(ref_paid > 0, "the referrer earned on DEEP-quoted trades");

    // ── fund_graduation: refused on an incomplete curve, and past the TWAP bound ──
    let cranker = env.user(SOL);
    let fund = ix_fund_graduation(&cranker.pubkey(), &ts.mint, &deep.mint, &route_of(&route));
    env.send_refused(vec![cu_limit_ix(GRADUATE_CU), fund], &[&cranker], "fund_graduation before completion");

    // ── complete, sweep again, graduate each (the manipulation check on the first) ──
    let mut pools = Vec::new();
    for (i, t) in [tc, th, ts].into_iter().enumerate() {
        env.complete(&t, Some(&deep));
        if env.curve(&t).creator_fees_unclaimed > 0 {
            env.claim_creator(&t);
        }
        deep_revenue += env.sweep_protocol(&t);
        if t.model == REWARD_MODEL_HOLDER {
            env.sweep_holder(&t);
        }
        if i == 0 {
            env.fund_graduation_refused_when_manipulated(&t, &deep, &route);
        }
        let migration_fee_part = env.amount(&fee_vault_quote(&deep.mint));
        let k = env.graduate_token(&t, &route);
        deep_revenue += env.amount(&fee_vault_quote(&deep.mint)) - migration_fee_part;
        pools.push((t, k));
        // a second graduation / funding of the same curve is refused
        let ix = env.ix_graduate_token(&t);
        let c2 = env.user(SOL);
        env.send_refused(vec![cu_limit_ix(GRADUATE_CU), ix], &[&c2], "graduate twice");
        let fund = ix_fund_graduation(&c2.pubkey(), &t.mint, &deep.mint, &route_of(&route));
        env.send_refused(vec![cu_limit_ix(GRADUATE_CU), fund], &[&c2], "fund_graduation after graduation");
    }

    // ── DeepSwap: both directions, both modes, fees in DEEP ──
    for (t, k) in &pools {
        let trader = env.user(10 * SOL);
        env.fund_quote(&deep, &trader.pubkey(), 5_000_000 * UNIT);
        env.ensure_ata(&trader.pubkey(), &t.mint);
        let buy = env.checked_swap(&trader, k, &t.mint, &deep.mint, false, true, 400_000 * UNIT + 3);
        env.checked_swap(&trader, k, &t.mint, &deep.mint, true, true, buy.amount_out / 3);
        let held = env.ata_amount(&trader.pubkey(), &t.mint);
        env.checked_swap(&trader, k, &t.mint, &deep.mint, false, false, held / 2);
        env.checked_swap(&trader, k, &t.mint, &deep.mint, true, false, 10_000 * UNIT + 1);
        if t.model == REWARD_MODEL_HOLDER {
            holders_of_h.push(trader);
        }
        deep_revenue += env.collect_protocol_to_vault(k, &deep.mint);
        if t.model != REWARD_MODEL_STANDARD {
            let r = env.collect_reward(k, &deep.mint);
            assert!(r > 0, "the pool's reward part accrued in DEEP");
        }
        let pool = env.pool(k);
        assert_eq!(pool.fee_parts, [0; 6], "every pool fee counter drained");
    }

    // ── Holder rewards: the distributor pays out exactly its balance ──
    let hv_quote = holder_vault_quote(&th.mint, &deep.mint);
    let pot = env.amount(&hv_quote);
    assert!(pot > holder_curve_fees, "curve fees + pool rewards");
    let n = holders_of_h.len() as u64;
    let share = pot / n;
    let holders: Vec<(Keypair, u64)> = holders_of_h
        .iter()
        .enumerate()
        .map(|(i, h)| (h.insecure_clone(), if i as u64 == n - 1 { pot - share * (n - 1) } else { share }))
        .collect();
    env.rewards_round(&th.mint, &deep.mint, &holders);
    assert_eq!(env.amount(&hv_quote), 0);

    // ── distribute_token: a missing destination ATA refuses the whole call ──
    assert_eq!(env.amount(&fee_vault_quote(&deep.mint)), deep_revenue, "all DEEP revenue is in the vault");
    let cranker = env.user(SOL);
    let dest = env.treasury_wallet.pubkey();
    env.ensure_ata(&deep_curve::BUILDER_WALLET, &deep.mint);
    let ix = ix_distribute_token(&cranker.pubkey(), &deep.mint, &[dest]);
    env.send_refused(vec![cu_limit_ix(400_000), ix], &[&cranker], "distribute_token with a missing destination ATA");
    env.ensure_ata(&dest, &deep.mint);
    let cum = env.distribute_token(&deep.mint, 0);
    assert_eq!(cum, deep_revenue);
    // a second round: more DEEP revenue (one more swap), cumulative floor holds
    let (t, k) = pools[1];
    let trader = env.user(10 * SOL);
    env.fund_quote(&deep, &trader.pubkey(), 1_000_000 * UNIT);
    env.ensure_ata(&trader.pubkey(), &t.mint);
    env.checked_swap(&trader, &k, &t.mint, &deep.mint, false, true, 777_777 * UNIT + 7);
    env.collect_protocol_to_vault(&k, &deep.mint);
    env.collect_reward(&k, &deep.mint);
    env.distribute_token(&deep.mint, cum);

    // ── every new balance drained ──
    for t in [tc, th, ts] {
        let c = env.curve(&t);
        assert_eq!(
            (c.real_sol_reserves, c.creator_fees_unclaimed, c.holder_fees_unclaimed, c.protocol_fees_unclaimed),
            (0, 0, 0, 0)
        );
        assert_eq!(env.amount(&t.quote_vault()), 0);
        assert_eq!(env.lamports(&t.curve), env.rent_of(&t.curve), "a curve PDA keeps only its rent");
    }
    assert_eq!(env.referral_balance(&rp, &tc), 0);
    assert_eq!(env.amount(&fee_vault_quote(&deep.mint)), 0);
    assert_eq!(env.lamports(&pool_creator_pda()), 0);
    // SOL that reaches a graduated curve's grad_rent PDA later leaves through sweep_grad_rent
    for t in [tc, th, ts] {
        assert_eq!(env.lamports(&grad_rent_pda(&t.mint)), 0);
    }
    let late = env.user(3 * SOL);
    let gr = grad_rent_pda(&ts.mint);
    let tx = anchor_lang::solana_program::system_instruction::transfer(&late.pubkey(), &gr, SOL + 11);
    env.send(tx, &[&late]).expect("late SOL to grad_rent");
    let fv0 = env.lamports(&fee_vault_pda());
    env.send(ix_sweep_grad_rent(&ts.mint), &[&late]).expect("sweep_grad_rent");
    assert_eq!(env.lamports(&fee_vault_pda()) - fv0, SOL + 11, "every lamport to the fee vault");
    assert_eq!(env.lamports(&gr), 0);
    // the SOL side: launch fees, route-pool create fee, graduation SOL left to the vault
    env.distribute_sol();
}

// ─────────────────────────── 2. SOL regression ───────────────────────────

/// The same flow on SOL curves, with instructions that exist today. Every value is checked
/// against `deep_curve::math` / the V1 swap model exactly as before the multi-quote work: a
/// SOL curve reads `quote_mint` = default, accrues the launch fee on the curve, pays the 0.15
/// SOL create-pool fee at graduation and its fees in lamports. Runs on every `--sbf` run (it
/// needs no unmerged code), so the SOL path is pinned before and after the upgrade.
#[test]
fn sol_curve_flow_is_unchanged() {
    let mut env = Env::new();
    let tc = env.launch(None, REWARD_MODEL_CREATOR, 100);
    let th = env.launch(None, REWARD_MODEL_HOLDER, 150);
    let ts = env.launch(None, REWARD_MODEL_STANDARD, 0);
    for t in [tc, th, ts] {
        let len = env.svm.get_account(&t.curve).unwrap().data.len();
        assert!(
            len == deep_curve::BONDING_CURVE_V3_SIZE || len == BONDING_CURVE_V4_SIZE,
            "curve layout v3 (today) or v4 (quote_mint appended), got {len}"
        );
    }
    let referrer = env.approved_referrer(None);
    let rp = referrer.pubkey();
    let mut holders_of_h = Vec::new();
    for t in [tc, th, ts] {
        let a = env.trader(&t, 30 * SOL, None);
        let b = env.trader(&t, 30 * SOL, None);
        let (_, ta) = env.trade(&t, &a, true, 1_234_567_891, Some(&rp));
        let (_, tb) = env.trade(&t, &b, true, 2_500_000_000, None);
        env.trade(&t, &a, false, ta / 2 + 1, Some(&rp));
        env.trade(&t, &b, false, tb / 3, None);
        env.trade(&t, &a, true, 333_333_333, None);
        env.trade(&t, &b, true, 1_001, Some(&rp));
        let rest = env.ata_amount(&a.pubkey(), &t.mint) / 7;
        env.trade(&t, &a, false, rest, Some(&rp));
        if t.model == REWARD_MODEL_HOLDER {
            holders_of_h.push(a);
            holders_of_h.push(b);
        }
    }
    // the SOL distributor stays admin/root-only (no QuoteConfig for WSOL)
    let ra = env.rewards_admin.insecure_clone();
    let hv = holder_vault(&th.mint);
    let dist_ix = Instruction {
        program_id: deep_rewards::ID,
        accounts: deep_rewards::accounts::InitDistributor {
            authority: ra.pubkey(),
            config: rewards_config_pda(),
            mint: th.mint,
            reward_mint: NATIVE_MINT,
            holder_vault: hv,
            distributor: rewards_distributor(&th.mint, &NATIVE_MINT),
            vault_token_account: get_associated_token_address(&hv, &NATIVE_MINT),
            reward_token_program: SPL_TOKEN,
            associated_token_program: ATA_PROGRAM,
            system_program: SYSTEM,
        }
        .to_account_metas(None),
        data: deep_rewards::instruction::InitDistributor {}.data(),
    };
    env.send_ixs(vec![cu_limit_ix(400_000), dist_ix], &[&ra]).expect("init_distributor (SOL)");

    env.claim_creator(&tc);
    for t in [tc, th, ts] {
        env.sweep_protocol(&t);
    }
    env.sweep_holder(&th);
    assert!(env.claim_referral(&referrer, &tc) > 0);

    let mut pools = Vec::new();
    for t in [tc, th, ts] {
        env.complete(&t, None);
        if env.curve(&t).creator_fees_unclaimed > 0 {
            env.claim_creator(&t);
        }
        env.sweep_protocol(&t);
        if t.model == REWARD_MODEL_HOLDER {
            env.sweep_holder(&t);
        }
        let k = env.graduate_sol(&t);
        pools.push((t, k));
    }
    for (t, k) in &pools {
        if t.model == REWARD_MODEL_HOLDER {
            continue; // the SOL Holder pool's WSOL reward path is covered by litesvm.rs
        }
        let trader = env.user(30 * SOL);
        env.wrap(&trader, 20 * SOL);
        env.ensure_ata(&trader.pubkey(), &t.mint);
        let buy = env.checked_swap(&trader, k, &t.mint, &NATIVE_MINT, false, true, 4 * SOL + 3);
        env.checked_swap(&trader, k, &t.mint, &NATIVE_MINT, true, true, buy.amount_out / 3);
        let held = env.ata_amount(&trader.pubkey(), &t.mint);
        env.checked_swap(&trader, k, &t.mint, &NATIVE_MINT, false, false, held / 2);
        env.checked_swap(&trader, k, &t.mint, &NATIVE_MINT, true, false, SOL / 10 + 1);
        env.collect_protocol_to_vault(k, &NATIVE_MINT);
        if t.model == REWARD_MODEL_CREATOR {
            env.collect_reward(k, &NATIVE_MINT);
        }
    }
    let d: deep_rewards::Distributor = env.load(&rewards_distributor(&th.mint, &NATIVE_MINT));
    let pot = env.lamports(&hv) - d.vault_reserve;
    let n = holders_of_h.len() as u64;
    let holders: Vec<(Keypair, u64)> = holders_of_h
        .iter()
        .enumerate()
        .map(|(i, h)| (h.insecure_clone(), if i as u64 == n - 1 { pot - pot / n * (n - 1) } else { pot / n }))
        .collect();
    env.rewards_round(&th.mint, &NATIVE_MINT, &holders);
    env.distribute_sol();
    for t in [tc, th, ts] {
        let c = env.curve(&t);
        assert_eq!(
            (c.real_sol_reserves, c.creator_fees_unclaimed, c.holder_fees_unclaimed, c.protocol_fees_unclaimed),
            (0, 0, 0, 0)
        );
        assert_eq!(env.lamports(&t.curve), env.rent_of(&t.curve));
        assert_eq!(env.curve_quote_mint(&t), Pubkey::default());
    }
    assert_eq!(env.referral_balance(&rp, &tc), 0);
}

// ─────────────────────────── 3. issuer-controlled (freezable) quote ───────────────────────────

fn freeze_ix(q: &QuoteAsset, account: &Pubkey, freeze: bool) -> Instruction {
    let f = q.freeze_authority.as_ref().unwrap().pubkey();
    if freeze {
        spl_token::instruction::freeze_account(&SPL_TOKEN, account, &q.mint, &f, &[]).unwrap()
    } else {
        spl_token::instruction::thaw_account(&SPL_TOKEN, account, &q.mint, &f, &[]).unwrap()
    }
}

#[test]
fn freezable_quote_needs_issuer_controlled_ok_and_a_frozen_vault_moves_nothing_until_thawed() {
    let mut env = Env::new();
    let usd = env.new_quote(6, true);
    let route = env.seed_route_pool(&usd, ROUTE_DEEP, ROUTE_SOL, amm_config_n(1));
    env.keeper_ticks(&route, &usd, 8, 300);
    let admin = env.admin.insecure_clone();
    let mut p = env.quote_params(route.pool_state, INITIAL_VIRTUAL_DEEP);
    env.send_refused(
        vec![ix_create_quote_config(&admin.pubkey(), &usd.mint, &SPL_TOKEN, &p)],
        &[&admin],
        "a mint with a freeze authority without issuer_controlled_ok",
    );
    assert!(!env.exists(&quote_config_pda(&usd.mint)));
    p.issuer_controlled_ok = deep_curve::ISSUER_CONTROL_FREEZE;
    env.create_quote_config(&usd.mint, &p).expect("accepted with issuer_controlled_ok");
    assert_eq!(env.quote_config(&usd.mint).issuer_controlled_ok, deep_curve::ISSUER_CONTROL_FREEZE);
    env.ensure_ata(&fee_vault_pda(), &usd.mint);
    let creator = env.creator.pubkey();
    env.ensure_ata(&creator, &usd.mint);

    let t = env.launch(Some(&usd.mint), REWARD_MODEL_CREATOR, 200);
    let referrer = env.approved_referrer(Some(&usd.mint));
    let a = env.trader(&t, 2_000_000 * UNIT, Some(&usd));
    let (_, got) = env.trade(&t, &a, true, 500_000 * UNIT, Some(&referrer.pubkey()));
    env.trade(&t, &a, false, got / 4, None);

    // the issuer freezes the curve's quote vault: every path that moves quote is refused, and
    // nothing moves (tokens, quote, counters, reserves all unchanged)
    let fa = usd.freeze_authority.as_ref().unwrap().insecure_clone();
    env.send(freeze_ix(&usd, &t.quote_vault(), true), &[&fa]).expect("freeze the vault");
    let ix = env.ix_trade(&t, &a.pubkey(), true, 1_000 * UNIT, Some(&referrer.pubkey()));
    env.send_refused(vec![ix], &[&a], "buy into a frozen vault");
    let ix = env.ix_trade(&t, &a.pubkey(), false, got / 8, None);
    env.send_refused(vec![ix], &[&a], "sell out of a frozen vault");
    let c = env.creator.insecure_clone();
    let ix = env.ix_claim_creator(&t);
    env.send_refused(vec![ix], &[&c], "claim from a frozen vault");
    let anyone = env.user(SOL);
    let ix = env.ix_sweep_protocol(&t);
    env.send_refused(vec![ix], &[&anyone], "sweep from a frozen vault");
    env.assert_solvent(&t, "while frozen");

    // a frozen fee-vault ATA blocks the sweep only (nothing moves); trades go on
    env.send(freeze_ix(&usd, &t.quote_vault(), false), &[&fa]).expect("thaw the vault");
    env.send(freeze_ix(&usd, &fee_vault_quote(&usd.mint), true), &[&fa]).expect("freeze the fee vault ATA");
    let ix = env.ix_sweep_protocol(&t);
    env.send_refused(vec![ix], &[&anyone], "sweep into a frozen fee-vault ATA");
    env.trade(&t, &a, true, 7_777 * UNIT, None);
    env.send(freeze_ix(&usd, &fee_vault_quote(&usd.mint), false), &[&fa]).expect("thaw");

    // thawed: every balance drains exactly
    let all = env.ata_amount(&a.pubkey(), &t.mint);
    env.trade(&t, &a, false, all, Some(&referrer.pubkey()));
    env.claim_creator(&t);
    env.sweep_protocol(&t);
    env.claim_referral(&referrer, &t);
    let c = env.curve(&t);
    assert_eq!((c.creator_fees_unclaimed, c.protocol_fees_unclaimed, c.holder_fees_unclaimed), (0, 0, 0));
    assert_eq!(c.real_token_reserves, c.curve_supply, "every token sold back");
    env.assert_solvent(&t, "after the thaw");
    let rev = env.amount(&fee_vault_quote(&usd.mint));
    assert!(rev > 0);
    let dest = env.treasury_wallet.pubkey();
    env.ensure_ata(&dest, &usd.mint);
    env.ensure_ata(&deep_curve::BUILDER_WALLET, &usd.mint);
    env.distribute_token(&usd.mint, 0);
}

// ─────────────────────────── 4. adversarial ───────────────────────────

#[test]
fn wrong_accounts_fake_configs_disabled_launches_and_untimelocked_updates_are_refused() {
    let mut env = Env::new();
    let (deep, route) = approved_quote(&mut env, false, false);
    let t = env.launch(Some(&deep.mint), REWARD_MODEL_CREATOR, 100);
    let user = env.trader(&t, 2_000_000 * UNIT, Some(&deep));
    let up = user.pubkey();
    env.trade(&t, &user, true, 100_000 * UNIT, None);

    // wrong quote vault: the attacker's own DEEP account in the curve's vault slot
    let attacker = env.user(10 * SOL);
    env.fund_quote(&deep, &attacker.pubkey(), 10 * UNIT);
    let fake_vault = get_associated_token_address(&attacker.pubkey(), &deep.mint);
    for is_buy in [true, false] {
        let mut ix = env.ix_trade(&t, &up, is_buy, 1_000 * UNIT, None);
        assert_eq!(ix.accounts[TRADE_V2_QUOTE_VAULT_INDEX].pubkey, t.quote_vault());
        ix.accounts[TRADE_V2_QUOTE_VAULT_INDEX].pubkey = fake_vault;
        env.send_refused(vec![ix], &[&user], "a quote vault that is not ATA(quote, curve)");
    }
    // wrong mint: a consistent account set for another mint
    let other = env.new_quote(6, false);
    env.fund_quote(&other, &up, 1_000_000 * UNIT);
    env.ensure_ata(&t.curve, &other.mint);
    let wrong = Tok { quote: Some(other.mint), ..t };
    let ix = env.ix_trade(&wrong, &up, true, 1_000 * UNIT, None);
    env.send_refused(vec![ix], &[&user], "buy with a quote mint that is not the curve's");
    let ix = env.ix_trade(&wrong, &up, false, 1_000 * UNIT, None);
    env.send_refused(vec![ix], &[&user], "sell with a quote mint that is not the curve's");
    // a SOL trade on a token curve
    let sol_view = Tok { quote: None, ..t };
    let ix = env.ix_trade(&sol_view, &up, true, SOL, None);
    env.send_refused(vec![ix], &[&user], "a SOL buy on a DEEP curve");
    // payouts to the wrong destination
    let mut ix = env.ix_sweep_protocol(&t);
    let i = ix.accounts.iter().position(|m| m.pubkey == fee_vault_quote(&deep.mint)).unwrap();
    ix.accounts[i].pubkey = fake_vault;
    env.send_refused(vec![ix], &[&attacker], "sweep_protocol_fees to an attacker account");
    env.trade(&t, &user, false, 1_000 * UNIT, None);
    let c = env.creator.insecure_clone();
    let mut ix = env.ix_claim_creator(&t);
    let creator_quote = get_associated_token_address(&env.creator.pubkey(), &deep.mint);
    let i = ix.accounts.iter().position(|m| m.pubkey == creator_quote).unwrap();
    ix.accounts[i].pubkey = fake_vault;
    env.send_refused(vec![ix], &[&c], "claim_creator_fees to someone else's account");
    env.assert_solvent(&t, "after the refusals");

    // fake QuoteConfig for `other` (no real one exists)
    let real = env.svm.get_account(&quote_config_pda(&deep.mint)).unwrap();
    let mut fake = real.clone();
    fake.data[qc::QUOTE_MINT..qc::QUOTE_MINT + 32].copy_from_slice(other.mint.as_ref());
    let creator = env.creator.insecure_clone();
    let launch_with = |env: &mut Env, qc_addr: Pubkey, quote: &Pubkey| {
        let mint = Keypair::new();
        let ix = env.ix_create_token(&creator.pubkey(), &mint.pubkey(), REWARD_MODEL_CREATOR, 100);
        let mut ix = create_token_quoted(ix, &mint.pubkey(), quote);
        ix.accounts[CREATE_TOKEN_V2_QUOTE_CONFIG_INDEX].pubkey = qc_addr;
        (vec![cu_limit_ix(400_000), ix], mint)
    };
    // (a) a copy at another address, owned by another program
    let elsewhere = Keypair::new().pubkey();
    fake.owner = Keypair::new().pubkey();
    env.svm.set_account(elsewhere, fake.clone()).unwrap();
    let (ixs, mint) = launch_with(&mut env, elsewhere, &other.mint);
    env.send_refused(ixs, &[&creator, &mint], "a QuoteConfig at a non-PDA address");
    // (b) at the right PDA address but owned by another program
    env.svm.set_account(quote_config_pda(&other.mint), fake.clone()).unwrap();
    let (ixs, mint) = launch_with(&mut env, quote_config_pda(&other.mint), &other.mint);
    env.send_refused(ixs, &[&creator, &mint], "a QuoteConfig not owned by deep-curve");
    env.svm.set_account(quote_config_pda(&other.mint), solana_account::Account::default()).unwrap();
    // (c) the real DEEP QuoteConfig named for another mint
    let (ixs, mint) = launch_with(&mut env, quote_config_pda(&deep.mint), &other.mint);
    env.send_refused(ixs, &[&creator, &mint], "DEEP's QuoteConfig for another mint");
    // (d) no QuoteConfig at all
    let (ixs, mint) = launch_with(&mut env, quote_config_pda(&other.mint), &other.mint);
    env.send_refused(ixs, &[&creator, &mint], "a mint without a QuoteConfig");
    // permissionless init_distributor is only for approved quotes
    let hl = env.launch(Some(&deep.mint), REWARD_MODEL_HOLDER, 100);
    let ix = ix_init_distributor_permissionless(&attacker.pubkey(), &hl.mint, &other.mint);
    env.send_refused(vec![cu_limit_ix(400_000), ix], &[&attacker], "init_distributor for an unapproved mint");

    // launches_enabled = false: new launches refused, the live curve still trades and pays
    let mut p = env.quote_params(route.pool_state, INITIAL_VIRTUAL_DEEP);
    p.launches_enabled = false;
    let admin = env.admin.insecure_clone();
    env.send_ixs(
        vec![
            ix_queue_quote_config_update(&admin.pubkey(), &deep.mint, &p),
            ix_apply_quote_config_update(&deep.mint, &route.pool_state),
        ],
        &[&admin],
    )
    .expect("disable launches (timelock 0)");
    assert!(!env.quote_config(&deep.mint).launches_enabled);
    let (ixs, mint) = launch_with(&mut env, quote_config_pda(&deep.mint), &deep.mint);
    env.send_refused(ixs, &[&creator, &mint], "launch while launches_enabled = false");
    env.trade(&t, &user, true, 5_000 * UNIT, None);
    env.claim_creator(&t);
    env.sweep_protocol(&t);

    // the Config timelock applies to QuoteConfig updates
    let mut cp = env.current_params();
    cp.timelock_seconds = 3_600;
    env.update_config_now(cp).expect("timelock 1 h");
    p.launches_enabled = true;
    p.max_rent_slippage_bps = 300;
    env.send_refused(
        vec![
            ix_queue_quote_config_update(&admin.pubkey(), &deep.mint, &p),
            ix_apply_quote_config_update(&deep.mint, &route.pool_state),
        ],
        &[&admin],
        "queue + apply in one go under a 1 h timelock",
    );
    let stranger = env.user(SOL);
    env.send_refused(
        vec![ix_queue_quote_config_update(&stranger.pubkey(), &deep.mint, &p)],
        &[&stranger],
        "a non-admin queues a QuoteConfig change",
    );
    env.send(ix_queue_quote_config_update(&admin.pubkey(), &deep.mint, &p), &[&admin])
        .expect("queue");
    env.warp(1_800);
    env.send_refused(
        vec![ix_apply_quote_config_update(&deep.mint, &route.pool_state)],
        &[&stranger],
        "apply before the eta",
    );
    assert_eq!(env.quote_config(&deep.mint).max_rent_slippage_bps, 500);
    env.warp(1_801);
    env.send(ix_apply_quote_config_update(&deep.mint, &route.pool_state), &[&stranger])
        .expect("apply after the eta");
    let q = env.quote_config(&deep.mint);
    assert_eq!((q.launches_enabled, q.max_rent_slippage_bps), (true, 300));
    // create_quote_config cannot be used to bypass it
    env.send_refused(
        vec![ix_create_quote_config(&admin.pubkey(), &deep.mint, &SPL_TOKEN, &p)],
        &[&admin],
        "create_quote_config over an existing QuoteConfig",
    );

    // the fee vault's DEEP leaves only through distribute_token
    let vault_deep = fee_vault_quote(&deep.mint);
    assert!(env.amount(&vault_deep) > 0);
    let fee_recipient = env.fee_recipient.pubkey();
    let recipient = env.ensure_ata(&fee_recipient, &deep.mint);
    let ix = Instruction {
        program_id: deep_curve::ID,
        accounts: deep_curve::accounts::WithdrawVaultTokens {
            event_authority: curve_event_authority(),
            program: deep_curve::ID,
            admin: admin.pubkey(),
            config: config_pda(),
            splitter: splitter_pda(),
            fee_vault: fee_vault_pda(),
            mint: deep.mint,
            vault_token: vault_deep,
            recipient_token: recipient,
            token_program: SPL_TOKEN,
            quote_config: quote_config_pda(&deep.mint),
        }
        .to_account_metas(None),
        data: deep_curve::instruction::WithdrawVaultTokens { amount: 1 }.data(),
    };
    env.send_refused(vec![ix], &[&admin], "withdraw_vault_tokens of an approved quote mint");

    // fund_graduation through a pool that is not the QuoteConfig's route pool
    env.complete(&t, Some(&deep));
    env.claim_creator(&t);
    env.sweep_protocol(&t);
    let decoy = env.seed_route_pool(&deep, ROUTE_DEEP, ROUTE_SOL, amm_config_n(0));
    let cranker = env.user(SOL);
    let ix = ix_fund_graduation(&cranker.pubkey(), &t.mint, &deep.mint, &route_of(&decoy));
    env.send_refused(vec![cu_limit_ix(GRADUATE_CU), ix], &[&cranker], "fund_graduation through a decoy pool");
    // graduate before fund_graduation: refused (no SOL for the rent), nothing moves
    let ix = env.ix_graduate_token(&t);
    env.send_refused(vec![cu_limit_ix(GRADUATE_CU), ix], &[&cranker], "graduate before fund_graduation");
    env.assert_solvent(&t, "end");
    let _ = route;
}
