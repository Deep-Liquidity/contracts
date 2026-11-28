//! Graduation of a token-quoted curve: the quote/WSOL route pool, its TWAP history,
//! `fund_graduation` (bounded by the TWAP) and the token branch of `graduate`.

use super::names::*;
use super::*;

impl Env {
    /// A DeepSwap quote/WSOL pool opened by an LP through the permissionless `initialize`
    /// under `amm_config` (a Standard pool), seeded with `quote_amount` and `sol_amount`.
    pub fn seed_route_pool(&mut self, q: &QuoteAsset, quote_amount: u64, sol_amount: u64, amm_config: Pubkey) -> PoolKeys {
        let lp = self.user(sol_amount + 10 * SOL);
        let lpk = lp.pubkey();
        self.wrap(&lp, sol_amount);
        self.fund_quote(q, &lpk, quote_amount);
        let (m0, m1) = if q.mint < NATIVE_MINT { (q.mint, NATIVE_MINT) } else { (NATIVE_MINT, q.mint) };
        let pda = |seeds: &[&[u8]]| Pubkey::find_program_address(seeds, &deep_amm::ID).0;
        let pool_state = pda(&[b"pool", amm_config.as_ref(), m0.as_ref(), m1.as_ref()]);
        // token_vault = the non-WSOL side (the DEEP-like asset), quote_vault = WSOL
        let k = amm_pool_keys(pool_state, &q.mint, &NATIVE_MINT, amm_config);
        let vault = |m: &Pubkey| if *m == NATIVE_MINT { k.quote_vault } else { k.token_vault };
        let (a0, a1) = if m0 == NATIVE_MINT { (sol_amount, quote_amount) } else { (quote_amount, sol_amount) };
        let ix = Instruction {
            program_id: deep_amm::ID,
            accounts: deep_amm::accounts::Initialize {
                creator: lpk,
                amm_config,
                authority: k.authority,
                pool_state,
                token_0_mint: m0,
                token_1_mint: m1,
                lp_mint: k.lp_mint,
                creator_token_0: get_associated_token_address(&lpk, &m0),
                creator_token_1: get_associated_token_address(&lpk, &m1),
                creator_lp_token: get_associated_token_address(&lpk, &k.lp_mint),
                token_0_vault: vault(&m0),
                token_1_vault: vault(&m1),
                create_pool_fee: deep_curve::raydium::CREATE_POOL_FEE_RECEIVER,
                observation_state: k.observation,
                token_program: SPL_TOKEN,
                token_0_program: SPL_TOKEN,
                token_1_program: SPL_TOKEN,
                associated_token_program: ATA_PROGRAM,
                system_program: SYSTEM,
                rent: "SysvarRent111111111111111111111111111111111".parse().unwrap(),
            }
            .to_account_metas(None),
            data: deep_amm::instruction::Initialize { init_amount_0: a0, init_amount_1: a1, open_time: 0 }.data(),
        };
        self.send_ixs(vec![cu_limit_ix(400_000), ix], &[&lp]).expect("seed the route pool");
        self.warp(1);
        k
    }

    /// A keeper trades both ways on the route pool every `step` seconds, `ticks` times, so the
    /// pool's observation account holds a real TWAP history around the seeded price.
    pub fn keeper_ticks(&mut self, route: &PoolKeys, q: &QuoteAsset, ticks: u32, step: i64) {
        let keeper = self.user(20 * SOL);
        self.wrap(&keeper, 5 * SOL);
        self.ensure_ata(&keeper.pubkey(), &q.mint);
        let mut received = 0u64;
        for i in 0..ticks {
            self.warp(step);
            let pool = self.pool(route);
            let ix = if i % 2 == 0 {
                self.ix_swap(false, &keeper.pubkey(), route, &pool, &NATIVE_MINT, SOL / 100, 0)
            } else {
                self.ix_swap(false, &keeper.pubkey(), route, &pool, &q.mint, received, 0)
            };
            let before = self.ata_amount(&keeper.pubkey(), &q.mint);
            self.send(ix, &[&keeper]).expect("keeper tick");
            received = self.ata_amount(&keeper.pubkey(), &q.mint).saturating_sub(before);
            if i % 2 == 1 {
                received = 0;
            }
        }
    }

    /// The token graduation pool's keys for a token-quoted curve.
    pub fn quoted_pool_keys(t: &Tok) -> PoolKeys {
        grad_pool_keys(&t.mint, &t.quote.unwrap())
    }

    pub fn ix_graduate_token(&self, t: &Tok) -> Instruction {
        let c = self.curve(t);
        let q = t.quote.unwrap();
        let k = Self::quoted_pool_keys(t);
        let holder = c.reward_model == math::REWARD_MODEL_HOLDER;
        ix_graduate_quoted(
            &t.mint,
            &q,
            deep_curve::reward_recipient_address(&c),
            holder,
            amm_config_n(1),
            k.pool_state,
            k.lp_mint,
            k.token_vault,
            k.quote_vault,
            k.observation,
            k.authority,
        )
    }

    /// The manipulation check: an attacker dumps the quote into the route pool right before
    /// `fund_graduation` (same clock second, so the TWAP does not move). The rent swap would
    /// need more quote than the TWAP bound allows, so `fund_graduation` is refused and nothing
    /// moves; the attacker then trades back.
    pub fn fund_graduation_refused_when_manipulated(&mut self, t: &Tok, q: &QuoteAsset, route: &PoolKeys) {
        let attacker = self.user(20 * SOL);
        let ap = attacker.pubkey();
        let pool = self.pool(route);
        let (rq, _) = self.reserves(&pool, &q.mint);
        let dump = rq / 2; // the quote's price in SOL drops by more than half
        self.fund_quote(q, &ap, dump);
        self.ensure_ata(&ap, &NATIVE_MINT);
        let ix = self.ix_swap(false, &ap, route, &pool, &q.mint, dump, 0);
        self.send(ix, &[&attacker]).expect("dump");
        let cranker = self.user(SOL);
        let fund = ix_fund_graduation(&cranker.pubkey(), &t.mint, &q.mint, &route_of(route));
        self.send_refused(vec![cu_limit_ix(GRADUATE_CU), fund], &[&cranker], "fund_graduation past the TWAP bound");
        // back
        let got = self.ata_amount(&ap, &NATIVE_MINT);
        let pool = self.pool(route);
        let ix = self.ix_swap(false, &ap, route, &pool, &NATIVE_MINT, got, 0);
        self.send(ix, &[&attacker]).expect("trade back");
    }

    /// `fund_graduation` then the token branch of `graduate`, both sent by a stranger, with
    /// every amount reconciled:
    /// - the rent swap is a `swap_base_output` on the route pool at the exact V1 quote, paid
    ///   out of the curve's migration fee;
    /// - the pool gets exactly the allocation (quote and tokens), LP burned, temporary accounts
    ///   closed, the pool payer empty;
    /// - NO create-pool fee is charged (deep-amm waiver for GRADUATION_PAYER, no WSOL side);
    /// - the migration fee = quote spent on rent + quote remainder to ATA(quote, fee_vault);
    /// - SOL: WSOL bought + what the stranger paid beyond network fees + rent returned by
    ///   closed curve accounts = rent of the new pool accounts + SOL left to the fee vault;
    /// - the curve's quote vault ends at exactly 0.
    pub fn graduate_token(&mut self, t: &Tok, route: &PoolKeys) -> PoolKeys {
        let q = t.quote.unwrap();
        let c = self.curve(t);
        assert!(c.complete && !c.graduated);
        assert_eq!(
            (c.protocol_fees_unclaimed, c.holder_fees_unclaimed, c.creator_fees_unclaimed),
            (0, 0, 0),
            "claim and sweep first, so every quote unit is accounted for below"
        );
        let alloc = math::graduation_allocation(&c.to_math(), c.migration_fee_bps).unwrap();
        assert_eq!(alloc.raised_sol, c.real_sol_reserves);
        let k = Self::quoted_pool_keys(t);
        let pc = pool_creator_pda();
        let fv = fee_vault_pda();
        let cpf = deep_curve::raydium::CREATE_POOL_FEE_RECEIVER;

        let route_pool = self.pool(route);
        let (ri, ro) = self.reserves(&route_pool, &q);
        let sell_rates = {
            let cfg: deep_amm::states::AmmConfig = self.load(&route_pool.amm_config);
            (cfg.sell_lp_fee_rate, cfg.sell_protocol_fee_rate, 0)
        };
        let (rq0, rw0) = (self.amount(&route.token_vault), self.amount(&route.quote_vault));
        let qv0 = self.amount(&t.quote_vault());
        let (fvq0, fv0, cpf0) = (self.amount(&fee_vault_quote(&q)), self.lamports(&fv), self.amount(&cpf));
        let closable = [t.quote_vault(), t.vault];
        let closable0: Vec<u64> = closable.iter().map(|k| self.lamports(k)).collect();

        let cranker = self.user(10 * SOL);
        let cp = cranker.pubkey();

        // fund_graduation is refused before the curve is complete elsewhere; here: twice is
        // harmless only if the second call is refused or a no-op (checked after graduate).
        let fund = ix_fund_graduation(&cp, &t.mint, &q, &route_of(route));
        self.send_ixs(vec![cu_limit_ix(GRADUATE_CU), fund], &[&cranker])
            .expect("fund_graduation");
        let spent = self.amount(&route.token_vault) - rq0;
        let wsol_out = rw0 - self.amount(&route.quote_vault);
        assert!(wsol_out > 0 && spent > 0, "rent bought");
        let e = v1_expect(true, false, wsol_out, ri, ro, sell_rates);
        assert_eq!(spent, e.amount_in, "the rent swap pays exactly the route pool's quote");
        assert_eq!(qv0 - self.amount(&t.quote_vault()), spent, "paid from the curve's quote vault");
        assert!(spent < alloc.migration_fee, "out of the migration fee");
        self.assert_covers(t, alloc.lp_sol, "after fund_graduation");
        assert_eq!(self.lamports(&pc), 0, "the pool payer holds nothing between the calls");
        assert!(
            self.lamports(&grad_rent_pda(&t.mint)) >= wsol_out,
            "the SOL waits on the curve's grad_rent PDA"
        );
        assert!(!self.exists(&get_associated_token_address(&grad_rent_pda(&t.mint), &NATIVE_MINT)), "temporary WSOL closed");

        let ix = self.ix_graduate_token(t);
        self.send_ixs(vec![cu_limit_ix(GRADUATE_CU), ix], &[&cranker])
            .expect("graduate (token quote)");

        let c2 = self.curve(t);
        self.check_pool_after_graduation(t, &k, &alloc, deep_curve::reward_recipient_address(&c2));
        assert_eq!(self.amount(&cpf), cpf0, "no create-pool fee on a graduation without a WSOL side");
        assert_eq!(self.amount(&t.quote_vault()), 0, "the curve's quote vault is empty");
        assert_eq!(
            self.amount(&fee_vault_quote(&q)) - fvq0,
            alloc.migration_fee - spent,
            "migration fee = rent swap + remainder to ATA(quote, fee_vault)"
        );
        let pool_rents = self.rent_of(&k.pool_state)
            + self.rent_of(&k.observation)
            + self.rent_of(&k.lp_mint)
            + self.rent_of(&k.token_vault)
            + self.rent_of(&k.quote_vault);
        let paid_by_cranker = 10 * SOL - self.lamports(&cp) - 2 * SIG_FEE;
        let returned: u64 = closable
            .iter()
            .zip(&closable0)
            .map(|(k, l0)| if self.exists(k) { 0 } else { *l0 })
            .sum();
        assert_eq!(
            wsol_out + paid_by_cranker + returned,
            pool_rents + (self.lamports(&fv) - fv0),
            "every lamport of the graduation reconciles"
        );
        assert_eq!(self.lamports(&pc), 0);
        assert_eq!(self.lamports(&grad_rent_pda(&t.mint)), 0, "grad_rent drained by graduate_v2");
        self.warp(1);
        k
    }
}

/// The `RoutePool` account set of `fund_graduation` from a route pool's keys.
pub fn route_of(k: &PoolKeys) -> RoutePool {
    RoutePool {
        pool_state: k.pool_state,
        amm_config: k.amm_config,
        authority: k.authority,
        quote_vault: k.token_vault,
        wsol_vault: k.quote_vault,
        observation: k.observation,
    }
}
