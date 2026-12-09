# DEEP on-chain programs

Source code of the three Solana programs behind [DEEP](https://deepliquidity.fun), a Solana
launchpad and DEX: **Launch → Bond → Graduate → DeepSwap**.

| Program | Mainnet program ID | What it does |
| --- | --- | --- |
| `deep-curve` | `7czURwVLkQpcF1HVhhZU5GGzvPA8YniogZY1BhZHCDtA` | Bonding-curve launches: token creation, curve buys and sells, graduation into a DeepSwap pool with the LP burned, DEEP's fee vault and its splitter. |
| `deep-amm` (DeepSwap) | `HCrCy6bzHhZ1b6bXwQAucEFkKXyzYMh3hgAR8UPrYSEP` | DeepSwap, DEEP's constant-product AMM: a fork of [raydium-cp-swap](https://github.com/raydium-io/raydium-cp-swap) with DEEP's fee model and keys. |
| `deep-rewards` | `4z2KpxUcdNFXFpzxKtcmTv6aDMqE4CMLCdbYExLYeDE2` | Holder Rewards: per-token distributors paid out by Merkle roots (a cumulative amount per wallet, with an on-chain review delay before a root is used), claimed by holders. |

The same IDs are used on devnet. The IDLs are in [`idl/`](idl/). The TypeScript client is
[`@deepliquidity/sdk`](https://www.npmjs.com/package/@deepliquidity/sdk)
([source](https://github.com/Deep-Liquidity/deep-sdk)).

## What is in this repository

This tree is the source of DEEP's programs (development commit `1551a30`), limited to what the
build needs. It adds `deep-amm` fixes from a preliminary security review (findings DTA-01 to
DTA-08; changes listed in `programs/deep-amm/NOTICE`, modification 12) on top of the token-pairs
release. **Those fixes are not deployed yet:** mainnet still runs the token-pairs release
(`17d179d`), whose source is commit `d2d4ab5` of this repository. To verify the live programs,
check out `d2d4ab5` (the hashes below are for that tree):

- `programs/`: the three programs, with their Rust tests;
- `Cargo.toml`, `Cargo.lock`, `Anchor.toml`: the Cargo workspace (Anchor 1.2.0);
- `.cargo/config.toml`: the **public** build-time keys of the mainnet release (below);
- `idl/`: the Anchor IDLs;
- `fixtures/`: the cross-language test vectors the Rust tests read (shared with the SDK).

### Build-time keys

`deep-amm` and `deep-curve` compile a few public keys in from the environment, so no instruction
can change them later. `.cargo/config.toml` sets them through Cargo's `[env]` table for every
build of this tree (the full list is in that file):

| Variable | Mainnet value | Role |
| --- | --- | --- |
| `DEEP_AMM_ADMIN` | `4vEQmhpGxVJNiLaYz16NVaYQqcp7GbZMwd5TR3cZtQqu` | DeepSwap admin: DEEP's Squads multisig vault |
| `DEEP_AMM_FEE_OWNER` | `4vEQmhpGxVJNiLaYz16NVaYQqcp7GbZMwd5TR3cZtQqu` | the same vault |
| `DEEP_FEE_VAULT` | `8a2XakVBzdMRJ6gMY6u8mvebzJGgbmG6nVBVPB8uwBVZ` | deep-curve PDA `["fee_vault"]`: receives all DEEP revenue |
| `DEEP_AMM_CREATE_POOL_FEE_RECEIVER` | `EcnANJ5kYr7a8LpiH4ETkSGD3r7SDdicUn9ttf5MWCir` | the fee vault's WSOL account |

Without that file every key resolves to the system program (no admin). The mainnet build is
compiled **without** the `devnet` Cargo feature (that feature only relaxes the Pyth price age
for devnet).

## Verifying the mainnet binaries

The mainnet binaries were built with
[`solana-verify`](https://github.com/Ellipsis-Labs/solana-verifiable-build) **0.5.2** from the
repository root. `Cargo.toml`'s `[workspace.metadata.cli] solana = "3.1.10"` selects its build
image (Agave 3.1.10, Rust 1.86.0).

```bash
git clone https://github.com/Deep-Liquidity/contracts && cd contracts
solana-verify build --library-name deep_curve
solana-verify build --library-name deep_amm
solana-verify build --library-name deep_rewards

# hash of what you built
solana-verify get-executable-hash target/deploy/deep_curve.so
# hash of what is deployed
solana-verify get-program-hash -u mainnet-beta 7czURwVLkQpcF1HVhhZU5GGzvPA8YniogZY1BhZHCDtA
```

Or in one step per program:

```bash
solana-verify verify-from-repo -u mainnet-beta \
  --program-id 7czURwVLkQpcF1HVhhZU5GGzvPA8YniogZY1BhZHCDtA \
  --library-name deep_curve \
  https://github.com/Deep-Liquidity/contracts
```

Expected hashes (sha256 of the program bytes without trailing zeros, as `solana-verify` prints).
Commit `d2d4ab5` of this repository builds the token-pairs release, live on mainnet since
2026-11-27; before it, mainnet ran the previous release (`03a5c75`, git history of this repository):

| Program | Token-pairs release (`17d179d`, commit `d2d4ab5` here, live on mainnet) | Previous release (`03a5c75`) |
| --- | --- | --- |
| `deep_curve` | `ffdc8b44b380acca455bf4285798c863b989eec0c5270ce9d8373228906cabf7` | `3a63be6b995cd9e2e3bdc9175cb8ebf4283110cf1daa07a70256c555d15c4213` |
| `deep_amm` | `8d33f4d3ed65889f1cf6d7f06b0c6de4d6dcfeb0c6d52092f1f2b3f877e93e81` | `17e8f45289d6ffda8e1b7b6e948d5c4b97fb1f8a2c748d6431177184300b6052` |
| `deep_rewards` | `2132ec816470cd75da835e54c12bf89accad6eb669a79f3c28beeb8c0808fcb6` | `c06ca350c8051815dc4cbe9ac1826fbaaedd0910d17155f6508699265cf5c32d` |

All three programs' upgrade authority is DEEP's Squads multisig vault
`4vEQmhpGxVJNiLaYz16NVaYQqcp7GbZMwd5TR3cZtQqu`. An upgrade goes through the multisig and its
time lock, and this repository is updated with the source of every upgrade.

## Token pairs release: what changed for integrators

A token can now launch on an approved quote asset (DEEP first) instead of SOL. SOL curves and
every existing instruction, account list and layout offset are unchanged.

- **BondingCurve.** A SOL curve stays 196 bytes. A token-paired curve is 236 bytes: the same
  struct, whose `*_sol_*` fields hold the quote asset's base units, followed by two raw fields
  that are **not** in the IDL type: `quote_mint` (pubkey at 196) and `rent_quote_spent` (u64 at
  228). Its quote sits in the curve's associated token account for `quote_mint`.
- **Events.** `quote_mint: Pubkey` is appended to `TokenCreated`, `TradeEvent`,
  `CurveCompleted`, `CreatorFeesClaimed`, `ProtocolFeesSwept`, `HolderFeesSwept`, `Graduated`
  and `ReferralFee`, on SOL curves too (the default key `11111111111111111111111111111111` =
  SOL). No field moves. A decoder that rejects trailing bytes (Rust `try_from_slice` on the old
  struct, a strict generated client) must be regenerated from the new IDLs.
- **New in the IDLs:** `QuoteConfig`, `PendingQuoteConfig`, `SplitterMint`; `create_quote_config`
  and its queue / apply / cancel instructions; `create_token_v2`, `buy_v2`, `sell_v2`,
  `claim_creator_fees_v2`, `sweep_protocol_fees_v2`, `sweep_holder_fees_v2`,
  `init_referral_quote_vault`, `claim_referral_quote`, `fund_graduation`, `graduate_v2`,
  `sweep_grad_rent`, `sweep_quote_excess`, `distribute_token`; new events `GraduationFunded`,
  `GradRentSwept`, `QuoteExcessSwept`, `TokenRevenueDistributed` and the QuoteConfig update
  events; deep-curve errors 6044-6056.
- **Referral share** (approved partners only, paid out of DEEP's protocol fee at no cost to the
  trader): deep-curve `Referral`, `init_referral`, `set_referral_approved`, `claim_referral`,
  `close_referral`, event `ReferralFee`, error 6043; deep-amm `ReferralVault`,
  `init_referral_vault`, `claim_referral_vault`, `close_referral_vault`, event `ReferralFee`,
  error 6030.
- **Event self-CPI:** every event-emitting instruction takes the program's
  `["__event_authority"]` account and the program id, and also records each event as an Anchor
  event self-CPI (inner instruction), which log truncation cannot cut. Both are required.

The TypeScript client for all of it is `@deepliquidity/sdk` 0.2.0.

## Tests

```bash
cargo test --workspace            # unit tests and the cross-language vectors
```

The LiteSVM integration tests (`--features litesvm-tests`) load SBF binaries and test keypairs
from paths given in environment variables (`DEEP_CURVE_SO`, `DEEP_AMM_SO`, `DEEP_REWARDS_SO`,
`MPL_TOKEN_METADATA_SO`, …); DEEP's own harness runs them.

## Security

Report vulnerabilities privately through GitHub's security advisories on this repository.

## Licence

`deep-curve`, `deep-rewards`, the IDLs and fixtures: MIT (see [LICENSE](LICENSE)).
`deep-amm`: Apache-2.0 (see [programs/deep-amm/LICENSE](programs/deep-amm/LICENSE)); its
[NOTICE](programs/deep-amm/NOTICE) names the upstream commit and lists every modification.
See [NOTICE](NOTICE).
