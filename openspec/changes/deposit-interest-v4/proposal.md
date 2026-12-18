# Proposal

## Why

conceal-core V9 (mainnet height 2250000, about 2027-01-25) changes deposit interest consensus: monthly deposits locked at or above V9 earn the integer v4 formula, and deposits locked at or above 7883456 earn nothing. The SDK still applies v3 at every height, so a withdrawal it builds for a V9-locked deposit would claim the v3 figure and the node would reject it. Wallets must quote and cache v4 before the height is reached.

## What Changes

- Clamp the deposit term to the largest legal term (1296000 blocks) before any interest path is chosen, as conceal-core does.
- End of interest: a lock height at or above 7883456 yields 0 for every term.
- From V9 (mainnet 2250000, inclusive), a term of exactly 1 to 12 months yields `floor(P * M * (i + M - 1) / 12000)` computed with exact integer arithmetic.
- Every other term and lock height keeps the existing v3 / v2 / v1 result.
- Export the new mainnet constants `UPGRADE_HEIGHT_V9`, `DEPOSIT_HEIGHT_V5` and `DEPOSIT_MAX_TERM_V1`.
- Numeric results change only for lock heights at or above V9, or for terms above the legal maximum (intentional, matches the chain).

## Capabilities

### New Capabilities
- `deposit-interest-frames`: which interest frame a deposit's lock height and term select (term clamp, end of interest, v4 at V9, otherwise the pre-V9 paths), and the exact v4 result.

### Modified Capabilities

## Impact

- `src/constants/blockchain.ts`, `src/deposits.ts` (`calculateDepositInterest`, new v4 helper).
- Callers through the single interest path: `scanDepositOutput`, `recomputeDepositInterest`, `buildWithdrawTransaction`. Their signatures do not change.
- Tests: new `tests/deposit-interest-v4.test.ts`; existing interest suites must stay green.
- Docs: `docs/PARITY.md`.
- Downstream: conceal-next-wallet passes lock height `999999999` in its estimator and tests; those return 0 with this SDK and must move to the prospective lock height when it adopts the release.
- Mainnet only; the SDK has no testnet heights.
