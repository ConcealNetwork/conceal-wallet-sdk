# Tasks

## 1. Failing tests

- [x] 1.1 Add `tests/deposit-interest-v4.test.ts` covering every scenario in `specs/deposit-interest-frames/spec.md`, plus an all-months by tier sweep and a product above 2^53 against a BigInt reference; verify with `npx vitest run tests/deposit-interest-v4.test.ts` that the new V9, end-gate and clamp cases fail before source changes

## 2. Constants

- [x] 2.1 Add `UPGRADE_HEIGHT_V9 = 2250000`, `DEPOSIT_HEIGHT_V5 = 7883456` and `DEPOSIT_MAX_TERM_V1 = 64800 * 20` to `src/constants/blockchain.ts`, exported from the package root; verify with `npm run types`

## 3. Interest frames

- [x] 3.1 Add the BigInt v4 helper in `src/deposits.ts`; verify the tier-edge and money-supply tests pass
- [x] 3.2 In `calculateDepositInterest` add the term clamp, the end gate and the V9 v4 path in that order, leaving v3 / v2 / v1 arithmetic unchanged; verify `npx vitest run tests/deposit-interest-v4.test.ts` is green
- [x] 3.3 Confirm `tests/deposits.test.ts`, `tests/interest-parity.test.ts` and `tests/investment-m8.test.ts` are unchanged and green with `npm test`

## 4. Documentation

- [x] 4.1 Update `docs/PARITY.md` with the frame order, the v4 formula, the heights and the stale-cache note; verify by review against conceal-core `Currency.cpp`

## 5. Quality gate and downstream check

- [x] 5.1 Run `npm run types`, `npm run lint`, `npm run format:fix`, `npm run check`, `npm test`; all pass
- [x] 5.2 Run `npx vitest run --config vitest.next-wallet-interest.config.ts` and record which next-wallet cases change (expected: lock height 999999999 now yields 0)

## Workflow follow-up

- Release: unmerged-branch check, version bump, release notes, `npm run release` tarball, GitHub release.
- Handoff prompt for conceal-next-wallet, written after the tarball URL exists.
- Archive this change after release.
