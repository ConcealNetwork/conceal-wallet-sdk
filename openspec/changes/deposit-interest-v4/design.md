# Design

## Context

See proposal.md for motivation and specs/deposit-interest-frames/spec.md for the required results. Ground truth is conceal-core `Currency::calculateInterest` and `Currency::calculateInterestV4` (`src/CryptoNoteCore/Currency.cpp`), with heights in `src/CryptoNoteConfig.h` (`UPGRADE_HEIGHT_V9 = 2250000`, `DEPOSIT_HEIGHT_V5 = 7883456`, `DEPOSIT_MAX_TERM_V1 = 64800 * 20`).

`calculateDepositInterest` is the SDK's single interest path. `scanDepositOutput` and `recomputeDepositInterest` both call it with the deposit's creation height, which is the lock height consensus uses for withdrawals from V9. The v3 / v2 / v1 arithmetic was made bit-exact by `deposit-interest-parity` and is not touched here.

## Goals / Non-Goals

**Goals:**
- Same frame selection order as conceal-core: clamp, end gate, v4, pre-V9 paths.
- Exact v4 for every principal up to the money supply.

**Non-Goals:**
- Testnet heights or a network parameter.
- Removing v1 / v2: restored wallets can still hold legacy deposits locked past V9.
- Input validation beyond what the existing paths do (amounts are consensus-bounded below 2^53).

## Decisions

1. **Order inside `calculateDepositInterest`.** Clamp the term, then the existing 425799 shift, then the end gate, then v4, then the pre-V9 dispatch. Clamping first mirrors core and keeps the shift on a legal term. 425799 + 1296000 is below 2250000, so the shift cannot move a lock height across either new gate.
2. **Month count by exact match, not division.** v4 applies only when `term === M * 21900` for M in 1..12, as core loops over the legal terms. A 13-month or longer monthly multiple falls through to v3, which caps at 12 months, matching core.
3. **BigInt for v4.** `P * M * (i + M - 1)` exceeds 2^53 from about 12.5 million CCX at 12 months. The principal is converted with `BigInt(Math.trunc(amount))` before any multiply and divided once by 12000n. The quotient (at most 1.2e13) converts back to `number` exactly. Alternative considered: float64 with a correction step; rejected as harder to prove than one integer division.
4. **Keep the v2 investment `termQuarters > 20` throw.** The clamp makes it unreachable from dispatch; it stays as the guard against a corrupted lookup table.
5. **Mainnet constants only**, exported beside the existing heights so wallet apps read one source.

## Risks / Trade-offs

- [Risk] SDK height drifts from conceal-core → Mitigation: constants cite the core file; the release check compares them with `CryptoNoteConfig.h`.
- [Risk] A wallet state cached by an older SDK holds a v3 figure for a V9-locked deposit → Mitigation: `buildWithdrawTransaction` already recomputes and refuses a mismatch (fail closed); a rescan recomputes. No mainnet deposit can have a V9 lock before activation, so this only affects an old SDK still running past V9.
- [Risk] conceal-next-wallet quotes with lock height 999999999, which now yields 0 → Mitigation: tracked as the handoff after the tarball release; the next-wallet interest bridge config shows the break locally.

## Migration Plan

1. Land code, tests and `docs/PARITY.md` on `development`.
2. Release a tarball; next-wallet adopts it together with its prospective-lock-height change.
3. Rollback: pin the previous tarball. Only quotes for lock heights at or above V9 differ.
