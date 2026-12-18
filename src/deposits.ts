// Copyright (c) 2026 Conceal Network, Conceal Devs
// SPDX-License-Identifier: MIT

import {
  BLOCK_WITH_MISSING_INTEREST,
  COIN_UNIT_PLACES,
  DEPOSIT_HEIGHT_V3,
  DEPOSIT_HEIGHT_V5,
  DEPOSIT_MAX_TERM,
  DEPOSIT_MAX_TERM_MONTH,
  DEPOSIT_MAX_TERM_V1,
  DEPOSIT_MAX_TOTAL_RATE,
  DEPOSIT_MIN_TERM,
  DEPOSIT_MIN_TERM_BLOCK,
  DEPOSIT_MIN_TOTAL_RATE_FACTOR,
  END_MULTIPLIER_BLOCK,
  M_COIN,
  MULTIPLIER_FACTOR,
  UPGRADE_HEIGHT_V9,
  WEEKLY_BASE_INTEREST,
  WEEKLY_INTEREST_INCREMENT,
} from "./constants/blockchain";
/**
 * Deposits / banking (CryptoNote type-`03`).
 *
 * A CCX "deposit" locks CCX for a `term` (in blocks) via a type-`03`
 * `txout_to_deposit_key` output; a "withdrawal" redeems an unlocked deposit
 * (principal + interest) by spending it through a type-`03` `input_to_deposit_key`
 * input. This module holds:
 *
 *  - {@link calculateDepositInterest} — float32 op-for-op mirror of Conceal daemon
 *    `Currency.cpp` (`calculateInterest` / V2 / V3) plus the V1 BigInt truncating
 *    divide. Interest determines real withdrawal amounts; the float op order and
 *    truncation are load-bearing — do not "simplify" the arithmetic.
 *  - {@link OwnedDeposit} — a detected, owned deposit recovered during scanning.
 *  - {@link scanDepositOutput} — recover an `OwnedDeposit` from an owned type-`03`
 *    output (mirrors `TransactionsExplorer.parse` deposit detection).
 *  - {@link findWithdrawnDepositIndexes} — withdrawal detection: wallet-core
 *    `Wallet.addWithdrawal` matches GLOBAL `outputIndex` + principal `amount`.
 *
 * The deposit/withdraw BUILD path (`buildDepositTransaction` / `buildWithdrawTransaction`)
 * lives in {@link ./transactions} so it can reuse the spend machinery and the lib-js
 * serializer; this module is the interest + scan + type half.
 */
import { derivePublicKey, generateKeyDerivation } from "./crypto";
import { INVESTMENT_M8 } from "./deposits/investment-m8";
import { parseDaemonNum } from "./tx-shape";
import type { Hex, WalletKeys } from "./types";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

// ---------------------------------------------------------------------------
// Interest (daemon Currency.cpp float32 / BigInt parity)
// ---------------------------------------------------------------------------

/** Inputs to {@link calculateDepositInterest}. All atomic units / blocks. */
export interface DepositInterestInput {
  /** Deposit amount in atomic units (principal). */
  amount: number;
  /** Deposit term in blocks. */
  term: number;
  /** Block height when the deposit was made. */
  lockHeight: number;
}

/**
 * Calculate the interest (atomic units) a deposit earns, given its principal `amount`
 * (atomic), `term` (blocks) and `lockHeight` (the block that creates the deposit; for a
 * quote, the earliest block that can include it). Mirror of Conceal daemon
 * `Currency::calculateInterest*`.
 *
 * Dispatch (same order as Currency.cpp):
 *  1. `term` is clamped to `DEPOSIT_MAX_TERM_V1`.
 *  2. `lockHeight === 425799` ⇒ `lockHeight += term` (BLOCK_WITH_MISSING_INTEREST).
 *  3. `lockHeight >= DEPOSIT_HEIGHT_V5` ⇒ 0 (end of interest).
 *  4. V4 (integer) if `lockHeight >= UPGRADE_HEIGHT_V9` and `term` is exactly 1..12 months.
 *  5. V3 (monthly) if `term % 21900 === 0 && lockHeight > 413400`.
 *  6. V2 (investment/weekly) if `term % 64800 === 0 || term % 5040 === 0`.
 *  7. V1 (legacy fallback) otherwise — BigInt truncating divide.
 *
 * This determines real withdrawal amounts; the float op order is load-bearing and must
 * not be altered. V3 / V2i / V2w use float32 (Math.fround) + Math.trunc; V4 and V1 use BigInt.
 * @ref docs/PARITY.md
 */
export function calculateDepositInterest(input: DepositInterestInput): number {
  const amount = input.amount;
  // Defense-in-depth, as in the daemon: conceal-core rejects longer terms at output
  // validation, so this clamp never changes a valid chain output.
  const term = Math.min(input.term, DEPOSIT_MAX_TERM_V1);
  let lockHeight = input.lockHeight;

  // Special case handling for block with missing interest
  if (lockHeight === BLOCK_WITH_MISSING_INTEREST) {
    lockHeight = lockHeight + term;
  }

  if (lockHeight >= DEPOSIT_HEIGHT_V5) {
    return 0;
  }

  if (lockHeight >= UPGRADE_HEIGHT_V9) {
    for (let months = 1; months <= DEPOSIT_MAX_TERM_MONTH; months++) {
      if (term === months * DEPOSIT_MIN_TERM_BLOCK) {
        return calculateInterestV4(amount, months);
      }
    }
  }

  // Check if this is a V3 deposit (monthly term)
  if (term % DEPOSIT_MIN_TERM_BLOCK === 0 && lockHeight > DEPOSIT_HEIGHT_V3) {
    return calculateInterestV3(amount, term);
  }

  // Check if this is a V2 deposit (investment or weekly)
  if (term % 64800 === 0 || term % DEPOSIT_MIN_TERM === 0) {
    return calculateInterestV2(amount, term);
  }

  // If we reach here, it's a V1 deposit (fallback, should not happen in current Conceal)
  const m_depositMaxTerm = DEPOSIT_MAX_TERM;

  const a = term * DEPOSIT_MAX_TOTAL_RATE - DEPOSIT_MIN_TOTAL_RATE_FACTOR;
  // conceal-core (Currency.cpp:268-289) uses 128-bit mul128/div128_32 and truncates the
  // division BEFORE the early-deposit multiplier. amount*a can exceed
  // Number.MAX_SAFE_INTEGER for large deposits, so use BigInt to keep the product and
  // the truncating divide bit-exact with the daemon.
  const product = BigInt(Math.trunc(amount)) * BigInt(a);
  const base = Number(product / BigInt(100 * m_depositMaxTerm));

  return lockHeight <= END_MULTIPLIER_BLOCK ? base * MULTIPLIER_FACTOR : base;
}

/**
 * V4 deposits (monthly terms locked from V9): `floor(amount * months * (rate + months - 1) / 12000)`,
 * `rate` in tenths of a percent (29 / 39 / 49 by tier). The product exceeds 2^53 for large
 * principals, so it is computed in BigInt with one final division, as Currency.cpp does in 128 bits.
 */
function calculateInterestV4(amount: number, months: number): number {
  const principal = BigInt(Math.trunc(amount));
  let rateTenths = 29n;
  if (principal >= 10_000n * BigInt(M_COIN)) rateTenths = 39n;
  if (principal >= 20_000n * BigInt(M_COIN)) rateTenths = 49n;
  const m = BigInt(months);
  const factor = m * (rateTenths + m - 1n);
  return Number((principal * factor) / 12_000n);
}

/**
 * V3 deposits (monthly terms).
 * Float32 op-for-op mirror of Currency.cpp `calculateInterestV3`:
 *   - amount4Humans: integer divide (uint64 ÷ uint64 in C++)
 *   - baseInterest: static_cast<float>(literal) → Math.fround
 *   - months: integer divide first, then cast to float32
 *   - ear, eir, interest: each intermediate result flushed to float32 via Math.fround
 *   - return: Math.trunc (C++ static_cast<uint64_t> truncates toward zero)
 */
function calculateInterestV3(amount: number, term: number): number {
  const m_coin = 10 ** COIN_UNIT_PLACES; // 1_000_000

  // C++: uint64_t amount4Humans = amount / m_coin  (integer division)
  const amount4Humans = Math.trunc(amount / m_coin);

  // C++: auto baseInterest = static_cast<float>(0.029); (sequential if, not else-if)
  let baseInterest = Math.fround(0.029);
  if (amount4Humans >= 10000 && amount4Humans < 20000) baseInterest = Math.fround(0.039);
  if (amount4Humans >= 20000) baseInterest = Math.fround(0.049);

  // C++: auto months = static_cast<float>(term / m_depositMinTermV3)  (int÷ then float32)
  let months = Math.fround(Math.trunc(term / DEPOSIT_MIN_TERM_BLOCK));
  if (months > 12) {
    months = 12;
  }

  // C++: float ear = baseInterest + (months - 1) * 0.001f
  const ear = Math.fround(baseInterest + Math.fround((months - 1) * Math.fround(0.001)));

  // C++: float eir = (ear / 12) * months
  const eir = Math.fround(Math.fround(ear / 12) * months);

  // C++: float interest = static_cast<float>(amount) * eir
  const interest = Math.fround(Math.fround(amount) * eir);

  // C++: return static_cast<uint64_t>(interest)  (truncation toward zero)
  return Math.trunc(interest);
}

/**
 * V2 deposits (investment or weekly terms).
 *
 * Investment branch: float32 op-for-op mirror of Currency.cpp `calculateInterestV2`:
 *   - amount4Humans: integer divide (Math.trunc)
 *   - qTier: float32 literal (static_cast<float>); first tier uses > not >= for 110000
 *   - m8: pre-computed float32 from INVESTMENT_M8 table (no Math.pow)
 *   - m5, m7, rate, interest: each flushed to float32 via Math.fround
 *   - return: Math.trunc (C++ static_cast<uint64_t> truncates toward zero)
 *
 * Weekly branch: unchanged float32 mirror of Currency.cpp weekly sub-branch.
 */
function calculateInterestV2(amount: number, term: number): number {
  // Investment term (64800 blocks - quarterly)
  if (term % 64800 === 0) {
    // C++: uint64_t amount4Humans = amount / 1000000ULL  (integer division)
    const amount4Humans = Math.trunc(amount / 1000000);

    // Quantity tier bonus — mirrors C++ `float qTier` with static_cast<float> literals.
    // First tier uses > (exclusive lower); last uses > (exclusive lower).
    let qTier = Math.fround(1.0);
    if (amount4Humans > 110000 && amount4Humans < 180000) qTier = Math.fround(1.01);
    if (amount4Humans >= 180000 && amount4Humans < 260000) qTier = Math.fround(1.02);
    if (amount4Humans >= 260000 && amount4Humans < 350000) qTier = Math.fround(1.03);
    if (amount4Humans >= 350000 && amount4Humans < 450000) qTier = Math.fround(1.04);
    if (amount4Humans >= 450000 && amount4Humans < 560000) qTier = Math.fround(1.05);
    if (amount4Humans >= 560000 && amount4Humans < 680000) qTier = Math.fround(1.06);
    if (amount4Humans >= 680000 && amount4Humans < 810000) qTier = Math.fround(1.07);
    if (amount4Humans >= 810000 && amount4Humans < 950000) qTier = Math.fround(1.08);
    if (amount4Humans >= 950000 && amount4Humans < 1100000) qTier = Math.fround(1.09);
    if (amount4Humans >= 1100000 && amount4Humans < 1260000) qTier = Math.fround(1.1);
    if (amount4Humans >= 1260000 && amount4Humans < 1430000) qTier = Math.fround(1.11);
    if (amount4Humans >= 1430000 && amount4Humans < 1610000) qTier = Math.fround(1.12);
    if (amount4Humans >= 1610000 && amount4Humans < 1800000) qTier = Math.fround(1.13);
    if (amount4Humans >= 1800000 && amount4Humans < 2000000) qTier = Math.fround(1.14);
    if (amount4Humans > 2000000) qTier = Math.fround(1.15);

    // Look up pre-computed float32 m8 from INVESTMENT_M8 table.
    // Bound is DEPOSIT_MAX_TERM_V1 = 64800 * 20 (CryptoNoteConfig.h), not DEPOSIT_MAX_TERM.
    // term === 0 hits this branch (0 % 64800 === 0) when lockHeight ≤ V3 height; C++ pow
    // yields m8=0 → interest 0. Return 0 so scanDepositOutput never aborts.
    // termQuarters > 20 is unreachable: calculateDepositInterest clamps term to
    // DEPOSIT_MAX_TERM_V1 first, as the daemon does. The throw guards table corruption.
    const termQuarters = Math.trunc(term / 64800);
    if (termQuarters === 0) return 0;
    if (termQuarters > 20) {
      throw new Error(`V2i: termQuarters ${termQuarters} out of range 1..20`);
    }

    const entry = INVESTMENT_M8.find((e) => e.quarter === termQuarters);
    if (!entry) {
      // Unreachable for 1..20 with a complete table; keep a hard fail for table corruption.
      throw new Error(`V2i: missing INVESTMENT_M8 entry for quarter ${termQuarters}`);
    }

    // Float32 op-for-op mirror of Currency.cpp investment branch:
    //   float m5 = termQuarters * 0.5f;
    //   float m7 = m8 * (1.0f + (m5 / 100.0f));
    //   float rate = m7 * qTier;
    //   float interest = static_cast<float>(amount) * (rate / 100.0f);
    //   return static_cast<uint64_t>(interest);
    const m8 = entry.m8; // already float32 (stored via Math.fround in the table)
    const m5 = Math.fround(termQuarters * Math.fround(0.5));
    const m7 = Math.fround(m8 * Math.fround(1.0 + Math.fround(m5 / Math.fround(100.0))));
    const rate = Math.fround(m7 * qTier);
    const interest = Math.fround(Math.fround(amount) * Math.fround(rate / Math.fround(100.0)));
    return Math.trunc(interest);
  }

  // Weekly deposits (5040 blocks)
  // Float32 op-for-op mirror of Currency.cpp calculateInterestV2 weekly branch:
  //   auto actualAmount = static_cast<float>(amount);
  //   float weeks = term / 5040;  // int÷ → then cast to float
  //   auto baseInterest = static_cast<float>(0.0696);
  //   auto interestPerWeek = static_cast<float>(0.0002);
  //   float interestRate = baseInterest + (weeks * interestPerWeek);
  //   float interest = actualAmount * ((weeks * interestRate) / 100);
  //   returnVal = static_cast<uint64_t>(interest);
  if (term % DEPOSIT_MIN_TERM === 0) {
    const actualAmount = Math.fround(amount);
    const weeks = Math.fround(Math.trunc(term / DEPOSIT_MIN_TERM));
    const baseInterest = Math.fround(WEEKLY_BASE_INTEREST);
    const interestPerWeek = Math.fround(WEEKLY_INTEREST_INCREMENT);
    const interestRate = Math.fround(baseInterest + Math.fround(weeks * interestPerWeek));
    const interest = Math.fround(
      actualAmount * Math.fround(Math.fround(weeks * interestRate) / 100),
    );

    return Math.trunc(interest);
  }

  return 0;
}

// ---------------------------------------------------------------------------
// Owned-deposit type + scanning
// ---------------------------------------------------------------------------

/**
 * A detected deposit output the wallet owns, recovered during scanning — a superset
 * of `OwnedOutput` carrying the deposit-specific fields (term, keys, deposit-tx
 * height) plus the derived `interest` and `unlockHeight`. Mirrors the legacy
 * `Deposit` (`Transaction.ts:347-472`).
 */
export interface OwnedDeposit {
  /** Principal, atomic units. */
  amount: number;
  /**
   * Per-amount chain index (`output_indexes[i]`). `0` is the first deposit of this amount.
   * @see docs/deposit-global-index.md
   */
  globalIndex: number;
  /** Index of the deposit output within its source tx's `vout` (the sig-derivation index). */
  outputIndex: number;
  /** The deposit tx's public key (`R`). */
  txPublicKey: Hex;
  /** The one-time deposit public key (`keys[0]`). */
  publicKey: Hex;
  /** The deposit output's `target.data.keys` (single-element for CCX). */
  keys: Hex[];
  /** Lock term, in blocks. */
  term: number;
  /** Block height the deposit tx was mined at. */
  blockHeight: number;
  /** Source transaction hash. */
  txHash: Hex;
  /** Earned interest, atomic units = {@link calculateDepositInterest}(amount, term, blockHeight). */
  interest: number;
  /** Off-chain unlock height = `blockHeight + term`. */
  unlockHeight: number;
}

/**
 * One on-chain type-`03` input (`input_to_deposit_key`) view sufficient for
 * withdrawal detection — the daemon's per-input JSON shape, narrowed.
 */
export interface RawDepositInput {
  /** Input type tag; only `"input_to_deposit_key"` is a deposit-spend. */
  type?: string;
  /** Deposit term, blocks. */
  term?: number;
  /** The spent deposit's GLOBAL output index (on-chain vin field name). */
  outputIndex?: number;
  /** Principal atomic amount on the type-03 vin. */
  amount?: number;
}

/**
 * Detect every owned type-`03` deposit output of a scanned transaction.
 *
 * Given the per-output derived keys already computed by the caller (the SCAN pass in
 * {@link ../transactions.scanTransactionOutputs}), this checks each type-`03` output's
 * `target.data.keys` for membership of the derived key and, when owned AND the output
 * carries a `term`, recovers an {@link OwnedDeposit} (mirroring
 * `TransactionsExplorer.parse` `:546-579`): `term`, `keys`, in-vout index, block height,
 * tx hash, plus `interest = calculateDepositInterest(amount, term, blockHeight)` and
 * `unlockHeight = blockHeight + term`.
 *
 * It does NOT redo the ECDH scan — that is the SCAN pass's job, which already produces
 * the derived per-output key. To keep the SDK's single scan entry point, deposit
 * recovery is exposed from `scanTransactionOutputs` via {@link scanDepositOutput}.
 */
export function scanDepositOutput(args: {
  amount: number;
  term: number;
  keys: Hex[];
  publicKey: Hex;
  txPublicKey: Hex;
  outputIndex: number;
  globalIndex: number;
  blockHeight: number;
  txHash: Hex;
}): OwnedDeposit {
  const { amount, term, keys, publicKey, txPublicKey, outputIndex, globalIndex } = args;
  const blockHeight = args.blockHeight;
  return {
    amount,
    globalIndex,
    outputIndex,
    txPublicKey,
    publicKey,
    keys,
    term,
    blockHeight,
    txHash: args.txHash,
    interest: calculateDepositInterest({ amount, term, lockHeight: blockHeight }),
    unlockHeight: blockHeight + term,
  };
}

/**
 * Sum every vout amount on a raw daemon transaction.
 */
export function sumVoutAmount(transaction: unknown): number {
  if (!isRecord(transaction)) return 0;
  const vout = transaction.vout;
  if (!Array.isArray(vout)) return 0;
  let total = 0;
  for (const out of vout) {
    if (!isRecord(out)) continue;
    const amount = parseDaemonNum(out.amount);
    if (amount !== undefined) total += amount;
  }
  return total;
}

/**
 * Withdraw txs carry principal on the type-03 vin and principal + interest on the
 * vout (`Cn.ts` only allows outputs > inputs for deposits/withdrawals).
 */
export function isWithdrawShape(transaction: unknown, inputs: readonly RawDepositInput[]): boolean {
  if (inputs.length === 0) return false;
  const inPrincipal = inputs.reduce((sum, vin) => sum + (vin.amount ?? 0), 0);
  if (inPrincipal <= 0) return false;
  return sumVoutAmount(transaction) > inPrincipal;
}

/** Stable deposit identity — wallet-core keys withdrawals on txHash + globalOutputIndex. */
export function depRef(deposit: Pick<OwnedDeposit, "txHash" | "globalIndex">): string {
  return `${deposit.txHash}:${deposit.globalIndex}`;
}

/**
 * One type-03 vin → the owned deposit with the same amount and per-amount index.
 * @see docs/deposit-global-index.md
 */
export function findWithdrawnDepRefs(
  inputs: readonly RawDepositInput[],
  ownedDeposits: readonly OwnedDeposit[],
  spentDepositRefs: readonly string[] = [],
): string[] {
  if (!Array.isArray(inputs) || inputs.length === 0 || ownedDeposits.length === 0) {
    return [];
  }
  const spent = new Set(spentDepositRefs);
  const withdrawn: string[] = [];
  for (const input of inputs) {
    if (input?.type !== "input_to_deposit_key") continue;
    if (typeof input.outputIndex !== "number" || typeof input.amount !== "number") continue;

    const found = ownedDeposits.find((deposit) => {
      const ref = depRef(deposit);
      if (spent.has(ref) || withdrawn.includes(ref)) return false;
      if (deposit.globalIndex !== input.outputIndex) return false;
      if (deposit.amount !== input.amount) return false;
      return true;
    });
    if (found) withdrawn.push(depRef(found));
  }
  return withdrawn;
}

/**
 * @deprecated Use {@link findWithdrawnDepRefs}. Returns global indexes only (lossy when
 * multiple deposits share an index).
 */
export function findWithdrawnDepositIndexes(
  inputs: readonly RawDepositInput[],
  ownedDeposits: readonly OwnedDeposit[],
  spentDepositRefs: readonly string[] = [],
): number[] {
  return findWithdrawnDepRefs(inputs, ownedDeposits, spentDepositRefs).map((ref) => {
    const deposit = ownedDeposits.find((d) => depRef(d) === ref);
    return deposit?.globalIndex ?? Number.parseInt(ref.split(":")[1] ?? "0", 10);
  });
}

/**
 * Validate that a deposit's stored `interest` matches a fresh computation from its
 * principal/term/height — a cheap integrity guard against tampered/persisted state
 * before it feeds a real withdrawal amount. Returns the recomputed interest.
 *
 * **Single-path invariant:** all three callers that derive or verify deposit interest
 * ultimately funnel through {@link calculateDepositInterest}:
 *  - {@link scanDepositOutput} sets `OwnedDeposit.interest` via `calculateDepositInterest` directly.
 *  - `recomputeDepositInterest` (this function) recomputes it via `calculateDepositInterest` directly.
 *  - `buildWithdrawTransaction` re-derives interest by calling `recomputeDepositInterest`,
 *    which in turn calls `calculateDepositInterest`.
 * There is exactly one arithmetic path for deposit interest; adding a new caller MUST go
 * through `recomputeDepositInterest` (or `calculateDepositInterest` directly) — never inline.
 */
export function recomputeDepositInterest(deposit: OwnedDeposit): number {
  return calculateDepositInterest({
    amount: deposit.amount,
    term: deposit.term,
    lockHeight: deposit.blockHeight,
  });
}

/**
 * Re-derive the one-time deposit key for an owned deposit (own-address change-path
 * derivation): `derive_public_key(generate_key_derivation(R, viewSec), outputIndex,
 * spendPub)`. Used to assert that {@link OwnedDeposit.publicKey} is genuinely
 * spendable by `keys` before building a withdrawal. Throws on malformed keys.
 */
export function deriveDepositOneTimeKey(deposit: OwnedDeposit, keys: WalletKeys): Hex {
  const derivation = generateKeyDerivation(deposit.txPublicKey, keys.view.sec);
  return derivePublicKey(derivation, deposit.outputIndex, keys.spend.pub) as Hex;
}
