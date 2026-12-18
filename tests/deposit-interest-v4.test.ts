// Copyright (c) 2026 Conceal Network, Conceal Devs
// SPDX-License-Identifier: MIT

import { describe, expect, it } from "vitest";
import * as constants from "../src/constants";
import {
  calculateDepositInterest,
  type OwnedDeposit,
  recomputeDepositInterest,
  scanDepositOutput,
} from "../src/deposits";

const CCX = 1_000_000;
const MONTH = 21_900;
const V9 = 2_250_000;
const END_OF_INTEREST = 7_883_456;
const MAX_TERM = 64_800 * 20;
const PRE_V9 = 500_000;
const DELTA_AMOUNT = 20_001 * CCX;

function interest(amount: number, term: number, lockHeight: number): number {
  return calculateDepositInterest({ amount, term, lockHeight });
}

function referenceV4(amount: number, months: number): number {
  const p = BigInt(amount);
  let rate = 29n;
  if (p >= 10_000n * 1_000_000n) rate = 39n;
  if (p >= 20_000n * 1_000_000n) rate = 49n;
  const m = BigInt(months);
  return Number((p * m * (rate + m - 1n)) / 12_000n);
}

function depositAt(blockHeight: number, amount: number, term: number): OwnedDeposit {
  return scanDepositOutput({
    amount,
    term,
    keys: ["cd".repeat(32) as `${string}`],
    publicKey: "cd".repeat(32) as `${string}`,
    txPublicKey: "ab".repeat(32) as `${string}`,
    outputIndex: 0,
    globalIndex: 0,
    blockHeight,
    txHash: "ef".repeat(32) as `${string}`,
  });
}

describe("V9 interest constants", () => {
  it("match conceal-core mainnet values", () => {
    expect(constants.UPGRADE_HEIGHT_V9).toBe(V9);
    expect(constants.DEPOSIT_HEIGHT_V5).toBe(END_OF_INTEREST);
    expect(constants.DEPOSIT_MAX_TERM_V1).toBe(MAX_TERM);
  });
});

describe("v4 interest from V9", () => {
  it("is inclusive at the V9 height", () => {
    expect(interest(DELTA_AMOUNT, 12 * MONTH, V9)).toBe(1_200_060_000);
  });

  it("keeps v3 on the last block before V9", () => {
    expect(interest(DELTA_AMOUNT, 12 * MONTH, V9 - 1)).toBe(1_200_059_904);
  });

  it("matches conceal-core tier edges", () => {
    expect(interest(1 * CCX, MONTH, V9)).toBe(2_416);
    expect(interest(9_999_999_999, 12 * MONTH, V9)).toBe(399_999_999);
    expect(interest(10_000 * CCX, 12 * MONTH, V9)).toBe(500_000_000);
    expect(interest(19_999_999_999, 12 * MONTH, V9)).toBe(999_999_999);
    expect(interest(20_000 * CCX, 12 * MONTH, V9)).toBe(1_200_000_000);
  });

  it("is exact at the money supply", () => {
    expect(interest(200_000_000 * CCX, 12 * MONTH, V9)).toBe(12_000_000_000_000);
  });

  it("matches the integer formula for every legal term and tier", () => {
    const amounts = [
      1 * CCX,
      9_999_999_999,
      10_000 * CCX,
      19_999_999_999,
      20_000 * CCX,
      DELTA_AMOUNT,
      123_456_789_012,
      200_000_000 * CCX,
    ];
    for (const lockHeight of [V9, END_OF_INTEREST - 1]) {
      for (let months = 1; months <= 12; months++) {
        for (const amount of amounts) {
          expect(interest(amount, months * MONTH, lockHeight)).toBe(referenceV4(amount, months));
        }
      }
    }
  });

  it("stays exact when the product exceeds 2^53", () => {
    const amount = 15_000_000_123_457;
    expect(amount * 12 * (49 + 11)).toBeGreaterThan(Number.MAX_SAFE_INTEGER);
    expect(interest(amount, 12 * MONTH, V9)).toBe(referenceV4(amount, 12));
  });

  it("leaves non-monthly and over-12-month terms on the pre-V9 paths", () => {
    for (const term of [13 * MONTH, 5_040, 64_800]) {
      expect(interest(DELTA_AMOUNT, term, V9)).toBe(interest(DELTA_AMOUNT, term, PRE_V9));
    }
  });
});

describe("end of interest", () => {
  it("pays v4 on the last block before the end height", () => {
    expect(interest(DELTA_AMOUNT, 12 * MONTH, END_OF_INTEREST - 1)).toBe(1_200_060_000);
  });

  it("pays nothing from the end height, for every term", () => {
    for (const term of [MONTH, 12 * MONTH, 5_040, 64_800, MAX_TERM]) {
      expect(interest(DELTA_AMOUNT, term, END_OF_INTEREST)).toBe(0);
      expect(interest(DELTA_AMOUNT, term, END_OF_INTEREST + 1)).toBe(0);
    }
  });
});

describe("term clamp", () => {
  it("prices an over-long monthly multiple as the maximum term", () => {
    const sixtyMonths = 60 * MONTH;
    expect(sixtyMonths).toBeGreaterThan(MAX_TERM);
    for (const lockHeight of [PRE_V9, V9]) {
      expect(interest(DELTA_AMOUNT, sixtyMonths, lockHeight)).toBe(
        interest(DELTA_AMOUNT, MAX_TERM, lockHeight),
      );
    }
  });

  it("prices an over-long investment term as the maximum term instead of throwing", () => {
    expect(interest(DELTA_AMOUNT, 64_800 * 21, PRE_V9)).toBe(
      interest(DELTA_AMOUNT, MAX_TERM, PRE_V9),
    );
  });
});

describe("block with missing interest (425799)", () => {
  it("keeps the shifted v3 result for a monthly term", () => {
    expect(interest(10_000 * CCX, MONTH, 425_799)).toBe(interest(10_000 * CCX, MONTH, PRE_V9));
  });

  it("clamps an over-long term before the shift", () => {
    expect(interest(DELTA_AMOUNT, 60 * MONTH, 425_799)).toBe(
      interest(DELTA_AMOUNT, MAX_TERM, PRE_V9),
    );
  });
});

describe("withdrawal interest uses the creation frame", () => {
  it("stores and recomputes v4 for a deposit created at V9", () => {
    const deposit = depositAt(V9, DELTA_AMOUNT, 12 * MONTH);
    expect(deposit.interest).toBe(1_200_060_000);
    expect(recomputeDepositInterest(deposit)).toBe(1_200_060_000);
  });

  it("stores and recomputes v3 for a deposit created before V9", () => {
    const deposit = depositAt(V9 - 1, DELTA_AMOUNT, 12 * MONTH);
    expect(deposit.interest).toBe(1_200_059_904);
    expect(recomputeDepositInterest(deposit)).toBe(1_200_059_904);
  });
});
