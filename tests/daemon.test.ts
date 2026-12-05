import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createDaemonClient,
  DaemonRequestError,
  DEFAULT_TIMEOUT_MS,
  formatRelayReject,
  isDaemonRequestError,
  isDaemonTimeout,
  normalizeNodeUrl,
  relayAccepted,
} from "../src/daemon";
import { isDaemonTimeout as isDaemonTimeoutFromEntry } from "../src/index";

/** Build a `fetch`-compatible mock returning a JSON `Response`. */
function jsonFetch(payload: unknown, status = 200): typeof fetch {
  return vi.fn(
    async () =>
      new Response(JSON.stringify(payload), {
        status,
        headers: { "Content-Type": "application/json" },
      }),
  ) as unknown as typeof fetch;
}

const NODE = "https://node.conceal.network/";

/** `fetch` that never resolves on its own but rejects when its abort signal fires. */
function hangingFetch(): typeof fetch {
  return vi.fn(
    (_url: string, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
        });
      }),
  ) as unknown as typeof fetch;
}

/**
 * `fetch` that resolves headers immediately, then stalls the body until the
 * abort signal fires. The body rejects with a plain `Error` (not an
 * `AbortError`), so the client must key off the signal rather than the name.
 */
function stalledBodyFetch(): typeof fetch {
  return vi.fn((_url: string, init?: RequestInit) => {
    const response = {
      ok: true,
      status: 200,
      json: () =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(new Error("body stalled"));
          });
        }),
    };
    return Promise.resolve(response as Response);
  }) as unknown as typeof fetch;
}

/** `fetch` returning a 200 with a body that is not JSON. */
function invalidJsonFetch(): typeof fetch {
  return vi.fn(
    async () =>
      new Response("not-json", { status: 200, headers: { "Content-Type": "text/plain" } }),
  ) as unknown as typeof fetch;
}

describe("relayAccepted / formatRelayReject", () => {
  it("accepts OK and Not relayed, rejects everything else", () => {
    expect(relayAccepted("OK")).toBe(true);
    expect(relayAccepted("Not relayed")).toBe(true);
    expect(relayAccepted("Failed")).toBe(false);
    expect(relayAccepted("Too big")).toBe(false);
    expect(relayAccepted("BUSY")).toBe(false);
    expect(relayAccepted("Something new")).toBe(false);
  });

  it("formats rejects with the bare status when there is no reason", () => {
    expect(formatRelayReject({ status: "Failed" })).toBe("Failed");
    expect(formatRelayReject({ status: "Too big" })).toBe("Too big");
  });

  it("formats rejects as STATUS (reason) when the daemon supplies a reason", () => {
    expect(formatRelayReject({ status: "Failed", reason: "already spent" })).toBe(
      "Failed (already spent)",
    );
    // An empty reason is treated as absent.
    expect(formatRelayReject({ status: "Failed", reason: "" })).toBe("Failed");
  });
});

describe("normalizeNodeUrl", () => {
  it("appends a trailing slash when missing", () => {
    expect(normalizeNodeUrl("https://node.conceal.network")).toBe("https://node.conceal.network/");
  });

  it("leaves an already-normalized URL untouched", () => {
    expect(normalizeNodeUrl(NODE)).toBe(NODE);
  });

  it("trims surrounding whitespace", () => {
    expect(normalizeNodeUrl("  https://node.conceal.network/  ")).toBe(NODE);
  });

  it("throws on a public http URL without allowInsecure", () => {
    expect(() => normalizeNodeUrl("http://node.conceal.network/")).toThrow(/https/);
  });

  it("allows http for a public host when allowInsecure is set", () => {
    expect(normalizeNodeUrl("http://ccxapi.conceal.network:16000", { allowInsecure: true })).toBe(
      "http://ccxapi.conceal.network:16000/",
    );
  });

  it("allows http for loopback / private / CGNAT hosts without opt-in", () => {
    expect(normalizeNodeUrl("http://127.0.0.1:16000")).toBe("http://127.0.0.1:16000/");
    expect(normalizeNodeUrl("http://127.0.0.2:16000")).toBe("http://127.0.0.2:16000/"); // 127/8
    expect(normalizeNodeUrl("http://localhost:16800")).toBe("http://localhost:16800/");
    expect(normalizeNodeUrl("http://localhost.:16800")).toBe("http://localhost.:16800/"); // trailing dot
    expect(normalizeNodeUrl("http://192.168.1.50:16000")).toBe("http://192.168.1.50:16000/");
    expect(normalizeNodeUrl("http://10.0.0.5:16000")).toBe("http://10.0.0.5:16000/");
    expect(normalizeNodeUrl("http://100.100.90.103:16800")).toBe("http://100.100.90.103:16800/");
    expect(normalizeNodeUrl("http://[::1]:16000")).toBe("http://[::1]:16000/"); // IPv6 loopback
  });

  it("does NOT treat a public DNS name with a private-looking prefix as private", () => {
    // Regression: unanchored prefix regexes used to allow these over plaintext http.
    for (const url of [
      "http://10.evil.com",
      "http://10.0.0.5.evil.com",
      "http://192.168.1.attacker.com",
      "http://172.16.pwned.net",
      "http://100.64.foo.example",
      "http://999.0.0.1", // not a valid IPv4 (octet > 255) → not private
    ]) {
      // Rejected outright (not silently downgraded to plaintext http).
      expect(() => normalizeNodeUrl(url)).toThrow();
      // And explicitly NOT classified as a local/private host.
      expect(() => normalizeNodeUrl(url, { allowInsecure: false })).toThrow();
    }
  });

  it("throws on a non-http(s) scheme", () => {
    expect(() => normalizeNodeUrl("ftp://node.conceal.network/")).toThrow();
  });

  it("throws on an empty URL", () => {
    expect(() => normalizeNodeUrl("   ")).toThrow();
  });
});

describe("createDaemonClient", () => {
  it("normalizes the nodeUrl (trailing slash) and exposes it", () => {
    const client = createDaemonClient({
      nodeUrl: "https://node.conceal.network",
      fetch: jsonFetch({ status: "OK", height: 1 }),
    });
    expect(client.nodeUrl).toBe(NODE);
  });

  it("throws when constructed with a non-https URL", () => {
    expect(() =>
      createDaemonClient({ nodeUrl: "http://node.conceal.network/", fetch: jsonFetch({}) }),
    ).toThrow(/https/);
  });
});

describe("getHeight", () => {
  it("parses the height from an OK response", async () => {
    const fetchMock = jsonFetch({ status: "OK", height: "123456" });
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });

    await expect(client.getHeight()).resolves.toBe(123456);
    expect(fetchMock).toHaveBeenCalledWith(
      `${NODE}getheight`,
      expect.objectContaining({ method: "GET" }),
    );
  });

  it("rejects on a non-OK status", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch({ status: "BUSY" }) });
    await expect(client.getHeight()).rejects.toThrow(/non-OK/i);
  });

  it("rejects on an HTTP error response", async () => {
    const client = createDaemonClient({
      nodeUrl: NODE,
      fetch: jsonFetch({ status: "OK", height: 1 }, 500),
    });
    await expect(client.getHeight()).rejects.toThrow(/HTTP 500/);
  });

  it("rejects when the height is missing/invalid", async () => {
    const client = createDaemonClient({
      nodeUrl: NODE,
      fetch: jsonFetch({ status: "OK", height: "not-a-number" }),
    });
    await expect(client.getHeight()).rejects.toThrow(/invalid height/i);
  });

  it("rejects when the body is not valid JSON", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response("not-json", { status: 200, headers: { "Content-Type": "text/plain" } }),
    ) as unknown as typeof fetch;
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });
    await expect(client.getHeight()).rejects.toThrow(/not valid JSON/);
  });

  it("rejects when the response is not a JSON object", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response("[1,2,3]", { status: 200, headers: { "Content-Type": "application/json" } }),
    ) as unknown as typeof fetch;
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });
    await expect(client.getHeight()).rejects.toThrow(/not a JSON object/i);
  });
});

describe("getNodeFeeAddress", () => {
  it("returns the fee address from an OK response", async () => {
    const client = createDaemonClient({
      nodeUrl: NODE,
      fetch: jsonFetch({ status: "OK", fee_address: "ccx7feeaddress" }),
    });
    await expect(client.getNodeFeeAddress()).resolves.toBe("ccx7feeaddress");
  });

  it("returns an empty string when the node charges no fee", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch({ status: "OK" }) });
    await expect(client.getNodeFeeAddress()).resolves.toBe("");
  });
});

describe("sendRawTransaction", () => {
  it("posts to sendrawtransaction with the tx hex and do_not_relay=false", async () => {
    const fetchMock = jsonFetch({ status: "OK" });
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });

    await expect(client.sendRawTransaction("deadbeef")).resolves.toEqual({ status: "OK" });

    const calls = (fetchMock as unknown as ReturnType<typeof vi.fn>).mock.calls;
    expect(calls).toHaveLength(1);
    const [url, init] = calls[0] as [string, RequestInit];
    expect(url).toBe(`${NODE}sendrawtransaction`);
    expect(init.method).toBe("POST");
    expect(JSON.parse(init.body as string)).toEqual({
      tx_as_hex: "deadbeef",
      do_not_relay: false,
    });
  });

  it.each(["Failed", "Too big", "Not relayed"])(
    "resolves (does not throw) with the structured %s status",
    async (status) => {
      const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch({ status }) });
      await expect(client.sendRawTransaction("deadbeef")).resolves.toEqual({ status });
    },
  );

  it("passes a daemon reason through on the result without throwing", async () => {
    const client = createDaemonClient({
      nodeUrl: NODE,
      fetch: jsonFetch({ status: "Failed", reason: "double spend" }),
    });
    await expect(client.sendRawTransaction("deadbeef")).resolves.toEqual({
      status: "Failed",
      reason: "double spend",
    });
  });

  it("preserves an unknown status string", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch({ status: "Weird" }) });
    await expect(client.sendRawTransaction("deadbeef")).resolves.toEqual({ status: "Weird" });
  });

  it("rejects a malformed body without a status", async () => {
    for (const payload of [{}, { status: "" }, { status: 1 }]) {
      const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch(payload) });
      await expect(client.sendRawTransaction("deadbeef")).rejects.toThrow(/malformed/i);
    }
  });

  it("rejects on an HTTP error (e.g. 500 Core is busy)", async () => {
    const client = createDaemonClient({
      nodeUrl: NODE,
      fetch: jsonFetch({ status: "OK" }, 500),
    });
    await expect(client.sendRawTransaction("deadbeef")).rejects.toThrow(/HTTP 500/);
  });

  it("rejects on an empty tx hex without calling fetch", async () => {
    const fetchMock = jsonFetch({ status: "OK" });
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });
    await expect(client.sendRawTransaction("")).rejects.toThrow();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});

describe("getRandomOuts", () => {
  it("posts to getrandom_outs with amounts + outs_count and maps the response", async () => {
    const fetchMock = jsonFetch({
      status: "OK",
      outs: [
        {
          amount: 100,
          outs: [{ global_index: 7, public_key: "aa" }],
        },
      ],
    });
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });

    const result = await client.getRandomOuts([100], 3);
    expect(result).toEqual([{ amount: 100, outs: [{ globalIndex: 7, publicKey: "aa" }] }]);

    const calls = (fetchMock as unknown as ReturnType<typeof vi.fn>).mock.calls;
    const [url, init] = calls[0] as [string, RequestInit];
    expect(url).toBe(`${NODE}getrandom_outs`);
    expect(JSON.parse(init.body as string)).toEqual({ amounts: [100], outs_count: 3 });
  });

  it("rejects when the outs array is missing", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch({ status: "OK" }) });
    await expect(client.getRandomOuts([100], 3)).rejects.toThrow(/missing the outs array/i);
  });
});

describe("getWalletSyncData", () => {
  it("posts the height range verbatim (half-open [start, end)) and maps transactions", async () => {
    // The daemon's range is HALF-OPEN: `heights: [5000, 5001]` returns block 5000 only (5001 is
    // excluded). The client passes the bounds through unchanged; inclusive-range callers add +1.
    const fetchMock = jsonFetch({
      status: "OK",
      transactions: [
        {
          transaction: { version: 1 },
          timestamp: 1700000000,
          output_indexes: [10, 11],
          height: 5000,
          block_hash: "bbbb",
          hash: "cccc",
          fee: 1000,
        },
        // Empty slot — should be skipped, not fabricated.
        { transaction: null, height: 5001 },
      ],
    });
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });

    const result = await client.getWalletSyncData(5000, 5001);
    expect(result).toHaveLength(1);
    expect(result[0]).toEqual({
      transaction: { version: 1 },
      timestamp: 1700000000,
      outputIndexes: [10, 11],
      height: 5000,
      blockHash: "bbbb",
      hash: "cccc",
      fee: 1000,
    });

    const calls = (fetchMock as unknown as ReturnType<typeof vi.fn>).mock.calls;
    const [url, init] = calls[0] as [string, RequestInit];
    expect(url).toBe(`${NODE}get_raw_transactions_by_heights`);
    expect(JSON.parse(init.body as string)).toEqual({
      heights: [5000, 5001],
      include_miner_txs: true,
      range: true,
    });
  });

  it("posts the upper bound verbatim even past the tip (the daemon clamps it)", async () => {
    // The final sync batch passes `endBlock + 1`, which can be one past the chain tip. The client
    // must NOT clamp — it posts the bound as-is and relies on the daemon to return only existing
    // blocks (verified live: a past-tip upper bound returns up to the tip, no error).
    const fetchMock = jsonFetch({ status: "OK", transactions: [] });
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });

    await client.getWalletSyncData(5000, 5001 /* tip is 5000 → 5001 is one past it */);
    const calls = (fetchMock as unknown as ReturnType<typeof vi.fn>).mock.calls;
    const [, init] = calls[0] as [string, RequestInit];
    expect(JSON.parse(init.body as string).heights).toEqual([5000, 5001]);
  });

  it("normalizes a startBlock of 0 to 1 (genesis guard)", async () => {
    const fetchMock = jsonFetch({ status: "OK", transactions: [] });
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });

    await client.getWalletSyncData(0, 10);
    const calls = (fetchMock as unknown as ReturnType<typeof vi.fn>).mock.calls;
    const [, init] = calls[0] as [string, RequestInit];
    expect(JSON.parse(init.body as string).heights).toEqual([1, 10]);
  });

  it("rejects when endBlock < startBlock", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch({ status: "OK" }) });
    await expect(client.getWalletSyncData(10, 5)).rejects.toThrow(/endBlock/);
  });
});

describe("getTransactionsPool", () => {
  it("posts to getrawtransactionspool and maps pool transactions", async () => {
    const fetchMock = jsonFetch({
      status: "OK",
      transactions: [
        {
          transaction: { version: 1, extra: "01ab", vout: [{ amount: 5 }] },
          timestamp: 1782024198,
          output_indexes: [],
          height: 0,
          block_hash: "0".repeat(64),
          hash: "dddd",
          fee: 1000,
        },
        // Empty slot — skipped, not fabricated.
        { transaction: null },
      ],
    });
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });

    const result = await client.getTransactionsPool();
    expect(result).toHaveLength(1);
    expect(result[0]).toEqual({
      transaction: { version: 1, extra: "01ab", vout: [{ amount: 5 }] },
      timestamp: 1782024198,
      outputIndexes: [],
      height: 0,
      blockHash: "0".repeat(64),
      hash: "dddd",
      fee: 1000,
    });

    const calls = (fetchMock as unknown as ReturnType<typeof vi.fn>).mock.calls;
    const [url, init] = calls[0] as [string, RequestInit];
    expect(url).toBe(`${NODE}getrawtransactionspool`);
    expect((init.method ?? "GET").toUpperCase()).toBe("POST");
  });

  it("rejects on a non-OK status", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch({ status: "BUSY" }) });
    await expect(client.getTransactionsPool()).rejects.toThrow();
  });

  it("rejects when the transactions array is missing", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch({ status: "OK" }) });
    await expect(client.getTransactionsPool()).rejects.toThrow(/transactions array/);
  });

  it("rejects a malformed (non-object) transaction entry", async () => {
    const client = createDaemonClient({
      nodeUrl: NODE,
      fetch: jsonFetch({ status: "OK", transactions: ["nope"] }),
    });
    await expect(client.getTransactionsPool()).rejects.toThrow(/malformed/);
  });
});

describe("DaemonRequestError", () => {
  /** Resolve to the rejection value so the error object itself can be inspected. */
  function failure(promise: Promise<unknown>): Promise<unknown> {
    return promise.catch((error: unknown) => error);
  }

  it("is an Error carrying a stable name and code", () => {
    const error = new DaemonRequestError("timeout", "boom", { path: "getheight", timeoutMs: 5 });
    expect(error).toBeInstanceOf(Error);
    expect(error.name).toBe("DaemonRequestError");
    expect(error.message).toBe("boom");
    expect(error.code).toBe("timeout");
    expect(error.path).toBe("getheight");
    expect(error.timeoutMs).toBe(5);
    expect(error.status).toBeUndefined();
    expect(error.cause).toBeUndefined();
  });

  it("carries the HTTP status only for http failures", () => {
    const error = new DaemonRequestError("http", "boom", { path: "getheight", status: 503 });
    expect(error.status).toBe(503);
    expect(error.timeoutMs).toBeUndefined();
  });

  it("preserves the underlying cause", () => {
    const cause = new TypeError("fetch failed");
    const error = new DaemonRequestError("network", "boom", { path: "getheight", cause });
    expect(error.cause).toBe(cause);
  });

  it("isDaemonRequestError accepts the class and a matching error from another SDK copy", () => {
    const own = new DaemonRequestError("network", "boom", { path: "getheight" });
    expect(isDaemonRequestError(own)).toBe(true);

    // A separately bundled copy of the SDK fails `instanceof`; the guard must
    // still recognize it by name + code.
    const foreign = Object.assign(new Error("boom"), {
      name: "DaemonRequestError",
      code: "timeout",
      path: "getheight",
    });
    expect(foreign).not.toBeInstanceOf(DaemonRequestError);
    expect(isDaemonRequestError(foreign)).toBe(true);
    expect(isDaemonTimeout(foreign)).toBe(true);
  });

  it("isDaemonRequestError rejects unrelated values", () => {
    expect(isDaemonRequestError(new Error("timed out"))).toBe(false);
    expect(isDaemonRequestError(new TypeError("fetch failed"))).toBe(false);
    expect(isDaemonRequestError(null)).toBe(false);
    expect(isDaemonRequestError("DaemonRequestError")).toBe(false);
    expect(isDaemonRequestError({ name: "DaemonRequestError", code: "timeout" })).toBe(false);
    // Right name but a code this SDK does not define: not part of the contract.
    expect(
      isDaemonRequestError(Object.assign(new Error("x"), { name: "DaemonRequestError" })),
    ).toBe(false);
    expect(
      isDaemonRequestError(
        Object.assign(new Error("x"), { name: "DaemonRequestError", code: "telemetry" }),
      ),
    ).toBe(false);
  });

  it("isDaemonTimeout is true only for the timeout class", () => {
    for (const code of ["network", "http", "decode"] as const) {
      expect(isDaemonTimeout(new DaemonRequestError(code, "boom", { path: "getheight" }))).toBe(
        false,
      );
    }
    expect(isDaemonTimeout(new DaemonRequestError("timeout", "boom", { path: "getheight" }))).toBe(
      true,
    );
    // The prose-only signal a plain Error carries is NOT a typed timeout.
    expect(isDaemonTimeout(new Error('Daemon request to "x" timed out after 1ms.'))).toBe(false);
    expect(isDaemonTimeout(undefined)).toBe(false);
  });

  it("is exported from the package entry alongside isDaemonRequestError", () => {
    expect(isDaemonTimeoutFromEntry).toBe(isDaemonTimeout);
  });

  it("classifies a network failure as network and keeps the cause", async () => {
    const cause = new TypeError("fetch failed");
    const fetchMock = vi.fn(() => Promise.reject(cause)) as unknown as typeof fetch;
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });

    const error = await failure(client.sendRawTransaction("deadbeef"));
    expect(error).toBeInstanceOf(DaemonRequestError);
    expect(isDaemonRequestError(error)).toBe(true);
    expect(isDaemonTimeout(error)).toBe(false);
    expect(error).toMatchObject({ code: "network", path: "sendrawtransaction", cause });
  });

  it("classifies a non-Error fetch rejection as network", async () => {
    const fetchMock = vi.fn(() => Promise.reject("offline")) as unknown as typeof fetch;
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });

    await expect(client.getHeight()).rejects.toMatchObject({
      name: "DaemonRequestError",
      code: "network",
      path: "getheight",
      cause: "offline",
    });
  });

  it("classifies an HTTP error response as http with the status", async () => {
    // A busy/unsynced core answers HTTP 500 `Core is busy` before the handler runs.
    const client = createDaemonClient({
      nodeUrl: NODE,
      fetch: jsonFetch({ status: "Core is busy" }, 500),
    });

    const error = await failure(client.sendRawTransaction("deadbeef"));
    expect(error).toBeInstanceOf(DaemonRequestError);
    expect(isDaemonTimeout(error)).toBe(false);
    expect(error).toMatchObject({
      name: "DaemonRequestError",
      code: "http",
      path: "sendrawtransaction",
      status: 500,
    });
  });

  it("classifies an undecodable body as decode", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: invalidJsonFetch() });

    const error = await failure(client.getHeight());
    expect(error).toBeInstanceOf(DaemonRequestError);
    expect(isDaemonTimeout(error)).toBe(false);
    expect(error).toMatchObject({ name: "DaemonRequestError", code: "decode", path: "getheight" });
  });

  it("classifies a non-object JSON body as decode", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response("[1,2,3]", { status: 200, headers: { "Content-Type": "application/json" } }),
    ) as unknown as typeof fetch;
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });

    await expect(client.getHeight()).rejects.toMatchObject({
      code: "decode",
      path: "getheight",
    });
  });

  it("leaves post-parse validation failures as plain Errors (the daemon answered)", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch({ status: "BUSY" }) });
    const error = await failure(client.getHeight());
    expect(error).toBeInstanceOf(Error);
    expect(isDaemonRequestError(error)).toBe(false);
  });

  it("keeps every failure message byte-identical for prose-matching hosts", async () => {
    // Hosts on an older SDK decide park-vs-retry on `message.includes("timed out")`,
    // so these strings are a compatibility contract until they migrate to the guard.
    const fetchRejection = (reason: unknown): typeof fetch =>
      vi.fn(() => Promise.reject(reason)) as unknown as typeof fetch;

    expect(
      await failure(clientWith(fetchRejection(new TypeError("fetch failed"))).getHeight()),
    ).toMatchObject({ message: 'Daemon request to "getheight" failed: fetch failed' });
    expect(await failure(clientWith(fetchRejection("offline")).getHeight())).toMatchObject({
      message: 'Daemon request to "getheight" failed: offline',
    });
    expect(await failure(clientWith(jsonFetch({}, 500)).getHeight())).toMatchObject({
      message: 'Daemon request to "getheight" returned HTTP 500.',
    });
    expect(await failure(clientWith(invalidJsonFetch()).getHeight())).toMatchObject({
      message: 'Daemon response for "getheight" was not valid JSON.',
    });
    expect(await failure(clientWith(jsonFetch([1, 2, 3])).getHeight())).toMatchObject({
      message: 'Daemon response for "getheight" was not a JSON object.',
    });
  });
});

function clientWith(fetchImpl: typeof fetch): ReturnType<typeof createDaemonClient> {
  return createDaemonClient({ nodeUrl: NODE, fetch: fetchImpl });
}

describe("timeouts", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("rejects with a typed timeout error when the request exceeds timeoutMs", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: hangingFetch(), timeoutMs: 50 });

    const settled = client.getHeight().catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(60);
    const error = await settled;

    expect(error).toBeInstanceOf(DaemonRequestError);
    expect(isDaemonTimeout(error)).toBe(true);
    expect(error).toMatchObject({
      name: "DaemonRequestError",
      code: "timeout",
      path: "getheight",
      timeoutMs: 50,
      // Byte-identical to the pre-typed message (see "keeps every failure message").
      message: 'Daemon request to "getheight" timed out after 50ms.',
    });
    expect(error).not.toHaveProperty("status");
  });

  it("rejects with the same typed timeout error when the response body stalls past timeoutMs", async () => {
    // Headers arrive immediately. The body honors abort but rejects with a
    // plain Error, so the client must key off the signal rather than AbortError.
    const client = createDaemonClient({ nodeUrl: NODE, fetch: stalledBodyFetch(), timeoutMs: 50 });

    const settled = client.getHeight().catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(60);
    const error = await settled;

    expect(isDaemonTimeout(error)).toBe(true);
    expect(error).toMatchObject({
      code: "timeout",
      path: "getheight",
      timeoutMs: 50,
      message: 'Daemon request to "getheight" timed out after 50ms.',
    });
  });

  it("does not report a timeout when fetch fails before the deadline", async () => {
    const fetchMock = vi.fn(() =>
      Promise.reject(new TypeError("fetch failed")),
    ) as unknown as typeof fetch;
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock, timeoutMs: 50 });

    const error = await client.getHeight().catch((e: unknown) => e);
    expect(isDaemonTimeout(error)).toBe(false);
    expect(error).toMatchObject({ code: "network" });
    expect(vi.getTimerCount()).toBe(0); // the abort timer is always cleared
  });

  it("falls back to the default timeout when none is provided", () => {
    expect(DEFAULT_TIMEOUT_MS).toBe(10_000);
  });
});

describe("getInfo", () => {
  it("maps the getinfo telemetry fields", async () => {
    const fetchMock = jsonFetch({
      status: "OK",
      height: 2097670,
      difficulty: 123456789,
      transactions_pool_size: 7,
      incoming_connections_count: 4,
      outgoing_connections_count: 8,
      white_peerlist_size: 250,
      grey_peerlist_size: 1500,
      alt_blocks_count: 113,
      start_time: 1700000000,
      version: "6.7.4",
    });
    const client = createDaemonClient({ nodeUrl: NODE, fetch: fetchMock });
    const info = await client.getInfo();
    expect(info).toEqual({
      height: 2097670,
      difficulty: 123456789,
      txPoolSize: 7,
      incomingConnections: 4,
      outgoingConnections: 8,
      whitePeerlistSize: 250,
      greyPeerlistSize: 1500,
      altBlocksCount: 113,
      startTime: 1700000000,
      version: "6.7.4",
      status: "OK",
    });
  });

  it("defaults missing numeric fields to 0", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch({ status: "OK" }) });
    const info = await client.getInfo();
    expect(info).toEqual({
      height: 0,
      difficulty: 0,
      txPoolSize: 0,
      incomingConnections: 0,
      outgoingConnections: 0,
      whitePeerlistSize: 0,
      greyPeerlistSize: 0,
      altBlocksCount: 0,
      startTime: 0,
      version: "",
      status: "OK",
    });
  });

  it("throws on a non-OK getinfo status", async () => {
    const client = createDaemonClient({ nodeUrl: NODE, fetch: jsonFetch({ status: "BUSY" }) });
    await expect(client.getInfo()).rejects.toThrow(/getinfo/i);
  });
});
