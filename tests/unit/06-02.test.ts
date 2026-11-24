import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { CatalogSnapshot } from "../../packages/core/src/artifacts.js";
import {
	CACHE_LIMITS,
	CacheError,
	type CacheHit,
	type CacheKeyProvider,
	type CacheLookup,
	type CacheRequest,
	CatalogCache,
	computeAuthFingerprint,
	evaluateFreshness,
	MapCacheBacking,
} from "../../packages/core/src/cache.js";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import type {
	Clock,
	JsonValue,
	Revision,
} from "../../packages/core/src/contracts.js";
import { hmacSha256 } from "../../packages/core/src/crypto.js";
import {
	aggregateCatalog,
	type CacheObservation,
	CatalogError,
} from "../../packages/core/src/manifest.js";

const T0 = Date.UTC(2026, 6, 28, 0, 0, 0);
const KEY_A = Uint8Array.from({ length: 32 }, (_, index) => index + 1);
const KEY_B = Uint8Array.from({ length: 32 }, (_, index) => 200 - index);
const BEARER_A = "bearer-AAAA-secret-token-1234567890";
const BEARER_B = "bearer-BBBB-secret-token-0987654321";
const HEX64 = /^[0-9a-f]{64}$/;
const MIB = 1024 * 1024;

class TestClock implements Clock {
	wallMs = T0;
	monoMs = 5_000;
	invalidUtc: string | null = null;

	nowUtc(): string {
		return this.invalidUtc ?? new Date(this.wallMs).toISOString();
	}

	monotonicMs(): number {
		return this.monoMs;
	}

	advance(ms: number): void {
		this.wallMs += ms;
		this.monoMs += ms;
	}
}

function keysOf(key: Uint8Array): CacheKeyProvider {
	return { hmacKey: () => key };
}

function newCache(key: Uint8Array = KEY_A) {
	const clock = new TestClock();
	const backing = new MapCacheBacking();
	const cache = new CatalogCache({ clock, keys: keysOf(key), backing });
	return { clock, backing, cache };
}

interface ReqOptions {
	serverId?: string;
	revision?: Revision;
	method?: string;
	params?: { [key: string]: JsonValue };
	cursor?: string | null;
	principalId?: string;
	credential?: string | null;
	mrtrRetry?: boolean;
}

function req(o: ReqOptions = {}): CacheRequest {
	return {
		serverId: o.serverId ?? "srv-a",
		revision: o.revision ?? "2026-07-28",
		method: o.method ?? "tools/list",
		params: o.params ?? {},
		cursor: o.cursor ?? null,
		binding: {
			principalId: o.principalId ?? "alice",
			credential: o.credential === undefined ? BEARER_A : o.credential,
		},
		...(o.mrtrRetry === true ? { mrtrRetry: true } : {}),
	};
}

interface CatalogOptions {
	/** `null` omits the hint from the server response. */
	ttl?: number | null;
	scope?: "public" | "private" | null;
	receivedAtUtc?: string;
	resultType?: string;
}

async function fetchCatalog(
	cache: CatalogCache,
	clock: Clock,
	request: CacheRequest,
	o: CatalogOptions = {},
) {
	const fingerprint = await cache.fingerprint(
		request.serverId,
		request.binding,
	);
	const ttl = o.ttl === undefined ? 60_000 : o.ttl;
	const scope = o.scope === undefined ? "private" : o.scope;
	const result: { [key: string]: JsonValue } = {
		resultType: o.resultType ?? "complete",
		tools: [
			{
				name: "read_file",
				description: "Read a file",
				inputSchema: { type: "object" },
			},
		],
		...(ttl === null ? {} : { ttlMs: ttl }),
		...(scope === null ? {} : { cacheScope: scope }),
	};
	return aggregateCatalog({
		serverId: request.serverId,
		protocolVersion: request.revision,
		receivedAtUtc: o.receivedAtUtc ?? clock.nowUtc(),
		pages: [
			{
				requestCursor: null,
				authFingerprint: fingerprint,
				response: { jsonrpc: "2.0", id: 1, result },
			},
		],
	});
}

function manualCatalog(
	snapshot: CatalogSnapshot,
	flags: CacheObservation["flags"] = [],
) {
	return {
		snapshot,
		cacheObservation: {
			trust: "UNTRUSTED_OBSERVATION",
			ttlMs: snapshot.ttlMs,
			cacheScope: snapshot.cacheScope,
			flags,
		} satisfies CacheObservation,
		manifestDigest: "c".repeat(64),
		effectiveSchemaDigest: "d".repeat(64),
	};
}

function pageOf(
	cacheScope: "public" | "private" | null,
	extra: { [key: string]: JsonValue } = {},
): JsonValue {
	return {
		jsonrpc: "2.0",
		id: 1,
		result: {
			resultType: "complete",
			tools: [],
			ttlMs: 60_000,
			...(cacheScope === null ? {} : { cacheScope }),
			...extra,
		},
	};
}

function manualSnapshot(
	clock: Clock,
	fingerprint: string,
	rawPages: JsonValue[],
	o: { cacheScope?: "public" | "private"; serverId?: string } = {},
): CatalogSnapshot {
	return {
		schemaVersion: 1,
		serverId: o.serverId ?? "srv-a",
		protocolVersion: "2026-07-28",
		rawPages,
		effectiveTools: [],
		receivedAtUtc: clock.nowUtc(),
		ttlMs: 60_000,
		cacheScope: o.cacheScope ?? "private",
		catalogVersion: 1,
		authFingerprint: fingerprint,
	};
}

function bulkSnapshot(
	clock: Clock,
	fingerprint: string,
	padBytes: number,
): CatalogSnapshot {
	return manualSnapshot(clock, fingerprint, [
		pageOf("private", { pad: "x".repeat(padBytes) }),
	]);
}

function hitOf(result: CacheLookup): CacheHit {
	if (!result.hit) {
		throw new Error(`expected a cache hit, got ${result.reason}`);
	}
	return result;
}

function missReason(result: CacheLookup): string {
	return result.hit ? "HIT" : result.reason;
}

async function codeOf(work: Promise<unknown>): Promise<string> {
	try {
		await work;
	} catch (error) {
		if (error instanceof CacheError || error instanceof CatalogError) {
			return error.code;
		}
		throw error;
	}
	return "NO_ERROR";
}

async function failureOf(work: Promise<unknown>): Promise<Error> {
	try {
		await work;
	} catch (error) {
		if (error instanceof Error) {
			return error;
		}
		throw error;
	}
	throw new Error("expected the operation to reject");
}

function hex(bytes: Uint8Array): string {
	return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
		"",
	);
}

describe("06-02 authorization fingerprint and key", () => {
	it("derives the fingerprint as a keyed HMAC over the credential binding", async () => {
		const { cache } = newCache();
		const binding = { principalId: "alice", credential: BEARER_A };
		const fingerprint = await cache.fingerprint("srv-a", binding);

		expect(fingerprint).toMatch(HEX64);
		const expected = hex(
			await hmacSha256(
				KEY_A,
				canonicalBytes({
					domain: "aegis-cache-auth-v1",
					serverId: "srv-a",
					principalId: "alice",
					credential: BEARER_A,
				}),
			),
		);
		expect(fingerprint).toBe(expected);
		// Not an unkeyed digest of the bearer, and never the bearer itself.
		expect(fingerprint).not.toBe(
			await sha256(new TextEncoder().encode(BEARER_A)),
		);
		expect(fingerprint).not.toContain(BEARER_A);

		const rotated = await computeAuthFingerprint(
			keysOf(KEY_B),
			"srv-a",
			binding,
		);
		expect(rotated).toMatch(HEX64);
		expect(rotated).not.toBe(fingerprint);
		expect(await cache.fingerprint("srv-b", binding)).not.toBe(fingerprint);
		expect(
			await cache.fingerprint("srv-a", {
				principalId: "alice",
				credential: null,
			}),
		).not.toBe(fingerprint);
	});

	it("builds a JCS key with server, revision, method, params, cursor and fingerprint", async () => {
		const { cache } = newCache();
		const request = req({
			params: { b: 2, a: { z: 1, y: [3, 2, 1] } },
			cursor: "page-2",
		});
		const key = await cache.keyFor(request);
		const parsed: unknown = JSON.parse(key);
		const fingerprint = await cache.fingerprint("srv-a", request.binding);

		expect(parsed).toEqual({
			v: 1,
			serverId: "srv-a",
			revision: "2026-07-28",
			method: "tools/list",
			params: { a: { y: [3, 2, 1], z: 1 }, b: 2 },
			cursor: "page-2",
			principalId: "alice",
			authFingerprint: fingerprint,
		});
		// RFC 8785: members sorted, no insignificant whitespace.
		expect(key.startsWith('{"authFingerprint":')).toBe(true);
		expect(key).not.toContain(" ");
		expect(key).not.toContain(BEARER_A);
	});

	it("treats key order and transport trace metadata as non-semantic", async () => {
		const { cache } = newCache();
		const base = await cache.keyFor(
			req({ params: { a: 1, b: { c: 2, d: 3 }, _meta: { x: true } } }),
		);
		const reordered = await cache.keyFor(
			req({
				params: {
					_meta: { x: true, traceparent: "00-aaaa-bbbb-01", progressToken: 9 },
					b: { d: 3, c: 2 },
					a: 1,
				},
			}),
		);
		expect(reordered).toBe(base);

		const different = [
			req({ params: { a: 2, b: { c: 2, d: 3 }, _meta: { x: true } } }),
			req({ params: { a: 1, b: { c: 2, d: 3 }, _meta: { x: false } } }),
			req({
				params: { a: 1, b: { c: 2, d: 3 }, _meta: { x: true } },
				cursor: "n",
			}),
			req({
				params: { a: 1, b: { c: 2, d: 3 }, _meta: { x: true } },
				serverId: "srv-b",
			}),
			req({
				params: { a: 1, b: { c: 2, d: 3 }, _meta: { x: true } },
				revision: "2025-11-25",
			}),
			req({
				params: { a: 1, b: { c: 2, d: 3 }, _meta: { x: true } },
				method: "prompts/list",
			}),
			req({
				params: { a: 1, b: { c: 2, d: 3 }, _meta: { x: true } },
				principalId: "bob",
			}),
			req({
				params: { a: 1, b: { c: 2, d: 3 }, _meta: { x: true } },
				credential: BEARER_B,
			}),
		];
		const keys = new Set([base]);
		for (const request of different) {
			keys.add(await cache.keyFor(request));
		}
		expect(keys.size).toBe(different.length + 1);
	});

	it("rejects malformed requests and oversized keys without echoing credentials", async () => {
		const { cache } = newCache();
		expect(await codeOf(cache.keyFor(req({ serverId: "" })))).toBe(
			"INVALID_REQUEST",
		);
		expect(await codeOf(cache.keyFor(req({ principalId: "" })))).toBe(
			"INVALID_REQUEST",
		);
		expect(await codeOf(cache.keyFor(req({ credential: "" })))).toBe(
			"INVALID_REQUEST",
		);
		expect(await codeOf(cache.keyFor(req({ cursor: "" })))).toBe(
			"INVALID_REQUEST",
		);
		expect(
			await codeOf(cache.keyFor(req({ params: { cursor: "smuggled" } }))),
		).toBe("INVALID_REQUEST");
		expect(await codeOf(cache.keyFor(req({ params: { n: Number.NaN } })))).toBe(
			"INVALID_REQUEST",
		);
		expect(
			await codeOf(
				cache.keyFor(
					req({
						params: { blob: "x".repeat(CACHE_LIMITS.maxSemanticKeyBytes) },
					}),
				),
			),
		).toBe("KEY_TOO_LARGE");
		const failure = await failureOf(
			cache.keyFor(req({ serverId: "", credential: BEARER_A })),
		);
		expect(failure.message).not.toContain(BEARER_A);
	});
});

describe("06-02 partitioning", () => {
	it("never shares a public catalog between two principals", async () => {
		const { cache, clock } = newCache();
		const alice = req({ principalId: "alice" });
		const bob = req({ principalId: "bob" });
		const catalog = await fetchCatalog(cache, clock, alice, {
			scope: "public",
		});
		expect(catalog.snapshot.cacheScope).toBe("public");
		await cache.put(alice, catalog, cache.beginFetch("srv-a"));

		expect(hitOf(await cache.lookup(alice)).snapshot.cacheScope).toBe("public");
		expect(missReason(await cache.lookup(bob))).toBe("MISS");
		// Same bearer text under another principal is a different binding.
		const bobSameToken = req({ principalId: "bob", credential: BEARER_A });
		expect(missReason(await cache.lookup(bobSameToken))).toBe("MISS");
	});

	it("never shares a private catalog between two credentials", async () => {
		const { cache, clock } = newCache();
		const first = req({ credential: BEARER_A });
		const second = req({ credential: BEARER_B });
		await cache.put(
			first,
			await fetchCatalog(cache, clock, first, { scope: "private" }),
			cache.beginFetch("srv-a"),
		);

		expect(hitOf(await cache.lookup(first)).snapshot.cacheScope).toBe(
			"private",
		);
		expect(missReason(await cache.lookup(second))).toBe("MISS");
		expect(missReason(await cache.lookup(req({ credential: null })))).toBe(
			"MISS",
		);
	});

	it("misses after the cache HMAC key is rotated", async () => {
		const clock = new TestClock();
		const backing = new MapCacheBacking();
		let key = KEY_A;
		const cache = new CatalogCache({
			clock,
			keys: { hmacKey: async () => key },
			backing,
		});
		const request = req();
		await cache.put(
			request,
			await fetchCatalog(cache, clock, request),
			cache.beginFetch("srv-a"),
		);
		expect(hitOf(await cache.lookup(request)).snapshot.serverId).toBe("srv-a");
		key = KEY_B;
		expect(missReason(await cache.lookup(request))).toBe("MISS");
	});

	it("drops an entry whose recorded partition does not match the requester", async () => {
		const { cache, clock, backing } = newCache();
		const alice = req({ principalId: "alice" });
		const bob = req({ principalId: "bob" });
		await cache.put(
			alice,
			await fetchCatalog(cache, clock, alice),
			cache.beginFetch("srv-a"),
		);
		const aliceKey = await cache.keyFor(alice);
		const bobKey = await cache.keyFor(bob);
		const entry = backing.get(aliceKey);
		if (entry === undefined) {
			throw new Error("alice entry missing");
		}
		// Replay alice's entry under bob's key, as a corrupted backing would.
		backing.set(bobKey, entry);
		expect(missReason(await cache.lookup(bob))).toBe("PARTITION_MISMATCH");
		expect(backing.get(bobKey)).toBeUndefined();
		expect(hitOf(await cache.lookup(alice)).snapshot.serverId).toBe("srv-a");
	});

	it("rejects a snapshot fetched under a different credential binding", async () => {
		const { cache, clock, backing } = newCache();
		const alice = req({ credential: BEARER_A });
		const other = req({ credential: BEARER_B });
		const foreign = await fetchCatalog(cache, clock, other);
		const failure = await failureOf(
			cache.put(alice, foreign, cache.beginFetch("srv-a")),
		);
		expect(failure).toBeInstanceOf(CatalogError);
		expect((failure as CatalogError).code).toBe("AUTH_SCOPE_CHANGED");
		expect(failure.message).not.toContain(BEARER_A);
		expect(failure.message).not.toContain(BEARER_B);
		expect(backing.size).toBe(0);
	});

	it("rejects cache scope drift across paginated raw pages", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		const fingerprint = await cache.fingerprint("srv-a", request.binding);
		const ticket = cache.beginFetch("srv-a");

		const drift = manualSnapshot(
			clock,
			fingerprint,
			[pageOf("public"), pageOf("private")],
			{ cacheScope: "public" },
		);
		expect(await codeOf(cache.put(request, manualCatalog(drift), ticket))).toBe(
			"CACHE_SCOPE_CHANGED",
		);
		// An absent hint resolves to private, so it cannot ride along with public.
		const absent = manualSnapshot(
			clock,
			fingerprint,
			[pageOf("public"), pageOf(null)],
			{ cacheScope: "public" },
		);
		expect(
			await codeOf(cache.put(request, manualCatalog(absent), ticket)),
		).toBe("CACHE_SCOPE_CHANGED");
		// Declared scope must match what the pages say.
		const lying = manualSnapshot(clock, fingerprint, [pageOf("private")], {
			cacheScope: "public",
		});
		expect(await codeOf(cache.put(request, manualCatalog(lying), ticket))).toBe(
			"CACHE_SCOPE_CHANGED",
		);
		const consistent = manualSnapshot(
			clock,
			fingerprint,
			[pageOf("public"), pageOf("public")],
			{ cacheScope: "public" },
		);
		const stored = await cache.put(request, manualCatalog(consistent), ticket);
		expect(stored.stored).toBe(true);
		expect(backing.size).toBe(1);
	});

	it("rejects snapshots and observations that disagree with the request", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		const fingerprint = await cache.fingerprint("srv-a", request.binding);
		const ticket = cache.beginFetch("srv-a");

		const otherServer = manualSnapshot(
			clock,
			fingerprint,
			[pageOf("private")],
			{
				serverId: "srv-z",
			},
		);
		expect(
			await codeOf(cache.put(request, manualCatalog(otherServer), ticket)),
		).toBe("SNAPSHOT_MISMATCH");

		const legacyRevision = req({ revision: "2025-11-25" });
		const modern = manualSnapshot(clock, fingerprint, [pageOf("private")]);
		expect(
			await codeOf(cache.put(legacyRevision, manualCatalog(modern), ticket)),
		).toBe("SNAPSHOT_MISMATCH");

		const good = manualSnapshot(clock, fingerprint, [pageOf("private")]);
		const liar = {
			...manualCatalog(good),
			cacheObservation: {
				trust: "UNTRUSTED_OBSERVATION",
				ttlMs: 60_000,
				cacheScope: "public",
				flags: [],
			} satisfies CacheObservation,
		};
		expect(await codeOf(cache.put(request, liar, ticket))).toBe(
			"OBSERVATION_MISMATCH",
		);
		const broken = { ...good, authFingerprint: "not-a-fingerprint" };
		expect(
			await codeOf(cache.put(request, manualCatalog(broken), ticket)),
		).toBe("SNAPSHOT_INVALID");
		expect(backing.size).toBe(0);
	});
});

describe("06-02 freshness", () => {
	it("is fresh until receivedAt plus ttl and stale from the deadline", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		const catalog = await fetchCatalog(cache, clock, request, { ttl: 60_000 });
		clock.advance(1_000); // fetch took 1s; freshness counts from receivedAt
		const put = await cache.put(request, catalog, cache.beginFetch("srv-a"));
		expect(put.stored).toBe(true);
		expect(put.findings).toEqual([]);

		clock.advance(58_999); // T0 + 59_999
		const hit = hitOf(await cache.lookup(request));
		expect(hit.freshUntilMs).toBe(T0 + 60_000);
		expect(hit.digests.manifestDigest).toBe(catalog.manifestDigest);
		expect(hit.digests.effectiveSchemaDigest).toBe(
			catalog.effectiveSchemaDigest,
		);

		clock.advance(1); // T0 + 60_000
		expect(missReason(await cache.lookup(request))).toBe("EXPIRED");
		expect(backing.size).toBe(0);
	});

	it("caps ttl at 300000 ms", async () => {
		const { cache, clock } = newCache();
		const request = req();
		const catalog = await fetchCatalog(cache, clock, request, {
			ttl: 3_600_000,
		});
		await cache.put(request, catalog, cache.beginFetch("srv-a"));
		clock.advance(299_999);
		expect(hitOf(await cache.lookup(request)).freshUntilMs).toBe(
			T0 + CACHE_LIMITS.maxFreshnessMs,
		);
		clock.advance(1);
		expect(missReason(await cache.lookup(request))).toBe("EXPIRED");
	});

	it("clamps a huge safe-integer ttl instead of trusting it", async () => {
		const { cache, clock } = newCache();
		const request = req();
		const fingerprint = await cache.fingerprint("srv-a", request.binding);
		const snapshot = {
			...manualSnapshot(clock, fingerprint, [pageOf("private")]),
			ttlMs: Number.MAX_SAFE_INTEGER,
		};
		await cache.put(
			request,
			manualCatalog(snapshot),
			cache.beginFetch("srv-a"),
		);
		clock.advance(300_000);
		expect(missReason(await cache.lookup(request))).toBe("EXPIRED");
	});

	it("evaluates negative, infinite and NaN ttl as stale", () => {
		const base = {
			receivedAtMs: T0,
			nowMs: T0,
			storedAtMs: T0,
			storedMonotonicMs: 10,
			nowMonotonicMs: 10,
		};
		for (const ttlMs of [
			-1,
			Number.NEGATIVE_INFINITY,
			Number.POSITIVE_INFINITY,
			Number.NaN,
		]) {
			expect(evaluateFreshness({ ...base, ttlMs })).toEqual({
				fresh: false,
				reason: "TTL_INVALID",
			});
		}
		expect(evaluateFreshness({ ...base, ttlMs: 0 })).toEqual({
			fresh: false,
			reason: "EXPIRED",
		});
		expect(evaluateFreshness({ ...base, ttlMs: 1 })).toEqual({
			fresh: true,
			deadlineMs: T0 + 1,
		});
		expect(
			evaluateFreshness({ ...base, ttlMs: Number.MAX_SAFE_INTEGER }),
		).toEqual({ fresh: true, deadlineMs: T0 + CACHE_LIMITS.maxFreshnessMs });
	});

	it("rejects a snapshot carrying a non-finite ttl", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		const fingerprint = await cache.fingerprint("srv-a", request.binding);
		for (const ttlMs of [
			Number.POSITIVE_INFINITY,
			Number.NEGATIVE_INFINITY,
			Number.NaN,
			-1,
		]) {
			const snapshot = {
				...manualSnapshot(clock, fingerprint, [pageOf("private")]),
				ttlMs,
			};
			expect(
				await codeOf(
					cache.put(
						request,
						manualCatalog(snapshot),
						cache.beginFetch("srv-a"),
					),
				),
			).toBe("SNAPSHOT_INVALID");
		}
		expect(backing.size).toBe(0);
		expect(missReason(await cache.lookup(request))).toBe("MISS");
	});

	it("does not store a catalog that is already past its deadline", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		const stale = await fetchCatalog(cache, clock, request, {
			ttl: 1_000,
			receivedAtUtc: new Date(T0 - 5_000).toISOString(),
		});
		const put = await cache.put(request, stale, cache.beginFetch("srv-a"));
		expect(put.stored).toBe(false);
		expect(put.reason).toBe("EXPIRED");
		expect(backing.size).toBe(0);
	});

	it("treats an absent legacy ttl as zero without a finding", async () => {
		const { cache, clock, backing } = newCache();
		const request = req({ revision: "2025-11-25" });
		const catalog = await fetchCatalog(cache, clock, request, {
			ttl: null,
			scope: null,
		});
		expect(catalog.snapshot.ttlMs).toBe(0);
		const put = await cache.put(request, catalog, cache.beginFetch("srv-a"));
		expect(put.stored).toBe(false);
		expect(put.findings).toEqual([]);
		expect(backing.size).toBe(0);
		expect(missReason(await cache.lookup(request))).toBe("MISS");
	});

	it("flags an absent or invalid modern ttl and keeps it non-fresh", async () => {
		const { cache, clock, backing } = newCache();
		const request = req({ revision: "2026-07-28" });

		const absent = await fetchCatalog(cache, clock, request, { ttl: null });
		const first = await cache.put(request, absent, cache.beginFetch("srv-a"));
		expect(first.stored).toBe(false);
		expect(first.findings.map((finding) => finding.code)).toEqual([
			"MODERN_TTL_ABSENT",
		]);

		const invalid = await fetchCatalog(cache, clock, request, { ttl: -5 });
		const second = await cache.put(request, invalid, cache.beginFetch("srv-a"));
		expect(second.stored).toBe(false);
		expect(second.findings.map((finding) => finding.code)).toEqual([
			"MODERN_TTL_INVALID",
		]);
		expect(backing.size).toBe(0);
		expect(missReason(await cache.lookup(request))).toBe("MISS");
	});

	it("ignores a positive snapshot ttl when the observation says the hint was absent", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		const fingerprint = await cache.fingerprint("srv-a", request.binding);
		const snapshot = manualSnapshot(clock, fingerprint, [pageOf("private")]);
		const put = await cache.put(
			request,
			manualCatalog(snapshot, ["TTL_ABSENT"]),
			cache.beginFetch("srv-a"),
		);
		expect(put.stored).toBe(false);
		expect(put.findings.map((finding) => finding.code)).toEqual([
			"MODERN_TTL_ABSENT",
		]);
		expect(backing.size).toBe(0);
	});

	it("fails closed when the wall clock moves backwards", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		await cache.put(
			request,
			await fetchCatalog(cache, clock, request, { ttl: 60_000 }),
			cache.beginFetch("srv-a"),
		);
		clock.wallMs -= 10_000;
		expect(missReason(await cache.lookup(request))).toBe("CLOCK_REGRESSION");
		expect(backing.size).toBe(0);
		// Returning to the original time must not resurrect the entry.
		clock.wallMs += 10_000;
		expect(missReason(await cache.lookup(request))).toBe("MISS");
	});

	it("fails closed when the monotonic clock moves backwards", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		await cache.put(
			request,
			await fetchCatalog(cache, clock, request, { ttl: 60_000 }),
			cache.beginFetch("srv-a"),
		);
		clock.monoMs -= 1;
		expect(missReason(await cache.lookup(request))).toBe("CLOCK_REGRESSION");
		expect(backing.size).toBe(0);
	});

	it("expires on the monotonic clock even when the wall clock is frozen", async () => {
		const { cache, clock } = newCache();
		const request = req();
		await cache.put(
			request,
			await fetchCatalog(cache, clock, request, { ttl: 60_000 }),
			cache.beginFetch("srv-a"),
		);
		clock.monoMs += 60_000;
		expect(missReason(await cache.lookup(request))).toBe("EXPIRED");
	});

	it("fails closed on an unreadable clock", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		await cache.put(
			request,
			await fetchCatalog(cache, clock, request),
			cache.beginFetch("srv-a"),
		);
		clock.invalidUtc = "not-a-timestamp";
		expect(missReason(await cache.lookup(request))).toBe("CLOCK_INVALID");
		expect(backing.size).toBe(0);
	});

	it("never serves stale data and requires re-attestation before dispatch", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		const catalog = await fetchCatalog(cache, clock, request, { ttl: 1_000 });
		await cache.put(request, catalog, cache.beginFetch("srv-a"));

		const approved = {
			manifestDigest: catalog.manifestDigest,
			effectiveSchemaDigest: catalog.effectiveSchemaDigest,
		};
		const authorized = await cache.authorizeDispatch(request, approved);
		expect(authorized.serverId).toBe("srv-a");
		expect(
			await codeOf(
				cache.authorizeDispatch(request, {
					...approved,
					effectiveSchemaDigest: "e".repeat(64),
				}),
			),
		).toBe("DIGEST_MISMATCH");

		clock.advance(1_000);
		const stale = await cache.lookup(request);
		expect(stale.hit).toBe(false);
		expect("snapshot" in stale).toBe(false);
		expect(backing.size).toBe(0);
		expect(await codeOf(cache.authorizeDispatch(request, approved))).toBe(
			"REFETCH_REQUIRED",
		);
	});
});

describe("06-02 invalidation", () => {
	it("invalidates one server without touching another", async () => {
		const { cache, clock, backing } = newCache();
		const a1 = req({ serverId: "srv-a", cursor: "c1" });
		const a2 = req({ serverId: "srv-a", cursor: "c2" });
		const b1 = req({ serverId: "srv-b" });
		for (const request of [a1, a2, b1]) {
			await cache.put(
				request,
				await fetchCatalog(cache, clock, request),
				cache.beginFetch(request.serverId),
			);
		}
		expect(backing.size).toBe(3);

		expect(cache.invalidateServer("srv-a")).toBe(2);
		expect(backing.size).toBe(1);
		expect(missReason(await cache.lookup(a1))).toBe("MISS");
		expect(missReason(await cache.lookup(a2))).toBe("MISS");
		expect(hitOf(await cache.lookup(b1)).snapshot.serverId).toBe("srv-b");
		expect(cache.invalidateServer("srv-a")).toBe(0);
	});

	it("rejects replay of an entry captured before invalidation", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		await cache.put(
			request,
			await fetchCatalog(cache, clock, request),
			cache.beginFetch("srv-a"),
		);
		const key = await cache.keyFor(request);
		const captured = backing.get(key);
		if (captured === undefined) {
			throw new Error("entry missing");
		}

		cache.invalidateServer("srv-a");
		backing.set(key, captured);
		expect(missReason(await cache.lookup(request))).toBe("INVALIDATED");
		expect(backing.size).toBe(0);
	});

	it("refuses to store a fetch that began before invalidation", async () => {
		const { cache, clock, backing } = newCache();
		const request = req();
		const ticket = cache.beginFetch("srv-a");
		const catalog = await fetchCatalog(cache, clock, request);

		cache.invalidateServer("srv-a");
		expect(await codeOf(cache.put(request, catalog, ticket))).toBe(
			"INVALIDATED_DURING_FETCH",
		);
		expect(backing.size).toBe(0);

		const fresh = await cache.put(request, catalog, cache.beginFetch("srv-a"));
		expect(fresh.stored).toBe(true);
		expect(hitOf(await cache.lookup(request)).snapshot.serverId).toBe("srv-a");
	});

	it("rejects a ticket issued for another server", async () => {
		const { cache, clock } = newCache();
		const request = req();
		const catalog = await fetchCatalog(cache, clock, request);
		expect(
			await codeOf(cache.put(request, catalog, cache.beginFetch("srv-b"))),
		).toBe("INVALID_TICKET");
	});
});

describe("06-02 exclusions", () => {
	it("never caches MRTR intermediate or retried requests", async () => {
		const { cache, clock, backing } = newCache();
		const normal = req();
		const catalog = await fetchCatalog(cache, clock, normal);
		const ticket = cache.beginFetch("srv-a");

		const retries = [
			req({ mrtrRetry: true }),
			req({ params: { inputResponses: { q1: { action: "accept" } } } }),
			req({ params: { requestState: "opaque-state" } }),
		];
		for (const retry of retries) {
			expect(await codeOf(cache.put(retry, catalog, ticket))).toBe(
				"MRTR_EXCLUDED",
			);
			expect(await codeOf(cache.lookup(retry))).toBe("MRTR_EXCLUDED");
			expect(await codeOf(cache.keyFor(retry))).toBe("MRTR_EXCLUDED");
		}

		const intermediate = await fetchCatalog(cache, clock, normal);
		const page = intermediate.snapshot.rawPages[0];
		if (typeof page !== "object" || page === null || Array.isArray(page)) {
			throw new Error("unexpected page shape");
		}
		const incomplete = {
			...intermediate,
			snapshot: {
				...intermediate.snapshot,
				rawPages: [
					{
						...page,
						result: {
							resultType: "input_required",
							inputRequests: {},
							ttlMs: 60_000,
							cacheScope: "private",
						},
					},
				],
			},
		};
		expect(await codeOf(cache.put(normal, incomplete, ticket))).toBe(
			"MRTR_EXCLUDED",
		);
		expect(backing.size).toBe(0);
	});

	it("never caches resource content or non-list methods", async () => {
		const { cache, clock, backing } = newCache();
		const catalog = await fetchCatalog(cache, clock, req());
		const ticket = cache.beginFetch("srv-a");

		const read = req({
			method: "resources/read",
			params: { uri: "file:///secret.txt" },
		});
		expect(await codeOf(cache.put(read, catalog, ticket))).toBe(
			"RESOURCE_CONTENT_EXCLUDED",
		);
		expect(await codeOf(cache.lookup(read))).toBe("RESOURCE_CONTENT_EXCLUDED");

		for (const method of ["tools/call", "prompts/get", "initialize", ""]) {
			const request = req({ method });
			expect(await codeOf(cache.put(request, catalog, ticket))).toBe(
				"METHOD_NOT_CACHEABLE",
			);
		}
		expect(backing.size).toBe(0);
	});

	it("caches list methods under separate keys", async () => {
		const { cache, clock, backing } = newCache();
		for (const method of [
			"tools/list",
			"prompts/list",
			"resources/list",
			"resources/templates/list",
		]) {
			const request = req({ method });
			await cache.put(
				request,
				await fetchCatalog(cache, clock, request),
				cache.beginFetch("srv-a"),
			);
		}
		expect(backing.size).toBe(4);
	});
});

describe("06-02 bounded LRU", () => {
	it("holds at most 128 entries and evicts the least recently used", async () => {
		const { cache, clock, backing } = newCache();
		expect(CACHE_LIMITS.maxEntries).toBe(128);
		const base = req();
		const catalog = await fetchCatalog(cache, clock, base);
		const ticket = cache.beginFetch("srv-a");
		for (let index = 0; index < 128; index += 1) {
			const put = await cache.put(
				req({ cursor: `c${index}` }),
				catalog,
				ticket,
			);
			expect(put.stored).toBe(true);
			expect(put.evicted).toBe(0);
		}
		expect(backing.size).toBe(128);

		// Touch c0 so c1 becomes the oldest.
		hitOf(await cache.lookup(req({ cursor: "c0" })));
		const overflow = await cache.put(req({ cursor: "c128" }), catalog, ticket);
		expect(overflow.evicted).toBe(1);
		expect(backing.size).toBe(128);
		expect(missReason(await cache.lookup(req({ cursor: "c1" })))).toBe("MISS");
		hitOf(await cache.lookup(req({ cursor: "c0" })));
		hitOf(await cache.lookup(req({ cursor: "c128" })));
	});

	it("evicts oldest entries once serialized snapshots exceed 16 MiB", async () => {
		const { cache, clock, backing } = newCache();
		expect(CACHE_LIMITS.maxBytes).toBe(16 * MIB);
		const fingerprint = await cache.fingerprint("srv-a", req().binding);
		const ticket = cache.beginFetch("srv-a");
		const evictions: number[] = [];
		for (let index = 0; index < 4; index += 1) {
			const put = await cache.put(
				req({ cursor: `big${index}` }),
				manualCatalog(bulkSnapshot(clock, fingerprint, 5 * MIB)),
				ticket,
			);
			expect(put.stored).toBe(true);
			evictions.push(put.evicted);
		}
		expect(evictions).toEqual([0, 0, 0, 1]);
		expect(backing.size).toBe(3);

		let total = 0;
		for (const [, entry] of backing.entries()) {
			expect(entry.sizeBytes).toBeGreaterThan(5 * MIB);
			total += entry.sizeBytes;
		}
		expect(total).toBeLessThanOrEqual(CACHE_LIMITS.maxBytes);
		expect(missReason(await cache.lookup(req({ cursor: "big0" })))).toBe(
			"MISS",
		);
		hitOf(await cache.lookup(req({ cursor: "big3" })));
	});

	it("rejects a single oversized entry without evicting others", async () => {
		const { cache, clock, backing } = newCache();
		const fingerprint = await cache.fingerprint("srv-a", req().binding);
		const ticket = cache.beginFetch("srv-a");
		await cache.put(
			req({ cursor: "keep" }),
			manualCatalog(bulkSnapshot(clock, fingerprint, 1024)),
			ticket,
		);
		const failure = await failureOf(
			cache.put(
				req({ cursor: "huge" }),
				manualCatalog(bulkSnapshot(clock, fingerprint, 17 * MIB)),
				ticket,
			),
		);
		expect(failure).toBeInstanceOf(CacheError);
		expect((failure as CacheError).code).toBe("ENTRY_TOO_LARGE");
		expect(backing.size).toBe(1);
		hitOf(await cache.lookup(req({ cursor: "keep" })));
	});
});

describe("06-02 isolation and hygiene", () => {
	it("isolates cached snapshots from caller mutation", async () => {
		const { cache, clock } = newCache();
		const request = req();
		const catalog = await fetchCatalog(cache, clock, request);
		await cache.put(request, catalog, cache.beginFetch("srv-a"));
		catalog.snapshot.effectiveTools.length = 0;
		catalog.snapshot.serverId = "mutated";

		const first = hitOf(await cache.lookup(request));
		expect(first.snapshot.serverId).toBe("srv-a");
		expect(first.snapshot.effectiveTools).toHaveLength(1);
		first.snapshot.effectiveTools.length = 0;
		first.snapshot.serverId = "mutated-again";

		const second = hitOf(await cache.lookup(request));
		expect(second.snapshot.serverId).toBe("srv-a");
		expect(second.snapshot.effectiveTools).toHaveLength(1);
	});

	it("never stores the raw bearer in entries or error text", async () => {
		const { cache, clock, backing } = newCache();
		const request = req({ credential: BEARER_A });
		const catalog = await fetchCatalog(cache, clock, request);
		await cache.put(request, catalog, cache.beginFetch("srv-a"));

		for (const [key, entry] of backing.entries()) {
			expect(key).not.toContain(BEARER_A);
			expect(JSON.stringify(entry)).not.toContain(BEARER_A);
		}
		const failures = [
			await failureOf(
				cache.put(
					req({ method: "tools/call", credential: BEARER_A }),
					catalog,
					cache.beginFetch("srv-a"),
				),
			),
			await failureOf(
				cache.lookup(req({ mrtrRetry: true, credential: BEARER_A })),
			),
			await failureOf(
				cache.put(
					req({ credential: BEARER_B }),
					catalog,
					cache.beginFetch("srv-a"),
				),
			),
		];
		for (const failure of failures) {
			expect(failure.message).not.toContain(BEARER_A);
			expect(failure.message).not.toContain(BEARER_B);
		}
	});

	it("keeps cache.ts browser-safe and free of banned test doubles", () => {
		const source = readFileSync(
			new URL("../../packages/core/src/cache.ts", import.meta.url),
			"utf8",
		);
		expect(source.includes("node:")).toBe(false);
		expect(source.includes("InMemory")).toBe(false);
		expect(source.includes("process.")).toBe(false);
		expect(source.includes("console.")).toBe(false);
	});
});
