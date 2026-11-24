/**
 * Authorization-partitioned catalog cache (SYSTEM_ARCHITECTURE §2.3 cache
 * rules, MCP 2026-07-28 caching utility). Browser-safe: only sibling modules
 * and WebCrypto through `hmacSha256`. The clock, the HMAC key and the backing
 * store are injected, so the cache runs without a gateway.
 *
 * Partitioning. A cache key is the RFC 8785 (JCS) form of
 * `{ v, serverId, revision, method, params, cursor, principalId,
 * authFingerprint }`. `authFingerprint` is HMAC-SHA256 under the injected
 * cache key over a domain-tagged credential binding, so the raw credential is
 * never part of a key, an entry, or an error message. Both principal and
 * fingerprint are always in the key: a `public` catalog is still partitioned by
 * principal in v1 (a deliberate local restriction), and a `private` catalog is
 * never shared across credential bindings. `cacheScope` is only ever `public`
 * or `private`.
 *
 * Freshness. An entry is fresh only while `now < receivedAt + min(ttlMs,
 * 300000)` on the wall clock and the monotonic clock has advanced less than the
 * same ttl since it was stored. A negative, infinite or NaN ttl, a clock that
 * moved backwards, or an unreadable clock is stale. A hint reported as absent or
 * invalid is never fresh. Stale and invalidated entries are deleted, and no
 * method returns their content, so there is no stale-if-error path:
 * `authorizeDispatch` throws until a refetch has been stored and the digests
 * re-attested.
 *
 * Exclusions. Only list methods are cacheable. MRTR intermediate results and
 * retried requests, `resources/read` and every other method are rejected.
 *
 * Bounds. At most 128 entries and 16 MiB of serialized snapshots, evicted
 * least recently used first. A single entry above 16 MiB is rejected without
 * evicting anything. `invalidateServer` drops one server's entries and bumps its
 * generation, so a fetch that started earlier cannot repopulate the cache and an
 * entry captured earlier cannot be replayed into it.
 */

import type { CatalogSnapshot } from "./artifacts.js";
import { LIMITS, validateCatalogSnapshot } from "./artifacts.js";
import { CanonicalError, canonicalBytes } from "./canonical.js";
import type { Clock, JsonValue, Revision } from "./contracts.js";
import { REVISIONS } from "./contracts.js";
import { constantTimeEqual, hmacSha256 } from "./crypto.js";
import type {
	CacheHintFlag,
	CacheObservation,
	CatalogAggregate,
	CatalogDigests,
} from "./manifest.js";
import {
	CatalogError,
	matchesApprovedCatalog,
	RAW_PAGE_PROJECTION,
} from "./manifest.js";

type JsonObject = { [key: string]: JsonValue };

export const CACHE_LIMITS = Object.freeze({
	maxEntries: 128,
	maxBytes: 16 * 1024 * 1024,
	maxFreshnessMs: 300_000,
	maxSemanticKeyBytes: 16 * 1024,
});

/** Methods whose responses are catalog metadata. Everything else is refused. */
export const CACHEABLE_METHODS: readonly string[] = Object.freeze([
	"tools/list",
	"prompts/list",
	"resources/list",
	"resources/templates/list",
]);

const FINGERPRINT_DOMAIN = "aegis-cache-auth-v1";
const KEY_VERSION = 1;
const NON_SEMANTIC_META_KEYS: readonly string[] = Object.freeze([
	...RAW_PAGE_PROJECTION.resultTraceMetaKeys,
	"progressToken",
]);

const ERROR_MESSAGES = {
	INVALID_REQUEST: "cache request is invalid",
	METHOD_NOT_CACHEABLE: "method is not a cacheable catalog list",
	RESOURCE_CONTENT_EXCLUDED: "resource content is never cached",
	MRTR_EXCLUDED: "MRTR intermediate or retried requests are never cached",
	KEY_TOO_LARGE: "semantic parameters exceed the key size cap",
	SNAPSHOT_MISMATCH: "snapshot does not belong to the request",
	OBSERVATION_MISMATCH: "cache observation disagrees with the snapshot",
	ENTRY_TOO_LARGE: "snapshot exceeds the cache byte cap",
	INVALID_TICKET: "fetch ticket belongs to another server",
	INVALIDATED_DURING_FETCH: "server was invalidated while the fetch ran",
	REFETCH_REQUIRED: "no fresh catalog; refetch and re-attest before dispatch",
	DIGEST_MISMATCH: "cached catalog differs from the approved digests",
} as const;

export type CacheErrorCode = keyof typeof ERROR_MESSAGES;

/**
 * Every rejection carries a stable `code` and a fixed message. Messages never
 * include credentials, parameters or catalog content.
 */
export class CacheError extends Error {
	readonly code: CacheErrorCode;

	constructor(code: CacheErrorCode) {
		super(`${code}: ${ERROR_MESSAGES[code]}`);
		this.name = "CacheError";
		this.code = code;
	}
}

/* ------------------------------------------------------------------ */
/* Public contracts                                                    */
/* ------------------------------------------------------------------ */

/** Supplies the host's cache HMAC key (key role `cache_hmac`). */
export interface CacheKeyProvider {
	hmacKey(): Uint8Array | Promise<Uint8Array>;
}

export interface CredentialBinding {
	principalId: string;
	/** Opaque credential material, such as a bearer token; null when absent. */
	credential: string | null;
}

export interface CacheRequest {
	serverId: string;
	revision: Revision;
	method: string;
	/** Semantic parameters. `cursor` goes in `cursor`, never in here. */
	params?: JsonObject;
	cursor?: string | null;
	binding: CredentialBinding;
	/** True for an MRTR retry or intermediate round. */
	mrtrRetry?: boolean;
}

export type CacheFindingCode =
	| "MODERN_TTL_ABSENT"
	| "MODERN_TTL_INVALID"
	| "LEGACY_TTL_INVALID";

export interface CacheFinding {
	readonly code: CacheFindingCode;
	readonly message: string;
}

export interface CacheEntry {
	readonly serverId: string;
	readonly principalId: string;
	readonly authFingerprint: string;
	readonly snapshot: CatalogSnapshot;
	readonly digests: CatalogDigests;
	readonly findings: readonly CacheFinding[];
	/** Ttl actually enforced: zero when the server hint was absent or invalid. */
	readonly ttlMs: number;
	readonly receivedAtMs: number;
	readonly storedAtMs: number;
	readonly storedMonotonicMs: number;
	readonly sizeBytes: number;
	readonly generation: number;
}

/**
 * Synchronous ordered store. `set` stores or replaces a key and makes it the
 * most recently used; `entries` lists from least to most recently used. The
 * cache treats the store as volatile: it holds no state a restart must keep.
 */
export interface CacheBacking {
	readonly size: number;
	get(key: string): CacheEntry | undefined;
	set(key: string, entry: CacheEntry): void;
	delete(key: string): boolean;
	entries(): Iterable<readonly [string, CacheEntry]>;
}

export interface CacheDependencies {
	clock: Clock;
	keys: CacheKeyProvider;
	backing: CacheBacking;
}

export interface CacheTicket {
	readonly serverId: string;
	readonly generation: number;
}

export type CacheableCatalog = Pick<
	CatalogAggregate,
	"snapshot" | "cacheObservation" | "manifestDigest" | "effectiveSchemaDigest"
>;

export type StaleReason =
	| "TTL_INVALID"
	| "EXPIRED"
	| "CLOCK_INVALID"
	| "CLOCK_REGRESSION";

export interface CachePutResult {
	readonly stored: boolean;
	/** Why a catalog was not stored; null when it was stored. */
	readonly reason: StaleReason | null;
	readonly findings: readonly CacheFinding[];
	readonly evicted: number;
}

export interface CacheHit {
	readonly hit: true;
	readonly snapshot: CatalogSnapshot;
	readonly digests: CatalogDigests;
	readonly findings: readonly CacheFinding[];
	readonly freshUntilMs: number;
}

export interface CacheMiss {
	readonly hit: false;
	readonly reason: "MISS" | "INVALIDATED" | "PARTITION_MISMATCH" | StaleReason;
}

export type CacheLookup = CacheHit | CacheMiss;

/* ------------------------------------------------------------------ */
/* Freshness                                                           */
/* ------------------------------------------------------------------ */

export interface FreshnessInput {
	ttlMs: number;
	receivedAtMs: number;
	nowMs: number;
	storedAtMs: number;
	storedMonotonicMs: number;
	nowMonotonicMs: number;
}

export type Freshness =
	| { readonly fresh: true; readonly deadlineMs: number }
	| { readonly fresh: false; readonly reason: StaleReason };

function isValidTtl(ttlMs: number): boolean {
	return typeof ttlMs === "number" && Number.isFinite(ttlMs) && ttlMs >= 0;
}

/**
 * Pure freshness rule: `receivedAt + min(ttlMs, 300000)`, evaluated on both the
 * wall clock and the monotonic clock. Every doubtful input is stale.
 */
export function evaluateFreshness(input: FreshnessInput): Freshness {
	if (!isValidTtl(input.ttlMs)) {
		return { fresh: false, reason: "TTL_INVALID" };
	}
	const readings = [
		input.receivedAtMs,
		input.nowMs,
		input.storedAtMs,
		input.storedMonotonicMs,
		input.nowMonotonicMs,
	];
	if (!readings.every((reading) => Number.isFinite(reading))) {
		return { fresh: false, reason: "CLOCK_INVALID" };
	}
	if (
		input.nowMs < input.receivedAtMs ||
		input.nowMs < input.storedAtMs ||
		input.nowMonotonicMs < input.storedMonotonicMs
	) {
		return { fresh: false, reason: "CLOCK_REGRESSION" };
	}
	const ttl = Math.min(input.ttlMs, CACHE_LIMITS.maxFreshnessMs);
	const deadlineMs = input.receivedAtMs + ttl;
	if (
		input.nowMs >= deadlineMs ||
		input.nowMonotonicMs - input.storedMonotonicMs >= ttl
	) {
		return { fresh: false, reason: "EXPIRED" };
	}
	return { fresh: true, deadlineMs };
}

/* ------------------------------------------------------------------ */
/* Request normalization, fingerprint and key                          */
/* ------------------------------------------------------------------ */

interface NormalizedRequest {
	serverId: string;
	revision: Revision;
	method: string;
	semantic: JsonValue;
	cursor: string | null;
	binding: CredentialBinding;
}

function isObject(value: unknown): value is JsonObject {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function setOwn(target: JsonObject, key: string, value: JsonValue): void {
	Object.defineProperty(target, key, {
		value,
		enumerable: true,
		writable: true,
		configurable: true,
	});
}

function requireId(value: unknown): string {
	if (
		typeof value !== "string" ||
		value.length === 0 ||
		value.length > LIMITS.maxId
	) {
		throw new CacheError("INVALID_REQUEST");
	}
	return value;
}

function canonical(value: JsonValue): Uint8Array {
	try {
		return canonicalBytes(value);
	} catch (error) {
		if (error instanceof CanonicalError) {
			throw new CacheError("INVALID_REQUEST");
		}
		throw error;
	}
}

function toHex(bytes: Uint8Array): string {
	return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
		"",
	);
}

function requireBinding(value: unknown): CredentialBinding {
	if (!isObject(value)) {
		throw new CacheError("INVALID_REQUEST");
	}
	const principalId = requireId(value.principalId);
	const credential = value.credential;
	if (
		credential !== null &&
		(typeof credential !== "string" || credential.length === 0)
	) {
		throw new CacheError("INVALID_REQUEST");
	}
	return { principalId, credential };
}

/**
 * HMAC-SHA256 over a domain-tagged credential binding, as 64 lower-case hex
 * characters. The credential enters only the keyed MAC input.
 */
export async function computeAuthFingerprint(
	keys: CacheKeyProvider,
	serverId: string,
	binding: CredentialBinding,
): Promise<string> {
	const server = requireId(serverId);
	const checked = requireBinding(binding);
	const message = canonical({
		domain: FINGERPRINT_DOMAIN,
		serverId: server,
		principalId: checked.principalId,
		credential: checked.credential,
	});
	return toHex(await hmacSha256(await keys.hmacKey(), message));
}

function semanticMeta(value: JsonValue): JsonValue | undefined {
	if (!isObject(value)) {
		return value;
	}
	const kept: JsonObject = {};
	for (const name of Object.keys(value)) {
		const member = value[name];
		if (member !== undefined && !NON_SEMANTIC_META_KEYS.includes(name)) {
			setOwn(kept, name, member);
		}
	}
	return Object.keys(kept).length === 0 ? undefined : kept;
}

function semanticParams(params: JsonObject): JsonObject {
	const semantic: JsonObject = {};
	for (const name of Object.keys(params)) {
		const value = params[name];
		if (value === undefined) {
			continue;
		}
		if (name === "cursor") {
			throw new CacheError("INVALID_REQUEST");
		}
		if (name === "inputResponses" || name === "requestState") {
			throw new CacheError("MRTR_EXCLUDED");
		}
		if (name === "_meta") {
			const meta = semanticMeta(value);
			if (meta !== undefined) {
				setOwn(semantic, name, meta);
			}
		} else {
			setOwn(semantic, name, value);
		}
	}
	return semantic;
}

function normalizeRequest(request: CacheRequest): NormalizedRequest {
	const serverId = requireId(request.serverId);
	if (!(REVISIONS as readonly string[]).includes(request.revision)) {
		throw new CacheError("INVALID_REQUEST");
	}
	if (typeof request.method !== "string") {
		throw new CacheError("INVALID_REQUEST");
	}
	const binding = requireBinding(request.binding);
	const cursor = request.cursor ?? null;
	if (
		cursor !== null &&
		(typeof cursor !== "string" ||
			cursor.length === 0 ||
			cursor.length > LIMITS.maxText)
	) {
		throw new CacheError("INVALID_REQUEST");
	}
	if (request.mrtrRetry === true) {
		throw new CacheError("MRTR_EXCLUDED");
	}
	if (request.method === "resources/read") {
		throw new CacheError("RESOURCE_CONTENT_EXCLUDED");
	}
	if (!CACHEABLE_METHODS.includes(request.method)) {
		throw new CacheError("METHOD_NOT_CACHEABLE");
	}
	const params = request.params ?? {};
	if (!isObject(params)) {
		throw new CacheError("INVALID_REQUEST");
	}
	const semantic = semanticParams(params);
	if (canonical(semantic).length > CACHE_LIMITS.maxSemanticKeyBytes) {
		throw new CacheError("KEY_TOO_LARGE");
	}
	return {
		serverId,
		revision: request.revision,
		method: request.method,
		semantic,
		cursor,
		binding,
	};
}

function buildKey(request: NormalizedRequest, fingerprint: string): string {
	return new TextDecoder().decode(
		canonical({
			v: KEY_VERSION,
			serverId: request.serverId,
			revision: request.revision,
			method: request.method,
			params: request.semantic,
			cursor: request.cursor,
			principalId: request.binding.principalId,
			authFingerprint: fingerprint,
		}),
	);
}

/* ------------------------------------------------------------------ */
/* Snapshot checks                                                     */
/* ------------------------------------------------------------------ */

const FINDING_MESSAGES: Readonly<Record<CacheFindingCode, string>> = {
	MODERN_TTL_ABSENT: "modern server omitted ttlMs; catalog is never fresh",
	MODERN_TTL_INVALID: "modern server sent an invalid ttlMs; never fresh",
	LEGACY_TTL_INVALID: "legacy server sent an invalid ttlMs; never fresh",
};

function finding(code: CacheFindingCode): CacheFinding {
	return { code, message: FINDING_MESSAGES[code] };
}

function ttlFindings(
	revision: Revision,
	flags: readonly CacheHintFlag[],
): { findings: CacheFinding[]; hintUsable: boolean } {
	const modern = revision === "2026-07-28";
	const findings: CacheFinding[] = [];
	const absent = flags.includes("TTL_ABSENT");
	const invalid = flags.includes("TTL_INVALID");
	if (absent && modern) {
		findings.push(finding("MODERN_TTL_ABSENT"));
	}
	if (invalid) {
		findings.push(
			finding(modern ? "MODERN_TTL_INVALID" : "LEGACY_TTL_INVALID"),
		);
	}
	return { findings, hintUsable: !absent && !invalid };
}

/**
 * Every raw page must be a complete result whose resolved scope (an absent or
 * unknown hint resolves to `private`) equals the snapshot's declared scope, so
 * a scope change mid-pagination cannot be stored under a single scope.
 */
function assertPages(snapshot: CatalogSnapshot): void {
	for (const page of snapshot.rawPages) {
		const result = isObject(page) ? page.result : undefined;
		if (!isObject(result)) {
			throw new CatalogError("MALFORMED_PAGE", "result");
		}
		const resultType = result.resultType;
		if (resultType !== undefined && resultType !== "complete") {
			throw new CacheError("MRTR_EXCLUDED");
		}
		const resolved = result.cacheScope === "public" ? "public" : "private";
		if (resolved !== snapshot.cacheScope) {
			throw new CatalogError("CACHE_SCOPE_CHANGED");
		}
	}
}

function assertObservation(
	observation: CacheObservation,
	snapshot: CatalogSnapshot,
): void {
	if (
		observation.ttlMs !== snapshot.ttlMs ||
		observation.cacheScope !== snapshot.cacheScope
	) {
		throw new CacheError("OBSERVATION_MISMATCH");
	}
}

function serializedSize(snapshot: CatalogSnapshot): number {
	return new TextEncoder().encode(JSON.stringify(snapshot)).length;
}

/* ------------------------------------------------------------------ */
/* Backing store                                                       */
/* ------------------------------------------------------------------ */

/** Default `CacheBacking`: a `Map`, whose insertion order is the LRU order. */
export class MapCacheBacking implements CacheBacking {
	readonly #map = new Map<string, CacheEntry>();

	get size(): number {
		return this.#map.size;
	}

	get(key: string): CacheEntry | undefined {
		return this.#map.get(key);
	}

	set(key: string, entry: CacheEntry): void {
		this.#map.delete(key);
		this.#map.set(key, entry);
	}

	delete(key: string): boolean {
		return this.#map.delete(key);
	}

	entries(): Iterable<readonly [string, CacheEntry]> {
		return Array.from(this.#map.entries());
	}
}

/* ------------------------------------------------------------------ */
/* Cache                                                               */
/* ------------------------------------------------------------------ */

export class CatalogCache {
	readonly #clock: Clock;
	readonly #keys: CacheKeyProvider;
	readonly #backing: CacheBacking;
	readonly #generations = new Map<string, number>();

	constructor(dependencies: CacheDependencies) {
		this.#clock = dependencies.clock;
		this.#keys = dependencies.keys;
		this.#backing = dependencies.backing;
	}

	/** Authorization fingerprint to hand to the catalog fetch for `binding`. */
	fingerprint(serverId: string, binding: CredentialBinding): Promise<string> {
		return computeAuthFingerprint(this.#keys, serverId, binding);
	}

	/** The JCS cache key for `request`. Throws for uncacheable requests. */
	async keyFor(request: CacheRequest): Promise<string> {
		const normalized = normalizeRequest(request);
		return buildKey(
			normalized,
			await this.fingerprint(normalized.serverId, normalized.binding),
		);
	}

	/** Call before starting a catalog fetch and pass the ticket to `put`. */
	beginFetch(serverId: string): CacheTicket {
		const server = requireId(serverId);
		return { serverId: server, generation: this.#generationOf(server) };
	}

	/**
	 * Drops every entry of `serverId` and invalidates in-flight fetches and
	 * captured entries. Call on a `subscriptions/listen` change notification.
	 * Returns the number of entries removed.
	 */
	invalidateServer(serverId: string): number {
		const server = requireId(serverId);
		this.#generations.set(server, this.#generationOf(server) + 1);
		const doomed: string[] = [];
		for (const [key, entry] of this.#backing.entries()) {
			if (entry.serverId === server) {
				doomed.push(key);
			}
		}
		for (const key of doomed) {
			this.#backing.delete(key);
		}
		return doomed.length;
	}

	async put(
		request: CacheRequest,
		catalog: CacheableCatalog,
		ticket: CacheTicket,
	): Promise<CachePutResult> {
		const normalized = normalizeRequest(request);
		this.#assertTicket(ticket, normalized.serverId);

		const checked = validateCatalogSnapshot(catalog.snapshot);
		if (!checked.ok) {
			throw new CatalogError("SNAPSHOT_INVALID", checked.reason);
		}
		const snapshot = structuredClone(checked.value);
		if (
			snapshot.serverId !== normalized.serverId ||
			snapshot.protocolVersion !== normalized.revision
		) {
			throw new CacheError("SNAPSHOT_MISMATCH");
		}
		const fingerprint = await this.fingerprint(
			normalized.serverId,
			normalized.binding,
		);
		if (!constantTimeEqual(snapshot.authFingerprint, fingerprint)) {
			throw new CatalogError("AUTH_SCOPE_CHANGED");
		}
		assertPages(snapshot);
		assertObservation(catalog.cacheObservation, snapshot);

		const { findings, hintUsable } = ttlFindings(
			normalized.revision,
			catalog.cacheObservation.flags,
		);
		const sizeBytes = serializedSize(snapshot);
		if (sizeBytes > CACHE_LIMITS.maxBytes) {
			throw new CacheError("ENTRY_TOO_LARGE");
		}

		const storedAtMs = Date.parse(this.#clock.nowUtc());
		const storedMonotonicMs = this.#clock.monotonicMs();
		const receivedAtMs = Date.parse(snapshot.receivedAtUtc);
		const ttlMs = hintUsable ? snapshot.ttlMs : 0;
		const verdict = evaluateFreshness({
			ttlMs,
			receivedAtMs,
			nowMs: storedAtMs,
			storedAtMs,
			storedMonotonicMs,
			nowMonotonicMs: storedMonotonicMs,
		});
		if (!verdict.fresh) {
			return { stored: false, reason: verdict.reason, findings, evicted: 0 };
		}

		// No await below: ticket check, insert and eviction are one atomic step.
		this.#assertTicket(ticket, normalized.serverId);
		const key = buildKey(normalized, fingerprint);
		this.#backing.set(key, {
			serverId: normalized.serverId,
			principalId: normalized.binding.principalId,
			authFingerprint: fingerprint,
			snapshot,
			digests: {
				manifestDigest: catalog.manifestDigest,
				effectiveSchemaDigest: catalog.effectiveSchemaDigest,
			},
			findings,
			ttlMs,
			receivedAtMs,
			storedAtMs,
			storedMonotonicMs,
			sizeBytes,
			generation: ticket.generation,
		});
		return {
			stored: true,
			reason: null,
			findings,
			evicted: this.#evict(key),
		};
	}

	/**
	 * Returns fresh catalog data or a miss. A stale, invalidated or mismatched
	 * entry is deleted and never returned.
	 */
	async lookup(request: CacheRequest): Promise<CacheLookup> {
		const normalized = normalizeRequest(request);
		const fingerprint = await this.fingerprint(
			normalized.serverId,
			normalized.binding,
		);
		const key = buildKey(normalized, fingerprint);

		const entry = this.#backing.get(key);
		if (entry === undefined) {
			return { hit: false, reason: "MISS" };
		}
		if (
			entry.serverId !== normalized.serverId ||
			entry.principalId !== normalized.binding.principalId ||
			!constantTimeEqual(entry.authFingerprint, fingerprint)
		) {
			this.#backing.delete(key);
			return { hit: false, reason: "PARTITION_MISMATCH" };
		}
		if (entry.generation !== this.#generationOf(entry.serverId)) {
			this.#backing.delete(key);
			return { hit: false, reason: "INVALIDATED" };
		}
		const verdict = evaluateFreshness({
			ttlMs: entry.ttlMs,
			receivedAtMs: entry.receivedAtMs,
			nowMs: Date.parse(this.#clock.nowUtc()),
			storedAtMs: entry.storedAtMs,
			storedMonotonicMs: entry.storedMonotonicMs,
			nowMonotonicMs: this.#clock.monotonicMs(),
		});
		if (!verdict.fresh) {
			this.#backing.delete(key);
			return { hit: false, reason: verdict.reason };
		}
		this.#backing.set(key, entry);
		return {
			hit: true,
			snapshot: structuredClone(entry.snapshot),
			digests: { ...entry.digests },
			findings: entry.findings,
			freshUntilMs: verdict.deadlineMs,
		};
	}

	/**
	 * The only path from the cache to an authorization decision. Returns the
	 * snapshot when it is fresh and its digests equal the approved ones. Throws
	 * `REFETCH_REQUIRED` otherwise, so a stale catalog never authorizes dispatch.
	 */
	async authorizeDispatch(
		request: CacheRequest,
		approved: CatalogDigests,
	): Promise<CatalogSnapshot> {
		const result = await this.lookup(request);
		if (!result.hit) {
			throw new CacheError("REFETCH_REQUIRED");
		}
		if (!matchesApprovedCatalog(approved, result.digests)) {
			throw new CacheError("DIGEST_MISMATCH");
		}
		return result.snapshot;
	}

	#generationOf(serverId: string): number {
		return this.#generations.get(serverId) ?? 0;
	}

	#assertTicket(ticket: CacheTicket, serverId: string): void {
		if (ticket.serverId !== serverId) {
			throw new CacheError("INVALID_TICKET");
		}
		if (ticket.generation !== this.#generationOf(serverId)) {
			throw new CacheError("INVALIDATED_DURING_FETCH");
		}
	}

	/** Evicts least recently used entries, never `keep`. Returns the count. */
	#evict(keep: string): number {
		const ordered = Array.from(this.#backing.entries());
		let count = ordered.length;
		let bytes = 0;
		for (const [, entry] of ordered) {
			bytes += entry.sizeBytes;
		}
		let evicted = 0;
		for (const [key, entry] of ordered) {
			if (count <= CACHE_LIMITS.maxEntries && bytes <= CACHE_LIMITS.maxBytes) {
				break;
			}
			if (key === keep) {
				break;
			}
			this.#backing.delete(key);
			count -= 1;
			bytes -= entry.sizeBytes;
			evicted += 1;
		}
		return evicted;
	}
}
