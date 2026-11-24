/**
 * Canonical catalog aggregation and non-destructive digest projection
 * (SYSTEM_ARCHITECTURE §2.2 catalog snapshot, §2.3 digests). Browser-safe: no
 * Node built-ins, only the shared canonical helpers.
 *
 * Two digests serve two purposes:
 * - `manifestDigest` is SHA-256 over the RFC 8785 (JCS) bytes of the raw page
 *   projection. The projection drops only the JSON-RPC envelope marker and
 *   response id, plus transport trace keys in `result._meta`. Every
 *   security-bearing name, description, annotation, schema and opaque extension
 *   field stays, so a semantic change anywhere else changes the digest.
 * - `effectiveSchemaDigest` is SHA-256 over a tagged projection of the tools
 *   that passed inspection. It excludes quarantined tools and never edits,
 *   reorders or removes anything inside the tools it keeps.
 *
 * Strings are never normalized, arrays are never reordered, and formatting
 * bytes are never hashed. Cache hints (`ttlMs`, `cacheScope`) are returned as a
 * separate untrusted observation. They cannot approve content or renew a
 * signature: approval is decided only by comparing digests.
 */

import type { CatalogSnapshot } from "./artifacts.js";
import { LIMITS, validateCatalogSnapshot } from "./artifacts.js";
import { CanonicalError, canonicalBytes, sha256 } from "./canonical.js";
import type { JsonValue, Revision } from "./contracts.js";

type JsonObject = { [key: string]: JsonValue };

const ERROR_MESSAGES = {
	NO_PAGES: "catalog has no pages",
	TOO_MANY_PAGES: "catalog exceeds the page limit",
	TOO_MANY_ENTRIES: "catalog exceeds the entry limit",
	CATALOG_TOO_LARGE: "catalog exceeds the byte cap",
	MALFORMED_PAGE: "catalog page is malformed",
	MALFORMED_TOOL: "catalog tool entry is malformed",
	INVALID_CURSOR: "page cursor is malformed",
	PAGE_GAP: "pages are not a contiguous cursor chain",
	REPEATED_CURSOR: "cursor repeated within the chain",
	DUPLICATE_NAME: "duplicate tool name",
	AUTH_SCOPE_CHANGED: "authorization fingerprint changed across pages",
	CACHE_SCOPE_CHANGED: "cache scope changed across pages",
	NON_CANONICAL_JSON: "page is outside the canonical JSON data model",
	INVALID_INPUT: "aggregation input is invalid",
	UNKNOWN_QUARANTINE: "quarantined name is not in the catalog",
	INVALID_PREVIOUS: "previous catalog revision is invalid",
	SNAPSHOT_INVALID: "snapshot failed artifact validation",
	REFETCH_CHANGED: "catalog changed between fetches",
} as const;

export type CatalogErrorCode = keyof typeof ERROR_MESSAGES;

/**
 * Every rejection carries a stable `code`. Messages never include catalog
 * content, so a hostile server cannot inject text into logs through errors.
 */
export class CatalogError extends Error {
	readonly code: CatalogErrorCode;

	constructor(code: CatalogErrorCode, detail: string | null = null) {
		super(
			detail === null
				? `${code}: ${ERROR_MESSAGES[code]}`
				: `${code}: ${ERROR_MESSAGES[code]} (${detail})`,
		);
		this.name = "CatalogError";
		this.code = code;
	}
}

/**
 * The documented raw projection. Only these members are ever omitted before
 * hashing: top-level envelope keys of a JSON-RPC response, and W3C trace
 * context keys inside `result._meta`.
 */
export const RAW_PAGE_PROJECTION: {
	readonly envelopeKeys: readonly string[];
	readonly resultTraceMetaKeys: readonly string[];
} = Object.freeze({
	envelopeKeys: Object.freeze(["jsonrpc", "id"]),
	resultTraceMetaKeys: Object.freeze(["traceparent", "tracestate", "baggage"]),
});

const EFFECTIVE_PROJECTION_TAG = "aegis-effective-tools-v1";
const SHA256_HEX = /^[0-9a-f]{64}$/;

export type CacheHintFlag =
	| "TTL_ABSENT"
	| "TTL_INVALID"
	| "SCOPE_ABSENT"
	| "SCOPE_INVALID";

/** Server-supplied cache hints. Observation only, never authority. */
export interface CacheObservation {
	readonly trust: "UNTRUSTED_OBSERVATION";
	/** Smallest valid hint across pages; 0 when any page lacks a valid hint. */
	readonly ttlMs: number;
	/** Resolved scope; absent or unknown hints resolve to `private`. */
	readonly cacheScope: "public" | "private";
	readonly flags: readonly CacheHintFlag[];
}

export interface CatalogFetchPage {
	/** Cursor sent to obtain this page; null for the first request. */
	requestCursor: string | null;
	/** Host HMAC fingerprint of the credential binding used for this fetch. */
	authFingerprint: string;
	/** The full JSON-RPC response exactly as received. */
	response: JsonValue;
}

export interface CatalogDigests {
	manifestDigest: string;
	effectiveSchemaDigest: string;
}

export interface PreviousCatalog extends CatalogDigests {
	catalogVersion: number;
}

export interface AggregateCatalogInput {
	serverId: string;
	protocolVersion: Revision;
	receivedAtUtc: string;
	pages: readonly CatalogFetchPage[];
	/** Tool names that inspection quarantined; excluded from the effective view. */
	quarantinedNames?: readonly string[];
	/** Last stored revision, used to derive the monotonic local `catalogVersion`. */
	previous?: PreviousCatalog | null;
}

export interface CatalogAggregate extends CatalogDigests {
	snapshot: CatalogSnapshot;
	cacheObservation: CacheObservation;
	/** Accepted tool names in catalog order. */
	acceptedNames: string[];
	/** Quarantined tool names in catalog order. */
	quarantinedNames: string[];
}

function isObject(value: JsonValue | undefined): value is JsonObject {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function own(target: JsonObject, key: string): JsonValue | undefined {
	return Object.hasOwn(target, key) ? target[key] : undefined;
}

/** Creates an own data property without invoking inherited setters. */
function setOwn(target: JsonObject, key: string, value: JsonValue): void {
	Object.defineProperty(target, key, {
		value,
		enumerable: true,
		writable: true,
		configurable: true,
	});
}

function canonical(value: JsonValue): Uint8Array {
	try {
		return canonicalBytes(value);
	} catch (error) {
		if (error instanceof CanonicalError) {
			throw new CatalogError("NON_CANONICAL_JSON", error.code);
		}
		throw error;
	}
}

async function digestOf(value: JsonValue): Promise<string> {
	return sha256(canonical(value));
}

function projectResult(result: JsonValue): JsonValue {
	if (!isObject(result)) {
		return result;
	}
	const meta = own(result, "_meta");
	if (!isObject(meta)) {
		return result;
	}
	const keptMeta: JsonObject = {};
	let removed = 0;
	for (const key of Object.keys(meta)) {
		const value = meta[key];
		if (value === undefined) {
			continue;
		}
		if (RAW_PAGE_PROJECTION.resultTraceMetaKeys.includes(key)) {
			removed += 1;
		} else {
			setOwn(keptMeta, key, value);
		}
	}
	if (removed === 0) {
		return result;
	}
	const projected: JsonObject = {};
	for (const key of Object.keys(result)) {
		const value = result[key];
		if (value === undefined) {
			continue;
		}
		if (key !== "_meta") {
			setOwn(projected, key, value);
		} else if (Object.keys(keptMeta).length > 0) {
			setOwn(projected, key, keptMeta);
		}
	}
	return projected;
}

/**
 * Read-only view of one raw page for hashing: the response without the
 * JSON-RPC marker and id, and with trace keys removed from `result._meta`.
 * Shares nested values with `response` and never mutates it.
 */
export function projectRawPage(response: JsonValue): JsonValue {
	if (!isObject(response)) {
		return response;
	}
	const projected: JsonObject = {};
	for (const key of Object.keys(response)) {
		const value = response[key];
		if (value === undefined || RAW_PAGE_PROJECTION.envelopeKeys.includes(key)) {
			continue;
		}
		setOwn(projected, key, key === "result" ? projectResult(value) : value);
	}
	return projected;
}

interface HintReading {
	ttlMs: number;
	scope: "public" | "private";
	flags: CacheHintFlag[];
}

function readHints(result: JsonObject): HintReading {
	const flags: CacheHintFlag[] = [];
	const ttl = own(result, "ttlMs");
	let ttlMs = 0;
	if (ttl === undefined) {
		flags.push("TTL_ABSENT");
	} else if (typeof ttl === "number" && Number.isSafeInteger(ttl) && ttl >= 0) {
		ttlMs = ttl;
	} else {
		flags.push("TTL_INVALID");
	}
	const hinted = own(result, "cacheScope");
	let scope: "public" | "private" = "private";
	if (hinted === undefined) {
		flags.push("SCOPE_ABSENT");
	} else if (hinted === "public" || hinted === "private") {
		scope = hinted;
	} else {
		flags.push("SCOPE_INVALID");
	}
	return { ttlMs, scope, flags };
}

interface ParsedPage {
	tools: JsonObject[];
	nextCursor: string | null;
	hints: HintReading;
}

function parsePage(response: JsonValue): ParsedPage {
	if (!isObject(response)) {
		throw new CatalogError("MALFORMED_PAGE", "response is not an object");
	}
	if (own(response, "jsonrpc") !== "2.0") {
		throw new CatalogError("MALFORMED_PAGE", "jsonrpc marker");
	}
	const id = own(response, "id");
	if (typeof id !== "string" && typeof id !== "number") {
		throw new CatalogError("MALFORMED_PAGE", "response id");
	}
	if (Object.hasOwn(response, "error")) {
		throw new CatalogError("MALFORMED_PAGE", "error response");
	}
	const result = own(response, "result");
	if (!isObject(result)) {
		throw new CatalogError("MALFORMED_PAGE", "result");
	}
	const resultType = own(result, "resultType");
	if (resultType !== undefined && resultType !== "complete") {
		throw new CatalogError("MALFORMED_PAGE", "result is not complete");
	}
	const listed = own(result, "tools");
	if (!Array.isArray(listed)) {
		throw new CatalogError("MALFORMED_PAGE", "tools");
	}
	const tools: JsonObject[] = [];
	for (const entry of listed) {
		if (!isObject(entry)) {
			throw new CatalogError("MALFORMED_TOOL", "entry is not an object");
		}
		const name = own(entry, "name");
		if (
			typeof name !== "string" ||
			name.length === 0 ||
			name.length > LIMITS.maxId
		) {
			throw new CatalogError("MALFORMED_TOOL", "name");
		}
		tools.push(entry);
	}
	const cursor = own(result, "nextCursor");
	let nextCursor: string | null = null;
	if (Object.hasOwn(result, "nextCursor")) {
		if (
			typeof cursor !== "string" ||
			cursor.length === 0 ||
			cursor.length > LIMITS.maxText
		) {
			throw new CatalogError("INVALID_CURSOR", "nextCursor");
		}
		nextCursor = cursor;
	}
	return { tools, nextCursor, hints: readHints(result) };
}

function toolName(tool: JsonObject): string {
	const name = own(tool, "name");
	if (typeof name !== "string") {
		throw new CatalogError("MALFORMED_TOOL", "name");
	}
	return name;
}

function nextVersion(
	previous: PreviousCatalog | null | undefined,
	digests: CatalogDigests,
): number {
	if (previous === null || previous === undefined) {
		return 1;
	}
	if (
		!Number.isSafeInteger(previous.catalogVersion) ||
		previous.catalogVersion < 1 ||
		previous.catalogVersion >= Number.MAX_SAFE_INTEGER ||
		!SHA256_HEX.test(previous.manifestDigest) ||
		!SHA256_HEX.test(previous.effectiveSchemaDigest)
	) {
		throw new CatalogError("INVALID_PREVIOUS");
	}
	const unchanged =
		previous.manifestDigest === digests.manifestDigest &&
		previous.effectiveSchemaDigest === digests.effectiveSchemaDigest;
	return unchanged ? previous.catalogVersion : previous.catalogVersion + 1;
}

/**
 * Validates a cursor-linked page chain and builds the local snapshot with both
 * digests. Throws `CatalogError` for duplicates, repeated or gapped cursors,
 * limit excess, scope changes and malformed pages. The caller's pages are
 * deep-copied before use and never mutated.
 */
export async function aggregateCatalog(
	input: AggregateCatalogInput,
): Promise<CatalogAggregate> {
	const { pages } = input;
	if (pages.length === 0) {
		throw new CatalogError("NO_PAGES");
	}
	if (pages.length > LIMITS.maxCatalogPages) {
		throw new CatalogError("TOO_MANY_PAGES");
	}

	const rawPages: JsonValue[] = [];
	const projected: JsonValue[] = [];
	const tools: JsonObject[] = [];
	const names = new Set<string>();
	const cursors = new Set<string>();
	const flags: CacheHintFlag[] = [];
	let expectedCursor: string | null = null;
	let authFingerprint: string | null = null;
	let scope: "public" | "private" | null = null;
	let ttlMs = Number.MAX_SAFE_INTEGER;
	let totalBytes = 0;

	for (const page of pages) {
		if (
			typeof page.authFingerprint !== "string" ||
			!SHA256_HEX.test(page.authFingerprint)
		) {
			throw new CatalogError("INVALID_INPUT", "authFingerprint");
		}
		if (page.requestCursor !== expectedCursor) {
			throw new CatalogError("PAGE_GAP");
		}
		totalBytes += canonical(page.response).length;
		if (totalBytes > LIMITS.maxManifestBytes) {
			throw new CatalogError("CATALOG_TOO_LARGE");
		}
		const response = structuredClone(page.response);
		const parsed = parsePage(response);

		if (authFingerprint === null) {
			authFingerprint = page.authFingerprint;
		} else if (page.authFingerprint !== authFingerprint) {
			throw new CatalogError("AUTH_SCOPE_CHANGED");
		}
		if (scope === null) {
			scope = parsed.hints.scope;
		} else if (parsed.hints.scope !== scope) {
			throw new CatalogError("CACHE_SCOPE_CHANGED");
		}
		ttlMs = Math.min(ttlMs, parsed.hints.ttlMs);
		for (const flag of parsed.hints.flags) {
			if (!flags.includes(flag)) {
				flags.push(flag);
			}
		}

		for (const tool of parsed.tools) {
			const name = toolName(tool);
			if (names.has(name)) {
				throw new CatalogError("DUPLICATE_NAME");
			}
			names.add(name);
			tools.push(tool);
			if (tools.length > LIMITS.maxCatalogEntries) {
				throw new CatalogError("TOO_MANY_ENTRIES");
			}
		}

		if (parsed.nextCursor !== null) {
			if (cursors.has(parsed.nextCursor)) {
				throw new CatalogError("REPEATED_CURSOR");
			}
			cursors.add(parsed.nextCursor);
		}
		expectedCursor = parsed.nextCursor;
		rawPages.push(response);
		projected.push(projectRawPage(response));
	}
	if (expectedCursor !== null) {
		throw new CatalogError("PAGE_GAP", "chain ends with an unfetched cursor");
	}
	if (authFingerprint === null || scope === null) {
		throw new CatalogError("NO_PAGES");
	}

	const quarantineRequest = new Set(input.quarantinedNames ?? []);
	for (const name of quarantineRequest) {
		if (!names.has(name)) {
			throw new CatalogError("UNKNOWN_QUARANTINE");
		}
	}
	const acceptedNames: string[] = [];
	const quarantinedNames: string[] = [];
	const effectiveTools: JsonValue[] = [];
	for (const tool of tools) {
		const name = toolName(tool);
		if (quarantineRequest.has(name)) {
			quarantinedNames.push(name);
		} else {
			acceptedNames.push(name);
			effectiveTools.push(tool);
		}
	}

	const manifestDigest = await digestOf(projected);
	const effectiveSchemaDigest = await digestOf({
		projection: EFFECTIVE_PROJECTION_TAG,
		tools: effectiveTools,
	});
	const catalogVersion = nextVersion(input.previous, {
		manifestDigest,
		effectiveSchemaDigest,
	});

	const cacheObservation: CacheObservation = {
		trust: "UNTRUSTED_OBSERVATION",
		ttlMs,
		cacheScope: scope,
		flags,
	};
	const checked = validateCatalogSnapshot({
		schemaVersion: 1,
		serverId: input.serverId,
		protocolVersion: input.protocolVersion,
		rawPages,
		effectiveTools,
		receivedAtUtc: input.receivedAtUtc,
		ttlMs,
		cacheScope: scope,
		catalogVersion,
		authFingerprint,
	});
	if (!checked.ok) {
		throw new CatalogError("SNAPSHOT_INVALID", checked.reason);
	}
	return {
		snapshot: checked.value,
		manifestDigest,
		effectiveSchemaDigest,
		cacheObservation,
		acceptedNames,
		quarantinedNames,
	};
}

/**
 * Throws `REFETCH_CHANGED` when a confirming refetch differs from the first
 * fetch in content digests, server, revision, auth fingerprint or cache scope.
 */
export function assertStableRefetch(
	first: CatalogAggregate,
	second: CatalogAggregate,
): void {
	const same =
		first.manifestDigest === second.manifestDigest &&
		first.effectiveSchemaDigest === second.effectiveSchemaDigest &&
		first.snapshot.serverId === second.snapshot.serverId &&
		first.snapshot.protocolVersion === second.snapshot.protocolVersion &&
		first.snapshot.authFingerprint === second.snapshot.authFingerprint &&
		first.cacheObservation.cacheScope === second.cacheObservation.cacheScope;
	if (!same) {
		throw new CatalogError("REFETCH_CHANGED");
	}
}

/**
 * True only when both digests equal the approved ones. Cache hints are not an
 * input, so a new TTL can neither renew nor grant an approval.
 */
export function matchesApprovedCatalog(
	approved: CatalogDigests,
	candidate: CatalogDigests,
): boolean {
	return (
		approved.manifestDigest === candidate.manifestDigest &&
		approved.effectiveSchemaDigest === candidate.effectiveSchemaDigest
	);
}
