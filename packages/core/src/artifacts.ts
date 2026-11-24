/**
 * ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§6.1 normative artifacts, strict runtime validators and the mechanical
 * Draft 2020-12 JSON Schema entrypoint (SYSTEM_ARCHITECTURE ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§3.1, ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§6.1).
 *
 * Every artifact is described exactly once by a closed descriptor. The runtime
 * validator, the inferred TypeScript shape (proved equal to the declared
 * interface below) and the JSON Schema are all derived from that descriptor, so
 * there is no second hand-written schema to drift.
 *
 * Browser-safe: no `node:*` imports. Validators never mutate, copy, strip or
 * Unicode-normalize their input; a successful result carries the original
 * reference. Failure reasons contain only descriptor-derived paths, never
 * input values or input key names.
 */

import {
	type ArchiveSegmentRecord,
	DECISIONS,
	type Decision,
	EVIDENCE_TIERS,
	type EvidenceTier,
	type JsonValue,
	type KeyRotationRecord,
	type OAuthClientProfile,
	type OciLaunchSpec,
	type PendingApprovalItem,
	REVISIONS,
	type ReleaseManifest,
	type Revision,
	RISKS,
	type Risk,
	type TelemetryConfig,
	type TlsPinConfig,
	TRUST_MODES,
	type TrustMode,
} from "./contracts.js";

/* ------------------------------------------------------------------ */
/* Bounds (SYSTEM_ARCHITECTURE ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§2 / ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§3.1)                              */
/* ------------------------------------------------------------------ */

export const LIMITS = {
	maxId: 256,
	maxText: 4096,
	maxPreviewChars: 16384,
	maxPathChars: 1024,
	maxUriChars: 2048,
	maxJsonDepth: 64,
	maxCatalogPages: 64,
	maxCatalogEntries: 1000,
	maxLockEntries: 256,
	maxPolicyServers: 64,
	maxPolicyTools: 1000,
	maxCapabilities: 256,
	maxHandlePointers: 128,
	maxOrigins: 64,
	maxReceiptEvents: 10000,
	maxManifestBytes: 1048576,
	maxReceiptBytes: 8388608,
	maxPinnedKeyChars: 1024,
	maxFixtureSteps: 1000,
	maxBenchmarkSamples: 100000,
	maxScopes: 64,
	maxEntrypointArgs: 128,
	maxTlsPins: 16,
	maxApprovalTtlMs: 60000,
	maxUint32: 4294967295,
} as const;

/* ------------------------------------------------------------------ */
/* Descriptor model                                                    */
/* ------------------------------------------------------------------ */

type StringFormat =
	| "none"
	| "sha256"
	| "utc"
	| "b64url"
	| "traceparent"
	| "https"
	| "relpath";

interface StringDesc {
	readonly kind: "string";
	readonly min: number;
	readonly max: number;
	readonly maxBytes: number;
	readonly format: StringFormat;
	readonly exactBytes: number;
}
interface ConstDesc {
	readonly kind: "const";
	readonly value: string | number | boolean;
}
interface EnumDesc {
	readonly kind: "enum";
	readonly values: readonly string[];
}
interface IntDesc {
	readonly kind: "int";
	readonly min: number;
	readonly max: number;
}
interface NumberDesc {
	readonly kind: "number";
	readonly min: number;
}
interface BooleanDesc {
	readonly kind: "boolean";
}
interface NullableDesc {
	readonly kind: "nullable";
	readonly of: Desc;
}
interface ArrayDesc {
	readonly kind: "array";
	readonly items: Desc;
	readonly min: number;
	readonly max: number;
}
interface ObjectDesc {
	readonly kind: "object";
	readonly props: { readonly [key: string]: Desc };
}
interface UnionDesc {
	readonly kind: "union";
	readonly options: readonly Desc[];
}
interface JsonDesc {
	readonly kind: "json";
}

type Desc =
	| StringDesc
	| ConstDesc
	| EnumDesc
	| IntDesc
	| NumberDesc
	| BooleanDesc
	| NullableDesc
	| ArrayDesc
	| ObjectDesc
	| UnionDesc
	| JsonDesc;

type Infer<D> = D extends { readonly kind: "string" }
	? string
	: D extends { readonly kind: "const"; readonly value: infer V }
		? V
		: D extends { readonly kind: "enum"; readonly values: infer V }
			? V extends readonly string[]
				? V[number]
				: never
			: D extends { readonly kind: "int" }
				? number
				: D extends { readonly kind: "number" }
					? number
					: D extends { readonly kind: "boolean" }
						? boolean
						: D extends { readonly kind: "nullable"; readonly of: infer O }
							? Infer<O> | null
							: D extends { readonly kind: "array"; readonly items: infer I }
								? Infer<I>[]
								: D extends { readonly kind: "object"; readonly props: infer P }
									? { -readonly [K in keyof P]: Infer<P[K]> }
									: D extends {
												readonly kind: "union";
												readonly options: infer O extends readonly unknown[];
											}
										? Infer<O[number]>
										: D extends { readonly kind: "json" }
											? JsonValue
											: never;

interface StringOptions {
	min?: number;
	max: number;
	maxBytes?: number;
	format?: StringFormat;
	exactBytes?: number;
}

const strD = (o: StringOptions): StringDesc => ({
	kind: "string",
	min: o.min ?? 0,
	max: o.max,
	maxBytes: o.maxBytes ?? 0,
	format: o.format ?? "none",
	exactBytes: o.exactBytes ?? 0,
});
const lit = <const V extends string | number | boolean>(
	value: V,
): { readonly kind: "const"; readonly value: V } => ({ kind: "const", value });
const en = <const V extends readonly string[]>(
	values: V,
): { readonly kind: "enum"; readonly values: V } => ({ kind: "enum", values });
const int = (min: number, max: number): IntDesc => ({ kind: "int", min, max });
const num = (min: number): NumberDesc => ({ kind: "number", min });
const bool: BooleanDesc = { kind: "boolean" };
const json: JsonDesc = { kind: "json" };
const nullable = <const O extends Desc>(
	of: O,
): { readonly kind: "nullable"; readonly of: O } => ({ kind: "nullable", of });
const arr = <const I extends Desc>(
	items: I,
	max: number,
	min = 0,
): {
	readonly kind: "array";
	readonly items: I;
	readonly min: number;
	readonly max: number;
} => ({ kind: "array", items, min, max });
const obj = <const P extends { readonly [key: string]: Desc }>(
	props: P,
): { readonly kind: "object"; readonly props: P } => ({
	kind: "object",
	props,
});
const union = <const O extends readonly Desc[]>(
	options: O,
): { readonly kind: "union"; readonly options: O } => ({
	kind: "union",
	options,
});

/* Shared leaf descriptors. */
const idS = strD({ min: 1, max: LIMITS.maxId });
const textS = (max: number = LIMITS.maxText) => strD({ min: 0, max });
const shaS = strD({ min: 64, max: 64, format: "sha256" });
const utcS = strD({ min: 24, max: 24, format: "utc" });
const sig64S = strD({
	min: 1,
	max: 86,
	format: "b64url",
	exactBytes: 64,
});
const httpsS = strD({ min: 9, max: LIMITS.maxUriChars, format: "https" });
const pathS = strD({ min: 1, max: LIMITS.maxPathChars });
const nonNegInt = int(0, Number.MAX_SAFE_INTEGER);
const posInt = int(1, Number.MAX_SAFE_INTEGER);
const uint32 = int(0, LIMITS.maxUint32);
const one = lit(1);
const revisionD = en(REVISIONS);
const idArray = (max: number) => arr(idS, max);

const VERIFICATIONS = [
	"PENDING_EXECUTION",
	"PASSED",
	"FAILED",
	"BLOCKED_ENVIRONMENT",
] as const;
const LAYERS = [
	"BOOT",
	"PROTOCOL",
	"ATTESTATION",
	"SCHEMA",
	"POLICY",
	"AUDIT",
] as const;

/* ------------------------------------------------------------------ */
/* Descriptor-driven validation engine                                 */
/* ------------------------------------------------------------------ */

const PATTERNS: Record<Exclude<StringFormat, "none">, string> = {
	sha256: "^[0-9a-f]{64}$",
	utc: "^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}\\.\\d{3}Z$",
	b64url: "^[A-Za-z0-9_-]+$",
	traceparent: "^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$",
	https: "^https://\\S+$",
	relpath: "^(?!/)(?!.*(?:^|/)\\.{1,2}(?:/|$))(?!.*//)(?!.*/$)[^\\\\:]+$",
};

const COMPILED: Record<Exclude<StringFormat, "none">, RegExp> = {
	sha256: new RegExp(PATTERNS.sha256, "u"),
	utc: new RegExp(PATTERNS.utc, "u"),
	b64url: new RegExp(PATTERNS.b64url, "u"),
	traceparent: new RegExp(PATTERNS.traceparent, "u"),
	https: new RegExp(PATTERNS.https, "u"),
	relpath: new RegExp(PATTERNS.relpath, "u"),
};

const LONE_SURROGATE =
	/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const B64URL_ALPHABET =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

function utf8Length(s: string): number {
	let n = 0;
	for (let i = 0; i < s.length; i++) {
		const c = s.charCodeAt(i);
		if (c < 0x80) {
			n += 1;
		} else if (c < 0x800) {
			n += 2;
		} else if (c >= 0xd800 && c <= 0xdbff) {
			n += 4;
			i++;
		} else {
			n += 3;
		}
	}
	return n;
}

function hasControlCharacter(s: string): boolean {
	for (let i = 0; i < s.length; i++) {
		if (s.charCodeAt(i) < 0x20) {
			return true;
		}
	}
	return false;
}

/** Strict unpadded base64url: legal length and zero trailing bits. */
function base64urlDecodedLength(s: string): number | null {
	const rem = s.length % 4;
	if (rem === 1) {
		return null;
	}
	const last = B64URL_ALPHABET.indexOf(s.charAt(s.length - 1));
	if (last < 0) {
		return null;
	}
	if (rem === 2 && (last & 0x0f) !== 0) {
		return null;
	}
	if (rem === 3 && (last & 0x03) !== 0) {
		return null;
	}
	return Math.floor(s.length / 4) * 3 + (rem === 2 ? 1 : rem === 3 ? 2 : 0);
}

function isCanonicalUtc(s: string): boolean {
	const t = Date.parse(s);
	return !Number.isNaN(t) && new Date(t).toISOString() === s;
}

function isAllZero(hex: string): boolean {
	for (let i = 0; i < hex.length; i++) {
		if (hex.charAt(i) !== "0") {
			return false;
		}
	}
	return true;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
	if (typeof v !== "object" || v === null || Array.isArray(v)) {
		return false;
	}
	const proto = Object.getPrototypeOf(v);
	return proto === Object.prototype || proto === null;
}

interface OwnRead {
	readonly found: boolean;
	readonly value: unknown;
}

/** Reads an own data property without invoking accessors or the prototype. */
function readOwn(target: object, key: string): OwnRead {
	const d = Object.getOwnPropertyDescriptor(target, key);
	if (d === undefined) {
		return { found: false, value: undefined };
	}
	return { found: true, value: "value" in d ? d.value : undefined };
}

function checkString(d: StringDesc, v: unknown, path: string): string | null {
	if (typeof v !== "string") {
		return `${path}: expected string`;
	}
	if (v.length < d.min || v.length > d.max) {
		return `${path}: length out of bounds`;
	}
	if (LONE_SURROGATE.test(v)) {
		return `${path}: lone surrogate`;
	}
	if (d.maxBytes > 0 && utf8Length(v) > d.maxBytes) {
		return `${path}: exceeds byte limit`;
	}
	if (d.format === "none") {
		return null;
	}
	if (!COMPILED[d.format].test(v)) {
		return `${path}: invalid ${d.format} format`;
	}
	switch (d.format) {
		case "utc":
			return isCanonicalUtc(v) ? null : `${path}: invalid calendar timestamp`;
		case "b64url": {
			const decoded = base64urlDecodedLength(v);
			if (decoded === null) {
				return `${path}: non-strict base64url`;
			}
			if (d.exactBytes > 0 && decoded !== d.exactBytes) {
				return `${path}: wrong decoded length`;
			}
			return null;
		}
		case "traceparent":
			return isAllZero(v.slice(3, 35)) || isAllZero(v.slice(36, 52))
				? `${path}: zero trace or span id`
				: null;
		case "relpath":
			return hasControlCharacter(v) ? `${path}: control character` : null;
		default:
			return null;
	}
}

function checkJson(v: unknown, path: string, depth: number): string | null {
	if (v === null || typeof v === "boolean") {
		return null;
	}
	if (typeof v === "number") {
		return Number.isFinite(v) &&
			(!Number.isInteger(v) || Number.isSafeInteger(v))
			? null
			: `${path}: unsafe number`;
	}
	if (typeof v === "string") {
		return LONE_SURROGATE.test(v) ? `${path}: lone surrogate` : null;
	}
	if (depth >= LIMITS.maxJsonDepth) {
		return `${path}: nesting too deep`;
	}
	const child = `${path}/json`;
	if (Array.isArray(v)) {
		for (let i = 0; i < v.length; i++) {
			const item = readOwn(v, String(i));
			if (!item.found) {
				return `${child}: sparse array`;
			}
			const err = checkJson(item.value, child, depth + 1);
			if (err !== null) {
				return err;
			}
		}
		return null;
	}
	if (isPlainObject(v)) {
		for (const key of Reflect.ownKeys(v)) {
			if (typeof key !== "string") {
				return `${child}: symbol key`;
			}
			const err = checkJson(readOwn(v, key).value, child, depth + 1);
			if (err !== null) {
				return err;
			}
		}
		return null;
	}
	return `${path}: not a JSON value`;
}

function check(d: Desc, v: unknown, path: string): string | null {
	switch (d.kind) {
		case "string":
			return checkString(d, v, path);
		case "const":
			return v === d.value ? null : `${path}: unexpected constant`;
		case "enum":
			return typeof v === "string" && d.values.includes(v)
				? null
				: `${path}: not an allowed value`;
		case "int":
			return typeof v === "number" &&
				Number.isSafeInteger(v) &&
				v >= d.min &&
				v <= d.max
				? null
				: `${path}: expected integer in range`;
		case "number":
			return typeof v === "number" && Number.isFinite(v) && v >= d.min
				? null
				: `${path}: expected finite number in range`;
		case "boolean":
			return typeof v === "boolean" ? null : `${path}: expected boolean`;
		case "nullable":
			return v === null ? null : check(d.of, v, path);
		case "json":
			return checkJson(v, path, 0);
		case "array": {
			if (!Array.isArray(v)) {
				return `${path}: expected array`;
			}
			if (v.length < d.min || v.length > d.max) {
				return `${path}: item count out of bounds`;
			}
			for (let i = 0; i < v.length; i++) {
				const item = readOwn(v, String(i));
				if (!item.found) {
					return `${path}[${i}]: sparse array`;
				}
				const err = check(d.items, item.value, `${path}[${i}]`);
				if (err !== null) {
					return err;
				}
			}
			return null;
		}
		case "object": {
			if (!isPlainObject(v)) {
				return `${path}: expected plain object`;
			}
			for (const key of Reflect.ownKeys(v)) {
				if (typeof key !== "string" || !Object.hasOwn(d.props, key)) {
					return `${path}: unexpected property`;
				}
			}
			for (const key of Object.keys(d.props)) {
				const prop = d.props[key];
				if (prop === undefined) {
					return `${path}.${key}: undeclared`;
				}
				const read = readOwn(v, key);
				if (!read.found) {
					return `${path}.${key}: missing`;
				}
				const err = check(prop, read.value, `${path}.${key}`);
				if (err !== null) {
					return err;
				}
			}
			return null;
		}
		case "union": {
			for (const option of d.options) {
				if (check(option, v, path) === null) {
					return null;
				}
			}
			return `${path}: matches no variant`;
		}
		default:
			return assertNever(d);
	}
}

function assertNever(value: never): never {
	throw new Error(`unreachable descriptor ${JSON.stringify(value)}`);
}

export type ValidationResult<T> =
	| { readonly ok: true; readonly value: T }
	| { readonly ok: false; readonly reason: string };

function conforms<T>(
	value: unknown,
	structuralError: string | null,
): value is T {
	return structuralError === null;
}

/**
 * Descriptor-agnostic core of `run`. `T` is bound to `Infer<D>` only by the
 * public `run` signature below, so the recursive `Infer` type is never
 * instantiated against the generic `Desc` constraint here (TS2589).
 */
function runDescribed<T>(
	descriptor: Desc,
	input: unknown,
	cross: (value: T) => string | null,
): ValidationResult<T> {
	const structural = check(descriptor, input, "$");
	if (!conforms<T>(input, structural)) {
		return { ok: false, reason: (structural ?? "$: invalid").slice(0, 256) };
	}
	const semantic = cross(input);
	if (semantic !== null) {
		return { ok: false, reason: semantic.slice(0, 256) };
	}
	return { ok: true, value: input };
}

const run: <D extends Desc>(
	descriptor: D,
	input: unknown,
	cross: (value: Infer<D>) => string | null,
) => ValidationResult<Infer<D>> = runDescribed;

const noCross = (_value: unknown): null => null;

/* ------------------------------------------------------------------ */
/* ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§6.1 artifact interfaces                                            */
/* ------------------------------------------------------------------ */

export interface Signature {
	algorithm: "Ed25519";
	keyId: string;
	valueBase64url: string;
}
export interface PublisherClaim {
	schemaVersion: 1;
	serverId: string;
	protocolVersion: Revision;
	manifestDigest: string;
	launchProfileDigest: string;
	artifactVersion: string;
	keyId: string;
}
export interface LockEntry {
	schemaVersion: 1;
	serverId: string;
	protocolVersion: Revision;
	manifestDigest: string;
	effectiveSchemaDigest: string;
	launchProfileDigest: string;
	catalogVersion: number;
	ttlMs: number;
	cacheScope: "public" | "private";
	authFingerprint: string;
	publisherIdentity: {
		status: "VERIFIED" | "UNVERIFIED";
		claim: PublisherClaim | null;
		signature: Signature | null;
	};
	operatorApproval: {
		approvalStatus: "APPROVED";
		approvedAtUtc: string;
		keyId: string;
	};
	operatorSignature: Signature;
}
export interface LockFile {
	schemaVersion: 1;
	entries: LockEntry[];
}
export interface CatalogSnapshot {
	schemaVersion: 1;
	serverId: string;
	protocolVersion: Revision;
	rawPages: JsonValue[];
	effectiveTools: JsonValue[];
	receivedAtUtc: string;
	ttlMs: number;
	cacheScope: "public" | "private";
	catalogVersion: number;
	authFingerprint: string;
}
export interface PolicyProfile {
	schemaVersion: 1;
	profileId: string;
	policyVersion: string;
	trustMode: TrustMode;
	profileCapabilities: string[];
	servers: {
		serverId: string;
		capabilities: string[];
		tools: {
			method: string;
			name: string;
			risks: Risk[];
			requiredCapabilities: string[];
			hardDeny: boolean;
		}[];
		handlePointers: string[];
	}[];
	allowedOrigins: string[];
	keyId: string;
	signature: Signature;
}
export interface ApprovalClaims {
	schemaVersion: 1;
	principalId: string;
	contextId: string;
	agentRunId: string;
	serverId: string;
	approvedAction: string;
	targetToolName: string;
	canonicalArgumentsSha256: string;
	catalogDigest: string;
	policyVersion: string;
	contextVersion: number;
	nonce: string;
	issuedAtUtc: string;
	expiresAtUtc: string;
	keyId: string;
}
export interface ScopedApprovalToken {
	claims: ApprovalClaims;
	signature: Signature;
}
export interface SecurityEvent {
	schemaVersion: 1;
	event_id: string;
	logId: string;
	seq: number;
	contextId: string | null;
	agentRunId: string | null;
	serverId: string | null;
	operationId: string | null;
	occurredAtUtc: string;
	layer: "BOOT" | "PROTOCOL" | "ATTESTATION" | "SCHEMA" | "POLICY" | "AUDIT";
	decision: Decision;
	reason: string;
	method: string | null;
	name: string | null;
	payloadSha256: string | null;
	traceparent: string | null;
	scenario: string | null;
	source_reference: string | null;
	execution_mode: "SYNTHETIC_REPRODUCTION" | "LIVE_INTERCEPTION";
	is_real_interception: boolean;
	latency_ms: number | null;
	verification:
		| "PENDING_EXECUTION"
		| "PASSED"
		| "FAILED"
		| "BLOCKED_ENVIRONMENT";
	evidenceTier: EvidenceTier;
}
export interface Checkpoint {
	schemaVersion: 1;
	receiptId: string;
	logId: string;
	firstSeq: 1;
	lastSeq: number;
	eventCount: number;
	genesisDigest: string;
	headDigest: string;
	createdAtUtc: string;
	keyId: string;
}
export interface PublicReceipt {
	schemaVersion: 1;
	checkpoint: Checkpoint;
	events: SecurityEvent[];
	signature: Signature;
}
export interface VerificationReport {
	schemaVersion: 1;
	status:
		| "SIGNATURE_AND_CHAIN_VALID"
		| "INVALID"
		| "UNTRUSTED_KEY"
		| "UNSUPPORTED_CRYPTO";
	reason: string;
	verifiedEvents: number;
	keyId: string | null;
	freshness: "NOT_EXTERNALLY_ANCHORED";
}
export type WorkerRequest =
	| { requestId: string; type: "INSPECT"; manifestText: string }
	| { requestId: string; type: "RUN_FIXTURE"; fixtureId: string; seed: number }
	| {
			requestId: string;
			type: "VERIFY";
			receiptText: string;
			pinnedSpkiBase64url: string;
	  }
	| { requestId: string; type: "RESET" };
export type WorkerResponse =
	| { requestId: string; ok: true; data: JsonValue }
	| { requestId: string; ok: false; reason: string };
export interface Fixture {
	schemaVersion: 1;
	event_id: string;
	scenario: string;
	source_reference: string | null;
	execution_mode: "SYNTHETIC_REPRODUCTION";
	is_real_interception: false;
	latency_ms: number | null;
	verification:
		| "PENDING_EXECUTION"
		| "PASSED"
		| "FAILED"
		| "BLOCKED_ENVIRONMENT";
	evidenceTier: EvidenceTier;
	requestSequence: JsonValue[];
	expectedDecisions: Decision[];
}
export interface BenchmarkReport {
	schemaVersion: 1;
	runId: string;
	startedAtUtc: string;
	runtime: string;
	os: string;
	cpu: string;
	seed: number;
	warmupCount: number;
	sampleCount: number;
	stageLatencies: {
		stage: "TOTAL" | "JCS_HASH" | "POLICY";
		p50Ms: number;
		p95Ms: number;
		p99Ms: number;
	}[];
	attacks: { attempted: number; prevented: number; ratio: number | null };
	benign: {
		attempted: number;
		blocked: number;
		falsePositiveRate: number | null;
	};
	properties: {
		numRuns: number;
		seed: number;
		failures: number;
		counterexamplePath: string | null;
	};
	rawSamplesMs: number[];
}

/* ------------------------------------------------------------------ */
/* Closed descriptors                                                  */
/* ------------------------------------------------------------------ */

const signatureD = obj({
	algorithm: lit("Ed25519"),
	keyId: idS,
	valueBase64url: sig64S,
});
const publisherClaimD = obj({
	schemaVersion: one,
	serverId: idS,
	protocolVersion: revisionD,
	manifestDigest: shaS,
	launchProfileDigest: shaS,
	artifactVersion: idS,
	keyId: idS,
});
const cacheScopeD = en(["public", "private"] as const);
const lockEntryD = obj({
	schemaVersion: one,
	serverId: idS,
	protocolVersion: revisionD,
	manifestDigest: shaS,
	effectiveSchemaDigest: shaS,
	launchProfileDigest: shaS,
	catalogVersion: posInt,
	ttlMs: nonNegInt,
	cacheScope: cacheScopeD,
	authFingerprint: shaS,
	publisherIdentity: obj({
		status: en(["VERIFIED", "UNVERIFIED"] as const),
		claim: nullable(publisherClaimD),
		signature: nullable(signatureD),
	}),
	operatorApproval: obj({
		approvalStatus: lit("APPROVED"),
		approvedAtUtc: utcS,
		keyId: idS,
	}),
	operatorSignature: signatureD,
});
const lockFileD = obj({
	schemaVersion: one,
	entries: arr(lockEntryD, LIMITS.maxLockEntries),
});
const catalogSnapshotD = obj({
	schemaVersion: one,
	serverId: idS,
	protocolVersion: revisionD,
	rawPages: arr(json, LIMITS.maxCatalogPages),
	effectiveTools: arr(json, LIMITS.maxCatalogEntries),
	receivedAtUtc: utcS,
	ttlMs: nonNegInt,
	cacheScope: cacheScopeD,
	catalogVersion: posInt,
	authFingerprint: shaS,
});
const policyProfileD = obj({
	schemaVersion: one,
	profileId: idS,
	policyVersion: idS,
	trustMode: en(TRUST_MODES),
	profileCapabilities: idArray(LIMITS.maxCapabilities),
	servers: arr(
		obj({
			serverId: idS,
			capabilities: idArray(LIMITS.maxCapabilities),
			tools: arr(
				obj({
					method: idS,
					name: idS,
					risks: arr(en(RISKS), RISKS.length),
					requiredCapabilities: idArray(LIMITS.maxCapabilities),
					hardDeny: bool,
				}),
				LIMITS.maxPolicyTools,
			),
			handlePointers: idArray(LIMITS.maxHandlePointers),
		}),
		LIMITS.maxPolicyServers,
	),
	allowedOrigins: idArray(LIMITS.maxOrigins),
	keyId: idS,
	signature: signatureD,
});
const approvalClaimsD = obj({
	schemaVersion: one,
	principalId: idS,
	contextId: idS,
	agentRunId: idS,
	serverId: idS,
	approvedAction: idS,
	targetToolName: idS,
	canonicalArgumentsSha256: shaS,
	catalogDigest: shaS,
	policyVersion: idS,
	contextVersion: nonNegInt,
	nonce: idS,
	issuedAtUtc: utcS,
	expiresAtUtc: utcS,
	keyId: idS,
});
const scopedApprovalTokenD = obj({
	claims: approvalClaimsD,
	signature: signatureD,
});
const securityEventD = obj({
	schemaVersion: one,
	event_id: idS,
	logId: idS,
	seq: posInt,
	contextId: nullable(idS),
	agentRunId: nullable(idS),
	serverId: nullable(idS),
	operationId: nullable(idS),
	occurredAtUtc: utcS,
	layer: en(LAYERS),
	decision: en(DECISIONS),
	reason: textS(),
	method: nullable(idS),
	name: nullable(idS),
	payloadSha256: nullable(shaS),
	traceparent: nullable(strD({ min: 55, max: 55, format: "traceparent" })),
	scenario: nullable(idS),
	source_reference: nullable(textS(LIMITS.maxPathChars)),
	execution_mode: en(["SYNTHETIC_REPRODUCTION", "LIVE_INTERCEPTION"] as const),
	is_real_interception: bool,
	latency_ms: nullable(num(0)),
	verification: en(VERIFICATIONS),
	evidenceTier: en(EVIDENCE_TIERS),
});
const checkpointD = obj({
	schemaVersion: one,
	receiptId: idS,
	logId: idS,
	firstSeq: lit(1),
	lastSeq: posInt,
	eventCount: posInt,
	genesisDigest: shaS,
	headDigest: shaS,
	createdAtUtc: utcS,
	keyId: idS,
});
const publicReceiptD = obj({
	schemaVersion: one,
	checkpoint: checkpointD,
	events: arr(securityEventD, LIMITS.maxReceiptEvents),
	signature: signatureD,
});
const verificationReportD = obj({
	schemaVersion: one,
	status: en([
		"SIGNATURE_AND_CHAIN_VALID",
		"INVALID",
		"UNTRUSTED_KEY",
		"UNSUPPORTED_CRYPTO",
	] as const),
	reason: textS(),
	verifiedEvents: nonNegInt,
	keyId: nullable(idS),
	freshness: lit("NOT_EXTERNALLY_ANCHORED"),
});
const workerRequestD = union([
	obj({
		requestId: idS,
		type: lit("INSPECT"),
		manifestText: strD({
			max: LIMITS.maxManifestBytes,
			maxBytes: LIMITS.maxManifestBytes,
		}),
	}),
	obj({
		requestId: idS,
		type: lit("RUN_FIXTURE"),
		fixtureId: idS,
		seed: uint32,
	}),
	obj({
		requestId: idS,
		type: lit("VERIFY"),
		receiptText: strD({
			max: LIMITS.maxReceiptBytes,
			maxBytes: LIMITS.maxReceiptBytes,
		}),
		pinnedSpkiBase64url: strD({
			min: 1,
			max: LIMITS.maxPinnedKeyChars,
			format: "b64url",
		}),
	}),
	obj({ requestId: idS, type: lit("RESET") }),
]);
const workerResponseD = union([
	obj({ requestId: idS, ok: lit(true), data: json }),
	obj({ requestId: idS, ok: lit(false), reason: textS() }),
]);
const fixtureD = obj({
	schemaVersion: one,
	event_id: idS,
	scenario: idS,
	source_reference: nullable(textS(LIMITS.maxPathChars)),
	execution_mode: lit("SYNTHETIC_REPRODUCTION"),
	is_real_interception: lit(false),
	latency_ms: nullable(num(0)),
	verification: en(VERIFICATIONS),
	evidenceTier: en(EVIDENCE_TIERS),
	requestSequence: arr(json, LIMITS.maxFixtureSteps),
	expectedDecisions: arr(en(DECISIONS), LIMITS.maxFixtureSteps),
});
const benchmarkReportD = obj({
	schemaVersion: one,
	runId: idS,
	startedAtUtc: utcS,
	runtime: idS,
	os: idS,
	cpu: idS,
	seed: uint32,
	warmupCount: nonNegInt,
	sampleCount: nonNegInt,
	stageLatencies: arr(
		obj({
			stage: en(["TOTAL", "JCS_HASH", "POLICY"] as const),
			p50Ms: num(0),
			p95Ms: num(0),
			p99Ms: num(0),
		}),
		3,
	),
	attacks: obj({
		attempted: nonNegInt,
		prevented: nonNegInt,
		ratio: nullable(num(0)),
	}),
	benign: obj({
		attempted: nonNegInt,
		blocked: nonNegInt,
		falsePositiveRate: nullable(num(0)),
	}),
	properties: obj({
		numRuns: nonNegInt,
		seed: uint32,
		failures: nonNegInt,
		counterexamplePath: nullable(textS(LIMITS.maxPathChars)),
	}),
	rawSamplesMs: arr(num(0), LIMITS.maxBenchmarkSamples),
});

/* Target 1 additive artifacts (ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§3.1 declarations, closed per ÃƒÆ’Ã¢â‚¬Å¡Ãƒâ€šÃ‚Â§6.1). */
const ociLaunchSpecD = obj({
	schemaVersion: one,
	imageRef: strD({ min: 1, max: 512 }),
	imageDigestSha256: shaS,
	readOnlyRootfs: lit(true),
	dropCapabilities: lit("ALL"),
	networkMode: en(["none", "egress_reviewed"] as const),
	entrypointArgs: arr(textS(LIMITS.maxPathChars), LIMITS.maxEntrypointArgs),
});
const tlsPinConfigD = obj({
	schemaVersion: one,
	origin: httpsS,
	caBundlePemPath: nullable(pathS),
	pinnedSpkiSha256: arr(shaS, LIMITS.maxTlsPins, 1),
	clientCertPath: nullable(pathS),
	clientKeyPath: nullable(pathS),
});
const oauthClientProfileD = obj({
	schemaVersion: one,
	serverId: idS,
	issuerUri: httpsS,
	authorizationEndpoint: httpsS,
	tokenEndpoint: httpsS,
	clientId: idS,
	audience: strD({ min: 1, max: LIMITS.maxUriChars }),
	scopes: arr(idS, LIMITS.maxScopes),
	redirectPort: int(1, 65535),
});
const keyRotationRecordD = obj({
	schemaVersion: one,
	rotationId: idS,
	role: en([
		"publisher",
		"operator",
		"receipt",
		"approval",
		"log_hmac",
		"cache_hmac",
	] as const),
	previousKeyId: idS,
	nextKeyId: idS,
	rolloverDigest: shaS,
	rotatedAtUtc: utcS,
});
const archiveSegmentRecordD = obj({
	schemaVersion: one,
	segmentId: idS,
	logId: idS,
	firstSeq: posInt,
	lastSeq: posInt,
	headDigest: shaS,
	archiveSha256: shaS,
	archiveRelPath: strD({
		min: 1,
		max: LIMITS.maxPathChars,
		format: "relpath",
	}),
	createdAtUtc: utcS,
});
const pendingApprovalItemD = obj({
	schemaVersion: one,
	requestId: idS,
	contextId: idS,
	serverId: idS,
	toolName: idS,
	argumentsSha256: shaS,
	escapedPreview: textS(LIMITS.maxPreviewChars),
	status: en(["PENDING", "APPROVED", "DENIED", "EXPIRED"] as const),
	createdAtUtc: utcS,
	expiresAtUtc: utcS,
	decidedAtUtc: nullable(utcS),
});
const telemetryConfigD = obj({
	schemaVersion: one,
	otlpEndpoint: nullable(strD({ min: 1, max: LIMITS.maxUriChars })),
	prometheusEnabled: bool,
	siemSinkMode: en(["DISABLED", "JSONL", "SYSLOG", "WEBHOOK"] as const),
	siemTarget: nullable(strD({ min: 1, max: LIMITS.maxUriChars })),
});
const releaseManifestD = obj({
	schemaVersion: one,
	version: idS,
	createdAtUtc: utcS,
	tarballSha256: shaS,
	sbomSha256: shaS,
	keyId: idS,
	signatureValueBase64url: strD({
		min: 1,
		max: LIMITS.maxPinnedKeyChars,
		format: "b64url",
	}),
});

/* ------------------------------------------------------------------ */
/* Compile-time proof: descriptor-inferred shape === declared contract */
/* ------------------------------------------------------------------ */

type Equal<A, B> =
	(<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2
		? true
		: false;
type Expect<T extends true> = T;

export type ArtifactSyncProofs = [
	Expect<Equal<Infer<typeof signatureD>, Signature>>,
	Expect<Equal<Infer<typeof publisherClaimD>, PublisherClaim>>,
	Expect<Equal<Infer<typeof lockEntryD>, LockEntry>>,
	Expect<Equal<Infer<typeof lockFileD>, LockFile>>,
	Expect<Equal<Infer<typeof catalogSnapshotD>, CatalogSnapshot>>,
	Expect<Equal<Infer<typeof policyProfileD>, PolicyProfile>>,
	Expect<Equal<Infer<typeof approvalClaimsD>, ApprovalClaims>>,
	Expect<Equal<Infer<typeof scopedApprovalTokenD>, ScopedApprovalToken>>,
	Expect<Equal<Infer<typeof securityEventD>, SecurityEvent>>,
	Expect<Equal<Infer<typeof checkpointD>, Checkpoint>>,
	Expect<Equal<Infer<typeof publicReceiptD>, PublicReceipt>>,
	Expect<Equal<Infer<typeof verificationReportD>, VerificationReport>>,
	Expect<Equal<Infer<typeof workerRequestD>, WorkerRequest>>,
	Expect<Equal<Infer<typeof workerResponseD>, WorkerResponse>>,
	Expect<Equal<Infer<typeof fixtureD>, Fixture>>,
	Expect<Equal<Infer<typeof benchmarkReportD>, BenchmarkReport>>,
	Expect<Equal<Infer<typeof ociLaunchSpecD>, OciLaunchSpec>>,
	Expect<Equal<Infer<typeof tlsPinConfigD>, TlsPinConfig>>,
	Expect<Equal<Infer<typeof oauthClientProfileD>, OAuthClientProfile>>,
	Expect<Equal<Infer<typeof keyRotationRecordD>, KeyRotationRecord>>,
	Expect<Equal<Infer<typeof archiveSegmentRecordD>, ArchiveSegmentRecord>>,
	Expect<Equal<Infer<typeof pendingApprovalItemD>, PendingApprovalItem>>,
	Expect<Equal<Infer<typeof telemetryConfigD>, TelemetryConfig>>,
	Expect<Equal<Infer<typeof releaseManifestD>, ReleaseManifest>>,
];

/* ------------------------------------------------------------------ */
/* Cross-field invariants                                              */
/* ------------------------------------------------------------------ */

function crossApprovalClaims(c: ApprovalClaims): string | null {
	const ttl = Date.parse(c.expiresAtUtc) - Date.parse(c.issuedAtUtc);
	return ttl > 0 && ttl <= LIMITS.maxApprovalTtlMs
		? null
		: "$.expiresAtUtc: approval window must be 1..60000 ms";
}

function crossLockEntry(e: LockEntry, at = "$"): string | null {
	const identity = e.publisherIdentity;
	if (identity.status === "VERIFIED") {
		const { claim, signature } = identity;
		if (claim === null || signature === null) {
			return `${at}.publisherIdentity: VERIFIED requires claim and signature`;
		}
		if (
			claim.serverId !== e.serverId ||
			claim.protocolVersion !== e.protocolVersion ||
			claim.manifestDigest !== e.manifestDigest ||
			claim.launchProfileDigest !== e.launchProfileDigest
		) {
			return `${at}.publisherIdentity.claim: not bound to lock entry`;
		}
		if (claim.keyId !== signature.keyId) {
			return `${at}.publisherIdentity: claim keyId differs from signature keyId`;
		}
	}
	if (e.operatorApproval.keyId !== e.operatorSignature.keyId) {
		return `${at}.operatorApproval: keyId differs from operatorSignature keyId`;
	}
	return null;
}

function crossSecurityEvent(e: SecurityEvent, at = "$"): string | null {
	return e.execution_mode === "SYNTHETIC_REPRODUCTION" && e.is_real_interception
		? `${at}.is_real_interception: synthetic events are never real interception`
		: null;
}

function crossCheckpoint(c: Checkpoint, at = "$"): string | null {
	return c.eventCount === c.lastSeq - c.firstSeq + 1
		? null
		: `${at}.eventCount: must equal lastSeq - firstSeq + 1`;
}

function crossPublicReceipt(r: PublicReceipt): string | null {
	const cp = crossCheckpoint(r.checkpoint, "$.checkpoint");
	if (cp !== null) {
		return cp;
	}
	if (r.events.length !== r.checkpoint.eventCount) {
		return "$.events: count differs from checkpoint eventCount";
	}
	for (let i = 0; i < r.events.length; i++) {
		const event = r.events[i];
		if (event === undefined) {
			return `$.events[${i}]: missing`;
		}
		if (event.seq !== i + 1) {
			return `$.events[${i}].seq: events must be contiguous from 1`;
		}
		if (event.logId !== r.checkpoint.logId) {
			return `$.events[${i}].logId: differs from checkpoint logId`;
		}
		const semantic = crossSecurityEvent(event, `$.events[${i}]`);
		if (semantic !== null) {
			return semantic;
		}
	}
	return r.signature.keyId === r.checkpoint.keyId
		? null
		: "$.signature.keyId: differs from checkpoint keyId";
}

function crossBenchmark(b: BenchmarkReport): string | null {
	const seen = new Set<string>();
	for (let i = 0; i < b.stageLatencies.length; i++) {
		const stage = b.stageLatencies[i];
		if (stage === undefined) {
			return `$.stageLatencies[${i}]: missing`;
		}
		if (seen.has(stage.stage)) {
			return `$.stageLatencies[${i}].stage: duplicate stage`;
		}
		seen.add(stage.stage);
		if (stage.p50Ms > stage.p95Ms || stage.p95Ms > stage.p99Ms) {
			return `$.stageLatencies[${i}]: quantiles must be ordered`;
		}
	}
	const ratioError = (
		attempted: number,
		part: number,
		ratio: number | null,
		at: string,
	): string | null => {
		if (part > attempted) {
			return `${at}: count exceeds attempted`;
		}
		if (attempted === 0) {
			return ratio === null
				? null
				: `${at}: ratio must be null without denominator`;
		}
		return ratio !== null && Math.abs(ratio - part / attempted) <= 1e-9
			? null
			: `${at}: ratio inconsistent with counts`;
	};
	return (
		ratioError(
			b.attacks.attempted,
			b.attacks.prevented,
			b.attacks.ratio,
			"$.attacks",
		) ??
		ratioError(
			b.benign.attempted,
			b.benign.blocked,
			b.benign.falsePositiveRate,
			"$.benign",
		)
	);
}

/* ------------------------------------------------------------------ */
/* Public validators                                                   */
/* ------------------------------------------------------------------ */

export const validateSignature = (v: unknown): ValidationResult<Signature> =>
	run(signatureD, v, noCross);
export const validatePublisherClaim = (
	v: unknown,
): ValidationResult<PublisherClaim> => run(publisherClaimD, v, noCross);
export const validateLockEntry = (v: unknown): ValidationResult<LockEntry> =>
	run(lockEntryD, v, (e) => crossLockEntry(e));
export const validateLockFile = (v: unknown): ValidationResult<LockFile> =>
	run(lockFileD, v, (f) => {
		for (let i = 0; i < f.entries.length; i++) {
			const entry = f.entries[i];
			const error =
				entry === undefined
					? "missing"
					: crossLockEntry(entry, `$.entries[${i}]`);
			if (error !== null) {
				return error;
			}
		}
		return null;
	});
export const validateCatalogSnapshot = (
	v: unknown,
): ValidationResult<CatalogSnapshot> => run(catalogSnapshotD, v, noCross);
export const validatePolicyProfile = (
	v: unknown,
): ValidationResult<PolicyProfile> =>
	run(policyProfileD, v, (p) =>
		p.keyId === p.signature.keyId
			? null
			: "$.keyId: differs from signature keyId",
	);
export const validateApprovalClaims = (
	v: unknown,
): ValidationResult<ApprovalClaims> =>
	run(approvalClaimsD, v, crossApprovalClaims);
export const validateScopedApprovalToken = (
	v: unknown,
): ValidationResult<ScopedApprovalToken> =>
	run(scopedApprovalTokenD, v, (t) =>
		t.claims.keyId !== t.signature.keyId
			? "$.signature.keyId: differs from claims keyId"
			: crossApprovalClaims(t.claims),
	);
export const validateSecurityEvent = (
	v: unknown,
): ValidationResult<SecurityEvent> =>
	run(securityEventD, v, (e) => crossSecurityEvent(e));
export const validateCheckpoint = (v: unknown): ValidationResult<Checkpoint> =>
	run(checkpointD, v, (c) => crossCheckpoint(c));
export const validatePublicReceipt = (
	v: unknown,
): ValidationResult<PublicReceipt> =>
	run(publicReceiptD, v, crossPublicReceipt);
export const validateVerificationReport = (
	v: unknown,
): ValidationResult<VerificationReport> =>
	run(verificationReportD, v, (r) =>
		r.status === "SIGNATURE_AND_CHAIN_VALID" && r.keyId === null
			? "$.keyId: a valid report must name the verified key"
			: null,
	);
export const validateWorkerRequest = (
	v: unknown,
): ValidationResult<WorkerRequest> => run(workerRequestD, v, noCross);
export const validateWorkerResponse = (
	v: unknown,
): ValidationResult<WorkerResponse> => run(workerResponseD, v, noCross);
export const validateFixture = (v: unknown): ValidationResult<Fixture> =>
	run(fixtureD, v, (f) =>
		f.verification === "PENDING_EXECUTION" && f.latency_ms !== null
			? "$.latency_ms: must be null until executed"
			: null,
	);
export const validateBenchmarkReport = (
	v: unknown,
): ValidationResult<BenchmarkReport> =>
	run(benchmarkReportD, v, crossBenchmark);

export const validateOciLaunchSpec = (
	v: unknown,
): ValidationResult<OciLaunchSpec> =>
	run(ociLaunchSpecD, v, (s) =>
		s.imageRef.endsWith(`@sha256:${s.imageDigestSha256}`)
			? null
			: "$.imageRef: must be pinned to imageDigestSha256",
	);
export const validateTlsPinConfig = (
	v: unknown,
): ValidationResult<TlsPinConfig> => run(tlsPinConfigD, v, noCross);
export const validateOAuthClientProfile = (
	v: unknown,
): ValidationResult<OAuthClientProfile> => run(oauthClientProfileD, v, noCross);
export const validateKeyRotationRecord = (
	v: unknown,
): ValidationResult<KeyRotationRecord> =>
	run(keyRotationRecordD, v, (r) =>
		r.previousKeyId === r.nextKeyId
			? "$.nextKeyId: must differ from previousKeyId"
			: null,
	);
export const validateArchiveSegmentRecord = (
	v: unknown,
): ValidationResult<ArchiveSegmentRecord> =>
	run(archiveSegmentRecordD, v, (r) =>
		r.lastSeq >= r.firstSeq ? null : "$.lastSeq: must be >= firstSeq",
	);
export const validatePendingApprovalItem = (
	v: unknown,
): ValidationResult<PendingApprovalItem> =>
	run(pendingApprovalItemD, v, (p) => {
		if (Date.parse(p.expiresAtUtc) <= Date.parse(p.createdAtUtc)) {
			return "$.expiresAtUtc: must be after createdAtUtc";
		}
		if (p.status === "PENDING" && p.decidedAtUtc !== null) {
			return "$.decidedAtUtc: must be null while PENDING";
		}
		if (
			(p.status === "APPROVED" || p.status === "DENIED") &&
			p.decidedAtUtc === null
		) {
			return "$.decidedAtUtc: required once decided";
		}
		return null;
	});
export const validateTelemetryConfig = (
	v: unknown,
): ValidationResult<TelemetryConfig> =>
	run(telemetryConfigD, v, (t) =>
		(t.siemSinkMode === "DISABLED") === (t.siemTarget === null)
			? null
			: "$.siemTarget: required exactly when a SIEM sink is enabled",
	);
export const validateReleaseManifest = (
	v: unknown,
): ValidationResult<ReleaseManifest> => run(releaseManifestD, v, noCross);

/* ------------------------------------------------------------------ */
/* Mechanical Draft 2020-12 JSON Schema generation                     */
/* ------------------------------------------------------------------ */

export type JsonSchema = { [key: string]: JsonValue };

const JSON_VALUE_REF = "#/$defs/JsonValue";

const JSON_VALUE_SCHEMA: JsonSchema = {
	anyOf: [
		{ type: "null" },
		{ type: "boolean" },
		{ type: "number" },
		{ type: "string" },
		{ type: "array", items: { $ref: JSON_VALUE_REF } },
		{ type: "object", additionalProperties: { $ref: JSON_VALUE_REF } },
	],
};

function containsJson(d: Desc): boolean {
	switch (d.kind) {
		case "json":
			return true;
		case "nullable":
			return containsJson(d.of);
		case "array":
			return containsJson(d.items);
		case "object":
			return Object.values(d.props).some(containsJson);
		case "union":
			return d.options.some(containsJson);
		default:
			return false;
	}
}

function schemaNode(d: Desc): JsonSchema {
	switch (d.kind) {
		case "string": {
			const node: JsonSchema = { type: "string" };
			if (d.exactBytes > 0) {
				const chars = Math.ceil((d.exactBytes * 4) / 3);
				node.minLength = chars;
				node.maxLength = chars;
			} else {
				node.minLength = d.min;
				node.maxLength = d.max;
			}
			if (d.format !== "none") {
				node.pattern = PATTERNS[d.format];
			}
			return node;
		}
		case "const":
			return { const: d.value };
		case "enum":
			return { enum: [...d.values] };
		case "int":
			return { type: "integer", minimum: d.min, maximum: d.max };
		case "number":
			return { type: "number", minimum: d.min };
		case "boolean":
			return { type: "boolean" };
		case "nullable":
			return { anyOf: [{ type: "null" }, schemaNode(d.of)] };
		case "json":
			return { $ref: JSON_VALUE_REF };
		case "array":
			return {
				type: "array",
				items: schemaNode(d.items),
				minItems: d.min,
				maxItems: d.max,
			};
		case "object": {
			const properties: JsonSchema = {};
			for (const key of Object.keys(d.props)) {
				const prop = d.props[key];
				if (prop !== undefined) {
					properties[key] = schemaNode(prop);
				}
			}
			return {
				type: "object",
				properties,
				required: Object.keys(d.props),
				additionalProperties: false,
			};
		}
		case "union":
			return { anyOf: d.options.map(schemaNode) };
		default:
			return assertNever(d);
	}
}

/**
 * Derives a Draft 2020-12 schema from a closed descriptor. Cross-field
 * invariants (counts, bindings, ordering, calendar validity, strict base64url
 * trailing bits) are enforced only by the runtime validators.
 */
export function toJsonSchema(descriptor: Desc): JsonSchema {
	const schema: JsonSchema = {
		$schema: "https://json-schema.org/draft/2020-12/schema",
		...schemaNode(descriptor),
	};
	if (containsJson(descriptor)) {
		schema.$defs = { JsonValue: JSON_VALUE_SCHEMA };
	}
	return schema;
}

export const artifactDescriptors = {
	Signature: signatureD,
	PublisherClaim: publisherClaimD,
	LockEntry: lockEntryD,
	LockFile: lockFileD,
	CatalogSnapshot: catalogSnapshotD,
	PolicyProfile: policyProfileD,
	ApprovalClaims: approvalClaimsD,
	ScopedApprovalToken: scopedApprovalTokenD,
	SecurityEvent: securityEventD,
	Checkpoint: checkpointD,
	PublicReceipt: publicReceiptD,
	VerificationReport: verificationReportD,
	WorkerRequest: workerRequestD,
	WorkerResponse: workerResponseD,
	Fixture: fixtureD,
	BenchmarkReport: benchmarkReportD,
	PendingApprovalItem: pendingApprovalItemD,
	ArchiveSegmentRecord: archiveSegmentRecordD,
	KeyRotationRecord: keyRotationRecordD,
	ReleaseManifest: releaseManifestD,
	OciLaunchSpec: ociLaunchSpecD,
	TlsPinConfig: tlsPinConfigD,
	OAuthClientProfile: oauthClientProfileD,
	TelemetryConfig: telemetryConfigD,
} as const;

export type ArtifactName = keyof typeof artifactDescriptors;

export const artifactJsonSchemas: Record<ArtifactName, JsonSchema> = {
	Signature: toJsonSchema(signatureD),
	PublisherClaim: toJsonSchema(publisherClaimD),
	LockEntry: toJsonSchema(lockEntryD),
	LockFile: toJsonSchema(lockFileD),
	CatalogSnapshot: toJsonSchema(catalogSnapshotD),
	PolicyProfile: toJsonSchema(policyProfileD),
	ApprovalClaims: toJsonSchema(approvalClaimsD),
	ScopedApprovalToken: toJsonSchema(scopedApprovalTokenD),
	SecurityEvent: toJsonSchema(securityEventD),
	Checkpoint: toJsonSchema(checkpointD),
	PublicReceipt: toJsonSchema(publicReceiptD),
	VerificationReport: toJsonSchema(verificationReportD),
	WorkerRequest: toJsonSchema(workerRequestD),
	WorkerResponse: toJsonSchema(workerResponseD),
	Fixture: toJsonSchema(fixtureD),
	BenchmarkReport: toJsonSchema(benchmarkReportD),
	PendingApprovalItem: toJsonSchema(pendingApprovalItemD),
	ArchiveSegmentRecord: toJsonSchema(archiveSegmentRecordD),
	KeyRotationRecord: toJsonSchema(keyRotationRecordD),
	ReleaseManifest: toJsonSchema(releaseManifestD),
	OciLaunchSpec: toJsonSchema(ociLaunchSpecD),
	TlsPinConfig: toJsonSchema(tlsPinConfigD),
	OAuthClientProfile: toJsonSchema(oauthClientProfileD),
	TelemetryConfig: toJsonSchema(telemetryConfigD),
};

/** Minimal complete receipt entrypoint, generated from the closed descriptors. */
export const publicReceiptJsonSchema: JsonSchema =
	artifactJsonSchemas.PublicReceipt;
