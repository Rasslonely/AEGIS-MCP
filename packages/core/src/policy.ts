/**
 * Signed policy verification and deny-first evaluation
 * (SYSTEM_ARCHITECTURE Â§3.4, Â§3.7, Phase 08-02).
 *
 * Browser-safe: no `node:*` imports and nothing imported from the host package.
 *
 * Trust model:
 * - `verifyPolicyProfile` is the only way to obtain a `VerifiedPolicy`. It
 *   verifies an Ed25519 signature under domain `AEGIS-POLICY-v1` over
 *   `JCS(profile without "signature")`, so `keyId`, `profileId`,
 *   `policyVersion`, `trustMode`, capabilities, origins and every
 *   server/tool mapping are signed.
 * - The verification key comes only from the injected `trustedKeys`
 *   registry, never from the profile. The key must be `TRUSTED`, have role
 *   `operator`, and satisfy `profile.keyId === profile.signature.keyId ===
 *   registry keyId === sha256(SPKI)` with exact, case-sensitive comparison.
 * - `evaluate` accepts only a `VerifiedPolicy`. A raw `PolicyProfile` or a
 *   forged look-alike is answered with `DENY`.
 *
 * Evaluation order, first match wins:
 * 1. policy verified, context active and bound to the invocation, arguments
 *    canonicalizable (RFC 8785);
 * 2. target known in the signed mapping, else `DENY`;
 * 3. hard deny (signed `hardDeny`, protected paths/config/trust keys,
 *    `.mcp.json`, `.kiro/settings`, reserved host-execution capabilities),
 *    which no approval can override;
 * 4. capability ceiling `C_effective = C_profile âˆ© C_server`;
 * 5. taint and `privateDataSeen` requirements, giving `REQUIRE_APPROVAL`.
 *
 * Approval never raises `C_effective` and never clears taint: an invocation
 * that carries an `approvalToken` is evaluated exactly like one without.
 */

import { type PolicyProfile, validatePolicyProfile } from "./artifacts.js";
import { CanonicalError, canonicalBytes, sha256 } from "./canonical.js";
import { classify } from "./classify.js";
import type {
	AgentExecutionContext,
	Invocation,
	JsonValue,
	PolicyResult,
	Risk,
} from "./contracts.js";
import {
	base64urlDecode,
	CryptoError,
	computeKeyId,
	constantTimeEqual,
	DOMAINS,
	importPublicKeySpki,
	verifyDomainPayload,
} from "./crypto.js";

/* ------------------------------------------------------------------ */
/* Trusted key registry (injected, independent of the profile)          */
/* ------------------------------------------------------------------ */

/**
 * One entry of the operator-pinned public key registry (Â§4.2). `role` and
 * `status` are plain strings because the registry is untrusted input until
 * checked: only `operator` + `TRUSTED` is accepted for policy signatures.
 */
export interface PolicyTrustedKey {
	readonly keyId: string;
	readonly role: string;
	readonly spkiBase64url: string;
	readonly status: string;
}

/* ------------------------------------------------------------------ */
/* Verification result                                                  */
/* ------------------------------------------------------------------ */

const DENY_MESSAGES = {
	UNSIGNED: "policy profile carries no signature",
	SCHEMA_INVALID: "policy profile does not match the closed schema",
	KEY_ID_MISMATCH: "profile keyId and signature keyId differ",
	DUPLICATE_MAPPING: "policy profile has ambiguous duplicate mappings",
	UNKNOWN_KEY: "signing key is not in the trusted operator registry",
	KEY_REVOKED: "signing key is revoked",
	WRONG_ROLE: "signing key is not an operator-role key",
	REGISTRY_INVALID: "trusted key registry entry is invalid or ambiguous",
	FINGERPRINT_MISMATCH: "registry keyId is not sha256 of the pinned SPKI",
	INVALID_KEY: "pinned key material is invalid",
	MALFORMED_SIGNATURE: "policy signature is malformed",
	BAD_SIGNATURE: "policy signature does not verify",
	MALFORMED_PAYLOAD: "policy payload cannot be canonicalized",
	UNSUPPORTED_CRYPTO: "WebCrypto or Ed25519 is unavailable",
} as const;

export type PolicyDenyCode = keyof typeof DENY_MESSAGES;

export interface PolicyVerificationDenied {
	readonly ok: false;
	readonly decision: "DENY";
	readonly code: PolicyDenyCode;
	/** Bounded, fixed text. Never echoes profile or registry content. */
	readonly reason: string;
}

export interface PolicyVerificationAccepted {
	readonly ok: true;
	readonly policy: VerifiedPolicy;
}

export type PolicyVerification =
	| PolicyVerificationAccepted
	| PolicyVerificationDenied;

declare const verifiedBrand: unique symbol;

/**
 * A `PolicyProfile` whose operator signature was verified against an
 * independently trusted key. Immutable. Only `verifyPolicyProfile` creates one.
 */
export interface VerifiedPolicy {
	readonly [verifiedBrand]: true;
	readonly profile: DeepReadonlyProfile;
}

type DeepReadonlyProfile = {
	readonly schemaVersion: 1;
	readonly profileId: string;
	readonly policyVersion: string;
	readonly trustMode: PolicyProfile["trustMode"];
	readonly profileCapabilities: readonly string[];
	readonly servers: readonly {
		readonly serverId: string;
		readonly capabilities: readonly string[];
		readonly tools: readonly {
			readonly method: string;
			readonly name: string;
			readonly risks: readonly Risk[];
			readonly requiredCapabilities: readonly string[];
			readonly hardDeny: boolean;
		}[];
		readonly handlePointers: readonly string[];
	}[];
	readonly allowedOrigins: readonly string[];
	readonly keyId: string;
	readonly signature: {
		readonly algorithm: "Ed25519";
		readonly keyId: string;
		readonly valueBase64url: string;
	};
};

const VERIFIED = new WeakSet<object>();

/** True only for objects minted by a successful `verifyPolicyProfile`. */
export function isVerifiedPolicy(value: unknown): value is VerifiedPolicy {
	return typeof value === "object" && value !== null && VERIFIED.has(value);
}

const denied = (code: PolicyDenyCode): PolicyVerificationDenied => ({
	ok: false,
	decision: "DENY",
	code,
	reason: `${code}: ${DENY_MESSAGES[code]}`,
});

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Every signed field except `signature`, built explicitly and copied. */
function unsignedPayload(
	profile: PolicyProfile,
): Omit<PolicyProfile, "signature"> {
	return {
		schemaVersion: profile.schemaVersion,
		profileId: profile.profileId,
		policyVersion: profile.policyVersion,
		trustMode: profile.trustMode,
		profileCapabilities: [...profile.profileCapabilities],
		servers: profile.servers.map((server) => ({
			serverId: server.serverId,
			capabilities: [...server.capabilities],
			tools: server.tools.map((tool) => ({
				method: tool.method,
				name: tool.name,
				risks: [...tool.risks],
				requiredCapabilities: [...tool.requiredCapabilities],
				hardDeny: tool.hardDeny,
			})),
			handlePointers: [...server.handlePointers],
		})),
		allowedOrigins: [...profile.allowedOrigins],
		keyId: profile.keyId,
	};
}

function hasDuplicateMapping(profile: PolicyProfile): boolean {
	const servers = new Set<string>();
	for (const server of profile.servers) {
		if (servers.has(server.serverId)) {
			return true;
		}
		servers.add(server.serverId);
		const tools = new Set<string>();
		for (const tool of server.tools) {
			const key = JSON.stringify([tool.method, tool.name]);
			if (tools.has(key)) {
				return true;
			}
			tools.add(key);
		}
	}
	return false;
}

function freezeProfile(profile: PolicyProfile): DeepReadonlyProfile {
	const unsigned = unsignedPayload(profile);
	for (const server of unsigned.servers) {
		for (const tool of server.tools) {
			Object.freeze(tool.risks);
			Object.freeze(tool.requiredCapabilities);
			Object.freeze(tool);
		}
		Object.freeze(server.tools);
		Object.freeze(server.capabilities);
		Object.freeze(server.handlePointers);
		Object.freeze(server);
	}
	Object.freeze(unsigned.servers);
	Object.freeze(unsigned.profileCapabilities);
	Object.freeze(unsigned.allowedOrigins);
	const signature = Object.freeze({
		algorithm: profile.signature.algorithm,
		keyId: profile.signature.keyId,
		valueBase64url: profile.signature.valueBase64url,
	});
	return Object.freeze({ ...unsigned, signature });
}

interface ResolvedKey {
	readonly spki: Uint8Array;
}

/**
 * Resolves the signing key from the injected registry only. Returns the
 * pinned SPKI, or the denial. Never consults the profile for key material.
 */
async function resolveOperatorKey(
	keyId: string,
	trustedKeys: readonly PolicyTrustedKey[],
): Promise<ResolvedKey | PolicyVerificationDenied> {
	if (!Array.isArray(trustedKeys)) {
		return denied("REGISTRY_INVALID");
	}
	const matches: unknown[] = [];
	for (const entry of trustedKeys as readonly unknown[]) {
		if (
			isRecord(entry) &&
			typeof entry.keyId === "string" &&
			constantTimeEqual(entry.keyId, keyId)
		) {
			matches.push(entry);
		}
	}
	if (matches.length === 0) {
		return denied("UNKNOWN_KEY");
	}
	const record = matches[0];
	if (matches.length > 1 || !isRecord(record)) {
		return denied("REGISTRY_INVALID");
	}
	if (
		typeof record.status !== "string" ||
		typeof record.role !== "string" ||
		typeof record.spkiBase64url !== "string"
	) {
		return denied("REGISTRY_INVALID");
	}
	if (record.status === "REVOKED") {
		return denied("KEY_REVOKED");
	}
	if (record.status !== "TRUSTED") {
		return denied("REGISTRY_INVALID");
	}
	if (record.role !== "operator") {
		return denied("WRONG_ROLE");
	}
	let spki: Uint8Array;
	try {
		spki = base64urlDecode(record.spkiBase64url);
		await importPublicKeySpki(spki);
		const fingerprint = await computeKeyId(spki);
		if (!constantTimeEqual(fingerprint, keyId)) {
			return denied("FINGERPRINT_MISMATCH");
		}
	} catch (error) {
		if (error instanceof CryptoError) {
			return denied(
				error.code === "UNSUPPORTED_CRYPTO"
					? "UNSUPPORTED_CRYPTO"
					: "INVALID_KEY",
			);
		}
		throw error;
	}
	return { spki };
}

/**
 * Verifies a policy profile and, only on success, returns a `VerifiedPolicy`.
 *
 * Any defect (unsigned, schema, keyId mismatch, unknown/revoked/wrong-role/
 * unpinned key, bad signature, altered field) resolves to a `DENY` result
 * with a bounded explicit reason. There is no fallback to unsigned mappings.
 */
export async function verifyPolicyProfile(
	profile: unknown,
	trustedKeys: readonly PolicyTrustedKey[],
	subtle?: SubtleCrypto,
): Promise<PolicyVerification> {
	if (!isRecord(profile) || !isRecord(profile.signature)) {
		return denied("UNSIGNED");
	}
	if (
		typeof profile.keyId === "string" &&
		typeof profile.signature.keyId === "string" &&
		!constantTimeEqual(profile.keyId, profile.signature.keyId)
	) {
		return denied("KEY_ID_MISMATCH");
	}
	const checked = validatePolicyProfile(profile);
	if (!checked.ok) {
		return denied("SCHEMA_INVALID");
	}
	const value = checked.value;
	if (hasDuplicateMapping(value)) {
		return denied("DUPLICATE_MAPPING");
	}
	const key = await resolveOperatorKey(value.keyId, trustedKeys);
	if ("ok" in key) {
		return key;
	}
	const payload: JsonValue = unsignedPayload(value);
	try {
		const result = await verifyDomainPayload(
			DOMAINS.POLICY,
			payload,
			value.signature,
			key.spki,
			subtle,
		);
		if (!result.ok) {
			switch (result.reason) {
				case "KEY_ID_MISMATCH":
					return denied("KEY_ID_MISMATCH");
				case "BAD_SIGNATURE":
					return denied("BAD_SIGNATURE");
				default:
					return denied("MALFORMED_SIGNATURE");
			}
		}
	} catch (error) {
		if (error instanceof CryptoError) {
			return denied(
				error.code === "UNSUPPORTED_CRYPTO"
					? "UNSUPPORTED_CRYPTO"
					: "INVALID_KEY",
			);
		}
		if (error instanceof CanonicalError) {
			return denied("MALFORMED_PAYLOAD");
		}
		throw error;
	}
	const sealed = { profile: freezeProfile(value) };
	VERIFIED.add(sealed);
	return {
		ok: true,
		policy: Object.freeze(sealed) as unknown as VerifiedPolicy,
	};
}

/* ------------------------------------------------------------------ */
/* Hard-deny rules                                                      */
/* ------------------------------------------------------------------ */

/**
 * Reserved capability namespaces. A tool that requires one of these is host
 * code execution, a protected config write or a trust-key change, and is
 * denied regardless of the capability ceiling or any approval.
 */
export const HARD_DENY_CAPABILITIES = [
	"host.exec",
	"host.shell",
	"process.spawn",
	"config.write",
	"trust.write",
] as const;

/**
 * Lower-case path fragments that must never appear in invocation arguments:
 * MCP/Kiro configuration, the lock file, key material and the trust store.
 * Matched after Unicode, separator, case and dot-segment normalization.
 */
export const PROTECTED_FRAGMENTS = [
	".mcp.json",
	".kiro/settings",
	".aegis-mcp",
	"mcp-lock.json",
	"public-keys.json",
	".pkcs8",
	"log-hmac.key",
	"cache-hmac.key",
	"security_events.jsonl",
	"state.sqlite",
] as const;

const MAX_PERCENT_PASSES = 3;

function isHardDenyCapability(capability: string): boolean {
	const normalized = capability
		.normalize("NFKC")
		.toLowerCase()
		.replace(/[:/\\]/g, ".");
	return HARD_DENY_CAPABILITIES.some(
		(reserved) =>
			normalized === reserved || normalized.startsWith(`${reserved}.`),
	);
}

function percentDecodeAscii(text: string): string {
	return text.replace(/%[0-9a-f]{2}/gi, (hex) =>
		String.fromCharCode(Number.parseInt(hex.slice(1), 16)),
	);
}

function percentDecodeUtf8(text: string): string {
	try {
		return decodeURIComponent(text);
	} catch {
		return percentDecodeAscii(text);
	}
}

/** Textual variants of `text` after zero to three rounds of percent-decoding. */
function decodingVariants(text: string): string[] {
	const variants = new Set<string>([text.normalize("NFKC")]);
	for (const decode of [percentDecodeUtf8, percentDecodeAscii]) {
		let current = text;
		for (let pass = 0; pass < MAX_PERCENT_PASSES; pass += 1) {
			if (!current.includes("%")) {
				break;
			}
			current = decode(current).normalize("NFKC");
			variants.add(current);
		}
	}
	return [...variants];
}

/**
 * Lower-cases, unifies separators, drops format characters, collapses empty
 * and `.` segments, strips trailing dots/spaces per segment (Windows), and
 * returns both the collapsed and the `..`-resolved forms.
 */
function pathForms(text: string): string[] {
	const separated = text
		.toLowerCase()
		.replace(/\p{Cf}/gu, "")
		.replaceAll("\\", "/")
		.replaceAll("\0", "/");
	const collapsed: string[] = [];
	const resolved: string[] = [];
	for (const raw of separated.split("/")) {
		const segment = raw === ".." ? raw : raw.replace(/[. ]+$/, "");
		if (segment === "" || segment === ".") {
			continue;
		}
		collapsed.push(segment);
		if (segment === "..") {
			resolved.pop();
		} else {
			resolved.push(segment);
		}
	}
	return [collapsed.join("/"), resolved.join("/")];
}

function referencesProtectedPath(text: string): boolean {
	for (const variant of decodingVariants(text)) {
		for (const form of pathForms(variant)) {
			if (PROTECTED_FRAGMENTS.some((fragment) => form.includes(fragment))) {
				return true;
			}
		}
	}
	return false;
}

/** Walks every string value and object key of a canonicalized JSON tree. */
function containsProtectedReference(root: JsonValue): boolean {
	const pending: JsonValue[] = [root];
	while (pending.length > 0) {
		const node = pending.pop();
		if (typeof node === "string") {
			if (referencesProtectedPath(node)) {
				return true;
			}
		} else if (Array.isArray(node)) {
			pending.push(...node);
		} else if (typeof node === "object" && node !== null) {
			for (const [key, child] of Object.entries(node)) {
				if (referencesProtectedPath(key)) {
					return true;
				}
				pending.push(child);
			}
		}
	}
	return false;
}

/* ------------------------------------------------------------------ */
/* Evaluation                                                           */
/* ------------------------------------------------------------------ */

const ZERO_SHA256 = "0".repeat(64);

const REASONS = {
	POLICY_NOT_VERIFIED:
		"POLICY_NOT_VERIFIED: evaluation requires a verified signed policy",
	INVALID_INVOCATION: "INVALID_INVOCATION: invocation or context is malformed",
	ARGUMENTS_NOT_CANONICAL:
		"ARGUMENTS_NOT_CANONICAL: arguments cannot be canonicalized",
	CONTEXT_NOT_ACTIVE: "CONTEXT_NOT_ACTIVE: execution context is not active",
	CONTEXT_MISMATCH: "CONTEXT_MISMATCH: invocation is bound to another context",
	POLICY_VERSION_MISMATCH:
		"POLICY_VERSION_MISMATCH: context was created under another policy version",
	HARD_DENY_MAPPING: "HARD_DENY: signed policy marks this target as denied",
	HARD_DENY_CAPABILITY:
		"HARD_DENY: target requires host execution, config write or trust change",
	HARD_DENY_PATH:
		"HARD_DENY: arguments reference a protected path, config or trust key",
	CEILING_EXCEEDED:
		"CAPABILITY_CEILING: required capability is outside the effective ceiling",
	TAINTED_PRIVATE_READ:
		"APPROVAL_REQUIRED: private data access while the context is tainted",
	TAINTED_SINK:
		"APPROVAL_REQUIRED: external communication sink while the context is tainted",
	PRIVATE_DATA_SINK:
		"APPROVAL_REQUIRED: external communication sink after private data was seen",
	ALLOWED: "ALLOWED: within the signed policy ceiling and taint rules",
} as const;

interface Snapshot {
	readonly contextId: string;
	readonly invocationContextId: string;
	readonly serverId: string;
	readonly method: string;
	readonly name: string;
	readonly contextStatus: string;
	readonly contextPolicyVersion: string;
	readonly contextVersion: number;
	readonly tainted: boolean;
	readonly privateDataSeen: boolean;
	/** Canonical (RFC 8785) bytes, or null when arguments are not JSON-safe. */
	readonly argumentBytes: Uint8Array | null;
}

/**
 * Copies everything evaluation depends on, synchronously, before the first
 * await. Later mutation of the caller's objects cannot change the verdict
 * and cannot clear taint mid-flight.
 */
function takeSnapshot(
	context: AgentExecutionContext,
	invocation: Invocation,
): Snapshot | null {
	if (
		!isRecord(context) ||
		!isRecord(invocation) ||
		typeof context.contextId !== "string" ||
		typeof invocation.contextId !== "string" ||
		typeof invocation.serverId !== "string" ||
		typeof invocation.method !== "string" ||
		typeof invocation.name !== "string" ||
		typeof context.status !== "string" ||
		typeof context.policyVersion !== "string" ||
		typeof context.contextVersion !== "number" ||
		typeof context.tainted !== "boolean" ||
		typeof context.privateDataSeen !== "boolean" ||
		typeof context.trustState !== "string"
	) {
		return null;
	}
	let argumentBytes: Uint8Array | null;
	try {
		argumentBytes = canonicalBytes(invocation.arguments);
	} catch (error) {
		if (error instanceof CanonicalError) {
			argumentBytes = null;
		} else {
			throw error;
		}
	}
	return Object.freeze({
		contextId: context.contextId,
		invocationContextId: invocation.contextId,
		serverId: invocation.serverId,
		method: invocation.method,
		name: invocation.name,
		contextStatus: context.status,
		contextPolicyVersion: context.policyVersion,
		contextVersion: context.contextVersion,
		tainted: context.tainted || context.trustState !== "CLEAN",
		privateDataSeen: context.privateDataSeen,
		argumentBytes,
	});
}

function result(
	decision: PolicyResult["decision"],
	reason: string,
	extra: {
		effectiveCapabilities?: readonly string[];
		risks?: readonly Risk[];
		argumentsSha256: string;
		contextVersion: number;
	},
): PolicyResult {
	return {
		decision,
		reason,
		effectiveCapabilities: [...(extra.effectiveCapabilities ?? [])],
		risks: [...(extra.risks ?? [])],
		argumentsSha256: extra.argumentsSha256,
		contextVersion: extra.contextVersion,
	};
}

/** `C_effective = C_profile âˆ© C_server`, ordered and deduplicated. */
export function effectiveCapabilities(
	profileCapabilities: readonly string[],
	serverCapabilities: readonly string[],
): string[] {
	const server = new Set(serverCapabilities);
	return [...new Set(profileCapabilities)].filter((cap) => server.has(cap));
}

/**
 * Deny-first evaluation of one invocation against a verified signed policy.
 *
 * `invocation.approvalToken` is deliberately not consulted here: scoped
 * approvals are bound and consumed elsewhere, and an approval can neither
 * lift a hard deny or the capability ceiling nor clear taint. A
 * `REQUIRE_APPROVAL` verdict stays `REQUIRE_APPROVAL` for every token value.
 */
export async function evaluate(
	context: AgentExecutionContext,
	invocation: Invocation,
	policy: VerifiedPolicy,
): Promise<PolicyResult> {
	const snap = takeSnapshot(context, invocation);
	if (snap === null) {
		return result("DENY", REASONS.INVALID_INVOCATION, {
			argumentsSha256: ZERO_SHA256,
			contextVersion: 0,
		});
	}
	const contextVersion = snap.contextVersion;
	if (snap.argumentBytes === null) {
		return result("DENY", REASONS.ARGUMENTS_NOT_CANONICAL, {
			argumentsSha256: ZERO_SHA256,
			contextVersion,
		});
	}
	const argumentsSha256 = await sha256(snap.argumentBytes);
	const base = { argumentsSha256, contextVersion };

	if (!isVerifiedPolicy(policy)) {
		return result("DENY", REASONS.POLICY_NOT_VERIFIED, base);
	}
	if (snap.contextStatus !== "ACTIVE") {
		return result("DENY", REASONS.CONTEXT_NOT_ACTIVE, base);
	}
	if (snap.contextId !== snap.invocationContextId) {
		return result("DENY", REASONS.CONTEXT_MISMATCH, base);
	}
	if (snap.contextPolicyVersion !== policy.profile.policyVersion) {
		return result("DENY", REASONS.POLICY_VERSION_MISMATCH, base);
	}

	const target = classify(snap.serverId, snap.method, snap.name, policy);
	if (target.kind === "DENY") {
		return result("DENY", target.reason, base);
	}
	const effective = effectiveCapabilities(
		policy.profile.profileCapabilities,
		target.serverCapabilities,
	);
	const known = {
		...base,
		effectiveCapabilities: effective,
		risks: target.risks,
	};

	if (target.hardDeny) {
		return result("DENY", REASONS.HARD_DENY_MAPPING, known);
	}
	if (target.requiredCapabilities.some(isHardDenyCapability)) {
		return result("DENY", REASONS.HARD_DENY_CAPABILITY, known);
	}
	const parsed: JsonValue = JSON.parse(
		new TextDecoder().decode(snap.argumentBytes),
	);
	if (
		referencesProtectedPath(snap.name) ||
		containsProtectedReference(parsed)
	) {
		return result("DENY", REASONS.HARD_DENY_PATH, known);
	}
	const granted = new Set(effective);
	if (!target.requiredCapabilities.every((cap) => granted.has(cap))) {
		return result("DENY", REASONS.CEILING_EXCEEDED, known);
	}

	const privateRead = target.risks.includes("PRIVATE_DATA_ACCESS");
	const sink = target.risks.includes("EXTERNAL_COMMUNICATION_SINK");
	if (snap.tainted && privateRead) {
		return result("REQUIRE_APPROVAL", REASONS.TAINTED_PRIVATE_READ, known);
	}
	if (snap.tainted && sink) {
		return result("REQUIRE_APPROVAL", REASONS.TAINTED_SINK, known);
	}
	if (snap.privateDataSeen && sink) {
		return result("REQUIRE_APPROVAL", REASONS.PRIVATE_DATA_SINK, known);
	}
	return result("ALLOW", REASONS.ALLOWED, known);
}
