/**
 * Lock attestation (SYSTEM_ARCHITECTURE §3.4, §4.2, §5): closed runtime
 * validation, domain-separated signing and verification, STRICT / REVIEW /
 * TOFU decisions and atomic persistence of `.kiro/settings/mcp-lock.json`.
 *
 * Trust rules:
 * - Verification keys come only from the injected `KeyResolver` (normally the
 *   operator-pinned `KeyTrustStore`). Nothing in the lock file, in an entry
 *   or in server metadata is ever used as a key, and the closed schema rejects
 *   any attempt to embed one.
 * - The operator signs `AEGIS-LOCK-v1` over the JCS of the complete entry
 *   except `operatorSignature`, so publisher status, claim and publisher
 *   signature are all covered. The publisher signs `AEGIS-PUBLISHER-v1` over
 *   the claim alone. Both keyIds must resolve to a TRUSTED key of the right
 *   role, and `sha256(SPKI)` must equal the signature keyId.
 * - STRICT accepts only publisher status VERIFIED. REVIEW also accepts
 *   UNVERIFIED because an operator reviewed it. TOFU needs an explicit console
 *   opt-in, warns `UNVERIFIED_PUBLISHER_TOFU` for UNVERIFIED publishers and
 *   forbids private-data, shell and network capabilities for them. A lock
 *   entry never grants capabilities; `restrictions` only narrows what the
 *   policy layer may grant.
 * - Every entry is validated from a private copy, so a caller that mutates
 *   its object while a verification is awaiting cannot change what is judged.
 *
 * Persistence: the lock is replaced by write-temp, fsync (inside
 * `FsProvider.writeNew`), rename, then a parent directory sync where the
 * platform supports it. POSIX `rename` replaces the target atomically. On
 * Windows Node maps `rename` to MoveFileEx with MOVEFILE_REPLACE_EXISTING,
 * which replaces the target but can fail with EPERM/EBUSY/EACCES while another
 * process holds the file open; the default provider retries those briefly.
 * Windows has no directory fsync, so that step is a no-op there. A failed
 * write or rename leaves the previous lock byte-identical and removes the
 * temp file. Cross-process exclusion is the gateway lock, not this module;
 * writers are serialized per instance.
 *
 * Errors are `LockError` with a stable code and never carry key material.
 */
import { dirname, isAbsolute } from "node:path";
import {
	type LockEntry,
	type LockFile,
	type PublisherClaim,
	type Signature,
	validateLockEntry,
	validateLockFile,
} from "../../core/src/artifacts.js";
import {
	CanonicalError,
	canonicalBytes,
	parseBounded,
} from "../../core/src/canonical.js";
import {
	type Clock,
	type JsonValue,
	TRUST_MODES,
	type TrustMode,
} from "../../core/src/contracts.js";
import {
	constantTimeEqual,
	DOMAINS,
	signDomainPayload,
	verifyDomainPayload,
} from "../../core/src/crypto.js";
import {
	createNodeFsProvider,
	type FsProvider,
	type KeyRole,
	KeysError,
	type KeysErrorCode,
	type TrustedKey,
} from "./keys.js";

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

/** Source of independently pinned verification keys. `KeyTrustStore` fits. */
export interface KeyResolver {
	resolve(keyId: string, role: KeyRole): Promise<TrustedKey>;
}

export interface LockPolicy {
	mode: TrustMode;
	/** Explicit operator console opt-in. TOFU is inactive unless this is `true`. */
	tofuConsoleOptIn: boolean;
}

/** Live facts the gateway already knows; every supplied field must match. */
export type LockExpectation = Partial<
	Pick<
		PublisherClaim,
		| "serverId"
		| "protocolVersion"
		| "manifestDigest"
		| "launchProfileDigest"
		| "artifactVersion"
	>
>;

/** A lock entry before the operator approval and signature are attached. */
export type LockDraft = Omit<
	LockEntry,
	"operatorApproval" | "operatorSignature"
>;

export interface OperatorSigner {
	keyId: string;
	privateKey: CryptoKey;
}

export type LockRejection =
	| "MALFORMED_ENTRY"
	| "TOFU_NOT_OPTED_IN"
	| "STRICT_REQUIRES_VERIFIED_PUBLISHER"
	| "CLAIM_MISMATCH"
	| "EXPECTATION_MISMATCH"
	| "APPROVAL_IN_FUTURE"
	| "UNPINNED_KEY"
	| "REVOKED_KEY"
	| "WRONG_ROLE_KEY"
	| "KEY_ID_MISMATCH"
	| "MALFORMED_SIGNATURE"
	| "BAD_OPERATOR_SIGNATURE"
	| "BAD_PUBLISHER_SIGNATURE";

export type LockWarning = "UNVERIFIED_PUBLISHER_TOFU";

/** Capability classes the lock forbids the policy layer from granting. */
export interface LockRestrictions {
	forbidPrivateData: boolean;
	forbidShell: boolean;
	forbidNetwork: boolean;
}

export type LockVerdict =
	| {
			readonly ok: true;
			readonly entry: LockEntry;
			readonly mode: TrustMode;
			readonly publisherVerified: boolean;
			readonly warnings: readonly LockWarning[];
			readonly restrictions: LockRestrictions;
	  }
	| {
			readonly ok: false;
			readonly code: LockRejection;
			readonly reason: string;
	  };

export type AcceptedLockEntry = Extract<LockVerdict, { ok: true }>;

export interface LoadedLock {
	lock: LockFile;
	/** One accepted verdict per entry, in file order. */
	verdicts: readonly AcceptedLockEntry[];
}

export interface LockAttestorOptions {
	keys: KeyResolver;
	clock: Clock;
	/** Absolute path, normally `<workspace>/.kiro/settings/mcp-lock.json`. */
	lockPath: string;
	fs?: FsProvider;
	subtle?: SubtleCrypto;
}

/* ------------------------------------------------------------------ */
/* Errors                                                              */
/* ------------------------------------------------------------------ */

const ERROR_MESSAGES = {
	INVALID_POLICY:
		"trust policy is not a known mode with an explicit opt-in flag",
	INVALID_PATH: "lock path must be absolute and free of traversal",
	BUSY: "another lock write is in progress",
	LOCK_CORRUPT: "lock file is truncated, oversized or not valid JSON",
	LOCK_INVALID: "lock file does not match the closed LockFile schema",
	LOCK_REJECTED: "a lock entry failed attestation",
	LOCK_DUPLICATE: "lock file has two entries for one server and revision",
	WRITE_FAILED: "lock write failed; previous lock preserved",
	RENAME_FAILED: "lock replacement failed; previous lock preserved",
	DURABILITY_UNCONFIRMED: "directory sync failed after lock replacement",
	IO_FAILED: "filesystem operation failed",
} as const;

export type LockErrorCode = keyof typeof ERROR_MESSAGES;

export class LockError extends Error {
	readonly code: LockErrorCode;
	/** Set when `code` is `LOCK_REJECTED`: why the entry was refused. */
	readonly rejection: LockRejection | null;

	constructor(
		code: LockErrorCode,
		options?: { cause?: unknown; detail?: string; rejection?: LockRejection },
	) {
		const detail = options?.detail === undefined ? "" : ` (${options.detail})`;
		super(
			`${code}: ${ERROR_MESSAGES[code]}${detail}`,
			options?.cause === undefined ? undefined : { cause: options.cause },
		);
		this.name = "LockError";
		this.code = code;
		this.rejection = options?.rejection ?? null;
	}
}

/* ------------------------------------------------------------------ */
/* Constants and pure helpers                                          */
/* ------------------------------------------------------------------ */

export const LOCK_MAX_BYTES = 2 * 1024 * 1024;

const DIR_MODE = 0o755;
const FILE_MODE = 0o644;
const ZERO_SIGNATURE_VALUE = "A".repeat(86);

const KEY_FAILURES: Partial<Record<KeysErrorCode, LockRejection>> = {
	UNKNOWN_KEY: "UNPINNED_KEY",
	KEY_REVOKED: "REVOKED_KEY",
	ROLE_MISMATCH: "WRONG_ROLE_KEY",
};

const NO_RESTRICTIONS: LockRestrictions = Object.freeze({
	forbidPrivateData: false,
	forbidShell: false,
	forbidNetwork: false,
});

const TOFU_RESTRICTIONS: LockRestrictions = Object.freeze({
	forbidPrivateData: true,
	forbidShell: true,
	forbidNetwork: true,
});

function reject(code: LockRejection, reason: string): LockVerdict {
	return { ok: false, code, reason };
}

function checkPolicy(policy: unknown): LockPolicy {
	if (typeof policy !== "object" || policy === null) {
		throw new LockError("INVALID_POLICY");
	}
	const { mode, tofuConsoleOptIn } = policy as Record<string, unknown>;
	if (
		typeof mode !== "string" ||
		!(TRUST_MODES as readonly string[]).includes(mode)
	) {
		throw new LockError("INVALID_POLICY", { detail: "unknown mode" });
	}
	if (typeof tofuConsoleOptIn !== "boolean") {
		throw new LockError("INVALID_POLICY", {
			detail: "tofuConsoleOptIn must be a boolean",
		});
	}
	return { mode: mode as TrustMode, tofuConsoleOptIn };
}

function randomHex(bytes: number): string {
	return Array.from(
		globalThis.crypto.getRandomValues(new Uint8Array(bytes)),
		(b) => b.toString(16).padStart(2, "0"),
	).join("");
}

function signaturePayload(signature: Signature): JsonValue {
	return {
		algorithm: signature.algorithm,
		keyId: signature.keyId,
		valueBase64url: signature.valueBase64url,
	};
}

function claimPayload(claim: PublisherClaim): JsonValue {
	return {
		schemaVersion: claim.schemaVersion,
		serverId: claim.serverId,
		protocolVersion: claim.protocolVersion,
		manifestDigest: claim.manifestDigest,
		launchProfileDigest: claim.launchProfileDigest,
		artifactVersion: claim.artifactVersion,
		keyId: claim.keyId,
	};
}

/**
 * Payload signed under `AEGIS-LOCK-v1`: every field except `operatorSignature`,
 * listed explicitly so an unexpected property can never be signed implicitly.
 */
function entryPayload(entry: Omit<LockEntry, "operatorSignature">): JsonValue {
	const { status, claim, signature } = entry.publisherIdentity;
	return {
		schemaVersion: entry.schemaVersion,
		serverId: entry.serverId,
		protocolVersion: entry.protocolVersion,
		manifestDigest: entry.manifestDigest,
		effectiveSchemaDigest: entry.effectiveSchemaDigest,
		launchProfileDigest: entry.launchProfileDigest,
		catalogVersion: entry.catalogVersion,
		ttlMs: entry.ttlMs,
		cacheScope: entry.cacheScope,
		authFingerprint: entry.authFingerprint,
		publisherIdentity: {
			status,
			claim: claim === null ? null : claimPayload(claim),
			signature: signature === null ? null : signaturePayload(signature),
		},
		operatorApproval: {
			approvalStatus: entry.operatorApproval.approvalStatus,
			approvedAtUtc: entry.operatorApproval.approvedAtUtc,
			keyId: entry.operatorApproval.keyId,
		},
	};
}

/** Publisher-side helper: signs `AEGIS-PUBLISHER-v1` over the claim only. */
export function signPublisherClaim(
	claim: PublisherClaim,
	privateKey: CryptoKey,
	keyId: string,
	subtle?: SubtleCrypto,
): Promise<Signature> {
	return signDomainPayload(
		DOMAINS.PUBLISHER,
		claimPayload(claim),
		privateKey,
		keyId,
		subtle,
	);
}

function privateCopy(value: unknown): unknown {
	try {
		return structuredClone(value);
	} catch (error) {
		if (error instanceof DOMException) {
			throw new LockError("LOCK_INVALID", {
				detail: "value is not plain data",
			});
		}
		throw error;
	}
}

function claimConflict(
	entry: LockEntry,
	claim: PublisherClaim,
): string | undefined {
	if (claim.serverId !== entry.serverId) {
		return "claim serverId differs from the entry";
	}
	if (claim.protocolVersion !== entry.protocolVersion) {
		return "claim protocolVersion differs from the entry";
	}
	if (claim.manifestDigest !== entry.manifestDigest) {
		return "claim manifestDigest differs from the entry";
	}
	if (claim.launchProfileDigest !== entry.launchProfileDigest) {
		return "claim launchProfileDigest differs from the entry";
	}
	return undefined;
}

function expectationConflict(
	entry: LockEntry,
	expected: LockExpectation,
): string | undefined {
	if (expected.serverId !== undefined && expected.serverId !== entry.serverId) {
		return "serverId differs from the expected server";
	}
	if (
		expected.protocolVersion !== undefined &&
		expected.protocolVersion !== entry.protocolVersion
	) {
		return "protocolVersion differs from the expected revision";
	}
	if (
		expected.manifestDigest !== undefined &&
		expected.manifestDigest !== entry.manifestDigest
	) {
		return "manifestDigest differs from the live manifest";
	}
	if (
		expected.launchProfileDigest !== undefined &&
		expected.launchProfileDigest !== entry.launchProfileDigest
	) {
		return "launchProfileDigest differs from the reviewed launch profile";
	}
	if (
		expected.artifactVersion !== undefined &&
		expected.artifactVersion !== entry.publisherIdentity.claim?.artifactVersion
	) {
		return "artifactVersion differs from the expected artifact";
	}
	return undefined;
}

function encodeLock(lock: LockFile): Uint8Array {
	const tree: JsonValue = JSON.parse(JSON.stringify(lock));
	const sorted: JsonValue = JSON.parse(
		new TextDecoder().decode(canonicalBytes(tree)),
	);
	return new TextEncoder().encode(`${JSON.stringify(sorted, null, 2)}\n`);
}

function decodeLock(bytes: Uint8Array): unknown {
	try {
		const text = new TextDecoder("utf-8", {
			fatal: true,
			ignoreBOM: true,
		}).decode(bytes);
		if (text.charCodeAt(0) === 0xfeff) {
			throw new LockError("LOCK_CORRUPT", { detail: "byte order mark" });
		}
		return parseBounded(text, LOCK_MAX_BYTES);
	} catch (error) {
		if (error instanceof LockError) {
			throw error;
		}
		if (error instanceof CanonicalError || error instanceof TypeError) {
			throw new LockError("LOCK_CORRUPT", { cause: error });
		}
		throw error;
	}
}

/* ------------------------------------------------------------------ */
/* Attestor                                                            */
/* ------------------------------------------------------------------ */

export class LockAttestor {
	readonly #keys: KeyResolver;
	readonly #clock: Clock;
	readonly #path: string;
	readonly #fs: FsProvider;
	readonly #subtle: SubtleCrypto | undefined;
	#busy = false;

	constructor(options: LockAttestorOptions) {
		const { lockPath } = options;
		if (
			typeof lockPath !== "string" ||
			!isAbsolute(lockPath) ||
			lockPath.split(/[\\/]/).includes("..")
		) {
			throw new LockError("INVALID_PATH");
		}
		this.#keys = options.keys;
		this.#clock = options.clock;
		this.#path = lockPath;
		this.#fs = options.fs ?? createNodeFsProvider();
		this.#subtle = options.subtle;
	}

	/**
	 * Decides whether `input` is an acceptable lock entry under `policy`.
	 * Resolves a rejection verdict for every trust or validation failure and
	 * throws only for an invalid policy, an unusable registry or missing
	 * WebCrypto, so a broken environment is never mistaken for a verdict.
	 */
	async verifyEntry(
		input: unknown,
		policy: LockPolicy,
		expected: LockExpectation = {},
	): Promise<LockVerdict> {
		const checked = checkPolicy(policy);
		let copy: unknown;
		try {
			copy = privateCopy(input);
		} catch (error) {
			if (error instanceof LockError) {
				return reject("MALFORMED_ENTRY", "entry is not plain data");
			}
			throw error;
		}
		const parsed = validateLockEntry(copy);
		if (!parsed.ok) {
			return reject("MALFORMED_ENTRY", parsed.reason);
		}
		return this.#decide(parsed.value, checked, expected);
	}

	/**
	 * Attaches the operator approval (time from the injected clock) and the
	 * `AEGIS-LOCK-v1` signature, then proves the result is acceptable under
	 * `policy` against the pinned registry before returning it.
	 */
	async approve(
		draft: LockDraft,
		signer: OperatorSigner,
		policy: LockPolicy,
	): Promise<LockEntry> {
		const checked = checkPolicy(policy);
		const shape = validateLockEntry(
			privateCopy({
				...draft,
				operatorApproval: {
					approvalStatus: "APPROVED",
					approvedAtUtc: this.#clock.nowUtc(),
					keyId: signer.keyId,
				},
				operatorSignature: {
					algorithm: "Ed25519",
					keyId: signer.keyId,
					valueBase64url: ZERO_SIGNATURE_VALUE,
				},
			}),
		);
		if (!shape.ok) {
			throw new LockError("LOCK_REJECTED", {
				rejection: "MALFORMED_ENTRY",
				detail: shape.reason,
			});
		}
		const { operatorSignature: _placeholder, ...unsigned } = shape.value;
		const operatorSignature = await signDomainPayload(
			DOMAINS.LOCK,
			entryPayload(unsigned),
			signer.privateKey,
			signer.keyId,
			this.#subtle,
		);
		const verdict = await this.verifyEntry(
			{ ...unsigned, operatorSignature },
			checked,
		);
		if (!verdict.ok) {
			throw new LockError("LOCK_REJECTED", {
				rejection: verdict.code,
				detail: verdict.reason,
			});
		}
		return verdict.entry;
	}

	/**
	 * Verifies every entry under `policy`, then replaces the lock file
	 * atomically. Nothing is written when any entry is refused.
	 */
	save(lock: LockFile, policy: LockPolicy): Promise<void> {
		return this.#exclusive(async () => {
			const checked = checkPolicy(policy);
			const parsed = validateLockFile(privateCopy(lock));
			if (!parsed.ok) {
				throw new LockError("LOCK_INVALID", { detail: parsed.reason });
			}
			await this.#attestAll(parsed.value, checked);
			this.#writeAtomic(encodeLock(parsed.value));
		});
	}

	/**
	 * Reads, closed-validates and attests the lock file. A missing file is an
	 * empty lock. Any defect rejects the whole file; entries are never dropped
	 * or repaired.
	 */
	async load(policy: LockPolicy): Promise<LoadedLock> {
		const checked = checkPolicy(policy);
		const bytes = this.#read();
		if (bytes === undefined) {
			return { lock: { schemaVersion: 1, entries: [] }, verdicts: [] };
		}
		const parsed = validateLockFile(decodeLock(bytes));
		if (!parsed.ok) {
			throw new LockError("LOCK_INVALID", { detail: parsed.reason });
		}
		const verdicts = await this.#attestAll(parsed.value, checked);
		return { lock: parsed.value, verdicts };
	}

	/* -------------------------------------------------------------- */
	/* Internals                                                       */
	/* -------------------------------------------------------------- */

	async #decide(
		entry: LockEntry,
		policy: LockPolicy,
		expected: LockExpectation,
	): Promise<LockVerdict> {
		const identity = entry.publisherIdentity;
		if (policy.mode === "TOFU" && !policy.tofuConsoleOptIn) {
			return reject(
				"TOFU_NOT_OPTED_IN",
				"TOFU requires an explicit operator console opt-in",
			);
		}
		if (policy.mode === "STRICT" && identity.status !== "VERIFIED") {
			return reject(
				"STRICT_REQUIRES_VERIFIED_PUBLISHER",
				"STRICT requires an independently pinned publisher key",
			);
		}
		if ((identity.claim === null) !== (identity.signature === null)) {
			return reject(
				"MALFORMED_ENTRY",
				"publisher claim and signature must be present together",
			);
		}
		if (identity.claim !== null) {
			const conflict = claimConflict(entry, identity.claim);
			if (conflict !== undefined) {
				return reject("CLAIM_MISMATCH", conflict);
			}
			if (identity.claim.keyId !== identity.signature?.keyId) {
				return reject(
					"CLAIM_MISMATCH",
					"claim keyId differs from the signature keyId",
				);
			}
		}
		const mismatch = expectationConflict(entry, expected);
		if (mismatch !== undefined) {
			return reject("EXPECTATION_MISMATCH", mismatch);
		}
		const approvedMs = Date.parse(entry.operatorApproval.approvedAtUtc);
		const nowMs = Date.parse(this.#clock.nowUtc());
		if (!(approvedMs <= nowMs)) {
			return reject(
				"APPROVAL_IN_FUTURE",
				"operator approval is not at or before the current time",
			);
		}

		const { operatorSignature, ...signedBody } = entry;
		const operatorFailure = await this.#checkSignature(
			"operator",
			DOMAINS.LOCK,
			entryPayload(signedBody),
			operatorSignature,
		);
		if (operatorFailure !== undefined) {
			return operatorFailure;
		}
		if (identity.status === "VERIFIED") {
			if (identity.claim === null || identity.signature === null) {
				return reject(
					"MALFORMED_ENTRY",
					"VERIFIED requires a claim and a signature",
				);
			}
			const publisherFailure = await this.#checkSignature(
				"publisher",
				DOMAINS.PUBLISHER,
				claimPayload(identity.claim),
				identity.signature,
			);
			if (publisherFailure !== undefined) {
				return publisherFailure;
			}
		}
		const unverifiedTofu =
			policy.mode === "TOFU" && identity.status === "UNVERIFIED";
		return {
			ok: true,
			entry,
			mode: policy.mode,
			publisherVerified: identity.status === "VERIFIED",
			warnings: unverifiedTofu ? ["UNVERIFIED_PUBLISHER_TOFU"] : [],
			restrictions: unverifiedTofu ? TOFU_RESTRICTIONS : NO_RESTRICTIONS,
		};
	}

	async #checkSignature(
		signer: "operator" | "publisher",
		domain: typeof DOMAINS.LOCK | typeof DOMAINS.PUBLISHER,
		payload: JsonValue,
		signature: Signature,
	): Promise<LockVerdict | undefined> {
		let key: TrustedKey;
		try {
			key = await this.#keys.resolve(signature.keyId, signer);
		} catch (error) {
			const code =
				error instanceof KeysError ? KEY_FAILURES[error.code] : undefined;
			if (code === undefined) {
				throw error;
			}
			return reject(code, `${signer} key is not a trusted ${signer} key`);
		}
		if (!constantTimeEqual(key.keyId, signature.keyId)) {
			return reject(
				"KEY_ID_MISMATCH",
				`${signer} signature keyId differs from the pinned key`,
			);
		}
		const result = await verifyDomainPayload(
			domain,
			payload,
			signature,
			key.spki,
			this.#subtle,
		);
		if (result.ok) {
			return undefined;
		}
		switch (result.reason) {
			case "KEY_ID_MISMATCH":
				return reject(
					"KEY_ID_MISMATCH",
					`${signer} keyId is not sha256 of the pinned SPKI`,
				);
			case "BAD_SIGNATURE":
				return reject(
					signer === "operator"
						? "BAD_OPERATOR_SIGNATURE"
						: "BAD_PUBLISHER_SIGNATURE",
					`${signer} signature does not verify`,
				);
			default:
				return reject(
					"MALFORMED_SIGNATURE",
					`${signer} signature is malformed`,
				);
		}
	}

	async #attestAll(
		lock: LockFile,
		policy: LockPolicy,
	): Promise<AcceptedLockEntry[]> {
		const seen = new Set<string>();
		for (const entry of lock.entries) {
			const id = `${entry.serverId}\n${entry.protocolVersion}`;
			if (seen.has(id)) {
				throw new LockError("LOCK_DUPLICATE");
			}
			seen.add(id);
		}
		const accepted: AcceptedLockEntry[] = [];
		for (const [index, entry] of lock.entries.entries()) {
			const verdict = await this.verifyEntry(entry, policy);
			if (!verdict.ok) {
				throw new LockError("LOCK_REJECTED", {
					rejection: verdict.code,
					detail: `entries[${index}]: ${verdict.reason}`,
				});
			}
			accepted.push(verdict);
		}
		return accepted;
	}

	async #exclusive<T>(operation: () => Promise<T>): Promise<T> {
		if (this.#busy) {
			throw new LockError("BUSY");
		}
		this.#busy = true;
		try {
			return await operation();
		} finally {
			this.#busy = false;
		}
	}

	#read(): Uint8Array | undefined {
		let bytes: Uint8Array;
		try {
			if (!this.#fs.exists(this.#path)) {
				return undefined;
			}
			bytes = this.#fs.readFile(this.#path, LOCK_MAX_BYTES);
		} catch (error) {
			throw new LockError("IO_FAILED", { cause: error });
		}
		if (bytes.length > LOCK_MAX_BYTES) {
			throw new LockError("LOCK_CORRUPT", { detail: "size bound exceeded" });
		}
		return bytes;
	}

	/** Write-temp, fsync, rename, directory sync. The old lock survives any failure. */
	#writeAtomic(bytes: Uint8Array): void {
		const directory = dirname(this.#path);
		const temp = `${this.#path}.tmp.${randomHex(8)}`;
		const abandon = (primary: LockError): never => {
			try {
				this.#fs.remove(temp);
			} catch (cleanup) {
				throw new LockError(primary.code, {
					detail: "temporary file could not be removed",
					cause: new AggregateError([primary, cleanup]),
				});
			}
			throw primary;
		};
		try {
			this.#fs.mkdir(directory, DIR_MODE);
		} catch (error) {
			throw new LockError("WRITE_FAILED", { cause: error });
		}
		try {
			this.#fs.writeNew(temp, bytes, FILE_MODE);
		} catch (error) {
			abandon(new LockError("WRITE_FAILED", { cause: error }));
		}
		try {
			this.#fs.rename(temp, this.#path);
		} catch (error) {
			abandon(new LockError("RENAME_FAILED", { cause: error }));
		}
		try {
			this.#fs.syncDir(directory);
		} catch (error) {
			throw new LockError("DURABILITY_UNCONFIRMED", { cause: error });
		}
	}
}
