/**
 * Zero-downtime key rotation and key lifecycle registry (execution unit 14-02,
 * SYSTEM_ARCHITECTURE §3.9).
 *
 * Generates fresh Ed25519 or 32-byte HMAC keys, seals private key material at
 * rest via `KeychainSealer`, records `KeyRotationRecord` entries with
 * `rollover_digest = SHA256(prevKeyId || nextKeyId || headDigest)` in SQLite
 * `key_rotations`, enforces `RETIRED_VERIFY_ONLY` vs `REVOKED` verification
 * windows, rejects signing rollback to retired/revoked keys, and stages
 * re-signed lockfile/policy artifacts atomically.
 */
import {
	createPrivateKey,
	createPublicKey,
	randomBytes,
	randomUUID,
} from "node:crypto";
import {
	existsSync,
	mkdirSync,
	readFileSync,
	renameSync,
	unlinkSync,
	writeFileSync,
} from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { validateKeyRotationRecord } from "../../core/src/artifacts.js";
import { sha256 } from "../../core/src/canonical.js";
import type { Clock, KeyRotationRecord } from "../../core/src/contracts.js";
import {
	base64urlEncode,
	computeKeyId,
	exportPrivateKeyPkcs8,
	exportPublicKeySpki,
	generateEd25519KeyPair,
} from "../../core/src/crypto.js";
import type { KeychainSealer } from "./keychain.js";

export type RotationRole = KeyRotationRecord["role"];
export type RotationPolicy = "RETIRED_VERIFY_ONLY" | "REVOKED";
export type KeyLifecycleState = "ACTIVE" | "RETIRED_VERIFY_ONLY" | "REVOKED";

export const ROTATION_ROLES: readonly RotationRole[] = [
	"publisher",
	"operator",
	"receipt",
	"approval",
	"log_hmac",
	"cache_hmac",
] as const;

const ASYMMETRIC_ROLES: ReadonlySet<RotationRole> = new Set([
	"publisher",
	"operator",
	"receipt",
	"approval",
]);

const HEX_64 = /^[0-9a-f]{64}$/;
const REGISTRY_FILE = "key-lifecycle.json";

export type KeyRotationErrorCode =
	| "ROLE_MISMATCH"
	| "KEY_NOT_ACTIVE"
	| "ROLLBACK_REJECTED"
	| "RESIGN_FAILED"
	| "INVALID_HEAD_DIGEST"
	| "INVALID_RECORD"
	| "STORAGE_ERROR";

export class KeyRotationError extends Error {
	readonly code: KeyRotationErrorCode;

	constructor(
		code: KeyRotationErrorCode,
		detail: string,
		options?: { cause?: unknown },
	) {
		super(`${code}: ${detail}`, options);
		this.name = "KeyRotationError";
		this.code = code;
	}
}

export interface StagedArtifact {
	readonly path: string;
	readonly bytes: Uint8Array;
}

export type RotatedKeyMaterial =
	| {
			readonly kind: "ed25519";
			readonly privateKey: CryptoKey;
			readonly publicKey: CryptoKey;
			readonly spki: Uint8Array;
			readonly spkiBase64url: string;
			readonly pkcs8: Uint8Array;
	  }
	| {
			readonly kind: "hmac";
			readonly secret: Uint8Array;
	  };

export interface ResignRequest {
	readonly role: RotationRole;
	readonly previousKeyId: string;
	readonly nextKeyId: string;
	readonly rotatedAtUtc: string;
	readonly material: RotatedKeyMaterial;
}

export interface KeyLifecycleEntry {
	readonly keyId: string;
	readonly role: RotationRole;
	readonly state: KeyLifecycleState;
	readonly spkiBase64url: string | null;
	readonly createdAtUtc: string;
	readonly rotatedAtUtc: string | null;
}

export interface AdoptKeyInput {
	readonly role: string;
	readonly secret: Uint8Array;
}

export interface RotateKeyInput {
	readonly role: string;
	readonly previousKeyId: string;
	readonly headDigest: string;
	readonly policy?: RotationPolicy;
	readonly resignActiveArtifacts?: (
		request: ResignRequest,
	) => Promise<readonly StagedArtifact[]> | readonly StagedArtifact[];
}

export interface KeyRotationManagerOptions {
	readonly db: DatabaseSync;
	readonly clock: Clock;
	readonly keyDir: string;
	readonly sealer: KeychainSealer;
}

export interface KeyRotationManager {
	adoptKey(input: AdoptKeyInput): Promise<KeyLifecycleEntry>;
	rotateKey(input: RotateKeyInput): Promise<KeyRotationRecord>;
	assertCanSign(keyId: string, role: RotationRole): KeyLifecycleEntry;
	resolveVerifyKey(
		keyId: string,
		role: RotationRole,
		artifactTimestampUtc?: string,
	): KeyLifecycleEntry;
	getTrustedKeysForVerification(
		role: RotationRole,
		artifactTimestampUtc?: string,
	): Record<string, string>;
	getKey(keyId: string): KeyLifecycleEntry | undefined;
	getActiveKey(role: RotationRole): KeyLifecycleEntry | undefined;
	listKeys(role?: RotationRole): readonly KeyLifecycleEntry[];
	listRotations(role?: RotationRole): readonly KeyRotationRecord[];
}

interface PersistedRegistry {
	readonly schemaVersion: 1;
	readonly entries: KeyLifecycleEntry[];
}

interface RotationRow {
	readonly rotation_id: string;
	readonly role: RotationRole;
	readonly previous_key_id: string;
	readonly next_key_id: string;
	readonly rollover_digest: string;
	readonly rotated_at_utc: string;
}

function isRotationRole(value: string): value is RotationRole {
	return (ROTATION_ROLES as readonly string[]).includes(value);
}

function normalizeForCompare(path: string): string {
	const resolved = resolve(path);
	return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function isInsideDir(candidate: string, dir: string): boolean {
	const normCandidate = normalizeForCompare(candidate);
	const normDir = normalizeForCompare(dir);
	if (normCandidate === normDir) return true;
	const sep = process.platform === "win32" ? "\\" : "/";
	const prefix = normDir.endsWith(sep) ? normDir : `${normDir}${sep}`;
	return normCandidate.startsWith(prefix);
}

function removeFileQuietly(path: string): void {
	if (!existsSync(path)) return;
	try {
		unlinkSync(path);
	} catch (error) {
		if (
			!(error instanceof Error && "code" in error && error.code === "ENOENT")
		) {
			throw new KeyRotationError(
				"STORAGE_ERROR",
				"failed to clean up staged temporary file",
				{ cause: error },
			);
		}
	}
}

function writeAtomic(targetPath: string, data: Uint8Array | string): void {
	const tmpPath = `${targetPath}.${randomUUID()}.tmp`;
	try {
		writeFileSync(tmpPath, data);
		renameSync(tmpPath, targetPath);
	} catch (error) {
		removeFileQuietly(tmpPath);
		throw new KeyRotationError("STORAGE_ERROR", "atomic file write failed", {
			cause: error,
		});
	}
}

function isValidForHistoricalVerify(
	entry: KeyLifecycleEntry,
	artifactTimestampUtc: string | undefined,
): boolean {
	if (entry.state === "ACTIVE") return true;
	if (entry.state !== "RETIRED_VERIFY_ONLY") return false;
	if (artifactTimestampUtc === undefined || entry.rotatedAtUtc === null) {
		return false;
	}
	const artifactMs = Date.parse(artifactTimestampUtc);
	const rotatedMs = Date.parse(entry.rotatedAtUtc);
	if (!Number.isFinite(artifactMs) || !Number.isFinite(rotatedMs)) {
		return false;
	}
	return artifactMs < rotatedMs;
}

function loadRegistry(registryPath: string): KeyLifecycleEntry[] {
	if (!existsSync(registryPath)) {
		return [];
	}
	let raw: string;
	try {
		raw = readFileSync(registryPath, "utf8");
	} catch (error) {
		throw new KeyRotationError(
			"STORAGE_ERROR",
			"failed to read key lifecycle registry",
			{ cause: error },
		);
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch (error) {
		throw new KeyRotationError(
			"INVALID_RECORD",
			"key lifecycle registry is not valid JSON",
			{ cause: error },
		);
	}
	if (
		typeof parsed !== "object" ||
		parsed === null ||
		(parsed as { schemaVersion?: unknown }).schemaVersion !== 1 ||
		!Array.isArray((parsed as { entries?: unknown }).entries)
	) {
		throw new KeyRotationError(
			"INVALID_RECORD",
			"key lifecycle registry has invalid schema",
		);
	}
	return [...(parsed as PersistedRegistry).entries];
}

export function createKeyRotationManager(
	options: KeyRotationManagerOptions,
): KeyRotationManager {
	const { db, clock, keyDir, sealer } = options;
	mkdirSync(keyDir, { recursive: true, mode: 0o700 });
	const registryPath = join(keyDir, REGISTRY_FILE);
	let entries: KeyLifecycleEntry[] = loadRegistry(registryPath);

	const insertRotationStmt = db.prepare(
		"INSERT INTO key_rotations (rotation_id, role, previous_key_id, next_key_id, rollover_digest, rotated_at_utc) VALUES (?, ?, ?, ?, ?, ?)",
	);
	const listAllRotationsStmt = db.prepare(
		"SELECT rotation_id, role, previous_key_id, next_key_id, rollover_digest, rotated_at_utc FROM key_rotations ORDER BY rowid",
	);
	const listRoleRotationsStmt = db.prepare(
		"SELECT rotation_id, role, previous_key_id, next_key_id, rollover_digest, rotated_at_utc FROM key_rotations WHERE role = ? ORDER BY rowid",
	);

	function persistRegistry(nextEntries: readonly KeyLifecycleEntry[]): void {
		const doc: PersistedRegistry = {
			schemaVersion: 1,
			entries: [...nextEntries],
		};
		writeAtomic(registryPath, JSON.stringify(doc, null, 2));
	}

	function sealedKeyPath(role: RotationRole, keyId: string): string {
		return join(keyDir, `${role}-${keyId}.sealed.json`);
	}

	async function adoptKey(input: AdoptKeyInput): Promise<KeyLifecycleEntry> {
		if (!isRotationRole(input.role)) {
			throw new KeyRotationError("INVALID_RECORD", "unrecognized key role");
		}
		const role: RotationRole = input.role;
		if (!(input.secret instanceof Uint8Array) || input.secret.length === 0) {
			throw new KeyRotationError("INVALID_RECORD", "key secret is empty");
		}

		let keyId: string;
		let spkiBase64url: string | null = null;
		if (ASYMMETRIC_ROLES.has(role)) {
			let spkiBytes: Uint8Array;
			try {
				const privKey = createPrivateKey({
					key: Buffer.from(input.secret),
					format: "der",
					type: "pkcs8",
				});
				const pubDer = createPublicKey(privKey).export({
					type: "spki",
					format: "der",
				});
				spkiBytes = new Uint8Array(pubDer);
			} catch (error) {
				throw new KeyRotationError(
					"INVALID_RECORD",
					"failed to derive Ed25519 SPKI from PKCS8 key",
					{ cause: error },
				);
			}
			keyId = await computeKeyId(spkiBytes);
			spkiBase64url = base64urlEncode(spkiBytes);
		} else {
			if (input.secret.length !== 32) {
				throw new KeyRotationError(
					"INVALID_RECORD",
					"HMAC key must be exactly 32 bytes",
				);
			}
			keyId = await sha256(input.secret);
		}

		const sealed = await sealer.seal(input.secret, {
			serverId: "aegis-host",
			purpose: "key-rotation",
			keyName: `${role}:${keyId}`,
		});
		writeAtomic(sealedKeyPath(role, keyId), JSON.stringify(sealed));

		const entry: KeyLifecycleEntry = {
			keyId,
			role,
			state: "ACTIVE",
			spkiBase64url,
			createdAtUtc: clock.nowUtc(),
			rotatedAtUtc: null,
		};
		const nextEntries = [
			...entries.filter((existing) => existing.keyId !== keyId),
			entry,
		];
		persistRegistry(nextEntries);
		entries = nextEntries;
		return entry;
	}

	async function generateNextMaterial(role: RotationRole): Promise<{
		keyId: string;
		spkiBase64url: string | null;
		secretBytes: Uint8Array;
		material: RotatedKeyMaterial;
	}> {
		if (ASYMMETRIC_ROLES.has(role)) {
			const pair = await generateEd25519KeyPair();
			const pkcs8 = await exportPrivateKeyPkcs8(pair.privateKey);
			const spki = await exportPublicKeySpki(pair.publicKey);
			const keyId = await computeKeyId(spki);
			const spkiBase64url = base64urlEncode(spki);
			return {
				keyId,
				spkiBase64url,
				secretBytes: pkcs8,
				material: {
					kind: "ed25519",
					privateKey: pair.privateKey,
					publicKey: pair.publicKey,
					spki,
					spkiBase64url,
					pkcs8,
				},
			};
		}
		const secret = new Uint8Array(randomBytes(32));
		const keyId = await sha256(secret);
		return {
			keyId,
			spkiBase64url: null,
			secretBytes: secret,
			material: { kind: "hmac", secret },
		};
	}

	async function rotateKey(input: RotateKeyInput): Promise<KeyRotationRecord> {
		if (!isRotationRole(input.role)) {
			throw new KeyRotationError("INVALID_RECORD", "unrecognized key role");
		}
		const role: RotationRole = input.role;
		if (!HEX_64.test(input.headDigest)) {
			throw new KeyRotationError(
				"INVALID_HEAD_DIGEST",
				"headDigest must be 64 lowercase hex characters",
			);
		}
		const policy: RotationPolicy = input.policy ?? "RETIRED_VERIFY_ONLY";
		if (policy !== "RETIRED_VERIFY_ONLY" && policy !== "REVOKED") {
			throw new KeyRotationError(
				"INVALID_RECORD",
				"rotation policy must be RETIRED_VERIFY_ONLY or REVOKED",
			);
		}

		const prevIndex = entries.findIndex((e) => e.keyId === input.previousKeyId);
		if (prevIndex === -1) {
			throw new KeyRotationError(
				"KEY_NOT_ACTIVE",
				"previous key does not exist in lifecycle registry",
			);
		}
		const prevEntry = entries[prevIndex];
		if (prevEntry === undefined) {
			throw new KeyRotationError("KEY_NOT_ACTIVE", "previous key unavailable");
		}
		if (prevEntry.role !== role) {
			throw new KeyRotationError(
				"ROLE_MISMATCH",
				"previous key belongs to a different role",
			);
		}
		if (prevEntry.state !== "ACTIVE") {
			throw new KeyRotationError(
				"KEY_NOT_ACTIVE",
				"previous key is not active and cannot be rotated",
			);
		}

		const rotatedAtUtc = clock.nowUtc();
		const generated = await generateNextMaterial(role);
		const rolloverDigest = await sha256(
			new TextEncoder().encode(
				`${input.previousKeyId}${generated.keyId}${input.headDigest}`,
			),
		);

		const record: KeyRotationRecord = {
			schemaVersion: 1,
			rotationId: `rot-${randomUUID()}`,
			role,
			previousKeyId: input.previousKeyId,
			nextKeyId: generated.keyId,
			rolloverDigest,
			rotatedAtUtc,
		};
		const validated = validateKeyRotationRecord(record);
		if (!validated.ok) {
			throw new KeyRotationError("INVALID_RECORD", validated.reason);
		}

		// Stage new sealed key file in keyDir (kept as .tmp until commit)
		const sealed = await sealer.seal(generated.secretBytes, {
			serverId: "aegis-host",
			purpose: "key-rotation",
			keyName: `${role}:${generated.keyId}`,
		});
		const finalKeyPath = sealedKeyPath(role, generated.keyId);
		const tmpKeyPath = `${finalKeyPath}.${randomUUID()}.tmp`;
		const stagedTmpFiles: Array<{ tmp: string; target: string }> = [];

		try {
			writeFileSync(tmpKeyPath, JSON.stringify(sealed));
			stagedTmpFiles.push({ tmp: tmpKeyPath, target: finalKeyPath });

			if (input.resignActiveArtifacts !== undefined) {
				let artifacts: readonly StagedArtifact[];
				try {
					artifacts = await input.resignActiveArtifacts({
						role,
						previousKeyId: input.previousKeyId,
						nextKeyId: generated.keyId,
						rotatedAtUtc,
						material: generated.material,
					});
				} catch (error) {
					throw new KeyRotationError(
						"RESIGN_FAILED",
						"artifact re-signing callback failed",
						{ cause: error },
					);
				}

				const seenTargets = new Set<string>();
				for (const artifact of artifacts) {
					if (!isAbsolute(artifact.path)) {
						throw new KeyRotationError(
							"RESIGN_FAILED",
							"staged artifact path must be absolute",
						);
					}
					if (isInsideDir(artifact.path, keyDir)) {
						throw new KeyRotationError(
							"RESIGN_FAILED",
							"staged artifact cannot overwrite protected key directory",
						);
					}
					const norm = normalizeForCompare(artifact.path);
					if (seenTargets.has(norm)) {
						throw new KeyRotationError(
							"RESIGN_FAILED",
							"duplicate staged artifact path",
						);
					}
					seenTargets.add(norm);
				}

				for (const artifact of artifacts) {
					const tmpArtifact = `${artifact.path}.${randomUUID()}.tmp`;
					try {
						writeFileSync(tmpArtifact, artifact.bytes);
					} catch (error) {
						removeFileQuietly(tmpArtifact);
						throw new KeyRotationError(
							"RESIGN_FAILED",
							"failed to stage re-signed artifact",
							{ cause: error },
						);
					}
					stagedTmpFiles.push({ tmp: tmpArtifact, target: artifact.path });
				}
			}

			// Prepare updated lifecycle entries
			const updatedEntries: KeyLifecycleEntry[] = entries.map((entry, idx) =>
				idx === prevIndex ? { ...entry, state: policy, rotatedAtUtc } : entry,
			);
			updatedEntries.push({
				keyId: generated.keyId,
				role,
				state: "ACTIVE",
				spkiBase64url: generated.spkiBase64url,
				createdAtUtc: rotatedAtUtc,
				rotatedAtUtc: null,
			});

			// Record rotation in SQLite inside BEGIN IMMEDIATE transaction
			db.exec("BEGIN IMMEDIATE");
			try {
				insertRotationStmt.run(
					record.rotationId,
					record.role,
					record.previousKeyId,
					record.nextKeyId,
					record.rolloverDigest,
					record.rotatedAtUtc,
				);
				// Commit all staged files atomically before committing DB transaction
				for (const pair of stagedTmpFiles) {
					renameSync(pair.tmp, pair.target);
				}
				persistRegistry(updatedEntries);
				db.exec("COMMIT");
			} catch (error) {
				db.exec("ROLLBACK");
				throw error;
			}

			entries = updatedEntries;
			return record;
		} catch (error) {
			for (const pair of stagedTmpFiles) {
				removeFileQuietly(pair.tmp);
			}
			if (error instanceof KeyRotationError) {
				throw error;
			}
			throw new KeyRotationError(
				"STORAGE_ERROR",
				"key rotation failed during commit",
				{ cause: error },
			);
		}
	}

	function assertCanSign(keyId: string, role: RotationRole): KeyLifecycleEntry {
		const entry = entries.find((e) => e.keyId === keyId);
		if (entry === undefined) {
			throw new KeyRotationError(
				"KEY_NOT_ACTIVE",
				"key is not registered in lifecycle store",
			);
		}
		if (entry.role !== role) {
			throw new KeyRotationError(
				"ROLE_MISMATCH",
				"key role does not match requested signing role",
			);
		}
		if (entry.state !== "ACTIVE") {
			throw new KeyRotationError(
				"ROLLBACK_REJECTED",
				"retired or revoked key cannot sign new artifacts",
			);
		}
		return entry;
	}

	function resolveVerifyKey(
		keyId: string,
		role: RotationRole,
		artifactTimestampUtc?: string,
	): KeyLifecycleEntry {
		const entry = entries.find((e) => e.keyId === keyId);
		if (entry === undefined) {
			throw new KeyRotationError(
				"KEY_NOT_ACTIVE",
				"verification key is not registered",
			);
		}
		if (entry.role !== role) {
			throw new KeyRotationError(
				"ROLE_MISMATCH",
				"verification key role mismatch",
			);
		}
		if (!isValidForHistoricalVerify(entry, artifactTimestampUtc)) {
			throw new KeyRotationError(
				"KEY_NOT_ACTIVE",
				"key is not valid for verification at this timestamp",
			);
		}
		return entry;
	}

	function getTrustedKeysForVerification(
		role: RotationRole,
		artifactTimestampUtc?: string,
	): Record<string, string> {
		const trusted: Record<string, string> = {};
		for (const entry of entries) {
			if (entry.role !== role || entry.spkiBase64url === null) continue;
			if (isValidForHistoricalVerify(entry, artifactTimestampUtc)) {
				trusted[entry.keyId] = entry.spkiBase64url;
			}
		}
		return trusted;
	}

	function getKey(keyId: string): KeyLifecycleEntry | undefined {
		return entries.find((e) => e.keyId === keyId);
	}

	function getActiveKey(role: RotationRole): KeyLifecycleEntry | undefined {
		return entries.find((e) => e.role === role && e.state === "ACTIVE");
	}

	function listKeys(role?: RotationRole): readonly KeyLifecycleEntry[] {
		return role === undefined
			? [...entries]
			: entries.filter((e) => e.role === role);
	}

	function listRotations(role?: RotationRole): readonly KeyRotationRecord[] {
		const rows = (role === undefined
			? listAllRotationsStmt.all()
			: listRoleRotationsStmt.all(role)) as unknown as RotationRow[];
		return rows.map((row) => ({
			schemaVersion: 1,
			rotationId: row.rotation_id,
			role: row.role,
			previousKeyId: row.previous_key_id,
			nextKeyId: row.next_key_id,
			rolloverDigest: row.rollover_digest,
			rotatedAtUtc: row.rotated_at_utc,
		}));
	}

	return {
		adoptKey,
		rotateKey,
		assertCanSign,
		resolveVerifyKey,
		getTrustedKeysForVerification,
		getKey,
		getActiveKey,
		listKeys,
		listRotations,
	};
}
