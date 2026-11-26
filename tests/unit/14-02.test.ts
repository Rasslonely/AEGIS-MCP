import { createHash, randomBytes } from "node:crypto";
import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { afterAll, afterEach, describe, expect, it } from "vitest";
import {
	type Checkpoint,
	type PublicReceipt,
	type SecurityEvent,
	validateKeyRotationRecord,
} from "../../packages/core/src/artifacts.js";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import type { Clock } from "../../packages/core/src/contracts.js";
import {
	base64urlDecode,
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	exportPrivateKeyPkcs8,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	sha256Bytes,
	signDomainPayload,
	verifyDomainPayload,
} from "../../packages/core/src/crypto.js";
import { verifyReceipt } from "../../packages/core/src/verifier.js";
import {
	createKeyRotationManager,
	KeyRotationError,
	type KeyRotationManager,
	type RotationPolicy,
	type StagedArtifact,
} from "../../packages/host/src/key-rotation.js";
import {
	createKeychainSealer,
	createKeychainSealingKeyProvider,
	createOsKeychainDriver,
	KEYCHAIN_MODES,
	KeychainError,
	type KeychainSealer,
	type OsKeychainDriver,
	resolveKeychainMode,
	type SealContext,
} from "../../packages/host/src/keychain.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";

/* ------------------------------------------------------------------ */
/* Harness                                                             */
/* ------------------------------------------------------------------ */

const T0 = Date.parse("2026-11-26T08:00:00.000Z");
const HEAD = "b".repeat(64);
const iso = (ms: number): string => new Date(ms).toISOString();

let now = T0;
const clock: Clock = {
	nowUtc: () => iso(now),
	monotonicMs: () => now,
};

const tempDirs: string[] = [];
const openDbs: DatabaseSync[] = [];

function tempDir(label: string): string {
	const dir = mkdtempSync(join(tmpdir(), `aegis-14-02-${label}-`));
	tempDirs.push(dir);
	return dir;
}

afterEach(() => {
	now = T0;
	for (const db of openDbs.splice(0)) {
		if (db.isOpen) db.close();
	}
});

afterAll(() => {
	for (const dir of tempDirs) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

/** Injectable in-memory driver. It records every call it receives. */
interface MemoryDriver extends OsKeychainDriver {
	readonly secrets: Map<string, Uint8Array>;
	calls: number;
}

function memoryDriver(
	behaviour: { available?: boolean; failLoad?: boolean } = {},
): MemoryDriver {
	const secrets = new Map<string, Uint8Array>();
	const driver: MemoryDriver = {
		name: "memory",
		secrets,
		calls: 0,
		async isAvailable() {
			driver.calls += 1;
			return behaviour.available ?? true;
		},
		async load(account) {
			driver.calls += 1;
			if (behaviour.failLoad === true) {
				throw new Error("keychain daemon crashed");
			}
			const found = secrets.get(account);
			return found === undefined ? null : found.slice();
		},
		async store(account, secret) {
			driver.calls += 1;
			secrets.set(account, secret.slice());
		},
	};
	return driver;
}

async function fileSealer(label: string): Promise<{
	sealer: KeychainSealer;
	storageDir: string;
}> {
	const storageDir = join(tempDir(label), "keychain");
	const sealer = await createKeychainSealer({
		mode: "FILE_ACL",
		storageDir,
	});
	return { sealer, storageDir };
}

async function rejection(promise: Promise<unknown>): Promise<unknown> {
	try {
		await promise;
	} catch (error) {
		return error;
	}
	throw new Error("expected the promise to reject");
}

async function keychainCode(promise: Promise<unknown>): Promise<string> {
	const error = await rejection(promise);
	expect(error).toBeInstanceOf(KeychainError);
	return (error as KeychainError).code;
}

async function rotationCode(promise: Promise<unknown>): Promise<string> {
	const error = await rejection(promise);
	expect(error).toBeInstanceOf(KeyRotationError);
	return (error as KeyRotationError).code;
}

const CONTEXT: SealContext = {
	purpose: "token-vault",
	keyName: "oauth-refresh",
	serverId: "server-a",
};

/* ------------------------------------------------------------------ */
/* Keychain backend policy                                             */
/* ------------------------------------------------------------------ */

describe("14-02 keychain mode resolution", () => {
	it("defaults to AUTO and accepts every documented mode", () => {
		expect(resolveKeychainMode({})).toBe("AUTO");
		expect(resolveKeychainMode({ AEGIS_KEYCHAIN_BACKEND: "" })).toBe("AUTO");
		for (const mode of KEYCHAIN_MODES) {
			expect(resolveKeychainMode({ AEGIS_KEYCHAIN_BACKEND: mode })).toBe(mode);
		}
	});

	it("rejects an unknown or differently cased mode", () => {
		for (const bad of ["os_keychain", "PLAINTEXT", "FILE", " AUTO"]) {
			expect(() =>
				resolveKeychainMode({ AEGIS_KEYCHAIN_BACKEND: bad }),
			).toThrow(KeychainError);
		}
	});
});

describe("14-02 keychain backend fail-closed policy", () => {
	it("OS_KEYCHAIN fails closed when the keychain is unavailable", async () => {
		const storageDir = join(tempDir("os-unavailable"), "keychain");
		const driver = memoryDriver({ available: false });
		const code = await keychainCode(
			createKeychainSealer({ mode: "OS_KEYCHAIN", storageDir, driver }),
		);
		expect(code).toBe("OS_KEYCHAIN_UNAVAILABLE");
		expect(existsSync(storageDir) ? readdirSync(storageDir) : []).toEqual([]);
	});

	it("OS_KEYCHAIN from the environment fails closed when the driver errors", async () => {
		const storageDir = join(tempDir("os-failing"), "keychain");
		const driver = memoryDriver({ failLoad: true });
		const code = await keychainCode(
			createKeychainSealer({
				env: { AEGIS_KEYCHAIN_BACKEND: "OS_KEYCHAIN" },
				storageDir,
				driver,
			}),
		);
		expect(code).toBe("OS_KEYCHAIN_FAILED");
		expect(existsSync(storageDir) ? readdirSync(storageDir) : []).toEqual([]);
	});

	it("AUTO never falls back to FILE_ACL when an available keychain fails", async () => {
		const storageDir = join(tempDir("auto-failing"), "keychain");
		const driver = memoryDriver({ failLoad: true });
		const code = await keychainCode(
			createKeychainSealer({ mode: "AUTO", storageDir, driver }),
		);
		expect(code).toBe("OS_KEYCHAIN_FAILED");
		expect(existsSync(storageDir) ? readdirSync(storageDir) : []).toEqual([]);
	});

	it("AUTO falls back to FILE_ACL and reports it honestly", async () => {
		const storageDir = join(tempDir("auto-fallback"), "keychain");
		const driver = memoryDriver({ available: false });
		const sealer = await createKeychainSealer({
			mode: "AUTO",
			storageDir,
			driver,
		});
		expect(sealer.mode).toBe("AUTO");
		expect(sealer.backend).toBe("FILE_ACL");
		expect(driver.secrets.size).toBe(0);
		expect(readdirSync(storageDir).length).toBe(1);
		const blob = await sealer.seal(Uint8Array.of(1, 2, 3), CONTEXT);
		expect(blob.backend).toBe("FILE_ACL");
		expect([...(await sealer.unseal(blob, CONTEXT))]).toEqual([1, 2, 3]);
	});

	it("AUTO uses the OS keychain when it is available and writes no key file", async () => {
		const storageDir = join(tempDir("auto-os"), "keychain");
		const driver = memoryDriver();
		const sealer = await createKeychainSealer({
			mode: "AUTO",
			storageDir,
			driver,
		});
		expect(sealer.backend).toBe("OS_KEYCHAIN");
		expect(driver.secrets.size).toBe(1);
		expect([...driver.secrets.values()][0]?.length).toBe(32);
		expect(existsSync(storageDir) ? readdirSync(storageDir) : []).toEqual([]);
		const blob = await sealer.seal(new TextEncoder().encode("secret"), CONTEXT);
		expect(blob.backend).toBe("OS_KEYCHAIN");
		const reopened = await createKeychainSealer({
			mode: "OS_KEYCHAIN",
			storageDir,
			driver,
		});
		expect(new TextDecoder().decode(await reopened.unseal(blob, CONTEXT))).toBe(
			"secret",
		);
	});

	it("FILE_ACL never touches the OS keychain driver", async () => {
		const storageDir = join(tempDir("file-only"), "keychain");
		const driver = memoryDriver();
		const sealer = await createKeychainSealer({
			mode: "FILE_ACL",
			storageDir,
			driver,
		});
		expect(sealer.backend).toBe("FILE_ACL");
		expect(driver.calls).toBe(0);
	});

	it("rejects a master key file of the wrong length", async () => {
		const { storageDir } = await fileSealer("bad-length");
		const [file] = readdirSync(storageDir);
		expect(file).toBeDefined();
		writeFileSync(join(storageDir, String(file)), randomBytes(31));
		const code = await keychainCode(
			createKeychainSealer({ mode: "FILE_ACL", storageDir }),
		);
		expect(code).toBe("INVALID_KEY_LENGTH");
	});

	it("rejects a relative storage directory", async () => {
		const code = await keychainCode(
			createKeychainSealer({ mode: "FILE_ACL", storageDir: "relative/dir" }),
		);
		expect(code).toBe("FILE_ACL_FAILED");
	});

	it.runIf(process.platform === "win32")(
		"round-trips a 32-byte key through the real Windows DPAPI",
		async () => {
			const storageDir = join(tempDir("dpapi"), "keychain");
			const driver = createOsKeychainDriver({ storageDir });
			expect(await driver.isAvailable()).toBe(true);
			const secret = randomBytes(32);
			await driver.store("aegis-14-02-probe", secret);
			const loaded = await driver.load("aegis-14-02-probe");
			expect(loaded).not.toBeNull();
			expect(Buffer.from(loaded ?? new Uint8Array()).equals(secret)).toBe(true);
			expect(await driver.load("aegis-14-02-absent")).toBeNull();
			const blobFile = readFileSync(
				join(storageDir, "aegis-14-02-probe.dpapi"),
			);
			expect(blobFile.includes(secret)).toBe(false);

			const sealer = await createKeychainSealer({
				mode: "OS_KEYCHAIN",
				storageDir,
				driver,
			});
			expect(sealer.backend).toBe("OS_KEYCHAIN");
			const blob = await sealer.seal(secret, CONTEXT);
			expect(
				Buffer.from(await sealer.unseal(blob, CONTEXT)).equals(secret),
			).toBe(true);
		},
		30_000,
	);
});

/* ------------------------------------------------------------------ */
/* Authenticated context binding                                       */
/* ------------------------------------------------------------------ */

function flipBit(encoded: string, byteFromEnd: number): string {
	const bytes = base64urlDecode(encoded);
	const index = bytes.length - 1 - byteFromEnd;
	bytes[index] = (bytes[index] ?? 0) ^ 0x01;
	return base64urlEncode(bytes);
}

describe("14-02 AAD and context binding", () => {
	it("round-trips and binds the blob to its context", async () => {
		const { sealer } = await fileSealer("aad");
		const plaintext = randomBytes(48);
		const blob = await sealer.seal(plaintext, CONTEXT);
		expect(blob.ciphertext).not.toContain(base64urlEncode(plaintext));
		expect(
			Buffer.from(await sealer.unseal(blob, CONTEXT)).equals(plaintext),
		).toBe(true);

		for (const other of [
			{ ...CONTEXT, serverId: "server-b" },
			{ ...CONTEXT, purpose: "log-key" },
			{ ...CONTEXT, keyName: "other-key" },
			{ purpose: CONTEXT.purpose, keyName: CONTEXT.keyName },
		] satisfies SealContext[]) {
			expect(await keychainCode(sealer.unseal(blob, other))).toBe(
				"AAD_MISMATCH",
			);
		}
	});

	it("fails closed on a one-bit change in ciphertext, tag or nonce", async () => {
		const { sealer } = await fileSealer("tamper");
		const blob = await sealer.seal(randomBytes(32), CONTEXT);
		const variants = [
			{ ...blob, ciphertext: flipBit(blob.ciphertext, 40) },
			{ ...blob, ciphertext: flipBit(blob.ciphertext, 0) },
			{ ...blob, nonce: flipBit(blob.nonce, 0) },
		];
		for (const tampered of variants) {
			expect(await keychainCode(sealer.unseal(tampered, CONTEXT))).toBe(
				"UNSEAL_FAILED",
			);
		}
	});

	it("does not accept another context's digest to bypass the binding", async () => {
		const { sealer } = await fileSealer("digest-swap");
		const other: SealContext = { ...CONTEXT, serverId: "server-b" };
		const blob = await sealer.seal(randomBytes(32), CONTEXT);
		const otherBlob = await sealer.seal(randomBytes(32), other);
		const forged = { ...blob, contextDigest: otherBlob.contextDigest };
		expect(await keychainCode(sealer.unseal(forged, other))).toBe(
			"UNSEAL_FAILED",
		);
	});

	it("rejects malformed blobs and blobs from another master key", async () => {
		const first = await fileSealer("blob-a");
		const second = await fileSealer("blob-b");
		const blob = await first.sealer.seal(randomBytes(32), CONTEXT);
		expect(await keychainCode(second.sealer.unseal(blob, CONTEXT))).toBe(
			"UNSEAL_FAILED",
		);
		for (const malformed of [
			null,
			{},
			{ ...blob, version: 2 },
			{ ...blob, backend: "PLAINTEXT" },
			{ ...blob, nonce: "AAAA" },
			{ ...blob, ciphertext: "AA" },
			{ ...blob, extra: true },
		]) {
			expect(
				await keychainCode(
					first.sealer.unseal(malformed as unknown as typeof blob, CONTEXT),
				),
			).toBe("INVALID_SEALED_BLOB");
		}
	});

	it("rejects an invalid context", async () => {
		const { sealer } = await fileSealer("context");
		const code = await keychainCode(
			sealer.seal(Uint8Array.of(1), { purpose: "", keyName: "k" }),
		);
		expect(code).toBe("INVALID_CONTEXT");
	});
});

describe("14-02 sealing key provider", () => {
	it("persists one sealed 32-byte key that only its context can open", async () => {
		const { sealer, storageDir } = await fileSealer("provider");
		const keyPath = join(tempDir("provider-key"), "vault", "sealing.json");
		const provider = createKeychainSealingKeyProvider(sealer, keyPath, CONTEXT);
		const first = await provider.getSealingKey();
		expect(first).toBeInstanceOf(Uint8Array);
		expect(first.byteLength).toBe(32);
		first.fill(0);

		const second = await provider.getSealingKey();
		const reopened = await createKeychainSealer({
			mode: "FILE_ACL",
			storageDir,
		});
		const third = await createKeychainSealingKeyProvider(
			reopened,
			keyPath,
			CONTEXT,
		).getSealingKey();
		expect(Buffer.from(third).equals(Buffer.from(second))).toBe(true);
		expect(readFileSync(keyPath, "utf8")).not.toContain(
			base64urlEncode(second),
		);

		const wrongContext = createKeychainSealingKeyProvider(sealer, keyPath, {
			...CONTEXT,
			serverId: "server-b",
		});
		expect(
			await keychainCode(Promise.resolve(wrongContext.getSealingKey())),
		).toBe("AAD_MISMATCH");
	});

	it("fails closed on a corrupted key file instead of regenerating", async () => {
		const { sealer } = await fileSealer("provider-corrupt");
		const dir = tempDir("provider-corrupt-key");
		const keyPath = join(dir, "sealing.json");
		writeFileSync(keyPath, "{not json");
		const provider = createKeychainSealingKeyProvider(sealer, keyPath, CONTEXT);
		expect(await keychainCode(Promise.resolve(provider.getSealingKey()))).toBe(
			"INVALID_SEALED_BLOB",
		);
		expect(readFileSync(keyPath, "utf8")).toBe("{not json");
	});
});

/* ------------------------------------------------------------------ */
/* Key rotation                                                        */
/* ------------------------------------------------------------------ */

interface World {
	db: DatabaseSync;
	manager: KeyRotationManager;
	sealer: KeychainSealer;
	keyDir: string;
	work: string;
}

async function createWorld(): Promise<World> {
	const work = tempDir("rotation");
	const db = openDatabase(join(work, "state", "state.sqlite"));
	openDbs.push(db);
	migrate(db, clock);
	const { sealer } = await fileSealer("rotation-sealer");
	const keyDir = join(work, "rotation-keys");
	const manager = createKeyRotationManager({ db, clock, keyDir, sealer });
	return { db, manager, sealer, keyDir, work };
}

async function adoptReceiptKey(
	world: World,
): Promise<{ keyId: string; privateKey: CryptoKey }> {
	const pair = await generateEd25519KeyPair();
	const pkcs8 = await exportPrivateKeyPkcs8(pair.privateKey);
	const spki = await exportPublicKeySpki(pair.publicKey);
	const adopted = await world.manager.adoptKey({
		role: "receipt",
		secret: pkcs8,
	});
	expect(adopted.keyId).toBe(await computeKeyId(spki));
	expect(adopted.state).toBe("ACTIVE");
	return { keyId: adopted.keyId, privateKey: pair.privateKey };
}

interface RotationRow {
	rotation_id: string;
	role: string;
	previous_key_id: string;
	next_key_id: string;
	rollover_digest: string;
	rotated_at_utc: string;
}

function rotationRows(db: DatabaseSync): RotationRow[] {
	return db
		.prepare(
			"SELECT rotation_id, role, previous_key_id, next_key_id, rollover_digest, rotated_at_utc FROM key_rotations ORDER BY rowid",
		)
		.all() as unknown as RotationRow[];
}

const toHex = (bytes: Uint8Array): string =>
	Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

async function buildReceipt(
	privateKey: CryptoKey,
	keyId: string,
	createdAtUtc: string,
): Promise<PublicReceipt> {
	const event: SecurityEvent = {
		schemaVersion: 1,
		event_id: "evt-0001",
		logId: "log-main",
		seq: 1,
		contextId: null,
		agentRunId: null,
		serverId: "server-a",
		operationId: null,
		occurredAtUtc: createdAtUtc,
		layer: "POLICY",
		decision: "ALLOW",
		reason: "POLICY_ALLOW",
		method: "tools/call",
		name: "read_file",
		payloadSha256: null,
		traceparent: null,
		scenario: null,
		source_reference: null,
		execution_mode: "LIVE_INTERCEPTION",
		is_real_interception: true,
		latency_ms: null,
		verification: "PASSED",
		evidenceTier: "tier_1_primary",
	};
	const body = canonicalBytes({ ...event });
	const chained = new Uint8Array(32 + body.length);
	chained.set(body, 32);
	const headDigest = toHex(await sha256Bytes(chained));
	const checkpoint: Checkpoint = {
		schemaVersion: 1,
		receiptId: "rcpt-0001",
		logId: "log-main",
		firstSeq: 1,
		lastSeq: 1,
		eventCount: 1,
		genesisDigest: "0".repeat(64),
		headDigest,
		createdAtUtc,
		keyId,
	};
	const signature = await signDomainPayload(
		DOMAINS.RECEIPT,
		{ ...checkpoint },
		privateKey,
		keyId,
	);
	return { schemaVersion: 1, checkpoint, events: [event], signature };
}

describe("14-02 key rotation records", () => {
	it("records a valid rotation with the exact rollover digest", async () => {
		const world = await createWorld();
		const previous = await adoptReceiptKey(world);
		now = T0 + 60_000;
		const record = await world.manager.rotateKey({
			role: "receipt",
			previousKeyId: previous.keyId,
			headDigest: HEAD,
		});

		const checked = validateKeyRotationRecord(record);
		expect(checked.ok).toBe(true);
		expect(record.role).toBe("receipt");
		expect(record.previousKeyId).toBe(previous.keyId);
		expect(record.nextKeyId).toMatch(/^[0-9a-f]{64}$/);
		expect(record.nextKeyId).not.toBe(previous.keyId);
		expect(record.rotatedAtUtc).toBe(iso(T0 + 60_000));
		const expected = createHash("sha256")
			.update(`${previous.keyId}${record.nextKeyId}${HEAD}`, "utf8")
			.digest("hex");
		expect(record.rolloverDigest).toBe(expected);
		expect(record.rolloverDigest).toBe(
			await sha256(
				new TextEncoder().encode(`${previous.keyId}${record.nextKeyId}${HEAD}`),
			),
		);

		const rows = rotationRows(world.db);
		expect(rows).toEqual([
			{
				rotation_id: record.rotationId,
				role: "receipt",
				previous_key_id: previous.keyId,
				next_key_id: record.nextKeyId,
				rollover_digest: expected,
				rotated_at_utc: iso(T0 + 60_000),
			},
		]);
		expect(world.manager.listRotations()).toEqual([record]);
	});

	it("keeps the previous key in history and activates the next key", async () => {
		const world = await createWorld();
		const previous = await adoptReceiptKey(world);
		const record = await world.manager.rotateKey({
			role: "receipt",
			previousKeyId: previous.keyId,
			headDigest: HEAD,
		});
		expect(world.manager.getKey(previous.keyId)?.state).toBe(
			"RETIRED_VERIFY_ONLY",
		);
		expect(world.manager.getKey(record.nextKeyId)?.state).toBe("ACTIVE");
		expect(world.manager.getActiveKey("receipt")?.keyId).toBe(record.nextKeyId);
		expect(world.manager.listKeys("receipt").map((key) => key.keyId)).toEqual([
			previous.keyId,
			record.nextKeyId,
		]);

		const reopened = createKeyRotationManager({
			db: world.db,
			clock,
			keyDir: world.keyDir,
			sealer: world.sealer,
		});
		expect(reopened.getKey(previous.keyId)?.state).toBe("RETIRED_VERIFY_ONLY");
		expect(reopened.getActiveKey("receipt")?.keyId).toBe(record.nextKeyId);
		expect(reopened.listRotations()).toEqual([record]);
	});

	it("seals new private key material at rest", async () => {
		const world = await createWorld();
		const previous = await adoptReceiptKey(world);
		const record = await world.manager.rotateKey({
			role: "receipt",
			previousKeyId: previous.keyId,
			headDigest: HEAD,
		});
		const files = readdirSync(world.keyDir);
		expect(files.some((name) => name.endsWith(".tmp"))).toBe(false);
		const sealedName = files.find((name) => name.includes(record.nextKeyId));
		expect(sealedName).toBeDefined();
		const text = readFileSync(join(world.keyDir, String(sealedName)), "utf8");
		expect(JSON.parse(text)).toMatchObject({ version: 1, backend: "FILE_ACL" });
		expect(text).not.toContain("MC4CAQAwBQYDK2Vw");
	});

	it("rejects rollback to the previous key for new signing", async () => {
		const world = await createWorld();
		const previous = await adoptReceiptKey(world);
		const record = await world.manager.rotateKey({
			role: "receipt",
			previousKeyId: previous.keyId,
			headDigest: HEAD,
		});
		expect(() =>
			world.manager.assertCanSign(previous.keyId, "receipt"),
		).toThrow(KeyRotationError);
		try {
			world.manager.assertCanSign(previous.keyId, "receipt");
		} catch (error) {
			expect((error as KeyRotationError).code).toBe("ROLLBACK_REJECTED");
		}
		expect(() =>
			world.manager.assertCanSign(record.nextKeyId, "receipt"),
		).not.toThrow();
		expect(() =>
			world.manager.assertCanSign("c".repeat(64), "receipt"),
		).toThrow(/KEY_NOT_ACTIVE/);
		expect(() =>
			world.manager.assertCanSign(record.nextKeyId, "operator"),
		).toThrow(/ROLE_MISMATCH/);

		expect(
			await rotationCode(
				world.manager.rotateKey({
					role: "receipt",
					previousKeyId: previous.keyId,
					headDigest: HEAD,
				}),
			),
		).toBe("KEY_NOT_ACTIVE");
		expect(rotationRows(world.db).length).toBe(1);
	});

	it("keeps a historical receipt verifiable when the policy is RETIRED_VERIFY_ONLY", async () => {
		const world = await createWorld();
		const previous = await adoptReceiptKey(world);
		const createdAtUtc = iso(T0 + 1_000);
		const receipt = await buildReceipt(
			previous.privateKey,
			previous.keyId,
			createdAtUtc,
		);
		now = T0 + 120_000;
		const record = await world.manager.rotateKey({
			role: "receipt",
			previousKeyId: previous.keyId,
			headDigest: HEAD,
			policy: "RETIRED_VERIFY_ONLY",
		});

		const pinned = world.manager.getTrustedKeysForVerification(
			"receipt",
			createdAtUtc,
		);
		expect(Object.keys(pinned).sort()).toEqual(
			[previous.keyId, record.nextKeyId].sort(),
		);
		const report = await verifyReceipt(receipt, pinned);
		expect(report.status).toBe("SIGNATURE_AND_CHAIN_VALID");
		expect(report.keyId).toBe(previous.keyId);
		expect(
			world.manager.resolveVerifyKey(previous.keyId, "receipt", createdAtUtc)
				.state,
		).toBe("RETIRED_VERIFY_ONLY");

		const afterRotation = iso(T0 + 120_001);
		expect(
			Object.keys(
				world.manager.getTrustedKeysForVerification("receipt", afterRotation),
			),
		).toEqual([record.nextKeyId]);
		expect(
			Object.keys(world.manager.getTrustedKeysForVerification("receipt")),
		).toEqual([record.nextKeyId]);
		expect(
			(
				await verifyReceipt(
					receipt,
					world.manager.getTrustedKeysForVerification("receipt", afterRotation),
				)
			).status,
		).toBe("UNTRUSTED_KEY");
		expect(() =>
			world.manager.resolveVerifyKey(previous.keyId, "receipt", afterRotation),
		).toThrow(/KEY_NOT_ACTIVE/);
		expect(() =>
			world.manager.resolveVerifyKey(previous.keyId, "receipt"),
		).toThrow(/KEY_NOT_ACTIVE/);
	});

	it("rejects a historical receipt when the policy is REVOKED", async () => {
		const world = await createWorld();
		const previous = await adoptReceiptKey(world);
		const createdAtUtc = iso(T0 + 1_000);
		const receipt = await buildReceipt(
			previous.privateKey,
			previous.keyId,
			createdAtUtc,
		);
		now = T0 + 120_000;
		const policy: RotationPolicy = "REVOKED";
		const record = await world.manager.rotateKey({
			role: "receipt",
			previousKeyId: previous.keyId,
			headDigest: HEAD,
			policy,
		});
		expect(world.manager.getKey(previous.keyId)?.state).toBe("REVOKED");
		const pinned = world.manager.getTrustedKeysForVerification(
			"receipt",
			createdAtUtc,
		);
		expect(Object.keys(pinned)).toEqual([record.nextKeyId]);
		expect((await verifyReceipt(receipt, pinned)).status).toBe("UNTRUSTED_KEY");
		expect(() =>
			world.manager.resolveVerifyKey(previous.keyId, "receipt", createdAtUtc),
		).toThrow(/KEY_NOT_ACTIVE/);
		expect(() =>
			world.manager.assertCanSign(previous.keyId, "receipt"),
		).toThrow(/ROLLBACK_REJECTED/);
	});

	it("rejects a mismatched role, a bad head digest and an unknown role", async () => {
		const world = await createWorld();
		const previous = await adoptReceiptKey(world);
		expect(
			await rotationCode(
				world.manager.rotateKey({
					role: "operator",
					previousKeyId: previous.keyId,
					headDigest: HEAD,
				}),
			),
		).toBe("ROLE_MISMATCH");
		for (const headDigest of [
			"B".repeat(64),
			"b".repeat(63),
			"",
			"z".repeat(64),
		]) {
			expect(
				await rotationCode(
					world.manager.rotateKey({
						role: "receipt",
						previousKeyId: previous.keyId,
						headDigest,
					}),
				),
			).toBe("INVALID_HEAD_DIGEST");
		}
		expect(
			await rotationCode(
				world.manager.rotateKey({
					role: "root",
					previousKeyId: previous.keyId,
					headDigest: HEAD,
				}),
			),
		).toBe("INVALID_RECORD");
		expect(
			await rotationCode(
				world.manager.rotateKey({
					role: "receipt",
					previousKeyId: "d".repeat(64),
					headDigest: HEAD,
				}),
			),
		).toBe("KEY_NOT_ACTIVE");
		expect(rotationRows(world.db)).toEqual([]);
		expect(world.manager.getKey(previous.keyId)?.state).toBe("ACTIVE");
	});

	it("rotates an HMAC role with a fresh 32-byte key", async () => {
		const world = await createWorld();
		const secret = randomBytes(32);
		const adopted = await world.manager.adoptKey({
			role: "log_hmac",
			secret,
		});
		expect(adopted.keyId).toBe(
			createHash("sha256").update(secret).digest("hex"),
		);
		expect(adopted.spkiBase64url).toBeNull();
		const record = await world.manager.rotateKey({
			role: "log_hmac",
			previousKeyId: adopted.keyId,
			headDigest: HEAD,
		});
		expect(record.role).toBe("log_hmac");
		expect(record.nextKeyId).not.toBe(adopted.keyId);
		expect(rotationRows(world.db).length).toBe(1);
		expect(world.manager.getTrustedKeysForVerification("log_hmac")).toEqual({});
	});
});

describe("14-02 atomic re-signing", () => {
	async function lockAndPolicy(world: World): Promise<{
		lockPath: string;
		policyPath: string;
		lockBytes: Uint8Array;
		policyBytes: Uint8Array;
	}> {
		const lockPath = join(world.work, "mcp-lock.json");
		const policyPath = join(world.work, "policy.json");
		const lockBytes = new TextEncoder().encode('{"lock":"v1"}');
		const policyBytes = new TextEncoder().encode('{"policy":"v1"}');
		writeFileSync(lockPath, lockBytes);
		writeFileSync(policyPath, policyBytes);
		return { lockPath, policyPath, lockBytes, policyBytes };
	}

	const leftovers = (dir: string): string[] =>
		readdirSync(dir).filter((name) => name.endsWith(".tmp"));

	it("replaces every artifact with output signed by the new key", async () => {
		const world = await createWorld();
		const previous = await adoptReceiptKey(world);
		const files = await lockAndPolicy(world);
		let signedWith = "";
		const record = await world.manager.rotateKey({
			role: "receipt",
			previousKeyId: previous.keyId,
			headDigest: HEAD,
			async resignActiveArtifacts(request) {
				expect(request.previousKeyId).toBe(previous.keyId);
				if (request.material.kind !== "ed25519") {
					throw new Error("expected an Ed25519 key");
				}
				signedWith = request.nextKeyId;
				const payload = { artifact: "lock", version: 2 };
				const signature = await signDomainPayload(
					DOMAINS.LOCK,
					payload,
					request.material.privateKey,
					request.nextKeyId,
				);
				const verified = await verifyDomainPayload(
					DOMAINS.LOCK,
					payload,
					signature,
					request.material.spki,
				);
				expect(verified.ok).toBe(true);
				return [
					{
						path: files.lockPath,
						bytes: new TextEncoder().encode(
							JSON.stringify({ payload, signature }),
						),
					},
					{
						path: files.policyPath,
						bytes: new TextEncoder().encode(`{"policy":"v2"}`),
					},
				] satisfies StagedArtifact[];
			},
		});
		expect(signedWith).toBe(record.nextKeyId);
		expect(readFileSync(files.lockPath, "utf8")).toContain(record.nextKeyId);
		expect(readFileSync(files.policyPath, "utf8")).toBe('{"policy":"v2"}');
		expect(leftovers(world.work)).toEqual([]);
		expect(leftovers(world.keyDir)).toEqual([]);
		expect(rotationRows(world.db).length).toBe(1);
	});

	async function expectUntouched(
		world: World,
		files: Awaited<ReturnType<typeof lockAndPolicy>>,
		previousKeyId: string,
		keyDirBefore: string[],
	): Promise<void> {
		expect(
			Buffer.from(readFileSync(files.lockPath)).equals(
				Buffer.from(files.lockBytes),
			),
		).toBe(true);
		expect(
			Buffer.from(readFileSync(files.policyPath)).equals(
				Buffer.from(files.policyBytes),
			),
		).toBe(true);
		expect(leftovers(world.work)).toEqual([]);
		expect(leftovers(world.keyDir)).toEqual([]);
		expect(readdirSync(world.keyDir).sort()).toEqual(keyDirBefore);
		expect(rotationRows(world.db)).toEqual([]);
		expect(world.manager.getKey(previousKeyId)?.state).toBe("ACTIVE");
		expect(world.manager.getActiveKey("receipt")?.keyId).toBe(previousKeyId);
		expect(world.manager.listRotations()).toEqual([]);
	}

	it("preserves lock and policy when the re-signer throws", async () => {
		const world = await createWorld();
		const previous = await adoptReceiptKey(world);
		const files = await lockAndPolicy(world);
		const keyDirBefore = readdirSync(world.keyDir).sort();
		const code = await rotationCode(
			world.manager.rotateKey({
				role: "receipt",
				previousKeyId: previous.keyId,
				headDigest: HEAD,
				async resignActiveArtifacts() {
					throw new Error("signer offline");
				},
			}),
		);
		expect(code).toBe("RESIGN_FAILED");
		await expectUntouched(world, files, previous.keyId, keyDirBefore);
	});

	it("preserves lock and policy when a write fails mid-way", async () => {
		const world = await createWorld();
		const previous = await adoptReceiptKey(world);
		const files = await lockAndPolicy(world);
		const keyDirBefore = readdirSync(world.keyDir).sort();
		const missingDir = join(world.work, "missing", "policy.json");
		const code = await rotationCode(
			world.manager.rotateKey({
				role: "receipt",
				previousKeyId: previous.keyId,
				headDigest: HEAD,
				resignActiveArtifacts: () => [
					{ path: files.lockPath, bytes: Uint8Array.of(1, 2, 3) },
					{ path: missingDir, bytes: Uint8Array.of(4, 5, 6) },
				],
			}),
		);
		expect(code).toBe("RESIGN_FAILED");
		await expectUntouched(world, files, previous.keyId, keyDirBefore);
	});

	it("rejects duplicate or relative artifact paths and protected key files", async () => {
		const world = await createWorld();
		const previous = await adoptReceiptKey(world);
		const files = await lockAndPolicy(world);
		const keyDirBefore = readdirSync(world.keyDir).sort();
		const registryPath = join(world.keyDir, "key-lifecycle.json");
		const attempts: StagedArtifact[][] = [
			[
				{ path: files.lockPath, bytes: Uint8Array.of(1) },
				{ path: files.lockPath, bytes: Uint8Array.of(2) },
			],
			[{ path: "relative.json", bytes: Uint8Array.of(1) }],
			[{ path: registryPath, bytes: Uint8Array.of(1) }],
		];
		for (const artifacts of attempts) {
			expect(
				await rotationCode(
					world.manager.rotateKey({
						role: "receipt",
						previousKeyId: previous.keyId,
						headDigest: HEAD,
						resignActiveArtifacts: () => artifacts,
					}),
				),
			).toBe("RESIGN_FAILED");
		}
		await expectUntouched(world, files, previous.keyId, keyDirBefore);
		expect(mkdirSync(world.work, { recursive: true })).toBeUndefined();
	});
});
