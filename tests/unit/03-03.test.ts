import { execFileSync } from "node:child_process";
import {
	chmodSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
	base64urlEncode,
	computeKeyId,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	importPrivateKeyPkcs8,
	signEd25519,
	verifyEd25519,
} from "../../packages/core/src/crypto.js";
import {
	createNodeFsProvider,
	defaultAegisHome,
	type FsProvider,
	findForeignAclPrincipals,
	KeysError,
	KeyTrustStore,
	type PermissionProvider,
	type PublicKeyRecord,
	parseRegistry,
	validatePublicKeyRecord,
} from "../../packages/host/src/keys.js";

vi.setConfig({ testTimeout: 60_000 });

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const IS_WINDOWS = process.platform === "win32";
const encoder = new TextEncoder();
const realFs = createNodeFsProvider();

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

const created: string[] = [];

function tempRoot(): string {
	const dir = mkdtempSync(join(tmpdir(), "aegis-03-03-"));
	created.push(dir);
	return dir;
}

afterEach(() => {
	for (const dir of created.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

async function rejectionOf(operation: () => unknown): Promise<unknown> {
	try {
		await operation();
	} catch (error) {
		return error;
	}
	throw new Error("expected the operation to reject");
}

async function expectCode(
	operation: () => unknown,
	code: string,
): Promise<KeysError> {
	const error = await rejectionOf(operation);
	expect(error).toBeInstanceOf(KeysError);
	expect(error).toMatchObject({ code });
	return error as KeysError;
}

interface GeneratedKey {
	spki: Uint8Array;
	spkiBase64url: string;
	keyId: string;
}

async function generateKey(): Promise<GeneratedKey> {
	const pair = await generateEd25519KeyPair();
	const spki = await exportPublicKeySpki(pair.publicKey);
	return {
		spki,
		spkiBase64url: base64urlEncode(spki),
		keyId: await computeKeyId(spki),
	};
}

async function makeRecord(
	overrides: Record<string, unknown> = {},
	role: PublicKeyRecord["role"] = "operator",
): Promise<Record<string, unknown>> {
	const key = await generateKey();
	return {
		keyId: key.keyId,
		role,
		spkiBase64url: key.spkiBase64url,
		status: "TRUSTED",
		approvedAtUtc: "2026-11-24T08:00:00.000Z",
		...overrides,
	};
}

function newHome(): string {
	return join(tempRoot(), "aegis-home");
}

async function initializedStore(
	extra: { fs?: FsProvider; permissions?: PermissionProvider } = {},
): Promise<{ store: KeyTrustStore; home: string }> {
	const home = newHome();
	const store = KeyTrustStore.open({ aegisHome: home, ...extra });
	await store.init();
	return { store, home };
}

function writeRegistry(home: string, text: string): void {
	writeFileSync(join(home, "trust", "public-keys.json"), text, {
		mode: 0o600,
	});
}

function readRegistryBytes(home: string): Buffer {
	return readFileSync(join(home, "trust", "public-keys.json"));
}

function failingRename(): FsProvider {
	return {
		...realFs,
		rename() {
			throw Object.assign(new Error("simulated rename failure"), {
				code: "EXDEV",
			});
		},
	};
}

function windowsTool(name: string): string {
	return join(process.env.SystemRoot ?? "C:\\Windows", "System32", name);
}

/* ------------------------------------------------------------------ */
/* Record schema (§4.2)                                                */
/* ------------------------------------------------------------------ */

describe("03-03 registry record validation", () => {
	it("accepts a valid record for every role and returns exactly the five fields", async () => {
		for (const role of [
			"publisher",
			"operator",
			"receipt",
			"approval",
		] as const) {
			const input = await makeRecord({}, role);
			const record = await validatePublicKeyRecord(input);
			expect(Object.keys(record)).toEqual([
				"keyId",
				"role",
				"spkiBase64url",
				"status",
				"approvedAtUtc",
			]);
			expect(record).toEqual(input);
		}
	});

	it("accepts a REVOKED record because revocation is retained as evidence", async () => {
		const input = await makeRecord({ status: "REVOKED" });
		await expect(validatePublicKeyRecord(input)).resolves.toMatchObject({
			status: "REVOKED",
		});
	});

	it("rejects an extra field", async () => {
		const input = await makeRecord({ comment: "trusted by me" });
		await expectCode(() => validatePublicKeyRecord(input), "RECORD_INVALID");
	});

	it("rejects an extra authority-bearing field such as a private key", async () => {
		const input = await makeRecord({ pkcs8Base64url: "AAAA" });
		await expectCode(() => validatePublicKeyRecord(input), "RECORD_INVALID");
	});

	it.each(["keyId", "role", "spkiBase64url", "status", "approvedAtUtc"])(
		"rejects a record missing %s",
		async (field) => {
			const input = await makeRecord();
			delete input[field];
			await expectCode(() => validatePublicKeyRecord(input), "RECORD_INVALID");
		},
	);

	it.each(["log_hmac", "admin", "OPERATOR", "", 7, null])(
		"rejects invalid role %j",
		async (role) => {
			const input = await makeRecord({ role });
			await expectCode(() => validatePublicKeyRecord(input), "RECORD_INVALID");
		},
	);

	it.each(["trusted", "PENDING", "", false, null])(
		"rejects invalid status %j",
		async (status) => {
			const input = await makeRecord({ status });
			await expectCode(() => validatePublicKeyRecord(input), "RECORD_INVALID");
		},
	);

	it.each([
		"2026-11-24",
		"2026-11-24T08:00:00Z",
		"2026-11-24T08:00:00.000+00:00",
		"2026-02-30T08:00:00.000Z",
		"2026-11-24t08:00:00.000z",
		" 2026-11-24T08:00:00.000Z",
		"",
		20261124,
	])("rejects non-canonical timestamp %j", async (approvedAtUtc) => {
		const input = await makeRecord({ approvedAtUtc });
		await expectCode(() => validatePublicKeyRecord(input), "RECORD_INVALID");
	});

	it.each([
		["padded base64url", (s: string) => `${s}=`],
		["standard base64 alphabet", (s: string) => `${s.replace(/-/g, "+")}+/`],
		["whitespace", (s: string) => ` ${s}`],
		["empty string", () => ""],
		["truncated", (s: string) => s.slice(0, s.length - 4)],
	])("rejects invalid SPKI encoding: %s", async (_label, mutate) => {
		const key = await generateKey();
		const input = await makeRecord({
			keyId: key.keyId,
			spkiBase64url: mutate(key.spkiBase64url),
		});
		await expectCode(() => validatePublicKeyRecord(input), "RECORD_INVALID");
	});

	it("rejects a 44-byte value that is not an Ed25519 SPKI", async () => {
		const bogus = new Uint8Array(44).fill(7);
		const input = await makeRecord({
			spkiBase64url: base64urlEncode(bogus),
		});
		await expectCode(() => validatePublicKeyRecord(input), "RECORD_INVALID");
	});

	it("rejects a raw 32-byte key presented as SPKI", async () => {
		const key = await generateKey();
		const raw = key.spki.slice(12);
		const input = await makeRecord({
			keyId: key.keyId,
			spkiBase64url: base64urlEncode(raw),
		});
		await expectCode(() => validatePublicKeyRecord(input), "RECORD_INVALID");
	});

	it("rejects a keyId that is not sha256 of the SPKI bytes", async () => {
		const other = await generateKey();
		const input = await makeRecord({ keyId: other.keyId });
		await expectCode(
			() => validatePublicKeyRecord(input),
			"FINGERPRINT_MISMATCH",
		);
	});

	it("rejects a malformed keyId format", async () => {
		const key = await generateKey();
		const input = await makeRecord({
			keyId: key.keyId.toUpperCase(),
			spkiBase64url: key.spkiBase64url,
		});
		await expectCode(() => validatePublicKeyRecord(input), "RECORD_INVALID");
	});

	it.each([null, "record", 7, [], [1]])(
		"rejects a non-object record %j",
		async (value) => {
			await expectCode(() => validatePublicKeyRecord(value), "RECORD_INVALID");
		},
	);
});

/* ------------------------------------------------------------------ */
/* Registry document                                                   */
/* ------------------------------------------------------------------ */

describe("03-03 registry document parsing", () => {
	it("accepts an array of valid records and an empty array", async () => {
		const a = await makeRecord({}, "operator");
		const b = await makeRecord({}, "publisher");
		const records = await parseRegistry(encoder.encode(JSON.stringify([a, b])));
		expect(records).toHaveLength(2);
		await expect(parseRegistry(encoder.encode("[]"))).resolves.toEqual([]);
	});

	it.each([
		["empty file", ""],
		["truncated JSON", '[{"keyId":"ab'],
		["partial array", '[{"keyId":'],
		["trailing garbage", "[] x"],
		["object instead of array", "{}"],
		["null", "null"],
		["string", '"trusted"'],
		["duplicate object key", '[{"role":"operator","role":"publisher"}]'],
	])(
		"treats %s as a corrupt registry, never as empty trust",
		async (_l, text) => {
			await expectCode(
				() => parseRegistry(encoder.encode(text)),
				"REGISTRY_CORRUPT",
			);
		},
	);

	it("rejects a UTF-8 byte order mark", async () => {
		const bytes = Uint8Array.of(0xef, 0xbb, 0xbf, 0x5b, 0x5d);
		await expectCode(() => parseRegistry(bytes), "REGISTRY_CORRUPT");
	});

	it("rejects invalid UTF-8", async () => {
		await expectCode(
			() => parseRegistry(Uint8Array.of(0x5b, 0xff, 0x5d)),
			"REGISTRY_CORRUPT",
		);
	});

	it("rejects a document with one invalid record instead of dropping it", async () => {
		const good = await makeRecord();
		const bad = await makeRecord({ role: "root" });
		await expectCode(
			() => parseRegistry(encoder.encode(JSON.stringify([good, bad]))),
			"RECORD_INVALID",
		);
	});

	it("rejects a duplicate keyId with conflicting data", async () => {
		const key = await generateKey();
		const trusted = await makeRecord({
			keyId: key.keyId,
			spkiBase64url: key.spkiBase64url,
			status: "TRUSTED",
			role: "operator",
		});
		const revoked = await makeRecord({
			keyId: key.keyId,
			spkiBase64url: key.spkiBase64url,
			status: "REVOKED",
			role: "publisher",
		});
		await expectCode(
			() => parseRegistry(encoder.encode(JSON.stringify([trusted, revoked]))),
			"DUPLICATE_KEY_ID",
		);
	});

	it("rejects an identical duplicate keyId as well", async () => {
		const record = await makeRecord();
		await expectCode(
			() => parseRegistry(encoder.encode(JSON.stringify([record, record]))),
			"DUPLICATE_KEY_ID",
		);
	});
});

/* ------------------------------------------------------------------ */
/* Explicit init                                                       */
/* ------------------------------------------------------------------ */

describe("03-03 explicit init", () => {
	it("generates separate Ed25519 keys per signing role and separate 32-byte HMAC keys", async () => {
		const { store, home } = await initializedStore();
		const trust = join(home, "trust");

		expect(readdirSync(trust).sort()).toEqual([
			"approval.pkcs8",
			"cache-hmac.key",
			"log-hmac.key",
			"operator.pkcs8",
			"public-keys.json",
			"receipt.pkcs8",
		]);

		const privateBytes = new Map<string, Buffer>();
		for (const role of ["operator", "receipt", "approval"] as const) {
			const bytes = readFileSync(join(trust, `${role}.pkcs8`));
			expect(bytes.length).toBe(48);
			privateBytes.set(role, bytes);
		}
		expect(
			new Set([...privateBytes.values()].map((b) => b.toString("hex"))).size,
		).toBe(3);

		const logHmac = readFileSync(join(trust, "log-hmac.key"));
		const cacheHmac = readFileSync(join(trust, "cache-hmac.key"));
		expect(logHmac.length).toBe(32);
		expect(cacheHmac.length).toBe(32);
		expect(logHmac.equals(cacheHmac)).toBe(false);
		for (const bytes of privateBytes.values()) {
			expect(bytes.subarray(16).equals(logHmac)).toBe(false);
			expect(bytes.subarray(16).equals(cacheHmac)).toBe(false);
		}

		const records = await store.load();
		expect(records.map((r) => r.role).sort()).toEqual([
			"approval",
			"operator",
			"receipt",
		]);
		expect(records.every((r) => r.status === "TRUSTED")).toBe(true);
		expect(new Set(records.map((r) => r.keyId)).size).toBe(3);
	});

	it("registers public keys that verify signatures from the matching private key file", async () => {
		const { store, home } = await initializedStore();
		const message = encoder.encode("aegis 03-03 binding");
		for (const role of ["operator", "receipt", "approval"] as const) {
			const pkcs8 = new Uint8Array(
				readFileSync(join(home, "trust", `${role}.pkcs8`)),
			);
			const privateKey = await importPrivateKeyPkcs8(pkcs8);
			const signature = await signEd25519(privateKey, message);
			const record = (await store.load()).find((r) => r.role === role);
			expect(record).toBeDefined();
			const trusted = await store.resolve(record?.keyId ?? "", role);
			await expect(
				verifyEd25519(trusted.publicKey, message, signature),
			).resolves.toBe(true);
		}
	});

	it("refuses to overwrite existing key material", async () => {
		const { store, home } = await initializedStore();
		const before = readdirSync(join(home, "trust")).map((name) => [
			name,
			readFileSync(join(home, "trust", name)).toString("hex"),
		]);
		await expectCode(() => store.init(), "ALREADY_INITIALIZED");
		const after = readdirSync(join(home, "trust")).map((name) => [
			name,
			readFileSync(join(home, "trust", name)).toString("hex"),
		]);
		expect(after).toEqual(before);
	});

	it("leaves no temporary files behind after init", async () => {
		const { home } = await initializedStore();
		expect(
			readdirSync(join(home, "trust")).filter((n) => n.includes(".tmp.")),
		).toEqual([]);
	});
});

/* ------------------------------------------------------------------ */
/* Trust resolution                                                    */
/* ------------------------------------------------------------------ */

describe("03-03 trust resolution", () => {
	it("resolves a TRUSTED key only for its matching (keyId, role)", async () => {
		const { store } = await initializedStore();
		const operator = (await store.load()).find((r) => r.role === "operator");
		const trusted = await store.resolve(operator?.keyId ?? "", "operator");
		expect(trusted.keyId).toBe(operator?.keyId);
		expect(trusted.role).toBe("operator");
		expect(trusted.spki.length).toBe(44);
		expect(trusted.publicKey.type).toBe("public");
	});

	it("rejects an unknown keyId", async () => {
		const { store } = await initializedStore();
		const stranger = await generateKey();
		await expectCode(
			() => store.resolve(stranger.keyId, "operator"),
			"UNKNOWN_KEY",
		);
	});

	it("rejects a role mismatch even though the key is TRUSTED", async () => {
		const { store } = await initializedStore();
		const operator = (await store.load()).find((r) => r.role === "operator");
		await expectCode(
			() => store.resolve(operator?.keyId ?? "", "receipt"),
			"ROLE_MISMATCH",
		);
		await expectCode(
			() => store.resolve(operator?.keyId ?? "", "publisher"),
			"ROLE_MISMATCH",
		);
	});

	it("rejects a correct-role key that is not the requested trust anchor", async () => {
		const { store } = await initializedStore();
		const otherOperatorKey = await generateKey();
		await expectCode(
			() => store.resolve(otherOperatorKey.keyId, "operator"),
			"UNKNOWN_KEY",
		);
	});

	it("rejects a REVOKED record found in the registry file", async () => {
		const { store, home } = await initializedStore();
		const revoked = await makeRecord({ status: "REVOKED" }, "publisher");
		writeRegistry(home, JSON.stringify([revoked]));
		await expectCode(
			() => store.resolve(String(revoked.keyId), "publisher"),
			"KEY_REVOKED",
		);
	});

	it("rejects a registry whose record has a fingerprint mismatch", async () => {
		const { store, home } = await initializedStore();
		const other = await generateKey();
		const tampered = await makeRecord({ keyId: other.keyId });
		writeRegistry(home, JSON.stringify([tampered]));
		await expectCode(
			() => store.resolve(other.keyId, "operator"),
			"FINGERPRINT_MISMATCH",
		);
	});

	it("rejects a registry containing an extra field", async () => {
		const { store, home } = await initializedStore();
		const record = await makeRecord({ note: "x" });
		writeRegistry(home, JSON.stringify([record]));
		await expectCode(
			() => store.resolve(String(record.keyId), "operator"),
			"RECORD_INVALID",
		);
	});

	it("rejects a registry with a conflicting duplicate keyId", async () => {
		const { store, home } = await initializedStore();
		const key = await generateKey();
		const a = await makeRecord({
			keyId: key.keyId,
			spkiBase64url: key.spkiBase64url,
			status: "TRUSTED",
		});
		const b = await makeRecord({
			keyId: key.keyId,
			spkiBase64url: key.spkiBase64url,
			status: "REVOKED",
		});
		writeRegistry(home, JSON.stringify([a, b]));
		await expectCode(
			() => store.resolve(key.keyId, "operator"),
			"DUPLICATE_KEY_ID",
		);
	});

	it("fails closed on a corrupt registry and keeps the evidence untouched", async () => {
		const { store, home } = await initializedStore();
		const corrupt = '[{"keyId":"deadbeef","role":"oper';
		writeRegistry(home, corrupt);
		const stranger = await generateKey();

		await expectCode(() => store.load(), "REGISTRY_CORRUPT");
		await expectCode(
			() => store.resolve(stranger.keyId, "operator"),
			"REGISTRY_CORRUPT",
		);
		await expectCode(
			() =>
				store.pinKey({
					role: "publisher",
					spkiBase64url: stranger.spkiBase64url,
				}),
			"REGISTRY_CORRUPT",
		);
		await expectCode(() => store.revokeKey(stranger.keyId), "REGISTRY_CORRUPT");
		expect(readRegistryBytes(home).toString("utf8")).toBe(corrupt);
		expect(
			readdirSync(join(home, "trust")).filter((n) => n.includes(".tmp.")),
		).toEqual([]);
	});

	it("fails closed when the registry file is missing", async () => {
		const { store, home } = await initializedStore();
		rmSync(join(home, "trust", "public-keys.json"));
		await expectCode(() => store.load(), "REGISTRY_MISSING");
	});

	it("fails closed when AEGIS_HOME has not been initialized", async () => {
		const store = KeyTrustStore.open({ aegisHome: newHome() });
		await expectCode(() => store.load(), "NOT_INITIALIZED");
	});
});

/* ------------------------------------------------------------------ */
/* Mutations: pin and revoke                                           */
/* ------------------------------------------------------------------ */

describe("03-03 pin and revoke", () => {
	it("pins an external publisher key as TRUSTED with a derived keyId", async () => {
		const { store } = await initializedStore();
		const publisher = await generateKey();
		const record = await store.pinKey({
			role: "publisher",
			spkiBase64url: publisher.spkiBase64url,
		});
		expect(record).toMatchObject({
			keyId: publisher.keyId,
			role: "publisher",
			status: "TRUSTED",
			spkiBase64url: publisher.spkiBase64url,
		});
		await expect(
			store.resolve(publisher.keyId, "publisher"),
		).resolves.toMatchObject({ keyId: publisher.keyId });
	});

	it("refuses to pin an invalid SPKI or re-pin an existing keyId", async () => {
		const { store } = await initializedStore();
		await expectCode(
			() =>
				store.pinKey({
					role: "publisher",
					spkiBase64url: base64urlEncode(new Uint8Array(44).fill(1)),
				}),
			"RECORD_INVALID",
		);
		const publisher = await generateKey();
		await store.pinKey({
			role: "publisher",
			spkiBase64url: publisher.spkiBase64url,
		});
		await expectCode(
			() =>
				store.pinKey({
					role: "operator",
					spkiBase64url: publisher.spkiBase64url,
				}),
			"KEY_ALREADY_REGISTERED",
		);
	});

	it("revokes atomically, keeps the forensic record, and rejects the key afterwards", async () => {
		const { store } = await initializedStore();
		const before = await store.load();
		const target = before.find((r) => r.role === "receipt");
		const revoked = await store.revokeKey(target?.keyId ?? "");

		expect(revoked).toEqual({ ...target, status: "REVOKED" });
		const after = await store.load();
		expect(after).toHaveLength(before.length);
		expect(after.find((r) => r.keyId === target?.keyId)).toEqual(revoked);
		await expectCode(
			() => store.resolve(target?.keyId ?? "", "receipt"),
			"KEY_REVOKED",
		);
		const operator = before.find((r) => r.role === "operator");
		await expect(
			store.resolve(operator?.keyId ?? "", "operator"),
		).resolves.toMatchObject({ role: "operator" });
	});

	it("never resurrects a revoked key and treats repeated revocation as a no-op", async () => {
		const { store, home } = await initializedStore();
		const target = (await store.load()).find((r) => r.role === "approval");
		const first = await store.revokeKey(target?.keyId ?? "");
		const bytes = readRegistryBytes(home);
		const second = await store.revokeKey(target?.keyId ?? "");
		expect(second).toEqual(first);
		expect(readRegistryBytes(home).equals(bytes)).toBe(true);
		await expectCode(
			() =>
				store.pinKey({
					role: "approval",
					spkiBase64url: first.spkiBase64url,
				}),
			"KEY_ALREADY_REGISTERED",
		);
	});

	it("rejects revoking an unknown key", async () => {
		const { store } = await initializedStore();
		const stranger = await generateKey();
		await expectCode(() => store.revokeKey(stranger.keyId), "UNKNOWN_KEY");
	});

	it("rejects overlapping in-process mutations instead of losing an update", async () => {
		const { store } = await initializedStore();
		const a = await generateKey();
		const b = await generateKey();
		const results = await Promise.allSettled([
			store.pinKey({ role: "publisher", spkiBase64url: a.spkiBase64url }),
			store.pinKey({ role: "publisher", spkiBase64url: b.spkiBase64url }),
		]);
		expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
		const rejected = results.find((r) => r.status === "rejected");
		expect(rejected?.status === "rejected" && rejected.reason).toMatchObject({
			code: "BUSY",
		});
		expect(await store.load()).toHaveLength(4);
	});
});

/* ------------------------------------------------------------------ */
/* Atomic persistence                                                  */
/* ------------------------------------------------------------------ */

describe("03-03 atomic persistence", () => {
	it("keeps the previous registry byte-identical when rename fails during pin", async () => {
		const { home } = await initializedStore();
		const before = readRegistryBytes(home);
		const failing = KeyTrustStore.open({
			aegisHome: home,
			fs: failingRename(),
		});
		const publisher = await generateKey();

		await expectCode(
			() =>
				failing.pinKey({
					role: "publisher",
					spkiBase64url: publisher.spkiBase64url,
				}),
			"RENAME_FAILED",
		);
		expect(readRegistryBytes(home).equals(before)).toBe(true);
		expect(
			readdirSync(join(home, "trust")).filter((n) => n.includes(".tmp.")),
		).toEqual([]);
		const healthy = KeyTrustStore.open({ aegisHome: home });
		await expectCode(
			() => healthy.resolve(publisher.keyId, "publisher"),
			"UNKNOWN_KEY",
		);
	});

	it("keeps the key TRUSTED when rename fails during revoke", async () => {
		const { store, home } = await initializedStore();
		const before = readRegistryBytes(home);
		const target = (await store.load()).find((r) => r.role === "operator");
		const failing = KeyTrustStore.open({
			aegisHome: home,
			fs: failingRename(),
		});
		await expectCode(
			() => failing.revokeKey(target?.keyId ?? ""),
			"RENAME_FAILED",
		);
		expect(readRegistryBytes(home).equals(before)).toBe(true);
		await expect(
			store.resolve(target?.keyId ?? "", "operator"),
		).resolves.toMatchObject({ keyId: target?.keyId });
	});

	it("keeps the previous registry and removes the partial temp file when the write fails mid-way", async () => {
		const { home } = await initializedStore();
		const before = readRegistryBytes(home);
		const partialWrite: FsProvider = {
			...realFs,
			writeNew(path, bytes, mode) {
				realFs.writeNew(
					path,
					bytes.slice(0, Math.floor(bytes.length / 2)),
					mode,
				);
				throw Object.assign(new Error("simulated disk full"), {
					code: "ENOSPC",
				});
			},
		};
		const failing = KeyTrustStore.open({ aegisHome: home, fs: partialWrite });
		const publisher = await generateKey();

		await expectCode(
			() =>
				failing.pinKey({
					role: "publisher",
					spkiBase64url: publisher.spkiBase64url,
				}),
			"WRITE_FAILED",
		);
		expect(readRegistryBytes(home).equals(before)).toBe(true);
		expect(
			readdirSync(join(home, "trust")).filter((n) => n.includes(".tmp.")),
		).toEqual([]);
	});

	it("never exposes a registry that is not fully written: successful write replaces the file whole", async () => {
		const { store, home } = await initializedStore();
		const publisher = await generateKey();
		await store.pinKey({
			role: "publisher",
			spkiBase64url: publisher.spkiBase64url,
		});
		const parsed = await parseRegistry(new Uint8Array(readRegistryBytes(home)));
		expect(parsed).toHaveLength(4);
		expect(
			readdirSync(join(home, "trust")).filter((n) => n.includes(".tmp.")),
		).toEqual([]);
	});

	it("requests owner-only mode 0600 for the temporary registry file", async () => {
		const { home } = await initializedStore();
		const seen: number[] = [];
		const recording: FsProvider = {
			...realFs,
			writeNew(path, bytes, mode) {
				seen.push(mode);
				realFs.writeNew(path, bytes, mode);
			},
		};
		const store = KeyTrustStore.open({ aegisHome: home, fs: recording });
		const publisher = await generateKey();
		await store.pinKey({
			role: "publisher",
			spkiBase64url: publisher.spkiBase64url,
		});
		expect(seen).toEqual([0o600]);
	});
});

/* ------------------------------------------------------------------ */
/* Owner-only permissions                                              */
/* ------------------------------------------------------------------ */

describe("03-03 owner-only permission enforcement", () => {
	it("establishes and verifies owner-only access on the real OS for AEGIS_HOME, trust and the registry", async () => {
		const { store, home } = await initializedStore();
		await expect(store.load()).resolves.toHaveLength(3);
		if (!IS_WINDOWS) {
			expect(statSync(home).mode & 0o777).toBe(0o700);
			expect(statSync(join(home, "trust")).mode & 0o777).toBe(0o700);
			for (const name of readdirSync(join(home, "trust"))) {
				expect(statSync(join(home, "trust", name)).mode & 0o777).toBe(0o600);
			}
		}
	});

	it("refuses key-bearing reads once the trust directory is opened to other principals", async () => {
		const { store, home } = await initializedStore();
		const trust = join(home, "trust");
		if (IS_WINDOWS) {
			execFileSync(windowsTool("icacls.exe"), [
				trust,
				"/grant",
				"*S-1-1-0:(OI)(CI)R",
			]);
		} else {
			chmodSync(trust, 0o755);
		}
		await expectCode(() => store.load(), "PERMISSION_UNVERIFIED");
		const stranger = await generateKey();
		await expectCode(
			() => store.resolve(stranger.keyId, "operator"),
			"PERMISSION_UNVERIFIED",
		);
		await expectCode(
			() =>
				store.pinKey({
					role: "publisher",
					spkiBase64url: stranger.spkiBase64url,
				}),
			"PERMISSION_UNVERIFIED",
		);
	});

	it("refuses key-bearing reads once the registry file is opened to other principals", async () => {
		const { store, home } = await initializedStore();
		const file = join(home, "trust", "public-keys.json");
		if (IS_WINDOWS) {
			execFileSync(windowsTool("icacls.exe"), [file, "/grant", "*S-1-5-11:R"]);
		} else {
			chmodSync(file, 0o644);
		}
		await expectCode(() => store.load(), "PERMISSION_UNVERIFIED");
	});

	it("refuses to initialize when owner-only access cannot be established", async () => {
		const home = newHome();
		const refusing: PermissionProvider = {
			enforceOwnerOnly() {
				throw new KeysError("PERMISSION_UNVERIFIED", {
					detail: "owner-only access could not be established",
				});
			},
			verifyOwnerOnly() {
				throw new KeysError("PERMISSION_UNVERIFIED");
			},
		};
		const store = KeyTrustStore.open({
			aegisHome: home,
			permissions: refusing,
		});
		await expectCode(() => store.init(), "PERMISSION_UNVERIFIED");
		const trust = join(home, "trust");
		const leaked = existsSync(trust) ? readdirSync(trust) : [];
		expect(leaked).toEqual([]);
	});

	it("treats an unexpected exception from the permission provider as unverified", async () => {
		const { home } = await initializedStore();
		const broken: PermissionProvider = {
			enforceOwnerOnly() {
				throw new Error("icacls crashed");
			},
			verifyOwnerOnly() {
				throw new Error("icacls crashed");
			},
		};
		const store = KeyTrustStore.open({ aegisHome: home, permissions: broken });
		await expectCode(() => store.load(), "PERMISSION_UNVERIFIED");
	});

	it("does not read the registry when verification of the trust directory fails", async () => {
		const { home } = await initializedStore();
		const reads: string[] = [];
		const recording: FsProvider = {
			...realFs,
			readFile(path, maxBytes) {
				reads.push(path);
				return realFs.readFile(path, maxBytes);
			},
		};
		const refusing: PermissionProvider = {
			enforceOwnerOnly() {
				throw new KeysError("PERMISSION_UNVERIFIED");
			},
			verifyOwnerOnly() {
				throw new KeysError("PERMISSION_UNVERIFIED");
			},
		};
		const store = KeyTrustStore.open({
			aegisHome: home,
			fs: recording,
			permissions: refusing,
		});
		await expectCode(() => store.load(), "PERMISSION_UNVERIFIED");
		expect(reads).toEqual([]);
	});

	it("parses icacls output and flags every principal other than the owner", () => {
		const target = "C:\\Users\\op\\.aegis-mcp\\trust";
		const ownerOnly = `${target} DESKTOP\\op:(OI)(CI)(F)\r\n\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`;
		expect(findForeignAclPrincipals(ownerOnly, target, "desktop\\OP")).toEqual({
			foreign: [],
			ownerEntries: 1,
		});

		const exposed = [
			`${target} DESKTOP\\op:(OI)(CI)(F)`,
			"        Everyone:(OI)(CI)(R)",
			"        BUILTIN\\Users:(OI)(CI)(RX)",
			"        NT AUTHORITY\\Authenticated Users:(OI)(CI)(M)",
			"        NT AUTHORITY\\SYSTEM:(OI)(CI)(F)",
			"        BUILTIN\\Administrators:(OI)(CI)(F)",
			"        S-1-5-21-1-2-3-1001:(F)",
			"",
			"Successfully processed 1 files; Failed processing 0 files",
		].join("\r\n");
		expect(findForeignAclPrincipals(exposed, target, "DESKTOP\\op")).toEqual({
			foreign: [
				"Everyone",
				"BUILTIN\\Users",
				"NT AUTHORITY\\Authenticated Users",
				"NT AUTHORITY\\SYSTEM",
				"BUILTIN\\Administrators",
				"S-1-5-21-1-2-3-1001",
			],
			ownerEntries: 1,
		});
	});

	it("reports no owner entry for empty or unparsable icacls output so it cannot count as verified", () => {
		expect(findForeignAclPrincipals("", "C:\\x", "PC\\op")).toEqual({
			foreign: [],
			ownerEntries: 0,
		});
		expect(
			findForeignAclPrincipals("Access is denied.\r\n", "C:\\x", "PC\\op"),
		).toEqual({ foreign: [], ownerEntries: 0 });
	});
});

/* ------------------------------------------------------------------ */
/* Location and isolation                                              */
/* ------------------------------------------------------------------ */

describe("03-03 AEGIS_HOME location and isolation", () => {
	it("rejects an AEGIS_HOME inside the repository without creating anything", async () => {
		const inside = join(REPO_ROOT, ".aegis-test-home-03-03");
		const error = await expectCode(
			() => KeyTrustStore.open({ aegisHome: inside }),
			"HOME_IN_REPOSITORY",
		);
		expect(error.code).toBe("HOME_IN_REPOSITORY");
		expect(existsSync(inside)).toBe(false);
	});

	it("rejects the repository root itself and the lockfile directory", async () => {
		await expectCode(
			() => KeyTrustStore.open({ aegisHome: REPO_ROOT }),
			"HOME_IN_REPOSITORY",
		);
		await expectCode(
			() =>
				KeyTrustStore.open({
					aegisHome: join(REPO_ROOT, ".kiro", "settings"),
				}),
			"HOME_IN_REPOSITORY",
		);
	});

	it("rejects an AEGIS_HOME whose ancestor is a git working tree", async () => {
		const workTree = tempRoot();
		mkdirSync(join(workTree, ".git"));
		const home = join(workTree, "nested", "aegis-home");
		await expectCode(
			() => KeyTrustStore.open({ aegisHome: home }),
			"HOME_IN_REPOSITORY",
		);
		expect(existsSync(join(workTree, "nested"))).toBe(false);
	});

	it("rejects an explicitly supplied repository root", async () => {
		const root = tempRoot();
		await expectCode(
			() =>
				KeyTrustStore.open({
					aegisHome: join(root, "home"),
					repoRoots: [root],
				}),
			"HOME_IN_REPOSITORY",
		);
	});

	it.each([
		["relative path", "aegis-home"],
		["dot-relative path", "./aegis-home"],
		["empty path", ""],
		["NUL byte", "/tmp/aegis\0home"],
	])("rejects %s", async (_label, aegisHome) => {
		await expectCode(() => KeyTrustStore.open({ aegisHome }), "INVALID_HOME");
	});

	it("rejects path traversal segments", async () => {
		const root = tempRoot();
		await expectCode(
			() =>
				KeyTrustStore.open({
					aegisHome: `${root}${IS_WINDOWS ? "\\" : "/"}..${IS_WINDOWS ? "\\" : "/"}escape`,
				}),
			"INVALID_HOME",
		);
	});

	it("derives the default home from the platform home directory, never the repository", () => {
		expect(defaultAegisHome({})).toBe(join(homedir(), ".aegis-mcp"));
		expect(defaultAegisHome({ AEGIS_HOME: "" })).toBe(
			join(homedir(), ".aegis-mcp"),
		);
		const custom = join(tempRoot(), "custom");
		expect(defaultAegisHome({ AEGIS_HOME: custom })).toBe(custom);
	});

	it("places every key-bearing file under AEGIS_HOME/trust and nothing else under AEGIS_HOME", async () => {
		const { home } = await initializedStore();
		expect(readdirSync(home)).toEqual(["trust"]);
	});

	it("never reads trusted keys from a lockfile, .env, receipt or fixture", async () => {
		const workspace = tempRoot();
		const lockfile = join(workspace, ".kiro", "settings", "mcp-lock.json");
		mkdirSync(join(workspace, ".kiro", "settings"), { recursive: true });
		mkdirSync(join(workspace, "fixtures"));
		const planted = await makeRecord({}, "operator");
		const plantedKeyId = String(planted.keyId);
		writeFileSync(lockfile, JSON.stringify([planted]));
		writeFileSync(
			join(workspace, ".env"),
			`AEGIS_OPERATOR_KEY=${String(planted.spkiBase64url)}\n`,
		);
		writeFileSync(join(workspace, "receipt.json"), JSON.stringify([planted]));
		writeFileSync(
			join(workspace, "fixtures", "keys.json"),
			JSON.stringify([planted]),
		);

		const reads: string[] = [];
		const recording: FsProvider = {
			...realFs,
			readFile(path, maxBytes) {
				reads.push(path);
				return realFs.readFile(path, maxBytes);
			},
		};
		const { home } = await initializedStore({ fs: recording });
		const store = KeyTrustStore.open({ aegisHome: home, fs: recording });
		await expectCode(
			() => store.resolve(plantedKeyId, "operator"),
			"UNKNOWN_KEY",
		);

		expect(reads.length).toBeGreaterThan(0);
		const trust = realFs.realpath(join(home, "trust"));
		for (const path of reads) {
			expect(realFs.realpath(dirname(path))).toBe(trust);
		}
	});

	it("rejects a trust directory that is a link redirecting outside AEGIS_HOME", async () => {
		const home = newHome();
		const store = KeyTrustStore.open({ aegisHome: home });
		await store.init();
		const outside = tempRoot();
		const trust = realFs.realpath(join(home, "trust"));
		const redirectingFs: FsProvider = {
			...realFs,
			realpath(path) {
				return path === trust ? outside : realFs.realpath(path);
			},
		};
		const redirected = KeyTrustStore.open({
			aegisHome: home,
			fs: redirectingFs,
		});
		await expectCode(() => redirected.load(), "INVALID_HOME");
	});
});
