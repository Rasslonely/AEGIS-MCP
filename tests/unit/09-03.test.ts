import { createPublicKey, verify as nodeVerify } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, unlinkSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import {
	type Checkpoint,
	LIMITS,
	type PublicReceipt,
	type SecurityEvent,
	validatePublicReceipt,
	validateVerificationReport,
} from "../../packages/core/src/artifacts.js";
import type {
	AgentExecutionContext,
	Clock,
	JsonValue,
	PreparedAuditAppend,
} from "../../packages/core/src/contracts.js";
import {
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	domainMessage,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	importPrivateKeyPkcs8,
	signDomainPayload,
	signEd25519,
} from "../../packages/core/src/crypto.js";
import { verifyReceipt } from "../../packages/core/src/verifier.js";
import type { AuditRequest } from "../../packages/host/src/approvals.js";
import { AuditChain, GENESIS_HEX } from "../../packages/host/src/audit.js";
import { KeyTrustStore } from "../../packages/host/src/keys.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	exportSignedReceipt,
	trustedReceiptKeys,
} from "../../packages/host/src/receipt.js";
import {
	acquireLease,
	SqliteStateRepository,
	type WriterLease,
} from "../../packages/host/src/store.js";

/* ------------------------------------------------------------------ */
/* Real-resource harness: trust storage on disk, migrated SQLite.      */
/* ------------------------------------------------------------------ */

const T0 = Date.parse("2026-11-25T09:00:00.000Z");
const LOG_ID = "log-main";
const ARGS = "a".repeat(64);
const ZERO = "0".repeat(64);

const iso = (ms: number): string => new Date(ms).toISOString();

const clock: Clock = {
	nowUtc: () => iso(T0),
	monotonicMs: () => T0,
};

let base: string;
let home: string;
const openDbs: DatabaseSync[] = [];
const openChains: AuditChain[] = [];
const tempDirs: string[] = [];

beforeAll(async () => {
	base = mkdtempSync(join(tmpdir(), "aegis-09-03-"));
	home = join(base, "aegis-home");
	await KeyTrustStore.open({ aegisHome: home }).init();
});

afterEach(() => {
	for (const chain of openChains.splice(0)) {
		chain.close();
	}
	for (const db of openDbs.splice(0)) {
		if (db.isOpen) db.close();
	}
});

afterAll(() => {
	for (const dir of [base, ...tempDirs]) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

interface World {
	db: DatabaseSync;
	repo: SqliteStateRepository;
	chain: AuditChain;
	aegisHome: string;
}

function context(): AgentExecutionContext {
	return {
		contextId: "ctx-0001",
		principalId: "principal-1",
		agentRunId: "run-0001",
		protocolRevision: "2026-07-28",
		trustState: "CLEAN",
		tainted: false,
		privateDataSeen: false,
		activeHandles: {},
		provenanceChain: [],
		grantedCapabilities: ["tools:read"],
		policyVersion: "policy-v1",
		contextVersion: 0,
		status: "ACTIVE",
	};
}

async function createWorld(aegisHome: string = home): Promise<World> {
	const dir = mkdtempSync(join(tmpdir(), "aegis-09-03-db-"));
	tempDirs.push(dir);
	const db = openDatabase(join(dir, "state", "state.sqlite"));
	openDbs.push(db);
	migrate(db, clock);
	const lease: WriterLease = acquireLease(db, clock, "owner-09-03");
	db.prepare(
		"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
	).run(LOG_ID, ZERO, ZERO);
	const repo = new SqliteStateRepository(db, clock, () => ({
		ownerId: lease.ownerId,
		fence: lease.fence,
	}));
	await repo.createContext(context());
	const chain = AuditChain.open({ db, logId: LOG_ID, aegisHome });
	openChains.push(chain);
	return { db, repo, chain, aegisHome };
}

const request = (
	name: string,
	over: Partial<AuditRequest> = {},
): AuditRequest => ({
	operationId: `op-${name}`,
	contextId: "ctx-0001",
	agentRunId: "run-0001",
	serverId: "server-a",
	method: "tools/call",
	name: "read_file",
	payloadSha256: ARGS,
	decision: "ALLOW" as const,
	reason: "POLICY_ALLOW",
	occurredAtUtc: iso(T0),
	...over,
});

async function appendOne(world: World, name: string): Promise<void> {
	const prepared: PreparedAuditAppend = await world.chain.prepare(
		request(name),
	);
	await world.repo.appendEvent(prepared.event, prepared);
}

async function appendEvents(world: World, count: number): Promise<void> {
	for (let index = 0; index < count; index += 1) {
		await appendOne(world, `e${index + 1}`);
	}
}

async function signedReceipt(
	world: World,
	count: number,
): Promise<PublicReceipt> {
	await appendEvents(world, count);
	return exportSignedReceipt(world.chain, {
		aegisHome: world.aegisHome,
		clock,
	});
}

async function rejection(promise: Promise<unknown>): Promise<unknown> {
	try {
		await promise;
	} catch (error) {
		return error;
	}
	throw new Error("expected the promise to reject");
}

async function pinned(
	aegisHome: string = home,
): Promise<Record<string, string>> {
	return trustedReceiptKeys(KeyTrustStore.open({ aegisHome }));
}

async function privateKeyOf(
	aegisHome: string,
	file: string,
): Promise<CryptoKey> {
	const bytes = readFileSync(join(aegisHome, "trust", file));
	return importPrivateKeyPkcs8(new Uint8Array(bytes));
}

type MutableCheckpoint = Record<string, JsonValue>;

/**
 * Builds a receipt whose signature is genuinely valid over a deliberately
 * altered checkpoint, so each case isolates one verifier check from the
 * signature check.
 */
async function resigned(
	receipt: PublicReceipt,
	key: CryptoKey,
	mutate: (checkpoint: MutableCheckpoint) => void,
	events: SecurityEvent[] = receipt.events,
): Promise<PublicReceipt> {
	const checkpoint: MutableCheckpoint = { ...receipt.checkpoint };
	mutate(checkpoint);
	const signerKeyId = String(checkpoint.keyId);
	const signature = await signDomainPayload(
		DOMAINS.RECEIPT,
		checkpoint,
		key,
		signerKeyId,
	);
	return {
		schemaVersion: 1,
		checkpoint: checkpoint as unknown as Checkpoint,
		events,
		signature,
	};
}

function clone<T>(value: T): T {
	return structuredClone(value);
}

function deepFreeze<T>(value: T): T {
	if (typeof value === "object" && value !== null) {
		for (const child of Object.values(value)) {
			deepFreeze(child);
		}
		Object.freeze(value);
	}
	return value;
}

/* ---- independent reference (node:crypto, no SUT code) ---- */

function jcs(value: unknown): string {
	if (Array.isArray(value)) {
		return `[${value.map(jcs).join(",")}]`;
	}
	if (typeof value === "object" && value !== null) {
		const record = value as Record<string, unknown>;
		return `{${Object.keys(record)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${jcs(record[key])}`)
			.join(",")}}`;
	}
	return JSON.stringify(value);
}

function referenceSignatureValid(
	checkpoint: Checkpoint,
	signatureBase64url: string,
	spkiBase64url: string,
	prefixSource: unknown = checkpoint,
): boolean {
	const publicKey = createPublicKey({
		key: Buffer.from(spkiBase64url, "base64url"),
		format: "der",
		type: "spki",
	});
	return nodeVerify(
		null,
		Buffer.from(`AEGIS-RECEIPT-v1\n${jcs(prefixSource)}`, "utf8"),
		publicKey,
		Buffer.from(signatureBase64url, "base64url"),
	);
}

async function attacker(): Promise<{
	privateKey: CryptoKey;
	keyId: string;
	spkiBase64url: string;
}> {
	const pair = await generateEd25519KeyPair();
	const spki = await exportPublicKeySpki(pair.publicKey);
	return {
		privateKey: pair.privateKey,
		keyId: await computeKeyId(spki),
		spkiBase64url: base64urlEncode(spki),
	};
}

/* ------------------------------------------------------------------ */
/* Host: checkpoint signing of the full redacted prefix                */
/* ------------------------------------------------------------------ */

describe("09-03 host receipt signing", () => {
	it("binds firstSeq, lastSeq, count, genesis, head, receipt keyId and creation time", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 3);
		const head = world.db
			.prepare("SELECT public_digest FROM audit_heads WHERE log_id = ?")
			.get(LOG_ID);
		const registry = await KeyTrustStore.open({ aegisHome: home }).load();
		const receiptKey = registry.find((entry) => entry.role === "receipt");
		expect(receipt.checkpoint).toMatchObject({
			schemaVersion: 1,
			logId: LOG_ID,
			firstSeq: 1,
			lastSeq: 3,
			eventCount: 3,
			genesisDigest: GENESIS_HEX,
			headDigest: String(head?.public_digest),
			createdAtUtc: iso(T0),
			keyId: receiptKey?.keyId,
		});
		expect(receipt.checkpoint.receiptId).toMatch(/^rcpt-[0-9a-f]{32}$/);
		expect(receipt.signature.keyId).toBe(receipt.checkpoint.keyId);
		expect(receipt.events.map((event) => event.seq)).toEqual([1, 2, 3]);
		expect(validatePublicReceipt(receipt).ok).toBe(true);
	});

	it("signs UTF8(AEGIS-RECEIPT-v1 LF) || JCS(checkpoint) and nothing else", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 2);
		const trusted = await pinned();
		const spki = trusted[receipt.checkpoint.keyId] ?? "";
		expect(spki.length).toBeGreaterThan(0);
		expect(
			referenceSignatureValid(
				receipt.checkpoint,
				receipt.signature.valueBase64url,
				spki,
			),
		).toBe(true);
		expect(
			referenceSignatureValid(
				receipt.checkpoint,
				receipt.signature.valueBase64url,
				spki,
				{ ...receipt, signature: undefined },
			),
		).toBe(false);
	});

	it("exports no private HMAC, no K_log and no field beyond the closed receipt shape", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 3);
		const text = JSON.stringify(receipt);
		const key = readFileSync(join(home, "trust", "log-hmac.key"));
		const macs = world.db
			.prepare("SELECT private_hmac FROM security_events WHERE log_id = ?")
			.all(LOG_ID)
			.map((row) => String(row.private_hmac));
		expect(Object.keys(receipt).sort()).toEqual([
			"checkpoint",
			"events",
			"schemaVersion",
			"signature",
		]);
		expect(macs).toHaveLength(3);
		for (const mac of macs) {
			expect(text.includes(mac)).toBe(false);
		}
		expect(text.includes(key.toString("hex"))).toBe(false);
		expect(text.includes(key.toString("base64url"))).toBe(false);
		expect(text.toLowerCase().includes("hmac")).toBe(false);
	});

	it("refuses to sign an empty log", async () => {
		const world = await createWorld();
		const error = await rejection(
			exportSignedReceipt(world.chain, { aegisHome: home, clock }),
		);
		expect(error).toMatchObject({ code: "INVALID_INPUT" });
	});

	it("refuses to sign when the ledger was rewritten, even if the public chain is consistent", async () => {
		const world = await createWorld();
		await appendEvents(world, 3);
		const row = world.db
			.prepare(
				"SELECT event_json FROM security_events WHERE log_id = ? AND seq = 2",
			)
			.get(LOG_ID);
		const rewritten = String(row?.event_json).replace('"ALLOW"', '"DENY"');
		expect(rewritten).not.toBe(String(row?.event_json));
		world.db
			.prepare(
				"UPDATE security_events SET event_json = ? WHERE log_id = ? AND seq = 2",
			)
			.run(rewritten, LOG_ID);
		const error = await rejection(
			exportSignedReceipt(world.chain, { aegisHome: home, clock }),
		);
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});

	it("refuses to sign with a revoked receipt key", async () => {
		const dir = mkdtempSync(join(tmpdir(), "aegis-09-03-revoke-"));
		tempDirs.push(dir);
		const revokedHome = join(dir, "aegis-home");
		const store = KeyTrustStore.open({ aegisHome: revokedHome });
		await store.init();
		const world = await createWorld(revokedHome);
		await appendEvents(world, 2);
		const receiptKey = (await store.load()).find(
			(entry) => entry.role === "receipt",
		);
		await store.revokeKey(String(receiptKey?.keyId));
		const error = await rejection(
			exportSignedReceipt(world.chain, { aegisHome: revokedHome, clock }),
		);
		expect(error).toMatchObject({ code: "KEY_REVOKED" });
	});

	it("refuses to sign when the receipt private key is missing", async () => {
		const dir = mkdtempSync(join(tmpdir(), "aegis-09-03-nokey-"));
		tempDirs.push(dir);
		const bareHome = join(dir, "aegis-home");
		await KeyTrustStore.open({ aegisHome: bareHome }).init();
		const world = await createWorld(bareHome);
		await appendEvents(world, 1);
		unlinkSync(join(bareHome, "trust", "receipt.pkcs8"));
		const error = await rejection(
			exportSignedReceipt(world.chain, { aegisHome: bareHome, clock }),
		);
		expect(error).toMatchObject({ code: "NOT_INITIALIZED" });
	});

	it("exposes only TRUSTED receipt-role keys as the pinned verification set", async () => {
		const dir = mkdtempSync(join(tmpdir(), "aegis-09-03-pins-"));
		tempDirs.push(dir);
		const pinHome = join(dir, "aegis-home");
		const store = KeyTrustStore.open({ aegisHome: pinHome });
		await store.init();
		const records = await store.load();
		const receiptKey = records.find((entry) => entry.role === "receipt");
		const before = await trustedReceiptKeys(store);
		expect(Object.keys(before)).toEqual([String(receiptKey?.keyId)]);
		expect(before[String(receiptKey?.keyId)]).toBe(receiptKey?.spkiBase64url);
		await store.revokeKey(String(receiptKey?.keyId));
		expect(await trustedReceiptKeys(store)).toEqual({});
	});
});

/* ------------------------------------------------------------------ */
/* Core verifier: valid receipt                                        */
/* ------------------------------------------------------------------ */

describe("09-03 verifier accepts only trusted signature plus chain", () => {
	it("reports SIGNATURE_AND_CHAIN_VALID for a receipt signed by the pinned key", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 3);
		const report = await verifyReceipt(receipt, await pinned());
		expect(report).toEqual({
			schemaVersion: 1,
			status: "SIGNATURE_AND_CHAIN_VALID",
			reason: report.reason,
			verifiedEvents: 3,
			keyId: receipt.checkpoint.keyId,
			freshness: "NOT_EXTERNALLY_ANCHORED",
		});
		expect(validateVerificationReport(report).ok).toBe(true);
	});

	it("verifies a deeply frozen receipt without mutating it", async () => {
		const world = await createWorld();
		const receipt = deepFreeze(clone(await signedReceipt(world, 2)));
		const report = await verifyReceipt(receipt, await pinned());
		expect(report.status).toBe("SIGNATURE_AND_CHAIN_VALID");
	});

	it("never claims freshness: an older valid prefix verifies but stays unanchored", async () => {
		const world = await createWorld();
		const older = await signedReceipt(world, 2);
		await appendOne(world, "late");
		const newer = await exportSignedReceipt(world.chain, {
			aegisHome: home,
			clock,
		});
		const trusted = await pinned();
		const olderReport = await verifyReceipt(older, trusted);
		const newerReport = await verifyReceipt(newer, trusted);
		expect(olderReport.status).toBe("SIGNATURE_AND_CHAIN_VALID");
		expect(olderReport.verifiedEvents).toBe(2);
		expect(newerReport.verifiedEvents).toBe(3);
		expect(older.checkpoint.headDigest).not.toBe(newer.checkpoint.headDigest);
		expect(olderReport.freshness).toBe("NOT_EXTERNALLY_ANCHORED");
		expect(newerReport.freshness).toBe("NOT_EXTERNALLY_ANCHORED");
		expect(olderReport.reason).not.toMatch(
			/\b(fresh|latest|current|up-to-date|complete)\b/i,
		);
		expect(olderReport.reason).toMatch(/not established/i);
	});

	it("never reports freshness on a failing verdict either", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 2);
		const report = await verifyReceipt(receipt, {});
		expect(report.status).toBe("UNTRUSTED_KEY");
		expect(report.freshness).toBe("NOT_EXTERNALLY_ANCHORED");
	});
});

/* ------------------------------------------------------------------ */
/* Core verifier: tamper, reorder, truncation                          */
/* ------------------------------------------------------------------ */

describe("09-03 verifier rejects altered event sets", () => {
	it("rejects a tampered event even though the checkpoint signature still verifies", async () => {
		const world = await createWorld();
		const receipt = clone(await signedReceipt(world, 3));
		const target = receipt.events[1];
		expect(target).toBeDefined();
		if (target) target.decision = "DENY";
		const report = await verifyReceipt(receipt, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/head digest/i);
		expect(report.verifiedEvents).toBe(0);
	});

	it("rejects every single-event tamper position", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 3);
		const trusted = await pinned();
		const statuses: string[] = [];
		for (let index = 0; index < receipt.events.length; index += 1) {
			const tampered = clone(receipt);
			const target = tampered.events[index];
			if (target) target.reason = "TAMPERED_REASON";
			statuses.push((await verifyReceipt(tampered, trusted)).status);
		}
		expect(statuses).toEqual(["INVALID", "INVALID", "INVALID"]);
	});

	it("rejects events swapped without renumbering", async () => {
		const world = await createWorld();
		const receipt = clone(await signedReceipt(world, 3));
		const [first, second] = receipt.events;
		if (first && second) receipt.events.splice(0, 2, second, first);
		const report = await verifyReceipt(receipt, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/contiguous|seq/i);
	});

	it("rejects events reordered and renumbered to look contiguous", async () => {
		const world = await createWorld();
		const receipt = clone(await signedReceipt(world, 3));
		const [first, second] = receipt.events;
		if (first && second) {
			receipt.events.splice(0, 2, { ...second, seq: 1 }, { ...first, seq: 2 });
		}
		const report = await verifyReceipt(receipt, await pinned());
		expect(validatePublicReceipt(receipt).ok).toBe(true);
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/head digest/i);
	});

	it("rejects a truncated event list under the original checkpoint", async () => {
		const world = await createWorld();
		const receipt = clone(await signedReceipt(world, 3));
		receipt.events.pop();
		const report = await verifyReceipt(receipt, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/count|eventCount/i);
	});

	it("rejects a truncation whose checkpoint counts were edited without re-signing", async () => {
		const world = await createWorld();
		const receipt = clone(await signedReceipt(world, 3));
		receipt.events.pop();
		receipt.checkpoint.lastSeq = 2;
		receipt.checkpoint.eventCount = 2;
		const report = await verifyReceipt(receipt, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/signature/i);
	});

	it("rejects a truncation re-signed by the real key that keeps the old head digest", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 3);
		const key = await privateKeyOf(home, "receipt.pkcs8");
		const forged = await resigned(
			receipt,
			key,
			(checkpoint) => {
				checkpoint.lastSeq = 2;
				checkpoint.eventCount = 2;
			},
			receipt.events.slice(0, 2),
		);
		const report = await verifyReceipt(forged, await pinned());
		expect(validatePublicReceipt(forged).ok).toBe(true);
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/head digest/i);
	});

	it("rejects a partial segment that does not start at seq 1", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 3);
		const key = await privateKeyOf(home, "receipt.pkcs8");
		const partial = await resigned(
			receipt,
			key,
			(checkpoint) => {
				checkpoint.firstSeq = 2;
				checkpoint.eventCount = 2;
			},
			receipt.events.slice(1),
		);
		const report = await verifyReceipt(partial, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.verifiedEvents).toBe(0);
	});

	it("rejects an empty prefix even when it is signed by the real key", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 2);
		const key = await privateKeyOf(home, "receipt.pkcs8");
		const empty = await resigned(
			receipt,
			key,
			(checkpoint) => {
				checkpoint.lastSeq = 0;
				checkpoint.eventCount = 0;
				checkpoint.headDigest = ZERO;
			},
			[],
		);
		const report = await verifyReceipt(empty, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.verifiedEvents).toBe(0);
	});
});

/* ------------------------------------------------------------------ */
/* Core verifier: signed-but-inconsistent checkpoints                  */
/* ------------------------------------------------------------------ */

describe("09-03 verifier cross-checks count, genesis and head", () => {
	it("rejects a signed checkpoint whose eventCount disagrees with lastSeq", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 3);
		const key = await privateKeyOf(home, "receipt.pkcs8");
		const forged = await resigned(receipt, key, (checkpoint) => {
			checkpoint.eventCount = 2;
		});
		const report = await verifyReceipt(forged, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/eventCount/);
	});

	it("rejects a signed checkpoint whose lastSeq and eventCount both disagree with the events", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 3);
		const key = await privateKeyOf(home, "receipt.pkcs8");
		const forged = await resigned(receipt, key, (checkpoint) => {
			checkpoint.lastSeq = 4;
			checkpoint.eventCount = 4;
		});
		const report = await verifyReceipt(forged, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/count|eventCount/i);
	});

	it("rejects a signed checkpoint with a non-zero genesis digest", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 3);
		const key = await privateKeyOf(home, "receipt.pkcs8");
		const forged = await resigned(receipt, key, (checkpoint) => {
			checkpoint.genesisDigest = "1".repeat(64);
		});
		const report = await verifyReceipt(forged, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/genesis/i);
	});

	it("rejects a signed checkpoint with a wrong head digest", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 3);
		const key = await privateKeyOf(home, "receipt.pkcs8");
		const forged = await resigned(receipt, key, (checkpoint) => {
			checkpoint.headDigest = "b".repeat(64);
		});
		const report = await verifyReceipt(forged, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/head digest/i);
	});

	it("rejects a receipt whose checkpoint keyId differs from the signature keyId", async () => {
		const world = await createWorld();
		const receipt = clone(await signedReceipt(world, 2));
		receipt.signature.keyId = "c".repeat(64);
		const report = await verifyReceipt(receipt, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/keyId/);
	});

	it("rejects a checkpoint keyId edited after signing", async () => {
		const world = await createWorld();
		const receipt = clone(await signedReceipt(world, 2));
		receipt.checkpoint.keyId = "d".repeat(64);
		receipt.signature.keyId = "d".repeat(64);
		const report = await verifyReceipt(receipt, await pinned());
		expect(report.status).toBe("UNTRUSTED_KEY");
		expect(report.verifiedEvents).toBe(0);
	});

	it("rejects a corrupted signature value", async () => {
		const world = await createWorld();
		const receipt = clone(await signedReceipt(world, 2));
		const flipped = receipt.signature.valueBase64url.startsWith("A")
			? "B"
			: "A";
		receipt.signature.valueBase64url = `${flipped}${receipt.signature.valueBase64url.slice(1)}`;
		const report = await verifyReceipt(receipt, await pinned());
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/signature/i);
	});

	it("rejects malformed receipts without throwing", async () => {
		const trusted = await pinned();
		const inputs: unknown[] = [
			null,
			"receipt",
			7,
			[],
			{},
			{ schemaVersion: 1 },
		];
		const statuses: string[] = [];
		for (const input of inputs) {
			statuses.push((await verifyReceipt(input, trusted)).status);
		}
		expect(statuses).toEqual(inputs.map(() => "INVALID"));
	});
});

/* ------------------------------------------------------------------ */
/* Core verifier: independent trust                                    */
/* ------------------------------------------------------------------ */

describe("09-03 verifier trusts only independently pinned keys", () => {
	it("rejects a self-consistent receipt signed by an unpinned attacker key", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 3);
		const evil = await attacker();
		const forged = await resigned(receipt, evil.privateKey, (checkpoint) => {
			checkpoint.keyId = evil.keyId;
		});
		const report = await verifyReceipt(forged, await pinned());
		expect(validatePublicReceipt(forged).ok).toBe(true);
		expect(report.status).toBe("UNTRUSTED_KEY");
		expect(report.keyId).toBeNull();
	});

	it("does not trust a public key embedded in the receipt", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 2);
		const evil = await attacker();
		const forged = await resigned(receipt, evil.privateKey, (checkpoint) => {
			checkpoint.keyId = evil.keyId;
		});
		const topLevel = { ...forged, spkiBase64url: evil.spkiBase64url };
		const nested = {
			...forged,
			checkpoint: { ...forged.checkpoint, spkiBase64url: evil.spkiBase64url },
		};
		const trusted = await pinned();
		expect((await verifyReceipt(topLevel, trusted)).status).toBe("INVALID");
		expect((await verifyReceipt(nested, trusted)).status).toBe("INVALID");
		expect((await verifyReceipt(forged, trusted)).status).toBe("UNTRUSTED_KEY");
	});

	it("rejects a swapped SPKI pinned under the real keyId", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 2);
		const evil = await attacker();
		const report = await verifyReceipt(receipt, {
			[receipt.checkpoint.keyId]: evil.spkiBase64url,
		});
		expect(report.status).toBe("UNTRUSTED_KEY");
		expect(report.reason).toMatch(/fingerprint|keyId/i);
	});

	it("rejects an attacker signature that reuses the real keyId", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 2);
		const evil = await attacker();
		const forged = await resigned(receipt, evil.privateKey, (checkpoint) => {
			checkpoint.headDigest = receipt.checkpoint.headDigest;
		});
		const report = await verifyReceipt(forged, await pinned());
		expect(forged.signature.keyId).toBe(receipt.checkpoint.keyId);
		expect(report.status).toBe("INVALID");
		expect(report.reason).toMatch(/signature/i);
	});

	it("rejects an unknown key and an empty pin set", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 2);
		const evil = await attacker();
		const unknown = await verifyReceipt(receipt, {
			[evil.keyId]: evil.spkiBase64url,
		});
		const empty = await verifyReceipt(receipt, {});
		expect(unknown.status).toBe("UNTRUSTED_KEY");
		expect(empty.status).toBe("UNTRUSTED_KEY");
	});

	it("rejects malformed pinned key material", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 2);
		const keyId = receipt.checkpoint.keyId;
		const results = [
			await verifyReceipt(receipt, { [keyId]: "AAAA" }),
			await verifyReceipt(receipt, { [keyId]: "not base64url!" }),
			await verifyReceipt(receipt, { [keyId]: "" }),
			await verifyReceipt(receipt, { [keyId]: 7 as unknown as string }),
		];
		expect(results.map((entry) => entry.status)).toEqual([
			"UNTRUSTED_KEY",
			"UNTRUSTED_KEY",
			"UNTRUSTED_KEY",
			"UNTRUSTED_KEY",
		]);
	});

	it("rejects a keyId that only exists on the object prototype", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 2);
		const key = await privateKeyOf(home, "receipt.pkcs8");
		const checkpoint: MutableCheckpoint = {
			...receipt.checkpoint,
			keyId: "constructor",
		};
		const raw = await signEd25519(
			key,
			domainMessage(DOMAINS.RECEIPT, checkpoint),
		);
		const forged: PublicReceipt = {
			schemaVersion: 1,
			checkpoint: checkpoint as unknown as Checkpoint,
			events: receipt.events,
			signature: {
				algorithm: "Ed25519",
				keyId: "constructor",
				valueBase64url: base64urlEncode(raw),
			},
		};
		const report = await verifyReceipt(forged, await pinned());
		expect(report.status).toBe("UNTRUSTED_KEY");
	});

	it("rejects a receipt signed with a revoked receipt key once the pin set is refreshed", async () => {
		const dir = mkdtempSync(join(tmpdir(), "aegis-09-03-revoked-"));
		tempDirs.push(dir);
		const revokedHome = join(dir, "aegis-home");
		const store = KeyTrustStore.open({ aegisHome: revokedHome });
		await store.init();
		const world = await createWorld(revokedHome);
		const receipt = await signedReceipt(world, 2);
		const before = await verifyReceipt(
			receipt,
			await trustedReceiptKeys(store),
		);
		await store.revokeKey(receipt.checkpoint.keyId);
		const after = await verifyReceipt(receipt, await trustedReceiptKeys(store));
		expect(before.status).toBe("SIGNATURE_AND_CHAIN_VALID");
		expect(after.status).toBe("UNTRUSTED_KEY");
	});

	it("rejects a receipt signed by a key registered for another role", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 2);
		const registry = await KeyTrustStore.open({ aegisHome: home }).load();
		const approval = registry.find((entry) => entry.role === "approval");
		const approvalKey = await privateKeyOf(home, "approval.pkcs8");
		const forged = await resigned(receipt, approvalKey, (checkpoint) => {
			checkpoint.keyId = String(approval?.keyId);
		});
		const report = await verifyReceipt(forged, await pinned());
		expect(approval).toBeDefined();
		expect(report.status).toBe("UNTRUSTED_KEY");
	});
});

/* ------------------------------------------------------------------ */
/* Core verifier: unsupported crypto and browser-safe boundary         */
/* ------------------------------------------------------------------ */

describe("09-03 verifier crypto support and boundary", () => {
	it("reports UNSUPPORTED_CRYPTO instead of a verdict when WebCrypto is unavailable", async () => {
		const world = await createWorld();
		const receipt = await signedReceipt(world, 2);
		const report = await verifyReceipt(
			receipt,
			await pinned(),
			{} as unknown as SubtleCrypto,
		);
		expect(report.status).toBe("UNSUPPORTED_CRYPTO");
		expect(report.keyId).toBeNull();
		expect(report.verifiedEvents).toBe(0);
		expect(report.freshness).toBe("NOT_EXTERNALLY_ANCHORED");
	});

	it("keeps the verifier free of Node built-ins and private chain keys", () => {
		const source = readFileSync(
			join(process.cwd(), "packages", "core", "src", "verifier.ts"),
			"utf8",
		);
		expect(source).not.toMatch(/from\s+["']node:/);
		expect(source).not.toMatch(/require\(/);
		expect(source).not.toMatch(/\b(Buffer|process)\b/);
		expect(source).not.toMatch(/hmac|log-hmac|privateHmac|K_log/i);
		expect(source).not.toMatch(/\.\.\/\.\.\/host|\/host\//);
	});

	it("keeps the host signer away from K_log and the private HMAC", () => {
		const source = readFileSync(
			join(process.cwd(), "packages", "host", "src", "receipt.ts"),
			"utf8",
		);
		expect(source).not.toMatch(
			/loadLogHmacKey|log-hmac|privateHmac|hmacSha256/,
		);
		expect(source).toMatch(/AEGIS_HOME|aegisHome/);
	});

	it("bounds the receipt by the shared limits", () => {
		expect(LIMITS.maxReceiptEvents).toBe(10000);
		expect(LIMITS.maxReceiptBytes).toBe(8388608);
	});
});
