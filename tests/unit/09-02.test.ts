import { execFileSync } from "node:child_process";
import { createHash, createHmac } from "node:crypto";
import {
	appendFileSync,
	chmodSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	unlinkSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import fc from "fast-check";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import type { SecurityEvent } from "../../packages/core/src/artifacts.js";
import type {
	AgentExecutionContext,
	Clock,
	PreparedAuditAppend,
} from "../../packages/core/src/contracts.js";
import { hmacSha256, sha256Bytes } from "../../packages/core/src/crypto.js";
import { REDACTED_SENSITIVE_REASON } from "../../packages/core/src/events.js";
import type { AuditRequest } from "../../packages/host/src/approvals.js";
import {
	AuditChain,
	computeChainLink,
	computePrivateHmac,
	computePublicDigest,
	GENESIS_HEX,
	LOG_HMAC_KEY_FILE,
} from "../../packages/host/src/audit.js";
import { KeyTrustStore } from "../../packages/host/src/keys.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	fileMirrorIO,
	recoverStartup,
	serializeMirrorLine,
} from "../../packages/host/src/recovery.js";
import {
	acquireLease,
	releaseLease,
	SqliteStateRepository,
	type WriterLease,
} from "../../packages/host/src/store.js";

/* ------------------------------------------------------------------ */
/* Real-resource harness: trust storage on disk, migrated SQLite.      */
/* ------------------------------------------------------------------ */

const T0 = Date.parse("2026-11-25T08:00:00.000Z");
const LOG_ID = "log-main";
const ARGS = "a".repeat(64);
const ZERO = "0".repeat(64);

const iso = (ms: number): string => new Date(ms).toISOString();
const hex = (n: number): string => n.toString(16).padStart(64, "0");

const clock: Clock = {
	nowUtc: () => iso(T0),
	monotonicMs: () => T0,
};

let base: string;
let home: string;
const openDbs: DatabaseSync[] = [];
const openChains: AuditChain[] = [];
const tempDirs: string[] = [];

function newHome(): string {
	const dir = mkdtempSync(join(tmpdir(), "aegis-09-02-home-"));
	tempDirs.push(dir);
	return join(dir, "aegis-home");
}

async function initializedHome(): Promise<string> {
	const path = newHome();
	await KeyTrustStore.open({ aegisHome: path }).init();
	return path;
}

beforeAll(async () => {
	base = mkdtempSync(join(tmpdir(), "aegis-09-02-"));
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
	dir: string;
	db: DatabaseSync;
	lease: WriterLease;
	repo: SqliteStateRepository;
	chain: AuditChain;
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
	const dir = mkdtempSync(join(tmpdir(), "aegis-09-02-db-"));
	tempDirs.push(dir);
	const db = openDatabase(join(dir, "state", "state.sqlite"));
	openDbs.push(db);
	migrate(db, clock);
	const lease = acquireLease(db, clock, "owner-09-02");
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
	return { dir, db, lease, repo, chain };
}

const request = (over: Partial<AuditRequest> = {}): AuditRequest => ({
	operationId: "op-1",
	contextId: "ctx-0001",
	agentRunId: "run-0001",
	serverId: "server-a",
	method: "tools/call",
	name: "read_file",
	payloadSha256: ARGS,
	decision: "ALLOW",
	reason: "POLICY_ALLOW",
	occurredAtUtc: iso(T0),
	...over,
});

async function appendOne(
	world: World,
	over: Partial<AuditRequest> = {},
): Promise<PreparedAuditAppend> {
	const prepared = await world.chain.prepare(request(over));
	await world.repo.appendEvent(prepared.event, prepared);
	return prepared;
}

async function appendThree(world: World): Promise<PreparedAuditAppend[]> {
	const out: PreparedAuditAppend[] = [];
	for (const name of ["a", "b", "c"]) {
		out.push(await appendOne(world, { operationId: `op-${name}` }));
	}
	return out;
}

interface Row {
	seq: number;
	eventJson: string;
	publicDigest: string;
	privateHmac: string;
}

function rowsOf(db: DatabaseSync): Row[] {
	return db
		.prepare(
			"SELECT seq, event_json, public_digest, private_hmac FROM security_events WHERE log_id = ? ORDER BY seq",
		)
		.all(LOG_ID)
		.map((row) => ({
			seq: Number(row.seq),
			eventJson: String(row.event_json),
			publicDigest: String(row.public_digest),
			privateHmac: String(row.private_hmac),
		}));
}

function headOf(db: DatabaseSync): {
	seq: number;
	publicDigest: string;
	privateHmac: string;
} {
	const row = db
		.prepare(
			"SELECT last_seq, public_digest, private_hmac FROM audit_heads WHERE log_id = ?",
		)
		.get(LOG_ID);
	return {
		seq: Number(row?.last_seq),
		publicDigest: String(row?.public_digest),
		privateHmac: String(row?.private_hmac),
	};
}

function eventCount(db: DatabaseSync): number {
	const row = db
		.prepare("SELECT COUNT(*) AS n FROM security_events WHERE log_id = ?")
		.get(LOG_ID);
	return Number(row?.n);
}

async function rejection(promise: Promise<unknown>): Promise<unknown> {
	try {
		await promise;
	} catch (error) {
		return error;
	}
	throw new Error("expected the promise to reject");
}

function keyBytes(aegisHome: string): Buffer {
	return readFileSync(join(aegisHome, "trust", LOG_HMAC_KEY_FILE));
}

/* ---- independent reference implementation (node:crypto, no SUT code) ---- */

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

function referencePublic(previousHex: string, event: unknown): string {
	return createHash("sha256")
		.update(
			Buffer.concat([
				Buffer.from(previousHex, "hex"),
				Buffer.from(jcs(event), "utf8"),
			]),
		)
		.digest("hex");
}

function referencePrivate(
	key: Uint8Array,
	previousHex: string,
	event: unknown,
): string {
	return createHmac("sha256", key)
		.update(
			Buffer.concat([
				Buffer.from(previousHex, "hex"),
				Buffer.from(jcs(event), "utf8"),
			]),
		)
		.digest("hex");
}

/* ---- golden vector fixture (values computed outside the repository code) ---- */

const VECTOR_KEY = new Uint8Array(32).fill(0x42);

function vectorEvent(seq: number, decision: "DENY" | "ALLOW"): SecurityEvent {
	return {
		schemaVersion: 1,
		event_id: `evt-${seq}-op-vector`,
		logId: "log-vector",
		seq,
		contextId: "ctx-vector",
		agentRunId: "run-vector",
		serverId: "server-vector",
		operationId: "op-vector",
		occurredAtUtc: "2026-11-25T08:00:00.000Z",
		layer: "POLICY",
		decision,
		reason: "UNKNOWN_TOOL",
		method: "tools/call",
		name: "read_file",
		payloadSha256: ARGS,
		traceparent: null,
		scenario: null,
		source_reference: null,
		execution_mode: "LIVE_INTERCEPTION",
		is_real_interception: true,
		latency_ms: null,
		verification: "PASSED",
		evidenceTier: "tier_1_primary",
	};
}

const VECTOR_1 = {
	publicDigest:
		"0dab188fe47071fe4f8c3807e7a132219a8c3eca96c1688e776ae0c7dfaf9045",
	privateHmac:
		"2fca2ff571d3ab30e375a54372abdb0d5691e1ba0558e7f7e069c4845d94203e",
};
const VECTOR_2 = {
	publicDigest:
		"ef58da7478c1572f333179df7105575e27b8a6c181105e09f9da3ffdb0abecb7",
	privateHmac:
		"9fc6ef82772cf1936063f0a666dc2db21dc59f29345e38f651ad3e802372b770",
};

const toHex = (bytes: Uint8Array): string => Buffer.from(bytes).toString("hex");

/* ------------------------------------------------------------------ */
/* Genesis, sequence start and vectors                                 */
/* ------------------------------------------------------------------ */

describe("09-02 chain formulas and vectors", () => {
	it("matches golden vectors for two chained events starting from 32 zero bytes", async () => {
		const first = await computeChainLink(
			VECTOR_KEY,
			{ publicDigest: GENESIS_HEX, privateHmac: GENESIS_HEX },
			vectorEvent(1, "DENY"),
		);
		const second = await computeChainLink(
			VECTOR_KEY,
			first,
			vectorEvent(2, "ALLOW"),
		);
		expect(GENESIS_HEX).toBe(ZERO);
		expect(first).toEqual(VECTOR_1);
		expect(second).toEqual(VECTOR_2);
	});

	it("concatenates raw genesis bytes, never the ASCII hex text of the previous link", async () => {
		const event = vectorEvent(1, "DENY");
		const asciiVariant = createHash("sha256")
			.update(
				Buffer.concat([
					Buffer.from(ZERO, "utf8"),
					Buffer.from(jcs(event), "utf8"),
				]),
			)
			.digest("hex");
		const link = await computeChainLink(
			VECTOR_KEY,
			{ publicDigest: GENESIS_HEX, privateHmac: GENESIS_HEX },
			event,
		);
		expect(link.publicDigest).not.toBe(asciiVariant);
		expect(link.publicDigest).toBe(referencePublic(ZERO, event));
		expect(link.privateHmac).toBe(referencePrivate(VECTOR_KEY, ZERO, event));
	});

	it("exposes the public digest and private HMAC as independent computations", async () => {
		const event = vectorEvent(1, "DENY");
		const digest = await computePublicDigest(GENESIS_HEX, event);
		const flippedKey = new Uint8Array(32).fill(0x43);
		const mac = await computePrivateHmac(VECTOR_KEY, GENESIS_HEX, event);
		const otherMac = await computePrivateHmac(flippedKey, GENESIS_HEX, event);
		expect(digest).toBe(VECTOR_1.publicDigest);
		expect(mac).toBe(VECTOR_1.privateHmac);
		expect(otherMac).not.toBe(mac);
	});

	it("uses SHA-256 and HMAC-SHA256 primitives that match published vectors", async () => {
		const abc = await sha256Bytes(new TextEncoder().encode("abc"));
		const jefe = await hmacSha256(
			new TextEncoder().encode("Jefe"),
			new TextEncoder().encode("what do ya want for nothing?"),
		);
		expect(toHex(abc)).toBe(
			"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		);
		expect(toHex(jefe)).toBe(
			"5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
		);
	});

	it("agrees with the independent reference for arbitrary links and reasons", async () => {
		const bytes32 = fc.array(fc.integer({ min: 0, max: 255 }), {
			minLength: 32,
			maxLength: 32,
		});
		await fc.assert(
			fc.asyncProperty(
				fc.stringMatching(/^[A-Z_]{1,40}$/),
				bytes32,
				bytes32,
				fc.integer({ min: 1, max: 1_000_000 }),
				async (reason, digestBytes, hmacBytes, seq) => {
					const previous = {
						publicDigest: Buffer.from(digestBytes).toString("hex"),
						privateHmac: Buffer.from(hmacBytes).toString("hex"),
					};
					const event = { ...vectorEvent(seq, "DENY"), reason };
					const link = await computeChainLink(VECTOR_KEY, previous, event);
					expect(link.publicDigest).toBe(
						referencePublic(previous.publicDigest, event),
					);
					expect(link.privateHmac).toBe(
						referencePrivate(VECTOR_KEY, previous.privateHmac, event),
					);
				},
			),
			{ numRuns: 25 },
		);
	});

	it("rejects previous links that are not 64 lower-case hex characters", async () => {
		const event = vectorEvent(1, "DENY");
		const upper = await rejection(computePublicDigest("A".repeat(64), event));
		const short = await rejection(computePublicDigest("00", event));
		const macShort = await rejection(
			computePrivateHmac(VECTOR_KEY, ZERO.slice(2), event),
		);
		expect(upper).toMatchObject({ code: "INVALID_INPUT" });
		expect(short).toMatchObject({ code: "INVALID_INPUT" });
		expect(macShort).toMatchObject({ code: "INVALID_INPUT" });
	});

	it("rejects an HMAC key that is not exactly 32 bytes", async () => {
		const error = await rejection(
			computePrivateHmac(
				new Uint8Array(16).fill(1),
				ZERO,
				vectorEvent(1, "DENY"),
			),
		);
		expect(error).toMatchObject({ code: "INVALID_KEY" });
	});
});

/* ------------------------------------------------------------------ */
/* Preparation from the verified head and store CAS                    */
/* ------------------------------------------------------------------ */

describe("09-02 prepared appends on a real store", () => {
	it("prepares the first append at seq 1 from the 32-zero-byte genesis head", async () => {
		const world = await createWorld();
		const prepared = await world.chain.prepare(request());
		const key = keyBytes(home);
		expect(prepared.event.seq).toBe(1);
		expect(prepared.expectedPreviousSeq).toBe(0);
		expect(prepared.expectedPublicDigest).toBe(ZERO);
		expect(prepared.expectedPrivateHmac).toBe(ZERO);
		expect(prepared.publicDigest).toBe(referencePublic(ZERO, prepared.event));
		expect(prepared.privateHmac).toBe(
			referencePrivate(key, ZERO, prepared.event),
		);
	});

	it("keeps sequence numbers contiguous and chains each append to the previous link", async () => {
		const world = await createWorld();
		const [first, second, third] = await appendThree(world);
		const key = keyBytes(home);
		const rows = rowsOf(world.db);
		expect(rows.map((row) => row.seq)).toEqual([1, 2, 3]);
		expect(second?.expectedPreviousSeq).toBe(1);
		expect(second?.expectedPublicDigest).toBe(first?.publicDigest);
		expect(third?.expectedPrivateHmac).toBe(second?.privateHmac);
		let publicDigest = ZERO;
		let privateHmac = ZERO;
		for (const row of rows) {
			const event: unknown = JSON.parse(row.eventJson);
			publicDigest = referencePublic(publicDigest, event);
			privateHmac = referencePrivate(key, privateHmac, event);
			expect(row.publicDigest).toBe(publicDigest);
			expect(row.privateHmac).toBe(privateHmac);
		}
		expect(headOf(world.db)).toEqual({ seq: 3, publicDigest, privateHmac });
		await expect(world.chain.verify()).resolves.toEqual({
			seq: 3,
			publicDigest,
			privateHmac,
		});
	});

	it("redacts the event before canonicalization and chains the redacted bytes", async () => {
		const world = await createWorld();
		const secret = ["ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join(
			"",
		);
		const prepared = await world.chain.prepare(
			request({ reason: `denied token ${secret}` }),
		);
		expect(prepared.event.reason).toBe(REDACTED_SENSITIVE_REASON);
		expect(JSON.stringify(prepared)).not.toContain(secret);
		expect(prepared.publicDigest).toBe(referencePublic(ZERO, prepared.event));
		expect(prepared.privateHmac).toBe(
			referencePrivate(keyBytes(home), ZERO, prepared.event),
		);
	});

	it("refuses a request that cannot become a valid public event", async () => {
		const world = await createWorld();
		const badTime = await rejection(
			world.chain.prepare(request({ occurredAtUtc: "yesterday" })),
		);
		const badDigest = await rejection(
			world.chain.prepare(request({ payloadSha256: "xyz" })),
		);
		expect(badTime).toMatchObject({ code: "INVALID_INPUT" });
		expect(badDigest).toMatchObject({ code: "INVALID_INPUT" });
		expect(eventCount(world.db)).toBe(0);
	});

	it("reports a missing audit head as a conflict instead of inventing a genesis", async () => {
		const world = await createWorld();
		world.db.exec("DELETE FROM audit_heads");
		const error = await rejection(world.chain.prepare(request()));
		expect(error).toMatchObject({ code: "AUDIT_CONFLICT" });
	});

	it("binds the append to the head it was prepared from: a stale head conflicts and never overwrites", async () => {
		const world = await createWorld();
		const winner = await world.chain.prepare(
			request({ operationId: "op-win" }),
		);
		const stale = await world.chain.prepare(
			request({ operationId: "op-late" }),
		);
		expect(stale.expectedPublicDigest).toBe(winner.expectedPublicDigest);
		await world.repo.appendEvent(winner.event, winner);
		const error = await rejection(world.repo.appendEvent(stale.event, stale));
		expect(error).toMatchObject({ code: "AUDIT_CONFLICT" });
		expect(eventCount(world.db)).toBe(1);
		expect(headOf(world.db)).toEqual({
			seq: 1,
			publicDigest: winner.publicDigest,
			privateHmac: winner.privateHmac,
		});
	});

	it("lets the caller recompute after a conflict and extend the new head", async () => {
		const world = await createWorld();
		const winner = await world.chain.prepare(
			request({ operationId: "op-win" }),
		);
		const stale = await world.chain.prepare(
			request({ operationId: "op-late" }),
		);
		await world.repo.appendEvent(winner.event, winner);
		const redo = await world.chain.prepare(request({ operationId: "op-late" }));
		await world.repo.appendEvent(redo.event, redo);
		expect(stale.event.seq).toBe(1);
		expect(redo.event.seq).toBe(2);
		expect(redo.expectedPreviousSeq).toBe(1);
		expect(redo.expectedPublicDigest).toBe(winner.publicDigest);
		expect(redo.expectedPrivateHmac).toBe(winner.privateHmac);
		await expect(world.chain.verify()).resolves.toMatchObject({ seq: 2 });
	});

	it("accepts a fresh prepared append in the pre-transaction gate", async () => {
		const world = await createWorld();
		const prepared = await world.chain.prepare(request());
		await expect(world.chain.assertPrepared(prepared)).resolves.toBeUndefined();
	});

	it("rejects in the gate once the head moved after preparation", async () => {
		const world = await createWorld();
		const prepared = await world.chain.prepare(
			request({ operationId: "op-1" }),
		);
		await appendOne(world, { operationId: "op-2" });
		const error = await rejection(world.chain.assertPrepared(prepared));
		expect(error).toMatchObject({ code: "AUDIT_CONFLICT" });
	});

	it("rejects in the gate when the event was altered after preparation", async () => {
		const world = await createWorld();
		const prepared = await world.chain.prepare(request());
		const altered = {
			...prepared,
			event: { ...prepared.event, decision: "DENY" as const },
		};
		const error = await rejection(world.chain.assertPrepared(altered));
		expect(error).toMatchObject({ code: "INVALID_INPUT" });
	});

	it("rejects a skipped sequence number in the gate and in the store", async () => {
		const world = await createWorld();
		const prepared = await world.chain.prepare(request());
		const skipped = { ...prepared, event: { ...prepared.event, seq: 5 } };
		const gate = await rejection(world.chain.assertPrepared(skipped));
		const store = await rejection(
			world.repo.appendEvent(skipped.event, skipped),
		);
		expect(gate).toMatchObject({ code: "INVALID_INPUT" });
		expect(store).toMatchObject({ code: "INVALID_INPUT" });
		expect(eventCount(world.db)).toBe(0);
	});

	it("rejects a forged expected head in the gate", async () => {
		const world = await createWorld();
		const prepared = await world.chain.prepare(request());
		const forged = { ...prepared, expectedPublicDigest: hex(9) };
		const error = await rejection(world.chain.assertPrepared(forged));
		expect(error).toMatchObject({ code: "AUDIT_CONFLICT" });
	});

	it("rejects a prepared append whose digests do not extend its own expected head", async () => {
		const world = await createWorld();
		const prepared = await world.chain.prepare(request());
		const wrongDigest = { ...prepared, publicDigest: hex(11) };
		const wrongMac = { ...prepared, privateHmac: hex(12) };
		const a = await rejection(world.chain.assertPrepared(wrongDigest));
		const b = await rejection(world.chain.assertPrepared(wrongMac));
		expect(a).toMatchObject({ code: "INVALID_INPUT" });
		expect(b).toMatchObject({ code: "INVALID_INPUT" });
	});
});

/* ------------------------------------------------------------------ */
/* Forged heads                                                        */
/* ------------------------------------------------------------------ */

describe("09-02 head verification before preparing", () => {
	it("refuses a head whose public digest was forged", async () => {
		const world = await createWorld();
		await appendThree(world);
		world.db
			.prepare("UPDATE audit_heads SET public_digest = ? WHERE log_id = ?")
			.run(hex(77), LOG_ID);
		const error = await rejection(world.chain.prepare(request()));
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});

	it("refuses a head whose private HMAC was forged even when the public digest matches", async () => {
		const world = await createWorld();
		await appendThree(world);
		world.db
			.prepare("UPDATE audit_heads SET private_hmac = ? WHERE log_id = ?")
			.run(hex(88), LOG_ID);
		const error = await rejection(world.chain.prepare(request()));
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});

	it("refuses a head that claims events that were never committed", async () => {
		const world = await createWorld();
		await appendThree(world);
		world.db
			.prepare("UPDATE audit_heads SET last_seq = 5 WHERE log_id = ?")
			.run(LOG_ID);
		const error = await rejection(world.chain.prepare(request()));
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});

	it("refuses a head rolled back behind committed events", async () => {
		const world = await createWorld();
		await appendThree(world);
		world.db
			.prepare("UPDATE audit_heads SET last_seq = 1 WHERE log_id = ?")
			.run(LOG_ID);
		const error = await rejection(world.chain.prepare(request()));
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});

	it("refuses an empty log whose head is not the 32-zero-byte genesis", async () => {
		const world = await createWorld();
		world.db
			.prepare("UPDATE audit_heads SET public_digest = ? WHERE log_id = ?")
			.run(hex(1), LOG_ID);
		const error = await rejection(world.chain.prepare(request()));
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});
});

/* ------------------------------------------------------------------ */
/* Full verification: change, reorder, delete, duplicate, skip         */
/* ------------------------------------------------------------------ */

describe("09-02 full chain verification", () => {
	it("detects a changed event", async () => {
		const world = await createWorld();
		await appendThree(world);
		const second = rowsOf(world.db)[1];
		const changed = {
			...JSON.parse(second?.eventJson ?? "{}"),
			decision: "DENY",
		};
		world.db
			.prepare(
				"UPDATE security_events SET event_json = ? WHERE log_id = ? AND seq = 2",
			)
			.run(JSON.stringify(changed), LOG_ID);
		const error = await rejection(world.chain.verify());
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});

	it("detects reordered events", async () => {
		const world = await createWorld();
		await appendThree(world);
		const [one, two] = rowsOf(world.db);
		const place = world.db.prepare(
			"UPDATE security_events SET event_id = ?, event_json = ?, public_digest = ?, private_hmac = ? WHERE log_id = ? AND seq = ?",
		);
		const idOf = (row: Row | undefined): string =>
			String(
				(JSON.parse(row?.eventJson ?? "{}") as { event_id: string }).event_id,
			);
		// event_id is UNIQUE, so park seq 1 on a temporary id while the two rows trade places.
		place.run("evt-parked", "{}", hex(1), hex(1), LOG_ID, 1);
		place.run(
			idOf(one),
			one?.eventJson ?? "",
			one?.publicDigest ?? "",
			one?.privateHmac ?? "",
			LOG_ID,
			2,
		);
		place.run(
			idOf(two),
			two?.eventJson ?? "",
			two?.publicDigest ?? "",
			two?.privateHmac ?? "",
			LOG_ID,
			1,
		);
		const traded = rowsOf(world.db);
		const error = await rejection(world.chain.verify());
		expect(traded.map((row) => row.publicDigest).slice(0, 2)).toEqual([
			two?.publicDigest,
			one?.publicDigest,
		]);
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});

	it("detects a deleted middle event as a sequence gap", async () => {
		const world = await createWorld();
		await appendThree(world);
		world.db
			.prepare("DELETE FROM security_events WHERE log_id = ? AND seq = 2")
			.run(LOG_ID);
		const error = await rejection(world.chain.verify());
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});

	it("detects a deleted final event because the head runs ahead of the ledger", async () => {
		const world = await createWorld();
		await appendThree(world);
		world.db
			.prepare("DELETE FROM security_events WHERE log_id = ? AND seq = 3")
			.run(LOG_ID);
		const error = await rejection(world.chain.verify());
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});

	it("detects a duplicated event appended under a new sequence number", async () => {
		const world = await createWorld();
		await appendThree(world);
		const last = rowsOf(world.db)[2];
		world.db
			.prepare(
				"INSERT INTO security_events(log_id, seq, event_id, context_id, event_json, public_digest, private_hmac) VALUES(?, 4, 'evt-dup', 'ctx-0001', ?, ?, ?)",
			)
			.run(
				LOG_ID,
				last?.eventJson ?? "",
				last?.publicDigest ?? "",
				last?.privateHmac ?? "",
			);
		const error = await rejection(world.chain.verify());
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});

	it("catches a rewrite that recomputes every public digest but cannot forge the private HMAC", async () => {
		const world = await createWorld();
		await appendThree(world);
		const rows = rowsOf(world.db);
		const update = world.db.prepare(
			"UPDATE security_events SET event_json = ?, public_digest = ? WHERE log_id = ? AND seq = ?",
		);
		const stored: string[] = [];
		const recomputed: string[] = [];
		let previous = ZERO;
		for (const row of rows) {
			const parsed = JSON.parse(row.eventJson) as Record<string, unknown>;
			const event = row.seq === 1 ? { ...parsed, decision: "DENY" } : parsed;
			previous = await computePublicDigest(
				previous,
				event as unknown as SecurityEvent,
			);
			update.run(JSON.stringify(event), previous, LOG_ID, row.seq);
			recomputed.push(previous);
		}
		world.db
			.prepare("UPDATE audit_heads SET public_digest = ? WHERE log_id = ?")
			.run(previous, LOG_ID);
		for (const row of rowsOf(world.db)) {
			stored.push(row.publicDigest);
		}
		const error = await rejection(world.chain.verify());
		expect(stored).toEqual(recomputed);
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});
});

/* ------------------------------------------------------------------ */
/* Secrecy: public export and private mirror                           */
/* ------------------------------------------------------------------ */

function secretForms(key: Uint8Array): string[] {
	const buffer = Buffer.from(key);
	return [
		buffer.toString("hex"),
		buffer.toString("base64"),
		buffer.toString("base64url"),
		buffer.toString("latin1"),
	];
}

describe("09-02 key and HMAC secrecy", () => {
	it("exports only public data: no key, no private HMAC, no head HMAC field", async () => {
		const world = await createWorld();
		const prepared = await appendThree(world);
		const exported = await world.chain.exportPublic();
		const text = JSON.stringify(exported);
		for (const form of secretForms(keyBytes(home))) {
			expect(text).not.toContain(form);
		}
		for (const row of rowsOf(world.db)) {
			expect(text).not.toContain(row.privateHmac);
		}
		expect(text).not.toMatch(/hmac|private|"key"/i);
		expect(exported.genesisDigest).toBe(ZERO);
		expect(exported.firstSeq).toBe(1);
		expect(exported.lastSeq).toBe(3);
		expect(exported.eventCount).toBe(3);
		expect(exported.headDigest).toBe(prepared[2]?.publicDigest);
		expect(exported.events.map((entry) => entry.publicDigest)).toEqual(
			prepared.map((item) => item.publicDigest),
		);
	});

	it("refuses to export a chain that fails private verification", async () => {
		const world = await createWorld();
		await appendThree(world);
		world.db
			.prepare(
				"UPDATE security_events SET private_hmac = ? WHERE log_id = ? AND seq = 2",
			)
			.run(hex(5), LOG_ID);
		const error = await rejection(world.chain.exportPublic());
		expect(error).toMatchObject({ code: "STORE_CORRUPT" });
	});

	it("exports an empty log as the genesis prefix", async () => {
		const world = await createWorld();
		const exported = await world.chain.exportPublic();
		expect(exported.eventCount).toBe(0);
		expect(exported.headDigest).toBe(ZERO);
		expect(exported.events).toEqual([]);
	});

	it("may store the private HMAC in the mirror line but never the key", async () => {
		const world = await createWorld();
		const prepared = await appendOne(world);
		const line = world.chain.mirrorLine(prepared);
		const parsed = JSON.parse(line) as Record<string, unknown>;
		expect(line).toBe(
			serializeMirrorLine(prepared.event, {
				publicDigest: prepared.publicDigest,
				privateHmac: prepared.privateHmac,
			}),
		);
		expect(parsed.privateHmac).toBe(prepared.privateHmac);
		expect(parsed.publicDigest).toBe(prepared.publicDigest);
		for (const form of secretForms(keyBytes(home))) {
			expect(line).not.toContain(form);
		}
	});

	it("rejects a forged private HMAC in the gate before it can reach the mirror", async () => {
		const world = await createWorld();
		const prepared = await world.chain.prepare(request());
		const forged = { ...prepared, privateHmac: hex(3) };
		const error = await rejection(world.chain.assertPrepared(forged));
		expect(error).toMatchObject({ code: "INVALID_INPUT" });
	});

	it("keeps the key out of the chain object and stops working after close", async () => {
		const world = await createWorld();
		const serialized = JSON.stringify(world.chain);
		expect(serialized).toBe("{}");
		expect(Object.keys(world.chain)).toEqual([]);
		world.chain.close();
		const error = await rejection(world.chain.prepare(request()));
		expect(error).toMatchObject({ code: "INVALID_INPUT" });
	});
});

/* ------------------------------------------------------------------ */
/* K_log comes from host trust storage only                            */
/* ------------------------------------------------------------------ */

describe("09-02 K_log from host trust storage", () => {
	it("derives different private HMACs but identical public digests from different trust stores", async () => {
		const otherHome = await initializedHome();
		const a = await createWorld(home);
		const b = await createWorld(otherHome);
		const first = await a.chain.prepare(request());
		const second = await b.chain.prepare(request());
		expect(keyBytes(home).equals(keyBytes(otherHome))).toBe(false);
		expect(first.publicDigest).toBe(second.publicDigest);
		expect(first.privateHmac).not.toBe(second.privateHmac);
		expect(second.privateHmac).toBe(
			referencePrivate(keyBytes(otherHome), ZERO, second.event),
		);
	});

	it("fails closed when the log HMAC key file is missing", async () => {
		const missing = await initializedHome();
		unlinkSync(join(missing, "trust", LOG_HMAC_KEY_FILE));
		const dir = mkdtempSync(join(tmpdir(), "aegis-09-02-db-"));
		tempDirs.push(dir);
		const db = openDatabase(join(dir, "state.sqlite"));
		openDbs.push(db);
		const open = (): AuditChain =>
			AuditChain.open({ db, logId: LOG_ID, aegisHome: missing });
		expect(open).toThrowError(/NOT_INITIALIZED/);
	});

	it("fails closed when the key file is not exactly 32 bytes", async () => {
		const short = await initializedHome();
		const path = join(short, "trust", LOG_HMAC_KEY_FILE);
		unlinkSync(path);
		writeFileSync(path, Buffer.alloc(31, 7), { mode: 0o600 });
		const dir = mkdtempSync(join(tmpdir(), "aegis-09-02-db-"));
		tempDirs.push(dir);
		const db = openDatabase(join(dir, "state.sqlite"));
		openDbs.push(db);
		const open = (): AuditChain =>
			AuditChain.open({ db, logId: LOG_ID, aegisHome: short });
		expect(open).toThrowError(/INVALID_KEY/);
	});

	it("fails closed when the key file is readable by other principals", async () => {
		const wide = await initializedHome();
		const path = join(wide, "trust", LOG_HMAC_KEY_FILE);
		if (process.platform === "win32") {
			execFileSync(
				"C:\\Windows\\System32\\icacls.exe",
				[path, "/grant", "*S-1-1-0:R"],
				{
					stdio: "ignore",
				},
			);
		} else {
			chmodSync(path, 0o644);
		}
		const dir = mkdtempSync(join(tmpdir(), "aegis-09-02-db-"));
		tempDirs.push(dir);
		const db = openDatabase(join(dir, "state.sqlite"));
		openDbs.push(db);
		const open = (): AuditChain =>
			AuditChain.open({ db, logId: LOG_ID, aegisHome: wide });
		expect(open).toThrowError(/PERMISSION_UNVERIFIED/);
	});

	it("refuses a trust home inside the repository and a relative home", async () => {
		const dir = mkdtempSync(join(tmpdir(), "aegis-09-02-db-"));
		tempDirs.push(dir);
		const db = openDatabase(join(dir, "state.sqlite"));
		openDbs.push(db);
		const inRepo = (): AuditChain =>
			AuditChain.open({
				db,
				logId: LOG_ID,
				aegisHome: join(process.cwd(), ".aegis-home-09-02"),
			});
		const relative = (): AuditChain =>
			AuditChain.open({ db, logId: LOG_ID, aegisHome: "relative-home" });
		expect(inRepo).toThrowError(/HOME_IN_REPOSITORY/);
		expect(relative).toThrowError(/INVALID_HOME/);
	});

	it("ignores key material supplied by the caller and still uses the trust store key", async () => {
		const world = await createWorld();
		const options = {
			db: world.db,
			logId: LOG_ID,
			aegisHome: home,
			key: new Uint8Array(32).fill(1),
		};
		const chain = AuditChain.open(options);
		openChains.push(chain);
		const prepared = await chain.prepare(request());
		expect(prepared.privateHmac).toBe(
			referencePrivate(keyBytes(home), ZERO, prepared.event),
		);
		expect(prepared.privateHmac).not.toBe(
			referencePrivate(new Uint8Array(32).fill(1), ZERO, prepared.event),
		);
	});
});

/* ------------------------------------------------------------------ */
/* Seam with startup recovery (08-03 consumer of the verifier)         */
/* ------------------------------------------------------------------ */

describe("09-02 recovery seam", () => {
	it("verifies a real ledger and JSONL mirror through the chain verifier", async () => {
		const world = await createWorld();
		const mirrorPath = join(world.dir, "security_events.jsonl");
		for (const name of ["a", "b"]) {
			const prepared = await appendOne(world, { operationId: `op-${name}` });
			appendFileSync(mirrorPath, world.chain.mirrorLine(prepared));
		}
		releaseLease(world.db, world.lease);
		const report = await recoverStartup({
			db: world.db,
			clock,
			ownerId: "recovery-09-02",
			logId: LOG_ID,
			mirror: fileMirrorIO(mirrorPath),
			verifier: world.chain,
		});
		expect(report.status).toBe("READY");
		expect(report.lastSeq).toBe(2);
		expect(report.block).toBeNull();
	});

	it("blocks recovery when a committed event no longer extends the private chain", async () => {
		const world = await createWorld();
		const mirrorPath = join(world.dir, "security_events.jsonl");
		for (const name of ["a", "b"]) {
			const prepared = await appendOne(world, { operationId: `op-${name}` });
			appendFileSync(mirrorPath, world.chain.mirrorLine(prepared));
		}
		world.db
			.prepare(
				"UPDATE security_events SET private_hmac = ? WHERE log_id = ? AND seq = 1",
			)
			.run(hex(6), LOG_ID);
		releaseLease(world.db, world.lease);
		const report = await recoverStartup({
			db: world.db,
			clock,
			ownerId: "recovery-09-02",
			logId: LOG_ID,
			mirror: fileMirrorIO(mirrorPath),
			verifier: world.chain,
		});
		expect(report.status).toBe("BLOCKED_RECOVERY");
		expect(report.block?.code).toBe("LEDGER_CHAIN_INVALID");
	});
});
