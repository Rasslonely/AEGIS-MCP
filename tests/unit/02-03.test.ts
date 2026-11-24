import { createHash, createHmac } from "node:crypto";
import {
	existsSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import type { SecurityEvent } from "../../packages/core/src/artifacts.js";
import type {
	AgentExecutionContext,
	Clock,
	PreparedAuditAppend,
} from "../../packages/core/src/contracts.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	type AuditChainVerifier,
	assertRecoveryReady,
	fileMirrorIO,
	type RecoveryBlockCode,
	RecoveryError,
	type RecoveryOptions,
	type RecoveryReport,
	recoverStartup,
} from "../../packages/host/src/recovery.js";
import {
	acquireLease,
	DEFAULT_LEASE_TTL_MS,
	LEASE_HEARTBEAT_MS,
	renewLease,
	SqliteStateRepository,
	StoreError,
	type WriterLease,
} from "../../packages/host/src/store.js";

/* ------------------------------------------------------------------ */
/* Real-resource harness: temp-file migrated SQLite, temp JSONL mirror, */
/* two SQLite connections and an injected clock.                        */
/* ------------------------------------------------------------------ */

const T0 = Date.parse("2026-11-24T10:00:00.000Z");
const LOG_ID = "log-main";
const GENESIS = "0".repeat(64);
const ARGS = "a".repeat(64);
// Test-only key material for the injected verifier. Real keys arrive in Phase 03.
const TEST_LOG_KEY = Buffer.from("aegis-02-03-test-only-log-key", "utf8");

function iso(ms: number): string {
	return new Date(ms).toISOString();
}

function hex(n: number): string {
	return n.toString(16).padStart(64, "0");
}

interface TestClock extends Clock {
	advance(ms: number): void;
}

function createClock(): TestClock {
	let now = T0;
	return {
		nowUtc: () => iso(now),
		monotonicMs: () => now,
		advance: (ms) => {
			now += ms;
		},
	};
}

/** Chain scheme of the test: link_i = f(link_{i-1} raw bytes || event bytes). */
const verifier: AuditChainVerifier = {
	recompute(previous, event) {
		const body = Buffer.from(JSON.stringify(event), "utf8");
		return {
			publicDigest: createHash("sha256")
				.update(Buffer.from(previous.publicDigest, "hex"))
				.update(body)
				.digest("hex"),
			privateHmac: createHmac("sha256", TEST_LOG_KEY)
				.update(Buffer.from(previous.privateHmac, "hex"))
				.update(body)
				.digest("hex"),
		};
	},
};

const openDbs: DatabaseSync[] = [];
const tempDirs: string[] = [];

afterEach(() => {
	for (const db of openDbs.splice(0)) {
		if (db.isOpen) db.close();
	}
	for (const dir of tempDirs.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

interface LedgerEntry {
	event: SecurityEvent;
	publicDigest: string;
	privateHmac: string;
}

interface World {
	clock: TestClock;
	mirrorPath: string;
	dbOld: DatabaseSync;
	dbFresh: DatabaseSync;
	leaseOld: WriterLease;
	repoOld: SqliteStateRepository;
	entries: LedgerEntry[];
}

function connect(path: string): DatabaseSync {
	const db = openDatabase(path);
	openDbs.push(db);
	return db;
}

function baseContext(
	over: Partial<AgentExecutionContext> = {},
): AgentExecutionContext {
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
		...over,
	};
}

function eventFor(seq: number): SecurityEvent {
	return {
		schemaVersion: 1,
		event_id: `evt-${seq}`,
		logId: LOG_ID,
		seq,
		contextId: "ctx-0001",
		agentRunId: "run-0001",
		serverId: "server-a",
		operationId: "op-1",
		occurredAtUtc: iso(T0),
		layer: "POLICY",
		decision: "ALLOW",
		reason: "intent committed",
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

function mirrorLine(entry: LedgerEntry): string {
	return `${JSON.stringify({
		event: entry.event,
		publicDigest: entry.publicDigest,
		privateHmac: entry.privateHmac,
	})}\n`;
}

/**
 * The previous owner (owner-a) commits `eventCount` chained events through the
 * real store. Nothing is written to the mirror yet.
 */
async function createWorld(eventCount: number): Promise<World> {
	const dir = mkdtempSync(join(tmpdir(), "aegis-02-03-"));
	tempDirs.push(dir);
	const path = join(dir, "state", "state.sqlite");
	const clock = createClock();
	const dbOld = connect(path);
	migrate(dbOld, clock);
	const dbFresh = connect(path);
	const leaseOld = acquireLease(dbOld, clock, "owner-a");
	dbOld
		.prepare(
			"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
		)
		.run(LOG_ID, GENESIS, GENESIS);
	const repoOld = new SqliteStateRepository(dbOld, clock, () => ({
		ownerId: leaseOld.ownerId,
		fence: leaseOld.fence,
	}));
	await repoOld.createContext(baseContext());
	await repoOld.createContext(
		baseContext({
			contextId: "ctx-0002",
			agentRunId: "run-0002",
			status: "CLOSED",
		}),
	);
	const entries: LedgerEntry[] = [];
	let previous = { publicDigest: GENESIS, privateHmac: GENESIS };
	for (let seq = 1; seq <= eventCount; seq += 1) {
		const event = eventFor(seq);
		const link = await verifier.recompute(previous, event);
		const audit: PreparedAuditAppend = {
			event,
			expectedPreviousSeq: seq - 1,
			expectedPublicDigest: previous.publicDigest,
			expectedPrivateHmac: previous.privateHmac,
			publicDigest: link.publicDigest,
			privateHmac: link.privateHmac,
		};
		await repoOld.appendEvent(event, audit);
		entries.push({ event, ...link });
		previous = link;
	}
	return {
		clock,
		mirrorPath: join(dir, "security_events.jsonl"),
		dbOld,
		dbFresh,
		leaseOld,
		repoOld,
		entries,
	};
}

function fullMirror(world: World): string {
	return world.entries.map(mirrorLine).join("");
}

function writeMirror(world: World, text: string): void {
	writeFileSync(world.mirrorPath, text, "utf8");
}

function readMirror(world: World): string {
	return existsSync(world.mirrorPath)
		? readFileSync(world.mirrorPath, "utf8")
		: "";
}

/** The previous owner's lease runs out exactly at its expiry instant. */
function expireWriter(world: World): void {
	world.clock.advance(DEFAULT_LEASE_TTL_MS);
}

function recover(
	world: World,
	over: Partial<RecoveryOptions> = {},
): Promise<RecoveryReport> {
	return recoverStartup({
		db: world.dbFresh,
		clock: world.clock,
		ownerId: "owner-b",
		logId: LOG_ID,
		mirror: fileMirrorIO(world.mirrorPath),
		verifier,
		...over,
	});
}

function rowsOf(db: DatabaseSync, sql: string): unknown[] {
	return db.prepare(sql).all();
}

function ledgerSnapshot(db: DatabaseSync): string {
	return JSON.stringify({
		events: rowsOf(db, "SELECT * FROM security_events ORDER BY log_id, seq"),
		heads: rowsOf(db, "SELECT * FROM audit_heads ORDER BY log_id"),
	});
}

function headRow(db: DatabaseSync): {
	last_seq: number;
	mirrored_seq: number;
} {
	const row = db
		.prepare("SELECT last_seq, mirrored_seq FROM audit_heads WHERE log_id = ?")
		.get(LOG_ID);
	return {
		last_seq: Number(row?.last_seq),
		mirrored_seq: Number(row?.mirrored_seq),
	};
}

function leaseRow(db: DatabaseSync): { owner: string; fence: number } {
	const row = db
		.prepare("SELECT owner_id, fence FROM writer_lease WHERE singleton = 1")
		.get();
	return { owner: String(row?.owner_id), fence: Number(row?.fence) };
}

function seedOperation(
	db: DatabaseSync,
	operationId: string,
	status: string,
	completedAtUtc: string | null,
): void {
	db.prepare(
		"INSERT INTO operations(operation_id, context_id, server_id, request_id_json, arguments_sha256, status, created_at_utc, completed_at_utc) VALUES(?, 'ctx-0001', 'server-a', '7', ?, ?, ?, ?)",
	).run(operationId, ARGS, status, iso(T0), completedAtUtc);
}

function operationRow(
	db: DatabaseSync,
	operationId: string,
): { status: string; completed: string | null } {
	const row = db
		.prepare(
			"SELECT status, completed_at_utc FROM operations WHERE operation_id = ?",
		)
		.get(operationId);
	const completed = row?.completed_at_utc;
	return {
		status: String(row?.status),
		completed: typeof completed === "string" ? completed : null,
	};
}

async function rejection(promise: Promise<unknown>): Promise<unknown> {
	try {
		await promise;
	} catch (error) {
		return error;
	}
	throw new Error("expected the promise to reject");
}

async function expectStoreCode(
	promise: Promise<unknown>,
	code: string,
): Promise<void> {
	const error = await rejection(promise);
	expect(error).toBeInstanceOf(StoreError);
	expect(error instanceof StoreError ? error.code : null).toBe(code);
}

function thrownStoreCode(fn: () => unknown): string {
	try {
		fn();
	} catch (error) {
		return error instanceof StoreError ? error.code : `non-store:${error}`;
	}
	return "no-throw";
}

/* ------------------------------------------------------------------ */
/* Lease acquisition and fencing through the store boundary            */
/* ------------------------------------------------------------------ */

describe("02-03 recovery lease and fencing boundary", () => {
	it("keeps the 10 s lease and 2 s heartbeat contract owned by the store", () => {
		expect(DEFAULT_LEASE_TTL_MS).toBe(10_000);
		expect(LEASE_HEARTBEAT_MS).toBe(2_000);
	});

	it("cannot steal a lease one millisecond before expiry and leaves all evidence untouched", async () => {
		const world = await createWorld(2);
		writeMirror(world, fullMirror(world));
		const mirrorBefore = readMirror(world);
		const ledgerBefore = ledgerSnapshot(world.dbOld);
		world.clock.advance(DEFAULT_LEASE_TTL_MS - 1);

		await expectStoreCode(recover(world), "LEASE_HELD");

		expect(leaseRow(world.dbOld)).toEqual({ owner: "owner-a", fence: 1 });
		expect(readMirror(world)).toBe(mirrorBefore);
		expect(ledgerSnapshot(world.dbOld)).toBe(ledgerBefore);
	});

	it("takes over exactly at the expiry boundary, increments the fence and renews for a full TTL", async () => {
		const world = await createWorld(2);
		writeMirror(world, fullMirror(world));
		expireWriter(world);

		const report = await recover(world);

		expect(report.lease.ownerId).toBe("owner-b");
		expect(report.lease.fence).toBe(2);
		expect(report.lease.expiresAtUtc).toBe(
			iso(T0 + DEFAULT_LEASE_TTL_MS + DEFAULT_LEASE_TTL_MS),
		);
		expect(leaseRow(world.dbOld)).toEqual({ owner: "owner-b", fence: 2 });
	});

	it("rejects the previous owner's state changes and heartbeat after takeover", async () => {
		const world = await createWorld(1);
		writeMirror(world, fullMirror(world));
		expireWriter(world);
		await recover(world);

		const stale = baseContext({ contextVersion: 1, tainted: true });
		await expectStoreCode(
			world.repoOld.saveContext(
				{ ...stale, trustState: "TAINTED_EXTERNAL" },
				0,
			),
			"LEASE_INVALID",
		);
		expect((await world.repoOld.loadContext("ctx-0001")).contextVersion).toBe(
			0,
		);
		expect(
			thrownStoreCode(() =>
				renewLease(world.dbOld, world.clock, world.leaseOld),
			),
		).toBe("LEASE_INVALID");
	});

	it("rejects a second claimant while the recovering owner holds an unexpired lease", async () => {
		const world = await createWorld(1);
		writeMirror(world, fullMirror(world));
		expireWriter(world);
		await recover(world);

		await expectStoreCode(
			recover(world, { db: world.dbOld, ownerId: "owner-c" }),
			"LEASE_HELD",
		);
		expect(leaseRow(world.dbOld)).toEqual({ owner: "owner-b", fence: 2 });
	});

	it("renews the lease while a slow verification outlives one TTL", async () => {
		const world = await createWorld(8);
		writeMirror(world, fullMirror(world));
		expireWriter(world);
		const takeoverExpiry = T0 + 2 * DEFAULT_LEASE_TTL_MS;
		const slow: AuditChainVerifier = {
			recompute(previous, event) {
				world.clock.advance(LEASE_HEARTBEAT_MS);
				return verifier.recompute(previous, event);
			},
		};

		const report = await recover(world, { verifier: slow });

		expect(report.status).toBe("READY");
		expect(Date.parse(report.lease.expiresAtUtc)).toBeGreaterThan(
			takeoverExpiry,
		);
		expect(leaseRow(world.dbOld).fence).toBe(2);
	});
});

/* ------------------------------------------------------------------ */
/* Verified ledger and mirror reconciliation                            */
/* ------------------------------------------------------------------ */

describe("02-03 startup verification and deterministic mirror repair", () => {
	it("accepts a valid mirror, advances mirrored_seq and enables dispatch and export", async () => {
		const world = await createWorld(3);
		writeMirror(world, fullMirror(world));
		const mirrorBefore = readMirror(world);
		expireWriter(world);

		const report = await recover(world);

		expect(report.status).toBe("READY");
		expect(report.dispatchReady).toBe(true);
		expect(report.exportReady).toBe(true);
		expect(report.block).toBeNull();
		expect(report.lastSeq).toBe(3);
		expect(report.mirroredSeq).toBe(3);
		expect(report.appendedBytes).toBe(0);
		expect(report.repairedTruncatedLine).toBe(false);
		expect(report.appendedMissingLines).toBe(0);
		expect(readMirror(world)).toBe(mirrorBefore);
		expect(headRow(world.dbOld)).toEqual({ last_seq: 3, mirrored_seq: 3 });
		expect(() => assertRecoveryReady(report, "dispatch")).not.toThrow();
		expect(() => assertRecoveryReady(report, "export")).not.toThrow();
		expect((await world.repoOld.loadContext("ctx-0001")).status).toBe("ACTIVE");
	});

	it("accepts an empty ledger without creating a mirror file", async () => {
		const world = await createWorld(0);
		expireWriter(world);

		const report = await recover(world);

		expect(report.status).toBe("READY");
		expect(report.lastSeq).toBe(0);
		expect(report.mirroredSeq).toBe(0);
		expect(existsSync(world.mirrorPath)).toBe(false);
	});

	it("repairs a final line truncated mid-append from the committed row", async () => {
		const world = await createWorld(3);
		const full = fullMirror(world);
		writeMirror(world, full.slice(0, full.length - 40));
		expireWriter(world);

		const report = await recover(world);

		expect(report.status).toBe("READY");
		expect(report.repairedTruncatedLine).toBe(true);
		expect(report.appendedMissingLines).toBe(0);
		expect(report.appendedBytes).toBe(40);
		expect(readMirror(world)).toBe(full);
		expect(headRow(world.dbOld).mirrored_seq).toBe(3);
	});

	it("repairs a final line that only lost its newline", async () => {
		const world = await createWorld(2);
		const full = fullMirror(world);
		writeMirror(world, full.slice(0, full.length - 1));
		expireWriter(world);

		const report = await recover(world);

		expect(report.status).toBe("READY");
		expect(report.repairedTruncatedLine).toBe(true);
		expect(report.appendedBytes).toBe(1);
		expect(readMirror(world)).toBe(full);
	});

	it("appends a missing suffix deterministically and updates mirrored_seq", async () => {
		const world = await createWorld(4);
		const full = fullMirror(world);
		const first = mirrorLine(world.entries[0] as LedgerEntry);
		writeMirror(world, first);
		world.dbOld.exec("UPDATE audit_heads SET mirrored_seq = 1");
		expireWriter(world);

		const report = await recover(world);

		expect(report.status).toBe("READY");
		expect(report.repairedTruncatedLine).toBe(false);
		expect(report.appendedMissingLines).toBe(3);
		expect(report.appendedBytes).toBe(Buffer.byteLength(full) - first.length);
		expect(readMirror(world)).toBe(full);
		expect(headRow(world.dbOld)).toEqual({ last_seq: 4, mirrored_seq: 4 });
	});

	it("rebuilds an absent mirror entirely from committed rows", async () => {
		const world = await createWorld(3);
		expireWriter(world);

		const report = await recover(world);

		expect(report.status).toBe("READY");
		expect(report.appendedMissingLines).toBe(3);
		expect(readMirror(world)).toBe(fullMirror(world));
	});

	it("is idempotent: a later startup verifies the repaired mirror without writing", async () => {
		const world = await createWorld(3);
		expireWriter(world);
		await recover(world);
		const mirrorAfterFirst = readMirror(world);
		expireWriter(world);

		const second = await recover(world, { ownerId: "owner-c" });

		expect(second.status).toBe("READY");
		expect(second.lease.fence).toBe(3);
		expect(second.appendedBytes).toBe(0);
		expect(readMirror(world)).toBe(mirrorAfterFirst);
	});
});

/* ------------------------------------------------------------------ */
/* Fail-closed blocking with preserved evidence                         */
/* ------------------------------------------------------------------ */

interface BlockCase {
	name: string;
	events: number;
	code: RecoveryBlockCode;
	seq: number | null;
	tamper: (world: World) => void;
	options?: Partial<RecoveryOptions>;
}

const BLOCK_CASES: BlockCase[] = [
	{
		name: "an existing mirror line that diverges from the committed row",
		events: 3,
		code: "MIRROR_DIVERGENT",
		seq: 2,
		tamper: (world) => {
			const lines = fullMirror(world).split("\n");
			lines[1] = (lines[1] ?? "").replace('"ALLOW"', '"DENY"');
			writeMirror(world, lines.join("\n"));
		},
	},
	{
		name: "a mirror that is ahead of the database",
		events: 2,
		code: "MIRROR_AHEAD",
		seq: null,
		tamper: (world) => {
			const phantom: LedgerEntry = {
				event: eventFor(3),
				publicDigest: hex(30),
				privateHmac: hex(31),
			};
			writeMirror(world, fullMirror(world) + mirrorLine(phantom));
		},
	},
	{
		name: "an invalid private HMAC",
		events: 3,
		code: "LEDGER_CHAIN_INVALID",
		seq: 2,
		tamper: (world) => {
			writeMirror(world, fullMirror(world));
			world.dbOld
				.prepare("UPDATE security_events SET private_hmac = ? WHERE seq = 2")
				.run(hex(99));
		},
	},
	{
		name: "an invalid public digest",
		events: 3,
		code: "LEDGER_CHAIN_INVALID",
		seq: 3,
		tamper: (world) => {
			writeMirror(world, fullMirror(world));
			world.dbOld
				.prepare("UPDATE security_events SET public_digest = ? WHERE seq = 3")
				.run(hex(98));
		},
	},
	{
		name: "a non-contiguous database sequence",
		events: 3,
		code: "LEDGER_SEQ_GAP",
		seq: 2,
		tamper: (world) => {
			writeMirror(world, fullMirror(world));
			world.dbOld.exec("DELETE FROM security_events WHERE seq = 2");
		},
	},
	{
		name: "an audit head whose digest differs from the final event",
		events: 3,
		code: "LEDGER_HEAD_MISMATCH",
		seq: null,
		tamper: (world) => {
			writeMirror(world, fullMirror(world));
			world.dbOld
				.prepare("UPDATE audit_heads SET public_digest = ?")
				.run(hex(97));
		},
	},
	{
		name: "an audit head whose last_seq differs from the final event",
		events: 3,
		code: "LEDGER_HEAD_MISMATCH",
		seq: null,
		tamper: (world) => {
			writeMirror(world, fullMirror(world));
			world.dbOld.exec("UPDATE audit_heads SET last_seq = 4");
		},
	},
	{
		name: "a missing audit head",
		events: 0,
		code: "LEDGER_HEAD_MISSING",
		seq: null,
		tamper: (world) => {
			world.dbOld.exec("DELETE FROM audit_heads");
		},
	},
	{
		name: "an unverifiable mirror that is not a ledger prefix",
		events: 2,
		code: "MIRROR_DIVERGENT",
		seq: 1,
		tamper: (world) => {
			writeMirror(world, "garbage-that-is-not-a-ledger-line\n");
		},
	},
	{
		name: "a mirror above the fail-closed storage bound",
		events: 2,
		code: "STORAGE_BOUND_EXCEEDED",
		seq: null,
		tamper: (world) => {
			writeMirror(world, fullMirror(world));
		},
		options: { maxStorageBytes: 64 },
	},
];

describe("02-03 blocking recovery preserves evidence", () => {
	it.each(BLOCK_CASES)(
		"blocks contexts and export/dispatch on $name",
		async (scenario) => {
			const world = await createWorld(scenario.events);
			scenario.tamper(world);
			const mirrorBefore = readMirror(world);
			const ledgerBefore = ledgerSnapshot(world.dbOld);
			expireWriter(world);

			const report = await recover(world, scenario.options);

			expect(report.status).toBe("BLOCKED_RECOVERY");
			expect(report.dispatchReady).toBe(false);
			expect(report.exportReady).toBe(false);
			expect(report.block?.code).toBe(scenario.code);
			expect(report.block?.seq).toBe(scenario.seq);
			expect(report.blockedContextIds).toEqual(["ctx-0001"]);
			expect(report.unblockableContextIds).toEqual([]);

			const blocked = await world.repoOld.loadContext("ctx-0001");
			expect(blocked.status).toBe("BLOCKED_RECOVERY");
			expect(blocked.contextVersion).toBe(1);
			const closed = await world.repoOld.loadContext("ctx-0002");
			expect(closed.status).toBe("CLOSED");
			expect(closed.contextVersion).toBe(0);

			expect(readMirror(world)).toBe(mirrorBefore);
			expect(ledgerSnapshot(world.dbOld)).toBe(ledgerBefore);
			expect(leaseRow(world.dbOld)).toEqual({ owner: "owner-b", fence: 2 });
			for (const purpose of ["dispatch", "export"] as const) {
				const error = (() => {
					try {
						assertRecoveryReady(report, purpose);
					} catch (thrown) {
						return thrown;
					}
					return null;
				})();
				expect(error).toBeInstanceOf(RecoveryError);
				expect(error instanceof RecoveryError ? error.code : null).toBe(
					"RECOVERY_BLOCKED",
				);
			}
		},
	);

	it("never rewrites a divergent existing line even when later lines are missing", async () => {
		const world = await createWorld(3);
		const lines = fullMirror(world).split("\n");
		const tampered = `${(lines[0] ?? "").replace("evt-1", "evt-X")}\n`;
		writeMirror(world, tampered);
		expireWriter(world);

		const report = await recover(world);

		expect(report.block?.code).toBe("MIRROR_DIVERGENT");
		expect(readMirror(world)).toBe(tampered);
		expect(headRow(world.dbOld).mirrored_seq).toBe(0);
	});

	it("does not advance mirrored_seq when the mirror cannot be verified", async () => {
		const world = await createWorld(2);
		writeMirror(world, "garbage\n");
		expireWriter(world);

		await recover(world);

		expect(headRow(world.dbOld)).toEqual({ last_seq: 2, mirrored_seq: 0 });
	});
});

/* ------------------------------------------------------------------ */
/* INTENT operations are never replayed                                 */
/* ------------------------------------------------------------------ */

describe("02-03 unfinished INTENT operations", () => {
	it("marks INTENT as OUTCOME_UNKNOWN without replaying or appending anything", async () => {
		const world = await createWorld(3);
		const full = fullMirror(world);
		writeMirror(world, full);
		seedOperation(world.dbOld, "op-pending", "INTENT", null);
		seedOperation(world.dbOld, "op-done", "COMPLETED", iso(T0));
		seedOperation(world.dbOld, "op-failed", "FAILED", iso(T0));
		const eventsBefore = rowsOf(world.dbOld, "SELECT * FROM security_events");
		expireWriter(world);

		const report = await recover(world);

		expect(report.status).toBe("READY");
		expect(report.outcomeUnknownOperationIds).toEqual(["op-pending"]);
		expect(operationRow(world.dbOld, "op-pending")).toEqual({
			status: "OUTCOME_UNKNOWN",
			completed: iso(T0 + DEFAULT_LEASE_TTL_MS),
		});
		expect(operationRow(world.dbOld, "op-done")).toEqual({
			status: "COMPLETED",
			completed: iso(T0),
		});
		expect(operationRow(world.dbOld, "op-failed").status).toBe("FAILED");
		expect(rowsOf(world.dbOld, "SELECT * FROM security_events")).toEqual(
			eventsBefore,
		);
		expect(readMirror(world)).toBe(full);
	});

	it("also resolves INTENT as OUTCOME_UNKNOWN when recovery is blocked", async () => {
		const world = await createWorld(2);
		writeMirror(world, "garbage\n");
		seedOperation(world.dbOld, "op-pending", "INTENT", null);
		expireWriter(world);

		const report = await recover(world);

		expect(report.status).toBe("BLOCKED_RECOVERY");
		expect(report.outcomeUnknownOperationIds).toEqual(["op-pending"]);
		expect(operationRow(world.dbOld, "op-pending").status).toBe(
			"OUTCOME_UNKNOWN",
		);
	});

	it("reports no unknown outcomes when nothing is pending", async () => {
		const world = await createWorld(1);
		expireWriter(world);

		const report = await recover(world);

		expect(report.outcomeUnknownOperationIds).toEqual([]);
	});
});

/* ------------------------------------------------------------------ */
/* Input validation and real file IO                                    */
/* ------------------------------------------------------------------ */

describe("02-03 boundaries", () => {
	it("rejects invalid options before touching the lease", async () => {
		const world = await createWorld(1);
		expireWriter(world);

		for (const over of [{ logId: "" }, { maxStorageBytes: 0 }]) {
			const error = await rejection(recover(world, over));
			expect(error).toBeInstanceOf(RecoveryError);
			expect(error instanceof RecoveryError ? error.code : null).toBe(
				"INVALID_INPUT",
			);
		}
		expect(leaseRow(world.dbOld)).toEqual({ owner: "owner-a", fence: 1 });
	});

	it("fileMirrorIO reports an absent file as empty and appends durably", () => {
		const dir = mkdtempSync(join(tmpdir(), "aegis-02-03-io-"));
		tempDirs.push(dir);
		const io = fileMirrorIO(join(dir, "security_events.jsonl"));

		expect(io.size()).toBe(0);
		expect(io.read().length).toBe(0);

		io.append(Buffer.from("one\n", "utf8"));
		io.append(Buffer.from("two\n", "utf8"));

		expect(io.size()).toBe(8);
		expect(Buffer.from(io.read()).toString("utf8")).toBe("one\ntwo\n");
	});
});
