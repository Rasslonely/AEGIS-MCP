import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import type {
	ApprovalClaims,
	SecurityEvent,
} from "../../packages/core/src/artifacts.js";
import type {
	AgentExecutionContext,
	Clock,
	IntentCommit,
	Invocation,
	OperationCompletion,
	PreparedAuditAppend,
	StateRepository,
} from "../../packages/core/src/contracts.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	acquireLease,
	assertActiveLease,
	DEFAULT_LEASE_TTL_MS,
	LEASE_HEARTBEAT_MS,
	releaseLease,
	renewLease,
	SqliteStateRepository,
	StoreError,
	type WriteBoundary,
	type WriterLease,
} from "../../packages/host/src/store.js";

/* ------------------------------------------------------------------ */
/* Real-resource harness: temp-file migrated SQLite, two connections.  */
/* ------------------------------------------------------------------ */

const T0 = Date.parse("2026-11-24T10:00:00.000Z");
const LOG_ID = "log-main";
const ARGS = "a".repeat(64);
const CATALOG = "c".repeat(64);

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

interface Head {
	seq: number;
	publicDigest: string;
	privateHmac: string;
}

interface Fixture {
	clock: TestClock;
	path: string;
	dbA: DatabaseSync;
	dbB: DatabaseSync;
	lease: WriterLease;
	repoA: SqliteStateRepository;
	repoB: SqliteStateRepository;
}

function connect(path: string): DatabaseSync {
	const db = openDatabase(path);
	openDbs.push(db);
	return db;
}

function leaseIdentity(lease: WriterLease): () => {
	ownerId: string;
	fence: number;
} {
	return () => ({ ownerId: lease.ownerId, fence: lease.fence });
}

function makeRepo(
	db: DatabaseSync,
	clock: Clock,
	lease: WriterLease,
	afterWrite?: (boundary: WriteBoundary) => void,
): SqliteStateRepository {
	return new SqliteStateRepository(
		db,
		clock,
		leaseIdentity(lease),
		afterWrite === undefined ? {} : { afterWrite },
	);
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

function createFixture(): Fixture {
	const dir = mkdtempSync(join(tmpdir(), "aegis-02-02-"));
	tempDirs.push(dir);
	const path = join(dir, "state", "state.sqlite");
	const clock = createClock();
	const dbA = connect(path);
	migrate(dbA, clock);
	const dbB = connect(path);
	const lease = acquireLease(dbA, clock, "owner-a");
	dbA
		.prepare(
			"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
		)
		.run(LOG_ID, hex(1), hex(2));
	return {
		clock,
		path,
		dbA,
		dbB,
		lease,
		repoA: makeRepo(dbA, clock, lease),
		repoB: makeRepo(dbB, clock, lease),
	};
}

async function createSeededFixture(): Promise<Fixture> {
	const f = createFixture();
	await f.repoA.createContext(baseContext());
	return f;
}

function rowsOf(db: DatabaseSync, sql: string): unknown[] {
	return db.prepare(sql).all();
}

function snapshot(db: DatabaseSync): string {
	return JSON.stringify({
		contexts: rowsOf(db, "SELECT * FROM contexts ORDER BY context_id"),
		approvals: rowsOf(db, "SELECT * FROM approvals ORDER BY nonce"),
		operations: rowsOf(db, "SELECT * FROM operations ORDER BY operation_id"),
		heads: rowsOf(db, "SELECT * FROM audit_heads ORDER BY log_id"),
		events: rowsOf(db, "SELECT * FROM security_events ORDER BY log_id, seq"),
		lease: rowsOf(db, "SELECT * FROM writer_lease"),
	});
}

function countRows(db: DatabaseSync, table: string): number {
	const row = db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get();
	return Number(row?.n);
}

function currentHead(db: DatabaseSync): Head {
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

function eventFor(
	seq: number,
	over: Partial<SecurityEvent> = {},
): SecurityEvent {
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
		...over,
	};
}

function prepared(head: Head, event: SecurityEvent): PreparedAuditAppend {
	return {
		event,
		expectedPreviousSeq: head.seq,
		expectedPublicDigest: head.publicDigest,
		expectedPrivateHmac: head.privateHmac,
		publicDigest: hex(1000 + event.seq),
		privateHmac: hex(2000 + event.seq),
	};
}

const INVOCATION: Invocation = {
	requestId: 7,
	contextId: "ctx-0001",
	serverId: "server-a",
	method: "tools/call",
	name: "read_file",
	arguments: { path: "a.txt" },
	catalogDigest: CATALOG,
	approvalToken: null,
};

function claimsFor(over: Partial<ApprovalClaims> = {}): ApprovalClaims {
	return {
		schemaVersion: 1,
		principalId: "principal-1",
		contextId: "ctx-0001",
		agentRunId: "run-0001",
		serverId: "server-a",
		approvedAction: "tools/call",
		targetToolName: "read_file",
		canonicalArgumentsSha256: ARGS,
		catalogDigest: CATALOG,
		policyVersion: "policy-v1",
		contextVersion: 0,
		nonce: "nonce-1",
		issuedAtUtc: iso(T0 - 1000),
		expiresAtUtc: iso(T0 + 30000),
		keyId: "approval-key-1",
		...over,
	};
}

interface ApprovalRowOverrides {
	contextId?: string;
	argumentsSha256?: string;
	expiresAtUtc?: string;
	claimsJson?: string;
	usedAtUtc?: string;
}

function seedApproval(
	db: DatabaseSync,
	claims: ApprovalClaims,
	over: ApprovalRowOverrides = {},
): void {
	db.prepare(
		"INSERT INTO approvals(nonce, context_id, arguments_sha256, claims_json, expires_at_utc, used_at_utc, operation_id) VALUES(?, ?, ?, ?, ?, ?, NULL)",
	).run(
		claims.nonce,
		over.contextId ?? "ctx-0001",
		over.argumentsSha256 ?? claims.canonicalArgumentsSha256,
		over.claimsJson ?? JSON.stringify(claims),
		over.expiresAtUtc ?? claims.expiresAtUtc,
		over.usedAtUtc ?? null,
	);
}

function intentFor(f: Fixture, over: Partial<IntentCommit> = {}): IntentCommit {
	const head = currentHead(f.dbA);
	return {
		operationId: "op-1",
		invocation: INVOCATION,
		expectedContextVersion: 0,
		nextContext: baseContext({
			contextVersion: 1,
			tainted: true,
			trustState: "TAINTED_EXTERNAL",
		}),
		approvalClaims: null,
		audit: prepared(head, eventFor(head.seq + 1)),
		leaseOwnerId: f.lease.ownerId,
		leaseFence: f.lease.fence,
		nowUtc: f.clock.nowUtc(),
		...over,
	};
}

function approvedIntentFor(
	f: Fixture,
	claims: ApprovalClaims,
	over: Partial<IntentCommit> = {},
): IntentCommit {
	return intentFor(f, {
		invocation: { ...INVOCATION, approvalToken: "opaque-approval-token" },
		approvalClaims: claims,
		...over,
	});
}

function completionFor(
	f: Fixture,
	over: Partial<OperationCompletion> = {},
): OperationCompletion {
	const head = currentHead(f.dbA);
	return {
		operationId: "op-1",
		status: "COMPLETED",
		audit: prepared(
			head,
			eventFor(head.seq + 1, {
				layer: "AUDIT",
				reason: "operation completed",
			}),
		),
		completedAtUtc: f.clock.nowUtc(),
		...over,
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

async function expectCode(
	promise: Promise<unknown>,
	code: string,
): Promise<void> {
	const error = await rejection(promise);
	expect(error).toBeInstanceOf(StoreError);
	expect(error instanceof StoreError ? error.code : null).toBe(code);
}

function thrownCode(fn: () => unknown): string {
	try {
		fn();
	} catch (error) {
		return error instanceof StoreError ? error.code : `non-store:${error}`;
	}
	return "did-not-throw";
}

class InjectedFault extends Error {
	constructor(boundary: string) {
		super(`injected fault after ${boundary}`);
		this.name = "InjectedFault";
	}
}

function faultAt(target: WriteBoundary, seen: WriteBoundary[]) {
	return (boundary: WriteBoundary): void => {
		seen.push(boundary);
		if (boundary === target) throw new InjectedFault(boundary);
	};
}

/* ------------------------------------------------------------------ */
/* writer_lease fencing primitives (owned by store.ts, used by 02-03)  */
/* ------------------------------------------------------------------ */

describe("writer_lease fencing primitives", () => {
	it("uses a 10 s lease with a 2 s heartbeat", () => {
		expect(DEFAULT_LEASE_TTL_MS).toBe(10_000);
		expect(LEASE_HEARTBEAT_MS).toBe(2_000);
	});

	it("grants fence 1 on an empty table with the default TTL", () => {
		const f = createFixture();
		expect(f.lease).toEqual({
			ownerId: "owner-a",
			fence: 1,
			expiresAtUtc: iso(T0 + 10_000),
		});
		const row = f.dbA.prepare("SELECT * FROM writer_lease").get();
		expect(row?.owner_id).toBe("owner-a");
		expect(row?.fence).toBe(1);
		expect(row?.expires_at_utc).toBe(iso(T0 + 10_000));
	});

	it("rejects a second claimant while the lease is unexpired, leaving the row untouched", () => {
		const f = createFixture();
		const before = snapshot(f.dbA);
		expect(thrownCode(() => acquireLease(f.dbB, f.clock, "owner-b"))).toBe(
			"LEASE_HELD",
		);
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("rejects the current owner re-acquiring an unexpired lease; renew is the only extension path", () => {
		const f = createFixture();
		expect(thrownCode(() => acquireLease(f.dbA, f.clock, "owner-a"))).toBe(
			"LEASE_HELD",
		);
	});

	it("takes over exactly at the expiry boundary and increments the fence", () => {
		const f = createFixture();
		f.clock.advance(DEFAULT_LEASE_TTL_MS - 1);
		expect(thrownCode(() => acquireLease(f.dbB, f.clock, "owner-b"))).toBe(
			"LEASE_HELD",
		);
		f.clock.advance(1);
		const taken = acquireLease(f.dbB, f.clock, "owner-b");
		expect(taken.fence).toBe(2);
		expect(taken.ownerId).toBe("owner-b");
		expect(taken.expiresAtUtc).toBe(iso(T0 + 2 * DEFAULT_LEASE_TTL_MS));
		expect(
			f.dbA.prepare("SELECT owner_id, fence FROM writer_lease").get()?.fence,
		).toBe(2);
	});

	it("renews only a matching, unexpired lease", () => {
		const f = createFixture();
		f.clock.advance(LEASE_HEARTBEAT_MS);
		const renewed = renewLease(f.dbA, f.clock, f.lease);
		expect(renewed.fence).toBe(1);
		expect(renewed.expiresAtUtc).toBe(
			iso(T0 + LEASE_HEARTBEAT_MS + DEFAULT_LEASE_TTL_MS),
		);
		expect(
			thrownCode(() =>
				renewLease(f.dbA, f.clock, { ...f.lease, fence: f.lease.fence + 1 }),
			),
		).toBe("LEASE_INVALID");
		expect(
			thrownCode(() =>
				renewLease(f.dbA, f.clock, { ...f.lease, ownerId: "owner-x" }),
			),
		).toBe("LEASE_INVALID");
		f.clock.advance(DEFAULT_LEASE_TTL_MS);
		expect(thrownCode(() => renewLease(f.dbA, f.clock, renewed))).toBe(
			"LEASE_INVALID",
		);
	});

	it("blocks a stale holder from renewing or releasing after takeover", () => {
		const f = createFixture();
		f.clock.advance(DEFAULT_LEASE_TTL_MS);
		const taken = acquireLease(f.dbB, f.clock, "owner-b");
		expect(thrownCode(() => renewLease(f.dbA, f.clock, f.lease))).toBe(
			"LEASE_INVALID",
		);
		expect(releaseLease(f.dbA, f.lease)).toBe(false);
		const row = f.dbA.prepare("SELECT owner_id, fence FROM writer_lease").get();
		expect(row?.owner_id).toBe("owner-b");
		expect(row?.fence).toBe(taken.fence);
	});

	it("release expires the lease without resetting the fence counter", () => {
		const f = createFixture();
		expect(releaseLease(f.dbA, { ...f.lease, fence: 99 })).toBe(false);
		expect(releaseLease(f.dbA, f.lease)).toBe(true);
		const taken = acquireLease(f.dbB, f.clock, "owner-b");
		expect(taken.fence).toBe(2);
		expect(
			thrownCode(() =>
				assertActiveLease(
					f.dbA,
					f.lease.ownerId,
					f.lease.fence,
					f.clock.nowUtc(),
				),
			),
		).toBe("LEASE_INVALID");
	});

	it("assertActiveLease rejects missing, foreign, stale-fence and expired leases", () => {
		const f = createFixture();
		const now = f.clock.nowUtc();
		expect(() =>
			assertActiveLease(f.dbA, f.lease.ownerId, f.lease.fence, now),
		).not.toThrow();
		expect(thrownCode(() => assertActiveLease(f.dbA, "owner-x", 1, now))).toBe(
			"LEASE_INVALID",
		);
		expect(
			thrownCode(() => assertActiveLease(f.dbA, f.lease.ownerId, 2, now)),
		).toBe("LEASE_INVALID");
		expect(
			thrownCode(() =>
				assertActiveLease(
					f.dbA,
					f.lease.ownerId,
					f.lease.fence,
					f.lease.expiresAtUtc,
				),
			),
		).toBe("LEASE_INVALID");
		f.dbA.exec("DELETE FROM writer_lease");
		expect(
			thrownCode(() =>
				assertActiveLease(f.dbA, f.lease.ownerId, f.lease.fence, now),
			),
		).toBe("LEASE_INVALID");
	});

	it("rejects a non-canonical clock reading instead of comparing strings loosely", () => {
		const f = createFixture();
		expect(
			thrownCode(() =>
				assertActiveLease(
					f.dbA,
					f.lease.ownerId,
					f.lease.fence,
					"2026-11-24T10:00:00Z",
				),
			),
		).toBe("INVALID_INPUT");
	});
});

/* ------------------------------------------------------------------ */
/* loadContext / createContext / saveContext                           */
/* ------------------------------------------------------------------ */

describe("loadContext SSOT validation", () => {
	it("round-trips a created context through the validator", async () => {
		const f = await createSeededFixture();
		const richer = baseContext({
			contextId: "ctx-0002",
			agentRunId: "run-0002",
			activeHandles: {
				"/result/id": {
					serverId: "server-a",
					valueSha256: hex(5),
					expiresAtUtc: iso(T0 + 60_000),
				},
			},
			provenanceChain: [
				{
					sourceServerId: "server-a",
					mcpMethod: "tools/call",
					mcpName: null,
					traceparent: null,
					payloadSha256: hex(6),
					observedAtUtc: iso(T0),
				},
			],
		});
		await f.repoA.createContext(richer);
		await expect(f.repoB.loadContext("ctx-0002")).resolves.toEqual(richer);
		await expect(f.repoB.loadContext("ctx-0001")).resolves.toEqual(
			baseContext(),
		);
	});

	it("rejects an unknown context id", async () => {
		const f = await createSeededFixture();
		await expectCode(f.repoA.loadContext("ctx-missing"), "CONTEXT_NOT_FOUND");
	});

	const syntacticallyValidButInvalid: [string, unknown][] = [
		["an empty object", {}],
		["an array", []],
		["a bare string", "state"],
		["an unknown trustState", { ...baseContext(), trustState: "ROOT" }],
		["a negative contextVersion", { ...baseContext(), contextVersion: -1 }],
		["a fractional contextVersion", { ...baseContext(), contextVersion: 0.5 }],
		["a non-boolean tainted flag", { ...baseContext(), tainted: "no" }],
		["an extra authority-bearing field", { ...baseContext(), isAdmin: true }],
		["a missing field", { ...baseContext(), policyVersion: undefined }],
		[
			"an over-long principalId",
			{ ...baseContext(), principalId: "p".repeat(257) },
		],
		[
			"a CLEAN trustState on a tainted context",
			{ ...baseContext(), tainted: true, trustState: "CLEAN" },
		],
		[
			"a TAINTED_EXTERNAL trustState without the taint flag",
			{ ...baseContext(), tainted: false, trustState: "TAINTED_EXTERNAL" },
		],
		[
			"a malformed handle digest",
			{
				...baseContext(),
				activeHandles: {
					"/x": { serverId: "s", valueSha256: "zz", expiresAtUtc: iso(T0) },
				},
			},
		],
		[
			"a malformed provenance record",
			{
				...baseContext(),
				provenanceChain: [
					{
						sourceServerId: "s",
						mcpMethod: "tools/call",
						mcpName: null,
						traceparent: null,
						payloadSha256: "short",
						observedAtUtc: iso(T0),
					},
				],
			},
		],
		[
			"more than 128 provenance records",
			{
				...baseContext(),
				provenanceChain: Array.from({ length: 129 }, () => ({
					sourceServerId: "s",
					mcpMethod: "tools/call",
					mcpName: null,
					traceparent: null,
					payloadSha256: hex(1),
					observedAtUtc: iso(T0),
				})),
			},
		],
		["a non-string capability", { ...baseContext(), grantedCapabilities: [1] }],
	];

	it.each(syntacticallyValidButInvalid)(
		"rejects stored state_json that is valid JSON but violates the SSOT: %s",
		async (_name, state) => {
			const f = await createSeededFixture();
			f.dbA
				.prepare("UPDATE contexts SET state_json = ? WHERE context_id = ?")
				.run(JSON.stringify(state), "ctx-0001");
			await expectCode(f.repoB.loadContext("ctx-0001"), "CONTEXT_INVALID");
		},
	);

	it("rejects state_json that disagrees with the indexed row columns", async () => {
		const f = await createSeededFixture();
		f.dbA
			.prepare("UPDATE contexts SET context_version = 5 WHERE context_id = ?")
			.run("ctx-0001");
		await expectCode(f.repoB.loadContext("ctx-0001"), "CONTEXT_INVALID");
		f.dbA
			.prepare(
				"UPDATE contexts SET context_version = 0, tainted = 1 WHERE context_id = ?",
			)
			.run("ctx-0001");
		await expectCode(f.repoB.loadContext("ctx-0001"), "CONTEXT_INVALID");
	});

	it("refuses to create an invalid context or a duplicate context", async () => {
		const f = await createSeededFixture();
		const before = snapshot(f.dbA);
		await expectCode(
			f.repoA.createContext(
				baseContext({
					contextId: "ctx-0003",
					agentRunId: "run-0003",
					trustState: "ROOT" as never,
				}),
			),
			"CONTEXT_INVALID",
		);
		await expectCode(f.repoA.createContext(baseContext()), "CONTEXT_CONFLICT");
		expect(snapshot(f.dbA)).toBe(before);
	});
});

describe("saveContext compare-and-swap", () => {
	it("accepts the matching expected version and bumps the version by exactly one", async () => {
		const f = await createSeededFixture();
		const next = baseContext({
			contextVersion: 1,
			tainted: true,
			trustState: "TAINTED_EXTERNAL",
			privateDataSeen: true,
		});
		await f.repoA.saveContext(next, 0);
		await expect(f.repoB.loadContext("ctx-0001")).resolves.toEqual(next);
		const row = f.dbA
			.prepare("SELECT context_version, tainted, updated_at_utc FROM contexts")
			.get();
		expect(row?.context_version).toBe(1);
		expect(row?.tainted).toBe(1);
		expect(row?.updated_at_utc).toBe(f.clock.nowUtc());
	});

	it("rejects a stale expected version without overwriting", async () => {
		const f = await createSeededFixture();
		await f.repoA.saveContext(baseContext({ contextVersion: 1 }), 0);
		const before = snapshot(f.dbA);
		await expectCode(
			f.repoA.saveContext(
				baseContext({
					contextVersion: 1,
					grantedCapabilities: ["tools:admin"],
				}),
				0,
			),
			"CONTEXT_CONFLICT",
		);
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("resolves a two-connection conflict with exactly one winner", async () => {
		const f = await createSeededFixture();
		const loadedByA = await f.repoA.loadContext("ctx-0001");
		const loadedByB = await f.repoB.loadContext("ctx-0001");
		const winner = {
			...loadedByA,
			contextVersion: 1,
			grantedCapabilities: ["a"],
		};
		const loser = {
			...loadedByB,
			contextVersion: 1,
			grantedCapabilities: ["b"],
		};
		await f.repoA.saveContext(winner, 0);
		await expectCode(f.repoB.saveContext(loser, 0), "CONTEXT_CONFLICT");
		await expect(f.repoB.loadContext("ctx-0001")).resolves.toEqual(winner);
	});

	it("enforces the context mutation contract: version +1, immutable identity, monotonic taint", async () => {
		const f = await createSeededFixture();
		await f.repoA.saveContext(
			baseContext({
				contextVersion: 1,
				tainted: true,
				trustState: "TAINTED_EXTERNAL",
				privateDataSeen: true,
			}),
			0,
		);
		const before = snapshot(f.dbA);
		const tainted = {
			tainted: true,
			trustState: "TAINTED_EXTERNAL",
			privateDataSeen: true,
		} as const;
		const attempts: [string, AgentExecutionContext, number, string][] = [
			[
				"version skip",
				baseContext({ ...tainted, contextVersion: 5 }),
				1,
				"INVALID_INPUT",
			],
			[
				"no version bump",
				baseContext({ ...tainted, contextVersion: 1 }),
				1,
				"INVALID_INPUT",
			],
			[
				"taint reset",
				baseContext({ contextVersion: 2, privateDataSeen: true }),
				1,
				"CONTEXT_TRANSITION",
			],
			[
				"private-data reset",
				baseContext({
					contextVersion: 2,
					tainted: true,
					trustState: "TAINTED_EXTERNAL",
				}),
				1,
				"CONTEXT_TRANSITION",
			],
			[
				"principal swap",
				baseContext({ ...tainted, contextVersion: 2, principalId: "attacker" }),
				1,
				"CONTEXT_TRANSITION",
			],
			[
				"run id swap",
				baseContext({ ...tainted, contextVersion: 2, agentRunId: "run-other" }),
				1,
				"CONTEXT_TRANSITION",
			],
			[
				"unknown context",
				baseContext({ ...tainted, contextId: "ctx-none", contextVersion: 2 }),
				1,
				"CONTEXT_NOT_FOUND",
			],
			[
				"invalid shape",
				baseContext({ ...tainted, contextVersion: 2, status: "ROOT" as never }),
				1,
				"CONTEXT_INVALID",
			],
		];
		for (const [, context, expected, code] of attempts) {
			await expectCode(f.repoA.saveContext(context, expected), code);
			expect(snapshot(f.dbA)).toBe(before);
		}
	});

	it("rejects every mutation when the lease is stale, foreign or expired", async () => {
		const f = await createSeededFixture();
		const before = snapshot(f.dbA);
		const next = baseContext({ contextVersion: 1 });

		const foreign = makeRepo(f.dbA, f.clock, {
			...f.lease,
			ownerId: "owner-b",
		});
		await expectCode(foreign.saveContext(next, 0), "LEASE_INVALID");

		const stale = makeRepo(f.dbA, f.clock, { ...f.lease, fence: 7 });
		await expectCode(stale.saveContext(next, 0), "LEASE_INVALID");

		f.clock.advance(DEFAULT_LEASE_TTL_MS);
		await expectCode(f.repoA.saveContext(next, 0), "LEASE_INVALID");
		expect(snapshot(f.dbA)).toBe(before);
	});
});

/* ------------------------------------------------------------------ */
/* consumeApproval                                                     */
/* ------------------------------------------------------------------ */

describe("consumeApproval", () => {
	it("consumes an unused nonce exactly once", async () => {
		const f = await createSeededFixture();
		seedApproval(f.dbA, claimsFor());
		await expect(
			f.repoA.consumeApproval("nonce-1", "ctx-0001", ARGS, f.clock.nowUtc()),
		).resolves.toBe(true);
		const row = f.dbA.prepare("SELECT used_at_utc FROM approvals").get();
		expect(row?.used_at_utc).toBe(f.clock.nowUtc());
		await expect(
			f.repoB.consumeApproval("nonce-1", "ctx-0001", ARGS, f.clock.nowUtc()),
		).resolves.toBe(false);
	});

	it("returns false for unknown, mismatched and expired approvals without writing", async () => {
		const f = await createSeededFixture();
		seedApproval(f.dbA, claimsFor());
		const before = snapshot(f.dbA);
		const now = f.clock.nowUtc();
		await expect(
			f.repoA.consumeApproval("nonce-zzz", "ctx-0001", ARGS, now),
		).resolves.toBe(false);
		await expect(
			f.repoA.consumeApproval("nonce-1", "ctx-other", ARGS, now),
		).resolves.toBe(false);
		await expect(
			f.repoA.consumeApproval("nonce-1", "ctx-0001", hex(9), now),
		).resolves.toBe(false);
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("treats the expiry instant itself as expired", async () => {
		const f = await createSeededFixture();
		seedApproval(f.dbA, claimsFor());
		while (f.clock.monotonicMs() < T0 + 30_000) {
			f.clock.advance(LEASE_HEARTBEAT_MS);
			renewLease(f.dbA, f.clock, f.lease);
		}
		const nowAtExpiry = f.clock.nowUtc();
		expect(nowAtExpiry).toBe(iso(T0 + 30_000));
		await expect(
			f.repoA.consumeApproval("nonce-1", "ctx-0001", ARGS, iso(T0 + 29_999)),
		).resolves.toBe(true);
		seedApproval(f.dbA, claimsFor({ nonce: "nonce-2" }));
		await expect(
			f.repoA.consumeApproval("nonce-2", "ctx-0001", ARGS, nowAtExpiry),
		).resolves.toBe(false);
	});

	it("is gated by the writer lease", async () => {
		const f = await createSeededFixture();
		seedApproval(f.dbA, claimsFor());
		const before = snapshot(f.dbA);
		const stale = makeRepo(f.dbA, f.clock, { ...f.lease, fence: 3 });
		await expectCode(
			stale.consumeApproval("nonce-1", "ctx-0001", ARGS, f.clock.nowUtc()),
			"LEASE_INVALID",
		);
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("rejects malformed arguments instead of treating them as a miss", async () => {
		const f = await createSeededFixture();
		await expectCode(
			f.repoA.consumeApproval(
				"nonce-1",
				"ctx-0001",
				"not-a-digest",
				f.clock.nowUtc(),
			),
			"INVALID_INPUT",
		);
		await expectCode(
			f.repoA.consumeApproval("nonce-1", "ctx-0001", ARGS, "yesterday"),
			"INVALID_INPUT",
		);
	});
});

/* ------------------------------------------------------------------ */
/* commitIntent                                                        */
/* ------------------------------------------------------------------ */

const INTENT_BOUNDARIES: WriteBoundary[] = [
	"CONTEXT_UPDATE",
	"APPROVAL_CONSUME",
	"OPERATION_INSERT",
	"AUDIT_HEAD_ADVANCE",
	"EVENT_INSERT",
];

describe("commitIntent atomic transaction", () => {
	it("commits context, nonce, operation INTENT, head and event together", async () => {
		const f = await createSeededFixture();
		const claims = claimsFor();
		seedApproval(f.dbA, claims);
		const input = approvedIntentFor(f, claims);
		await f.repoA.commitIntent(input);

		await expect(f.repoB.loadContext("ctx-0001")).resolves.toEqual(
			input.nextContext,
		);
		const approval = f.dbB.prepare("SELECT * FROM approvals").get();
		expect(approval?.used_at_utc).toBe(input.nowUtc);
		expect(approval?.operation_id).toBe("op-1");

		const operation = f.dbB.prepare("SELECT * FROM operations").get();
		expect(operation?.operation_id).toBe("op-1");
		expect(operation?.context_id).toBe("ctx-0001");
		expect(operation?.server_id).toBe("server-a");
		expect(operation?.request_id_json).toBe("7");
		expect(operation?.arguments_sha256).toBe(ARGS);
		expect(operation?.status).toBe("INTENT");
		expect(operation?.created_at_utc).toBe(input.nowUtc);
		expect(operation?.completed_at_utc).toBeNull();

		expect(currentHead(f.dbB)).toEqual({
			seq: 1,
			publicDigest: input.audit.publicDigest,
			privateHmac: input.audit.privateHmac,
		});
		const event = f.dbB.prepare("SELECT * FROM security_events").get();
		expect(event?.seq).toBe(1);
		expect(event?.event_id).toBe("evt-1");
		expect(event?.context_id).toBe("ctx-0001");
		expect(JSON.parse(String(event?.event_json))).toEqual(input.audit.event);
		expect(event?.public_digest).toBe(input.audit.publicDigest);
		expect(event?.private_hmac).toBe(input.audit.privateHmac);
	});

	it("commits without an approval and leaves the approvals table untouched", async () => {
		const f = await createSeededFixture();
		seedApproval(f.dbA, claimsFor({ nonce: "nonce-unrelated" }));
		const approvalsBefore = JSON.stringify(
			rowsOf(f.dbA, "SELECT * FROM approvals"),
		);
		await f.repoA.commitIntent(intentFor(f));
		expect(JSON.stringify(rowsOf(f.dbA, "SELECT * FROM approvals"))).toBe(
			approvalsBefore,
		);
		expect(countRows(f.dbA, "operations")).toBe(1);
	});

	it("runs every write inside one transaction invisible to other connections until COMMIT", async () => {
		const f = await createSeededFixture();
		const claims = claimsFor();
		seedApproval(f.dbA, claims);
		const before = snapshot(f.dbB);
		const inTransaction: boolean[] = [];
		const seenFromOtherConnection: string[] = [];
		const seen: WriteBoundary[] = [];
		const repo = makeRepo(f.dbA, f.clock, f.lease, (boundary) => {
			seen.push(boundary);
			inTransaction.push(f.dbA.isTransaction);
			seenFromOtherConnection.push(snapshot(f.dbB));
		});
		await repo.commitIntent(approvedIntentFor(f, claims));
		expect(seen).toEqual(INTENT_BOUNDARIES);
		expect(inTransaction).toEqual(INTENT_BOUNDARIES.map(() => true));
		for (const observed of seenFromOtherConnection)
			expect(observed).toBe(before);
		expect(f.dbA.isTransaction).toBe(false);
		expect(snapshot(f.dbB)).not.toBe(before);
	});

	it.each(INTENT_BOUNDARIES)(
		"rolls back every write when a failure follows %s",
		async (boundary) => {
			const f = await createSeededFixture();
			const claims = claimsFor();
			seedApproval(f.dbA, claims);
			const before = snapshot(f.dbA);
			const seen: WriteBoundary[] = [];
			const repo = makeRepo(f.dbA, f.clock, f.lease, faultAt(boundary, seen));
			const error = await rejection(
				repo.commitIntent(approvedIntentFor(f, claims)),
			);
			expect(error).toBeInstanceOf(InjectedFault);
			expect(seen).toEqual(
				INTENT_BOUNDARIES.slice(0, INTENT_BOUNDARIES.indexOf(boundary) + 1),
			);
			expect(f.dbA.isTransaction).toBe(false);
			expect(snapshot(f.dbA)).toBe(before);
			expect(snapshot(f.dbB)).toBe(before);

			await f.repoA.commitIntent(approvedIntentFor(f, claims));
			expect(countRows(f.dbA, "operations")).toBe(1);
		},
	);

	it("rolls back everything when SQLite itself rejects the final insert", async () => {
		const f = await createSeededFixture();
		const claims = claimsFor();
		seedApproval(f.dbA, claims);
		f.dbA.exec(
			"CREATE TRIGGER probe_reject_event BEFORE INSERT ON security_events BEGIN SELECT RAISE(ABORT, 'constraint probe'); END",
		);
		const before = snapshot(f.dbA);
		await expect(
			f.repoA.commitIntent(approvedIntentFor(f, claims)),
		).rejects.toThrow(/constraint probe/);
		expect(f.dbA.isTransaction).toBe(false);
		expect(snapshot(f.dbA)).toBe(before);
		f.dbA.exec("DROP TRIGGER probe_reject_event");
		await f.repoA.commitIntent(approvedIntentFor(f, claims));
		expect(countRows(f.dbA, "security_events")).toBe(1);
	});

	it("rejects stale context versions without partial writes", async () => {
		const f = await createSeededFixture();
		await f.repoA.saveContext(baseContext({ contextVersion: 1 }), 0);
		const before = snapshot(f.dbA);
		await expectCode(f.repoA.commitIntent(intentFor(f)), "CONTEXT_CONFLICT");
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("rejects a nextContext that does not satisfy the mutation contract", async () => {
		const f = await createSeededFixture();
		const before = snapshot(f.dbA);
		const invalid: [string, Partial<IntentCommit>][] = [
			["version skip", { nextContext: baseContext({ contextVersion: 4 }) }],
			[
				"other context",
				{
					nextContext: baseContext({
						contextId: "ctx-0002",
						contextVersion: 1,
					}),
				},
			],
		];
		for (const [, over] of invalid) {
			await expectCode(
				f.repoA.commitIntent(intentFor(f, over)),
				"INVALID_INPUT",
			);
		}
		await expectCode(
			f.repoA.commitIntent(
				intentFor(f, {
					nextContext: baseContext({
						contextVersion: 1,
						status: "ROOT" as never,
					}),
				}),
			),
			"CONTEXT_INVALID",
		);
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("refuses to clear taint or swap identity through commitIntent", async () => {
		const f = await createSeededFixture();
		await f.repoA.saveContext(
			baseContext({
				contextVersion: 1,
				tainted: true,
				trustState: "TAINTED_EXTERNAL",
			}),
			0,
		);
		const before = snapshot(f.dbA);
		await expectCode(
			f.repoA.commitIntent(
				intentFor(f, {
					expectedContextVersion: 1,
					nextContext: baseContext({ contextVersion: 2 }),
				}),
			),
			"CONTEXT_TRANSITION",
		);
		await expectCode(
			f.repoA.commitIntent(
				intentFor(f, {
					expectedContextVersion: 1,
					nextContext: baseContext({
						contextVersion: 2,
						tainted: true,
						trustState: "TAINTED_EXTERNAL",
						principalId: "attacker",
					}),
				}),
			),
			"CONTEXT_TRANSITION",
		);
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("rejects an invocation aimed at another context", async () => {
		const f = await createSeededFixture();
		const before = snapshot(f.dbA);
		await expectCode(
			f.repoA.commitIntent(
				intentFor(f, { invocation: { ...INVOCATION, contextId: "ctx-0002" } }),
			),
			"INVALID_INPUT",
		);
		expect(snapshot(f.dbA)).toBe(before);
	});

	describe("lease and fence checks", () => {
		it("rejects an input lease that differs from the injected provider", async () => {
			const f = await createSeededFixture();
			const before = snapshot(f.dbA);
			await expectCode(
				f.repoA.commitIntent(intentFor(f, { leaseOwnerId: "owner-x" })),
				"LEASE_INVALID",
			);
			await expectCode(
				f.repoA.commitIntent(intentFor(f, { leaseFence: f.lease.fence + 1 })),
				"LEASE_INVALID",
			);
			expect(snapshot(f.dbA)).toBe(before);
		});

		it("rejects a stale fence after another owner takes over", async () => {
			const f = await createSeededFixture();
			f.clock.advance(DEFAULT_LEASE_TTL_MS);
			acquireLease(f.dbB, f.clock, "owner-b");
			const before = snapshot(f.dbA);
			await expectCode(
				f.repoA.commitIntent(intentFor(f, { nowUtc: f.clock.nowUtc() })),
				"LEASE_INVALID",
			);
			expect(snapshot(f.dbA)).toBe(before);
		});

		it("rejects an expired lease, even if the caller supplies an earlier nowUtc", async () => {
			const f = await createSeededFixture();
			const input = intentFor(f);
			f.clock.advance(DEFAULT_LEASE_TTL_MS);
			const before = snapshot(f.dbA);
			await expectCode(f.repoA.commitIntent(input), "LEASE_INVALID");
			await expectCode(
				f.repoA.commitIntent({ ...input, nowUtc: f.clock.nowUtc() }),
				"LEASE_INVALID",
			);
			expect(snapshot(f.dbA)).toBe(before);
		});

		it("rejects a malformed nowUtc", async () => {
			const f = await createSeededFixture();
			await expectCode(
				f.repoA.commitIntent(intentFor(f, { nowUtc: "2026-11-24" })),
				"INVALID_INPUT",
			);
		});
	});

	describe("approval claims binding and nonce consumption", () => {
		const mismatches: [string, Partial<ApprovalClaims>][] = [
			["contextId", { contextId: "ctx-other" }],
			["serverId", { serverId: "server-z" }],
			["targetToolName", { targetToolName: "write_file" }],
			["canonicalArgumentsSha256", { canonicalArgumentsSha256: hex(99) }],
			["catalogDigest", { catalogDigest: hex(98) }],
			["contextVersion", { contextVersion: 3 }],
			["principalId", { principalId: "principal-x" }],
			["agentRunId", { agentRunId: "run-x" }],
			["policyVersion", { policyVersion: "policy-v2" }],
			[
				"expiresAtUtc (already expired)",
				{ issuedAtUtc: iso(T0 - 60_000), expiresAtUtc: iso(T0 - 30_000) },
			],
			[
				"expiresAtUtc (exactly now)",
				{ issuedAtUtc: iso(T0 - 1000), expiresAtUtc: iso(T0) },
			],
		];

		it.each(mismatches)(
			"rejects claims whose %s does not bind to the invocation",
			async (_field, override) => {
				const f = await createSeededFixture();
				const claims = claimsFor(override);
				seedApproval(f.dbA, claims);
				const before = snapshot(f.dbA);
				await expectCode(
					f.repoA.commitIntent(approvedIntentFor(f, claims)),
					"APPROVAL_REJECTED",
				);
				expect(snapshot(f.dbA)).toBe(before);
			},
		);

		it("rejects claims that fail the SSOT approval validator", async () => {
			const f = await createSeededFixture();
			const tooLong = claimsFor({ expiresAtUtc: iso(T0 + 120_000) });
			seedApproval(f.dbA, tooLong);
			const before = snapshot(f.dbA);
			await expectCode(
				f.repoA.commitIntent(approvedIntentFor(f, tooLong)),
				"APPROVAL_REJECTED",
			);
			const extra = {
				...claimsFor(),
				role: "admin",
			} as unknown as ApprovalClaims;
			await expectCode(
				f.repoA.commitIntent(approvedIntentFor(f, extra)),
				"APPROVAL_REJECTED",
			);
			expect(snapshot(f.dbA)).toBe(before);
		});

		it("rejects a nonce that was never persisted", async () => {
			const f = await createSeededFixture();
			const before = snapshot(f.dbA);
			await expectCode(
				f.repoA.commitIntent(approvedIntentFor(f, claimsFor())),
				"APPROVAL_REJECTED",
			);
			expect(snapshot(f.dbA)).toBe(before);
		});

		const persistedDivergence: [string, ApprovalRowOverrides][] = [
			["arguments_sha256", { argumentsSha256: hex(77) }],
			["expires_at_utc", { expiresAtUtc: iso(T0 + 20_000) }],
			[
				"claims_json",
				{ claimsJson: JSON.stringify(claimsFor({ keyId: "approval-key-2" })) },
			],
			["context_id", { contextId: "ctx-0002" }],
			["used_at_utc (replay)", { usedAtUtc: iso(T0 - 5000) }],
		];

		it.each(persistedDivergence)(
			"rejects when the persisted approval row diverges in %s",
			async (_column, over) => {
				const f = await createSeededFixture();
				await f.repoA.createContext(
					baseContext({ contextId: "ctx-0002", agentRunId: "run-0002" }),
				);
				const claims = claimsFor();
				seedApproval(f.dbA, claims, over);
				const before = snapshot(f.dbA);
				await expectCode(
					f.repoA.commitIntent(approvedIntentFor(f, claims)),
					"APPROVAL_REJECTED",
				);
				expect(snapshot(f.dbA)).toBe(before);
			},
		);

		it("rejects a replayed nonce on a later intent without partial writes", async () => {
			const f = await createSeededFixture();
			const claims = claimsFor();
			seedApproval(f.dbA, claims);
			await f.repoA.commitIntent(approvedIntentFor(f, claims));
			const before = snapshot(f.dbA);
			const replayClaims = claimsFor({ contextVersion: 1 });
			const replay = approvedIntentFor(f, replayClaims, {
				operationId: "op-2",
				expectedContextVersion: 1,
				nextContext: baseContext({
					contextVersion: 2,
					tainted: true,
					trustState: "TAINTED_EXTERNAL",
				}),
				audit: prepared(
					currentHead(f.dbA),
					eventFor(2, { operationId: "op-2" }),
				),
			});
			await expectCode(f.repoA.commitIntent(replay), "APPROVAL_REJECTED");
			expect(snapshot(f.dbA)).toBe(before);
		});
	});

	describe("operation uniqueness", () => {
		it("rejects a duplicate operationId without partial writes", async () => {
			const f = await createSeededFixture();
			await f.repoA.commitIntent(intentFor(f));
			const before = snapshot(f.dbA);
			const duplicate = intentFor(f, {
				expectedContextVersion: 1,
				nextContext: baseContext({
					contextVersion: 2,
					tainted: true,
					trustState: "TAINTED_EXTERNAL",
				}),
			});
			await expectCode(f.repoA.commitIntent(duplicate), "OPERATION_CONFLICT");
			expect(snapshot(f.dbA)).toBe(before);
		});

		it("rejects the same operationId raised from a different context", async () => {
			const f = await createSeededFixture();
			await f.repoA.createContext(
				baseContext({ contextId: "ctx-0002", agentRunId: "run-0002" }),
			);
			await f.repoA.commitIntent(intentFor(f));
			const before = snapshot(f.dbA);
			const other = intentFor(f, {
				invocation: { ...INVOCATION, contextId: "ctx-0002" },
				nextContext: baseContext({
					contextId: "ctx-0002",
					agentRunId: "run-0002",
					contextVersion: 1,
				}),
				audit: prepared(
					currentHead(f.dbA),
					eventFor(2, { contextId: "ctx-0002", agentRunId: "run-0002" }),
				),
			});
			await expectCode(f.repoA.commitIntent(other), "OPERATION_CONFLICT");
			expect(snapshot(f.dbA)).toBe(before);
		});
	});

	describe("prepared audit append", () => {
		it("rejects a stale expected seq, public digest or private HMAC", async () => {
			const f = await createSeededFixture();
			const head = currentHead(f.dbA);
			const event = eventFor(1);
			const staleAudits: [string, PreparedAuditAppend][] = [
				[
					"seq",
					{
						...prepared(head, eventFor(6)),
						expectedPreviousSeq: 5,
					},
				],
				[
					"public digest",
					{ ...prepared(head, event), expectedPublicDigest: hex(55) },
				],
				[
					"private HMAC",
					{ ...prepared(head, event), expectedPrivateHmac: hex(56) },
				],
			];
			const before = snapshot(f.dbA);
			for (const [, audit] of staleAudits) {
				await expectCode(
					f.repoA.commitIntent(intentFor(f, { audit })),
					"AUDIT_CONFLICT",
				);
				expect(snapshot(f.dbA)).toBe(before);
			}
		});

		it("rejects a head that advanced after the audit was prepared", async () => {
			const f = await createSeededFixture();
			const input = intentFor(f);
			f.dbA
				.prepare(
					"UPDATE audit_heads SET last_seq = 1, public_digest = ?, private_hmac = ? WHERE log_id = ?",
				)
				.run(hex(41), hex(42), LOG_ID);
			const before = snapshot(f.dbA);
			await expectCode(f.repoA.commitIntent(input), "AUDIT_CONFLICT");
			expect(snapshot(f.dbA)).toBe(before);
		});

		it("rejects an unknown audit log", async () => {
			const f = await createSeededFixture();
			const head = currentHead(f.dbA);
			const before = snapshot(f.dbA);
			await expectCode(
				f.repoA.commitIntent(
					intentFor(f, {
						audit: prepared(head, eventFor(1, { logId: "log-unknown" })),
					}),
				),
				"AUDIT_CONFLICT",
			);
			expect(snapshot(f.dbA)).toBe(before);
		});

		const malformed: [string, (head: Head) => PreparedAuditAppend][] = [
			[
				"event.seq not previous+1",
				(head) => prepared(head, eventFor(head.seq + 2)),
			],
			[
				"invalid SecurityEvent",
				(head) =>
					prepared(head, {
						...eventFor(head.seq + 1),
						decision: "MAYBE" as never,
					}),
			],
			[
				"synthetic event flagged as real interception",
				(head) =>
					prepared(
						head,
						eventFor(head.seq + 1, {
							execution_mode: "SYNTHETIC_REPRODUCTION",
							is_real_interception: true,
						}),
					),
			],
			[
				"digest of the wrong length",
				(head) => ({
					...prepared(head, eventFor(head.seq + 1)),
					publicDigest: "ab",
				}),
			],
			[
				"private HMAC with upper-case hex",
				(head) => ({
					...prepared(head, eventFor(head.seq + 1)),
					privateHmac: "A".repeat(64),
				}),
			],
			[
				"event bound to another context",
				(head) =>
					prepared(head, eventFor(head.seq + 1, { contextId: "ctx-0002" })),
			],
			[
				"event bound to another operation",
				(head) =>
					prepared(head, eventFor(head.seq + 1, { operationId: "op-9" })),
			],
			[
				"event bound to another server",
				(head) =>
					prepared(head, eventFor(head.seq + 1, { serverId: "server-z" })),
			],
			[
				"event without an arguments digest",
				(head) =>
					prepared(head, eventFor(head.seq + 1, { payloadSha256: null })),
			],
		];

		it.each(malformed)(
			"rejects a malformed prepared audit: %s",
			async (_name, build) => {
				const f = await createSeededFixture();
				const before = snapshot(f.dbA);
				await expectCode(
					f.repoA.commitIntent(
						intentFor(f, { audit: build(currentHead(f.dbA)) }),
					),
					"INVALID_INPUT",
				);
				expect(snapshot(f.dbA)).toBe(before);
			},
		);

		it("requires the event digest to equal the approval's canonical arguments digest", async () => {
			const f = await createSeededFixture();
			const claims = claimsFor();
			seedApproval(f.dbA, claims);
			const head = currentHead(f.dbA);
			const before = snapshot(f.dbA);
			await expectCode(
				f.repoA.commitIntent(
					approvedIntentFor(f, claims, {
						audit: prepared(head, eventFor(1, { payloadSha256: hex(77) })),
					}),
				),
				"APPROVAL_REJECTED",
			);
			expect(snapshot(f.dbA)).toBe(before);
		});
	});

	describe("two-connection races", () => {
		it("lets exactly one of two racing commits on the same nonce and operation win", async () => {
			const f = await createSeededFixture();
			const claims = claimsFor();
			seedApproval(f.dbA, claims);
			const inputA = approvedIntentFor(f, claims);
			const inputB = approvedIntentFor(f, claims);
			const results = await Promise.allSettled([
				f.repoA.commitIntent(inputA),
				f.repoB.commitIntent(inputB),
			]);
			const won = results.filter((r) => r.status === "fulfilled");
			const lost = results.filter((r) => r.status === "rejected");
			expect(won).toHaveLength(1);
			expect(lost).toHaveLength(1);
			expect(countRows(f.dbA, "operations")).toBe(1);
			expect(countRows(f.dbA, "security_events")).toBe(1);
			expect(currentHead(f.dbA).seq).toBe(1);
			const approval = f.dbA.prepare("SELECT * FROM approvals").get();
			expect(approval?.operation_id).toBe("op-1");
			const context = await f.repoA.loadContext("ctx-0001");
			expect(context.contextVersion).toBe(1);
		});

		it("lets exactly one of two racing commits on the same operation across contexts win", async () => {
			const f = await createSeededFixture();
			await f.repoA.createContext(
				baseContext({ contextId: "ctx-0002", agentRunId: "run-0002" }),
			);
			const head = currentHead(f.dbA);
			const inputA = intentFor(f);
			const inputB = intentFor(f, {
				invocation: { ...INVOCATION, contextId: "ctx-0002" },
				nextContext: baseContext({
					contextId: "ctx-0002",
					agentRunId: "run-0002",
					contextVersion: 1,
				}),
				audit: prepared(
					head,
					eventFor(1, { contextId: "ctx-0002", agentRunId: "run-0002" }),
				),
			});
			const results = await Promise.allSettled([
				f.repoA.commitIntent(inputA),
				f.repoB.commitIntent(inputB),
			]);
			expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
			expect(countRows(f.dbA, "operations")).toBe(1);
			expect(countRows(f.dbA, "security_events")).toBe(1);
			const touched = rowsOf(
				f.dbA,
				"SELECT context_id FROM contexts WHERE context_version = 1",
			);
			expect(touched).toHaveLength(1);
		});

		it("keeps a loser on a different operation from reusing the winner's consumed nonce", async () => {
			const f = await createSeededFixture();
			const claims = claimsFor();
			seedApproval(f.dbA, claims);
			await f.repoA.commitIntent(approvedIntentFor(f, claims));
			const afterWinner = snapshot(f.dbB);
			const loser = approvedIntentFor(f, claimsFor({ contextVersion: 1 }), {
				operationId: "op-2",
				expectedContextVersion: 1,
				nextContext: baseContext({
					contextVersion: 2,
					tainted: true,
					trustState: "TAINTED_EXTERNAL",
				}),
				audit: prepared(
					currentHead(f.dbB),
					eventFor(2, { operationId: "op-2" }),
				),
			});
			await expectCode(f.repoB.commitIntent(loser), "APPROVAL_REJECTED");
			expect(snapshot(f.dbB)).toBe(afterWinner);
		});

		it("fails closed with no partial writes when another connection holds the write lock", async () => {
			const f = await createSeededFixture();
			const claims = claimsFor();
			seedApproval(f.dbA, claims);
			const before = snapshot(f.dbA);
			f.dbA.exec("PRAGMA busy_timeout=0");
			f.dbB.exec("BEGIN IMMEDIATE");
			await expect(
				f.repoA.commitIntent(approvedIntentFor(f, claims)),
			).rejects.toThrow(/locked|busy/i);
			f.dbB.exec("ROLLBACK");
			expect(f.dbA.isTransaction).toBe(false);
			expect(snapshot(f.dbA)).toBe(before);
			await f.repoA.commitIntent(approvedIntentFor(f, claims));
			expect(countRows(f.dbA, "operations")).toBe(1);
		});
	});
});

/* ------------------------------------------------------------------ */
/* completeOperation                                                   */
/* ------------------------------------------------------------------ */

const COMPLETION_BOUNDARIES: WriteBoundary[] = [
	"OPERATION_UPDATE",
	"AUDIT_HEAD_ADVANCE",
	"EVENT_INSERT",
];

async function createIntentFixture(): Promise<Fixture> {
	const f = await createSeededFixture();
	await f.repoA.commitIntent(intentFor(f));
	return f;
}

describe("completeOperation atomic transaction", () => {
	it.each(["COMPLETED", "FAILED", "OUTCOME_UNKNOWN"] as const)(
		"moves an INTENT operation to %s with its event and head in one transaction",
		async (status) => {
			const f = await createIntentFixture();
			f.clock.advance(1500);
			const input = completionFor(f, { status });
			await f.repoB.completeOperation(input);
			const operation = f.dbA.prepare("SELECT * FROM operations").get();
			expect(operation?.status).toBe(status);
			expect(operation?.completed_at_utc).toBe(input.completedAtUtc);
			expect(currentHead(f.dbA)).toEqual({
				seq: 2,
				publicDigest: input.audit.publicDigest,
				privateHmac: input.audit.privateHmac,
			});
			const event = f.dbA
				.prepare("SELECT * FROM security_events WHERE seq = 2")
				.get();
			expect(JSON.parse(String(event?.event_json))).toEqual(input.audit.event);
		},
	);

	it("runs its writes in one transaction invisible to other connections until COMMIT", async () => {
		const f = await createIntentFixture();
		const before = snapshot(f.dbB);
		const seen: WriteBoundary[] = [];
		const observed: string[] = [];
		const repo = makeRepo(f.dbA, f.clock, f.lease, (boundary) => {
			seen.push(boundary);
			observed.push(`${f.dbA.isTransaction}:${snapshot(f.dbB) === before}`);
		});
		await repo.completeOperation(completionFor(f));
		expect(seen).toEqual(COMPLETION_BOUNDARIES);
		expect(observed).toEqual(COMPLETION_BOUNDARIES.map(() => "true:true"));
		expect(snapshot(f.dbB)).not.toBe(before);
	});

	it.each(COMPLETION_BOUNDARIES)(
		"rolls back the operation, event and head when a failure follows %s",
		async (boundary) => {
			const f = await createIntentFixture();
			const before = snapshot(f.dbA);
			const seen: WriteBoundary[] = [];
			const repo = makeRepo(f.dbA, f.clock, f.lease, faultAt(boundary, seen));
			const error = await rejection(repo.completeOperation(completionFor(f)));
			expect(error).toBeInstanceOf(InjectedFault);
			expect(seen).toEqual(
				COMPLETION_BOUNDARIES.slice(
					0,
					COMPLETION_BOUNDARIES.indexOf(boundary) + 1,
				),
			);
			expect(f.dbA.isTransaction).toBe(false);
			expect(snapshot(f.dbA)).toBe(before);
			expect(snapshot(f.dbB)).toBe(before);
			await f.repoA.completeOperation(completionFor(f));
			expect(f.dbA.prepare("SELECT status FROM operations").get()?.status).toBe(
				"COMPLETED",
			);
		},
	);

	it("rolls back when SQLite rejects the event insert", async () => {
		const f = await createIntentFixture();
		f.dbA.exec(
			"CREATE TRIGGER probe_reject_event BEFORE INSERT ON security_events BEGIN SELECT RAISE(ABORT, 'constraint probe'); END",
		);
		const before = snapshot(f.dbA);
		await expect(f.repoA.completeOperation(completionFor(f))).rejects.toThrow(
			/constraint probe/,
		);
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("only completes operations that are still INTENT", async () => {
		const f = await createIntentFixture();
		await f.repoA.completeOperation(completionFor(f));
		const before = snapshot(f.dbA);
		await expectCode(
			f.repoA.completeOperation(completionFor(f, { status: "FAILED" })),
			"OPERATION_STATE",
		);
		expect(snapshot(f.dbA)).toBe(before);

		f.dbA.exec("UPDATE operations SET status = 'DENIED'");
		const denied = snapshot(f.dbA);
		await expectCode(
			f.repoA.completeOperation(completionFor(f)),
			"OPERATION_STATE",
		);
		expect(snapshot(f.dbA)).toBe(denied);
	});

	it("rejects an unknown operation and a status outside the allowed set", async () => {
		const f = await createIntentFixture();
		const before = snapshot(f.dbA);
		await expectCode(
			f.repoA.completeOperation(
				completionFor(f, { operationId: "op-missing" }),
			),
			"OPERATION_STATE",
		);
		for (const status of ["INTENT", "DENIED", "DONE"]) {
			await expectCode(
				f.repoA.completeOperation(
					completionFor(f, {
						status: status as unknown as OperationCompletion["status"],
					}),
				),
				"INVALID_INPUT",
			);
		}
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("rejects stale fence, foreign owner and expired lease on completion", async () => {
		const f = await createIntentFixture();
		const input = completionFor(f);
		const before = snapshot(f.dbA);
		await expectCode(
			makeRepo(f.dbA, f.clock, { ...f.lease, fence: 4 }).completeOperation(
				input,
			),
			"LEASE_INVALID",
		);
		await expectCode(
			makeRepo(f.dbA, f.clock, {
				...f.lease,
				ownerId: "owner-b",
			}).completeOperation(input),
			"LEASE_INVALID",
		);
		f.clock.advance(DEFAULT_LEASE_TTL_MS);
		await expectCode(f.repoA.completeOperation(input), "LEASE_INVALID");
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("rejects completion by a writer that lost the lease to a takeover", async () => {
		const f = await createIntentFixture();
		f.clock.advance(DEFAULT_LEASE_TTL_MS);
		const taken = acquireLease(f.dbB, f.clock, "owner-b");
		const before = snapshot(f.dbA);
		await expectCode(
			f.repoA.completeOperation(completionFor(f)),
			"LEASE_INVALID",
		);
		expect(snapshot(f.dbA)).toBe(before);
		const successor = makeRepo(f.dbB, f.clock, taken);
		await successor.completeOperation(
			completionFor(f, { status: "OUTCOME_UNKNOWN" }),
		);
		expect(f.dbA.prepare("SELECT status FROM operations").get()?.status).toBe(
			"OUTCOME_UNKNOWN",
		);
	});

	it("rejects stale seq, public digest and private HMAC in the prepared head", async () => {
		const f = await createIntentFixture();
		const head = currentHead(f.dbA);
		const event = eventFor(head.seq + 1, { layer: "AUDIT" });
		const before = snapshot(f.dbA);
		const stale: PreparedAuditAppend[] = [
			{ ...prepared(head, eventFor(6)), expectedPreviousSeq: 5 },
			{ ...prepared(head, event), expectedPublicDigest: hex(55) },
			{ ...prepared(head, event), expectedPrivateHmac: hex(56) },
		];
		for (const audit of stale) {
			await expectCode(
				f.repoA.completeOperation(completionFor(f, { audit })),
				"AUDIT_CONFLICT",
			);
			expect(snapshot(f.dbA)).toBe(before);
		}
	});

	it("rejects an event bound to a different operation or context", async () => {
		const f = await createIntentFixture();
		const head = currentHead(f.dbA);
		const before = snapshot(f.dbA);
		const foreignBindings: Partial<SecurityEvent>[] = [
			{ operationId: "op-9" },
			{ contextId: "ctx-0002" },
			{ serverId: "server-z" },
		];
		for (const over of foreignBindings) {
			await expectCode(
				f.repoA.completeOperation(
					completionFor(f, {
						audit: prepared(head, eventFor(head.seq + 1, over)),
					}),
				),
				"INVALID_INPUT",
			);
		}
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("lets exactly one of two racing completions win", async () => {
		const f = await createIntentFixture();
		const inputA = completionFor(f, { status: "COMPLETED" });
		const inputB = completionFor(f, { status: "FAILED" });
		const results = await Promise.allSettled([
			f.repoA.completeOperation(inputA),
			f.repoB.completeOperation(inputB),
		]);
		expect(results.filter((r) => r.status === "fulfilled")).toHaveLength(1);
		expect(results.filter((r) => r.status === "rejected")).toHaveLength(1);
		expect(f.dbA.prepare("SELECT status FROM operations").get()?.status).toBe(
			"COMPLETED",
		);
		expect(countRows(f.dbA, "security_events")).toBe(2);
		expect(currentHead(f.dbA).seq).toBe(2);
	});
});

/* ------------------------------------------------------------------ */
/* appendEvent                                                         */
/* ------------------------------------------------------------------ */

describe("appendEvent", () => {
	it("refuses to append an event whose digests were not prepared outside the store", async () => {
		const f = await createSeededFixture();
		const before = snapshot(f.dbA);
		await expectCode(
			f.repoA.appendEvent(eventFor(1, { operationId: null })),
			"AUDIT_PREPARATION_REQUIRED",
		);
		expect(snapshot(f.dbA)).toBe(before);
	});

	it("appends a prepared event and advances the head atomically", async () => {
		const f = await createSeededFixture();
		const event = eventFor(1, { operationId: null, layer: "BOOT" });
		const audit = prepared(currentHead(f.dbA), event);
		await f.repoA.appendEvent(event, audit);
		expect(currentHead(f.dbB)).toEqual({
			seq: 1,
			publicDigest: audit.publicDigest,
			privateHmac: audit.privateHmac,
		});
		expect(countRows(f.dbB, "security_events")).toBe(1);
	});

	it("rejects an event that differs from the prepared one, a stale head and a stale lease", async () => {
		const f = await createSeededFixture();
		const event = eventFor(1, { operationId: null });
		const audit = prepared(currentHead(f.dbA), event);
		const before = snapshot(f.dbA);
		await expectCode(
			f.repoA.appendEvent(
				eventFor(1, { operationId: null, reason: "other" }),
				audit,
			),
			"INVALID_INPUT",
		);
		await expectCode(
			f.repoA.appendEvent(event, { ...audit, expectedPublicDigest: hex(60) }),
			"AUDIT_CONFLICT",
		);
		await expectCode(
			makeRepo(f.dbA, f.clock, { ...f.lease, fence: 9 }).appendEvent(
				event,
				audit,
			),
			"LEASE_INVALID",
		);
		expect(snapshot(f.dbA)).toBe(before);
	});

	it.each(["AUDIT_HEAD_ADVANCE", "EVENT_INSERT"] as const)(
		"rolls back the head and event when a failure follows %s",
		async (boundary) => {
			const f = await createSeededFixture();
			const event = eventFor(1, { operationId: null });
			const audit = prepared(currentHead(f.dbA), event);
			const before = snapshot(f.dbA);
			const repo = makeRepo(f.dbA, f.clock, f.lease, faultAt(boundary, []));
			const error = await rejection(repo.appendEvent(event, audit));
			expect(error).toBeInstanceOf(InjectedFault);
			expect(snapshot(f.dbA)).toBe(before);
		},
	);
});

/* ------------------------------------------------------------------ */
/* Static source invariants                                            */
/* ------------------------------------------------------------------ */

describe("store.ts source invariants", () => {
	const source = readFileSync(
		new URL("../../packages/host/src/store.ts", import.meta.url),
		"utf8",
	);

	it("satisfies the StateRepository contract", () => {
		const check = (repo: StateRepository): StateRepository => repo;
		const f = createFixture();
		expect(check(f.repoA)).toBe(f.repoA);
	});

	it("imports only node:sqlite and the core contract modules", () => {
		const specifiers = [...source.matchAll(/from\s+"([^"]+)"/g)].map(
			(m) => m[1],
		);
		for (const specifier of specifiers) {
			expect([
				"node:sqlite",
				"../../core/src/contracts.js",
				"../../core/src/artifacts.js",
			]).toContain(specifier);
		}
		expect(source).not.toMatch(
			/node:crypto|crypto\.subtle|createHash|createHmac/,
		);
	});

	it("uses prepared statements and constant SQL only", () => {
		expect(source).not.toMatch(/\.(prepare|exec)\(\s*`/);
		expect(source).not.toMatch(/\.(prepare|exec)\([^)]*\+/);
		expect(source).toContain("BEGIN IMMEDIATE");
	});

	it("contains no placeholders or suppression directives", () => {
		expect(source).not.toMatch(
			/TODO|FIXME|@ts-ignore|@ts-expect-error|\.skip\(|\.only\(/,
		);
	});
});
