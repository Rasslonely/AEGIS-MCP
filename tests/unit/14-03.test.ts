import {
	copyFileSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { gunzipSync } from "node:zlib";
import {
	afterAll,
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
} from "vitest";
import { sha256 } from "../../packages/core/src/canonical.js";
import type {
	AgentExecutionContext,
	ArchiveSegmentRecord,
	Clock,
	PreparedAuditAppend,
} from "../../packages/core/src/contracts.js";
import {
	computeKeyId,
	exportPublicKeySpki,
	generateEd25519KeyPair,
} from "../../packages/core/src/crypto.js";
import type { AuditRequest } from "../../packages/host/src/approvals.js";
import { AuditChain } from "../../packages/host/src/audit.js";
import {
	BackupError,
	type BackupErrorCode,
	createHotBackup,
	restoreBackup,
	verifyBackup,
} from "../../packages/host/src/backup.js";
import { KeyTrustStore } from "../../packages/host/src/keys.js";
import {
	migrate,
	openDatabase,
	SCHEMA_VERSION,
} from "../../packages/host/src/migrate.js";
import { fileMirrorIO } from "../../packages/host/src/recovery.js";
import {
	type ArchiveSigner,
	parseSegmentCheckpoint,
	type RotateStorageOptions,
	rotateStorageIfNeeded,
	StorageLifecycleError,
	type StorageLifecycleErrorCode,
	verifyArchiveSegment,
	verifyLedgerContinuity,
} from "../../packages/host/src/storage-lifecycle.js";
import {
	acquireLease,
	SqliteStateRepository,
	type WriterLease,
} from "../../packages/host/src/store.js";

/* ------------------------------------------------------------------ */
/* Real-resource harness: trust storage, migrated SQLite, JSONL mirror, */
/* Ed25519 receipt keypair. No mocks.                                   */
/* ------------------------------------------------------------------ */

const T0 = Date.parse("2026-11-26T08:00:00.000Z");
const LOG_ID = "log-main";
const ARGS = "a".repeat(64);
const ZERO = "0".repeat(64);
const SMALL_THRESHOLD = 4096;

let nowMs = T0;
const iso = (ms: number): string => new Date(ms).toISOString();
const clock: Clock = { nowUtc: () => iso(nowMs), monotonicMs: () => nowMs };

let base: string;
let home: string;
let signer: ArchiveSigner;
let otherSigner: ArchiveSigner;
const openDbs: DatabaseSync[] = [];
const openChains: AuditChain[] = [];

async function makeSigner(): Promise<ArchiveSigner> {
	const pair = await generateEd25519KeyPair();
	const spki = await exportPublicKeySpki(pair.publicKey);
	return { keyId: await computeKeyId(spki), privateKey: pair.privateKey, spki };
}

beforeAll(async () => {
	base = mkdtempSync(join(tmpdir(), "aegis-14-03-"));
	home = join(base, "aegis-home");
	await KeyTrustStore.open({ aegisHome: home }).init();
	signer = await makeSigner();
	otherSigner = await makeSigner();
});

beforeEach(() => {
	nowMs = T0;
});

afterEach(() => {
	for (const chain of openChains.splice(0)) chain.close();
	for (const db of openDbs.splice(0)) {
		if (db.isOpen) db.close();
	}
});

afterAll(() => {
	rmSync(base, { recursive: true, force: true, maxRetries: 5 });
});

interface World {
	dir: string;
	aegisHome: string;
	dbPath: string;
	mirrorPath: string;
	db: DatabaseSync;
	lease: WriterLease;
	repo: SqliteStateRepository;
	chain: AuditChain;
	appended: number;
}

let worldCounter = 0;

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

async function createWorld(): Promise<World> {
	worldCounter += 1;
	const dir = join(base, `world-${worldCounter}`);
	const dbPath = join(dir, "state", "state.sqlite");
	const db = openDatabase(dbPath);
	openDbs.push(db);
	migrate(db, clock);
	const lease = acquireLease(db, clock, "owner-14-03");
	db.prepare(
		"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
	).run(LOG_ID, ZERO, ZERO);
	const repo = new SqliteStateRepository(db, clock, () => ({
		ownerId: lease.ownerId,
		fence: lease.fence,
	}));
	await repo.createContext(context());
	const chain = AuditChain.open({ db, logId: LOG_ID, aegisHome: home });
	openChains.push(chain);
	// The signed archives live under AEGIS_HOME, which differs per world so segments never collide.
	const aegisHome = join(dir, "home");
	mkdirSync(aegisHome, { recursive: true });
	return {
		dir,
		aegisHome,
		dbPath,
		mirrorPath: join(dir, "mirror.jsonl"),
		db,
		lease,
		repo,
		chain,
		appended: 0,
	};
}

const request = (operationId: string): AuditRequest => ({
	operationId,
	contextId: "ctx-0001",
	agentRunId: "run-0001",
	serverId: "server-a",
	method: "tools/call",
	name: "read_file",
	payloadSha256: ARGS,
	decision: "ALLOW",
	reason: "POLICY_ALLOW",
	occurredAtUtc: iso(T0),
});

async function appendEvents(
	world: World,
	count: number,
): Promise<PreparedAuditAppend[]> {
	const out: PreparedAuditAppend[] = [];
	const mirror = fileMirrorIO(world.mirrorPath);
	for (let i = 0; i < count; i += 1) {
		world.appended += 1;
		const prepared = await world.chain.prepare(request(`op-${world.appended}`));
		await world.repo.appendEvent(prepared.event, prepared);
		mirror.append(Buffer.from(world.chain.mirrorLine(prepared), "utf8"));
		world.db
			.prepare("UPDATE audit_heads SET mirrored_seq = ? WHERE log_id = ?")
			.run(prepared.event.seq, LOG_ID);
		out.push(prepared);
	}
	return out;
}

function rotateOptions(
	world: World,
	over: Partial<RotateStorageOptions> = {},
): RotateStorageOptions {
	return {
		db: world.db,
		aegisHome: world.aegisHome,
		logId: LOG_ID,
		mirrorPath: world.mirrorPath,
		clock,
		lease: { ownerId: world.lease.ownerId, fence: world.lease.fence },
		signer,
		thresholdBytes: SMALL_THRESHOLD,
		...over,
	};
}

const eventSeqs = (db: DatabaseSync): number[] =>
	db
		.prepare("SELECT seq FROM security_events WHERE log_id = ? ORDER BY seq")
		.all(LOG_ID)
		.map((row) => Number(row.seq));

const mirrorSeqs = (path: string): number[] =>
	readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.length > 0)
		.map((line) =>
			Number((JSON.parse(line) as { event: { seq: number } }).event.seq),
		);

const segmentCount = (db: DatabaseSync): number =>
	Number(db.prepare("SELECT COUNT(*) AS n FROM archive_segments").get()?.n);

function takeOver(world: World): void {
	nowMs += 11_000;
	acquireLease(world.db, clock, "owner-thief");
}

async function lifecycleCode(
	promise: Promise<unknown>,
): Promise<StorageLifecycleErrorCode> {
	try {
		await promise;
	} catch (error) {
		if (error instanceof StorageLifecycleError) return error.code;
		throw error;
	}
	throw new Error("expected StorageLifecycleError, but the call resolved");
}

async function backupCode(promise: Promise<unknown>): Promise<BackupErrorCode> {
	try {
		await promise;
	} catch (error) {
		if (error instanceof BackupError) return error.code;
		throw error;
	}
	throw new Error("expected BackupError, but the call resolved");
}

const leftoverTmp = (dir: string): string[] =>
	existsSync(dir)
		? readdirSync(dir).filter((name) => name.includes(".tmp"))
		: [];

/* ------------------------------------------------------------------ */
/* Rotation                                                            */
/* ------------------------------------------------------------------ */

describe("14-03 storage rotation", () => {
	it("rotates the archived prefix above threshold and keeps sequence continuity", async () => {
		const world = await createWorld();
		await appendEvents(world, 8);
		const beforeRows = world.db
			.prepare(
				"SELECT seq, public_digest, private_hmac FROM security_events WHERE log_id = ? AND seq <= 6 ORDER BY seq",
			)
			.all(LOG_ID);

		const result = await rotateStorageIfNeeded(rotateOptions(world));
		if (!result.rotated) throw new Error("expected rotation");
		expect(result.prunedEvents).toBe(6);
		expect(result.record.firstSeq).toBe(1);
		expect(result.record.lastSeq).toBe(6);
		expect(result.record.archiveRelPath).toBe(
			`archives/${LOG_ID}-1-6.jsonl.gz`,
		);

		// SHA-256 of the real file, round-trip decompression and original digests.
		const gz = readFileSync(result.archivePath);
		expect(await sha256(gz)).toBe(result.record.archiveSha256);
		const lines = gunzipSync(gz)
			.toString("utf8")
			.split("\n")
			.filter((l) => l.length > 0);
		expect(lines).toHaveLength(6);
		const archived = lines.map(
			(line) =>
				JSON.parse(line) as {
					seq: number;
					publicDigest: string;
					privateHmac: string;
				},
		);
		expect(archived.map((a) => a.seq)).toEqual([1, 2, 3, 4, 5, 6]);
		expect(
			archived.map((a) => ({
				seq: a.seq,
				public_digest: a.publicDigest,
				private_hmac: a.privateHmac,
			})),
		).toEqual(
			beforeRows.map((r) => ({
				seq: Number(r.seq),
				public_digest: String(r.public_digest),
				private_hmac: String(r.private_hmac),
			})),
		);
		expect(result.record.headDigest).toBe(archived[5]?.publicDigest);

		// Ed25519 checkpoint and the archive_segments row.
		const verified = await verifyArchiveSegment({
			aegisHome: world.aegisHome,
			record: result.record,
			checkpoint: result.checkpoint,
			spki: signer.spki,
		});
		expect(verified).toEqual({
			eventCount: 6,
			headDigest: result.record.headDigest,
		});
		const row = world.db.prepare("SELECT * FROM archive_segments").get();
		expect(row?.segment_id).toBe(result.record.segmentId);
		expect(row?.archive_sha256).toBe(result.record.archiveSha256);
		const stored = parseSegmentCheckpoint(
			JSON.parse(String(row?.checkpoint_json)),
		);
		expect(stored).toEqual(result.checkpoint);

		// Only the archived prefix is pruned, in the table and in the mirror.
		expect(eventSeqs(world.db)).toEqual([7, 8]);
		expect(mirrorSeqs(world.mirrorPath)).toEqual([7, 8]);
		const head = world.db
			.prepare("SELECT last_seq FROM audit_heads WHERE log_id = ?")
			.get(LOG_ID);
		expect(Number(head?.last_seq)).toBe(8);

		// New events continue at seq 9 and the next rotation starts at seq 7.
		await appendEvents(world, 3);
		expect(eventSeqs(world.db)).toEqual([7, 8, 9, 10, 11]);
		const second = await rotateStorageIfNeeded(rotateOptions(world));
		if (!second.rotated) throw new Error("expected second rotation");
		expect(second.record.firstSeq).toBe(7);
		expect(second.record.lastSeq).toBe(9);
		expect(second.checkpoint.prevDigest).toBe(result.record.headDigest);
		expect(eventSeqs(world.db)).toEqual([10, 11]);
		expect(mirrorSeqs(world.mirrorPath)).toEqual([10, 11]);
		expect(segmentCount(world.db)).toBe(2);
		const summary = await verifyLedgerContinuity(world.db);
		expect(summary.archiveCount).toBe(2);
		expect(summary.heads).toEqual([
			{
				logId: LOG_ID,
				lastSeq: 11,
				publicDigest: String(
					world.db.prepare("SELECT public_digest FROM audit_heads").get()
						?.public_digest,
				),
			},
		]);
	});

	it("does nothing below the threshold unless forced", async () => {
		const world = await createWorld();
		await appendEvents(world, 6);
		const idle = await rotateStorageIfNeeded(
			rotateOptions(world, { thresholdBytes: 96 * 1024 * 1024 }),
		);
		expect(idle.rotated).toBe(false);
		expect(eventSeqs(world.db)).toEqual([1, 2, 3, 4, 5, 6]);
		expect(existsSync(join(world.aegisHome, "archives"))).toBe(false);

		const forced = await rotateStorageIfNeeded(
			rotateOptions(world, { thresholdBytes: 96 * 1024 * 1024, force: true }),
		);
		expect(forced.rotated).toBe(true);
		expect(eventSeqs(world.db)).toEqual([5, 6]);
	});

	it("rejects an invalid threshold and a log with nothing to rotate", async () => {
		const world = await createWorld();
		await appendEvents(world, 2);
		expect(
			await lifecycleCode(
				rotateStorageIfNeeded(rotateOptions(world, { thresholdBytes: 0 })),
			),
		).toBe("THRESHOLD_INVALID");
		expect(
			await lifecycleCode(
				rotateStorageIfNeeded(rotateOptions(world, { thresholdBytes: 1.5 })),
			),
		).toBe("THRESHOLD_INVALID");
		expect(
			await lifecycleCode(
				rotateStorageIfNeeded(rotateOptions(world, { force: true })),
			),
		).toBe("NOTHING_TO_ROTATE");
		expect(
			await lifecycleCode(
				rotateStorageIfNeeded(rotateOptions(world, { logId: "../escape" })),
			),
		).toBe("INVALID_RECORD");
		expect(eventSeqs(world.db)).toEqual([1, 2]);
	});

	it("loses nothing when the archive cannot be written", async () => {
		const world = await createWorld();
		await appendEvents(world, 8);
		const mirrorBefore = readFileSync(world.mirrorPath);
		// A regular file where the archives directory belongs makes every write fail.
		writeFileSync(join(world.aegisHome, "archives"), "blocked");

		expect(
			await lifecycleCode(rotateStorageIfNeeded(rotateOptions(world))),
		).toBe("ARCHIVE_WRITE_FAILED");
		expect(eventSeqs(world.db)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
		expect(segmentCount(world.db)).toBe(0);
		expect(readFileSync(world.mirrorPath).equals(mirrorBefore)).toBe(true);
		expect(
			readdirSync(world.dir).filter((name) => name.includes(".tmp")),
		).toEqual([]);
	});

	it("rejects a one-byte truncated archive, a flipped byte and a foreign key", async () => {
		const world = await createWorld();
		await appendEvents(world, 8);
		const result = await rotateStorageIfNeeded(rotateOptions(world));
		if (!result.rotated) throw new Error("expected rotation");
		const original = readFileSync(result.archivePath);
		const verify = (spki = signer.spki) =>
			verifyArchiveSegment({
				aegisHome: world.aegisHome,
				record: result.record,
				checkpoint: result.checkpoint,
				spki,
			});

		writeFileSync(
			result.archivePath,
			original.subarray(0, original.length - 1),
		);
		expect(await lifecycleCode(verify())).toBe("ARCHIVE_VERIFY_FAILED");

		const flipped = Buffer.from(original);
		flipped[Math.floor(flipped.length / 2)] =
			(flipped[Math.floor(flipped.length / 2)] ?? 0) ^ 0xff;
		writeFileSync(result.archivePath, flipped);
		expect(await lifecycleCode(verify())).toBe("ARCHIVE_VERIFY_FAILED");

		writeFileSync(result.archivePath, original);
		await expect(verify()).resolves.toMatchObject({ eventCount: 6 });
		expect(await lifecycleCode(verify(otherSigner.spki))).toBe(
			"ARCHIVE_VERIFY_FAILED",
		);

		rmSync(result.archivePath);
		expect(await lifecycleCode(verify())).toBe("ARCHIVE_VERIFY_FAILED");
	});

	it("rejects a tampered checkpoint even when the archive bytes are intact", async () => {
		const world = await createWorld();
		await appendEvents(world, 8);
		const result = await rotateStorageIfNeeded(rotateOptions(world));
		if (!result.rotated) throw new Error("expected rotation");
		const forged = {
			...result.checkpoint,
			eventCount: result.checkpoint.eventCount + 1,
		};
		expect(
			await lifecycleCode(
				verifyArchiveSegment({
					aegisHome: world.aegisHome,
					record: result.record,
					checkpoint: forged,
					spki: signer.spki,
				}),
			),
		).toBe("ARCHIVE_VERIFY_FAILED");
		const wrongRecord: ArchiveSegmentRecord = {
			...result.record,
			headDigest: "b".repeat(64),
		};
		expect(
			await lifecycleCode(
				verifyArchiveSegment({
					aegisHome: world.aegisHome,
					record: wrongRecord,
					checkpoint: result.checkpoint,
					spki: signer.spki,
				}),
			),
		).toBe("ARCHIVE_VERIFY_FAILED");
	});

	it("rejects a sequence gap between the last segment and the next prefix", async () => {
		const world = await createWorld();
		await appendEvents(world, 8);
		const first = await rotateStorageIfNeeded(rotateOptions(world));
		expect(first.rotated).toBe(true);
		await appendEvents(world, 4);
		// seq 7 vanishes: the archived range ends at 6, the surviving prefix starts at 8.
		world.db
			.prepare("DELETE FROM security_events WHERE log_id = ? AND seq = 7")
			.run(LOG_ID);

		expect(
			await lifecycleCode(rotateStorageIfNeeded(rotateOptions(world))),
		).toBe("SEQUENCE_GAP");
		expect(eventSeqs(world.db)).toEqual([8, 9, 10, 11, 12]);
		expect(segmentCount(world.db)).toBe(1);
	});

	it("rejects a prefix whose digest chain was altered", async () => {
		const world = await createWorld();
		await appendEvents(world, 8);
		world.db
			.prepare(
				"UPDATE security_events SET public_digest = ? WHERE log_id = ? AND seq = 3",
			)
			.run("c".repeat(64), LOG_ID);
		expect(
			await lifecycleCode(rotateStorageIfNeeded(rotateOptions(world))),
		).toBe("CHAIN_MISMATCH");
		expect(eventSeqs(world.db)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
		expect(segmentCount(world.db)).toBe(0);
	});

	it("rejects a writer whose lease fence was taken over", async () => {
		const world = await createWorld();
		await appendEvents(world, 8);
		takeOver(world);
		expect(
			await lifecycleCode(rotateStorageIfNeeded(rotateOptions(world))),
		).toBe("LEASE_FENCE_LOST");
		expect(eventSeqs(world.db)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
		expect(existsSync(join(world.aegisHome, "archives"))).toBe(false);
	});

	it("aborts when the fence is taken over just before the commit", async () => {
		const world = await createWorld();
		await appendEvents(world, 8);
		const mirrorBefore = readFileSync(world.mirrorPath);
		const options = rotateOptions(world, {
			hooks: { beforeCommit: () => takeOver(world) },
		});

		expect(await lifecycleCode(rotateStorageIfNeeded(options))).toBe(
			"LEASE_FENCE_LOST",
		);
		expect(eventSeqs(world.db)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
		expect(segmentCount(world.db)).toBe(0);
		expect(readFileSync(world.mirrorPath).equals(mirrorBefore)).toBe(true);
		expect(leftoverTmp(join(world.aegisHome, "archives"))).toEqual([]);
		expect(
			readdirSync(world.aegisHome, { recursive: true })
				.map(String)
				.filter((name) => name.endsWith(".jsonl.gz")),
		).toEqual([]);
	});

	it("refuses to rewrite a mirror that ends in a partial line", async () => {
		const world = await createWorld();
		await appendEvents(world, 8);
		fileMirrorIO(world.mirrorPath).append(
			Buffer.from('{"event":{"seq":9', "utf8"),
		);
		const mirrorBefore = readFileSync(world.mirrorPath);
		expect(
			await lifecycleCode(rotateStorageIfNeeded(rotateOptions(world))),
		).toBe("INVALID_RECORD");
		expect(eventSeqs(world.db)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
		expect(readFileSync(world.mirrorPath).equals(mirrorBefore)).toBe(true);
	});
});

/* ------------------------------------------------------------------ */
/* Hot backup and restore                                              */
/* ------------------------------------------------------------------ */

interface Snapshot {
	manifestPath: string;
	dbPath: string;
}

async function backupOf(world: World): Promise<
	Snapshot & {
		manifest: Awaited<ReturnType<typeof createHotBackup>>["manifest"];
	}
> {
	const result = await createHotBackup({
		db: world.db,
		aegisHome: world.aegisHome,
		clock,
		lease: { ownerId: world.lease.ownerId, fence: world.lease.fence },
	});
	return {
		manifest: result.manifest,
		manifestPath: result.manifestPath,
		dbPath: result.dbPath,
	};
}

/** Copies a backup beside a fresh directory, lets `mutate` damage the database copy, then re-seals the manifest so only the intended check can fail. */
async function damagedCopy(
	snapshot: Snapshot,
	name: string,
	mutate: (dbPath: string) => void,
): Promise<Snapshot> {
	const dir = join(base, `damaged-${name}`);
	mkdirSync(dir, { recursive: true });
	const dbPath = join(dir, "backup.sqlite");
	const manifestPath = join(dir, "backup.manifest.json");
	copyFileSync(snapshot.dbPath, dbPath);
	mutate(dbPath);
	const manifest = JSON.parse(
		readFileSync(snapshot.manifestPath, "utf8"),
	) as Record<string, unknown>;
	manifest.dbSha256 = await sha256(readFileSync(dbPath));
	writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
	return { dbPath, manifestPath };
}

function withWritable(dbPath: string, work: (db: DatabaseSync) => void): void {
	const db = new DatabaseSync(dbPath);
	try {
		work(db);
	} finally {
		db.close();
	}
}

async function seededBackup(): Promise<{
	world: World;
	snapshot: Awaited<ReturnType<typeof backupOf>>;
}> {
	const world = await createWorld();
	await appendEvents(world, 8);
	const rotation = await rotateStorageIfNeeded(rotateOptions(world));
	expect(rotation.rotated).toBe(true);
	await appendEvents(world, 2);
	return { world, snapshot: await backupOf(world) };
}

describe("14-03 hot backup and restore", () => {
	it("backs up while a reader is open, verifies, and restores to a fresh path", async () => {
		const world = await createWorld();
		await appendEvents(world, 8);
		const rotation = await rotateStorageIfNeeded(rotateOptions(world));
		expect(rotation.rotated).toBe(true);
		await appendEvents(world, 2);

		const reader = new DatabaseSync(world.dbPath, { readOnly: true });
		openDbs.push(reader);
		expect(
			Number(
				reader.prepare("SELECT COUNT(*) AS n FROM security_events").get()?.n,
			),
		).toBe(4);

		const snapshot = await backupOf(world);
		expect(
			Number(
				reader.prepare("SELECT COUNT(*) AS n FROM security_events").get()?.n,
			),
		).toBe(4);

		const bytes = readFileSync(snapshot.dbPath);
		expect(snapshot.manifest.dbSha256).toBe(await sha256(bytes));
		expect(snapshot.manifest.schemaVersion).toBe(1);
		expect(snapshot.manifest.dbSchemaVersion).toBe(SCHEMA_VERSION);
		expect(snapshot.manifest.archiveCount).toBe(1);
		const liveHead = world.db
			.prepare(
				"SELECT last_seq, public_digest FROM audit_heads WHERE log_id = ?",
			)
			.get(LOG_ID);
		expect(snapshot.manifest.auditHeads).toEqual([
			{
				logId: LOG_ID,
				lastSeq: Number(liveHead?.last_seq),
				publicDigest: String(liveHead?.public_digest),
			},
		]);
		expect(leftoverTmp(join(world.aegisHome, "backups"))).toEqual([]);
		expect(readdirSync(join(world.aegisHome, "backups")).sort()).toEqual([
			`${snapshot.manifest.backupId}.manifest.json`,
			`${snapshot.manifest.backupId}.sqlite`,
		]);

		const checked = new DatabaseSync(snapshot.dbPath, { readOnly: true });
		openDbs.push(checked);
		expect(checked.prepare("PRAGMA integrity_check").all()).toEqual([
			{ integrity_check: "ok" },
		]);
		checked.close();

		await expect(
			verifyBackup({
				dbPath: snapshot.dbPath,
				manifestPath: snapshot.manifestPath,
			}),
		).resolves.toEqual(snapshot.manifest);

		const target = join(base, "restore-fresh", "state", "state.sqlite");
		await restoreBackup({
			dbPath: snapshot.dbPath,
			manifestPath: snapshot.manifestPath,
			targetDbPath: target,
		});
		expect(await sha256(readFileSync(target))).toBe(snapshot.manifest.dbSha256);
		const restored = new DatabaseSync(target, { readOnly: true });
		openDbs.push(restored);
		expect(
			restored
				.prepare("SELECT seq FROM security_events ORDER BY seq")
				.all()
				.map((r) => Number(r.seq)),
		).toEqual([7, 8, 9, 10]);
		const ledger = await verifyLedgerContinuity(restored);
		expect(ledger.archiveCount).toBe(1);
		expect(
			readdirSync(join(base, "restore-fresh", "state")).filter(
				(name) => name !== "state.sqlite",
			),
		).toEqual([]);
	});

	it("replaces an existing target database and removes its stale sidecars", async () => {
		const { snapshot } = await seededBackup();
		const dir = join(base, "restore-replace");
		mkdirSync(dir, { recursive: true });
		const target = join(dir, "state.sqlite");
		writeFileSync(target, "old database");
		writeFileSync(`${target}-wal`, "stale wal");
		writeFileSync(`${target}-shm`, "stale shm");

		await restoreBackup({
			dbPath: snapshot.dbPath,
			manifestPath: snapshot.manifestPath,
			targetDbPath: target,
		});
		expect(await sha256(readFileSync(target))).toBe(snapshot.manifest.dbSha256);
		expect(readdirSync(dir)).toEqual(["state.sqlite"]);
	});

	it("fails closed on flipped bytes, a damaged header, a broken chain and a wrong manifest", async () => {
		const { snapshot } = await seededBackup();
		const dir = join(base, "restore-closed");
		mkdirSync(dir, { recursive: true });
		const target = join(dir, "state.sqlite");
		writeFileSync(target, "keep me");
		const attempt = (copy: Snapshot): Promise<unknown> =>
			restoreBackup({
				dbPath: copy.dbPath,
				manifestPath: copy.manifestPath,
				targetDbPath: target,
			});

		// One flipped byte while the manifest still names the original hash.
		const flipDir = join(base, "damaged-flip");
		mkdirSync(flipDir, { recursive: true });
		const flipped = Buffer.from(readFileSync(snapshot.dbPath));
		flipped[Math.floor(flipped.length / 2)] =
			(flipped[Math.floor(flipped.length / 2)] ?? 0) ^ 0x01;
		writeFileSync(join(flipDir, "backup.sqlite"), flipped);
		copyFileSync(snapshot.manifestPath, join(flipDir, "backup.manifest.json"));
		expect(
			await backupCode(
				attempt({
					dbPath: join(flipDir, "backup.sqlite"),
					manifestPath: join(flipDir, "backup.manifest.json"),
				}),
			),
		).toBe("MANIFEST_INVALID");

		// A damaged header that was re-sealed in the manifest.
		const header = await damagedCopy(snapshot, "header", (path) => {
			const bytes = Buffer.from(readFileSync(path));
			bytes.fill(0x41, 0, 16);
			writeFileSync(path, bytes);
		});
		expect(await backupCode(attempt(header))).toBe("INTEGRITY_CHECK_FAILED");

		// A rewritten digest in the ledger that was re-sealed in the manifest.
		const chain = await damagedCopy(snapshot, "chain", (path) => {
			withWritable(path, (db) => {
				db.prepare(
					"UPDATE security_events SET public_digest = ? WHERE seq = 9",
				).run("d".repeat(64));
			});
		});
		expect(await backupCode(attempt(chain))).toBe("CHAIN_CORRUPT");

		// A deleted event inside the retained range.
		const gap = await damagedCopy(snapshot, "gap", (path) => {
			withWritable(path, (db) => {
				db.prepare("DELETE FROM security_events WHERE seq = 9").run();
			});
		});
		expect(await backupCode(attempt(gap))).toBe("CHAIN_CORRUPT");

		// A manifest that disagrees with the database heads.
		const lying = await damagedCopy(snapshot, "lying", () => undefined);
		const manifest = JSON.parse(readFileSync(lying.manifestPath, "utf8")) as {
			archiveCount: number;
		};
		manifest.archiveCount += 1;
		writeFileSync(lying.manifestPath, JSON.stringify(manifest));
		expect(await backupCode(attempt(lying))).toBe("MANIFEST_INVALID");

		// A manifest that is not JSON, and one with an unknown field.
		writeFileSync(lying.manifestPath, "not json");
		expect(await backupCode(attempt(lying))).toBe("MANIFEST_INVALID");
		writeFileSync(
			lying.manifestPath,
			JSON.stringify({
				...JSON.parse(readFileSync(snapshot.manifestPath, "utf8")),
				extra: true,
			}),
		);
		expect(await backupCode(attempt(lying))).toBe("MANIFEST_INVALID");

		expect(readFileSync(target, "utf8")).toBe("keep me");
		expect(readdirSync(dir)).toEqual(["state.sqlite"]);
	});

	it("rejects a backup whose schema_version is wrong or missing", async () => {
		const { snapshot } = await seededBackup();
		const dir = join(base, "restore-schema");
		mkdirSync(dir, { recursive: true });
		const target = join(dir, "state.sqlite");
		writeFileSync(target, "keep me");
		const attempt = (copy: Snapshot): Promise<unknown> =>
			restoreBackup({
				dbPath: copy.dbPath,
				manifestPath: copy.manifestPath,
				targetDbPath: target,
			});

		const missing = await damagedCopy(snapshot, "schema-missing", (path) => {
			withWritable(path, (db) => {
				db.prepare("DELETE FROM schema_version").run();
			});
		});
		expect(await backupCode(attempt(missing))).toBe("SCHEMA_VERSION_MISMATCH");

		const wrong = await damagedCopy(snapshot, "schema-two", (path) => {
			withWritable(path, (db) => {
				db.exec("PRAGMA ignore_check_constraints = ON");
				db.prepare("UPDATE schema_version SET version = 2").run();
			});
		});
		expect(await backupCode(attempt(wrong))).toBe("SCHEMA_VERSION_MISMATCH");

		expect(readFileSync(target, "utf8")).toBe("keep me");
	});

	it("aborts with LEASE_FENCE_LOST and no leftovers when the fence is taken over mid-backup", async () => {
		const world = await createWorld();
		await appendEvents(world, 4);
		const backups = join(world.aegisHome, "backups");

		const racing = createHotBackup({
			db: world.db,
			aegisHome: world.aegisHome,
			clock,
			lease: { ownerId: world.lease.ownerId, fence: world.lease.fence },
			hooks: { afterVerify: () => takeOver(world) },
		});
		expect(await backupCode(racing)).toBe("LEASE_FENCE_LOST");
		expect(existsSync(backups) ? readdirSync(backups) : []).toEqual([]);

		// The new owner is not the caller either: a stale caller is refused before any file is created.
		const stale = createHotBackup({
			db: world.db,
			aegisHome: world.aegisHome,
			clock,
			lease: { ownerId: world.lease.ownerId, fence: world.lease.fence },
		});
		expect(await backupCode(stale)).toBe("LEASE_FENCE_LOST");
		expect(existsSync(backups) ? readdirSync(backups) : []).toEqual([]);
	});

	it("refuses to overwrite an existing backup id and rejects unsafe ids", async () => {
		const world = await createWorld();
		await appendEvents(world, 3);
		const lease = { ownerId: world.lease.ownerId, fence: world.lease.fence };
		const first = await createHotBackup({
			db: world.db,
			aegisHome: world.aegisHome,
			clock,
			lease,
			backupId: "backup-fixed",
		});
		const before = readFileSync(first.dbPath);
		expect(
			await backupCode(
				createHotBackup({
					db: world.db,
					aegisHome: world.aegisHome,
					clock,
					lease,
					backupId: "backup-fixed",
				}),
			),
		).toBe("BACKUP_FAILED");
		expect(readFileSync(first.dbPath).equals(before)).toBe(true);
		expect(
			await backupCode(
				createHotBackup({
					db: world.db,
					aegisHome: world.aegisHome,
					clock,
					lease,
					backupId: "../escape",
				}),
			),
		).toBe("BACKUP_FAILED");
		expect(leftoverTmp(join(world.aegisHome, "backups"))).toEqual([]);
		expect(statSync(first.manifestPath).size).toBeGreaterThan(0);
	});
});
