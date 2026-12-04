/**
 * Audit-log storage rotation (SYSTEM_ARCHITECTURE §3.7, execution unit 14-03).
 *
 * When the state database plus its JSONL mirror grow past a threshold, the
 * oldest contiguous prefix of `security_events` is moved into a gzip NDJSON
 * segment under `AEGIS_HOME/archives`, bound by an Ed25519 checkpoint, and only
 * then pruned. Nothing is deleted before the archive is on disk, read back,
 * hashed, signed and self-verified.
 *
 * Order, each step fail-closed:
 *  1. writer lease is ours (owner, fence, unexpired)
 *  2. the prefix starts exactly after the last archived seq and has no gap
 *  3. the public digest chain is recomputed from the previous segment head
 *  4. the segment is written to a unique `.tmp` file (failure leaves the DB and
 *     the mirror untouched)
 *  5. the `.tmp` bytes are read back: SHA-256, gunzip, line count, content hash
 *  6. a checkpoint is signed under the RECEIPT domain and verified again
 *  7. inside one `BEGIN IMMEDIATE`: lease re-check, archive rename, segment row
 *     insert, prefix delete, rewritten mirror staged; then COMMIT, then the
 *     staged mirror replaces the old one
 *
 * The rewritten mirror is installed after COMMIT, never before. A crash between
 * the two leaves a mirror that is a superset of the database, which loses
 * nothing and is trimmed by the next rotation.
 *
 * The private HMAC chain needs `K_log`, which this module never holds. It is
 * archived verbatim next to each event and stays verifiable by the audit module
 * that owns the key. This module verifies the public digest chain only.
 */
import { randomBytes } from "node:crypto";
import {
	closeSync,
	fsyncSync,
	mkdirSync,
	openSync,
	readFileSync,
	renameSync,
	rmSync,
	statSync,
	writeSync,
} from "node:fs";
import { join } from "node:path";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import { gunzipSync, gzipSync } from "node:zlib";
import {
	type SecurityEvent,
	type Signature,
	validateArchiveSegmentRecord,
	validateSecurityEvent,
} from "../../core/src/artifacts.js";
import { sha256 } from "../../core/src/canonical.js";
import type {
	ArchiveSegmentRecord,
	Clock,
	JsonValue,
} from "../../core/src/contracts.js";
import {
	constantTimeEqual,
	DOMAINS,
	signDomainPayload,
	verifyDomainPayload,
} from "../../core/src/crypto.js";
import { computePublicDigest, GENESIS_HEX } from "./audit.js";
import { assertActiveLease, type LeaseIdentity, StoreError } from "./store.js";

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

/** Default rotation threshold for database plus mirror: 96 MiB. */
export const DEFAULT_ROTATION_THRESHOLD_BYTES = 96 * 1024 * 1024;
/**
 * Newest events that always stay in `security_events`. The audit chain reads
 * the head event and its predecessor to extend the chain, so two must remain.
 */
export const DEFAULT_RETAIN_TAIL_EVENTS = 2;

export type StorageLifecycleErrorCode =
	| "THRESHOLD_INVALID"
	| "LEASE_FENCE_LOST"
	| "SEQUENCE_GAP"
	| "ARCHIVE_WRITE_FAILED"
	| "ARCHIVE_VERIFY_FAILED"
	| "CHAIN_MISMATCH"
	| "INVALID_RECORD"
	| "NOTHING_TO_ROTATE";

export class StorageLifecycleError extends Error {
	readonly code: StorageLifecycleErrorCode;

	constructor(
		code: StorageLifecycleErrorCode,
		message: string,
		options?: ErrorOptions,
	) {
		super(`${code}: ${message}`, options);
		this.name = "StorageLifecycleError";
		this.code = code;
	}
}

/** Receipt-role signing key. `keyId` is the SHA-256 of `spki`. */
export interface ArchiveSigner {
	keyId: string;
	privateKey: CryptoKey;
	spki: Uint8Array;
}

type CheckpointPayload = {
	schemaVersion: 1;
	segmentId: string;
	logId: string;
	firstSeq: number;
	lastSeq: number;
	eventCount: number;
	prevDigest: string;
	headDigest: string;
	archiveSha256: string;
	createdAtUtc: string;
	keyId: string;
};

/** Signed binding of one archive segment. The signature covers every other field. */
export type SegmentCheckpoint = CheckpointPayload & { signature: Signature };

export interface RotateHooks {
	/** Runs after the segment is signed and before the final transaction. */
	beforeCommit?: () => void | Promise<void>;
}

export interface RotateStorageOptions {
	db: DatabaseSync;
	aegisHome: string;
	logId: string;
	/** JSONL mirror that is rewritten to the surviving suffix. */
	mirrorPath: string;
	clock: Clock;
	lease: LeaseIdentity;
	signer: ArchiveSigner;
	thresholdBytes?: number;
	retainTail?: number;
	/** Rotate even below the threshold. */
	force?: boolean;
	hooks?: RotateHooks;
}

export type RotationResult =
	| { rotated: false; activeBytes: number; thresholdBytes: number }
	| {
			rotated: true;
			activeBytesBefore: number;
			record: ArchiveSegmentRecord;
			checkpoint: SegmentCheckpoint;
			archivePath: string;
			prunedEvents: number;
	  };

export interface VerifyArchiveOptions {
	aegisHome: string;
	record: ArchiveSegmentRecord;
	checkpoint: SegmentCheckpoint;
	/** Pinned signer SPKI. It never comes from the archive. */
	spki: Uint8Array;
}

export interface LedgerHeadSummary {
	logId: string;
	lastSeq: number;
	publicDigest: string;
}

export interface LedgerSummary {
	heads: LedgerHeadSummary[];
	archiveCount: number;
}

/* ------------------------------------------------------------------ */
/* Constants and low-level helpers                                     */
/* ------------------------------------------------------------------ */

const ROW_BATCH = 256;
const HEX_64 = /^[0-9a-f]{64}$/u;
const LOG_ID_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9_-])?$/u;
const ARCHIVE_DIR = "archives";
const LINE_KEYS = ["seq", "event", "publicDigest", "privateHmac"] as const;
const CHECKPOINT_KEYS = [
	"schemaVersion",
	"segmentId",
	"logId",
	"firstSeq",
	"lastSeq",
	"eventCount",
	"prevDigest",
	"headDigest",
	"archiveSha256",
	"createdAtUtc",
	"keyId",
	"signature",
] as const;
const SIGNATURE_KEYS = ["algorithm", "keyId", "valueBase64url"] as const;

const SQL = {
	pageCount: "PRAGMA page_count",
	pageSize: "PRAGMA page_size",
	selectHead: "SELECT last_seq FROM audit_heads WHERE log_id = ?",
	selectLastSegment:
		"SELECT last_seq, head_digest FROM archive_segments WHERE log_id = ? ORDER BY last_seq DESC LIMIT 1",
	selectRows:
		"SELECT seq, event_id, event_json, public_digest, private_hmac FROM security_events WHERE log_id = ? AND seq > ? AND seq <= ? ORDER BY seq LIMIT ?",
	insertSegment:
		"INSERT INTO archive_segments(segment_id, log_id, first_seq, last_seq, head_digest, archive_sha256, archive_rel_path, checkpoint_json, created_at_utc) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
	deleteRange:
		"DELETE FROM security_events WHERE log_id = ? AND seq BETWEEN ? AND ?",
	listHeads:
		"SELECT log_id, last_seq, public_digest FROM audit_heads ORDER BY log_id",
	listSegments:
		"SELECT segment_id, first_seq, last_seq, head_digest, archive_sha256, checkpoint_json FROM archive_segments WHERE log_id = ? ORDER BY first_seq",
} as const;

type Row = Record<string, SQLOutputValue>;

function fail(
	code: StorageLifecycleErrorCode,
	message: string,
	cause?: unknown,
): never {
	throw new StorageLifecycleError(
		code,
		message,
		cause === undefined ? undefined : { cause },
	);
}

function colText(row: Row, key: string): string {
	const value = row[key];
	if (typeof value !== "string") {
		return fail("INVALID_RECORD", `column ${key} is not text`);
	}
	return value;
}

function colInt(row: Row, key: string): number {
	const value = row[key];
	if (typeof value !== "number" || !Number.isSafeInteger(value)) {
		return fail("INVALID_RECORD", `column ${key} is not a safe integer`);
	}
	return value;
}

function colHex(row: Row, key: string): string {
	const value = colText(row, key);
	if (!HEX_64.test(value)) {
		return fail("INVALID_RECORD", `column ${key} is not a 64-character digest`);
	}
	return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactKeys(
	value: Record<string, unknown>,
	keys: readonly string[],
): boolean {
	const own = Object.keys(value);
	return (
		own.length === keys.length && keys.every((key) => Object.hasOwn(value, key))
	);
}

function requireLogId(logId: unknown): string {
	if (typeof logId !== "string" || !LOG_ID_PATTERN.test(logId)) {
		return fail(
			"INVALID_RECORD",
			"logId must be a short file-name-safe identifier",
		);
	}
	return logId;
}

/** Durable write: every byte is written and fsynced before the descriptor closes. */
export function writeFileDurable(path: string, bytes: Uint8Array): void {
	const fd = openSync(path, "w", 0o600);
	try {
		let written = 0;
		while (written < bytes.length) {
			written += writeSync(fd, bytes, written, bytes.length - written);
		}
		fsyncSync(fd);
	} finally {
		closeSync(fd);
	}
}

/** Removes `path` when it exists. Other failures propagate. */
export function discardFile(path: string): void {
	try {
		rmSync(path, { force: true, maxRetries: 3 });
	} catch (error) {
		const code = (error as NodeJS.ErrnoException).code;
		// On POSIX, unlinking under a non-directory parent raises ENOTDIR.
		if (code === "ENOENT" || code === "ENOTDIR") {
			return;
		}
		throw error;
	}
}

/** Unique sibling name so concurrent writers never share a temp file. */
function tempName(path: string): string {
	return `${path}.${randomBytes(6).toString("hex")}.tmp`;
}

/** True only while the caller still owns the unexpired writer lease. */
export function holdsWriterLease(
	db: DatabaseSync,
	lease: LeaseIdentity,
	clock: Clock,
): boolean {
	try {
		assertActiveLease(db, lease.ownerId, lease.fence, clock.nowUtc());
		return true;
	} catch (error) {
		if (error instanceof StoreError && error.code === "LEASE_INVALID") {
			return false;
		}
		throw error;
	}
}

function pragmaInt(db: DatabaseSync, sql: string, column: string): number {
	const row = db.prepare(sql).get();
	const value = row?.[column];
	if (typeof value !== "number" || !Number.isSafeInteger(value)) {
		return fail("INVALID_RECORD", `${column} is unavailable`);
	}
	return value;
}

function fileSize(path: string): number {
	return statSync(path, { throwIfNoEntry: false })?.size ?? 0;
}

/** Database pages plus the JSONL mirror: the bytes rotation is meant to bound. */
function activeStorageBytes(db: DatabaseSync, mirrorPath: string): number {
	const pages = pragmaInt(db, SQL.pageCount, "page_count");
	const pageSize = pragmaInt(db, SQL.pageSize, "page_size");
	return pages * pageSize + fileSize(mirrorPath);
}

/* ------------------------------------------------------------------ */
/* Chain walk                                                          */
/* ------------------------------------------------------------------ */

interface ChainedRow {
	seq: number;
	event: SecurityEvent;
	publicDigest: string;
	privateHmac: string;
}

function readChainedRow(raw: Row, logId: string): ChainedRow {
	const seq = colInt(raw, "seq");
	let parsed: unknown;
	try {
		parsed = JSON.parse(colText(raw, "event_json"));
	} catch (error) {
		return fail("INVALID_RECORD", `event ${seq} is not valid JSON`, error);
	}
	const checked = validateSecurityEvent(parsed);
	if (!checked.ok) {
		return fail("INVALID_RECORD", `event ${seq} is malformed`);
	}
	const event = checked.value;
	if (
		event.logId !== logId ||
		event.seq !== seq ||
		event.event_id !== colText(raw, "event_id")
	) {
		return fail("INVALID_RECORD", `event ${seq} is bound to another position`);
	}
	return {
		seq,
		event,
		publicDigest: colHex(raw, "public_digest"),
		privateHmac: colHex(raw, "private_hmac"),
	};
}

interface WalkEnd {
	lastSeq: number;
	digest: string;
}

/**
 * Walks `security_events` for `logId` over `(afterSeq, uptoSeq]`, requiring
 * consecutive sequence numbers and a public digest chain that starts at
 * `startDigest`. Stops without error when the rows run out early; callers
 * compare the returned `lastSeq` with what they expected.
 */
async function walkEvents(
	db: DatabaseSync,
	logId: string,
	afterSeq: number,
	uptoSeq: number,
	startDigest: string,
	visit: (row: ChainedRow) => void,
): Promise<WalkEnd> {
	let cursor = afterSeq;
	let digest = startDigest;
	while (cursor < uptoSeq) {
		const rows = db
			.prepare(SQL.selectRows)
			.all(logId, cursor, uptoSeq, ROW_BATCH);
		if (rows.length === 0) break;
		for (const raw of rows) {
			const row = readChainedRow(raw, logId);
			if (row.seq !== cursor + 1) {
				fail(
					"SEQUENCE_GAP",
					`expected seq ${cursor + 1} but found ${row.seq} in ${logId}`,
				);
			}
			const expected = await computePublicDigest(digest, row.event);
			if (!constantTimeEqual(expected, row.publicDigest)) {
				fail("CHAIN_MISMATCH", `event ${row.seq} does not extend the chain`);
			}
			visit(row);
			cursor = row.seq;
			digest = expected;
		}
	}
	return { lastSeq: cursor, digest };
}

/* ------------------------------------------------------------------ */
/* Checkpoint parsing                                                  */
/* ------------------------------------------------------------------ */

function isSignature(value: unknown): value is Signature {
	return (
		isRecord(value) &&
		hasExactKeys(value, SIGNATURE_KEYS) &&
		value.algorithm === "Ed25519" &&
		typeof value.keyId === "string" &&
		typeof value.valueBase64url === "string"
	);
}

function isPositiveInt(value: unknown): value is number {
	return typeof value === "number" && Number.isSafeInteger(value) && value >= 1;
}

function isHex64(value: unknown): value is string {
	return typeof value === "string" && HEX_64.test(value);
}

/** Strict, closed-schema parse of a stored or received checkpoint. */
export function parseSegmentCheckpoint(value: unknown): SegmentCheckpoint {
	if (!isRecord(value) || !hasExactKeys(value, CHECKPOINT_KEYS)) {
		return fail("INVALID_RECORD", "checkpoint must be a closed object");
	}
	const ok =
		value.schemaVersion === 1 &&
		typeof value.segmentId === "string" &&
		typeof value.logId === "string" &&
		isPositiveInt(value.firstSeq) &&
		isPositiveInt(value.lastSeq) &&
		value.lastSeq >= value.firstSeq &&
		isPositiveInt(value.eventCount) &&
		isHex64(value.prevDigest) &&
		isHex64(value.headDigest) &&
		isHex64(value.archiveSha256) &&
		typeof value.createdAtUtc === "string" &&
		typeof value.keyId === "string" &&
		isSignature(value.signature);
	if (!ok) {
		return fail("INVALID_RECORD", "checkpoint fields are malformed");
	}
	return value as SegmentCheckpoint;
}

function checkpointPayload(checkpoint: SegmentCheckpoint): CheckpointPayload {
	const { signature: _signature, ...payload } = checkpoint;
	return payload;
}

/* ------------------------------------------------------------------ */
/* Ledger continuity (used by rotation tests and by backups)            */
/* ------------------------------------------------------------------ */

async function verifyLogContinuity(
	db: DatabaseSync,
	head: Row,
): Promise<{ summary: LedgerHeadSummary; segments: number }> {
	const logId = colText(head, "log_id");
	const lastSeq = colInt(head, "last_seq");
	const publicDigest = colHex(head, "public_digest");
	let archivedThrough = 0;
	let digest = GENESIS_HEX;
	let segments = 0;
	for (const segment of db.prepare(SQL.listSegments).all(logId)) {
		const first = colInt(segment, "first_seq");
		const last = colInt(segment, "last_seq");
		if (first !== archivedThrough + 1) {
			fail(
				"SEQUENCE_GAP",
				`archive of ${logId} jumps from ${archivedThrough} to ${first}`,
			);
		}
		let stored: unknown;
		try {
			stored = JSON.parse(colText(segment, "checkpoint_json"));
		} catch (error) {
			return fail("INVALID_RECORD", "stored checkpoint is not JSON", error);
		}
		const checkpoint = parseSegmentCheckpoint(stored);
		const consistent =
			checkpoint.segmentId === colText(segment, "segment_id") &&
			checkpoint.logId === logId &&
			checkpoint.firstSeq === first &&
			checkpoint.lastSeq === last &&
			checkpoint.eventCount === last - first + 1 &&
			checkpoint.archiveSha256 === colHex(segment, "archive_sha256") &&
			checkpoint.headDigest === colHex(segment, "head_digest");
		if (!consistent) {
			fail("CHAIN_MISMATCH", `checkpoint of ${first}-${last} disagrees`);
		}
		if (checkpoint.prevDigest !== digest) {
			fail(
				"CHAIN_MISMATCH",
				`segment ${first}-${last} does not extend ${digest}`,
			);
		}
		archivedThrough = last;
		digest = checkpoint.headDigest;
		segments += 1;
	}
	const end = await walkEvents(
		db,
		logId,
		archivedThrough,
		Number.MAX_SAFE_INTEGER,
		digest,
		() => undefined,
	);
	if (end.lastSeq !== lastSeq) {
		fail(
			"SEQUENCE_GAP",
			`ledger of ${logId} ends at ${end.lastSeq} but the head says ${lastSeq}`,
		);
	}
	if (!constantTimeEqual(end.digest, publicDigest)) {
		fail("CHAIN_MISMATCH", `head digest of ${logId} differs from the ledger`);
	}
	return { summary: { logId, lastSeq, publicDigest }, segments };
}

/**
 * Verifies, for every log, that archived segments chain from genesis without a
 * gap, that the surviving events continue from the last segment, and that the
 * public digest chain ends at the stored head. Throws `StorageLifecycleError`.
 */
export async function verifyLedgerContinuity(
	db: DatabaseSync,
): Promise<LedgerSummary> {
	const heads: LedgerHeadSummary[] = [];
	let archiveCount = 0;
	for (const head of db.prepare(SQL.listHeads).all()) {
		const result = await verifyLogContinuity(db, head);
		heads.push(result.summary);
		archiveCount += result.segments;
	}
	return { heads, archiveCount };
}

/* ------------------------------------------------------------------ */
/* Mirror                                                              */
/* ------------------------------------------------------------------ */

/**
 * The mirror lines whose event `seq` is greater than `lastSeq`, or `null` when
 * the mirror does not exist. A partial or unparseable line is refused: rewriting
 * around it could silently drop an event.
 */
function retainedMirror(mirrorPath: string, lastSeq: number): string | null {
	if (statSync(mirrorPath, { throwIfNoEntry: false }) === undefined) {
		return null;
	}
	const text = readFileSync(mirrorPath, "utf8");
	if (text.length === 0) return "";
	const lines = text.split("\n");
	if (lines.pop() !== "") {
		return fail("INVALID_RECORD", "mirror ends in a partial line");
	}
	let kept = "";
	for (const line of lines) {
		let parsed: unknown;
		try {
			parsed = JSON.parse(line);
		} catch (error) {
			return fail("INVALID_RECORD", "mirror holds an unparseable line", error);
		}
		const event = isRecord(parsed) ? parsed.event : undefined;
		const seq = isRecord(event) ? event.seq : undefined;
		if (typeof seq !== "number" || !Number.isSafeInteger(seq)) {
			return fail("INVALID_RECORD", "mirror line has no event seq");
		}
		if (seq > lastSeq) kept += `${line}\n`;
	}
	return kept;
}

/* ------------------------------------------------------------------ */
/* Rotation                                                            */
/* ------------------------------------------------------------------ */

interface SegmentPlan {
	firstSeq: number;
	lastSeq: number;
	prevDigest: string;
}

function planSegment(
	db: DatabaseSync,
	logId: string,
	retainTail: number,
): SegmentPlan {
	const head = db.prepare(SQL.selectHead).get(logId);
	if (head === undefined) {
		return fail("INVALID_RECORD", `audit log ${logId} has no head`);
	}
	const previous = db.prepare(SQL.selectLastSegment).get(logId);
	const archivedThrough =
		previous === undefined ? 0 : colInt(previous, "last_seq");
	const prevDigest =
		previous === undefined ? GENESIS_HEX : colHex(previous, "head_digest");
	const lastSeq = colInt(head, "last_seq") - retainTail;
	if (lastSeq <= archivedThrough) {
		return fail(
			"NOTHING_TO_ROTATE",
			`no events beyond seq ${archivedThrough} may be archived`,
		);
	}
	return { firstSeq: archivedThrough + 1, lastSeq, prevDigest };
}

interface BuiltSegment {
	gz: Uint8Array;
	ndjson: Uint8Array;
	eventCount: number;
	headDigest: string;
}

async function buildSegment(
	db: DatabaseSync,
	logId: string,
	plan: SegmentPlan,
): Promise<BuiltSegment> {
	const lines: string[] = [];
	const end = await walkEvents(
		db,
		logId,
		plan.firstSeq - 1,
		plan.lastSeq,
		plan.prevDigest,
		(row) => {
			lines.push(
				`${JSON.stringify({ seq: row.seq, event: row.event, publicDigest: row.publicDigest, privateHmac: row.privateHmac })}\n`,
			);
		},
	);
	if (end.lastSeq !== plan.lastSeq) {
		fail(
			"SEQUENCE_GAP",
			`events of ${logId} end at ${end.lastSeq}, archive needs ${plan.lastSeq}`,
		);
	}
	const ndjson = Buffer.from(lines.join(""), "utf8");
	return {
		gz: gzipSync(ndjson),
		ndjson,
		eventCount: lines.length,
		headDigest: end.digest,
	};
}

function writeArchiveTemp(dir: string, tmpPath: string, gz: Uint8Array): void {
	try {
		mkdirSync(dir, { recursive: true, mode: 0o700 });
		writeFileDurable(tmpPath, gz);
	} catch (error) {
		discardFile(tmpPath);
		fail("ARCHIVE_WRITE_FAILED", "segment could not be written", error);
	}
}

/** Reads the temp file back and proves it decompresses to exactly what was serialized. */
async function verifyTempArchive(
	tmpPath: string,
	built: BuiltSegment,
): Promise<string> {
	try {
		const written = readFileSync(tmpPath);
		const archiveSha256 = await sha256(written);
		const plain = gunzipSync(written);
		const same =
			(await sha256(plain)) === (await sha256(built.ndjson)) &&
			plain.filter((byte) => byte === 0x0a).length === built.eventCount;
		if (!same) {
			return fail("ARCHIVE_VERIFY_FAILED", "round trip differs from source");
		}
		return archiveSha256;
	} catch (error) {
		if (error instanceof StorageLifecycleError) throw error;
		return fail("ARCHIVE_VERIFY_FAILED", "temp archive is unreadable", error);
	}
}

async function signCheckpoint(
	payload: CheckpointPayload,
	signer: ArchiveSigner,
): Promise<SegmentCheckpoint> {
	const signature = await signDomainPayload(
		DOMAINS.RECEIPT,
		payload satisfies JsonValue,
		signer.privateKey,
		signer.keyId,
	);
	const verdict = await verifyDomainPayload(
		DOMAINS.RECEIPT,
		payload satisfies JsonValue,
		signature,
		signer.spki,
	);
	if (!verdict.ok) {
		return fail(
			"ARCHIVE_VERIFY_FAILED",
			`checkpoint self-check: ${verdict.reason}`,
		);
	}
	return { ...payload, signature };
}

function rollback(db: DatabaseSync): void {
	if (db.isTransaction) db.exec("ROLLBACK");
}

interface CommitPlan {
	options: RotateStorageOptions;
	plan: SegmentPlan;
	record: ArchiveSegmentRecord;
	checkpoint: SegmentCheckpoint;
	eventCount: number;
	archiveTmp: string;
	archivePath: string;
}

/**
 * The only synchronous critical section: no `await` between BEGIN and the
 * mirror swap, so no other statement or mirror append on this connection can
 * interleave. Returns after the database, archive and mirror agree.
 */
function commitSegment(commit: CommitPlan): void {
	const { options, plan, record, checkpoint } = commit;
	const { db } = options;
	let stagedMirror: string | null = null;
	db.exec("BEGIN IMMEDIATE");
	try {
		if (!holdsWriterLease(db, options.lease, options.clock)) {
			fail("LEASE_FENCE_LOST", "writer lease changed before commit");
		}
		try {
			renameSync(commit.archiveTmp, commit.archivePath);
		} catch (error) {
			fail("ARCHIVE_WRITE_FAILED", "archive could not be finalized", error);
		}
		db.prepare(SQL.insertSegment).run(
			record.segmentId,
			record.logId,
			record.firstSeq,
			record.lastSeq,
			record.headDigest,
			record.archiveSha256,
			record.archiveRelPath,
			JSON.stringify(checkpoint),
			record.createdAtUtc,
		);
		const pruned = db
			.prepare(SQL.deleteRange)
			.run(options.logId, plan.firstSeq, plan.lastSeq);
		if (Number(pruned.changes) !== commit.eventCount) {
			fail("INVALID_RECORD", "pruned row count differs from the archive");
		}
		const retained = retainedMirror(options.mirrorPath, plan.lastSeq);
		if (retained !== null) {
			stagedMirror = tempName(options.mirrorPath);
			try {
				writeFileDurable(stagedMirror, Buffer.from(retained, "utf8"));
			} catch (error) {
				fail("ARCHIVE_WRITE_FAILED", "mirror could not be staged", error);
			}
		}
		db.exec("COMMIT");
	} catch (error) {
		rollback(db);
		if (stagedMirror !== null) discardFile(stagedMirror);
		throw error;
	}
	if (stagedMirror === null) return;
	try {
		renameSync(stagedMirror, options.mirrorPath);
	} catch (error) {
		discardFile(stagedMirror);
		fail(
			"ARCHIVE_WRITE_FAILED",
			"segment is committed but the mirror still holds archived lines; no event was lost",
			error,
		);
	}
}

function validateRotateOptions(options: RotateStorageOptions): {
	threshold: number;
	retainTail: number;
} {
	const threshold = options.thresholdBytes ?? DEFAULT_ROTATION_THRESHOLD_BYTES;
	if (!Number.isSafeInteger(threshold) || threshold < 1) {
		fail("THRESHOLD_INVALID", "thresholdBytes must be a positive integer");
	}
	const retainTail = options.retainTail ?? DEFAULT_RETAIN_TAIL_EVENTS;
	if (!Number.isSafeInteger(retainTail) || retainTail < 0) {
		fail("THRESHOLD_INVALID", "retainTail must be a non-negative integer");
	}
	requireLogId(options.logId);
	return { threshold, retainTail };
}

/**
 * Archives the oldest contiguous prefix of `options.logId` when the active
 * storage reaches `thresholdBytes` (or when `force` is set), then prunes it.
 * Either the whole sequence succeeds or the database and mirror are unchanged.
 */
export async function rotateStorageIfNeeded(
	options: RotateStorageOptions,
): Promise<RotationResult> {
	const { threshold, retainTail } = validateRotateOptions(options);
	const { db, logId } = options;
	const activeBytes = activeStorageBytes(db, options.mirrorPath);
	if (options.force !== true && activeBytes < threshold) {
		return { rotated: false, activeBytes, thresholdBytes: threshold };
	}
	if (!holdsWriterLease(db, options.lease, options.clock)) {
		fail("LEASE_FENCE_LOST", "caller does not hold the writer lease");
	}
	const plan = planSegment(db, logId, retainTail);
	retainedMirror(options.mirrorPath, plan.lastSeq);
	const built = await buildSegment(db, logId, plan);

	const name = `${logId}-${plan.firstSeq}-${plan.lastSeq}.jsonl.gz`;
	const archivePath = join(options.aegisHome, ARCHIVE_DIR, name);
	const archiveTmp = tempName(archivePath);
	writeArchiveTemp(join(options.aegisHome, ARCHIVE_DIR), archiveTmp, built.gz);
	try {
		const archiveSha256 = await verifyTempArchive(archiveTmp, built);
		const createdAtUtc = options.clock.nowUtc();
		const segmentId = `${logId}-${plan.firstSeq}-${plan.lastSeq}`;
		const checkpoint = await signCheckpoint(
			{
				schemaVersion: 1,
				segmentId,
				logId,
				firstSeq: plan.firstSeq,
				lastSeq: plan.lastSeq,
				eventCount: built.eventCount,
				prevDigest: plan.prevDigest,
				headDigest: built.headDigest,
				archiveSha256,
				createdAtUtc,
				keyId: options.signer.keyId,
			},
			options.signer,
		);
		const checked = validateArchiveSegmentRecord({
			schemaVersion: 1,
			segmentId,
			logId,
			firstSeq: plan.firstSeq,
			lastSeq: plan.lastSeq,
			headDigest: built.headDigest,
			archiveSha256,
			archiveRelPath: `${ARCHIVE_DIR}/${name}`,
			createdAtUtc,
		});
		if (!checked.ok) {
			return fail(
				"INVALID_RECORD",
				`segment record rejected: ${checked.reason}`,
			);
		}
		await options.hooks?.beforeCommit?.();
		commitSegment({
			options,
			plan,
			record: checked.value,
			checkpoint,
			eventCount: built.eventCount,
			archiveTmp,
			archivePath,
		});
		return {
			rotated: true,
			activeBytesBefore: activeBytes,
			record: checked.value,
			checkpoint,
			archivePath,
			prunedEvents: built.eventCount,
		};
	} finally {
		discardFile(archiveTmp);
	}
}

/* ------------------------------------------------------------------ */
/* Archive verification                                                */
/* ------------------------------------------------------------------ */

interface ArchiveLine {
	seq: number;
	event: SecurityEvent;
	publicDigest: string;
}

function parseArchiveLine(line: string): ArchiveLine {
	let parsed: unknown;
	try {
		parsed = JSON.parse(line);
	} catch (error) {
		return fail("ARCHIVE_VERIFY_FAILED", "archive line is not JSON", error);
	}
	if (!isRecord(parsed) || !hasExactKeys(parsed, LINE_KEYS)) {
		return fail("ARCHIVE_VERIFY_FAILED", "archive line is not a closed object");
	}
	const event = validateSecurityEvent(parsed.event);
	if (
		!event.ok ||
		!isPositiveInt(parsed.seq) ||
		!isHex64(parsed.publicDigest) ||
		!isHex64(parsed.privateHmac)
	) {
		return fail("ARCHIVE_VERIFY_FAILED", "archive line is malformed");
	}
	return {
		seq: parsed.seq,
		event: event.value,
		publicDigest: parsed.publicDigest,
	};
}

function checkpointMatchesRecord(
	record: ArchiveSegmentRecord,
	checkpoint: SegmentCheckpoint,
): boolean {
	return (
		checkpoint.segmentId === record.segmentId &&
		checkpoint.logId === record.logId &&
		checkpoint.firstSeq === record.firstSeq &&
		checkpoint.lastSeq === record.lastSeq &&
		checkpoint.eventCount === record.lastSeq - record.firstSeq + 1 &&
		checkpoint.headDigest === record.headDigest &&
		checkpoint.archiveSha256 === record.archiveSha256 &&
		checkpoint.createdAtUtc === record.createdAtUtc
	);
}

function readArchiveBytes(aegisHome: string, record: ArchiveSegmentRecord) {
	const prefix = `${ARCHIVE_DIR}/`;
	if (!record.archiveRelPath.startsWith(prefix)) {
		return fail("ARCHIVE_VERIFY_FAILED", "archive path leaves the archive dir");
	}
	const path = join(
		aegisHome,
		ARCHIVE_DIR,
		record.archiveRelPath.slice(prefix.length),
	);
	try {
		return readFileSync(path);
	} catch (error) {
		return fail("ARCHIVE_VERIFY_FAILED", "archive file is unreadable", error);
	}
}

/**
 * Verifies a stored segment end to end: file hash against the record,
 * checkpoint against the record, Ed25519 signature against the pinned key,
 * then every event's digest chain from the checkpoint's `prevDigest`.
 */
export async function verifyArchiveSegment(
	options: VerifyArchiveOptions,
): Promise<{ eventCount: number; headDigest: string }> {
	const { record, checkpoint } = options;
	const validated = validateArchiveSegmentRecord(record);
	if (!validated.ok) {
		return fail(
			"ARCHIVE_VERIFY_FAILED",
			`record rejected: ${validated.reason}`,
		);
	}
	requireLogId(record.logId);
	const bytes = readArchiveBytes(options.aegisHome, record);
	const actualSha = await sha256(bytes);
	if (!constantTimeEqual(actualSha, record.archiveSha256)) {
		return fail(
			"ARCHIVE_VERIFY_FAILED",
			"archive bytes differ from the record",
		);
	}
	if (!checkpointMatchesRecord(record, checkpoint)) {
		return fail("ARCHIVE_VERIFY_FAILED", "checkpoint differs from the record");
	}
	const verdict = await verifyDomainPayload(
		DOMAINS.RECEIPT,
		checkpointPayload(checkpoint) satisfies JsonValue,
		checkpoint.signature,
		options.spki,
	);
	if (!verdict.ok) {
		return fail(
			"ARCHIVE_VERIFY_FAILED",
			`signature rejected: ${verdict.reason}`,
		);
	}
	let plain: Buffer;
	try {
		plain = gunzipSync(bytes);
	} catch (error) {
		return fail("ARCHIVE_VERIFY_FAILED", "archive is not valid gzip", error);
	}
	const text = plain.toString("utf8");
	const lines = text.split("\n");
	if (lines.pop() !== "") {
		return fail("ARCHIVE_VERIFY_FAILED", "archive ends in a partial line");
	}
	if (lines.length !== checkpoint.eventCount) {
		return fail(
			"ARCHIVE_VERIFY_FAILED",
			"event count differs from the checkpoint",
		);
	}
	let digest = checkpoint.prevDigest;
	let expectedSeq = record.firstSeq;
	for (const line of lines) {
		const entry = parseArchiveLine(line);
		if (entry.seq !== expectedSeq || entry.event.seq !== expectedSeq) {
			return fail("ARCHIVE_VERIFY_FAILED", `archive skips seq ${expectedSeq}`);
		}
		if (entry.event.logId !== record.logId) {
			return fail("ARCHIVE_VERIFY_FAILED", "event belongs to another log");
		}
		digest = await computePublicDigest(digest, entry.event);
		if (!constantTimeEqual(digest, entry.publicDigest)) {
			return fail(
				"ARCHIVE_VERIFY_FAILED",
				`digest of seq ${expectedSeq} breaks`,
			);
		}
		expectedSeq += 1;
	}
	if (!constantTimeEqual(digest, record.headDigest)) {
		return fail(
			"ARCHIVE_VERIFY_FAILED",
			"archive head differs from the record",
		);
	}
	return { eventCount: lines.length, headDigest: digest };
}
