import {
	closeSync,
	fsyncSync,
	openSync,
	readFileSync,
	statSync,
	writeSync,
} from "node:fs";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import {
	type SecurityEvent,
	validateSecurityEvent,
} from "../../core/src/artifacts.js";
import type { Clock, PreparedAuditAppend } from "../../core/src/contracts.js";
import {
	acquireLease,
	assertActiveLease,
	LEASE_HEARTBEAT_MS,
	renewLease,
	SqliteStateRepository,
	StoreError,
	type WriterLease,
} from "./store.js";

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

/** Fail-closed bound for the state database and for the JSONL mirror (128 MiB). */
export const MAX_STORAGE_BYTES = 128 * 1024 * 1024;

/** One link of the audit chain: SHA-256 public digest and private HMAC, 64 hex chars each. */
export type ChainLink = Pick<
	PreparedAuditAppend,
	"publicDigest" | "privateHmac"
>;

/**
 * Injected chain verifier. Key material and canonicalization belong to the
 * crypto units, so recovery only asks: "what link follows `previous` for
 * `event`?" and compares the answer with the committed row.
 */
export interface AuditChainVerifier {
	recompute(
		previous: ChainLink,
		event: SecurityEvent,
	): ChainLink | Promise<ChainLink>;
}

/** Injected mirror IO. `append` must be durable (fsync) before it returns. */
export interface MirrorIO {
	/** Size in bytes; 0 when the mirror does not exist yet. */
	size(): number;
	/** Whole mirror contents; empty when the mirror does not exist yet. */
	read(): Uint8Array;
	append(bytes: Uint8Array): void;
}

export type RecoveryBlockCode =
	| "LEDGER_HEAD_MISSING"
	| "LEDGER_SEQ_GAP"
	| "LEDGER_EVENT_INVALID"
	| "LEDGER_CHAIN_INVALID"
	| "LEDGER_HEAD_MISMATCH"
	| "MIRROR_DIVERGENT"
	| "MIRROR_AHEAD"
	| "STORAGE_BOUND_EXCEEDED";

export interface RecoveryBlock {
	code: RecoveryBlockCode;
	/** First offending sequence number, or null when the fault is not tied to one event. */
	seq: number | null;
	detail: string;
}

export interface RecoveryOptions {
	db: DatabaseSync;
	clock: Clock;
	ownerId: string;
	logId: string;
	mirror: MirrorIO;
	verifier: AuditChainVerifier;
	maxStorageBytes?: number;
}

export interface RecoveryReport {
	status: "READY" | "BLOCKED_RECOVERY";
	dispatchReady: boolean;
	exportReady: boolean;
	block: RecoveryBlock | null;
	lease: WriterLease;
	lastSeq: number;
	mirroredSeq: number;
	/** True when a partially written final mirror line was completed from its committed row. */
	repairedTruncatedLine: boolean;
	/** Whole lines appended after the last existing mirror line. */
	appendedMissingLines: number;
	appendedBytes: number;
	blockedContextIds: string[];
	/** ACTIVE contexts whose persisted state is unreadable and therefore could not be marked. */
	unblockableContextIds: string[];
	/** INTENT operations resolved to OUTCOME_UNKNOWN. They are never replayed. */
	outcomeUnknownOperationIds: string[];
}

export type RecoveryErrorCode =
	| "INVALID_INPUT"
	| "RECOVERY_BLOCKED"
	| "CONCURRENT_WRITE";

export class RecoveryError extends Error {
	readonly code: RecoveryErrorCode;

	constructor(
		code: RecoveryErrorCode,
		message: string,
		options?: ErrorOptions,
	) {
		super(message, options);
		this.name = "RecoveryError";
		this.code = code;
	}
}

/** Throws unless startup recovery verified the mirror and left recovery unblocked. */
export function assertRecoveryReady(
	report: RecoveryReport,
	purpose: "dispatch" | "export",
): void {
	const ready =
		purpose === "dispatch" ? report.dispatchReady : report.exportReady;
	if (ready) return;
	const why =
		report.block === null ? "recovery is not verified" : report.block.code;
	throw new RecoveryError("RECOVERY_BLOCKED", `${purpose} refused: ${why}`);
}

/* ------------------------------------------------------------------ */
/* Mirror line format and file-backed IO                               */
/* ------------------------------------------------------------------ */

const GENESIS_HEX = "0".repeat(64);
const GENESIS: ChainLink = {
	publicDigest: GENESIS_HEX,
	privateHmac: GENESIS_HEX,
};
const EVENT_BATCH_SQL_LIMIT = 256;
const EMPTY = Buffer.alloc(0);

/** One JSONL mirror line: `{event,publicDigest,privateHmac}` plus a newline. */
export function serializeMirrorLine(
	event: SecurityEvent,
	link: ChainLink,
): string {
	return `${JSON.stringify({
		event,
		publicDigest: link.publicDigest,
		privateHmac: link.privateHmac,
	})}\n`;
}

function isMissingFile(error: unknown): boolean {
	return (
		error instanceof Error && (error as NodeJS.ErrnoException).code === "ENOENT"
	);
}

/** Real-file mirror IO. Absence is reported as an empty mirror and never created by reads. */
export function fileMirrorIO(path: string): MirrorIO {
	return {
		size(): number {
			try {
				return statSync(path).size;
			} catch (error) {
				if (isMissingFile(error)) return 0;
				throw error;
			}
		},
		read(): Uint8Array {
			try {
				return readFileSync(path);
			} catch (error) {
				if (isMissingFile(error)) return new Uint8Array(0);
				throw error;
			}
		},
		append(bytes: Uint8Array): void {
			const fd = openSync(path, "a", 0o600);
			try {
				let written = 0;
				while (written < bytes.length) {
					written += writeSync(fd, bytes, written, bytes.length - written);
				}
				fsyncSync(fd);
			} finally {
				closeSync(fd);
			}
		},
	};
}

/* ------------------------------------------------------------------ */
/* SQL (constant, prepared) and row helpers                            */
/* ------------------------------------------------------------------ */

const SQL = {
	selectHead:
		"SELECT last_seq, public_digest, private_hmac, mirrored_seq FROM audit_heads WHERE log_id = ?",
	eventsAfter: `SELECT seq, event_id, event_json, public_digest, private_hmac FROM security_events WHERE log_id = ? AND seq > ? ORDER BY seq LIMIT ${EVENT_BATCH_SQL_LIMIT}`,
	advanceMirrored:
		"UPDATE audit_heads SET mirrored_seq = ? WHERE log_id = ? AND last_seq = ? AND public_digest = ? AND private_hmac = ?",
	selectIntent:
		"SELECT operation_id FROM operations WHERE status = 'INTENT' ORDER BY operation_id",
	markUnknown:
		"UPDATE operations SET status = 'OUTCOME_UNKNOWN', completed_at_utc = ? WHERE operation_id = ? AND status = 'INTENT'",
	selectActiveContexts:
		"SELECT context_id FROM contexts WHERE status = 'ACTIVE' ORDER BY context_id",
	pageCount: "PRAGMA page_count",
	pageSize: "PRAGMA page_size",
} as const;

type Row = Record<string, SQLOutputValue>;

function corrupt(column: string): StoreError {
	return new StoreError(
		"STORE_CORRUPT",
		`stored column ${column} is malformed`,
	);
}

function colText(row: Row, key: string): string {
	const value = row[key];
	if (typeof value !== "string") throw corrupt(key);
	return value;
}

function colInt(row: Row, key: string): number {
	const value = row[key];
	if (typeof value !== "number" || !Number.isSafeInteger(value)) {
		throw corrupt(key);
	}
	return value;
}

interface HeadRow {
	lastSeq: number;
	publicDigest: string;
	privateHmac: string;
	mirroredSeq: number;
}

function readHead(db: DatabaseSync, logId: string): HeadRow | null {
	const row = db.prepare(SQL.selectHead).get(logId);
	if (row === undefined) return null;
	return {
		lastSeq: colInt(row, "last_seq"),
		publicDigest: colText(row, "public_digest"),
		privateHmac: colText(row, "private_hmac"),
		mirroredSeq: colInt(row, "mirrored_seq"),
	};
}

function databaseBytes(db: DatabaseSync): number {
	const pages = db.prepare(SQL.pageCount).get();
	const size = db.prepare(SQL.pageSize).get();
	if (pages === undefined || size === undefined) throw corrupt("page_count");
	return colInt(pages, "page_count") * colInt(size, "page_size");
}

function inImmediate<T>(db: DatabaseSync, work: () => T): T {
	db.exec("BEGIN IMMEDIATE");
	try {
		const result = work();
		db.exec("COMMIT");
		return result;
	} catch (error) {
		if (db.isTransaction) db.exec("ROLLBACK");
		throw error;
	}
}

function invalidInput(message: string): never {
	throw new RecoveryError("INVALID_INPUT", message);
}

function sameLink(a: ChainLink, b: ChainLink): boolean {
	return a.publicDigest === b.publicDigest && a.privateHmac === b.privateHmac;
}

function blocked(
	code: RecoveryBlockCode,
	seq: number | null,
	detail: string,
): RecoveryBlock {
	return { code, seq, detail };
}

/* ------------------------------------------------------------------ */
/* Lease keeper: heartbeat through the store's renewLease              */
/* ------------------------------------------------------------------ */

interface LeaseKeeper {
	lease: WriterLease;
	renewedAtMs: number;
}

function keepLeaseAlive(
	db: DatabaseSync,
	clock: Clock,
	keeper: LeaseKeeper,
): void {
	const now = clock.monotonicMs();
	if (now - keeper.renewedAtMs < LEASE_HEARTBEAT_MS) return;
	keeper.lease = renewLease(db, clock, keeper.lease);
	keeper.renewedAtMs = now;
}

/* ------------------------------------------------------------------ */
/* Ledger and mirror inspection (read-only)                            */
/* ------------------------------------------------------------------ */

interface Inspection {
	block: RecoveryBlock | null;
	head: HeadRow | null;
	repairBytes: Buffer;
	repairedTruncatedLine: boolean;
	appendedMissingLines: number;
}

interface InspectionInput {
	db: DatabaseSync;
	clock: Clock;
	logId: string;
	mirror: MirrorIO;
	verifier: AuditChainVerifier;
	maxStorageBytes: number;
	keeper: LeaseKeeper;
}

function stopped(head: HeadRow | null, block: RecoveryBlock): Inspection {
	return {
		block,
		head,
		repairBytes: EMPTY,
		repairedTruncatedLine: false,
		appendedMissingLines: 0,
	};
}

async function inspect(input: InspectionInput): Promise<Inspection> {
	const { db, clock, logId, mirror, verifier, maxStorageBytes, keeper } = input;
	const head = readHead(db, logId);
	if (head === null) {
		return stopped(
			null,
			blocked("LEDGER_HEAD_MISSING", null, "audit head is absent"),
		);
	}
	if (databaseBytes(db) > maxStorageBytes) {
		return stopped(
			head,
			blocked(
				"STORAGE_BOUND_EXCEEDED",
				null,
				"state database exceeds the storage bound",
			),
		);
	}
	if (mirror.size() > maxStorageBytes) {
		return stopped(
			head,
			blocked(
				"STORAGE_BOUND_EXCEEDED",
				null,
				"audit mirror exceeds the storage bound",
			),
		);
	}
	const raw = mirror.read();
	if (raw.length > maxStorageBytes) {
		return stopped(
			head,
			blocked(
				"STORAGE_BOUND_EXCEEDED",
				null,
				"audit mirror exceeds the storage bound",
			),
		);
	}
	const existing = Buffer.from(raw.buffer, raw.byteOffset, raw.byteLength);

	let previous: ChainLink = GENESIS;
	let expectedSeq = 1;
	let offset = 0;
	let expectedBytes = 0;
	let mirrorEnded = false;
	let repairedTruncatedLine = false;
	let appendedMissingLines = 0;
	const pending: Buffer[] = [];

	let more = true;
	while (more) {
		const rows = db.prepare(SQL.eventsAfter).all(logId, expectedSeq - 1);
		more = rows.length === EVENT_BATCH_SQL_LIMIT;
		for (const row of rows) {
			const seq = colInt(row, "seq");
			if (seq !== expectedSeq) {
				return stopped(
					head,
					blocked(
						"LEDGER_SEQ_GAP",
						expectedSeq,
						`expected seq ${expectedSeq}, found ${seq}`,
					),
				);
			}
			const stored: ChainLink = {
				publicDigest: colText(row, "public_digest"),
				privateHmac: colText(row, "private_hmac"),
			};
			const event = parseCommittedEvent(row, logId, seq);
			if (event === null) {
				return stopped(
					head,
					blocked(
						"LEDGER_EVENT_INVALID",
						seq,
						"committed event is malformed or bound to another log position",
					),
				);
			}
			const recomputed = await verifier.recompute(previous, event);
			if (!sameLink(recomputed, stored)) {
				return stopped(
					head,
					blocked(
						"LEDGER_CHAIN_INVALID",
						seq,
						"public digest or private HMAC does not extend the chain",
					),
				);
			}

			const line = Buffer.from(serializeMirrorLine(event, stored), "utf8");
			expectedBytes += line.length;
			if (expectedBytes > maxStorageBytes) {
				return stopped(
					head,
					blocked(
						"STORAGE_BOUND_EXCEEDED",
						seq,
						"reconciled audit mirror would exceed the storage bound",
					),
				);
			}
			if (mirrorEnded) {
				pending.push(line);
				appendedMissingLines += 1;
			} else {
				const remaining = existing.length - offset;
				if (remaining >= line.length) {
					if (!line.equals(existing.subarray(offset, offset + line.length))) {
						return stopped(
							head,
							blocked(
								"MIRROR_DIVERGENT",
								seq,
								"an existing mirror line differs from the committed row",
							),
						);
					}
					offset += line.length;
				} else if (
					line.subarray(0, remaining).equals(existing.subarray(offset))
				) {
					mirrorEnded = true;
					pending.push(line.subarray(remaining));
					if (remaining > 0) repairedTruncatedLine = true;
					else appendedMissingLines += 1;
					offset = existing.length;
				} else {
					return stopped(
						head,
						blocked(
							"MIRROR_DIVERGENT",
							seq,
							"the mirror tail is not a prefix of the committed row",
						),
					);
				}
			}
			previous = stored;
			expectedSeq += 1;
			keepLeaseAlive(db, clock, keeper);
		}
	}

	if (head.lastSeq !== expectedSeq - 1 || !sameLink(head, previous)) {
		return stopped(
			head,
			blocked(
				"LEDGER_HEAD_MISMATCH",
				null,
				"audit head differs from the final committed event",
			),
		);
	}
	if (!mirrorEnded && offset < existing.length) {
		return stopped(
			head,
			blocked(
				"MIRROR_AHEAD",
				null,
				"mirror holds bytes beyond the committed ledger",
			),
		);
	}
	return {
		block: null,
		head,
		repairBytes: Buffer.concat(pending),
		repairedTruncatedLine,
		appendedMissingLines,
	};
}

/** Parses and validates one committed row; null when it cannot be trusted as event `seq` of `logId`. */
function parseCommittedEvent(
	row: Row,
	logId: string,
	seq: number,
): SecurityEvent | null {
	let parsed: unknown;
	try {
		parsed = JSON.parse(colText(row, "event_json"));
	} catch (error) {
		if (error instanceof SyntaxError) return null;
		throw error;
	}
	const checked = validateSecurityEvent(parsed);
	if (!checked.ok) return null;
	const event = checked.value;
	if (
		event.logId !== logId ||
		event.seq !== seq ||
		event.event_id !== colText(row, "event_id")
	) {
		return null;
	}
	return event;
}

/* ------------------------------------------------------------------ */
/* Fenced finalization                                                 */
/* ------------------------------------------------------------------ */

/**
 * One BEGIN IMMEDIATE transaction under the held lease: advance mirrored_seq
 * only for a verified mirror, and resolve every unfinished INTENT to
 * OUTCOME_UNKNOWN. Nothing is re-dispatched.
 */
function finalize(
	db: DatabaseSync,
	clock: Clock,
	lease: WriterLease,
	logId: string,
	verifiedHead: HeadRow | null,
): string[] {
	return inImmediate(db, () => {
		const now = clock.nowUtc();
		assertActiveLease(db, lease.ownerId, lease.fence, now);
		if (verifiedHead !== null) {
			const advanced = db
				.prepare(SQL.advanceMirrored)
				.run(
					verifiedHead.lastSeq,
					logId,
					verifiedHead.lastSeq,
					verifiedHead.publicDigest,
					verifiedHead.privateHmac,
				);
			if (Number(advanced.changes) !== 1) {
				throw new RecoveryError(
					"CONCURRENT_WRITE",
					"audit head changed during recovery",
				);
			}
		}
		const ids = db
			.prepare(SQL.selectIntent)
			.all()
			.map((row) => colText(row, "operation_id"));
		for (const id of ids) {
			db.prepare(SQL.markUnknown).run(now, id);
		}
		return ids;
	});
}

interface ContextBlocking {
	blocked: string[];
	unblockable: string[];
}

/** Marks every ACTIVE context BLOCKED_RECOVERY through the store's fenced saveContext. */
async function blockActiveContexts(
	db: DatabaseSync,
	repository: SqliteStateRepository,
): Promise<ContextBlocking> {
	const result: ContextBlocking = { blocked: [], unblockable: [] };
	const ids = db
		.prepare(SQL.selectActiveContexts)
		.all()
		.map((row) => colText(row, "context_id"));
	for (const id of ids) {
		try {
			const context = await repository.loadContext(id);
			await repository.saveContext(
				{
					...context,
					status: "BLOCKED_RECOVERY",
					contextVersion: context.contextVersion + 1,
				},
				context.contextVersion,
			);
			result.blocked.push(id);
		} catch (error) {
			if (error instanceof StoreError && error.code === "CONTEXT_INVALID") {
				result.unblockable.push(id);
			} else {
				throw error;
			}
		}
	}
	return result;
}

/* ------------------------------------------------------------------ */
/* Startup recovery                                                    */
/* ------------------------------------------------------------------ */

function validateOptions(options: RecoveryOptions): number {
	if (typeof options.ownerId !== "string" || options.ownerId.length === 0) {
		invalidInput("ownerId must be a non-empty string");
	}
	if (typeof options.logId !== "string" || options.logId.length === 0) {
		invalidInput("logId must be a non-empty string");
	}
	const bound = options.maxStorageBytes ?? MAX_STORAGE_BYTES;
	if (!Number.isSafeInteger(bound) || bound < 1) {
		invalidInput("maxStorageBytes must be a positive safe integer");
	}
	return bound;
}

/**
 * Startup recovery. Acquires the single-writer lease through the store, verifies the
 * authoritative SQLite ledger, reconciles the JSONL mirror (repair only a truncated final
 * line or a missing suffix), blocks every ACTIVE context on any other fault, and never
 * re-executes an unfinished INTENT. IO faults reject instead of reporting readiness.
 */
export async function recoverStartup(
	options: RecoveryOptions,
): Promise<RecoveryReport> {
	const maxStorageBytes = validateOptions(options);
	const { db, clock, logId, mirror, verifier } = options;

	const acquired = acquireLease(db, clock, options.ownerId);
	const keeper: LeaseKeeper = {
		lease: acquired,
		renewedAtMs: clock.monotonicMs(),
	};
	const repository = new SqliteStateRepository(db, clock, () => ({
		ownerId: acquired.ownerId,
		fence: acquired.fence,
	}));

	const inspection = await inspect({
		db,
		clock,
		logId,
		mirror,
		verifier,
		maxStorageBytes,
		keeper,
	});
	const { block, head } = inspection;
	const ready = block === null;
	if (ready && inspection.repairBytes.length > 0) {
		assertActiveLease(
			db,
			keeper.lease.ownerId,
			keeper.lease.fence,
			clock.nowUtc(),
		);
		mirror.append(inspection.repairBytes);
	}

	keepLeaseAlive(db, clock, keeper);
	const outcomeUnknownOperationIds = finalize(
		db,
		clock,
		keeper.lease,
		logId,
		ready ? head : null,
	);
	const contexts: ContextBlocking = ready
		? { blocked: [], unblockable: [] }
		: await blockActiveContexts(db, repository);

	return {
		status: ready ? "READY" : "BLOCKED_RECOVERY",
		dispatchReady: ready,
		exportReady: ready,
		block,
		lease: keeper.lease,
		lastSeq: head?.lastSeq ?? 0,
		mirroredSeq: ready ? (head?.lastSeq ?? 0) : (head?.mirroredSeq ?? 0),
		repairedTruncatedLine: ready && inspection.repairedTruncatedLine,
		appendedMissingLines: ready ? inspection.appendedMissingLines : 0,
		appendedBytes: ready ? inspection.repairBytes.length : 0,
		blockedContextIds: contexts.blocked,
		unblockableContextIds: contexts.unblockable,
		outcomeUnknownOperationIds,
	};
}
