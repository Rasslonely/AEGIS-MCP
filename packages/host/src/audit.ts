/**
 * Private HMAC chain and public digest chain (SYSTEM_ARCHITECTURE §3.7,
 * execution unit 09-02).
 *
 * Per `logId` two independent chains start from 32 zero bytes:
 *
 *   d_i = SHA256(raw(d_(i-1)) || JCS(event_i))          public digest chain
 *   h_i = HMAC-SHA256(K_log, raw(h_(i-1)) || JCS(event_i))  private HMAC chain
 *
 * `raw(...)` is the 32-byte value behind the previous 64-character hex link,
 * never its ASCII text. `JCS(event)` is the RFC 8785 form of the redacted
 * `SecurityEvent`. Sequence numbers start at 1 and advance by exactly one.
 *
 * Trust rules:
 * - `K_log` is read only from `AEGIS_HOME/trust/log-hmac.key`, after the home
 *   and trust directories and the key file prove owner-only access. A caller
 *   can never hand a key to this module. The key is never exported, never
 *   written to the JSONL mirror and never part of a public export. The public
 *   chain alone does not prove integrity: anyone can recompute it after
 *   rewriting history, so every verification and export also checks the HMAC.
 * - Events are redacted before they are canonicalized or chained.
 * - A prepared append names the head it was built from. The store applies it
 *   with compare-and-swap, so a head that moved yields `AUDIT_CONFLICT` and the
 *   caller prepares again. Nothing here overwrites a head.
 * - Before preparing, the head is checked against the committed ledger: it must
 *   be the genesis for an empty log, or equal the final committed link, which
 *   must itself extend its predecessor.
 *
 * No transaction is held across an `await`, so this module never interleaves
 * with another statement on the same connection.
 */
import { join } from "node:path";
import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import {
	LIMITS,
	type SecurityEvent,
	validateSecurityEvent,
} from "../../core/src/artifacts.js";
import { canonicalBytes } from "../../core/src/canonical.js";
import type { PreparedAuditAppend } from "../../core/src/contracts.js";
import {
	CryptoError,
	constantTimeEqual,
	hmacSha256,
	sha256Bytes,
} from "../../core/src/crypto.js";
import { canonicalizeSecurityEvent } from "../../core/src/events.js";
import type { AuditPreparer, AuditRequest } from "./approvals.js";
import {
	createNodeFsProvider,
	createOsPermissionProvider,
	type FsProvider,
	KeysError,
	KeyTrustStore,
	type PathKind,
	type PermissionProvider,
} from "./keys.js";
import {
	type AuditChainVerifier,
	type ChainLink,
	serializeMirrorLine,
} from "./recovery.js";
import { StoreError } from "./store.js";

/* ------------------------------------------------------------------ */
/* Public constants and types                                          */
/* ------------------------------------------------------------------ */

/** 32 zero bytes as hex: `d_0` and `h_0`. */
export const GENESIS_HEX = "0".repeat(64);
/** Trust-storage file name of `K_log`, inside `AEGIS_HOME/trust`. */
export const LOG_HMAC_KEY_FILE = "log-hmac.key";
export const LOG_HMAC_KEY_BYTES = 32;

const GENESIS_LINK: ChainLink = Object.freeze({
	publicDigest: GENESIS_HEX,
	privateHmac: GENESIS_HEX,
});

/** The current end of a chain: last sequence plus both links. */
export type AuditHead = ChainLink & { readonly seq: number };

export interface PublicChainEvent {
	readonly event: SecurityEvent;
	readonly publicDigest: string;
}

/**
 * Full redacted log prefix with its public digests. It carries no HMAC, no
 * HMAC key and no private head. A signed receipt is built on top of this by a
 * later unit.
 */
export interface PublicChainExport {
	readonly schemaVersion: 1;
	readonly logId: string;
	readonly firstSeq: 1;
	readonly lastSeq: number;
	readonly eventCount: number;
	readonly genesisDigest: string;
	readonly headDigest: string;
	readonly events: readonly PublicChainEvent[];
}

export interface LogKeyOptions {
	/** Absolute `AEGIS_HOME`, validated like the key trust store does. */
	aegisHome: string;
	fs?: FsProvider;
	permissions?: PermissionProvider;
	repoRoots?: readonly string[];
}

export interface AuditChainOptions extends LogKeyOptions {
	db: DatabaseSync;
	logId: string;
}

/* ------------------------------------------------------------------ */
/* Errors and small helpers                                            */
/* ------------------------------------------------------------------ */

const HEX_64 = /^[0-9a-f]{64}$/u;
const ROW_BATCH = 256;

function invalid(message: string): never {
	throw new StoreError("INVALID_INPUT", message);
}

function corrupt(message: string): never {
	throw new StoreError("STORE_CORRUPT", message);
}

function conflict(message: string): never {
	throw new StoreError("AUDIT_CONFLICT", message);
}

function toHex(bytes: Uint8Array): string {
	return Buffer.from(bytes).toString("hex");
}

/** The 32 bytes behind a 64-character lower-case hex link. */
function rawLink(value: unknown, label: string): Uint8Array {
	if (typeof value !== "string" || !HEX_64.test(value)) {
		return invalid(`${label} must be 64 lower-case hex characters`);
	}
	return Uint8Array.from(Buffer.from(value, "hex"));
}

function requireKey(key: unknown): Uint8Array {
	if (!(key instanceof Uint8Array) || key.length !== LOG_HMAC_KEY_BYTES) {
		throw new CryptoError("INVALID_KEY");
	}
	return key;
}

function requireEvent(event: unknown): SecurityEvent {
	const checked = validateSecurityEvent(event);
	if (!checked.ok) {
		return invalid(`event is invalid: ${checked.reason}`);
	}
	return checked.value;
}

function sameLink(a: ChainLink, b: ChainLink): boolean {
	const publicMatch = constantTimeEqual(a.publicDigest, b.publicDigest);
	const privateMatch = constantTimeEqual(a.privateHmac, b.privateHmac);
	return publicMatch && privateMatch;
}

function sameHead(a: AuditHead, b: AuditHead): boolean {
	return a.seq === b.seq && sameLink(a, b);
}

/** `raw(previous) || body`. */
function chainInput(previous: Uint8Array, body: Uint8Array): Uint8Array {
	const out = new Uint8Array(previous.length + body.length);
	out.set(previous, 0);
	out.set(body, previous.length);
	return out;
}

async function linkFromBytes(
	key: Uint8Array,
	previous: ChainLink,
	body: Uint8Array,
): Promise<ChainLink> {
	const previousDigest = rawLink(
		previous.publicDigest,
		"previous public digest",
	);
	const previousHmac = rawLink(previous.privateHmac, "previous private HMAC");
	const digest = await sha256Bytes(chainInput(previousDigest, body));
	const mac = await hmacSha256(key, chainInput(previousHmac, body));
	return { publicDigest: toHex(digest), privateHmac: toHex(mac) };
}

/* ------------------------------------------------------------------ */
/* Chain formulas                                                      */
/* ------------------------------------------------------------------ */

/** `d_i = SHA256(raw(d_(i-1)) || JCS(event))` as lower-case hex. */
export async function computePublicDigest(
	previousDigest: string,
	event: SecurityEvent,
): Promise<string> {
	const previous = rawLink(previousDigest, "previous public digest");
	const body = canonicalBytes({ ...requireEvent(event) });
	return toHex(await sha256Bytes(chainInput(previous, body)));
}

/** `h_i = HMAC-SHA256(K_log, raw(h_(i-1)) || JCS(event))` as lower-case hex. */
export async function computePrivateHmac(
	key: Uint8Array,
	previousHmac: string,
	event: SecurityEvent,
): Promise<string> {
	const checkedKey = requireKey(key);
	const previous = rawLink(previousHmac, "previous private HMAC");
	const body = canonicalBytes({ ...requireEvent(event) });
	return toHex(await hmacSha256(checkedKey, chainInput(previous, body)));
}

/** Both links that follow `previous` for `event`. */
export async function computeChainLink(
	key: Uint8Array,
	previous: ChainLink,
	event: SecurityEvent,
): Promise<ChainLink> {
	const checkedKey = requireKey(key);
	const body = canonicalBytes({ ...requireEvent(event) });
	return linkFromBytes(checkedKey, previous, body);
}

/* ------------------------------------------------------------------ */
/* K_log from host trust storage                                       */
/* ------------------------------------------------------------------ */

function pathKey(path: string): string {
	return process.platform === "linux" ? path : path.toLowerCase();
}

function guardIo<T>(operation: () => T): T {
	try {
		return operation();
	} catch (error) {
		if (error instanceof KeysError) {
			throw error;
		}
		throw new KeysError("IO_FAILED", { cause: error });
	}
}

function verifyOwnerOnly(
	permissions: PermissionProvider,
	path: string,
	kind: PathKind,
): void {
	try {
		permissions.verifyOwnerOnly(path, kind);
	} catch (error) {
		throw error instanceof KeysError
			? error
			: new KeysError("PERMISSION_UNVERIFIED", { cause: error });
	}
}

/**
 * Reads `K_log` from `AEGIS_HOME/trust/log-hmac.key`. Throws `KeysError` when
 * the home is unsuitable, the key is missing, a link redirects the path, or
 * owner-only access cannot be proven, and `CryptoError("INVALID_KEY")` when
 * the file is not exactly 32 bytes. The returned array is a private copy.
 */
export function loadLogHmacKey(options: LogKeyOptions): Uint8Array {
	const fs = options.fs ?? createNodeFsProvider();
	const permissions = options.permissions ?? createOsPermissionProvider();
	const store = KeyTrustStore.open({
		aegisHome: options.aegisHome,
		fs,
		permissions,
		...(options.repoRoots === undefined
			? {}
			: { repoRoots: options.repoRoots }),
	});
	const homeDir = store.home;
	const trustDir = join(homeDir, "trust");
	const keyPath = join(trustDir, LOG_HMAC_KEY_FILE);

	guardIo(() => {
		if (!fs.exists(homeDir) || !fs.exists(trustDir) || !fs.exists(keyPath)) {
			throw new KeysError("NOT_INITIALIZED", { detail: LOG_HMAC_KEY_FILE });
		}
		const realHome = fs.realpath(homeDir);
		const realTrust = fs.realpath(trustDir);
		const realKey = fs.realpath(keyPath);
		if (
			pathKey(realHome) !== pathKey(homeDir) ||
			pathKey(realTrust) !== pathKey(join(realHome, "trust")) ||
			pathKey(realKey) !== pathKey(join(realTrust, LOG_HMAC_KEY_FILE))
		) {
			throw new KeysError("INVALID_HOME", {
				detail: "key location resolves outside AEGIS_HOME",
			});
		}
	});
	verifyOwnerOnly(permissions, homeDir, "directory");
	verifyOwnerOnly(permissions, trustDir, "directory");
	verifyOwnerOnly(permissions, keyPath, "file");

	const bytes = guardIo(() => fs.readFile(keyPath, LOG_HMAC_KEY_BYTES));
	try {
		if (bytes.length !== LOG_HMAC_KEY_BYTES) {
			throw new CryptoError("INVALID_KEY");
		}
		return Uint8Array.from(bytes);
	} finally {
		bytes.fill(0);
	}
}

/* ------------------------------------------------------------------ */
/* SQLite reads (synchronous, snapshot-consistent)                     */
/* ------------------------------------------------------------------ */

const SQL = {
	selectHead:
		"SELECT last_seq, public_digest, private_hmac FROM audit_heads WHERE log_id = ?",
	countBeyond:
		"SELECT COUNT(*) AS n FROM security_events WHERE log_id = ? AND seq > ?",
	rowsBetween:
		"SELECT seq, event_id, event_json, public_digest, private_hmac FROM security_events WHERE log_id = ? AND seq > ? AND seq <= ? ORDER BY seq LIMIT ?",
} as const;

type Row = Record<string, SQLOutputValue>;

function colText(row: Row, key: string): string {
	const value = row[key];
	if (typeof value !== "string") {
		return corrupt(`stored column ${key} is malformed`);
	}
	return value;
}

function colInt(row: Row, key: string): number {
	const value = row[key];
	if (typeof value !== "number" || !Number.isSafeInteger(value)) {
		return corrupt(`stored column ${key} is malformed`);
	}
	return value;
}

function hexColumn(row: Row, key: string): string {
	const value = colText(row, key);
	if (!HEX_64.test(value)) {
		return corrupt(`stored column ${key} is not a 64 character hex digest`);
	}
	return value;
}

/** One deferred read transaction, or the caller's own when one is open. */
function inSnapshot<T>(db: DatabaseSync, work: () => T): T {
	if (db.isTransaction) {
		return work();
	}
	db.exec("BEGIN");
	try {
		const result = work();
		db.exec("COMMIT");
		return result;
	} catch (error) {
		if (db.isTransaction) {
			db.exec("ROLLBACK");
		}
		throw error;
	}
}

interface CommittedRow {
	readonly seq: number;
	readonly eventId: string;
	readonly eventJson: string;
	readonly link: ChainLink;
}

function committedRow(row: Row): CommittedRow {
	return {
		seq: colInt(row, "seq"),
		eventId: colText(row, "event_id"),
		eventJson: colText(row, "event_json"),
		link: {
			publicDigest: hexColumn(row, "public_digest"),
			privateHmac: hexColumn(row, "private_hmac"),
		},
	};
}

/** A committed row is trusted only as event `row.seq` of `logId`. */
function parseCommitted(row: CommittedRow, logId: string): SecurityEvent {
	let parsed: unknown;
	try {
		parsed = JSON.parse(row.eventJson);
	} catch (error) {
		if (error instanceof SyntaxError) {
			return corrupt(`event ${row.seq} is not valid JSON`);
		}
		throw error;
	}
	const checked = validateSecurityEvent(parsed);
	if (!checked.ok) {
		return corrupt(`event ${row.seq} is malformed`);
	}
	const event = checked.value;
	if (
		event.logId !== logId ||
		event.seq !== row.seq ||
		event.event_id !== row.eventId
	) {
		return corrupt(`event ${row.seq} is bound to another log position`);
	}
	return event;
}

function readHeadRow(db: DatabaseSync, logId: string): AuditHead {
	const row = db.prepare(SQL.selectHead).get(logId);
	if (row === undefined) {
		return conflict("audit log has no head");
	}
	const seq = colInt(row, "last_seq");
	if (seq < 0) {
		return corrupt("stored audit head sequence is negative");
	}
	return {
		seq,
		publicDigest: hexColumn(row, "public_digest"),
		privateHmac: hexColumn(row, "private_hmac"),
	};
}

function countBeyond(db: DatabaseSync, logId: string, seq: number): number {
	const row = db.prepare(SQL.countBeyond).get(logId, seq);
	return row === undefined ? 0 : colInt(row, "n");
}

interface HeadSnapshot {
	readonly head: AuditHead;
	/** Final committed row, or null for an empty log. */
	readonly last: CommittedRow | null;
	/** Row before `last`; null when `last` is seq 1 or the log is empty. */
	readonly before: CommittedRow | null;
}

function readHeadSnapshot(db: DatabaseSync, logId: string): HeadSnapshot {
	return inSnapshot(db, () => {
		const head = readHeadRow(db, logId);
		if (countBeyond(db, logId, head.seq) > 0) {
			corrupt("committed events exist beyond the audit head");
		}
		if (head.seq === 0) {
			return { head, last: null, before: null };
		}
		const rows = db
			.prepare(SQL.rowsBetween)
			.all(logId, head.seq - 2, head.seq, 2)
			.map(committedRow);
		const last = rows.find((row) => row.seq === head.seq);
		if (last === undefined) {
			return corrupt(
				`audit head names seq ${head.seq} but no such event exists`,
			);
		}
		const before = rows.find((row) => row.seq === head.seq - 1) ?? null;
		if (head.seq > 1 && before === null) {
			return corrupt(`event ${head.seq - 1} is missing from the ledger`);
		}
		return { head, last, before };
	});
}

/* ------------------------------------------------------------------ */
/* AuditChain                                                          */
/* ------------------------------------------------------------------ */

function requestString(value: unknown): string {
	return typeof value === "string"
		? value
		: invalid("audit request is malformed");
}

/**
 * Trusted-host audit chain for one `logId`. Implements the dispatcher's
 * `AuditPreparer` and the recovery module's `AuditChainVerifier`.
 */
export class AuditChain implements AuditPreparer, AuditChainVerifier {
	readonly #db: DatabaseSync;
	readonly #logId: string;
	#key: Uint8Array | null;

	private constructor(db: DatabaseSync, logId: string, key: Uint8Array) {
		this.#db = db;
		this.#logId = logId;
		this.#key = key;
	}

	/**
	 * Loads `K_log` from host trust storage and binds the chain to `logId`.
	 * There is no way to supply a key; unrecognized options are ignored.
	 */
	static open(options: AuditChainOptions): AuditChain {
		const { logId } = options;
		if (
			typeof logId !== "string" ||
			logId.length === 0 ||
			logId.length > LIMITS.maxId
		) {
			invalid("logId must be a non-empty identifier");
		}
		const key = loadLogHmacKey(options);
		return new AuditChain(options.db, logId, key);
	}

	/** Zeroes the key. Every later operation fails with `INVALID_INPUT`. */
	close(): void {
		this.#key?.fill(0);
		this.#key = null;
	}

	#requireOpen(): Uint8Array {
		return this.#key ?? invalid("audit chain is closed");
	}

	/**
	 * Redacts the request into a `SecurityEvent`, then chains it onto the
	 * verified head. The result names that head so the store can apply it with
	 * compare-and-swap. Reports `AUDIT_CONFLICT` when the head moved while the
	 * append was being computed.
	 */
	async prepare(request: AuditRequest): Promise<PreparedAuditAppend> {
		const key = this.#requireOpen();
		const snapshot = readHeadSnapshot(this.#db, this.#logId);
		await this.#assertHeadIsChain(key, snapshot);
		const head = snapshot.head;
		const seq = head.seq + 1;
		if (!Number.isSafeInteger(seq)) {
			corrupt("audit sequence cannot advance");
		}
		const canonical = canonicalizeSecurityEvent(this.#draft(request, seq));
		if (!canonical.ok) {
			return invalid(`audit event rejected: ${canonical.reason}`);
		}
		const link = await linkFromBytes(key, head, canonical.value.bytes);
		this.#assertHeadIs(head);
		return {
			event: canonical.value.event,
			expectedPreviousSeq: head.seq,
			expectedPublicDigest: head.publicDigest,
			expectedPrivateHmac: head.privateHmac,
			publicDigest: link.publicDigest,
			privateHmac: link.privateHmac,
		};
	}

	/**
	 * Pre-transaction gate. Resolves only when `prepared` is for this log, its
	 * sequence follows its expected head by exactly one, its digests extend that
	 * head, and the stored head still equals it. Throws `INVALID_INPUT` for a
	 * malformed or altered append and `AUDIT_CONFLICT` for a stale head.
	 */
	async assertPrepared(prepared: PreparedAuditAppend): Promise<void> {
		const key = this.#requireOpen();
		if (typeof prepared !== "object" || prepared === null) {
			invalid("prepared audit append must be an object");
		}
		const event = requireEvent(prepared.event);
		if (event.logId !== this.#logId) {
			invalid("prepared event belongs to another log");
		}
		const expectedSeq = prepared.expectedPreviousSeq;
		if (!Number.isSafeInteger(expectedSeq) || expectedSeq < 0) {
			invalid("expectedPreviousSeq must be a non-negative integer");
		}
		if (event.seq !== expectedSeq + 1) {
			invalid("event seq must equal expectedPreviousSeq + 1");
		}
		const expected: AuditHead = {
			seq: expectedSeq,
			publicDigest: prepared.expectedPublicDigest,
			privateHmac: prepared.expectedPrivateHmac,
		};
		rawLink(expected.publicDigest, "expectedPublicDigest");
		rawLink(expected.privateHmac, "expectedPrivateHmac");
		rawLink(prepared.publicDigest, "publicDigest");
		rawLink(prepared.privateHmac, "privateHmac");
		this.#assertHeadIs(expected);
		const link = await linkFromBytes(
			key,
			expected,
			canonicalBytes({ ...event }),
		);
		if (
			!sameLink(link, {
				publicDigest: prepared.publicDigest,
				privateHmac: prepared.privateHmac,
			})
		) {
			invalid("prepared digests do not extend the expected head");
		}
	}

	/** `AuditChainVerifier`: the link that follows `previous` for `event`. */
	recompute(previous: ChainLink, event: SecurityEvent): Promise<ChainLink> {
		return computeChainLink(this.#requireOpen(), previous, event);
	}

	/**
	 * One JSONL mirror line. It carries the private HMAC of the link, which the
	 * private mirror may hold, and never the key.
	 */
	mirrorLine(prepared: PreparedAuditAppend): string {
		rawLink(prepared.publicDigest, "publicDigest");
		rawLink(prepared.privateHmac, "privateHmac");
		return serializeMirrorLine(prepared.event, {
			publicDigest: prepared.publicDigest,
			privateHmac: prepared.privateHmac,
		});
	}

	/**
	 * Recomputes both chains from genesis over every committed event. Throws
	 * `STORE_CORRUPT` for a changed, reordered, deleted, duplicated or skipped
	 * event, or a head that disagrees with the ledger, and `AUDIT_CONFLICT`
	 * when the head moved while verifying. Resolves with the verified head.
	 */
	async verify(): Promise<AuditHead> {
		return this.#walk(() => undefined);
	}

	/**
	 * The full redacted prefix with public digests only. Fails closed: the
	 * private chain is verified first, so a rewrite that kept the public chain
	 * consistent is refused.
	 */
	async exportPublic(): Promise<PublicChainExport> {
		const events: PublicChainEvent[] = [];
		const head = await this.#walk((event, publicDigest) => {
			events.push({ event, publicDigest });
		});
		return {
			schemaVersion: 1,
			logId: this.#logId,
			firstSeq: 1,
			lastSeq: head.seq,
			eventCount: events.length,
			genesisDigest: GENESIS_HEX,
			headDigest: head.publicDigest,
			events,
		};
	}

	/* ------------------------------------------------------------ */

	#draft(request: AuditRequest, seq: number): Record<string, unknown> {
		if (typeof request !== "object" || request === null) {
			invalid("audit request must be an object");
		}
		const operationId = requestString(request.operationId);
		return {
			schemaVersion: 1,
			event_id: `evt-${seq}-${operationId}`,
			logId: this.#logId,
			seq,
			contextId: request.contextId,
			agentRunId: request.agentRunId,
			serverId: request.serverId,
			operationId,
			occurredAtUtc: request.occurredAtUtc,
			layer: "POLICY",
			decision: request.decision,
			reason: request.reason,
			method: request.method,
			name: request.name,
			payloadSha256: request.payloadSha256,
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

	/** The head must be genesis, or the final committed link extending its predecessor. */
	async #assertHeadIsChain(
		key: Uint8Array,
		snapshot: HeadSnapshot,
	): Promise<void> {
		const { head, last, before } = snapshot;
		if (last === null) {
			if (!sameLink(head, GENESIS_LINK)) {
				corrupt("an empty log must have the genesis head");
			}
			return;
		}
		if (!sameLink(head, last.link)) {
			corrupt("audit head differs from the final committed event");
		}
		const event = parseCommitted(last, this.#logId);
		const recomputed = await linkFromBytes(
			key,
			before === null ? GENESIS_LINK : before.link,
			canonicalBytes({ ...event }),
		);
		if (!sameLink(recomputed, last.link)) {
			corrupt(`event ${last.seq} does not extend the chain`);
		}
	}

	/** Throws `AUDIT_CONFLICT` unless the stored head is exactly `expected`. */
	#assertHeadIs(expected: AuditHead): void {
		const current = readHeadRow(this.#db, this.#logId);
		if (!sameHead(current, expected)) {
			conflict("audit head differs from the prepared previous head");
		}
	}

	async #walk(
		collect: (event: SecurityEvent, publicDigest: string) => void,
	): Promise<AuditHead> {
		const key = this.#requireOpen();
		const start = readHeadRow(this.#db, this.#logId);
		let previous: ChainLink = GENESIS_LINK;
		let cursor = 0;
		while (cursor < start.seq) {
			const rows = this.#db
				.prepare(SQL.rowsBetween)
				.all(this.#logId, cursor, start.seq, ROW_BATCH)
				.map(committedRow);
			if (rows.length === 0) {
				corrupt(`ledger ends at seq ${cursor}, before head seq ${start.seq}`);
			}
			for (const row of rows) {
				if (row.seq !== cursor + 1) {
					corrupt(`expected seq ${cursor + 1}, found ${row.seq}`);
				}
				const event = parseCommitted(row, this.#logId);
				const recomputed = await linkFromBytes(
					key,
					previous,
					canonicalBytes({ ...event }),
				);
				if (!sameLink(recomputed, row.link)) {
					corrupt(`event ${row.seq} does not extend the chain`);
				}
				collect(event, row.link.publicDigest);
				previous = row.link;
				cursor = row.seq;
			}
		}
		if (!sameLink(previous, start)) {
			corrupt("audit head differs from the final committed event");
		}
		const end = readHeadRow(this.#db, this.#logId);
		if (!sameHead(end, start)) {
			conflict("audit head moved during verification");
		}
		if (countBeyond(this.#db, this.#logId, start.seq) > 0) {
			corrupt("committed events exist beyond the audit head");
		}
		return start;
	}
}
