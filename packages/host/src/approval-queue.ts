/**
 * Durable operator approval queue (SYSTEM_ARCHITECTURE section 3.4, Phase 15
 * unit 15-01) over the STRICT `approval_queue` SQLite table.
 *
 * Invariants:
 * - The row records the SHA-256 of the RFC 8785 bytes of the arguments at
 *   enqueue time. The escaped preview is display text only and never feeds
 *   the digest.
 * - Every state change runs inside `BEGIN IMMEDIATE ... COMMIT`. The only
 *   transitions are PENDING -> APPROVED | DENIED | EXPIRED, done by a
 *   compare-and-set `UPDATE ... WHERE status = 'PENDING' AND expires_at_utc > now`
 *   that must touch exactly one row. A request id is decided at most once.
 * - Expiry is strict: a PENDING row whose `expires_at_utc` is at or before the
 *   clock reading is EXPIRED and cannot be decided.
 * - A decision names the digest the operator reviewed. It must equal the
 *   recorded digest (constant time) or nothing changes.
 * - An APPROVED decision asks the `ApprovalIssuer` for a token bound to the
 *   recorded digest. The issuer re-checks that the stored invocation hashes to
 *   that same digest, so a token can never cover different arguments. If
 *   issuance fails the row is moved to DENIED and the failure is reported, so
 *   an APPROVED row never exists without a token having been handed out.
 *
 * The queue trusts its caller to have authenticated the operator. The
 * loopback Control API does that with a bearer token and an anti-CSRF token
 * before it calls `decide`.
 */

import type { DatabaseSync } from "node:sqlite";
import {
	LIMITS,
	type ScopedApprovalToken,
	validatePendingApprovalItem,
} from "../../core/src/artifacts.js";
import { canonicalBytes, sha256 } from "../../core/src/canonical.js";
import { mintUuidV7, type RandomBytes } from "../../core/src/context.js";
import type {
	Clock,
	Invocation,
	JsonValue,
	PendingApprovalItem,
} from "../../core/src/contracts.js";
import { constantTimeEqual } from "../../core/src/crypto.js";
import {
	type ApprovalIssuer,
	decodeApprovalToken,
	escapedArgumentPreview,
	type OperatorIdentity,
} from "./approvals.js";

/* ------------------------------------------------------------------ */
/* Errors and public types                                             */
/* ------------------------------------------------------------------ */

export type ApprovalQueueErrorCode =
	| "INVALID_INPUT"
	| "NOT_FOUND"
	| "ALREADY_DECIDED"
	| "EXPIRED"
	| "DIGEST_MISMATCH"
	| "STORAGE_ERROR"
	| "ISSUANCE_FAILED";

export class ApprovalQueueError extends Error {
	readonly code: ApprovalQueueErrorCode;

	constructor(
		code: ApprovalQueueErrorCode,
		detail: string,
		options?: { cause?: unknown },
	) {
		super(
			`${code}: ${detail}`,
			options?.cause === undefined ? undefined : { cause: options.cause },
		);
		this.name = "ApprovalQueueError";
		this.code = code;
	}
}

export type ApprovalDecision = "APPROVED" | "DENIED";
export type ApprovalStatus = PendingApprovalItem["status"];

export interface EnqueueInput {
	/** The invocation that needs approval. `approvalToken` is stored as null. */
	readonly invocation: Invocation;
	/** Time to live in ms, 1..LIMITS.maxApprovalTtlMs. Defaults to the maximum. */
	readonly ttlMs?: number | undefined;
}

export interface DecideInput {
	readonly requestId: string;
	readonly decision: ApprovalDecision;
	/** The digest the operator reviewed. Must equal the recorded digest. */
	readonly expectedArgumentsSha256: string;
	readonly operatorId: string;
}

export interface DecideResult {
	readonly item: PendingApprovalItem;
	readonly approvalToken: ScopedApprovalToken | null;
	/** The wire form the agent presents in `Invocation.approvalToken`. */
	readonly encodedApprovalToken: string | null;
}

export interface ListFilter {
	readonly status?: ApprovalStatus | undefined;
	readonly limit?: number | undefined;
}

export interface ApprovalQueueOptions {
	readonly db: DatabaseSync;
	readonly clock: Clock;
	readonly random: RandomBytes;
	/** When absent an APPROVED decision is recorded but no token is issued. */
	readonly issuer?: Pick<ApprovalIssuer, "issueApproval"> | undefined;
}

export const APPROVAL_QUEUE_DEFAULT_LIST_LIMIT = 100;
export const APPROVAL_QUEUE_MAX_LIST_LIMIT = 500;

/* ------------------------------------------------------------------ */
/* Constants and small validators                                      */
/* ------------------------------------------------------------------ */

const UTC_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const METHODS: readonly string[] = [
	"tools/call",
	"resources/read",
	"prompts/get",
];
const STATUSES: readonly string[] = [
	"PENDING",
	"APPROVED",
	"DENIED",
	"EXPIRED",
];
const STORED_SCHEMA_VERSION = 1;

const SELECT_COLUMNS =
	"request_id, context_id, server_id, tool_name, arguments_sha256, request_json, status, created_at_utc, expires_at_utc, decided_at_utc";

const SQL = {
	insert:
		"INSERT INTO approval_queue(request_id, context_id, server_id, tool_name, arguments_sha256, request_json, status, created_at_utc, expires_at_utc, decided_at_utc) VALUES(?, ?, ?, ?, ?, ?, 'PENDING', ?, ?, NULL)",
	expire:
		"UPDATE approval_queue SET status = 'EXPIRED' WHERE status = 'PENDING' AND expires_at_utc <= ?",
	select: `SELECT ${SELECT_COLUMNS} FROM approval_queue WHERE request_id = ?`,
	list: `SELECT ${SELECT_COLUMNS} FROM approval_queue WHERE (? IS NULL OR status = ?) ORDER BY created_at_utc DESC, request_id ASC LIMIT ?`,
	decide:
		"UPDATE approval_queue SET status = ?, decided_at_utc = ? WHERE request_id = ? AND status = 'PENDING' AND expires_at_utc > ?",
	revoke:
		"UPDATE approval_queue SET status = 'DENIED' WHERE request_id = ? AND status = 'APPROVED'",
} as const;

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isBoundedId(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length >= 1 &&
		value.length <= LIMITS.maxId
	);
}

function messageOf(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function storageError(detail: string, cause?: unknown): ApprovalQueueError {
	return new ApprovalQueueError(
		"STORAGE_ERROR",
		detail,
		cause === undefined ? undefined : { cause },
	);
}

function invalid(detail: string, cause?: unknown): ApprovalQueueError {
	return new ApprovalQueueError(
		"INVALID_INPUT",
		detail,
		cause === undefined ? undefined : { cause },
	);
}

/** Keeps typed queue errors and turns anything else into STORAGE_ERROR. */
function asQueueError(error: unknown, detail: string): ApprovalQueueError {
	return error instanceof ApprovalQueueError
		? error
		: storageError(`${detail}: ${messageOf(error)}`, error);
}

/* ------------------------------------------------------------------ */
/* Row mapping                                                         */
/* ------------------------------------------------------------------ */

interface QueueRow {
	readonly requestId: string;
	readonly contextId: string;
	readonly serverId: string;
	readonly toolName: string;
	readonly argumentsSha256: string;
	readonly requestJson: string;
	readonly status: ApprovalStatus;
	readonly createdAtUtc: string;
	readonly expiresAtUtc: string;
	readonly decidedAtUtc: string | null;
}

function textColumn(raw: Record<string, unknown>, name: string): string {
	const value = raw[name];
	if (typeof value !== "string") {
		throw storageError(`approval_queue.${name} is not text`);
	}
	return value;
}

function toRow(raw: Record<string, unknown> | undefined): QueueRow | undefined {
	if (raw === undefined) return undefined;
	const status = textColumn(raw, "status");
	if (!STATUSES.includes(status)) {
		throw storageError("approval_queue.status is not a known state");
	}
	const decided = raw.decided_at_utc;
	if (decided !== null && typeof decided !== "string") {
		throw storageError("approval_queue.decided_at_utc is not text or null");
	}
	return {
		requestId: textColumn(raw, "request_id"),
		contextId: textColumn(raw, "context_id"),
		serverId: textColumn(raw, "server_id"),
		toolName: textColumn(raw, "tool_name"),
		argumentsSha256: textColumn(raw, "arguments_sha256"),
		requestJson: textColumn(raw, "request_json"),
		status: status as ApprovalStatus,
		createdAtUtc: textColumn(raw, "created_at_utc"),
		expiresAtUtc: textColumn(raw, "expires_at_utc"),
		decidedAtUtc: decided,
	};
}

interface StoredRequest {
	readonly escapedPreview: string;
	readonly invocation: Invocation;
}

function isStoredInvocation(value: unknown): value is Invocation {
	if (!isRecord(value)) return false;
	const id = value.requestId;
	return (
		(isBoundedId(id) || (typeof id === "number" && Number.isSafeInteger(id))) &&
		isBoundedId(value.contextId) &&
		isBoundedId(value.serverId) &&
		isBoundedId(value.name) &&
		typeof value.method === "string" &&
		METHODS.includes(value.method) &&
		typeof value.catalogDigest === "string" &&
		SHA256_PATTERN.test(value.catalogDigest) &&
		value.approvalToken === null &&
		Object.hasOwn(value, "arguments")
	);
}

function parseStored(requestJson: string): StoredRequest {
	let parsed: unknown;
	try {
		parsed = JSON.parse(requestJson);
	} catch (error) {
		throw storageError("approval_queue.request_json is unreadable", error);
	}
	if (
		!isRecord(parsed) ||
		parsed.schemaVersion !== STORED_SCHEMA_VERSION ||
		typeof parsed.escapedPreview !== "string" ||
		!isStoredInvocation(parsed.invocation)
	) {
		throw storageError("approval_queue.request_json has an unexpected shape");
	}
	return {
		escapedPreview: parsed.escapedPreview,
		invocation: parsed.invocation,
	};
}

function itemOf(row: QueueRow): PendingApprovalItem {
	const stored = parseStored(row.requestJson);
	const checked = validatePendingApprovalItem({
		schemaVersion: 1,
		requestId: row.requestId,
		contextId: row.contextId,
		serverId: row.serverId,
		toolName: row.toolName,
		argumentsSha256: row.argumentsSha256,
		escapedPreview: stored.escapedPreview,
		status: row.status,
		createdAtUtc: row.createdAtUtc,
		expiresAtUtc: row.expiresAtUtc,
		decidedAtUtc: row.decidedAtUtc,
	});
	if (!checked.ok) {
		throw storageError(`stored item is invalid: ${checked.reason}`);
	}
	return checked.value;
}

function utcMs(value: string): number | null {
	if (!UTC_PATTERN.test(value)) return null;
	const parsed = Date.parse(value);
	return Number.isNaN(parsed) || new Date(parsed).toISOString() !== value
		? null
		: parsed;
}

/* ------------------------------------------------------------------ */
/* Input checks                                                        */
/* ------------------------------------------------------------------ */

function checkTtl(ttlMs: number | undefined): number {
	const ttl = ttlMs ?? LIMITS.maxApprovalTtlMs;
	if (
		typeof ttl !== "number" ||
		!Number.isSafeInteger(ttl) ||
		ttl < 1 ||
		ttl > LIMITS.maxApprovalTtlMs
	) {
		throw invalid(`ttlMs must be an integer in 1..${LIMITS.maxApprovalTtlMs}`);
	}
	return ttl;
}

function checkInvocation(invocation: unknown): Invocation {
	if (!isRecord(invocation)) throw invalid("invocation is not an object");
	const probe = { ...invocation, approvalToken: null };
	if (!isStoredInvocation(probe)) throw invalid("invocation is malformed");
	return probe;
}

function checkDecideInput(input: DecideInput): DecideInput {
	if (!isRecord(input)) throw invalid("decision input is not an object");
	if (!isBoundedId(input.requestId)) throw invalid("requestId is invalid");
	if (input.decision !== "APPROVED" && input.decision !== "DENIED") {
		throw invalid("decision must be APPROVED or DENIED");
	}
	if (
		typeof input.expectedArgumentsSha256 !== "string" ||
		!SHA256_PATTERN.test(input.expectedArgumentsSha256)
	) {
		throw invalid(
			"expectedArgumentsSha256 must be 64 lower-case hex characters",
		);
	}
	if (!isBoundedId(input.operatorId)) throw invalid("operatorId is invalid");
	return input;
}

function checkListFilter(filter: ListFilter): {
	status: ApprovalStatus | null;
	limit: number;
} {
	if (!isRecord(filter)) throw invalid("filter is not an object");
	const rawStatus: unknown = filter.status ?? null;
	if (
		rawStatus !== null &&
		(typeof rawStatus !== "string" || !STATUSES.includes(rawStatus))
	) {
		throw invalid("status filter is not a known state");
	}
	const status = rawStatus as ApprovalStatus | null;
	const limit = filter.limit ?? APPROVAL_QUEUE_DEFAULT_LIST_LIMIT;
	if (
		typeof limit !== "number" ||
		!Number.isSafeInteger(limit) ||
		limit < 1 ||
		limit > APPROVAL_QUEUE_MAX_LIST_LIMIT
	) {
		throw invalid(
			`limit must be an integer in 1..${APPROVAL_QUEUE_MAX_LIST_LIMIT}`,
		);
	}
	return { status, limit };
}

/* ------------------------------------------------------------------ */
/* The queue                                                           */
/* ------------------------------------------------------------------ */

type Statement = ReturnType<DatabaseSync["prepare"]>;

interface Statements {
	readonly insert: Statement;
	readonly expire: Statement;
	readonly select: Statement;
	readonly list: Statement;
	readonly decide: Statement;
	readonly revoke: Statement;
}

export class ApprovalQueue {
	readonly #db: DatabaseSync;
	readonly #clock: Clock;
	readonly #random: RandomBytes;
	readonly #issuer: Pick<ApprovalIssuer, "issueApproval"> | undefined;
	readonly #sql: Statements;

	constructor(options: ApprovalQueueOptions) {
		if (!isRecord(options) || !isRecord(options.db)) {
			throw invalid("options must carry a database");
		}
		this.#db = options.db;
		this.#clock = options.clock;
		this.#random = options.random;
		this.#issuer = options.issuer;
		try {
			this.#sql = {
				insert: this.#db.prepare(SQL.insert),
				expire: this.#db.prepare(SQL.expire),
				select: this.#db.prepare(SQL.select),
				list: this.#db.prepare(SQL.list),
				decide: this.#db.prepare(SQL.decide),
				revoke: this.#db.prepare(SQL.revoke),
			};
		} catch (error) {
			throw storageError("approval_queue statements cannot be prepared", error);
		}
	}

	/** Records a new PENDING request and returns it. */
	async enqueue(input: EnqueueInput): Promise<PendingApprovalItem> {
		if (!isRecord(input)) throw invalid("enqueue input is not an object");
		const ttl = checkTtl(input.ttlMs);
		const invocation = checkInvocation(input.invocation);
		const digest = await this.#digestOf(invocation.arguments);
		const escapedPreview = this.#previewOf(invocation.arguments);
		const now = this.#now();
		const requestId = this.#mintRequestId();
		const expiresAtUtc = new Date(Date.parse(now) + ttl).toISOString();
		const checked = validatePendingApprovalItem({
			schemaVersion: 1,
			requestId,
			contextId: invocation.contextId,
			serverId: invocation.serverId,
			toolName: invocation.name,
			argumentsSha256: digest,
			escapedPreview,
			status: "PENDING",
			createdAtUtc: now,
			expiresAtUtc,
			decidedAtUtc: null,
		});
		if (!checked.ok) throw invalid(`item is invalid: ${checked.reason}`);
		const item = checked.value;
		const requestJson = JSON.stringify({
			schemaVersion: STORED_SCHEMA_VERSION,
			escapedPreview,
			invocation,
		});
		this.#transact("approval request was not stored", () => {
			this.#sql.insert.run(
				item.requestId,
				item.contextId,
				item.serverId,
				item.toolName,
				item.argumentsSha256,
				requestJson,
				item.createdAtUtc,
				item.expiresAtUtc,
			);
		});
		return item;
	}

	/** Marks every PENDING row at or past its expiry as EXPIRED. Returns the count. */
	expireStale(): number {
		const now = this.#now();
		return this.#transact("stale approvals were not expired", () =>
			Number(this.#sql.expire.run(now).changes),
		);
	}

	/**
	 * Decides one request exactly once. The state change is atomic. Token
	 * issuance for APPROVED runs after the commit and is fail-closed.
	 */
	async decide(input: DecideInput): Promise<DecideResult> {
		const request = checkDecideInput(input);
		const now = this.#now();
		const row = this.#decideRow(request, now);
		const item = itemOf(row);
		if (request.decision !== "APPROVED" || this.#issuer === undefined) {
			return { item, approvalToken: null, encodedApprovalToken: null };
		}
		return this.#issueFor(this.#issuer, row, item, request.operatorId);
	}

	/** Pending, decided and expired items, newest first. Expires stale rows first. */
	list(filter: ListFilter = {}): PendingApprovalItem[] {
		const { status, limit } = checkListFilter(filter);
		this.expireStale();
		try {
			return this.#sql.list
				.all(status, status, limit)
				.map((raw) => itemOf(this.#requiredRow(toRow(raw))));
		} catch (error) {
			throw asQueueError(error, "approval queue cannot be read");
		}
	}

	/** One item by request id, or null when it does not exist. */
	get(requestId: string): PendingApprovalItem | null {
		if (!isBoundedId(requestId)) throw invalid("requestId is invalid");
		this.expireStale();
		try {
			const row = toRow(this.#sql.select.get(requestId));
			return row === undefined ? null : itemOf(row);
		} catch (error) {
			throw asQueueError(error, "approval item cannot be read");
		}
	}

	/* ---- internals ---- */

	#requiredRow(row: QueueRow | undefined): QueueRow {
		if (row === undefined) throw storageError("row vanished while reading");
		return row;
	}

	#now(): string {
		const now = this.#clock.nowUtc();
		if (typeof now !== "string" || utcMs(now) === null) {
			throw storageError("clock did not return canonical UTC");
		}
		return now;
	}

	#mintRequestId(): string {
		try {
			return mintUuidV7(this.#clock, this.#random);
		} catch (error) {
			throw storageError("request id cannot be minted", error);
		}
	}

	async #digestOf(args: JsonValue): Promise<string> {
		try {
			return await sha256(canonicalBytes(args));
		} catch (error) {
			throw invalid("arguments cannot be canonicalized", error);
		}
	}

	#previewOf(args: JsonValue): string {
		try {
			return escapedArgumentPreview(args);
		} catch (error) {
			throw invalid("arguments cannot be reviewed", error);
		}
	}

	/** Runs `work` in one BEGIN IMMEDIATE transaction. */
	#transact<T>(failure: string, work: () => T): T {
		this.#db.exec("BEGIN IMMEDIATE");
		try {
			const result = work();
			this.#db.exec("COMMIT");
			return result;
		} catch (error) {
			if (this.#db.isTransaction) this.#db.exec("ROLLBACK");
			throw asQueueError(error, failure);
		}
	}

	/** The atomic CAS. Returns the row as it stands after the transition. */
	#decideRow(input: DecideInput, now: string): QueueRow {
		this.#db.exec("BEGIN IMMEDIATE");
		try {
			this.#sql.expire.run(now);
			const row = toRow(this.#sql.select.get(input.requestId));
			if (row === undefined) {
				throw new ApprovalQueueError("NOT_FOUND", "no such approval request");
			}
			if (row.status === "EXPIRED") {
				this.#db.exec("COMMIT");
				throw new ApprovalQueueError("EXPIRED", "approval request has expired");
			}
			if (row.status !== "PENDING") {
				throw new ApprovalQueueError(
					"ALREADY_DECIDED",
					"approval request was already decided",
				);
			}
			if (
				!constantTimeEqual(row.argumentsSha256, input.expectedArgumentsSha256)
			) {
				throw new ApprovalQueueError(
					"DIGEST_MISMATCH",
					"reviewed digest is not the recorded arguments digest",
				);
			}
			const changed = this.#sql.decide.run(
				input.decision,
				now,
				input.requestId,
				now,
			).changes;
			if (Number(changed) !== 1) {
				throw new ApprovalQueueError(
					"ALREADY_DECIDED",
					"approval request was decided concurrently",
				);
			}
			this.#db.exec("COMMIT");
			return { ...row, status: input.decision, decidedAtUtc: now };
		} catch (error) {
			if (this.#db.isTransaction) this.#db.exec("ROLLBACK");
			throw asQueueError(error, "decision was not stored");
		}
	}

	async #issueFor(
		issuer: Pick<ApprovalIssuer, "issueApproval">,
		row: QueueRow,
		item: PendingApprovalItem,
		operatorId: string,
	): Promise<DecideResult> {
		try {
			const stored = parseStored(row.requestJson);
			const operator: OperatorIdentity = {
				operatorId,
				channel: "TRUSTED_CONSOLE",
				authenticated: true,
				explicitConfirmation: true,
				reviewedEscapedArguments: stored.escapedPreview,
				reviewedArgumentsSha256: row.argumentsSha256,
			};
			const encoded = await issuer.issueApproval(stored.invocation, operator);
			const token = decodeApprovalToken(encoded);
			if (token.claims.canonicalArgumentsSha256 !== row.argumentsSha256) {
				throw new Error("issued token is not bound to the recorded digest");
			}
			return { item, approvalToken: token, encodedApprovalToken: encoded };
		} catch (error) {
			this.#transact("approval could not be withdrawn", () => {
				this.#sql.revoke.run(row.requestId);
			});
			throw new ApprovalQueueError(
				"ISSUANCE_FAILED",
				"approval token could not be issued; the request was denied",
				{ cause: error },
			);
		}
	}
}

export function createApprovalQueue(
	options: ApprovalQueueOptions,
): ApprovalQueue {
	return new ApprovalQueue(options);
}
