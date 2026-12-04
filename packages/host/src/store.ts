import type { DatabaseSync, SQLOutputValue } from "node:sqlite";
import {
	type ApprovalClaims,
	LIMITS,
	type SecurityEvent,
	validateApprovalClaims,
	validateSecurityEvent,
} from "../../core/src/artifacts.js";
import {
	type AgentExecutionContext,
	type Clock,
	type HandleBinding,
	type IntentCommit,
	type Invocation,
	type OperationCompletion,
	type PreparedAuditAppend,
	type ProvenanceRecord,
	REVISIONS,
	type StateRepository,
	TRUST_STATES,
} from "../../core/src/contracts.js";

/* ------------------------------------------------------------------ */
/* Errors and public types                                             */
/* ------------------------------------------------------------------ */

export type StoreErrorCode =
	| "INVALID_INPUT"
	| "LEASE_HELD"
	| "LEASE_INVALID"
	| "CONTEXT_NOT_FOUND"
	| "CONTEXT_INVALID"
	| "CONTEXT_CONFLICT"
	| "CONTEXT_TRANSITION"
	| "APPROVAL_REJECTED"
	| "OPERATION_CONFLICT"
	| "OPERATION_STATE"
	| "AUDIT_CONFLICT"
	| "AUDIT_PREPARATION_REQUIRED"
	| "STORE_CORRUPT"
	| "ROLLBACK_FAILED";

export class StoreError extends Error {
	readonly code: StoreErrorCode;

	constructor(code: StoreErrorCode, message: string, options?: ErrorOptions) {
		super(message, options);
		this.name = "StoreError";
		this.code = code;
	}
}

export const DEFAULT_LEASE_TTL_MS = 10_000;
export const LEASE_HEARTBEAT_MS = 2_000;

export interface WriterLease {
	ownerId: string;
	fence: number;
	expiresAtUtc: string;
}

export interface LeaseIdentity {
	ownerId: string;
	fence: number;
}

export type LeaseProvider = () => LeaseIdentity;

export type WriteBoundary =
	| "CONTEXT_UPDATE"
	| "APPROVAL_CONSUME"
	| "OPERATION_INSERT"
	| "OPERATION_UPDATE"
	| "AUDIT_HEAD_ADVANCE"
	| "EVENT_INSERT";

/**
 * Fault-injection seam. `afterWrite` runs inside the open transaction right
 * after each write boundary; anything it throws rolls the transaction back.
 */
export interface StoreHooks {
	afterWrite?: (boundary: WriteBoundary) => void;
}

/* ------------------------------------------------------------------ */
/* Constant SQL. Every statement is prepared; none is built from input. */
/* ------------------------------------------------------------------ */

const SQL = {
	selectLease:
		"SELECT owner_id, fence, expires_at_utc FROM writer_lease WHERE singleton = 1",
	insertLease:
		"INSERT INTO writer_lease(singleton, owner_id, fence, expires_at_utc) VALUES(1, ?, 1, ?)",
	takeoverLease:
		"UPDATE writer_lease SET owner_id = ?, fence = ?, expires_at_utc = ? WHERE singleton = 1 AND fence = ?",
	extendLease:
		"UPDATE writer_lease SET expires_at_utc = ? WHERE singleton = 1 AND owner_id = ? AND fence = ?",
	selectContext:
		"SELECT context_id, principal_id, agent_run_id, context_version, tainted, status, state_json, json_valid(state_json) AS state_json_valid FROM contexts WHERE context_id = ?",
	existsContext:
		"SELECT 1 AS hit FROM contexts WHERE context_id = ? OR agent_run_id = ?",
	insertContext:
		"INSERT INTO contexts(context_id, principal_id, agent_run_id, context_version, tainted, status, state_json, updated_at_utc) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
	updateContext:
		"UPDATE contexts SET principal_id = ?, agent_run_id = ?, context_version = ?, tainted = ?, status = ?, state_json = ?, updated_at_utc = ? WHERE context_id = ? AND context_version = ?",
	selectApproval:
		"SELECT nonce, context_id, arguments_sha256, claims_json, expires_at_utc, used_at_utc, operation_id FROM approvals WHERE nonce = ?",
	consumeApproval:
		"UPDATE approvals SET used_at_utc = ?, operation_id = ? WHERE nonce = ? AND context_id = ? AND arguments_sha256 = ? AND used_at_utc IS NULL AND operation_id IS NULL",
	selectOperation:
		"SELECT operation_id, context_id, server_id, status FROM operations WHERE operation_id = ?",
	insertOperation:
		"INSERT INTO operations(operation_id, context_id, server_id, request_id_json, arguments_sha256, status, created_at_utc, completed_at_utc) VALUES(?, ?, ?, ?, ?, 'INTENT', ?, NULL)",
	completeOperation:
		"UPDATE operations SET status = ?, completed_at_utc = ? WHERE operation_id = ? AND status = 'INTENT'",
	selectHead:
		"SELECT last_seq, public_digest, private_hmac FROM audit_heads WHERE log_id = ?",
	advanceHead:
		"UPDATE audit_heads SET last_seq = ?, public_digest = ?, private_hmac = ? WHERE log_id = ? AND last_seq = ? AND public_digest = ? AND private_hmac = ?",
	insertEvent:
		"INSERT INTO security_events(log_id, seq, event_id, context_id, event_json, public_digest, private_hmac) VALUES(?, ?, ?, ?, ?, ?, ?)",
} as const;

type Row = Record<string, SQLOutputValue>;

/* ------------------------------------------------------------------ */
/* Low-level helpers                                                   */
/* ------------------------------------------------------------------ */

const RELEASED_AT_UTC = "1970-01-01T00:00:00.000Z";
const UTC_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const TRACEPARENT_PATTERN = /^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/;
const LONE_SURROGATE =
	/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const MAX_PROVENANCE_RECORDS = 128;
const INVOCATION_METHODS: readonly string[] = [
	"tools/call",
	"resources/read",
	"prompts/get",
];
const COMPLETION_STATUSES: readonly string[] = [
	"COMPLETED",
	"FAILED",
	"OUTCOME_UNKNOWN",
];
const CONTEXT_STATUSES: readonly string[] = [
	"ACTIVE",
	"CLOSED",
	"BLOCKED_RECOVERY",
];

function isCanonicalUtc(value: unknown): value is string {
	if (typeof value !== "string" || !UTC_PATTERN.test(value)) return false;
	const parsed = Date.parse(value);
	return !Number.isNaN(parsed) && new Date(parsed).toISOString() === value;
}

function isId(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length >= 1 &&
		value.length <= LIMITS.maxId &&
		!LONE_SURROGATE.test(value)
	);
}

function isSha256(value: unknown): value is string {
	return typeof value === "string" && SHA256_PATTERN.test(value);
}

function isNonNegativeInt(value: unknown): value is number {
	return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		return false;
	}
	const proto = Object.getPrototypeOf(value);
	return proto === Object.prototype || proto === null;
}

function hasExactKeys(
	value: Record<string, unknown>,
	keys: readonly string[],
): boolean {
	const own = Object.keys(value);
	return (
		own.length === keys.length && keys.every((k) => Object.hasOwn(value, k))
	);
}

function invalidInput(message: string): never {
	throw new StoreError("INVALID_INPUT", message);
}

function requireUtc(value: unknown, label: string): string {
	if (!isCanonicalUtc(value)) {
		return invalidInput(`${label} must be a canonical UTC timestamp`);
	}
	return value;
}

function requireId(value: unknown, label: string): string {
	if (!isId(value))
		return invalidInput(`${label} must be a bounded identifier`);
	return value;
}

function requireSha256(value: unknown, label: string): string {
	if (!isSha256(value)) {
		return invalidInput(`${label} must be 64 lower-case hex characters`);
	}
	return value;
}

function addMs(utc: string, ms: number): string {
	return new Date(Date.parse(utc) + ms).toISOString();
}

function laterUtc(a: string, b: string): string {
	return new Date(Math.max(Date.parse(a), Date.parse(b))).toISOString();
}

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

function colUtc(row: Row, key: string): string {
	const value = colText(row, key);
	if (!isCanonicalUtc(value)) throw corrupt(key);
	return value;
}

function changed(result: { changes: number | bigint }): boolean {
	return Number(result.changes) === 1;
}

/** Runs `work` inside a single BEGIN IMMEDIATE ... COMMIT; any throw rolls back. */
function inImmediate<T>(db: DatabaseSync, work: () => T): T {
	db.exec("BEGIN IMMEDIATE");
	try {
		const result = work();
		db.exec("COMMIT");
		return result;
	} catch (error) {
		rollback(db, error);
		throw error;
	}
}

function rollback(db: DatabaseSync, cause: unknown): void {
	if (!db.isTransaction) return;
	try {
		db.exec("ROLLBACK");
	} catch (rollbackError) {
		throw new StoreError(
			"ROLLBACK_FAILED",
			`rollback failed after: ${cause instanceof Error ? cause.message : String(cause)}`,
			{ cause: rollbackError },
		);
	}
}

/* ------------------------------------------------------------------ */
/* writer_lease fencing primitives                                     */
/* ------------------------------------------------------------------ */

export function acquireLease(
	db: DatabaseSync,
	clock: Clock,
	ownerId: string,
): WriterLease {
	requireId(ownerId, "ownerId");
	const now = requireUtc(clock.nowUtc(), "clock reading");
	const expiresAtUtc = addMs(now, DEFAULT_LEASE_TTL_MS);
	return inImmediate(db, () => {
		const row = db.prepare(SQL.selectLease).get();
		if (row === undefined) {
			db.prepare(SQL.insertLease).run(ownerId, expiresAtUtc);
			return { ownerId, fence: 1, expiresAtUtc };
		}
		if (colUtc(row, "expires_at_utc") > now) {
			throw new StoreError("LEASE_HELD", "writer lease is held and unexpired");
		}
		const fence = colInt(row, "fence") + 1;
		const result = db
			.prepare(SQL.takeoverLease)
			.run(ownerId, fence, expiresAtUtc, colInt(row, "fence"));
		if (!changed(result)) {
			throw new StoreError(
				"LEASE_HELD",
				"writer lease changed during takeover",
			);
		}
		return { ownerId, fence, expiresAtUtc };
	});
}

export function renewLease(
	db: DatabaseSync,
	clock: Clock,
	lease: WriterLease,
): WriterLease {
	const now = requireUtc(clock.nowUtc(), "clock reading");
	const expiresAtUtc = addMs(now, DEFAULT_LEASE_TTL_MS);
	return inImmediate(db, () => {
		assertActiveLease(db, lease.ownerId, lease.fence, now);
		const result = db
			.prepare(SQL.extendLease)
			.run(expiresAtUtc, lease.ownerId, lease.fence);
		if (!changed(result)) {
			throw new StoreError("LEASE_INVALID", "writer lease was lost");
		}
		return { ownerId: lease.ownerId, fence: lease.fence, expiresAtUtc };
	});
}

/** Expires the lease without resetting the fence counter. False when it is no longer ours. */
export function releaseLease(db: DatabaseSync, lease: WriterLease): boolean {
	const result = db
		.prepare(SQL.extendLease)
		.run(RELEASED_AT_UTC, lease.ownerId, lease.fence);
	return changed(result);
}

export function assertActiveLease(
	db: DatabaseSync,
	ownerId: string,
	fence: number,
	nowUtc: string,
): void {
	const now = requireUtc(nowUtc, "nowUtc");
	const row = db.prepare(SQL.selectLease).get();
	if (row === undefined) {
		throw new StoreError("LEASE_INVALID", "no writer lease is recorded");
	}
	if (colText(row, "owner_id") !== ownerId || colInt(row, "fence") !== fence) {
		throw new StoreError(
			"LEASE_INVALID",
			"writer lease owner or fence differs",
		);
	}
	if (colUtc(row, "expires_at_utc") <= now) {
		throw new StoreError("LEASE_INVALID", "writer lease has expired");
	}
}

/* ------------------------------------------------------------------ */
/* AgentExecutionContext SSOT validation                               */
/* ------------------------------------------------------------------ */

const CONTEXT_KEYS = [
	"contextId",
	"principalId",
	"agentRunId",
	"protocolRevision",
	"trustState",
	"tainted",
	"privateDataSeen",
	"activeHandles",
	"provenanceChain",
	"grantedCapabilities",
	"policyVersion",
	"contextVersion",
	"status",
] as const;
const HANDLE_KEYS = ["serverId", "valueSha256", "expiresAtUtc"] as const;
const PROVENANCE_KEYS = [
	"sourceServerId",
	"mcpMethod",
	"mcpName",
	"traceparent",
	"payloadSha256",
	"observedAtUtc",
] as const;

function invalidContext(field: string): never {
	throw new StoreError("CONTEXT_INVALID", `context field ${field} is invalid`);
}

function parseHandles(value: unknown): Record<string, HandleBinding> {
	if (!isRecord(value)) return invalidContext("activeHandles");
	const keys = Object.keys(value);
	if (keys.length > LIMITS.maxHandlePointers) {
		return invalidContext("activeHandles");
	}
	const entries: [string, HandleBinding][] = [];
	for (const key of keys) {
		if (
			key.length < 1 ||
			key.length > LIMITS.maxPathChars ||
			LONE_SURROGATE.test(key)
		) {
			return invalidContext("activeHandles");
		}
		const handle = value[key];
		if (
			!isRecord(handle) ||
			!hasExactKeys(handle, HANDLE_KEYS) ||
			!isId(handle.serverId) ||
			!isSha256(handle.valueSha256) ||
			!isCanonicalUtc(handle.expiresAtUtc)
		) {
			return invalidContext("activeHandles");
		}
		entries.push([
			key,
			{
				serverId: handle.serverId,
				valueSha256: handle.valueSha256,
				expiresAtUtc: handle.expiresAtUtc,
			},
		]);
	}
	return Object.fromEntries(entries);
}

function parseProvenance(value: unknown): ProvenanceRecord[] {
	if (!Array.isArray(value) || value.length > MAX_PROVENANCE_RECORDS) {
		return invalidContext("provenanceChain");
	}
	const records: ProvenanceRecord[] = [];
	for (const item of value as unknown[]) {
		if (
			!isRecord(item) ||
			!hasExactKeys(item, PROVENANCE_KEYS) ||
			!isId(item.sourceServerId) ||
			!isId(item.mcpMethod) ||
			!(item.mcpName === null || isId(item.mcpName)) ||
			!(
				item.traceparent === null ||
				(typeof item.traceparent === "string" &&
					TRACEPARENT_PATTERN.test(item.traceparent))
			) ||
			!isSha256(item.payloadSha256) ||
			!isCanonicalUtc(item.observedAtUtc)
		) {
			return invalidContext("provenanceChain");
		}
		records.push({
			sourceServerId: item.sourceServerId,
			mcpMethod: item.mcpMethod,
			mcpName: item.mcpName,
			traceparent: item.traceparent,
			payloadSha256: item.payloadSha256,
			observedAtUtc: item.observedAtUtc,
		});
	}
	return records;
}

function parseCapabilities(value: unknown): string[] {
	if (!Array.isArray(value) || value.length > LIMITS.maxCapabilities) {
		return invalidContext("grantedCapabilities");
	}
	const capabilities: string[] = [];
	for (const item of value as unknown[]) {
		if (!isId(item)) return invalidContext("grantedCapabilities");
		capabilities.push(item);
	}
	return capabilities;
}

/** Strict structural and cross-field validation of persisted or incoming context state. */
function parseContext(value: unknown): AgentExecutionContext {
	if (!isRecord(value) || !hasExactKeys(value, CONTEXT_KEYS)) {
		return invalidContext("shape");
	}
	const { protocolRevision, trustState, status } = value;
	if (!isId(value.contextId)) return invalidContext("contextId");
	if (!isId(value.principalId)) return invalidContext("principalId");
	if (!isId(value.agentRunId)) return invalidContext("agentRunId");
	if (
		typeof protocolRevision !== "string" ||
		!(REVISIONS as readonly string[]).includes(protocolRevision)
	) {
		return invalidContext("protocolRevision");
	}
	if (
		typeof trustState !== "string" ||
		!(TRUST_STATES as readonly string[]).includes(trustState)
	) {
		return invalidContext("trustState");
	}
	if (typeof value.tainted !== "boolean") return invalidContext("tainted");
	if (typeof value.privateDataSeen !== "boolean") {
		return invalidContext("privateDataSeen");
	}
	if (!isId(value.policyVersion)) return invalidContext("policyVersion");
	if (!isNonNegativeInt(value.contextVersion)) {
		return invalidContext("contextVersion");
	}
	if (typeof status !== "string" || !CONTEXT_STATUSES.includes(status)) {
		return invalidContext("status");
	}
	if (
		(value.tainted && trustState === "CLEAN") ||
		(!value.tainted && trustState === "TAINTED_EXTERNAL")
	) {
		return invalidContext("trustState");
	}
	const context = {
		contextId: value.contextId,
		principalId: value.principalId,
		agentRunId: value.agentRunId,
		protocolRevision,
		trustState,
		tainted: value.tainted,
		privateDataSeen: value.privateDataSeen,
		activeHandles: parseHandles(value.activeHandles),
		provenanceChain: parseProvenance(value.provenanceChain),
		grantedCapabilities: parseCapabilities(value.grantedCapabilities),
		policyVersion: value.policyVersion,
		contextVersion: value.contextVersion,
		status,
	};
	return context as AgentExecutionContext;
}

function readContext(
	db: DatabaseSync,
	contextId: string,
): AgentExecutionContext {
	const row = db.prepare(SQL.selectContext).get(contextId);
	if (row === undefined) {
		throw new StoreError("CONTEXT_NOT_FOUND", "context does not exist");
	}
	if (row.state_json_valid !== 1) {
		throw new StoreError("CONTEXT_INVALID", "stored context is not valid JSON");
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(colText(row, "state_json"));
	} catch (error) {
		throw new StoreError(
			"CONTEXT_INVALID",
			"stored context is not valid JSON",
			{
				cause: error,
			},
		);
	}
	const context = parseContext(parsed);
	if (
		colText(row, "context_id") !== context.contextId ||
		colText(row, "principal_id") !== context.principalId ||
		colText(row, "agent_run_id") !== context.agentRunId ||
		colInt(row, "context_version") !== context.contextVersion ||
		colInt(row, "tainted") !== (context.tainted ? 1 : 0) ||
		colText(row, "status") !== context.status
	) {
		throw new StoreError(
			"CONTEXT_INVALID",
			"stored context disagrees with its indexed columns",
		);
	}
	return context;
}

function assertContextStep(
	expectedVersion: unknown,
	next: AgentExecutionContext,
): number {
	if (!isNonNegativeInt(expectedVersion)) {
		return invalidInput(
			"expected context version must be a non-negative integer",
		);
	}
	if (next.contextVersion !== expectedVersion + 1) {
		return invalidInput("context version must advance by exactly one");
	}
	return expectedVersion;
}

function assertContextTransition(
	current: AgentExecutionContext,
	next: AgentExecutionContext,
): void {
	if (
		next.contextId !== current.contextId ||
		next.principalId !== current.principalId ||
		next.agentRunId !== current.agentRunId
	) {
		throw new StoreError("CONTEXT_TRANSITION", "context identity is immutable");
	}
	if (
		(current.tainted && !next.tainted) ||
		(current.privateDataSeen && !next.privateDataSeen)
	) {
		throw new StoreError(
			"CONTEXT_TRANSITION",
			"taint and private-data flags never reset",
		);
	}
}

/* ------------------------------------------------------------------ */
/* Prepared audit append and invocation validation                     */
/* ------------------------------------------------------------------ */

function parsePreparedAudit(audit: PreparedAuditAppend): SecurityEvent {
	if (!isRecord(audit)) return invalidInput("prepared audit must be an object");
	const checked = validateSecurityEvent(audit.event);
	if (!checked.ok) {
		return invalidInput(`prepared audit event is invalid: ${checked.reason}`);
	}
	if (!isNonNegativeInt(audit.expectedPreviousSeq)) {
		return invalidInput("expectedPreviousSeq must be a non-negative integer");
	}
	if (checked.value.seq !== audit.expectedPreviousSeq + 1) {
		return invalidInput("event seq must equal expectedPreviousSeq + 1");
	}
	requireSha256(audit.expectedPublicDigest, "expectedPublicDigest");
	requireSha256(audit.expectedPrivateHmac, "expectedPrivateHmac");
	requireSha256(audit.publicDigest, "publicDigest");
	requireSha256(audit.privateHmac, "privateHmac");
	return checked.value;
}

function parseInvocation(invocation: Invocation): void {
	if (!isRecord(invocation)) invalidInput("invocation must be an object");
	const id = invocation.requestId;
	if (!(isId(id) || (typeof id === "number" && Number.isSafeInteger(id)))) {
		invalidInput("requestId must be a string or a safe integer");
	}
	requireId(invocation.contextId, "invocation.contextId");
	requireId(invocation.serverId, "invocation.serverId");
	requireId(invocation.name, "invocation.name");
	if (!INVOCATION_METHODS.includes(invocation.method)) {
		invalidInput("invocation.method is not supported");
	}
	requireSha256(invocation.catalogDigest, "invocation.catalogDigest");
	if (
		invocation.approvalToken !== null &&
		typeof invocation.approvalToken !== "string"
	) {
		invalidInput("invocation.approvalToken must be a string or null");
	}
}

function assertHeadMatches(db: DatabaseSync, audit: PreparedAuditAppend): void {
	const head = db.prepare(SQL.selectHead).get(audit.event.logId);
	if (head === undefined) {
		throw new StoreError("AUDIT_CONFLICT", "audit log has no head");
	}
	if (
		colInt(head, "last_seq") !== audit.expectedPreviousSeq ||
		colText(head, "public_digest") !== audit.expectedPublicDigest ||
		colText(head, "private_hmac") !== audit.expectedPrivateHmac
	) {
		throw new StoreError(
			"AUDIT_CONFLICT",
			"audit head differs from the prepared previous head",
		);
	}
}

function rejectApproval(reason: string): never {
	throw new StoreError("APPROVAL_REJECTED", reason);
}

function sameRecord(a: object, b: object): boolean {
	const left = Object.entries(a);
	return (
		left.length === Object.keys(b).length &&
		left.every(([key, value]) => Reflect.get(b, key) === value)
	);
}

/* ------------------------------------------------------------------ */
/* SqliteStateRepository                                               */
/* ------------------------------------------------------------------ */

export class SqliteStateRepository implements StateRepository {
	private readonly db: DatabaseSync;
	private readonly clock: Clock;
	private readonly leaseProvider: LeaseProvider;
	private readonly hooks: StoreHooks;

	constructor(
		db: DatabaseSync,
		clock: Clock,
		leaseProvider: LeaseProvider,
		hooks: StoreHooks = {},
	) {
		this.db = db;
		this.clock = clock;
		this.leaseProvider = leaseProvider;
		this.hooks = hooks;
	}

	async loadContext(contextId: string): Promise<AgentExecutionContext> {
		return readContext(this.db, requireId(contextId, "contextId"));
	}

	async createContext(context: AgentExecutionContext): Promise<void> {
		const next = parseContext(context);
		this.transact(() => {
			this.assertLease();
			const taken = this.db
				.prepare(SQL.existsContext)
				.get(next.contextId, next.agentRunId);
			if (taken !== undefined) {
				throw new StoreError(
					"CONTEXT_CONFLICT",
					"context id or agent run id already exists",
				);
			}
			this.db
				.prepare(SQL.insertContext)
				.run(
					next.contextId,
					next.principalId,
					next.agentRunId,
					next.contextVersion,
					next.tainted ? 1 : 0,
					next.status,
					JSON.stringify(next),
					this.clock.nowUtc(),
				);
			this.wrote("CONTEXT_UPDATE");
		});
	}

	async saveContext(
		context: AgentExecutionContext,
		expectedVersion: number,
	): Promise<void> {
		const next = parseContext(context);
		const expected = assertContextStep(expectedVersion, next);
		this.transact(() => {
			const now = this.assertLease();
			const current = this.loadForUpdate(next, expected);
			this.updateContext(next, current, now);
		});
	}

	async consumeApproval(
		nonce: string,
		contextId: string,
		argumentsSha256: string,
		nowUtc: string,
	): Promise<boolean> {
		requireId(nonce, "nonce");
		requireId(contextId, "contextId");
		requireSha256(argumentsSha256, "argumentsSha256");
		const now = requireUtc(nowUtc, "nowUtc");
		return this.transact(() => {
			this.assertLease();
			const row = this.db.prepare(SQL.selectApproval).get(nonce);
			if (
				row === undefined ||
				colText(row, "context_id") !== contextId ||
				colText(row, "arguments_sha256") !== argumentsSha256 ||
				row.used_at_utc !== null ||
				row.operation_id !== null ||
				colUtc(row, "expires_at_utc") <= now
			) {
				return false;
			}
			const result = this.db
				.prepare(SQL.consumeApproval)
				.run(now, null, nonce, contextId, argumentsSha256);
			if (!changed(result)) return false;
			this.wrote("APPROVAL_CONSUME");
			return true;
		});
	}

	async commitIntent(input: IntentCommit): Promise<void> {
		const nowUtc = requireUtc(input.nowUtc, "nowUtc");
		const operationId = requireId(input.operationId, "operationId");
		const next = parseContext(input.nextContext);
		const expectedVersion = assertContextStep(
			input.expectedContextVersion,
			next,
		);
		const { invocation, audit } = input;
		parseInvocation(invocation);
		if (invocation.contextId !== next.contextId) {
			invalidInput("invocation targets a different context than nextContext");
		}
		const event = parsePreparedAudit(audit);
		if (
			event.contextId !== invocation.contextId ||
			event.operationId !== operationId ||
			event.serverId !== invocation.serverId
		) {
			invalidInput("audit event is not bound to this invocation and operation");
		}
		if (event.payloadSha256 === null) {
			invalidInput("audit event must carry the canonical arguments digest");
		}
		const argumentsSha256 = event.payloadSha256;
		const claims = this.parseApprovalInput(input);

		this.transact(() => {
			const clockNow = this.assertLease(input.leaseOwnerId, input.leaseFence);
			const current = this.loadForUpdate(next, expectedVersion);
			if (claims !== null) {
				this.verifyApproval(
					claims,
					invocation,
					current,
					expectedVersion,
					argumentsSha256,
					laterUtc(nowUtc, clockNow),
				);
			}
			if (this.db.prepare(SQL.selectOperation).get(operationId) !== undefined) {
				throw new StoreError("OPERATION_CONFLICT", "operation already exists");
			}
			assertHeadMatches(this.db, audit);

			this.updateContext(next, current, nowUtc);
			if (claims !== null) {
				const result = this.db
					.prepare(SQL.consumeApproval)
					.run(
						nowUtc,
						operationId,
						claims.nonce,
						claims.contextId,
						argumentsSha256,
					);
				if (!changed(result)) {
					throw new StoreError(
						"APPROVAL_REJECTED",
						"approval nonce was consumed",
					);
				}
				this.wrote("APPROVAL_CONSUME");
			}
			this.db
				.prepare(SQL.insertOperation)
				.run(
					operationId,
					invocation.contextId,
					invocation.serverId,
					JSON.stringify(invocation.requestId),
					argumentsSha256,
					nowUtc,
				);
			this.wrote("OPERATION_INSERT");
			this.appendAudit(audit);
		});
	}

	async completeOperation(input: OperationCompletion): Promise<void> {
		const operationId = requireId(input.operationId, "operationId");
		if (!COMPLETION_STATUSES.includes(input.status)) {
			invalidInput("completion status is not an allowed final state");
		}
		const completedAtUtc = requireUtc(input.completedAtUtc, "completedAtUtc");
		const event = parsePreparedAudit(input.audit);

		this.transact(() => {
			this.assertLease();
			const operation = this.db.prepare(SQL.selectOperation).get(operationId);
			if (
				operation === undefined ||
				colText(operation, "status") !== "INTENT"
			) {
				throw new StoreError(
					"OPERATION_STATE",
					"operation is unknown or no longer INTENT",
				);
			}
			if (
				event.operationId !== operationId ||
				event.contextId !== colText(operation, "context_id") ||
				event.serverId !== colText(operation, "server_id")
			) {
				invalidInput("audit event is not bound to this operation");
			}
			assertHeadMatches(this.db, input.audit);

			const result = this.db
				.prepare(SQL.completeOperation)
				.run(input.status, completedAtUtc, operationId);
			if (!changed(result)) {
				throw new StoreError(
					"OPERATION_STATE",
					"operation is no longer INTENT",
				);
			}
			this.wrote("OPERATION_UPDATE");
			this.appendAudit(input.audit);
		});
	}

	/**
	 * Appends an event whose digests were prepared outside the store. The event
	 * must be supplied together with its PreparedAuditAppend; without one the
	 * store refuses, because it never computes digests itself.
	 */
	async appendEvent(
		event: SecurityEvent,
		audit?: PreparedAuditAppend,
	): Promise<void> {
		if (audit === undefined) {
			throw new StoreError(
				"AUDIT_PREPARATION_REQUIRED",
				"events must arrive as a prepared audit append",
			);
		}
		const prepared = parsePreparedAudit(audit);
		if (!isRecord(event) || !sameRecord(event, prepared)) {
			invalidInput("event differs from the prepared audit event");
		}
		this.transact(() => {
			this.assertLease();
			assertHeadMatches(this.db, audit);
			this.appendAudit(audit);
		});
	}

	/** Appends a prepared audit link with type-safe signature outside contracts SSOT. */
	async appendPreparedEvent(audit: PreparedAuditAppend): Promise<void> {
		return this.appendEvent(audit.event, audit);
	}

	/* -------------------------------------------------------------- */

	private transact<T>(work: () => T): T {
		return inImmediate(this.db, work);
	}

	private wrote(boundary: WriteBoundary): void {
		this.hooks.afterWrite?.(boundary);
	}

	/** Checks the injected lease against the table; returns the clock reading used. */
	private assertLease(inputOwnerId?: string, inputFence?: number): string {
		const { ownerId, fence } = this.leaseProvider();
		if (
			(inputOwnerId !== undefined && inputOwnerId !== ownerId) ||
			(inputFence !== undefined && inputFence !== fence)
		) {
			throw new StoreError(
				"LEASE_INVALID",
				"input lease differs from the injected lease",
			);
		}
		const now = requireUtc(this.clock.nowUtc(), "clock reading");
		assertActiveLease(this.db, ownerId, fence, now);
		return now;
	}

	/** Reads the persisted context and enforces the version CAS and mutation contract. */
	private loadForUpdate(
		next: AgentExecutionContext,
		expectedVersion: number,
	): AgentExecutionContext {
		const current = readContext(this.db, next.contextId);
		if (current.contextVersion !== expectedVersion) {
			throw new StoreError("CONTEXT_CONFLICT", "context version is stale");
		}
		assertContextTransition(current, next);
		return current;
	}

	private updateContext(
		next: AgentExecutionContext,
		current: AgentExecutionContext,
		updatedAtUtc: string,
	): void {
		const result = this.db
			.prepare(SQL.updateContext)
			.run(
				next.principalId,
				next.agentRunId,
				next.contextVersion,
				next.tainted ? 1 : 0,
				next.status,
				JSON.stringify(next),
				updatedAtUtc,
				next.contextId,
				current.contextVersion,
			);
		if (!changed(result)) {
			throw new StoreError("CONTEXT_CONFLICT", "context version is stale");
		}
		this.wrote("CONTEXT_UPDATE");
	}

	private appendAudit(audit: PreparedAuditAppend): void {
		const { event } = audit;
		const result = this.db
			.prepare(SQL.advanceHead)
			.run(
				event.seq,
				audit.publicDigest,
				audit.privateHmac,
				event.logId,
				audit.expectedPreviousSeq,
				audit.expectedPublicDigest,
				audit.expectedPrivateHmac,
			);
		if (!changed(result)) {
			throw new StoreError(
				"AUDIT_CONFLICT",
				"audit head advanced concurrently",
			);
		}
		this.wrote("AUDIT_HEAD_ADVANCE");
		this.db
			.prepare(SQL.insertEvent)
			.run(
				event.logId,
				event.seq,
				event.event_id,
				event.contextId,
				JSON.stringify(event),
				audit.publicDigest,
				audit.privateHmac,
			);
		this.wrote("EVENT_INSERT");
	}

	private parseApprovalInput(input: IntentCommit): ApprovalClaims | null {
		if (input.approvalClaims === null) return null;
		if (input.invocation.approvalToken === null) {
			invalidInput("approval claims require the invocation approval token");
		}
		const checked = validateApprovalClaims(input.approvalClaims);
		if (!checked.ok) {
			throw new StoreError(
				"APPROVAL_REJECTED",
				`approval claims are invalid: ${checked.reason}`,
			);
		}
		return checked.value;
	}

	/** Read-only: binds claims to the invocation and to the persisted nonce row. */
	private verifyApproval(
		claims: ApprovalClaims,
		invocation: Invocation,
		current: AgentExecutionContext,
		expectedVersion: number,
		argumentsSha256: string,
		now: string,
	): void {
		if (
			claims.contextId !== invocation.contextId ||
			claims.serverId !== invocation.serverId ||
			claims.approvedAction !== invocation.method ||
			claims.targetToolName !== invocation.name ||
			claims.catalogDigest !== invocation.catalogDigest ||
			claims.canonicalArgumentsSha256 !== argumentsSha256 ||
			claims.contextVersion !== expectedVersion ||
			claims.principalId !== current.principalId ||
			claims.agentRunId !== current.agentRunId ||
			claims.policyVersion !== current.policyVersion
		) {
			rejectApproval("approval claims do not bind to this invocation");
		}
		if (claims.expiresAtUtc <= now) rejectApproval("approval has expired");

		const row = this.db.prepare(SQL.selectApproval).get(claims.nonce);
		if (row === undefined) rejectApproval("approval nonce is not persisted");
		if (
			row.used_at_utc !== null ||
			row.operation_id !== null ||
			colText(row, "context_id") !== claims.contextId ||
			colText(row, "arguments_sha256") !== claims.canonicalArgumentsSha256 ||
			colText(row, "expires_at_utc") !== claims.expiresAtUtc
		) {
			rejectApproval(
				"persisted approval row is used or differs from the claims",
			);
		}
		let persisted: unknown;
		try {
			persisted = JSON.parse(colText(row, "claims_json"));
		} catch (error) {
			throw new StoreError(
				"APPROVAL_REJECTED",
				"persisted claims are not JSON",
				{
					cause: error,
				},
			);
		}
		const stored = validateApprovalClaims(persisted);
		if (!stored.ok || !sameRecord(stored.value, claims)) {
			rejectApproval("persisted claims differ from the presented claims");
		}
	}
}
