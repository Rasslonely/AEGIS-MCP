/**
 * Audited dispatch orchestration (SYSTEM_ARCHITECTURE section 5.1, Phase 10
 * unit 10-01).
 *
 * One `HostGateway` serves exactly one host-bound context. The caller supplies
 * an `Invocation` and nothing else: context state, taint, versions and the
 * writer fence are always read from the host repository or the injected lease.
 *
 * Order of events for every dispatch (calls are serialized per context):
 *
 * 1. The invocation is validated and its arguments are frozen into a private
 *    canonical copy before the first await. Later caller mutation cannot change
 *    what is evaluated, audited or sent.
 * 2. The context is loaded from the repository, the signed policy is
 *    evaluated and the catalog digest is checked.
 * 3. One `commitIntent` call hands the repository the next context (taint and
 *    private-data flags already set), the approval claims when a scoped
 *    approval applies, and the prepared audit append. The store owns that
 *    transaction. The gateway never opens one and never writes state through
 *    any other repository method.
 * 4. After the intent is durable, the writer fence is re-read, the mirror line
 *    is appended with fsync, and the stored context is compared with the
 *    context that was committed. Any difference records FAILED and stops
 *    before the upstream sees the request.
 * 5. Only then is the frozen snapshot sent upstream, exactly once. A timeout,
 *    transport error or unusable response after sending records
 *    OUTCOME_UNKNOWN and is never retried or treated as success.
 * 6. `completeOperation` binds the final status and the audit event
 *    atomically for the INTENT operation, the mirror line follows, and only
 *    then is the response released.
 *
 * A moved audit head or context version before the intent is stored is a
 * conflict: nothing was written, so the gateway reloads, re-evaluates and
 * prepares again, up to `MAX_ATTEMPTS`. A consumed approval nonce is never
 * reused: a retry must present a token that still binds to the new context.
 */

import { isDeepStrictEqual } from "node:util";
import { LIMITS } from "../../core/src/artifacts.js";
import {
	CanonicalError,
	canonicalBytes,
	sha256,
} from "../../core/src/canonical.js";
import { mintUuidV7, type RandomBytes } from "../../core/src/context.js";
import type {
	AgentExecutionContext,
	Clock,
	Decision,
	IntentCommit,
	Invocation,
	JsonValue,
	PolicyResult,
	PreparedAuditAppend,
	StateRepository,
} from "../../core/src/contracts.js";
import { evaluate, type VerifiedPolicy } from "../../core/src/policy.js";
import {
	type ApprovalDispatcher,
	ApprovalError,
	type AuditPreparer,
	type AuditRequest,
	type CatalogDigestSource,
} from "./approvals.js";
import {
	assertRecoveryReady,
	type MirrorIO,
	RecoveryError,
	type RecoveryReport,
} from "./recovery.js";
import {
	type LeaseProvider,
	StoreError,
	type StoreErrorCode,
} from "./store.js";

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

/** Attempts to store an intent before a moving head or version is reported. */
export const MAX_ATTEMPTS = 3;
/** Largest accepted canonical upstream response, in bytes (1 MiB). */
export const MAX_RESPONSE_BYTES = 1_048_576;
/** Longest configurable upstream wait, in milliseconds. */
export const MAX_UPSTREAM_TIMEOUT_MS = 300_000;

const REASON_INTENT = "INTENT_COMMITTED";
const REASON_COMPLETED = "OUTCOME_COMPLETED";
const REASON_NOT_SENT = "OUTCOME_FAILED_NOT_SENT";
const REASON_TIMEOUT = "OUTCOME_UNKNOWN_TIMEOUT";
const REASON_TRANSPORT = "OUTCOME_UNKNOWN_TRANSPORT_ERROR";
const REASON_RESPONSE = "OUTCOME_UNKNOWN_RESPONSE_REJECTED";
const REASON_CONTEXT_CHANGED = "FAILED_CONTEXT_CHANGED";
const REASON_CONTEXT_UNAVAILABLE = "FAILED_CONTEXT_UNAVAILABLE";

const INVOCATION_KEYS: readonly string[] = [
	"requestId",
	"contextId",
	"serverId",
	"method",
	"name",
	"arguments",
	"catalogDigest",
	"approvalToken",
];
const METHODS: readonly string[] = [
	"tools/call",
	"resources/read",
	"prompts/get",
];
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const LONE_SURROGATE =
	/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

/** Store refusals that leave nothing written and are safe to recompute. */
const RETRYABLE_STORE_CODES: readonly StoreErrorCode[] = [
	"CONTEXT_CONFLICT",
	"AUDIT_CONFLICT",
];
/** Store refusals after which this process can no longer be a trusted writer. */
const HALTING_STORE_CODES: readonly StoreErrorCode[] = [
	"LEASE_INVALID",
	"ROLLBACK_FAILED",
	"STORE_CORRUPT",
];

/* ------------------------------------------------------------------ */
/* Errors and public types                                             */
/* ------------------------------------------------------------------ */

export type GatewayErrorCode =
	| "INVALID_CONFIG"
	| "INVALID_INVOCATION"
	| "CONTEXT_FORBIDDEN"
	| "CONTEXT_UNAVAILABLE"
	| "CONTEXT_CHANGED"
	| "RECOVERY_NOT_READY"
	| "GATEWAY_HALTED"
	| "POLICY_DENIED"
	| "APPROVAL_REQUIRED"
	| "APPROVAL_FAILED"
	| "CATALOG_MISMATCH"
	| "ENTROPY_FAILED"
	| "AUDIT_FAILED"
	| "COMMIT_CONFLICT"
	| "COMMIT_REJECTED"
	| "COMMIT_FAILED"
	| "LEASE_CHANGED"
	| "MIRROR_FAILED"
	| "OUTCOME_FAILED"
	| "OUTCOME_UNKNOWN"
	| "COMPLETION_FAILED";

export class GatewayError extends Error {
	readonly code: GatewayErrorCode;
	/** Set when the repository refused a write with a typed store error. */
	readonly storeCode: StoreErrorCode | null;

	constructor(
		code: GatewayErrorCode,
		detail: string,
		options?: { cause?: unknown; storeCode?: StoreErrorCode },
	) {
		super(
			detail.startsWith(`${code}: `) ? detail : `${code}: ${detail}`,
			options?.cause === undefined ? undefined : { cause: options.cause },
		);
		this.name = "GatewayError";
		this.code = code;
		this.storeCode = options?.storeCode ?? null;
	}
}

/**
 * Thrown by a transport that can prove the request never left the host, for
 * example a refused connection. Any other transport failure is treated as an
 * unknown outcome, because the upstream may already have acted.
 */
export class UpstreamNotSentError extends Error {
	constructor(message: string, options?: ErrorOptions) {
		super(message, options);
		this.name = "UpstreamNotSentError";
	}
}

/** The frozen snapshot handed to the transport. It carries no host state. */
export interface UpstreamCall {
	readonly operationId: string;
	readonly serverId: string;
	readonly method: Invocation["method"];
	readonly name: string;
	readonly arguments: JsonValue;
	/** Aborted when the gateway stops waiting. */
	readonly signal: AbortSignal;
}

export interface UpstreamTransport {
	send(call: UpstreamCall): Promise<JsonValue>;
}

/** Trusted-host audit chain: prepares appends and renders mirror lines. */
export interface GatewayAudit extends AuditPreparer {
	mirrorLine(prepared: PreparedAuditAppend): string;
}

/** The only repository surface the gateway may use. */
export type GatewayRepository = Pick<
	StateRepository,
	"loadContext" | "commitIntent" | "completeOperation"
> & {
	readonly appendPreparedEvent?: (audit: PreparedAuditAppend) => Promise<void>;
};

export interface GatewayBinding {
	contextId: string;
	principalId: string;
}

export interface GatewayConfig {
	binding: GatewayBinding;
	clock: Clock;
	random: RandomBytes;
	repository: GatewayRepository;
	policy: VerifiedPolicy;
	catalog: CatalogDigestSource;
	audit: GatewayAudit;
	approvals: Pick<ApprovalDispatcher, "commitApprovedIntent">;
	mirror: MirrorIO;
	lease: LeaseProvider;
	recovery: RecoveryReport;
	upstream: UpstreamTransport;
	/** Wait for the upstream after sending, 1..MAX_UPSTREAM_TIMEOUT_MS. */
	upstreamTimeoutMs: number;
	/** When true, record denied/approval-required verdicts in the audit ledger. */
	auditDenials?: boolean;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

function isId(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length >= 1 &&
		value.length <= LIMITS.maxId &&
		!LONE_SURROGATE.test(value)
	);
}

function deepFreeze<T>(value: T): T {
	if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
		Object.freeze(value);
		for (const child of Object.values(value)) deepFreeze(child);
	}
	return value;
}

function invalidInvocation(detail: string, cause?: unknown): GatewayError {
	return new GatewayError(
		"INVALID_INVOCATION",
		detail,
		cause === undefined ? undefined : { cause },
	);
}

/** Own enumerable data properties of a plain object; null for anything else. */
function readPlain(value: unknown): Map<string, unknown> | null {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		return null;
	}
	const prototype = Object.getPrototypeOf(value);
	if (prototype !== Object.prototype && prototype !== null) return null;
	const fields = new Map<string, unknown>();
	for (const key of Reflect.ownKeys(value)) {
		if (typeof key !== "string") return null;
		const descriptor = Object.getOwnPropertyDescriptor(value, key);
		if (
			descriptor === undefined ||
			descriptor.enumerable !== true ||
			!("value" in descriptor)
		) {
			return null;
		}
		fields.set(key, descriptor.value);
	}
	return fields;
}

interface ReadInvocation {
	/** Private copy whose arguments are the deep-frozen canonical form. */
	readonly invocation: Invocation;
	readonly canonicalBytes: Uint8Array;
}

/**
 * Strict synchronous intake. The key set is closed: an invocation carrying
 * state fields such as `tainted`, `trustState` or `contextVersion` is refused
 * rather than ignored.
 */
function readInvocation(input: unknown): ReadInvocation {
	const fields = readPlain(input);
	if (fields === null) throw invalidInvocation("invocation is not plain data");
	if (
		fields.size !== INVOCATION_KEYS.length ||
		!INVOCATION_KEYS.every((key) => fields.has(key))
	) {
		throw invalidInvocation("invocation has unexpected or missing fields");
	}
	const requestId = fields.get("requestId");
	if (
		!(
			isId(requestId) ||
			(typeof requestId === "number" && Number.isSafeInteger(requestId))
		)
	) {
		throw invalidInvocation("requestId must be a string or a safe integer");
	}
	const contextId = fields.get("contextId");
	const serverId = fields.get("serverId");
	const method = fields.get("method");
	const name = fields.get("name");
	const catalogDigest = fields.get("catalogDigest");
	const approvalToken = fields.get("approvalToken");
	if (!isId(contextId)) throw invalidInvocation("contextId is invalid");
	if (!isId(serverId)) throw invalidInvocation("serverId is invalid");
	if (typeof method !== "string" || !METHODS.includes(method)) {
		throw invalidInvocation("method is not supported");
	}
	if (!isId(name)) throw invalidInvocation("name is invalid");
	if (
		typeof catalogDigest !== "string" ||
		!SHA256_PATTERN.test(catalogDigest)
	) {
		throw invalidInvocation("catalogDigest must be 64 lower-case hex digits");
	}
	if (approvalToken !== null && typeof approvalToken !== "string") {
		throw invalidInvocation("approvalToken must be a string or null");
	}
	let bytes: Uint8Array;
	try {
		bytes = canonicalBytes(fields.get("arguments") as JsonValue);
	} catch (error) {
		if (error instanceof CanonicalError) {
			throw invalidInvocation("arguments cannot be canonicalized", error);
		}
		throw error;
	}
	const frozenArguments: JsonValue = deepFreeze(
		JSON.parse(new TextDecoder().decode(bytes)),
	);
	const invocation: Invocation = Object.freeze({
		requestId,
		contextId,
		serverId,
		method: method as Invocation["method"],
		name,
		arguments: frozenArguments,
		catalogDigest,
		approvalToken,
	});
	return { invocation, canonicalBytes: bytes };
}

/** Taint and the private-data flag only ratchet upward; the version advances by one. */
function nextContextFor(
	current: AgentExecutionContext,
	verdict: PolicyResult,
): AgentExecutionContext {
	const tainted =
		current.tainted || verdict.risks.includes("UNTRUSTED_CONTENT_SOURCE");
	return {
		...current,
		tainted,
		trustState: tainted ? "TAINTED_EXTERNAL" : current.trustState,
		privateDataSeen:
			current.privateDataSeen || verdict.risks.includes("PRIVATE_DATA_ACCESS"),
		contextVersion: current.contextVersion + 1,
	};
}

/** A prepared append must describe exactly the operation it is chained for. */
function auditBindingProblem(
	prepared: PreparedAuditAppend,
	request: AuditRequest,
): string | null {
	const event: unknown = prepared?.event;
	const fields = readPlain(event);
	if (fields === null) return "prepared audit append has no event";
	const expected: [string, unknown][] = [
		["operationId", request.operationId],
		["contextId", request.contextId],
		["agentRunId", request.agentRunId],
		["serverId", request.serverId],
		["method", request.method],
		["name", request.name],
		["payloadSha256", request.payloadSha256],
		["decision", request.decision],
	];
	for (const [field, value] of expected) {
		if (fields.get(field) !== value) {
			return `prepared audit event ${field} is not bound to this operation`;
		}
	}
	return null;
}

/** Canonical, bounded JSON or null when the upstream answer cannot be released. */
function acceptResponse(value: unknown): JsonValue | null {
	try {
		const bytes = canonicalBytes(value as JsonValue);
		if (bytes.length > MAX_RESPONSE_BYTES) return null;
		return deepFreeze(JSON.parse(new TextDecoder().decode(bytes)));
	} catch (error) {
		if (error instanceof CanonicalError) return null;
		throw error;
	}
}

type FinalStatus = "COMPLETED" | "FAILED" | "OUTCOME_UNKNOWN";

type SendSettled =
	| { kind: "value"; value: unknown }
	| { kind: "error"; error: unknown }
	| { kind: "timeout" };

/** An intent that is durable in the store. */
interface Committed {
	readonly operationId: string;
	readonly intent: IntentCommit;
}

/* ------------------------------------------------------------------ */
/* HostGateway                                                         */
/* ------------------------------------------------------------------ */

export class HostGateway {
	readonly #config: GatewayConfig;
	#halted: GatewayErrorCode | null = null;
	#tail: Promise<void> = Promise.resolve();

	constructor(config: GatewayConfig) {
		const timeout = config.upstreamTimeoutMs;
		if (
			!Number.isSafeInteger(timeout) ||
			timeout < 1 ||
			timeout > MAX_UPSTREAM_TIMEOUT_MS
		) {
			throw new GatewayError(
				"INVALID_CONFIG",
				`upstreamTimeoutMs must be an integer in 1..${MAX_UPSTREAM_TIMEOUT_MS}`,
			);
		}
		if (
			!isId(config.binding?.contextId) ||
			!isId(config.binding?.principalId)
		) {
			throw new GatewayError(
				"INVALID_CONFIG",
				"binding needs a context id and a principal id",
			);
		}
		this.#config = config;
	}

	/**
	 * Evaluates, audits and forwards one invocation. Resolves with the upstream
	 * result only after the completion event is durable in the store and in the
	 * fsynced mirror. Every other path rejects with a `GatewayError`.
	 */
	async dispatch(invocation: Invocation): Promise<JsonValue> {
		const read = readInvocation(invocation);
		if (read.invocation.contextId !== this.#config.binding.contextId) {
			throw new GatewayError(
				"CONTEXT_FORBIDDEN",
				"invocation names a context this gateway is not bound to",
			);
		}
		this.#assertOperational();
		const argumentsSha256 = await sha256(read.canonicalBytes);
		return this.#serialized(() => this.#run(read.invocation, argumentsSha256));
	}

	#serialized<T>(work: () => Promise<T>): Promise<T> {
		const result = this.#tail.then(work);
		this.#tail = result.then(
			() => undefined,
			() => undefined,
		);
		return result;
	}

	#halt(code: GatewayErrorCode): void {
		this.#halted ??= code;
	}

	#assertOperational(): void {
		if (this.#halted !== null) {
			throw new GatewayError(
				"GATEWAY_HALTED",
				`gateway stopped after ${this.#halted}; restart recovery is required`,
			);
		}
		try {
			assertRecoveryReady(this.#config.recovery, "dispatch");
		} catch (error) {
			if (error instanceof RecoveryError) {
				throw new GatewayError("RECOVERY_NOT_READY", error.message, {
					cause: error,
				});
			}
			throw error;
		}
	}

	/* -------------------------------------------------------------- */
	/* Intent                                                          */
	/* -------------------------------------------------------------- */

	async #run(
		invocation: Invocation,
		argumentsSha256: string,
	): Promise<JsonValue> {
		for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
			this.#assertOperational();
			const committed = await this.#storeIntent(invocation, argumentsSha256);
			if (committed !== null) return this.#execute(committed);
		}
		throw new GatewayError(
			"COMMIT_CONFLICT",
			"context version or audit head kept moving; nothing was stored or sent",
		);
	}

	/** Loads, evaluates and stores one intent. Null means a retryable conflict. */
	async #storeIntent(
		invocation: Invocation,
		argumentsSha256: string,
	): Promise<Committed | null> {
		const context = await this.#loadContext();
		if (
			context.contextId !== this.#config.binding.contextId ||
			context.principalId !== this.#config.binding.principalId
		) {
			throw new GatewayError(
				"CONTEXT_FORBIDDEN",
				"stored context does not belong to the bound principal",
			);
		}
		const verdict = await this.#evaluate(context, invocation, argumentsSha256);
		if (verdict.decision === "REQUIRE_APPROVAL") {
			if (invocation.approvalToken === null) {
				await this.#auditDenialIfEnabled(
					context,
					invocation,
					argumentsSha256,
					"REQUIRE_APPROVAL",
					verdict.reason,
				);
				throw new GatewayError("APPROVAL_REQUIRED", verdict.reason);
			}
		} else if (verdict.decision !== "ALLOW") {
			await this.#auditDenialIfEnabled(
				context,
				invocation,
				argumentsSha256,
				"DENY",
				verdict.reason,
			);
			throw new GatewayError("POLICY_DENIED", verdict.reason);
		}
		try {
			await this.#assertCatalog(invocation);
		} catch (error) {
			if (error instanceof GatewayError) {
				await this.#auditDenialIfEnabled(
					context,
					invocation,
					argumentsSha256,
					"DENY",
					error.code,
				);
			}
			throw error;
		}
		if (verdict.decision === "ALLOW") {
			return this.#storeAllowed(context, invocation, verdict, argumentsSha256);
		}
		try {
			return await this.#storeApproved(invocation);
		} catch (error) {
			if (
				error instanceof GatewayError &&
				(error.code === "APPROVAL_FAILED" ||
					error.code === "POLICY_DENIED" ||
					error.code === "CATALOG_MISMATCH")
			) {
				await this.#auditDenialIfEnabled(
					context,
					invocation,
					argumentsSha256,
					"DENY",
					error.code,
				);
			}
			throw error;
		}
	}

	async #auditDenialIfEnabled(
		context: AgentExecutionContext,
		invocation: Invocation,
		payloadSha256: string,
		decision: "DENY" | "REQUIRE_APPROVAL",
		reason: string,
	): Promise<void> {
		if (
			this.#config.auditDenials !== true ||
			typeof this.#config.repository.appendPreparedEvent !== "function"
		) {
			return;
		}
		const operationId = this.#mintOperationId();
		for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
			const prepared = await this.#prepareAudit({
				operationId,
				contextId: context.contextId,
				agentRunId: context.agentRunId,
				serverId: invocation.serverId,
				method: invocation.method,
				name: invocation.name,
				payloadSha256,
				decision,
				reason,
				occurredAtUtc: this.#config.clock.nowUtc(),
			});
			if (prepared === null) continue;
			try {
				await this.#config.repository.appendPreparedEvent(prepared);
			} catch (error) {
				if (
					error instanceof StoreError &&
					error.code === "AUDIT_CONFLICT" &&
					attempt < MAX_ATTEMPTS
				) {
					continue;
				}
				return;
			}
			this.#appendMirror(prepared);
			return;
		}
	}

	async #loadContext(): Promise<AgentExecutionContext> {
		try {
			return await this.#config.repository.loadContext(
				this.#config.binding.contextId,
			);
		} catch (error) {
			throw new GatewayError(
				"CONTEXT_UNAVAILABLE",
				"context cannot be loaded",
				{
					cause: error,
				},
			);
		}
	}

	async #evaluate(
		context: AgentExecutionContext,
		invocation: Invocation,
		argumentsSha256: string,
	): Promise<PolicyResult> {
		let verdict: PolicyResult;
		try {
			verdict = await evaluate(context, invocation, this.#config.policy);
		} catch (error) {
			throw new GatewayError("POLICY_DENIED", "policy evaluation failed", {
				cause: error,
			});
		}
		if (verdict.argumentsSha256 !== argumentsSha256) {
			throw new GatewayError(
				"POLICY_DENIED",
				"policy evaluated different arguments",
			);
		}
		return verdict;
	}

	async #assertCatalog(invocation: Invocation): Promise<void> {
		let current: string | null;
		try {
			current = await this.#config.catalog.currentDigest(invocation.serverId);
		} catch (error) {
			throw new GatewayError(
				"CATALOG_MISMATCH",
				"current catalog digest is unavailable",
				{ cause: error },
			);
		}
		if (current === null || current !== invocation.catalogDigest) {
			throw new GatewayError(
				"CATALOG_MISMATCH",
				"catalog digest is not the current approved digest",
			);
		}
	}

	/** Policy ALLOW: the gateway builds the intent; any caller token is dropped. */
	async #storeAllowed(
		context: AgentExecutionContext,
		invocation: Invocation,
		verdict: PolicyResult,
		argumentsSha256: string,
	): Promise<Committed | null> {
		const operationId = this.#mintOperationId();
		const now = this.#config.clock.nowUtc();
		const request: AuditRequest = {
			operationId,
			contextId: context.contextId,
			agentRunId: context.agentRunId,
			serverId: invocation.serverId,
			method: invocation.method,
			name: invocation.name,
			payloadSha256: argumentsSha256,
			decision: "ALLOW",
			reason: REASON_INTENT,
			occurredAtUtc: now,
		};
		const audit = await this.#prepareAudit(request);
		if (audit === null) return null;
		const { ownerId, fence } = this.#config.lease();
		const intent: IntentCommit = {
			operationId,
			invocation: Object.freeze({ ...invocation, approvalToken: null }),
			expectedContextVersion: context.contextVersion,
			nextContext: nextContextFor(context, verdict),
			approvalClaims: null,
			audit,
			leaseOwnerId: ownerId,
			leaseFence: fence,
			nowUtc: now,
		};
		try {
			await this.#config.repository.commitIntent(intent);
		} catch (error) {
			return this.#intentRefused(error);
		}
		return { operationId, intent };
	}

	/** Policy REQUIRE_APPROVAL: the dispatcher validates the token and stores the intent. */
	async #storeApproved(invocation: Invocation): Promise<Committed | null> {
		try {
			const approved =
				await this.#config.approvals.commitApprovedIntent(invocation);
			return { operationId: approved.operationId, intent: approved.intent };
		} catch (error) {
			return this.#approvalRefused(error);
		}
	}

	/** Maps a refused intent to a retry (null) or a typed gateway error. */
	#intentRefused(error: unknown): null {
		if (error instanceof StoreError) {
			if (RETRYABLE_STORE_CODES.includes(error.code)) return null;
			if (HALTING_STORE_CODES.includes(error.code))
				this.#halt("COMMIT_REJECTED");
			throw new GatewayError(
				"COMMIT_REJECTED",
				`repository refused the intent (${error.code}); nothing was sent`,
				{ cause: error, storeCode: error.code },
			);
		}
		this.#halt("COMMIT_FAILED");
		throw new GatewayError(
			"COMMIT_FAILED",
			"repository failed while storing the intent; nothing was sent",
			{ cause: error },
		);
	}

	#approvalRefused(error: unknown): null {
		if (!(error instanceof ApprovalError)) return this.#intentRefused(error);
		const options = { cause: error };
		switch (error.code) {
			case "COMMIT_CONFLICT":
				return null;
			case "COMMIT_REJECTED":
				return this.#intentRefused(
					error.cause instanceof StoreError ? error.cause : error,
				);
			case "COMMIT_FAILED":
				return this.#intentRefused(error);
			case "CONTEXT_UNAVAILABLE":
				throw new GatewayError("CONTEXT_UNAVAILABLE", error.message, options);
			case "CATALOG_MISMATCH":
				throw new GatewayError("CATALOG_MISMATCH", error.message, options);
			case "POLICY_DENIED":
				throw new GatewayError("POLICY_DENIED", error.message, options);
			case "INVALID_INVOCATION":
				throw new GatewayError("INVALID_INVOCATION", error.message, options);
			case "AUDIT_FAILED":
				throw new GatewayError("AUDIT_FAILED", error.message, options);
			case "ENTROPY_FAILED":
				throw new GatewayError("ENTROPY_FAILED", error.message, options);
			default:
				throw new GatewayError("APPROVAL_FAILED", error.message, options);
		}
	}

	#mintOperationId(): string {
		try {
			return mintUuidV7(this.#config.clock, this.#config.random);
		} catch (error) {
			throw new GatewayError(
				"ENTROPY_FAILED",
				"operation id cannot be minted",
				{
					cause: error,
				},
			);
		}
	}

	/** Prepared append bound to `request`, or null when the head moved meanwhile. */
	async #prepareAudit(
		request: AuditRequest,
	): Promise<PreparedAuditAppend | null> {
		let prepared: PreparedAuditAppend;
		try {
			prepared = await this.#config.audit.prepare(request);
		} catch (error) {
			if (error instanceof StoreError && error.code === "AUDIT_CONFLICT") {
				return null;
			}
			throw new GatewayError("AUDIT_FAILED", "audit preparation failed", {
				cause: error,
			});
		}
		const problem = auditBindingProblem(prepared, request);
		if (problem !== null) throw new GatewayError("AUDIT_FAILED", problem);
		return prepared;
	}

	/* -------------------------------------------------------------- */
	/* Execution after the intent is durable                           */
	/* -------------------------------------------------------------- */

	async #execute(committed: Committed): Promise<JsonValue> {
		const { intent } = committed;
		this.#assertLeaseUnchanged(intent);
		this.#appendMirror(intent.audit);
		await this.#revalidate(committed);
		this.#assertLeaseUnchanged(intent);
		return this.#send(committed);
	}

	/** The writer fence must still be the one the intent was stored under. */
	#assertLeaseUnchanged(intent: IntentCommit): void {
		const { ownerId, fence } = this.#config.lease();
		if (ownerId !== intent.leaseOwnerId || fence !== intent.leaseFence) {
			this.#halt("LEASE_CHANGED");
			throw new GatewayError(
				"LEASE_CHANGED",
				"writer fence changed after the intent was stored; nothing was sent",
			);
		}
	}

	/** Fsynced mirror line. A failure stops the gateway before any dispatch. */
	#appendMirror(audit: PreparedAuditAppend): void {
		try {
			const line = this.#config.audit.mirrorLine(audit);
			this.#config.mirror.append(new TextEncoder().encode(line));
		} catch (error) {
			this.#halt("MIRROR_FAILED");
			throw new GatewayError(
				"MIRROR_FAILED",
				"audit mirror line was not made durable; nothing was sent",
				{ cause: error },
			);
		}
	}

	/** The stored context must still be exactly the one that was committed. */
	async #revalidate(committed: Committed): Promise<void> {
		let current: AgentExecutionContext;
		try {
			current = await this.#config.repository.loadContext(
				this.#config.binding.contextId,
			);
		} catch (error) {
			await this.#record(
				committed,
				"FAILED",
				REASON_CONTEXT_UNAVAILABLE,
				"DENY",
			);
			throw new GatewayError(
				"CONTEXT_UNAVAILABLE",
				"context could not be re-read before dispatch; nothing was sent",
				{ cause: error },
			);
		}
		if (!isDeepStrictEqual(current, committed.intent.nextContext)) {
			await this.#record(committed, "FAILED", REASON_CONTEXT_CHANGED, "DENY");
			throw new GatewayError(
				"CONTEXT_CHANGED",
				"context changed after the intent was stored; nothing was sent",
			);
		}
	}

	/** Sends the frozen snapshot once and records what is known about the result. */
	async #send(committed: Committed): Promise<JsonValue> {
		const { invocation } = committed.intent;
		const controller = new AbortController();
		const call: UpstreamCall = {
			operationId: committed.operationId,
			serverId: invocation.serverId,
			method: invocation.method,
			name: invocation.name,
			arguments: invocation.arguments,
			signal: controller.signal,
		};
		let timer: ReturnType<typeof setTimeout> | undefined;
		const deadline = new Promise<SendSettled>((resolve) => {
			timer = setTimeout(
				() => resolve({ kind: "timeout" }),
				this.#config.upstreamTimeoutMs,
			);
		});
		const delivery = Promise.resolve()
			.then(() => this.#config.upstream.send(call))
			.then<SendSettled, SendSettled>(
				(value) => ({ kind: "value", value }),
				(error: unknown) => ({ kind: "error", error }),
			);
		let settled: SendSettled;
		try {
			settled = await Promise.race([delivery, deadline]);
		} finally {
			clearTimeout(timer);
		}
		if (settled.kind === "timeout") controller.abort();
		return this.#conclude(committed, settled);
	}

	async #conclude(
		committed: Committed,
		settled: SendSettled,
	): Promise<JsonValue> {
		if (settled.kind === "timeout") {
			await this.#record(committed, "OUTCOME_UNKNOWN", REASON_TIMEOUT, "ALLOW");
			throw new GatewayError(
				"OUTCOME_UNKNOWN",
				"upstream did not answer in time; the request is not retried",
			);
		}
		if (settled.kind === "error") {
			if (settled.error instanceof UpstreamNotSentError) {
				await this.#record(committed, "FAILED", REASON_NOT_SENT, "DENY");
				throw new GatewayError(
					"OUTCOME_FAILED",
					"transport proved the request was never sent",
					{ cause: settled.error },
				);
			}
			await this.#record(
				committed,
				"OUTCOME_UNKNOWN",
				REASON_TRANSPORT,
				"ALLOW",
			);
			throw new GatewayError(
				"OUTCOME_UNKNOWN",
				"transport failed after the request may have been sent",
				{ cause: settled.error },
			);
		}
		const accepted = acceptResponse(settled.value);
		if (accepted === null) {
			await this.#record(
				committed,
				"OUTCOME_UNKNOWN",
				REASON_RESPONSE,
				"ALLOW",
			);
			throw new GatewayError(
				"OUTCOME_UNKNOWN",
				"upstream response is not bounded canonical JSON and was withheld",
			);
		}
		await this.#record(committed, "COMPLETED", REASON_COMPLETED, "ALLOW");
		return accepted;
	}

	/**
	 * Binds the final status and its audit event to the INTENT operation through
	 * `completeOperation`, then makes the mirror line durable. A moved head is
	 * recomputed against the verified head; any other refusal withholds the
	 * response and leaves the operation for startup recovery.
	 */
	async #record(
		committed: Committed,
		status: FinalStatus,
		reason: string,
		decision: Decision,
	): Promise<void> {
		const { intent, operationId } = committed;
		const payloadSha256 = intent.audit.event.payloadSha256;
		if (payloadSha256 === null) {
			throw new GatewayError(
				"COMPLETION_FAILED",
				"intent event carries no argument digest",
			);
		}
		for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
			const occurredAtUtc = this.#config.clock.nowUtc();
			const audit = await this.#prepareAudit({
				operationId,
				contextId: intent.nextContext.contextId,
				agentRunId: intent.nextContext.agentRunId,
				serverId: intent.invocation.serverId,
				method: intent.invocation.method,
				name: intent.invocation.name,
				payloadSha256,
				decision,
				reason,
				occurredAtUtc,
			});
			if (audit === null) continue;
			try {
				await this.#config.repository.completeOperation({
					operationId,
					status,
					audit,
					completedAtUtc: occurredAtUtc,
				});
			} catch (error) {
				if (
					error instanceof StoreError &&
					error.code === "AUDIT_CONFLICT" &&
					attempt < MAX_ATTEMPTS
				) {
					continue;
				}
				throw this.#completionRefused(error);
			}
			this.#appendMirror(audit);
			return;
		}
		throw new GatewayError(
			"COMPLETION_FAILED",
			"audit head kept moving; the outcome was not recorded and the response is withheld",
			{ storeCode: "AUDIT_CONFLICT" },
		);
	}

	#completionRefused(error: unknown): GatewayError {
		if (error instanceof StoreError) {
			if (HALTING_STORE_CODES.includes(error.code)) {
				this.#halt("COMPLETION_FAILED");
			}
			return new GatewayError(
				"COMPLETION_FAILED",
				`repository refused the outcome (${error.code}); the response is withheld`,
				{ cause: error, storeCode: error.code },
			);
		}
		this.#halt("COMPLETION_FAILED");
		return new GatewayError(
			"COMPLETION_FAILED",
			"repository failed while recording the outcome; the response is withheld",
			{ cause: error },
		);
	}
}
