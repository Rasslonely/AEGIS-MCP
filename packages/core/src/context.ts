/**
 * Monotonic execution-context transitions (SYSTEM_ARCHITECTURE §3.1, Phase 08).
 *
 * Every function takes its collaborators as arguments: a `Clock`, a secure
 * entropy source, a `StateRepository` that can also create contexts, and an
 * audit event sink. Nothing here reads ambient state, so the module is
 * browser-safe and runtime-neutral.
 *
 * Guarantees:
 * - Context and run ids are host-minted UUIDv7 (RFC 9562); callers never pick them.
 * - Taint and `privateDataSeen` only ever move from false to true. Approval
 *   changes `trustState` bookkeeping but never clears either flag.
 * - External bytes reach a callback only after the taint and provenance that
 *   describe them are durably saved.
 * - Every persisted mutation advances `contextVersion` by exactly one and is
 *   saved with compare-and-save against the version it was computed from.
 * - Inline provenance is bounded at 128; evicted records are handed to the
 *   sink as audit references before the evicting save, so none is lost.
 * - A context older than one hour is closed. A rolled-back clock locks the
 *   affected context in `BLOCKED_RECOVERY`. Neither path creates a new context.
 */

import { LIMITS } from "./artifacts.js";
import { sha256 } from "./canonical.js";
import {
	type AgentExecutionContext,
	type Clock,
	type HandleBinding,
	type ProvenanceRecord,
	REVISIONS,
	type Revision,
	type StateRepository,
	TRUST_STATES,
	type TrustState,
} from "./contracts.js";

/* ------------------------------------------------------------------ */
/* Bounds and public types                                              */
/* ------------------------------------------------------------------ */

export const CONTEXT_LIMITS = {
	maxInlineProvenance: 128,
	maxActiveHandles: LIMITS.maxHandlePointers,
	handleTtlMs: 1_800_000,
	contextTtlMs: 3_600_000,
	maxSaveAttempts: 3,
	maxId: LIMITS.maxId,
	maxCapabilities: LIMITS.maxCapabilities,
	maxHandleKeyChars: LIMITS.maxPathChars,
} as const;

/** Secure entropy source: returns exactly `length` random bytes. */
export type RandomBytes = (length: number) => Uint8Array;

/**
 * Where an observed input came from. Only an explicit `TRUSTED_LOCAL` keeps a
 * context clean; every other value, including unrecognised ones, taints.
 */
export type ProvenanceOrigin = "TRUSTED_LOCAL" | "EXTERNAL" | "UNKNOWN";

export interface ContextInit {
	principalId: string;
	protocolRevision: Revision;
	policyVersion: string;
	grantedCapabilities: readonly string[];
	origin: ProvenanceOrigin;
}

export interface ExternalExposure {
	sourceServerId: string;
	mcpMethod: string;
	mcpName: string | null;
	traceparent: string | null;
	bytes: Uint8Array;
	origin: ProvenanceOrigin;
}

export interface HandleRequest {
	serverId: string;
	/** Operator-declared JSON pointer; must start with "/". */
	pointer: string;
	valueSha256: string;
}

export type ContextEventKind =
	| "CONTEXT_CREATED"
	| "TAINT_RAISED"
	| "EXTERNAL_EXPOSURE"
	| "TRUSTED_EXPOSURE"
	| "PROVENANCE_ROLLED"
	| "PRIVATE_DATA_SEEN"
	| "APPROVAL_REQUIRED"
	| "APPROVAL_SETTLED"
	| "CAPABILITIES_CHANGED"
	| "HANDLE_BOUND"
	| "HANDLES_EXPIRED"
	| "CONTEXT_CLOSED"
	| "RECOVERY_BLOCKED";

export interface ContextAuditEvent {
	kind: ContextEventKind;
	contextId: string;
	agentRunId: string;
	contextVersion: number;
	occurredAtUtc: string;
	reason: string;
	/** Records the event refers to; for `PROVENANCE_ROLLED`, the evicted ones. */
	provenance: ProvenanceRecord[];
}

export interface ContextEventSink {
	record(event: ContextAuditEvent): Promise<void>;
}

/** `StateRepository` plus the context-creation port the host store exposes. */
export interface ContextRepository extends StateRepository {
	createContext(context: AgentExecutionContext): Promise<void>;
}

export interface ContextDeps {
	clock: Clock;
	random: RandomBytes;
	repository: ContextRepository;
	sink: ContextEventSink;
}

export type ContextFailureCode =
	| "INVALID_INPUT"
	| "CLOCK_INVALID"
	| "CONTEXT_NOT_FOUND"
	| "CONTEXT_INVALID"
	| "CONTEXT_CONFLICT"
	| "CONTEXT_TRANSITION"
	| "CONTEXT_CLOSED"
	| "CONTEXT_EXPIRED"
	| "BLOCKED_RECOVERY"
	| "AUDIT_SINK_FAILED"
	| "HANDLE_LIMIT"
	| "HANDLE_NOT_FOUND"
	| "HANDLE_EXPIRED"
	| "HANDLE_SERVER_MISMATCH"
	| "HANDLE_VALUE_MISMATCH";

export interface ContextSuccess<T> {
	ok: true;
	value: T;
	context: AgentExecutionContext;
}

/**
 * `context` is the state the decision was made against, or the committed
 * state when the failure happened after a save (expiry, recovery lock, audit
 * sink failure). It is null when no context could be loaded.
 */
export interface ContextFailure {
	ok: false;
	code: ContextFailureCode;
	reason: string;
	context: AgentExecutionContext | null;
}

export type ContextOutcome<T> = ContextSuccess<T> | ContextFailure;

/* ------------------------------------------------------------------ */
/* Primitive validators                                                 */
/* ------------------------------------------------------------------ */

const UTC_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const TRACEPARENT_PATTERN = /^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$/;
const UUID_V7_PATTERN =
	/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const LONE_SURROGATE =
	/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const MAX_UUID_V7_MS = 0xffffffffffff;
const STATUSES: readonly string[] = ["ACTIVE", "CLOSED", "BLOCKED_RECOVERY"];

function isId(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length >= 1 &&
		value.length <= CONTEXT_LIMITS.maxId &&
		!LONE_SURROGATE.test(value)
	);
}

function isSha256(value: unknown): value is string {
	return typeof value === "string" && SHA256_PATTERN.test(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Milliseconds for a canonical `YYYY-MM-DDTHH:mm:ss.sssZ` string, else null. */
function parseUtcMs(value: unknown): number | null {
	if (typeof value !== "string" || !UTC_PATTERN.test(value)) return null;
	const parsed = Date.parse(value);
	if (Number.isNaN(parsed) || new Date(parsed).toISOString() !== value) {
		return null;
	}
	return parsed;
}

function toUtc(ms: number): string {
	return new Date(ms).toISOString();
}

function errorCode(error: unknown): string | null {
	if (isRecord(error) && typeof error.code === "string") return error.code;
	return null;
}

function messageOf(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function fail(
	code: ContextFailureCode,
	reason: string,
	context: AgentExecutionContext | null = null,
): ContextFailure {
	return { ok: false, code, reason, context };
}

/* ------------------------------------------------------------------ */
/* UUIDv7                                                               */
/* ------------------------------------------------------------------ */

/**
 * Mints an RFC 9562 UUIDv7: 48-bit big-endian Unix milliseconds from `clock`,
 * version 7, variant 10, and 74 random bits from `random`.
 * Throws `RangeError` for an unusable clock reading or a short entropy source.
 */
export function mintUuidV7(clock: Clock, random: RandomBytes): string {
	const ms = parseUtcMs(clock.nowUtc());
	if (ms === null || ms < 0 || ms > MAX_UUID_V7_MS) {
		throw new RangeError("clock reading cannot be encoded as a UUIDv7 time");
	}
	const entropy = random(10);
	if (!(entropy instanceof Uint8Array) || entropy.length !== 10) {
		throw new RangeError("entropy source must return exactly 10 bytes");
	}
	const bytes = new Uint8Array(16);
	let rest = ms;
	for (let i = 5; i >= 0; i -= 1) {
		bytes[i] = rest % 256;
		rest = Math.floor(rest / 256);
	}
	bytes.set(entropy, 6);
	bytes[6] = 0x70 | ((bytes[6] ?? 0) & 0x0f);
	bytes[8] = 0x80 | ((bytes[8] ?? 0) & 0x3f);
	const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join(
		"",
	);
	return [
		hex.slice(0, 8),
		hex.slice(8, 12),
		hex.slice(12, 16),
		hex.slice(16, 20),
		hex.slice(20),
	].join("-");
}

/** Embedded Unix milliseconds of a lower-case UUIDv7, or null for anything else. */
export function uuidV7TimestampMs(id: string): number | null {
	if (typeof id !== "string" || !UUID_V7_PATTERN.test(id)) return null;
	return Number.parseInt(id.replaceAll("-", "").slice(0, 12), 16);
}

/* ------------------------------------------------------------------ */
/* Handle keys                                                          */
/* ------------------------------------------------------------------ */

/**
 * Key for `activeHandles`: percent-encoded server id, "#", then the JSON
 * pointer. "#" is always escaped inside the server part, so the pair is
 * unambiguous. Inputs must be well-formed UTF-16.
 */
export function handleKey(serverId: string, pointer: string): string {
	return `${encodeURIComponent(serverId)}#${pointer}`;
}

/* ------------------------------------------------------------------ */
/* Structural validation of whole contexts                              */
/* ------------------------------------------------------------------ */

function checkProvenanceRecord(item: unknown): string | null {
	if (!isRecord(item)) return "provenance record is not an object";
	if (!isId(item.sourceServerId)) return "provenance sourceServerId is invalid";
	if (!isId(item.mcpMethod)) return "provenance mcpMethod is invalid";
	if (!(item.mcpName === null || isId(item.mcpName))) {
		return "provenance mcpName is invalid";
	}
	if (
		!(
			item.traceparent === null ||
			(typeof item.traceparent === "string" &&
				TRACEPARENT_PATTERN.test(item.traceparent))
		)
	) {
		return "provenance traceparent is invalid";
	}
	if (!isSha256(item.payloadSha256))
		return "provenance payloadSha256 is invalid";
	if (parseUtcMs(item.observedAtUtc) === null) {
		return "provenance observedAtUtc is invalid";
	}
	return null;
}

function checkHandles(value: unknown): string | null {
	if (!isRecord(value)) return "activeHandles is not an object";
	const keys = Object.keys(value);
	if (keys.length > CONTEXT_LIMITS.maxActiveHandles) {
		return "activeHandles exceeds its bound";
	}
	for (const key of keys) {
		if (
			key.length < 1 ||
			key.length > CONTEXT_LIMITS.maxHandleKeyChars ||
			LONE_SURROGATE.test(key)
		) {
			return "activeHandles key is invalid";
		}
		const handle = value[key];
		if (
			!isRecord(handle) ||
			!isId(handle.serverId) ||
			!isSha256(handle.valueSha256) ||
			parseUtcMs(handle.expiresAtUtc) === null
		) {
			return "activeHandles binding is invalid";
		}
	}
	return null;
}

function checkCapabilityList(list: unknown): string | null {
	if (!Array.isArray(list) || list.length > CONTEXT_LIMITS.maxCapabilities) {
		return "capability list is not an array within its bound";
	}
	const seen = new Set<string>();
	for (const item of list as unknown[]) {
		if (!isId(item)) return "capability is invalid";
		if (seen.has(item)) return "capability list has duplicates";
		seen.add(item);
	}
	return null;
}

/** Field, bound and cross-field validation. Returns a reason, or null if valid. */
function checkContext(context: AgentExecutionContext): string | null {
	if (!isRecord(context)) return "context is not an object";
	if (!isId(context.contextId)) return "contextId is invalid";
	if (!isId(context.principalId)) return "principalId is invalid";
	if (!isId(context.agentRunId)) return "agentRunId is invalid";
	if (!isId(context.policyVersion)) return "policyVersion is invalid";
	if (!(REVISIONS as readonly string[]).includes(context.protocolRevision)) {
		return "protocolRevision is invalid";
	}
	if (!(TRUST_STATES as readonly string[]).includes(context.trustState)) {
		return "trustState is invalid";
	}
	if (typeof context.tainted !== "boolean") return "tainted is invalid";
	if (typeof context.privateDataSeen !== "boolean") {
		return "privateDataSeen is invalid";
	}
	if (
		!Number.isSafeInteger(context.contextVersion) ||
		context.contextVersion < 0
	) {
		return "contextVersion is invalid";
	}
	if (!STATUSES.includes(context.status)) return "status is invalid";
	if (
		(context.tainted && context.trustState === "CLEAN") ||
		(!context.tainted && context.trustState === "TAINTED_EXTERNAL")
	) {
		return "trustState disagrees with tainted";
	}
	if (
		!Array.isArray(context.provenanceChain) ||
		context.provenanceChain.length > CONTEXT_LIMITS.maxInlineProvenance
	) {
		return "provenanceChain exceeds its bound";
	}
	for (const record of context.provenanceChain) {
		const problem = checkProvenanceRecord(record);
		if (problem !== null) return problem;
	}
	const handleProblem = checkHandles(context.activeHandles);
	if (handleProblem !== null) return handleProblem;
	return checkCapabilityList(context.grantedCapabilities);
}

/** Rules a successor state must satisfy relative to the state it replaces. */
function checkSuccessor(
	current: AgentExecutionContext,
	next: AgentExecutionContext,
): string | null {
	if (
		next.contextId !== current.contextId ||
		next.principalId !== current.principalId ||
		next.agentRunId !== current.agentRunId
	) {
		return "context identity is immutable";
	}
	if (
		(current.tainted && !next.tainted) ||
		(current.privateDataSeen && !next.privateDataSeen)
	) {
		return "taint and private-data flags never reset";
	}
	if (next.contextVersion !== current.contextVersion + 1) {
		return "context version must advance by exactly one";
	}
	return checkContext(next);
}

/** First clock-rollback signal found in `context` at `nowMs`, or null. */
function findClockRegression(
	context: AgentExecutionContext,
	startMs: number,
	nowMs: number,
): string | null {
	if (nowMs < startMs) return "clock reads earlier than the context was minted";
	for (const record of context.provenanceChain) {
		const observed = parseUtcMs(record.observedAtUtc);
		if (observed !== null && observed > nowMs) {
			return "clock reads earlier than recorded provenance";
		}
	}
	for (const handle of Object.values(context.activeHandles)) {
		const expires = parseUtcMs(handle.expiresAtUtc);
		if (expires !== null && expires - CONTEXT_LIMITS.handleTtlMs > nowMs) {
			return "clock reads earlier than a handle was issued";
		}
	}
	return null;
}

/* ------------------------------------------------------------------ */
/* Transition engine                                                    */
/* ------------------------------------------------------------------ */

interface PlannedEvent {
	kind: ContextEventKind;
	reason: string;
	provenance: ProvenanceRecord[];
}

type PlanOutcome<T> =
	| { ok: true; value: T }
	| { ok: false; code: ContextFailureCode; reason: string };

type Plan<T> =
	| { kind: "unchanged"; outcome: PlanOutcome<T> }
	| {
			kind: "commit";
			/** Successor state; the engine assigns `contextVersion`. */
			next: AgentExecutionContext;
			events: PlannedEvent[];
			/** Inline records leaving the chain; audited before the save. */
			rolled: ProvenanceRecord[];
			outcome: PlanOutcome<T>;
	  };

type Planner<T> = (
	current: AgentExecutionContext,
	nowUtc: string,
	nowMs: number,
) => Plan<T>;

function settle<T>(
	outcome: PlanOutcome<T>,
	context: AgentExecutionContext,
): ContextOutcome<T> {
	return outcome.ok
		? { ok: true, value: outcome.value, context }
		: fail(outcome.code, outcome.reason, context);
}

function eventOf(
	context: AgentExecutionContext,
	nowUtc: string,
	planned: PlannedEvent,
): ContextAuditEvent {
	return {
		kind: planned.kind,
		contextId: context.contextId,
		agentRunId: context.agentRunId,
		contextVersion: context.contextVersion,
		occurredAtUtc: nowUtc,
		reason: planned.reason,
		provenance: planned.provenance,
	};
}

async function loadValidated(
	repository: ContextRepository,
	contextId: string,
): Promise<ContextSuccess<undefined> | ContextFailure> {
	let loaded: AgentExecutionContext;
	try {
		loaded = await repository.loadContext(contextId);
	} catch (error) {
		const code = errorCode(error);
		if (code === "CONTEXT_NOT_FOUND" || code === "CONTEXT_INVALID") {
			return fail(code, messageOf(error));
		}
		throw error;
	}
	const problem = checkContext(loaded);
	if (problem !== null) return fail("CONTEXT_INVALID", problem);
	if (
		loaded.contextId !== contextId ||
		uuidV7TimestampMs(loaded.contextId) === null ||
		uuidV7TimestampMs(loaded.agentRunId) === null
	) {
		return fail("CONTEXT_INVALID", "context ids are not host-minted UUIDv7");
	}
	return { ok: true, value: undefined, context: loaded };
}

function terminalPlan<T>(
	current: AgentExecutionContext,
	kind: "CONTEXT_CLOSED" | "RECOVERY_BLOCKED",
	reason: string,
): Plan<T> {
	const closed = kind === "CONTEXT_CLOSED";
	return {
		kind: "commit",
		next: { ...current, status: closed ? "CLOSED" : "BLOCKED_RECOVERY" },
		events: [{ kind, reason, provenance: [] }],
		rolled: [],
		outcome: {
			ok: false,
			code: closed ? "CONTEXT_EXPIRED" : "BLOCKED_RECOVERY",
			reason,
		},
	};
}

type Committed<T> = ContextOutcome<T> | "STALE";

async function commit<T>(
	deps: ContextDeps,
	current: AgentExecutionContext,
	plan: Plan<T>,
	nowUtc: string,
): Promise<Committed<T>> {
	if (plan.kind === "unchanged") return settle(plan.outcome, current);
	const next: AgentExecutionContext = {
		...plan.next,
		contextVersion: current.contextVersion + 1,
	};
	const problem = checkSuccessor(current, next);
	if (problem !== null) return fail("CONTEXT_INVALID", problem, current);
	if (plan.rolled.length > 0) {
		try {
			await deps.sink.record(
				eventOf(next, nowUtc, {
					kind: "PROVENANCE_ROLLED",
					reason: "inline provenance bound reached",
					provenance: plan.rolled,
				}),
			);
		} catch (error) {
			return fail(
				"AUDIT_SINK_FAILED",
				`audit reference was not written, nothing saved: ${messageOf(error)}`,
				current,
			);
		}
	}
	try {
		await deps.repository.saveContext(next, current.contextVersion);
	} catch (error) {
		const code = errorCode(error);
		if (code === "CONTEXT_CONFLICT") return "STALE";
		if (code === "CONTEXT_INVALID" || code === "CONTEXT_TRANSITION") {
			return fail(code, messageOf(error), current);
		}
		throw error;
	}
	for (const planned of plan.events) {
		try {
			await deps.sink.record(eventOf(next, nowUtc, planned));
		} catch (error) {
			return fail(
				"AUDIT_SINK_FAILED",
				`state committed at version ${next.contextVersion} but audit failed: ${messageOf(error)}`,
				next,
			);
		}
	}
	return settle(plan.outcome, next);
}

/**
 * Loads, gates, plans and compare-and-saves one transition. A stale save is
 * retried on freshly loaded state up to `maxSaveAttempts`, then reported as
 * `CONTEXT_CONFLICT`. Closed and blocked contexts refuse every transition.
 */
async function transact<T>(
	deps: ContextDeps,
	contextId: string,
	planner: Planner<T>,
): Promise<ContextOutcome<T>> {
	if (!isId(contextId)) return fail("INVALID_INPUT", "contextId is invalid");
	let lastSeen: AgentExecutionContext | null = null;
	for (
		let attempt = 1;
		attempt <= CONTEXT_LIMITS.maxSaveAttempts;
		attempt += 1
	) {
		const loaded = await loadValidated(deps.repository, contextId);
		if (!loaded.ok) return loaded;
		const current = loaded.context;
		lastSeen = current;
		const nowUtc = deps.clock.nowUtc();
		const nowMs = parseUtcMs(nowUtc);
		if (nowMs === null) {
			return fail(
				"CLOCK_INVALID",
				"clock returned a non-canonical time",
				current,
			);
		}
		if (current.status === "CLOSED") {
			return fail("CONTEXT_CLOSED", "context is closed", current);
		}
		if (current.status === "BLOCKED_RECOVERY") {
			return fail(
				"BLOCKED_RECOVERY",
				"context is locked for recovery review",
				current,
			);
		}
		const startMs = uuidV7TimestampMs(current.contextId) ?? 0;
		const regression = findClockRegression(current, startMs, nowMs);
		let plan: Plan<T>;
		if (regression !== null) {
			plan = terminalPlan(current, "RECOVERY_BLOCKED", regression);
		} else if (nowMs - startMs >= CONTEXT_LIMITS.contextTtlMs) {
			plan = terminalPlan(current, "CONTEXT_CLOSED", "context TTL elapsed");
		} else {
			plan = planner(current, nowUtc, nowMs);
		}
		const committed = await commit(deps, current, plan, nowUtc);
		if (committed !== "STALE") return committed;
	}
	return fail(
		"CONTEXT_CONFLICT",
		`context version stayed stale after ${CONTEXT_LIMITS.maxSaveAttempts} attempts`,
		lastSeen,
	);
}

function unchangedOk(): Plan<undefined> {
	return { kind: "unchanged", outcome: { ok: true, value: undefined } };
}

function rejectPlan<T>(code: ContextFailureCode, reason: string): Plan<T> {
	return { kind: "unchanged", outcome: { ok: false, code, reason } };
}

/* ------------------------------------------------------------------ */
/* Creation and resume                                                  */
/* ------------------------------------------------------------------ */

function checkInit(input: ContextInit): string | null {
	if (!isRecord(input)) return "context init is not an object";
	if (!isId(input.principalId)) return "principalId is invalid";
	if (!isId(input.policyVersion)) return "policyVersion is invalid";
	if (!(REVISIONS as readonly string[]).includes(input.protocolRevision)) {
		return "protocolRevision is invalid";
	}
	return checkCapabilityList(input.grantedCapabilities);
}

/**
 * Creates a new context at version 1. Ids are minted here from `clock` and
 * `random`. Unless `origin` is exactly `TRUSTED_LOCAL`, the context starts
 * tainted.
 */
export async function createContext(
	deps: ContextDeps,
	input: ContextInit,
): Promise<ContextOutcome<undefined>> {
	const problem = checkInit(input);
	if (problem !== null) return fail("INVALID_INPUT", problem);
	if (parseUtcMs(deps.clock.nowUtc()) === null) {
		return fail("CLOCK_INVALID", "clock returned a non-canonical time");
	}
	const contextId = mintUuidV7(deps.clock, deps.random);
	const agentRunId = mintUuidV7(deps.clock, deps.random);
	if (contextId === agentRunId) {
		return fail("CONTEXT_INVALID", "entropy source repeated an identifier");
	}
	const tainted = input.origin !== "TRUSTED_LOCAL";
	const context: AgentExecutionContext = {
		contextId,
		principalId: input.principalId,
		agentRunId,
		protocolRevision: input.protocolRevision,
		trustState: tainted ? "TAINTED_EXTERNAL" : "CLEAN",
		tainted,
		privateDataSeen: false,
		activeHandles: {},
		provenanceChain: [],
		grantedCapabilities: [...input.grantedCapabilities],
		policyVersion: input.policyVersion,
		contextVersion: 1,
		status: "ACTIVE",
	};
	const invalid = checkContext(context);
	if (invalid !== null) return fail("CONTEXT_INVALID", invalid);
	try {
		await deps.repository.createContext(context);
	} catch (error) {
		const code = errorCode(error);
		if (code === "CONTEXT_CONFLICT" || code === "CONTEXT_INVALID") {
			return fail(code, messageOf(error));
		}
		throw error;
	}
	try {
		await deps.sink.record(
			eventOf(context, deps.clock.nowUtc(), {
				kind: "CONTEXT_CREATED",
				reason: tainted
					? "created tainted: origin is not trusted-local"
					: "created clean from trusted-local origin",
				provenance: [],
			}),
		);
	} catch (error) {
		return fail(
			"AUDIT_SINK_FAILED",
			`context stored but creation audit failed: ${messageOf(error)}`,
			context,
		);
	}
	return { ok: true, value: undefined, context };
}

/**
 * Loads a context and applies the TTL and rollback gates. Expiry persists
 * `CLOSED`; it never yields a fresh context. Does not change a healthy context.
 */
export function resumeContext(
	deps: ContextDeps,
	contextId: string,
): Promise<ContextOutcome<undefined>> {
	return transact(deps, contextId, unchangedOk);
}

/* ------------------------------------------------------------------ */
/* External exposure                                                    */
/* ------------------------------------------------------------------ */

function checkExposure(exposure: ExternalExposure): string | null {
	if (!isRecord(exposure)) return "exposure is not an object";
	if (!isId(exposure.sourceServerId)) return "sourceServerId is invalid";
	if (!isId(exposure.mcpMethod)) return "mcpMethod is invalid";
	if (!(exposure.mcpName === null || isId(exposure.mcpName))) {
		return "mcpName is invalid";
	}
	if (
		!(
			exposure.traceparent === null ||
			(typeof exposure.traceparent === "string" &&
				TRACEPARENT_PATTERN.test(exposure.traceparent))
		)
	) {
		return "traceparent is invalid";
	}
	if (!(exposure.bytes instanceof Uint8Array))
		return "bytes must be a Uint8Array";
	return null;
}

function trustAfterTaint(current: TrustState, tainted: boolean): TrustState {
	if (!tainted) return current;
	return current === "REQUIRES_APPROVAL" ? current : "TAINTED_EXTERNAL";
}

/**
 * Records `exposure` against the context, raises taint unless the origin is
 * exactly `TRUSTED_LOCAL`, saves, and only then passes the bytes to `release`.
 * If the save, audit write, or any gate fails, `release` is never called.
 * An error thrown by `release` propagates; the taint is already durable.
 */
export async function exposeExternal<T>(
	deps: ContextDeps,
	contextId: string,
	exposure: ExternalExposure,
	release: (bytes: Uint8Array) => T | Promise<T>,
): Promise<ContextOutcome<T>> {
	const problem = checkExposure(exposure);
	if (problem !== null) return fail("INVALID_INPUT", problem);
	const bytes = exposure.bytes.slice();
	const payloadSha256 = await sha256(bytes);
	const taints = exposure.origin !== "TRUSTED_LOCAL";
	const outcome = await transact<undefined>(
		deps,
		contextId,
		(current, nowUtc) => {
			const record: ProvenanceRecord = {
				sourceServerId: exposure.sourceServerId,
				mcpMethod: exposure.mcpMethod,
				mcpName: exposure.mcpName,
				traceparent: exposure.traceparent,
				payloadSha256,
				observedAtUtc: nowUtc,
			};
			const chain = [...current.provenanceChain, record];
			const overflow = Math.max(
				0,
				chain.length - CONTEXT_LIMITS.maxInlineProvenance,
			);
			const tainted = current.tainted || taints;
			const events: PlannedEvent[] = [];
			if (tainted && !current.tainted) {
				events.push({
					kind: "TAINT_RAISED",
					reason: "external or unknown provenance observed",
					provenance: [record],
				});
			}
			events.push({
				kind: taints ? "EXTERNAL_EXPOSURE" : "TRUSTED_EXPOSURE",
				reason: taints
					? "external bytes released after taint was saved"
					: "trusted-local bytes released",
				provenance: [record],
			});
			return {
				kind: "commit",
				next: {
					...current,
					tainted,
					trustState: trustAfterTaint(current.trustState, tainted),
					provenanceChain: chain.slice(overflow),
				},
				events,
				rolled: chain.slice(0, overflow),
				outcome: { ok: true, value: undefined },
			};
		},
	);
	if (!outcome.ok) return outcome;
	return { ok: true, value: await release(bytes), context: outcome.context };
}

/* ------------------------------------------------------------------ */
/* Trust-state and capability mutations                                 */
/* ------------------------------------------------------------------ */

/** Latches `privateDataSeen`. Idempotent; the flag is never reset. */
export function markPrivateDataSeen(
	deps: ContextDeps,
	contextId: string,
): Promise<ContextOutcome<undefined>> {
	return transact<undefined>(deps, contextId, (current) =>
		current.privateDataSeen
			? unchangedOk()
			: {
					kind: "commit",
					next: { ...current, privateDataSeen: true },
					events: [
						{
							kind: "PRIVATE_DATA_SEEN",
							reason: "private data observed in this context",
							provenance: [],
						},
					],
					rolled: [],
					outcome: { ok: true, value: undefined },
				},
	);
}

/** Moves trust state to `REQUIRES_APPROVAL` without touching `tainted`. */
export function requireApproval(
	deps: ContextDeps,
	contextId: string,
): Promise<ContextOutcome<undefined>> {
	return transact<undefined>(deps, contextId, (current) =>
		current.trustState === "REQUIRES_APPROVAL"
			? unchangedOk()
			: {
					kind: "commit",
					next: { ...current, trustState: "REQUIRES_APPROVAL" },
					events: [
						{
							kind: "APPROVAL_REQUIRED",
							reason: "operator approval required before further action",
							provenance: [],
						},
					],
					rolled: [],
					outcome: { ok: true, value: undefined },
				},
	);
}

/**
 * Leaves `REQUIRES_APPROVAL`. A tainted context returns to `TAINTED_EXTERNAL`;
 * approval never clears taint or private-data flags.
 */
export function settleApproval(
	deps: ContextDeps,
	contextId: string,
): Promise<ContextOutcome<undefined>> {
	return transact<undefined>(deps, contextId, (current) =>
		current.trustState !== "REQUIRES_APPROVAL"
			? unchangedOk()
			: {
					kind: "commit",
					next: {
						...current,
						trustState: current.tainted ? "TAINTED_EXTERNAL" : "CLEAN",
					},
					events: [
						{
							kind: "APPROVAL_SETTLED",
							reason: "approval settled; taint is unchanged",
							provenance: [],
						},
					],
					rolled: [],
					outcome: { ok: true, value: undefined },
				},
	);
}

function checkCapabilityInput(list: readonly string[]): string | null {
	if (!Array.isArray(list)) return "capabilities must be an array";
	for (const item of list as unknown[]) {
		if (!isId(item)) return "capability is invalid";
	}
	return null;
}

function capabilityPlan(
	current: AgentExecutionContext,
	granted: string[],
	reason: string,
): Plan<undefined> {
	return {
		kind: "commit",
		next: { ...current, grantedCapabilities: granted },
		events: [{ kind: "CAPABILITIES_CHANGED", reason, provenance: [] }],
		rolled: [],
		outcome: { ok: true, value: undefined },
	};
}

/** Adds capabilities. The set is bounded; a no-op grant does not bump the version. */
export function grantCapabilities(
	deps: ContextDeps,
	contextId: string,
	capabilities: readonly string[],
): Promise<ContextOutcome<undefined>> {
	const problem = checkCapabilityInput(capabilities);
	if (problem !== null) {
		return Promise.resolve(fail("INVALID_INPUT", problem));
	}
	return transact<undefined>(deps, contextId, (current) => {
		const held = new Set(current.grantedCapabilities);
		const added = [...new Set(capabilities)].filter((c) => !held.has(c));
		if (added.length === 0) return unchangedOk();
		const merged = [...current.grantedCapabilities, ...added];
		if (merged.length > CONTEXT_LIMITS.maxCapabilities) {
			return rejectPlan("INVALID_INPUT", "capability set exceeds its bound");
		}
		return capabilityPlan(current, merged, "capabilities granted");
	});
}

/** Removes capabilities. A revoke that removes nothing does not bump the version. */
export function revokeCapabilities(
	deps: ContextDeps,
	contextId: string,
	capabilities: readonly string[],
): Promise<ContextOutcome<undefined>> {
	const problem = checkCapabilityInput(capabilities);
	if (problem !== null) {
		return Promise.resolve(fail("INVALID_INPUT", problem));
	}
	return transact<undefined>(deps, contextId, (current) => {
		const drop = new Set(capabilities);
		const kept = current.grantedCapabilities.filter((c) => !drop.has(c));
		if (kept.length === current.grantedCapabilities.length) {
			return unchangedOk();
		}
		return capabilityPlan(current, kept, "capabilities revoked");
	});
}

/* ------------------------------------------------------------------ */
/* Handles                                                              */
/* ------------------------------------------------------------------ */

function checkHandleRequest(request: HandleRequest): string | null {
	if (!isRecord(request)) return "handle request is not an object";
	if (!isId(request.serverId)) return "serverId is invalid";
	if (
		typeof request.pointer !== "string" ||
		!request.pointer.startsWith("/") ||
		LONE_SURROGATE.test(request.pointer)
	) {
		return "pointer must be a JSON pointer starting with /";
	}
	if (!isSha256(request.valueSha256)) return "valueSha256 is invalid";
	if (
		handleKey(request.serverId, request.pointer).length >
		CONTEXT_LIMITS.maxHandleKeyChars
	) {
		return "handle key exceeds its bound";
	}
	return null;
}

interface HandleSplit {
	live: Record<string, HandleBinding>;
	expiredKeys: string[];
}

function splitHandles(
	handles: Record<string, HandleBinding>,
	nowMs: number,
): HandleSplit {
	const live: Record<string, HandleBinding> = {};
	const expiredKeys: string[] = [];
	for (const [key, binding] of Object.entries(handles)) {
		const expires = parseUtcMs(binding.expiresAtUtc) ?? 0;
		if (expires <= nowMs) {
			expiredKeys.push(key);
		} else {
			live[key] = binding;
		}
	}
	return { live, expiredKeys };
}

function expiredEvent(count: number): PlannedEvent {
	return {
		kind: "HANDLES_EXPIRED",
		reason: `${count} handle(s) passed their ${CONTEXT_LIMITS.handleTtlMs} ms lifetime`,
		provenance: [],
	};
}

/**
 * Binds a handle for 30 minutes. Expired handles are pruned in the same save.
 * At 128 live handles a new key is refused rather than evicting a live one.
 */
export function bindHandle(
	deps: ContextDeps,
	contextId: string,
	request: HandleRequest,
): Promise<ContextOutcome<undefined>> {
	const problem = checkHandleRequest(request);
	if (problem !== null) {
		return Promise.resolve(fail("INVALID_INPUT", problem));
	}
	const key = handleKey(request.serverId, request.pointer);
	return transact<undefined>(deps, contextId, (current, _nowUtc, nowMs) => {
		const { live, expiredKeys } = splitHandles(current.activeHandles, nowMs);
		if (
			!Object.hasOwn(live, key) &&
			Object.keys(live).length >= CONTEXT_LIMITS.maxActiveHandles
		) {
			return rejectPlan("HANDLE_LIMIT", "active handle bound reached");
		}
		const events: PlannedEvent[] = [];
		if (expiredKeys.length > 0) events.push(expiredEvent(expiredKeys.length));
		events.push({
			kind: "HANDLE_BOUND",
			reason: "handle bound with a 30 minute lifetime",
			provenance: [],
		});
		return {
			kind: "commit",
			next: {
				...current,
				activeHandles: {
					...live,
					[key]: {
						serverId: request.serverId,
						valueSha256: request.valueSha256,
						expiresAtUtc: toUtc(nowMs + CONTEXT_LIMITS.handleTtlMs),
					},
				},
			},
			events,
			rolled: [],
			outcome: { ok: true, value: undefined },
		};
	});
}

/**
 * Checks that `request` names a live handle bound to the same server and
 * value. Expired handles are removed and the removal is saved, so a replayed
 * request later reports `HANDLE_NOT_FOUND`. A value bound to another server
 * is `HANDLE_SERVER_MISMATCH`.
 */
export function resolveHandle(
	deps: ContextDeps,
	contextId: string,
	request: HandleRequest,
): Promise<ContextOutcome<HandleBinding>> {
	const problem = checkHandleRequest(request);
	if (problem !== null) {
		return Promise.resolve(fail("INVALID_INPUT", problem));
	}
	const key = handleKey(request.serverId, request.pointer);
	return transact<HandleBinding>(deps, contextId, (current, _nowUtc, nowMs) => {
		const { live, expiredKeys } = splitHandles(current.activeHandles, nowMs);
		let outcome: PlanOutcome<HandleBinding>;
		const bound = Object.hasOwn(live, key) ? live[key] : undefined;
		if (bound !== undefined) {
			outcome =
				bound.valueSha256 === request.valueSha256
					? { ok: true, value: { ...bound } }
					: {
							ok: false,
							code: "HANDLE_VALUE_MISMATCH",
							reason: "value differs from the bound handle",
						};
		} else if (expiredKeys.includes(key)) {
			outcome = {
				ok: false,
				code: "HANDLE_EXPIRED",
				reason: "handle lifetime elapsed",
			};
		} else if (
			Object.values(live).some(
				(b) =>
					b.valueSha256 === request.valueSha256 &&
					b.serverId !== request.serverId,
			)
		) {
			outcome = {
				ok: false,
				code: "HANDLE_SERVER_MISMATCH",
				reason: "handle value is bound to a different server",
			};
		} else {
			outcome = {
				ok: false,
				code: "HANDLE_NOT_FOUND",
				reason: "no live handle for this server and pointer",
			};
		}
		if (expiredKeys.length === 0) return { kind: "unchanged", outcome };
		return {
			kind: "commit",
			next: { ...current, activeHandles: live },
			events: [expiredEvent(expiredKeys.length)],
			rolled: [],
			outcome,
		};
	});
}
