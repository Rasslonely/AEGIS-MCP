/**
 * Multi Round-Trip Requests for the 2026-07-28 era (SYSTEM_ARCHITECTURE §3.3,
 * Phase 05-02). Browser-safe: no Node built-in imports, only `TextEncoder`,
 * `Date` and sibling modules.
 *
 * `MrtrCoordinator` is a state machine over injected dependencies: a `Clock`
 * and two id minters. It owns no timer, socket or gateway. One continuation
 * follows one original request through at most four `input_required` rounds:
 *
 *   start -> receive (input_required) -> prepareRetry -> receive -> ...
 *
 * - `input_required` is accepted only for `tools/call`, `prompts/get` and
 *   `resources/read`, and only as the reply to the request that is active.
 * - `inputRequests` must be a map of at most 8 entries. `requestState` is an
 *   opaque string of at most 64 KiB. It is never parsed, trimmed or
 *   normalised, and the retry echoes the same string byte for byte.
 * - The original request id is kept for correlation. Every retry uses a fresh
 *   id that no earlier request of the continuation used. Replies are handed
 *   back with the original id restored.
 * - A retry is allowed only for exactly the requested input ids, only for the
 *   same invocation (context, server, method, name, arguments hash), only
 *   after a bounded backoff, and only once at a time per continuation.
 * - A continuation lives 120 seconds from `start`. Rounds, inputs, state size
 *   and live continuations are capped. A server that repeats the same state
 *   and inputs is treated as a retry loop.
 * - MRTR traffic is never cacheable (`mustNotCache`).
 *
 * Every rejection is an `MrtrError` with a stable `code` and a fixed message
 * that never echoes input text.
 */
import { LIMITS } from "./artifacts.js";
import type { Clock, Continuation, JsonRpcId, JsonValue } from "./contracts.js";
import type { RpcResponse } from "./wire.js";

export const MRTR_METHODS = [
	"tools/call",
	"prompts/get",
	"resources/read",
] as const;
export type MrtrMethod = (typeof MRTR_METHODS)[number];

/** Server-to-client request kinds that may appear in `inputRequests`. */
export const MRTR_INPUT_METHODS = [
	"elicitation/create",
	"sampling/createMessage",
	"roots/list",
] as const;

export const MRTR_LIMITS = Object.freeze({
	maxRounds: 4,
	maxInputsPerRound: 8,
	maxStateBytes: 64 * 1024,
	ttlMs: 120_000,
	backoffBaseMs: 250,
	backoffMaxMs: 2000,
	maxActive: 256,
} as const);

const MRTR_ERRORS = {
	INVALID_OPTIONS: "options are invalid",
	INVALID_BINDING: "invocation binding is invalid",
	METHOD_NOT_SUPPORTED: "method cannot return input_required",
	UNKNOWN_CONTINUATION: "continuation is not active",
	EXPIRED: "continuation has expired",
	INVALID_STATE: "continuation does not allow this step now",
	CONCURRENT_RETRY: "a retry for this continuation is already in flight",
	RESPONSE_ID_MISMATCH: "response id does not match the active request",
	INVALID_RESULT: "input_required result is malformed",
	STATE_TOO_LARGE: "requestState exceeds the size cap",
	TOO_MANY_INPUTS: "inputRequests exceeds the per-round cap",
	ROUND_LIMIT: "round limit reached",
	LOOP_DETECTED: "server repeated the same state and inputs",
	BACKOFF_ACTIVE: "retry attempted before the backoff elapsed",
	BINDING_MISMATCH: "retry does not match the original invocation",
	MISSING_INPUT: "a requested input was not answered",
	UNKNOWN_INPUT: "an answer names an input that was not requested",
	EXTRA_INPUT: "answers were supplied but none were requested",
	INVALID_INPUT_RESPONSE: "input responses are malformed",
	ID_REUSED: "request id was already used",
	CAPACITY: "too many active continuations",
} as const satisfies Record<string, string>;

export type MrtrErrorCode = keyof typeof MRTR_ERRORS;

export class MrtrError extends Error {
	readonly code: MrtrErrorCode;
	/** Fixed, payload-free text that is safe to send to a peer. */
	readonly publicMessage: string;
	/** Milliseconds until a retry is allowed; set only for `BACKOFF_ACTIVE`. */
	readonly retryAfterMs: number | null;

	constructor(code: MrtrErrorCode, retryAfterMs: number | null = null) {
		super(`${code}: ${MRTR_ERRORS[code]}`);
		this.name = "MrtrError";
		this.code = code;
		this.publicMessage = MRTR_ERRORS[code];
		this.retryAfterMs = retryAfterMs;
	}
}

type JsonObject = { [key: string]: JsonValue };

function isJsonObject(value: JsonValue | undefined): value is JsonObject {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isMrtrMethod(value: string): value is MrtrMethod {
	return (MRTR_METHODS as readonly string[]).includes(value);
}

function isInputMethod(value: string): boolean {
	return (MRTR_INPUT_METHODS as readonly string[]).includes(value);
}

function isRequestId(value: JsonValue | undefined): value is JsonRpcId {
	if (typeof value === "string") {
		return value.length >= 1 && value.length <= LIMITS.maxId;
	}
	return typeof value === "number" && Number.isSafeInteger(value);
}

function boundedText(value: JsonValue | undefined, maxChars: number): boolean {
	return (
		typeof value === "string" && value.length >= 1 && value.length <= maxChars
	);
}

/**
 * Delay before the retry that follows `round` (1-based): 250 ms doubled per
 * round and capped at 2000 ms. There is no jitter, so the schedule is exact.
 */
export function mrtrBackoffMs(round: number): number {
	if (!Number.isSafeInteger(round) || round < 1) {
		throw new MrtrError("INVALID_OPTIONS");
	}
	if (round > MRTR_LIMITS.maxRounds) {
		throw new MrtrError("ROUND_LIMIT");
	}
	return Math.min(
		MRTR_LIMITS.backoffMaxMs,
		MRTR_LIMITS.backoffBaseMs * 2 ** (round - 1),
	);
}

/** True when the reply is an `input_required` result (not an error reply). */
export function isInputRequired(response: RpcResponse): boolean {
	if ("error" in response) {
		return false;
	}
	const result = response.result;
	return (
		isJsonObject(result) &&
		Object.hasOwn(result, "resultType") &&
		result.resultType === "input_required"
	);
}

/** The invocation a continuation is tied to. Compared exactly on every retry. */
export interface MrtrBinding {
	readonly contextId: string;
	readonly serverId: string;
	readonly method: string;
	/** Tool or prompt name, or the resource uri. */
	readonly name: string;
	/** Lower-case hex SHA-256 of the original arguments. */
	readonly argumentsSha256: string;
}

export interface MrtrOptions {
	readonly clock: Clock;
	/** Mints the id of each retry. A repeated id is rejected, not retried. */
	readonly mintRequestId: () => JsonRpcId;
	readonly mintContinuationId: () => string;
}

export type MrtrOutcome =
	| {
			/** A final reply, success or error, with the original id restored. */
			readonly kind: "complete";
			readonly response: RpcResponse;
			readonly continuation: Continuation;
			/** True when the reply answers a retry. */
			readonly mustNotCache: boolean;
	  }
	| {
			readonly kind: "input_required";
			readonly continuation: Continuation;
			readonly inputRequests: { readonly [inputId: string]: JsonValue };
			/** Minimum wait before `prepareRetry` is accepted. */
			readonly retryAfterMs: number;
			readonly mustNotCache: true;
	  };

export interface MrtrRetryFields {
	readonly inputResponses?: { readonly [inputId: string]: JsonValue };
	readonly requestState?: string;
}

export interface MrtrRetry {
	readonly continuation: Continuation;
	/** Fresh id for the retry request. Never the original id. */
	readonly requestId: JsonRpcId;
	/** Members to merge into the retry request's `params`. */
	readonly fields: MrtrRetryFields;
	readonly mustNotCache: true;
}

type Phase = "initial_in_flight" | "awaiting_input" | "retry_in_flight";

interface Entry {
	readonly continuationId: string;
	readonly binding: MrtrBinding;
	readonly originalRequestId: JsonRpcId;
	readonly usedIds: Set<JsonRpcId>;
	readonly expiresAtUtc: string;
	readonly deadlineMs: number;
	currentRequestId: JsonRpcId;
	inputIds: string[];
	requestState: string | null;
	round: number;
	phase: Phase;
	retryNotBeforeMs: number;
}

function checkBinding(binding: MrtrBinding): MrtrBinding {
	if (typeof binding !== "object" || binding === null) {
		throw new MrtrError("INVALID_BINDING");
	}
	if (typeof binding.method !== "string") {
		throw new MrtrError("INVALID_BINDING");
	}
	if (!isMrtrMethod(binding.method)) {
		throw new MrtrError("METHOD_NOT_SUPPORTED");
	}
	if (
		!boundedText(binding.contextId, LIMITS.maxId) ||
		!boundedText(binding.serverId, LIMITS.maxId) ||
		!boundedText(binding.name, LIMITS.maxUriChars) ||
		typeof binding.argumentsSha256 !== "string" ||
		!/^[0-9a-f]{64}$/.test(binding.argumentsSha256)
	) {
		throw new MrtrError("INVALID_BINDING");
	}
	return {
		contextId: binding.contextId,
		serverId: binding.serverId,
		method: binding.method,
		name: binding.name,
		argumentsSha256: binding.argumentsSha256,
	};
}

function sameBinding(left: MrtrBinding, right: MrtrBinding): boolean {
	return (
		left.contextId === right.contextId &&
		left.serverId === right.serverId &&
		left.method === right.method &&
		left.name === right.name &&
		left.argumentsSha256 === right.argumentsSha256
	);
}

function utf8Length(text: string): number {
	// Every UTF-16 unit is at least one byte, so a longer string is too big.
	if (text.length > MRTR_LIMITS.maxStateBytes) {
		return text.length;
	}
	return new TextEncoder().encode(text).length;
}

function sameIds(left: readonly string[], right: readonly string[]): boolean {
	if (left.length !== right.length) {
		return false;
	}
	const known = new Set(left);
	return right.every((id) => known.has(id));
}

function checkInputRequests(raw: JsonValue | undefined): {
	requests: JsonObject;
	ids: string[];
} {
	if (raw === undefined) {
		return { requests: {}, ids: [] };
	}
	if (!isJsonObject(raw)) {
		throw new MrtrError("INVALID_RESULT");
	}
	const ids = Object.keys(raw);
	if (ids.length > MRTR_LIMITS.maxInputsPerRound) {
		throw new MrtrError("TOO_MANY_INPUTS");
	}
	for (const id of ids) {
		const request = raw[id];
		if (
			!boundedText(id, LIMITS.maxId) ||
			request === undefined ||
			!isJsonObject(request) ||
			typeof request.method !== "string" ||
			!isInputMethod(request.method) ||
			(Object.hasOwn(request, "params") && !isJsonObject(request.params))
		) {
			throw new MrtrError("INVALID_RESULT");
		}
	}
	return { requests: raw, ids };
}

function checkRequestState(raw: JsonValue | undefined): string | null {
	if (raw === undefined) {
		return null;
	}
	if (typeof raw !== "string") {
		throw new MrtrError("INVALID_RESULT");
	}
	if (utf8Length(raw) > MRTR_LIMITS.maxStateBytes) {
		throw new MrtrError("STATE_TOO_LARGE");
	}
	return raw;
}

/** Exact answer set: every requested id answered, nothing else answered. */
function checkInputResponses(
	ids: readonly string[],
	responses: { readonly [inputId: string]: JsonValue },
): { [inputId: string]: JsonValue } {
	if (!isJsonObject(responses)) {
		throw new MrtrError("INVALID_INPUT_RESPONSE");
	}
	const given = Object.keys(responses);
	if (ids.length === 0) {
		if (given.length > 0) {
			throw new MrtrError("EXTRA_INPUT");
		}
		return {};
	}
	const wanted = new Set(ids);
	for (const key of given) {
		if (!wanted.has(key)) {
			throw new MrtrError("UNKNOWN_INPUT");
		}
	}
	const answers: Array<[string, JsonValue]> = [];
	for (const id of ids) {
		if (!Object.hasOwn(responses, id)) {
			throw new MrtrError("MISSING_INPUT");
		}
		const answer = responses[id];
		if (answer === undefined || !isJsonObject(answer)) {
			throw new MrtrError("INVALID_INPUT_RESPONSE");
		}
		answers.push([id, answer]);
	}
	return Object.fromEntries(answers);
}

export class MrtrCoordinator {
	private readonly clock: Clock;
	private readonly mintRequestId: () => JsonRpcId;
	private readonly mintContinuationId: () => string;
	private readonly entries = new Map<string, Entry>();
	/** Ids of requests that are in flight, mapped to their continuation. */
	private readonly liveRequestIds = new Map<JsonRpcId, string>();

	constructor(options: MrtrOptions) {
		if (
			typeof options !== "object" ||
			options === null ||
			typeof options.clock !== "object" ||
			options.clock === null ||
			typeof options.clock.nowUtc !== "function" ||
			typeof options.clock.monotonicMs !== "function" ||
			typeof options.mintRequestId !== "function" ||
			typeof options.mintContinuationId !== "function"
		) {
			throw new MrtrError("INVALID_OPTIONS");
		}
		this.clock = options.clock;
		this.mintRequestId = options.mintRequestId;
		this.mintContinuationId = options.mintContinuationId;
	}

	/** Number of continuations that are neither finished nor expired. */
	get size(): number {
		this.sweep();
		return this.entries.size;
	}

	/**
	 * Registers the original request about to be sent. Only methods that may
	 * return `input_required` are accepted.
	 */
	start(binding: MrtrBinding, requestId: JsonRpcId): Continuation {
		this.sweep();
		const checked = checkBinding(binding);
		if (!isRequestId(requestId)) {
			throw new MrtrError("INVALID_BINDING");
		}
		if (this.liveRequestIds.has(requestId)) {
			throw new MrtrError("ID_REUSED");
		}
		if (this.entries.size >= MRTR_LIMITS.maxActive) {
			throw new MrtrError("CAPACITY");
		}
		const continuationId = this.mintContinuationId();
		if (!boundedText(continuationId, LIMITS.maxId)) {
			throw new MrtrError("INVALID_OPTIONS");
		}
		if (this.entries.has(continuationId)) {
			throw new MrtrError("ID_REUSED");
		}
		const startedMs = Date.parse(this.clock.nowUtc());
		if (!Number.isFinite(startedMs)) {
			throw new MrtrError("INVALID_OPTIONS");
		}
		const entry: Entry = {
			continuationId,
			binding: checked,
			originalRequestId: requestId,
			usedIds: new Set<JsonRpcId>([requestId]),
			expiresAtUtc: new Date(startedMs + MRTR_LIMITS.ttlMs).toISOString(),
			deadlineMs: this.clock.monotonicMs() + MRTR_LIMITS.ttlMs,
			currentRequestId: requestId,
			inputIds: [],
			requestState: null,
			round: 0,
			phase: "initial_in_flight",
			retryNotBeforeMs: 0,
		};
		this.entries.set(continuationId, entry);
		this.liveRequestIds.set(requestId, continuationId);
		return this.snapshot(entry);
	}

	/** Read-only copy of one continuation. */
	inspect(continuationId: string): Continuation {
		return this.snapshot(this.live(continuationId));
	}

	/** Abandons a continuation, for example when the agent cancels. */
	cancel(continuationId: string): void {
		const entry = this.entries.get(continuationId);
		if (entry === undefined) {
			throw new MrtrError("UNKNOWN_CONTINUATION");
		}
		this.drop(entry);
	}

	/**
	 * Handles the reply to the request that is in flight. A reply whose id is
	 * not the active request id is rejected and changes nothing. A malformed
	 * `input_required` result, a cap breach or a retry loop ends the
	 * continuation and throws.
	 */
	receive(continuationId: string, response: RpcResponse): MrtrOutcome {
		const entry = this.live(continuationId);
		if (entry.phase === "awaiting_input") {
			throw new MrtrError("INVALID_STATE");
		}
		if (typeof response !== "object" || response === null) {
			throw new MrtrError("INVALID_RESULT");
		}
		if (response.id !== entry.currentRequestId) {
			throw new MrtrError("RESPONSE_ID_MISMATCH");
		}
		this.liveRequestIds.delete(entry.currentRequestId);
		if ("error" in response || !isInputRequired(response)) {
			return this.complete(entry, response);
		}
		const result = response.result;
		if (!isJsonObject(result)) {
			this.drop(entry);
			throw new MrtrError("INVALID_RESULT");
		}
		try {
			return this.advance(entry, result);
		} catch (error) {
			this.drop(entry);
			throw error;
		}
	}

	/**
	 * Builds the next request for a continuation that is waiting for input.
	 * `binding` must equal the stored invocation exactly, `inputResponses` must
	 * answer exactly the requested ids, and the backoff must have elapsed.
	 * A failed call leaves the continuation waiting so the caller can correct it.
	 */
	prepareRetry(
		continuationId: string,
		binding: MrtrBinding,
		inputResponses: { readonly [inputId: string]: JsonValue } = {},
	): MrtrRetry {
		const entry = this.live(continuationId);
		if (entry.phase === "retry_in_flight") {
			throw new MrtrError("CONCURRENT_RETRY");
		}
		if (entry.phase !== "awaiting_input") {
			throw new MrtrError("INVALID_STATE");
		}
		if (!sameBinding(entry.binding, binding)) {
			throw new MrtrError("BINDING_MISMATCH");
		}
		const answers = checkInputResponses(entry.inputIds, inputResponses);
		const waitMs = entry.retryNotBeforeMs - this.clock.monotonicMs();
		if (waitMs > 0) {
			throw new MrtrError("BACKOFF_ACTIVE", waitMs);
		}
		const requestId = this.mintRequestId();
		if (
			!isRequestId(requestId) ||
			entry.usedIds.has(requestId) ||
			this.liveRequestIds.has(requestId)
		) {
			throw new MrtrError("ID_REUSED");
		}
		entry.usedIds.add(requestId);
		entry.currentRequestId = requestId;
		entry.phase = "retry_in_flight";
		this.liveRequestIds.set(requestId, entry.continuationId);
		const fields: {
			inputResponses?: { [inputId: string]: JsonValue };
			requestState?: string;
		} = {};
		if (entry.inputIds.length > 0) {
			fields.inputResponses = answers;
		}
		if (entry.requestState !== null) {
			fields.requestState = entry.requestState;
		}
		return {
			continuation: this.snapshot(entry),
			requestId,
			fields,
			mustNotCache: true,
		};
	}

	private complete(entry: Entry, response: RpcResponse): MrtrOutcome {
		const continuation = this.snapshot(entry);
		this.drop(entry);
		return {
			kind: "complete",
			response: { ...response, id: entry.originalRequestId },
			continuation,
			mustNotCache: entry.round > 0,
		};
	}

	private advance(entry: Entry, result: JsonObject): MrtrOutcome {
		const nextRound = entry.round + 1;
		if (nextRound > MRTR_LIMITS.maxRounds) {
			throw new MrtrError("ROUND_LIMIT");
		}
		const { requests, ids } = checkInputRequests(
			Object.hasOwn(result, "inputRequests") ? result.inputRequests : undefined,
		);
		const requestState = checkRequestState(
			Object.hasOwn(result, "requestState") ? result.requestState : undefined,
		);
		if (ids.length === 0 && requestState === null) {
			throw new MrtrError("INVALID_RESULT");
		}
		if (
			entry.round > 0 &&
			requestState === entry.requestState &&
			sameIds(entry.inputIds, ids)
		) {
			throw new MrtrError("LOOP_DETECTED");
		}
		const retryAfterMs = mrtrBackoffMs(nextRound);
		entry.round = nextRound;
		entry.inputIds = ids;
		entry.requestState = requestState;
		entry.phase = "awaiting_input";
		entry.retryNotBeforeMs = this.clock.monotonicMs() + retryAfterMs;
		return {
			kind: "input_required",
			continuation: this.snapshot(entry),
			inputRequests: requests,
			retryAfterMs,
			mustNotCache: true,
		};
	}

	private live(continuationId: string): Entry {
		const entry = this.entries.get(continuationId);
		if (entry === undefined) {
			throw new MrtrError("UNKNOWN_CONTINUATION");
		}
		if (this.clock.monotonicMs() >= entry.deadlineMs) {
			this.drop(entry);
			throw new MrtrError("EXPIRED");
		}
		return entry;
	}

	private sweep(): void {
		const now = this.clock.monotonicMs();
		for (const entry of [...this.entries.values()]) {
			if (now >= entry.deadlineMs) {
				this.drop(entry);
			}
		}
	}

	private drop(entry: Entry): void {
		this.entries.delete(entry.continuationId);
		if (
			this.liveRequestIds.get(entry.currentRequestId) === entry.continuationId
		) {
			this.liveRequestIds.delete(entry.currentRequestId);
		}
	}

	private snapshot(entry: Entry): Continuation {
		return {
			continuationId: entry.continuationId,
			contextId: entry.binding.contextId,
			serverId: entry.binding.serverId,
			originalRequestId: entry.originalRequestId,
			currentRequestId: entry.currentRequestId,
			method: entry.binding.method,
			name: entry.binding.name,
			argumentsSha256: entry.binding.argumentsSha256,
			inputIds: [...entry.inputIds],
			requestState: entry.requestState,
			round: entry.round,
			expiresAtUtc: entry.expiresAtUtc,
		};
	}
}
