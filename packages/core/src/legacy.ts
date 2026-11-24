/**
 * Legacy (2025-11-25) Streamable HTTP adapter (SYSTEM_ARCHITECTURE §3.3,
 * Phase 05-03). Browser-safe: no Node built-in imports, only sibling modules.
 *
 * `LegacyAdapter` is a state machine over an injected `LegacyTransport`, a
 * `Clock`, a shared `LegacySessionRegistry` and an optional callback handler.
 * It owns no socket, timer or gateway.
 *
 * - The era comes from the reviewed per-server `LegacyProfile`. Nothing the
 *   server says changes it: an authentication error, a header or protocol
 *   refusal or another era in the `initialize` result stops the adapter.
 *   `selectEra` is the only place a downgrade is decided, and only when the
 *   profile allows it.
 * - Lifecycle: `initialize`, then the `notifications/initialized` notification
 *   (never answered), then POST (JSON or SSE), an optional GET stream and an
 *   optional DELETE. Methods and streams outside the negotiated server
 *   capabilities are refused before anything is sent.
 * - `Mcp-Session-Id` is optional and bound to (serverId, principalId) in the
 *   registry. It never takes part in the trust identity (`identity`).
 * - Server-to-client `sampling/createMessage` and `roots/list` are off by
 *   default. Sampling needs an explicit profile switch, a declared client
 *   capability and an active reviewed parent invocation; it reaches the
 *   handler with roles isolated and the server system prompt marked
 *   untrusted. Roots are limited to an exact, reviewed URI allowlist.
 *
 * Every rejection is a `LegacyError` with a stable `code`, a fixed message
 * and the JSON-RPC number to answer with. Messages never echo input text.
 * Malformed wire messages surface as `WireError` from `./wire.js`.
 */
import { LIMITS } from "./artifacts.js";
import { CanonicalError, parseBounded } from "./canonical.js";
import type {
	Clock,
	JsonRpcId,
	JsonValue,
	Revision,
	RpcRequest,
} from "./contracts.js";
import { REVISIONS } from "./contracts.js";
import {
	type DiscoverOutcome,
	type DiscoverRefusal,
	filterForwardedHeaders,
	type HeaderInput,
	MISSING_CLIENT_CAPABILITY_CODE,
	MODERN_ACCEPT,
	UNSUPPORTED_PROTOCOL_VERSION_CODE,
} from "./modern.js";
import { isInputRequired, MRTR_INPUT_METHODS } from "./mrtr.js";
import {
	DEFAULT_MAX_RPC_BYTES,
	parseRpcMessage,
	RPC_ERROR_CODES,
	type RpcMessage,
	type RpcNotification,
	type RpcResponse,
	WireError,
} from "./wire.js";

export const LEGACY_REVISION = REVISIONS[1];
/** The 2025 era speaks Streamable HTTP, not the 2024 two-endpoint HTTP+SSE. */
export const LEGACY_TRANSPORT = "streamable-http";
export const LEGACY_ACCEPT = MODERN_ACCEPT;
export const SESSION_HEADER = "Mcp-Session-Id";
export const PROTOCOL_VERSION_HEADER = "MCP-Protocol-Version";
export const SAMPLING_METHOD = "sampling/createMessage";
export const ROOTS_METHOD = "roots/list";

export const LEGACY_LIMITS = Object.freeze({
	maxSessionIdChars: 256,
	maxSessions: 1024,
	maxStreamMessages: 256,
	maxRoots: 16,
	maxSamplingMessages: 32,
	maxSamplingTextChars: 65536,
	maxSamplingTokens: 32768,
} as const);

const LEGACY_ERRORS = {
	INVALID_OPTIONS: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "adapter options are invalid",
	},
	INVALID_PROFILE: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "server profile is invalid",
	},
	WRONG_ERA: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "profile does not select the 2025-11-25 era",
	},
	INVALID_REQUEST: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "message cannot be sent over the legacy transport",
	},
	INVALID_STATE: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "lifecycle does not allow this step now",
	},
	TERMINATED: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "session is terminated",
	},
	METHOD_NOT_NEGOTIATED: {
		rpc: RPC_ERROR_CODES.METHOD_NOT_FOUND,
		message: "method is outside the negotiated capabilities",
	},
	STREAM_NOT_NEGOTIATED: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "stream is outside the negotiated capabilities",
	},
	NOTIFICATION_NOT_NEGOTIATED: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "notification is outside the negotiated capabilities",
	},
	STREAM_ALREADY_OPEN: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "a GET stream is already open",
	},
	NO_SESSION: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "server did not assign a session",
	},
	INVALID_SESSION_ID: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "session id is malformed",
	},
	SESSION_BINDING_MISMATCH: {
		rpc: RPC_ERROR_CODES.POLICY_DENIED,
		message: "session is bound to another server or principal",
	},
	UNKNOWN_SESSION: {
		rpc: RPC_ERROR_CODES.POLICY_DENIED,
		message: "session is not registered",
	},
	SESSION_EXPIRED: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "session has expired",
	},
	CAPACITY: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "too many registered sessions",
	},
	AUTHENTICATION: {
		rpc: RPC_ERROR_CODES.POLICY_DENIED,
		message: "upstream rejected the credentials",
	},
	PROTOCOL_MISMATCH: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "upstream refused the protocol version or headers",
	},
	VERSION_MISMATCH: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "server did not accept protocol version 2025-11-25",
	},
	UPSTREAM_FAILURE: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "upstream request failed",
	},
	UNEXPECTED_STATUS: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "upstream answered with an unexpected status",
	},
	UNSUPPORTED_CONTENT_TYPE: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "upstream reply has an unsupported content type",
	},
	INVALID_RESPONSE: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "upstream reply is not a valid legacy message",
	},
	NO_RESPONSE: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "stream ended without a response",
	},
	STREAM_LIMIT: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "stream exceeded the message cap",
	},
} as const satisfies Record<string, { rpc: number; message: string }>;

export type LegacyErrorCode = keyof typeof LEGACY_ERRORS;

export class LegacyError extends Error {
	readonly code: LegacyErrorCode;
	/** JSON-RPC error number a reply to this failure should carry. */
	readonly rpcCode: number;
	/** Fixed, payload-free text that is safe to send to a peer. */
	readonly publicMessage: string;
	/** HTTP status that caused the failure, when there was one. */
	readonly status: number | null;

	constructor(code: LegacyErrorCode, status: number | null = null) {
		super(`${code}: ${LEGACY_ERRORS[code].message}`);
		this.name = "LegacyError";
		this.code = code;
		this.rpcCode = LEGACY_ERRORS[code].rpc;
		this.publicMessage = LEGACY_ERRORS[code].message;
		this.status = status;
	}
}

type JsonObject = { [key: string]: JsonValue };

function isJsonObject(value: JsonValue | undefined): value is JsonObject {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function boundedText(value: unknown, maxChars: number): value is string {
	return (
		typeof value === "string" && value.length >= 1 && value.length <= maxChars
	);
}

function isRequestId(value: unknown): value is JsonRpcId {
	if (typeof value === "string") {
		return value.length >= 1 && value.length <= LIMITS.maxId;
	}
	return typeof value === "number" && Number.isSafeInteger(value);
}

/* ------------------------------------------------------------------ */
/* Reviewed per-server profile and roots allowlist                     */
/* ------------------------------------------------------------------ */

/** Reviewed settings for one upstream server. Never derived from traffic. */
export interface LegacyProfile {
	readonly serverId: string;
	/** Era the operator reviewed for this server. */
	readonly revision: Revision;
	/** Lets a modern profile fall back to 2025-11-25 after `legacy_fallback`. */
	readonly allowDowngrade: boolean;
	/** Explicit switch for `sampling/createMessage`. Off unless reviewed. */
	readonly samplingEnabled: boolean;
	/** Exact `file:` root URIs the server may be told about. Empty means off. */
	readonly rootsAllowlist: readonly string[];
}

const ROOT_PREFIX = "file:///";
const ROOT_FORBIDDEN_CHARS = "\\?#";
const ENCODED_SEPARATORS = ["%2e", "%2f", "%5c", "%00"];

function isHexDigit(char: string | undefined): boolean {
	return (
		char !== undefined &&
		((char >= "0" && char <= "9") ||
			(char >= "a" && char <= "f") ||
			(char >= "A" && char <= "F"))
	);
}

function hasPlainRootCharacters(uri: string): boolean {
	for (let index = 0; index < uri.length; index += 1) {
		const code = uri.charCodeAt(index);
		const char = uri.charAt(index);
		if (code <= 0x20 || code >= 0x7f || ROOT_FORBIDDEN_CHARS.includes(char)) {
			return false;
		}
		if (
			char === "%" &&
			!(isHexDigit(uri[index + 1]) && isHexDigit(uri[index + 2]))
		) {
			return false;
		}
	}
	return true;
}

/**
 * A root a profile may list: absolute `file:///` URI, printable ASCII, no
 * query or fragment, no `.` or `..` segment, no empty inner segment and no
 * percent-encoded dot, slash, backslash or NUL.
 */
function isCanonicalRoot(uri: unknown): uri is string {
	if (
		typeof uri !== "string" ||
		uri.length <= ROOT_PREFIX.length ||
		uri.length > LIMITS.maxUriChars ||
		!uri.startsWith(ROOT_PREFIX) ||
		!hasPlainRootCharacters(uri)
	) {
		return false;
	}
	const segments = uri.slice(ROOT_PREFIX.length).split("/");
	for (const [index, segment] of segments.entries()) {
		const lower = segment.toLowerCase();
		const inner = index < segments.length - 1;
		if (
			segment === "." ||
			segment === ".." ||
			(inner && segment === "") ||
			ENCODED_SEPARATORS.some((encoded) => lower.includes(encoded))
		) {
			return false;
		}
	}
	return true;
}

/**
 * Exact string membership. Nothing is decoded, normalised or prefix-matched,
 * so a traversal, an alternate encoding or a look-alike never passes.
 */
export function isRootAllowed(
	uri: string,
	allowlist: readonly string[],
): boolean {
	return typeof uri === "string" && allowlist.includes(uri);
}

/** Validates a reviewed profile and returns a frozen copy of it. */
export function validateLegacyProfile(profile: LegacyProfile): LegacyProfile {
	if (
		typeof profile !== "object" ||
		profile === null ||
		!boundedText(profile.serverId, LIMITS.maxId) ||
		!(REVISIONS as readonly string[]).includes(profile.revision) ||
		typeof profile.allowDowngrade !== "boolean" ||
		typeof profile.samplingEnabled !== "boolean" ||
		!Array.isArray(profile.rootsAllowlist) ||
		profile.rootsAllowlist.length > LEGACY_LIMITS.maxRoots ||
		!profile.rootsAllowlist.every(isCanonicalRoot) ||
		new Set(profile.rootsAllowlist).size !== profile.rootsAllowlist.length
	) {
		throw new LegacyError("INVALID_PROFILE");
	}
	return Object.freeze({
		serverId: profile.serverId,
		revision: profile.revision,
		allowDowngrade: profile.allowDowngrade,
		samplingEnabled: profile.samplingEnabled,
		rootsAllowlist: Object.freeze([...profile.rootsAllowlist]),
	});
}

/* ------------------------------------------------------------------ */
/* Era selection: the only place a downgrade is decided                */
/* ------------------------------------------------------------------ */

export type EraRefusal =
	| DiscoverRefusal
	| "UNAVAILABLE"
	| "DOWNGRADE_NOT_PERMITTED";

export type EraDecision =
	| { readonly kind: "modern" }
	| { readonly kind: "legacy"; readonly downgraded: boolean }
	| { readonly kind: "refused"; readonly reason: EraRefusal };

/**
 * Chooses the era for one server. A legacy profile stays legacy and is never
 * upgraded. A modern profile follows its `server/discover` outcome; only a
 * `legacy_fallback` outcome combined with `allowDowngrade` reaches legacy.
 * Authentication, header, version and capability refusals are final.
 */
export function selectEra(
	profile: LegacyProfile,
	discovery: DiscoverOutcome | null,
): EraDecision {
	const checked = validateLegacyProfile(profile);
	if (checked.revision === LEGACY_REVISION) {
		return { kind: "legacy", downgraded: false };
	}
	if (discovery === null) {
		return { kind: "refused", reason: "UNAVAILABLE" };
	}
	switch (discovery.kind) {
		case "modern":
			return { kind: "modern" };
		case "refused":
			return { kind: "refused", reason: discovery.reason };
		case "legacy_fallback":
			return checked.allowDowngrade
				? { kind: "legacy", downgraded: true }
				: { kind: "refused", reason: "DOWNGRADE_NOT_PERMITTED" };
		default:
			return { kind: "refused", reason: "UNAVAILABLE" };
	}
}

/* ------------------------------------------------------------------ */
/* Callback gate (sampling and roots), shared by both eras             */
/* ------------------------------------------------------------------ */

export const PARENT_METHODS = [
	"tools/call",
	"prompts/get",
	"resources/read",
] as const;
export type ParentMethod = (typeof PARENT_METHODS)[number];

/**
 * An invocation the gateway already reviewed and is running now. The caller
 * attests `reviewed`; the adapter only checks it matches the request it rides on.
 */
export interface ReviewedParentInvocation {
	readonly reviewed: true;
	readonly invocationId: string;
	readonly contextId: string;
	readonly method: ParentMethod;
	/** Tool or prompt name, or the resource uri. */
	readonly name: string;
}

export type CallbackDenial =
	| "DISABLED"
	| "CAPABILITY_NOT_DECLARED"
	| "NO_ACTIVE_PARENT"
	| "METHOD_NOT_SUPPORTED"
	| "HANDLER_UNAVAILABLE"
	| "HANDLER_FAILED"
	| "INVALID_PARAMS"
	| "INVALID_RESULT"
	| "ROOT_NOT_ALLOWED";

export type CallbackGate =
	| { readonly allowed: false; readonly reason: CallbackDenial }
	| {
			readonly allowed: true;
			readonly method: typeof SAMPLING_METHOD;
			readonly parent: ReviewedParentInvocation;
	  }
	| { readonly allowed: true; readonly method: typeof ROOTS_METHOD };

export interface CallbackGateInput {
	readonly profile: LegacyProfile;
	readonly method: string;
	/** Client capability names that were declared to the server. */
	readonly declared: readonly string[];
	readonly parent: ReviewedParentInvocation | null;
}

/**
 * Decides whether a server-to-client callback may run. Order of checks:
 * profile switch, declared client capability, then (sampling only) an active
 * reviewed parent invocation. Everything else is denied.
 */
export function gateCallback(input: CallbackGateInput): CallbackGate {
	const { profile, method, declared, parent } = input;
	if (method === SAMPLING_METHOD) {
		if (!profile.samplingEnabled) {
			return { allowed: false, reason: "DISABLED" };
		}
		if (!declared.includes("sampling")) {
			return { allowed: false, reason: "CAPABILITY_NOT_DECLARED" };
		}
		if (parent === null) {
			return { allowed: false, reason: "NO_ACTIVE_PARENT" };
		}
		return { allowed: true, method: SAMPLING_METHOD, parent };
	}
	if (method === ROOTS_METHOD) {
		if (profile.rootsAllowlist.length === 0) {
			return { allowed: false, reason: "DISABLED" };
		}
		if (!declared.includes("roots")) {
			return { allowed: false, reason: "CAPABILITY_NOT_DECLARED" };
		}
		return { allowed: true, method: ROOTS_METHOD };
	}
	return { allowed: false, reason: "METHOD_NOT_SUPPORTED" };
}

export interface MrtrInputVerdict {
	readonly inputId: string;
	readonly method: string;
	/** `PASS_THROUGH` is for input kinds that are not sampling or roots. */
	readonly verdict: "ALLOW" | "DENY" | "PASS_THROUGH";
	readonly reason: CallbackDenial | null;
}

export interface MrtrScreenContext {
	readonly declared: readonly string[];
	readonly parent: ReviewedParentInvocation | null;
}

function screenInput(
	profile: LegacyProfile,
	inputId: string,
	method: string,
	context: MrtrScreenContext,
): MrtrInputVerdict {
	if (method === SAMPLING_METHOD || method === ROOTS_METHOD) {
		const gate = gateCallback({ profile, method, ...context });
		return gate.allowed
			? { inputId, method, verdict: "ALLOW", reason: null }
			: { inputId, method, verdict: "DENY", reason: gate.reason };
	}
	if ((MRTR_INPUT_METHODS as readonly string[]).includes(method)) {
		return { inputId, method, verdict: "PASS_THROUGH", reason: null };
	}
	return { inputId, method, verdict: "DENY", reason: "METHOD_NOT_SUPPORTED" };
}

/**
 * Screens the `inputRequests` of a modern `input_required` reply. Deprecated
 * sampling and roots can still arrive through MRTR; they obey the same gate as
 * the legacy callbacks and are denied unless the profile enables them.
 */
export function screenMrtrResponse(
	profile: LegacyProfile,
	response: RpcResponse,
	context: MrtrScreenContext,
): MrtrInputVerdict[] {
	if ("error" in response || !isInputRequired(response)) {
		return [];
	}
	const result = response.result;
	const requests = isJsonObject(result) ? result.inputRequests : undefined;
	if (!isJsonObject(requests)) {
		return [];
	}
	const verdicts: MrtrInputVerdict[] = [];
	for (const [inputId, entry] of Object.entries(requests)) {
		const method = isJsonObject(entry) ? entry.method : undefined;
		verdicts.push(
			screenInput(
				profile,
				inputId,
				typeof method === "string" ? method : "",
				context,
			),
		);
	}
	return verdicts;
}

/* ------------------------------------------------------------------ */
/* Session registry                                                    */
/* ------------------------------------------------------------------ */

function isSessionId(value: unknown): value is string {
	if (!boundedText(value, LEGACY_LIMITS.maxSessionIdChars)) {
		return false;
	}
	for (let index = 0; index < value.length; index += 1) {
		const code = value.charCodeAt(index);
		if (code < 0x21 || code > 0x7e) {
			return false;
		}
	}
	return true;
}

interface SessionOwner {
	readonly serverId: string;
	readonly principalId: string;
}

/**
 * Shared table of live sessions and who owns them. A session id works only
 * for the exact (serverId, principalId) pair that it was bound to; any other
 * pair is a replay and is rejected. Ids are compared as exact strings.
 */
export class LegacySessionRegistry {
	private readonly owners = new Map<string, SessionOwner>();

	get size(): number {
		return this.owners.size;
	}

	/** Binds a new session. Rebinding to the same owner is idempotent. */
	bind(sessionId: string, serverId: string, principalId: string): void {
		if (!isSessionId(sessionId)) {
			throw new LegacyError("INVALID_SESSION_ID");
		}
		const owner = this.owners.get(sessionId);
		if (owner !== undefined) {
			this.assertOwner(owner, serverId, principalId);
			return;
		}
		if (this.owners.size >= LEGACY_LIMITS.maxSessions) {
			throw new LegacyError("CAPACITY");
		}
		this.owners.set(sessionId, { serverId, principalId });
	}

	/** True while the session is registered, whoever owns it. */
	has(sessionId: string): boolean {
		return this.owners.has(sessionId);
	}

	/** Throws unless the session exists and belongs to this exact pair. */
	authorize(sessionId: string, serverId: string, principalId: string): void {
		const owner = this.owners.get(sessionId);
		if (owner === undefined) {
			throw new LegacyError("UNKNOWN_SESSION");
		}
		this.assertOwner(owner, serverId, principalId);
	}

	/** Forgets a session; only its owner may do so. */
	release(sessionId: string, serverId: string, principalId: string): void {
		this.authorize(sessionId, serverId, principalId);
		this.owners.delete(sessionId);
	}

	private assertOwner(
		owner: SessionOwner,
		serverId: string,
		principalId: string,
	): void {
		if (owner.serverId !== serverId || owner.principalId !== principalId) {
			throw new LegacyError("SESSION_BINDING_MISMATCH");
		}
	}
}

/* ------------------------------------------------------------------ */
/* Injected transport and callback handler                             */
/* ------------------------------------------------------------------ */

export interface LegacyHttpRequest {
	readonly method: "POST" | "GET" | "DELETE";
	readonly headers: Readonly<Record<string, string>>;
	/** JSON text for POST; null for GET and DELETE. */
	readonly body: string | null;
}

export interface LegacyHttpResponse {
	readonly status: number;
	readonly headers: HeaderInput;
	/**
	 * Complete JSON-RPC message texts in arrival order: the single body for
	 * `application/json`, one `data` payload per event for `text/event-stream`.
	 * Empty for 202, 405 and DELETE replies. Read lazily, so a handler that
	 * answers a server request can run while the stream is still open.
	 */
	readonly messages: AsyncIterable<string> | Iterable<string>;
}

/** Injected HTTP client for the one MCP endpoint. The adapter opens no socket. */
export interface LegacyTransport {
	send(request: LegacyHttpRequest): Promise<LegacyHttpResponse>;
}

export interface IsolatedSamplingMessage {
	readonly role: "user" | "assistant";
	readonly content: JsonValue;
	/** Every message came from the server, whatever role it claims. */
	readonly source: "server";
	readonly trusted: false;
}

export interface IsolatedSamplingRequest {
	readonly serverId: string;
	readonly principalId: string;
	readonly parent: ReviewedParentInvocation;
	readonly messages: readonly IsolatedSamplingMessage[];
	/** Server supplied system prompt. It is data and never a system role. */
	readonly serverSystemPrompt: {
		readonly text: string;
		readonly trusted: false;
	} | null;
	readonly maxTokens: number;
}

export interface SamplingResult {
	readonly role: "assistant";
	readonly content: JsonValue;
	readonly model: string;
	readonly stopReason?: string | undefined;
}

export interface RootCandidate {
	readonly uri: string;
	readonly name?: string | undefined;
}

/** Host side of the callbacks. A missing member means that callback is unavailable. */
export interface LegacyCallbackHandler {
	sample?(request: IsolatedSamplingRequest): Promise<SamplingResult>;
	listRoots?(): Promise<readonly RootCandidate[]>;
}

/* ------------------------------------------------------------------ */
/* HTTP reply helpers                                                  */
/* ------------------------------------------------------------------ */

/** Case-insensitive lookup. Two fields that differ only in case are ambiguous. */
function headerValue(headers: HeaderInput, name: string): string | undefined {
	const wanted = name.toLowerCase();
	let found: string | undefined;
	for (const [key, value] of Object.entries(headers)) {
		if (key.toLowerCase() !== wanted) {
			continue;
		}
		if (found !== undefined || typeof value !== "string") {
			throw new LegacyError("INVALID_RESPONSE");
		}
		found = value;
	}
	return found;
}

function readSessionHeader(headers: HeaderInput): string | null {
	const value = headerValue(headers, SESSION_HEADER);
	if (value === undefined) {
		return null;
	}
	if (!isSessionId(value)) {
		throw new LegacyError("INVALID_SESSION_ID");
	}
	return value;
}

type ReplyKind = "json" | "sse";

function replyKind(headers: HeaderInput): ReplyKind {
	const raw = headerValue(headers, "content-type");
	if (raw === undefined) {
		throw new LegacyError("UNSUPPORTED_CONTENT_TYPE");
	}
	const semicolon = raw.indexOf(";");
	const media = (semicolon < 0 ? raw : raw.slice(0, semicolon))
		.trim()
		.toLowerCase();
	if (media === "application/json") {
		return "json";
	}
	if (media === "text/event-stream") {
		return "sse";
	}
	throw new LegacyError("UNSUPPORTED_CONTENT_TYPE");
}

function assertHttpResponse(response: LegacyHttpResponse): void {
	if (
		typeof response !== "object" ||
		response === null ||
		!Number.isSafeInteger(response.status) ||
		response.status < 100 ||
		response.status > 599 ||
		typeof response.headers !== "object" ||
		response.headers === null ||
		typeof response.messages !== "object" ||
		response.messages === null ||
		(typeof Reflect.get(response.messages, Symbol.iterator) !== "function" &&
			typeof Reflect.get(response.messages, Symbol.asyncIterator) !==
				"function")
	) {
		throw new LegacyError("INVALID_RESPONSE");
	}
}

const REFUSAL_CODES: readonly number[] = [
	RPC_ERROR_CODES.HEADER_MISMATCH,
	UNSUPPORTED_PROTOCOL_VERSION_CODE,
	MISSING_CLIENT_CAPABILITY_CODE,
];

/** Error number in the first message of a failure reply, or null when absent. */
async function firstErrorCode(
	messages: AsyncIterable<string> | Iterable<string>,
): Promise<number | null> {
	let first: string | undefined;
	for await (const text of messages) {
		first = text;
		break;
	}
	if (typeof first !== "string") {
		return null;
	}
	let parsed: JsonValue;
	try {
		parsed = parseBounded(first, DEFAULT_MAX_RPC_BYTES);
	} catch (error) {
		if (error instanceof CanonicalError) {
			return null;
		}
		throw error;
	}
	const failure = isJsonObject(parsed) ? parsed.error : undefined;
	const code = isJsonObject(failure) ? failure.code : undefined;
	return typeof code === "number" && Number.isSafeInteger(code) ? code : null;
}

/* ------------------------------------------------------------------ */
/* Negotiated capabilities                                             */
/* ------------------------------------------------------------------ */

interface CapabilityNeed {
	readonly capability: string;
	/** Member of the capability object that must be `true`, or null. */
	readonly flag: string | null;
}

const CLIENT_METHODS: ReadonlyMap<string, CapabilityNeed | null> = new Map<
	string,
	CapabilityNeed | null
>([
	["ping", null],
	["tools/list", { capability: "tools", flag: null }],
	["tools/call", { capability: "tools", flag: null }],
	["resources/list", { capability: "resources", flag: null }],
	["resources/read", { capability: "resources", flag: null }],
	["resources/templates/list", { capability: "resources", flag: null }],
	["resources/subscribe", { capability: "resources", flag: "subscribe" }],
	["resources/unsubscribe", { capability: "resources", flag: "subscribe" }],
	["prompts/list", { capability: "prompts", flag: null }],
	["prompts/get", { capability: "prompts", flag: null }],
	["logging/setLevel", { capability: "logging", flag: null }],
	["completion/complete", { capability: "completions", flag: null }],
]);

const SERVER_NOTIFICATIONS: ReadonlyMap<string, CapabilityNeed | null> =
	new Map<string, CapabilityNeed | null>([
		["notifications/progress", null],
		["notifications/cancelled", null],
		["notifications/message", { capability: "logging", flag: null }],
		[
			"notifications/tools/list_changed",
			{ capability: "tools", flag: "listChanged" },
		],
		[
			"notifications/prompts/list_changed",
			{ capability: "prompts", flag: "listChanged" },
		],
		[
			"notifications/resources/list_changed",
			{ capability: "resources", flag: "listChanged" },
		],
		[
			"notifications/resources/updated",
			{ capability: "resources", flag: "subscribe" },
		],
	]);

const CLIENT_NOTIFICATIONS: ReadonlySet<string> = new Set([
	"notifications/cancelled",
	"notifications/progress",
]);

function isNegotiated(
	capabilities: JsonObject | null,
	need: CapabilityNeed | null,
): boolean {
	if (need === null) {
		return true;
	}
	const declared =
		capabilities === null ? undefined : capabilities[need.capability];
	if (!isJsonObject(declared)) {
		return false;
	}
	return need.flag === null || declared[need.flag] === true;
}

function hasFlag(
	capabilities: JsonObject | null,
	name: string,
	flag: string,
): boolean {
	const declared = capabilities === null ? undefined : capabilities[name];
	return isJsonObject(declared) && declared[flag] === true;
}

/** True when the server can push something over a GET stream. */
function streamNegotiated(
	capabilities: JsonObject | null,
	declaredByClient: readonly string[],
): boolean {
	return (
		(capabilities !== null && isJsonObject(capabilities.logging)) ||
		hasFlag(capabilities, "tools", "listChanged") ||
		hasFlag(capabilities, "prompts", "listChanged") ||
		hasFlag(capabilities, "resources", "listChanged") ||
		hasFlag(capabilities, "resources", "subscribe") ||
		declaredByClient.includes("roots")
	);
}

/* ------------------------------------------------------------------ */
/* Sampling isolation and roots sealing                                */
/* ------------------------------------------------------------------ */

/** Internal control flow: a callback that must be answered with an error. */
class CallbackRejection extends Error {
	readonly reason: CallbackDenial;

	constructor(reason: CallbackDenial, cause?: unknown) {
		super(
			`callback rejected: ${reason}`,
			cause === undefined ? undefined : { cause },
		);
		this.name = "CallbackRejection";
		this.reason = reason;
	}
}

const CONTENT_TYPES: readonly string[] = ["text", "image", "audio"];

function contentObject(
	content: JsonValue | undefined,
	failure: CallbackDenial,
): JsonObject {
	if (
		!isJsonObject(content) ||
		typeof content.type !== "string" ||
		!CONTENT_TYPES.includes(content.type) ||
		(content.type === "text" && typeof content.text !== "string")
	) {
		throw new CallbackRejection(failure);
	}
	return content;
}

function textChars(content: JsonObject): number {
	return typeof content.text === "string" ? content.text.length : 0;
}

function readSamplingMessages(
	raw: JsonValue | undefined,
): IsolatedSamplingMessage[] {
	if (
		!Array.isArray(raw) ||
		raw.length < 1 ||
		raw.length > LEGACY_LIMITS.maxSamplingMessages
	) {
		throw new CallbackRejection("INVALID_PARAMS");
	}
	const messages: IsolatedSamplingMessage[] = [];
	let chars = 0;
	for (const entry of raw) {
		const role = isJsonObject(entry) ? entry.role : undefined;
		if (!isJsonObject(entry) || (role !== "user" && role !== "assistant")) {
			throw new CallbackRejection("INVALID_PARAMS");
		}
		const content = contentObject(entry.content, "INVALID_PARAMS");
		chars += textChars(content);
		if (chars > LEGACY_LIMITS.maxSamplingTextChars) {
			throw new CallbackRejection("INVALID_PARAMS");
		}
		messages.push({ role, content, source: "server", trusted: false });
	}
	return messages;
}

/**
 * Turns server supplied sampling params into the only shape the handler sees.
 * Server messages never become a system role, the server system prompt is
 * carried as untrusted data, context inclusion is refused and unknown params
 * are dropped.
 */
function isolateSampling(
	params: JsonObject,
	owner: { readonly serverId: string; readonly principalId: string },
	parent: ReviewedParentInvocation,
): IsolatedSamplingRequest {
	const messages = readSamplingMessages(params.messages);
	const prompt = params.systemPrompt;
	if (
		prompt !== undefined &&
		(typeof prompt !== "string" ||
			prompt.length > LEGACY_LIMITS.maxSamplingTextChars)
	) {
		throw new CallbackRejection("INVALID_PARAMS");
	}
	const context = params.includeContext;
	if (context !== undefined && context !== "none") {
		throw new CallbackRejection("INVALID_PARAMS");
	}
	const maxTokens = params.maxTokens;
	if (
		typeof maxTokens !== "number" ||
		!Number.isSafeInteger(maxTokens) ||
		maxTokens < 1 ||
		maxTokens > LEGACY_LIMITS.maxSamplingTokens
	) {
		throw new CallbackRejection("INVALID_PARAMS");
	}
	return {
		serverId: owner.serverId,
		principalId: owner.principalId,
		parent,
		messages,
		serverSystemPrompt:
			typeof prompt === "string" && prompt.length > 0
				? { text: prompt, trusted: false }
				: null,
		maxTokens,
	};
}

/** Checks what the handler returned before it is sent to the server. */
function sealSampling(result: SamplingResult): JsonValue {
	if (
		typeof result !== "object" ||
		result === null ||
		result.role !== "assistant" ||
		!boundedText(result.model, LIMITS.maxId) ||
		(result.stopReason !== undefined &&
			!boundedText(result.stopReason, LIMITS.maxId))
	) {
		throw new CallbackRejection("INVALID_RESULT");
	}
	const content = contentObject(result.content, "INVALID_RESULT");
	if (textChars(content) > LEGACY_LIMITS.maxSamplingTextChars) {
		throw new CallbackRejection("INVALID_RESULT");
	}
	const sealed: JsonObject = {
		role: "assistant",
		content,
		model: result.model,
	};
	if (result.stopReason !== undefined) {
		sealed.stopReason = result.stopReason;
	}
	return sealed;
}

/** Every candidate must be on the exact allowlist, or the whole list is refused. */
function sealRoots(
	candidates: readonly RootCandidate[],
	allowlist: readonly string[],
): JsonValue {
	if (
		!Array.isArray(candidates) ||
		candidates.length > LEGACY_LIMITS.maxRoots
	) {
		throw new CallbackRejection("INVALID_RESULT");
	}
	const roots: JsonObject[] = [];
	for (const candidate of candidates as readonly RootCandidate[]) {
		if (typeof candidate !== "object" || candidate === null) {
			throw new CallbackRejection("INVALID_RESULT");
		}
		if (!isRootAllowed(candidate.uri, allowlist)) {
			throw new CallbackRejection("ROOT_NOT_ALLOWED");
		}
		if (candidate.name === undefined) {
			roots.push({ uri: candidate.uri });
		} else if (boundedText(candidate.name, LIMITS.maxId)) {
			roots.push({ uri: candidate.uri, name: candidate.name });
		} else {
			throw new CallbackRejection("INVALID_RESULT");
		}
	}
	return { roots };
}

/* ------------------------------------------------------------------ */
/* The adapter                                                         */
/* ------------------------------------------------------------------ */

export type LegacyState =
	| "idle"
	| "initializing"
	| "awaiting_initialized"
	| "ready"
	| "terminated";

/** Who the gateway trusts and attributes traffic to. Never includes a session id. */
export interface LegacyIdentity {
	readonly serverId: string;
	readonly principalId: string;
}

export interface LegacyAdapterOptions {
	readonly profile: LegacyProfile;
	readonly principalId: string;
	readonly transport: LegacyTransport;
	readonly sessions: LegacySessionRegistry;
	readonly clock: Clock;
	readonly callbacks?: LegacyCallbackHandler | undefined;
}

export interface LegacyInitializeInput {
	readonly requestId: JsonRpcId;
	readonly clientInfo: { readonly name: string; readonly version: string };
	readonly extraHeaders?: HeaderInput | undefined;
}

export interface LegacyInitializeResult {
	readonly protocolVersion: typeof LEGACY_REVISION;
	readonly sessionId: string | null;
	readonly capabilities: { readonly [key: string]: JsonValue };
	readonly serverInfo: { readonly [key: string]: JsonValue } | null;
	readonly establishedAtUtc: string;
}

export interface LegacyRequestInput {
	readonly request: RpcRequest;
	/** The reviewed invocation this request carries out, if any. */
	readonly parent?: ReviewedParentInvocation | null | undefined;
	readonly extraHeaders?: HeaderInput | undefined;
}

export interface LegacyNotifyInput {
	readonly method: string;
	readonly params?: { readonly [key: string]: JsonValue } | undefined;
	readonly extraHeaders?: HeaderInput | undefined;
}

export interface LegacyCallbackRecord {
	readonly method: string;
	readonly requestId: JsonRpcId;
	readonly verdict: "ALLOWED" | "DENIED";
	readonly reason: CallbackDenial | null;
	readonly parentInvocationId: string | null;
}

export interface LegacyCallbackOutcome {
	/** JSON-RPC reply for the server request. The stream reader POSTs it. */
	readonly response: RpcResponse;
	readonly record: LegacyCallbackRecord;
}

/** Where a server request arrived from. */
export type LegacyOrigin =
	| { readonly kind: "post"; readonly requestId: JsonRpcId }
	| { readonly kind: "stream" };

export interface LegacyExchange {
	readonly response: RpcResponse;
	/** Server notifications seen on the stream. Untrusted data. */
	readonly notifications: readonly RpcNotification[];
	readonly callbacks: readonly LegacyCallbackRecord[];
	readonly transport: ReplyKind;
	readonly identity: LegacyIdentity;
}

export type LegacyStreamOutcome =
	| { readonly kind: "unsupported" }
	| {
			readonly kind: "closed";
			readonly notifications: readonly RpcNotification[];
			readonly callbacks: readonly LegacyCallbackRecord[];
	  };

export type LegacyTerminateOutcome =
	| { readonly kind: "terminated" }
	| { readonly kind: "unsupported" };

interface Pumped {
	readonly response: RpcResponse | null;
	readonly notifications: RpcNotification[];
	readonly callbacks: LegacyCallbackRecord[];
}

/** A POST exchange that produced its final reply. */
interface SettledExchange {
	readonly response: RpcResponse;
	readonly notifications: RpcNotification[];
	readonly callbacks: LegacyCallbackRecord[];
	readonly transport: ReplyKind;
	/** Session id the reply carried, or null. Checked by the caller. */
	readonly sessionHeader: string | null;
}

function assertRequestShape(request: RpcRequest): void {
	if (
		typeof request !== "object" ||
		request === null ||
		request.jsonrpc !== "2.0" ||
		!isRequestId(request.id) ||
		!boundedText(request.method, LIMITS.maxId) ||
		!isJsonObject(request.params)
	) {
		throw new LegacyError("INVALID_REQUEST");
	}
}

/** Name or uri an invocation is about, for binding a reviewed parent to it. */
function invocationName(request: RpcRequest): string | null {
	const field = request.method === "resources/read" ? "uri" : "name";
	const value = Object.hasOwn(request.params, field)
		? request.params[field]
		: undefined;
	return typeof value === "string" ? value : null;
}

function assertParent(
	parent: ReviewedParentInvocation,
	request: RpcRequest,
): void {
	if (
		typeof parent !== "object" ||
		parent === null ||
		parent.reviewed !== true ||
		!(PARENT_METHODS as readonly string[]).includes(request.method) ||
		parent.method !== request.method ||
		!boundedText(parent.invocationId, LIMITS.maxId) ||
		!boundedText(parent.contextId, LIMITS.maxId) ||
		parent.name !== invocationName(request)
	) {
		throw new LegacyError("INVALID_REQUEST");
	}
}

function parseServerMessage(
	text: string,
	activeIds: ReadonlySet<JsonRpcId>,
	serverIds: ReadonlySet<JsonRpcId>,
): RpcMessage {
	try {
		return parseRpcMessage(text, {
			direction: "server_to_client",
			activeIds,
			maxBytes: DEFAULT_MAX_RPC_BYTES,
		});
	} catch (error) {
		if (error instanceof WireError && error.code === "UNSOLICITED_MESSAGE") {
			// A message with an id and a method is a request from the server.
			return parseRpcMessage(text, {
				direction: "client_to_server",
				activeIds: serverIds,
				maxBytes: DEFAULT_MAX_RPC_BYTES,
			});
		}
		throw error;
	}
}

function denialRpcCode(reason: CallbackDenial): number {
	switch (reason) {
		case "METHOD_NOT_SUPPORTED":
			return RPC_ERROR_CODES.METHOD_NOT_FOUND;
		case "INVALID_PARAMS":
			return RPC_ERROR_CODES.INVALID_PARAMS;
		case "HANDLER_FAILED":
		case "INVALID_RESULT":
			return RPC_ERROR_CODES.INTERNAL_ERROR;
		default:
			return RPC_ERROR_CODES.POLICY_DENIED;
	}
}

export class LegacyAdapter {
	readonly identity: LegacyIdentity;
	private readonly profile: LegacyProfile;
	private readonly transport: LegacyTransport;
	private readonly sessions: LegacySessionRegistry;
	private readonly clock: Clock;
	private readonly callbacks: LegacyCallbackHandler | undefined;
	private readonly clientCapabilities: JsonObject;
	/** Requests in flight, mapped to the reviewed invocation each one carries. */
	private readonly inFlight = new Map<
		JsonRpcId,
		ReviewedParentInvocation | null
	>();
	private lifecycle: LegacyState = "idle";
	private session: string | null = null;
	private serverCaps: JsonObject | null = null;
	private declared: readonly string[] = [];
	private streamOpen = false;

	constructor(options: LegacyAdapterOptions) {
		if (
			typeof options !== "object" ||
			options === null ||
			!boundedText(options.principalId, LIMITS.maxId) ||
			typeof options.transport !== "object" ||
			options.transport === null ||
			typeof options.transport.send !== "function" ||
			!(options.sessions instanceof LegacySessionRegistry) ||
			typeof options.clock !== "object" ||
			options.clock === null ||
			typeof options.clock.nowUtc !== "function"
		) {
			throw new LegacyError("INVALID_OPTIONS");
		}
		this.profile = validateLegacyProfile(options.profile);
		if (this.profile.revision !== LEGACY_REVISION) {
			throw new LegacyError("WRONG_ERA");
		}
		this.transport = options.transport;
		this.sessions = options.sessions;
		this.clock = options.clock;
		this.callbacks = options.callbacks;
		this.identity = Object.freeze({
			serverId: this.profile.serverId,
			principalId: options.principalId,
		});
		const capabilities: JsonObject = {};
		if (this.profile.samplingEnabled) {
			capabilities.sampling = {};
		}
		if (this.profile.rootsAllowlist.length > 0) {
			capabilities.roots = {};
		}
		this.clientCapabilities = capabilities;
	}

	get state(): LegacyState {
		return this.lifecycle;
	}

	/** Session id the server assigned, or null when it assigned none. */
	get sessionId(): string | null {
		return this.session;
	}

	/** Server capabilities from `initialize`; null until then. */
	get serverCapabilities(): { readonly [key: string]: JsonValue } | null {
		return this.serverCaps;
	}

	/** Sends `initialize` and records what the server negotiated. */
	async initialize(
		input: LegacyInitializeInput,
	): Promise<LegacyInitializeResult> {
		if (this.lifecycle !== "idle") {
			throw new LegacyError(
				this.lifecycle === "terminated" ? "TERMINATED" : "INVALID_STATE",
			);
		}
		const { requestId, clientInfo } = input;
		if (
			!isRequestId(requestId) ||
			!boundedText(clientInfo?.name, LIMITS.maxId) ||
			!boundedText(clientInfo?.version, LIMITS.maxId)
		) {
			throw new LegacyError("INVALID_REQUEST");
		}
		const request: RpcRequest = {
			jsonrpc: "2.0",
			id: requestId,
			method: "initialize",
			params: {
				protocolVersion: LEGACY_REVISION,
				capabilities: this.clientCapabilities,
				clientInfo: { name: clientInfo.name, version: clientInfo.version },
			},
		};
		this.lifecycle = "initializing";
		this.declared = Object.keys(this.clientCapabilities);
		try {
			const exchange = await this.exchange(
				this.buildPost(request, input.extraHeaders),
				requestId,
				null,
				true,
			);
			return this.acceptInitialize(exchange.response, exchange.sessionHeader);
		} catch (error) {
			this.lifecycle = "idle";
			this.declared = [];
			throw error;
		}
	}

	/** Sends `notifications/initialized`. It is a notification: nothing comes back. */
	async sendInitialized(): Promise<void> {
		if (this.lifecycle !== "awaiting_initialized") {
			throw new LegacyError(
				this.lifecycle === "terminated" ? "TERMINATED" : "INVALID_STATE",
			);
		}
		await this.postAccepted({
			jsonrpc: "2.0",
			method: "notifications/initialized",
			params: {},
		});
		this.lifecycle = "ready";
	}

	/** Sends one request over POST and returns its final reply. */
	async request(input: LegacyRequestInput): Promise<LegacyExchange> {
		this.requireReady();
		const { request } = input;
		assertRequestShape(request);
		if (!this.methodNegotiated(request.method)) {
			throw new LegacyError("METHOD_NOT_NEGOTIATED");
		}
		const parent = input.parent ?? null;
		if (parent !== null) {
			assertParent(parent, request);
		}
		const exchange = await this.exchange(
			this.buildPost(request, input.extraHeaders),
			request.id,
			parent,
			false,
		);
		return {
			response: exchange.response,
			notifications: exchange.notifications,
			callbacks: exchange.callbacks,
			transport: exchange.transport,
			identity: this.identity,
		};
	}

	/** Sends a client notification. Only cancellation and progress are allowed. */
	async notify(input: LegacyNotifyInput): Promise<void> {
		this.requireReady();
		if (!CLIENT_NOTIFICATIONS.has(input.method)) {
			throw new LegacyError("INVALID_REQUEST");
		}
		await this.postAccepted(
			{
				jsonrpc: "2.0",
				method: input.method,
				params: { ...(input.params ?? {}) },
			},
			input.extraHeaders,
		);
	}
	/**
	 * Opens the optional GET stream and reads it until the server closes it.
	 * A 405 means the server offers no stream; that is reported, not an error.
	 */
	async listen(
		extraHeaders?: HeaderInput | undefined,
	): Promise<LegacyStreamOutcome> {
		this.requireReady();
		if (!streamNegotiated(this.serverCaps, this.declared)) {
			throw new LegacyError("STREAM_NOT_NEGOTIATED");
		}
		if (this.streamOpen) {
			throw new LegacyError("STREAM_ALREADY_OPEN");
		}
		this.streamOpen = true;
		try {
			const http = await this.transport.send({
				method: "GET",
				headers: this.headers("text/event-stream", extraHeaders),
				body: null,
			});
			assertHttpResponse(http);
			if (http.status === 405) {
				return { kind: "unsupported" };
			}
			await this.rejectStatus(http, false);
			if (http.status !== 200) {
				throw new LegacyError("UNEXPECTED_STATUS", http.status);
			}
			this.verifySession(readSessionHeader(http.headers));
			if (replyKind(http.headers) !== "sse") {
				throw new LegacyError("UNSUPPORTED_CONTENT_TYPE");
			}
			const pumped = await this.pump(http.messages, "sse", null);
			return {
				kind: "closed",
				notifications: pumped.notifications,
				callbacks: pumped.callbacks,
			};
		} finally {
			this.streamOpen = false;
		}
	}

	/**
	 * Ends the session with DELETE. The adapter ends locally and forgets the
	 * session even when the server refuses DELETE with 405.
	 */
	async terminate(
		extraHeaders?: HeaderInput | undefined,
	): Promise<LegacyTerminateOutcome> {
		if (this.lifecycle !== "awaiting_initialized") {
			this.requireReady();
		}
		if (this.session === null) {
			throw new LegacyError("NO_SESSION");
		}
		const http = await this.transport.send({
			method: "DELETE",
			headers: this.headers(null, extraHeaders),
			body: null,
		});
		assertHttpResponse(http);
		if (http.status === 405) {
			this.endSession();
			return { kind: "unsupported" };
		}
		await this.rejectStatus(http, false);
		this.endSession();
		return { kind: "terminated" };
	}

	/**
	 * Decides what to do with one request the server sent to the client.
	 * Ping is answered. Sampling and roots pass the callback gate first; the
	 * parent is the reviewed invocation of the POST that carries the request,
	 * and a stream request has none. Everything else is refused.
	 */
	async dispatchServerRequest(
		request: RpcRequest,
		origin: LegacyOrigin,
	): Promise<LegacyCallbackOutcome> {
		const parent =
			origin.kind === "post"
				? (this.inFlight.get(origin.requestId) ?? null)
				: null;
		const parentInvocationId = parent === null ? null : parent.invocationId;
		if (request.method === "ping") {
			return {
				response: { jsonrpc: "2.0", id: request.id, result: {} },
				record: {
					method: request.method,
					requestId: request.id,
					verdict: "ALLOWED",
					reason: null,
					parentInvocationId,
				},
			};
		}
		const gate = gateCallback({
			profile: this.profile,
			method: request.method,
			declared: this.declared,
			parent,
		});
		if (!gate.allowed) {
			return this.deny(request, gate.reason, parentInvocationId);
		}
		try {
			const result = await this.runCallback(gate, request.params);
			return {
				response: { jsonrpc: "2.0", id: request.id, result },
				record: {
					method: request.method,
					requestId: request.id,
					verdict: "ALLOWED",
					reason: null,
					parentInvocationId,
				},
			};
		} catch (error) {
			if (error instanceof CallbackRejection) {
				return this.deny(request, error.reason, parentInvocationId);
			}
			throw error;
		}
	}

	private deny(
		request: RpcRequest,
		reason: CallbackDenial,
		parentInvocationId: string | null,
	): LegacyCallbackOutcome {
		return {
			response: {
				jsonrpc: "2.0",
				id: request.id,
				error: {
					code: denialRpcCode(reason),
					message: `callback denied: ${reason}`,
				},
			},
			record: {
				method: request.method,
				requestId: request.id,
				verdict: "DENIED",
				reason,
				parentInvocationId,
			},
		};
	}

	private async runCallback(
		gate: Extract<CallbackGate, { readonly allowed: true }>,
		params: JsonObject,
	): Promise<JsonValue> {
		const handler = this.callbacks;
		if (gate.method === SAMPLING_METHOD) {
			const isolated = isolateSampling(params, this.identity, gate.parent);
			if (handler === undefined || typeof handler.sample !== "function") {
				throw new CallbackRejection("HANDLER_UNAVAILABLE");
			}
			let sampled: SamplingResult;
			try {
				sampled = await handler.sample(isolated);
			} catch (error) {
				throw new CallbackRejection("HANDLER_FAILED", error);
			}
			return sealSampling(sampled);
		}
		if (handler === undefined || typeof handler.listRoots !== "function") {
			throw new CallbackRejection("HANDLER_UNAVAILABLE");
		}
		let candidates: readonly RootCandidate[];
		try {
			candidates = await handler.listRoots();
		} catch (error) {
			throw new CallbackRejection("HANDLER_FAILED", error);
		}
		return sealRoots(candidates, this.profile.rootsAllowlist);
	}

	private requireReady(): void {
		if (this.lifecycle === "ready") {
			return;
		}
		throw new LegacyError(
			this.lifecycle === "terminated" ? "TERMINATED" : "INVALID_STATE",
		);
	}

	private methodNegotiated(method: string): boolean {
		return (
			CLIENT_METHODS.has(method) &&
			isNegotiated(this.serverCaps, CLIENT_METHODS.get(method) ?? null)
		);
	}

	/** Forgets the session and ends the adapter. Safe to call twice. */
	private endSession(): void {
		const sessionId = this.session;
		if (sessionId !== null && this.sessions.has(sessionId)) {
			this.sessions.release(
				sessionId,
				this.identity.serverId,
				this.identity.principalId,
			);
		}
		this.session = null;
		this.lifecycle = "terminated";
	}

	/** A reply may repeat the session id but never swap, add or drop it. */
	private verifySession(header: string | null): void {
		if (header !== null && header !== this.session) {
			throw new LegacyError("SESSION_BINDING_MISMATCH");
		}
	}

	/**
	 * Headers for one upstream request. Downstream extras are filtered first,
	 * so credentials and `Mcp-*` fields cannot be forged; the adapter's own
	 * fields are set last. `initialize` carries neither version nor session.
	 */
	private headers(
		accept: string | null,
		extraHeaders: HeaderInput | undefined,
	): Record<string, string> {
		const headers: Record<string, string> =
			extraHeaders === undefined ? {} : filterForwardedHeaders(extraHeaders);
		if (accept !== null) {
			headers.Accept = accept;
		}
		if (this.lifecycle !== "initializing") {
			headers[PROTOCOL_VERSION_HEADER] = LEGACY_REVISION;
		}
		if (this.session !== null) {
			this.sessions.authorize(
				this.session,
				this.identity.serverId,
				this.identity.principalId,
			);
			headers[SESSION_HEADER] = this.session;
		}
		return headers;
	}

	private buildPost(
		message: RpcRequest | RpcNotification | RpcResponse,
		extraHeaders: HeaderInput | undefined,
	): LegacyHttpRequest {
		return {
			method: "POST",
			headers: {
				...this.headers(LEGACY_ACCEPT, extraHeaders),
				"Content-Type": "application/json",
			},
			body: JSON.stringify(message),
		};
	}

	/**
	 * Throws for every status that is not a success. Authentication and
	 * header or version refusals are final: nothing is retried or downgraded.
	 */
	private async rejectStatus(
		http: LegacyHttpResponse,
		initializing: boolean,
	): Promise<void> {
		const { status } = http;
		if (status === 401 || status === 403) {
			throw new LegacyError("AUTHENTICATION", status);
		}
		if (status === 404 && !initializing && this.session !== null) {
			this.endSession();
			throw new LegacyError("SESSION_EXPIRED", status);
		}
		if (status >= 400) {
			const code = await firstErrorCode(http.messages);
			if (code !== null && REFUSAL_CODES.includes(code)) {
				throw new LegacyError("PROTOCOL_MISMATCH", status);
			}
			throw new LegacyError("UPSTREAM_FAILURE", status);
		}
		if (status < 200 || status >= 300) {
			throw new LegacyError("UNEXPECTED_STATUS", status);
		}
	}

	/** POSTs a notification or a reply to a server request; expects 202. */
	private async postAccepted(
		message: RpcNotification | RpcResponse,
		extraHeaders?: HeaderInput | undefined,
	): Promise<void> {
		const http = await this.transport.send(
			this.buildPost(message, extraHeaders),
		);
		assertHttpResponse(http);
		await this.rejectStatus(http, false);
		this.verifySession(readSessionHeader(http.headers));
		if (http.status !== 202) {
			throw new LegacyError("UNEXPECTED_STATUS", http.status);
		}
	}

	/** One POST that expects the reply to `requestId`, as JSON or as SSE. */
	private async exchange(
		post: LegacyHttpRequest,
		requestId: JsonRpcId,
		parent: ReviewedParentInvocation | null,
		initializing: boolean,
	): Promise<SettledExchange> {
		if (this.inFlight.has(requestId)) {
			throw new WireError("DUPLICATE_ACTIVE_ID");
		}
		this.inFlight.set(requestId, parent);
		try {
			const http = await this.transport.send(post);
			assertHttpResponse(http);
			await this.rejectStatus(http, initializing);
			if (http.status !== 200) {
				throw new LegacyError("UNEXPECTED_STATUS", http.status);
			}
			const sessionHeader = readSessionHeader(http.headers);
			if (!initializing) {
				this.verifySession(sessionHeader);
			}
			const kind = replyKind(http.headers);
			const pumped = await this.pump(http.messages, kind, requestId);
			if (pumped.response === null) {
				throw new LegacyError("NO_RESPONSE");
			}
			return {
				response: pumped.response,
				notifications: pumped.notifications,
				callbacks: pumped.callbacks,
				transport: kind,
				sessionHeader,
			};
		} finally {
			this.inFlight.delete(requestId);
		}
	}

	/**
	 * Reads server messages in order. A JSON body holds exactly one response.
	 * An SSE stream may hold notifications and server requests before the
	 * response; reading stops at the response. A server request is answered
	 * by POST before the next message is read.
	 */
	private async pump(
		messages: AsyncIterable<string> | Iterable<string>,
		kind: ReplyKind,
		requestId: JsonRpcId | null,
	): Promise<Pumped> {
		const activeIds = new Set<JsonRpcId>(requestId === null ? [] : [requestId]);
		const serverIds = new Set<JsonRpcId>();
		const origin: LegacyOrigin =
			requestId === null ? { kind: "stream" } : { kind: "post", requestId };
		const notifications: RpcNotification[] = [];
		const callbacks: LegacyCallbackRecord[] = [];
		let response: RpcResponse | null = null;
		let count = 0;
		for await (const text of messages) {
			count += 1;
			if (kind === "json" && count > 1) {
				throw new LegacyError("INVALID_RESPONSE");
			}
			if (count > LEGACY_LIMITS.maxStreamMessages) {
				throw new LegacyError("STREAM_LIMIT");
			}
			const parsed = parseServerMessage(text, activeIds, serverIds);
			if (kind === "json" && parsed.kind !== "response") {
				throw new LegacyError("INVALID_RESPONSE");
			}
			switch (parsed.kind) {
				case "notification": {
					this.acceptNotification(parsed.message);
					notifications.push(parsed.message);
					break;
				}
				case "request": {
					serverIds.add(parsed.message.id);
					const outcome = await this.dispatchServerRequest(
						parsed.message,
						origin,
					);
					callbacks.push(outcome.record);
					await this.postAccepted(outcome.response);
					break;
				}
				case "response": {
					response = parsed.message;
					if (kind === "sse") {
						return { response, notifications, callbacks };
					}
					break;
				}
			}
		}
		return { response, notifications, callbacks };
	}

	private acceptNotification(message: RpcNotification): void {
		if (
			!SERVER_NOTIFICATIONS.has(message.method) ||
			!isNegotiated(
				this.serverCaps,
				SERVER_NOTIFICATIONS.get(message.method) ?? null,
			)
		) {
			throw new LegacyError("NOTIFICATION_NOT_NEGOTIATED");
		}
	}

	/**
	 * Accepts the `initialize` reply only for 2025-11-25. Another era, a
	 * malformed result or a refusal ends the attempt; nothing is retried. The
	 * session is bound last, so a failed attempt leaves no registry entry.
	 */
	private acceptInitialize(
		response: RpcResponse,
		sessionHeader: string | null,
	): LegacyInitializeResult {
		if ("error" in response) {
			throw new LegacyError(
				REFUSAL_CODES.includes(response.error.code)
					? "PROTOCOL_MISMATCH"
					: "UPSTREAM_FAILURE",
			);
		}
		const result = response.result;
		if (!isJsonObject(result) || typeof result.protocolVersion !== "string") {
			throw new LegacyError("INVALID_RESPONSE");
		}
		if (result.protocolVersion !== LEGACY_REVISION) {
			throw new LegacyError("VERSION_MISMATCH");
		}
		const capabilities = result.capabilities;
		const serverInfo = result.serverInfo;
		if (
			!isJsonObject(capabilities) ||
			(serverInfo !== undefined && !isJsonObject(serverInfo))
		) {
			throw new LegacyError("INVALID_RESPONSE");
		}
		if (sessionHeader !== null) {
			this.sessions.bind(
				sessionHeader,
				this.identity.serverId,
				this.identity.principalId,
			);
		}
		this.session = sessionHeader;
		this.serverCaps = capabilities;
		this.lifecycle = "awaiting_initialized";
		return {
			protocolVersion: LEGACY_REVISION,
			sessionId: sessionHeader,
			capabilities,
			serverInfo: serverInfo ?? null,
			establishedAtUtc: this.clock.nowUtc(),
		};
	}
}
