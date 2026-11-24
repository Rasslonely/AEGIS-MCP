/**
 * JSON-RPC 2.0 wire decoding (SYSTEM_ARCHITECTURE §2, Phase 05). Browser-safe:
 * no Node built-in imports, only `TextDecoder` and the bounded parser from
 * `canonical.ts`.
 *
 * `parseRpcMessage` accepts exactly one envelope per call and classifies it as
 * a request, notification or response. Batches, duplicate object keys (also
 * escape-disguised ones), responses that do not match a request id the caller
 * still holds as active, requests from the upstream server and responses from
 * the agent are all rejected. A notification never carries an id and never
 * expects a reply (`expectsResponse`).
 *
 * Every rejection is a `WireError` with a stable `code`, a fixed message and
 * the JSON-RPC error number to answer with. Messages never include payload
 * content, so errors cannot leak secrets from quarantined input.
 */
import { LIMITS } from "./artifacts.js";
import { CanonicalError, parseBounded } from "./canonical.js";
import type { JsonRpcId, JsonValue, RpcRequest } from "./contracts.js";

/** Default cap for one JSON-RPC message in either direction: 1 MiB. */
export const DEFAULT_MAX_RPC_BYTES = LIMITS.maxManifestBytes;

/**
 * Standard JSON-RPC 2.0 numbers plus the two MCP / AEGIS codes that the
 * adapters answer with. `HEADER_MISMATCH` is the 2026-07-28 transport header
 * check; `POLICY_DENIED` is AEGIS-local.
 */
export const RPC_ERROR_CODES = {
	PARSE_ERROR: -32700,
	INVALID_REQUEST: -32600,
	METHOD_NOT_FOUND: -32601,
	INVALID_PARAMS: -32602,
	INTERNAL_ERROR: -32603,
	HEADER_MISMATCH: -32020,
	POLICY_DENIED: -32003,
} as const;

const WIRE_ERRORS = {
	INVALID_OPTIONS: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "parser options are invalid",
	},
	INVALID_INPUT: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "input must be a string or bytes",
	},
	PAYLOAD_TOO_LARGE: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "message exceeds the byte cap",
	},
	INVALID_UTF8: {
		rpc: RPC_ERROR_CODES.PARSE_ERROR,
		message: "message is not valid UTF-8",
	},
	MALFORMED_JSON: {
		rpc: RPC_ERROR_CODES.PARSE_ERROR,
		message: "message is not well-formed JSON",
	},
	DEPTH_EXCEEDED: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "message nesting exceeds the limit",
	},
	DUPLICATE_KEY: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "message repeats an object key",
	},
	FORBIDDEN_KEY: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "message uses a forbidden object key",
	},
	BATCH_NOT_SUPPORTED: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "JSON-RPC batches are not supported",
	},
	INVALID_ENVELOPE: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "message is not a single JSON-RPC object",
	},
	INVALID_VERSION: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "jsonrpc member must be the string 2.0",
	},
	INVALID_ID: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "id must be a bounded string or a safe integer",
	},
	INVALID_METHOD: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "method must be a bounded non-empty string",
	},
	INVALID_PARAMS: {
		rpc: RPC_ERROR_CODES.INVALID_PARAMS,
		message: "params must be an object",
	},
	INVALID_RESPONSE: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "response must carry an id and exactly one valid result or error",
	},
	DUPLICATE_ACTIVE_ID: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "request id is already active",
	},
	RESPONSE_ID_MISMATCH: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "response id does not match an active request",
	},
	UNSOLICITED_MESSAGE: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "message kind is not permitted in this direction",
	},
} as const satisfies Record<string, { rpc: number; message: string }>;

export type WireErrorCode = keyof typeof WIRE_ERRORS;

export class WireError extends Error {
	readonly code: WireErrorCode;
	/** JSON-RPC error number a reply to this failure should carry. */
	readonly rpcCode: number;
	/** Fixed, payload-free text that is safe to send to a peer. */
	readonly publicMessage: string;

	constructor(code: WireErrorCode) {
		super(`${code}: ${WIRE_ERRORS[code].message}`);
		this.name = "WireError";
		this.code = code;
		this.rpcCode = WIRE_ERRORS[code].rpc;
		this.publicMessage = WIRE_ERRORS[code].message;
	}
}

export interface RpcNotification {
	jsonrpc: "2.0";
	method: string;
	params: { [key: string]: JsonValue };
}

export interface RpcErrorObject {
	code: number;
	message: string;
	data?: JsonValue;
}

export interface RpcSuccessResponse {
	jsonrpc: "2.0";
	id: JsonRpcId;
	result: JsonValue;
}

export interface RpcFailureResponse {
	jsonrpc: "2.0";
	id: JsonRpcId;
	error: RpcErrorObject;
}

export type RpcResponse = RpcSuccessResponse | RpcFailureResponse;

/** Reply the gateway itself produces for a rejected message. */
export interface RpcErrorReply {
	jsonrpc: "2.0";
	id: JsonRpcId | null;
	error: { code: number; message: string };
}

export type RpcMessage =
	| { readonly kind: "request"; readonly message: RpcRequest }
	| { readonly kind: "notification"; readonly message: RpcNotification }
	| { readonly kind: "response"; readonly message: RpcResponse };

/** Who produced the message being parsed. */
export type RpcDirection = "client_to_server" | "server_to_client";

export interface RpcParseContext {
	/**
	 * `client_to_server`: the agent sent the message. Requests and notifications
	 * are accepted. `server_to_client`: the upstream server sent it. Responses
	 * and notifications are accepted; server-initiated requests are rejected.
	 */
	readonly direction: RpcDirection;
	/**
	 * Ids of requests that are in flight right now. For `client_to_server` a
	 * request reusing one of them is a duplicate. For `server_to_client` a
	 * response must match one of them. The caller removes an id when its
	 * request completes or is cancelled, so a late response is rejected.
	 */
	readonly activeIds: ReadonlySet<JsonRpcId>;
	/** Byte cap for the whole message. Defaults to `DEFAULT_MAX_RPC_BYTES`. */
	readonly maxBytes?: number;
}

type JsonObject = { [key: string]: JsonValue };

const CALL_KEYS: ReadonlySet<string> = new Set([
	"jsonrpc",
	"id",
	"method",
	"params",
]);
const RESPONSE_KEYS: ReadonlySet<string> = new Set([
	"jsonrpc",
	"id",
	"result",
	"error",
]);
const ERROR_OBJECT_KEYS: ReadonlySet<string> = new Set([
	"code",
	"message",
	"data",
]);

function isJsonObject(value: JsonValue | undefined): value is JsonObject {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasOnlyKeys(value: JsonObject, allowed: ReadonlySet<string>): boolean {
	return Object.keys(value).every((key) => allowed.has(key));
}

function translateCanonicalError(error: unknown): unknown {
	if (!(error instanceof CanonicalError)) {
		return error;
	}
	switch (error.code) {
		case "PAYLOAD_TOO_LARGE":
			return new WireError("PAYLOAD_TOO_LARGE");
		case "DUPLICATE_KEY":
			return new WireError("DUPLICATE_KEY");
		case "FORBIDDEN_KEY":
			return new WireError("FORBIDDEN_KEY");
		case "DEPTH_EXCEEDED":
			return new WireError("DEPTH_EXCEEDED");
		case "INVALID_MAX_BYTES":
			return new WireError("INVALID_OPTIONS");
		case "INVALID_TEXT":
			return new WireError("INVALID_INPUT");
		default:
			return new WireError("MALFORMED_JSON");
	}
}

/** Decodes bytes as strict UTF-8. A byte order mark is kept, so JSON rejects it. */
function decodeMessage(input: string | Uint8Array, maxBytes: number): string {
	if (typeof input === "string") {
		return input;
	}
	if (!(input instanceof Uint8Array)) {
		throw new WireError("INVALID_INPUT");
	}
	if (input.byteLength > maxBytes) {
		throw new WireError("PAYLOAD_TOO_LARGE");
	}
	try {
		return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
			input,
		);
	} catch {
		throw new WireError("INVALID_UTF8");
	}
}

function validateId(value: JsonValue | undefined): JsonRpcId {
	if (typeof value === "string") {
		if (value.length >= 1 && value.length <= LIMITS.maxId) {
			return value;
		}
	} else if (typeof value === "number" && Number.isSafeInteger(value)) {
		return value;
	}
	throw new WireError("INVALID_ID");
}

function validateMethod(value: JsonValue | undefined): string {
	if (
		typeof value !== "string" ||
		value.length < 1 ||
		value.length > LIMITS.maxId
	) {
		throw new WireError("INVALID_METHOD");
	}
	return value;
}

function validateParams(envelope: JsonObject): JsonObject {
	if (!Object.hasOwn(envelope, "params")) {
		return {};
	}
	const params = envelope.params;
	if (!isJsonObject(params)) {
		throw new WireError("INVALID_PARAMS");
	}
	return params;
}

function validateErrorObject(value: JsonValue | undefined): RpcErrorObject {
	if (!isJsonObject(value) || !hasOnlyKeys(value, ERROR_OBJECT_KEYS)) {
		throw new WireError("INVALID_RESPONSE");
	}
	const { code, message, data } = value;
	if (typeof code !== "number" || !Number.isSafeInteger(code)) {
		throw new WireError("INVALID_RESPONSE");
	}
	if (typeof message !== "string") {
		throw new WireError("INVALID_RESPONSE");
	}
	return data === undefined ? { code, message } : { code, message, data };
}

function classifyCall(
	envelope: JsonObject,
	context: RpcParseContext,
): RpcMessage {
	if (!hasOnlyKeys(envelope, CALL_KEYS)) {
		throw new WireError("INVALID_ENVELOPE");
	}
	const hasId = Object.hasOwn(envelope, "id");
	const id = hasId ? validateId(envelope.id) : null;
	const method = validateMethod(envelope.method);
	const params = validateParams(envelope);
	if (id === null) {
		return {
			kind: "notification",
			message: { jsonrpc: "2.0", method, params },
		};
	}
	if (context.direction === "server_to_client") {
		throw new WireError("UNSOLICITED_MESSAGE");
	}
	if (context.activeIds.has(id)) {
		throw new WireError("DUPLICATE_ACTIVE_ID");
	}
	return { kind: "request", message: { jsonrpc: "2.0", id, method, params } };
}

function classifyResponse(
	envelope: JsonObject,
	context: RpcParseContext,
): RpcMessage {
	if (!hasOnlyKeys(envelope, RESPONSE_KEYS)) {
		throw new WireError("INVALID_ENVELOPE");
	}
	const hasResult = Object.hasOwn(envelope, "result");
	const hasError = Object.hasOwn(envelope, "error");
	if (!Object.hasOwn(envelope, "id") || hasResult === hasError) {
		throw new WireError("INVALID_RESPONSE");
	}
	const rawId = envelope.id;
	// A null id cannot be correlated with any request.
	const id = rawId === null ? null : validateId(rawId);
	const error = hasError ? validateErrorObject(envelope.error) : null;
	const result = envelope.result;
	if (context.direction === "client_to_server") {
		throw new WireError("UNSOLICITED_MESSAGE");
	}
	if (id === null || !context.activeIds.has(id)) {
		throw new WireError("RESPONSE_ID_MISMATCH");
	}
	if (error !== null) {
		return { kind: "response", message: { jsonrpc: "2.0", id, error } };
	}
	if (result === undefined) {
		throw new WireError("INVALID_RESPONSE");
	}
	return { kind: "response", message: { jsonrpc: "2.0", id, result } };
}

function validateContext(context: RpcParseContext): number {
	const maxBytes = context.maxBytes ?? DEFAULT_MAX_RPC_BYTES;
	if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
		throw new WireError("INVALID_OPTIONS");
	}
	if (
		context.direction !== "client_to_server" &&
		context.direction !== "server_to_client"
	) {
		throw new WireError("INVALID_OPTIONS");
	}
	if (
		typeof context.activeIds !== "object" ||
		context.activeIds === null ||
		typeof context.activeIds.has !== "function"
	) {
		throw new WireError("INVALID_OPTIONS");
	}
	return maxBytes;
}

/**
 * Parses exactly one JSON-RPC 2.0 message from `input` and classifies it.
 * Throws `WireError` for anything else. Absent `params` become `{}`.
 */
export function parseRpcMessage(
	input: string | Uint8Array,
	context: RpcParseContext,
): RpcMessage {
	const maxBytes = validateContext(context);
	const text = decodeMessage(input, maxBytes);
	let parsed: JsonValue;
	try {
		parsed = parseBounded(text, maxBytes);
	} catch (error) {
		throw translateCanonicalError(error);
	}
	if (Array.isArray(parsed)) {
		throw new WireError("BATCH_NOT_SUPPORTED");
	}
	if (!isJsonObject(parsed)) {
		throw new WireError("INVALID_ENVELOPE");
	}
	if (!Object.hasOwn(parsed, "jsonrpc") || parsed.jsonrpc !== "2.0") {
		throw new WireError("INVALID_VERSION");
	}
	return Object.hasOwn(parsed, "method")
		? classifyCall(parsed, context)
		: classifyResponse(parsed, context);
}

/** True only for requests. Notifications and responses get no reply. */
export function expectsResponse(message: RpcMessage): boolean {
	return message.kind === "request";
}

/**
 * Builds the reply for a rejected message. Pass the request id only when the
 * rejected message was a request whose id is not itself the problem; use
 * `null` otherwise. Never call this for a notification.
 */
export function toRpcErrorResponse(
	error: WireError,
	id: JsonRpcId | null,
): RpcErrorReply {
	return {
		jsonrpc: "2.0",
		id,
		error: { code: error.rpcCode, message: error.publicMessage },
	};
}
