/**
 * Modern (2026-07-28) Streamable HTTP adapter (SYSTEM_ARCHITECTURE §3.3,
 * Phase 05-02). Browser-safe: no Node built-in imports, only Web APIs
 * (`TextEncoder`, `TextDecoder`, `AbortController`) and sibling modules.
 *
 * Everything here is a function or a small state machine over an injected
 * `ModernTransport` and `Clock`; there is no gateway, socket or timer.
 *
 * - Requests carry `Accept`, `MCP-Protocol-Version`, `Mcp-Method` and, only for
 *   `tools/call`, `prompts/get` and `resources/read`, `Mcp-Name`. The version
 *   also lives in `params._meta`. Header names compare case-insensitively,
 *   values case-sensitively, and header/body disagreement is `HEADER_MISMATCH`.
 * - `=?base64?...?=` values decode strictly (canonical base64, strict UTF-8,
 *   exactly one layer). Plain values shaped like the sentinel are encoded.
 * - `x-mcp-header` annotations mirror only primitive properties that are
 *   reachable through `properties` keys. An invalid annotation rejects that
 *   tool and nothing else.
 * - Hop-by-hop headers and downstream credentials are never forwarded.
 * - `server/discover` is the negotiation probe; `initialize` is never sent.
 *   A recognised modern failure, an authentication failure or an unsupported
 *   version never triggers a legacy fallback, and a fallback for any other
 *   failure needs explicit permission from the caller.
 *
 * Every rejection is a `ModernError` with a stable `code`, a fixed message
 * and the JSON-RPC number to answer with. Messages never echo input text.
 */
import { LIMITS } from "./artifacts.js";
import { CanonicalError, parseBounded } from "./canonical.js";
import type { Clock, JsonRpcId, JsonValue, RpcRequest } from "./contracts.js";
import { REVISIONS } from "./contracts.js";
import {
	DEFAULT_MAX_RPC_BYTES,
	parseRpcMessage,
	RPC_ERROR_CODES,
	type RpcNotification,
	type RpcResponse,
	WireError,
} from "./wire.js";

export const MODERN_REVISION = REVISIONS[0];
export const MODERN_ACCEPT = "application/json, text/event-stream";
export const PROTOCOL_VERSION_META_KEY =
	"io.modelcontextprotocol/protocolVersion";
export const SUBSCRIPTION_ID_META_KEY =
	"io.modelcontextprotocol/subscriptionId";

/** `UnsupportedProtocolVersionError` number in the 2026-07-28 schema. */
export const UNSUPPORTED_PROTOCOL_VERSION_CODE = -32022;
/** `MissingRequiredClientCapabilityError` number in the 2026-07-28 schema. */
export const MISSING_CLIENT_CAPABILITY_CODE = -32021;

/** A subscription stream is bounded to 30 minutes. */
export const SUBSCRIPTION_MAX_MS = 30 * 60 * 1000;
const MAX_RESOURCE_SUBSCRIPTIONS = 64;
const MAX_HEADER_VALUE_CHARS = 8192;
const MAX_HEADER_NAME_CHARS = 128;
const MAX_ANNOTATION_NAME_CHARS = 64;
const MAX_SCHEMA_NODES = 10000;
const MAX_VERSIONS = 16;
const PARAM_HEADER_PREFIX = "Mcp-Param-";

const MODERN_ERRORS = {
	INVALID_OPTIONS: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "adapter options are invalid",
	},
	INVALID_REQUEST: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "request cannot be sent over the modern transport",
	},
	INVALID_HEADER: {
		rpc: RPC_ERROR_CODES.HEADER_MISMATCH,
		message: "header field is malformed",
	},
	INVALID_BASE64: {
		rpc: RPC_ERROR_CODES.HEADER_MISMATCH,
		message: "header value is not canonical base64",
	},
	HEADER_MISMATCH: {
		rpc: RPC_ERROR_CODES.HEADER_MISMATCH,
		message: "headers do not match the request body",
	},
	UNSUPPORTED_VERSION: {
		rpc: UNSUPPORTED_PROTOCOL_VERSION_CODE,
		message: "protocol version is not supported",
	},
	INVALID_RESPONSE: {
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "upstream reply is not a valid modern message",
	},
	SUBSCRIPTION_MISMATCH: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "message does not belong to this subscription",
	},
	SUBSCRIPTION_VIOLATION: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "subscription message breaks the stream rules",
	},
	SUBSCRIPTION_CLOSED: {
		rpc: RPC_ERROR_CODES.INVALID_REQUEST,
		message: "subscription is closed or has expired",
	},
} as const satisfies Record<string, { rpc: number; message: string }>;

export type ModernErrorCode = keyof typeof MODERN_ERRORS;

export class ModernError extends Error {
	readonly code: ModernErrorCode;
	/** JSON-RPC error number a reply to this failure should carry. */
	readonly rpcCode: number;
	/** Fixed, payload-free text that is safe to send to a peer. */
	readonly publicMessage: string;

	constructor(code: ModernErrorCode) {
		super(`${code}: ${MODERN_ERRORS[code].message}`);
		this.name = "ModernError";
		this.code = code;
		this.rpcCode = MODERN_ERRORS[code].rpc;
		this.publicMessage = MODERN_ERRORS[code].message;
	}
}

type JsonObject = { [key: string]: JsonValue };

function isJsonObject(value: JsonValue | undefined): value is JsonObject {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/* ------------------------------------------------------------------ */
/* Header text and the base64 sentinel                                 */
/* ------------------------------------------------------------------ */

const BASE64_PREFIX = "=?base64?";
const BASE64_SUFFIX = "?=";
const BASE64_ALPHABET =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/** RFC 9110 tchar punctuation. \x27 is an apostrophe, \x60 a backtick. */
const TCHAR_PUNCTUATION = "!#$%&\x27*+-.^_\x60|~";

function isTokenChar(char: string): boolean {
	if (char >= "0" && char <= "9") {
		return true;
	}
	if ((char >= "a" && char <= "z") || (char >= "A" && char <= "Z")) {
		return true;
	}
	return TCHAR_PUNCTUATION.includes(char);
}

function isToken(text: string, maxChars: number): boolean {
	if (text.length < 1 || text.length > maxChars) {
		return false;
	}
	for (const char of text) {
		if (!isTokenChar(char)) {
			return false;
		}
	}
	return true;
}

/** True when every character is visible ASCII or a space (0x20 to 0x7e). */
function isPlainAscii(text: string): boolean {
	for (let index = 0; index < text.length; index += 1) {
		const code = text.charCodeAt(index);
		if (code < 0x20 || code > 0x7e) {
			return false;
		}
	}
	return true;
}

function hasLoneSurrogate(text: string): boolean {
	for (let index = 0; index < text.length; index += 1) {
		const code = text.charCodeAt(index);
		if (code >= 0xd800 && code <= 0xdbff) {
			const next = text.charCodeAt(index + 1);
			if (!(next >= 0xdc00 && next <= 0xdfff)) {
				return true;
			}
			index += 1;
		} else if (code >= 0xdc00 && code <= 0xdfff) {
			return true;
		}
	}
	return false;
}

function isSentinelShaped(text: string): boolean {
	return (
		text.length >= BASE64_PREFIX.length + BASE64_SUFFIX.length &&
		text.startsWith(BASE64_PREFIX) &&
		text.endsWith(BASE64_SUFFIX)
	);
}

function base64Encode(bytes: Uint8Array): string {
	let out = "";
	for (let index = 0; index < bytes.length; index += 3) {
		const b0 = bytes[index] ?? 0;
		const b1 = bytes[index + 1];
		const b2 = bytes[index + 2];
		const chunk = (b0 << 16) | ((b1 ?? 0) << 8) | (b2 ?? 0);
		out += BASE64_ALPHABET.charAt((chunk >> 18) & 63);
		out += BASE64_ALPHABET.charAt((chunk >> 12) & 63);
		out += b1 === undefined ? "=" : BASE64_ALPHABET.charAt((chunk >> 6) & 63);
		out += b2 === undefined ? "=" : BASE64_ALPHABET.charAt(chunk & 63);
	}
	return out;
}

/**
 * Canonical standard-alphabet base64: padded, no whitespace, padding only at
 * the end, unused trailing bits zero. Anything else is `INVALID_BASE64`.
 */
function base64DecodeStrict(payload: string): Uint8Array {
	if (payload.length === 0 || payload.length % 4 !== 0) {
		throw new ModernError("INVALID_BASE64");
	}
	let padding = 0;
	if (payload.endsWith("==")) {
		padding = 2;
	} else if (payload.endsWith("=")) {
		padding = 1;
	}
	const bytes = new Uint8Array((payload.length / 4) * 3 - padding);
	let accumulator = 0;
	let bits = 0;
	let written = 0;
	for (const char of payload.slice(0, payload.length - padding)) {
		const sextet = BASE64_ALPHABET.indexOf(char);
		if (sextet < 0) {
			throw new ModernError("INVALID_BASE64");
		}
		accumulator = (accumulator << 6) | sextet;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			bytes[written] = (accumulator >> bits) & 0xff;
			written += 1;
			accumulator &= (1 << bits) - 1;
		}
	}
	if (accumulator !== 0) {
		throw new ModernError("INVALID_BASE64");
	}
	return bytes;
}

/**
 * Encodes `value` for a header. Plain visible ASCII passes through; anything
 * else, a value with leading or trailing space, or a plain value that looks
 * like the sentinel becomes `=?base64?...?=` over its UTF-8 bytes.
 */
export function encodeHeaderValue(value: string): string {
	if (hasLoneSurrogate(value)) {
		throw new ModernError("INVALID_HEADER");
	}
	const plain =
		isPlainAscii(value) &&
		!value.startsWith(" ") &&
		!value.endsWith(" ") &&
		!isSentinelShaped(value);
	const encoded = plain
		? value
		: `${BASE64_PREFIX}${base64Encode(new TextEncoder().encode(value))}${BASE64_SUFFIX}`;
	if (encoded.length > MAX_HEADER_VALUE_CHARS) {
		throw new ModernError("INVALID_HEADER");
	}
	return encoded;
}

/**
 * Decodes one header value. Raw values must be visible ASCII. A value that
 * starts with `=?base64?` and ends with `?=` (lower case, exact) is decoded
 * exactly once and strictly; any other value is returned unchanged.
 */
export function decodeHeaderValue(value: string): string {
	if (typeof value !== "string" || value.length > MAX_HEADER_VALUE_CHARS) {
		throw new ModernError("INVALID_HEADER");
	}
	if (!isPlainAscii(value)) {
		throw new ModernError("INVALID_HEADER");
	}
	if (!isSentinelShaped(value)) {
		return value;
	}
	const bytes = base64DecodeStrict(
		value.slice(BASE64_PREFIX.length, value.length - BASE64_SUFFIX.length),
	);
	try {
		return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
			bytes,
		);
	} catch {
		throw new ModernError("INVALID_BASE64");
	}
}

/* ------------------------------------------------------------------ */
/* Request construction and header/body agreement                      */
/* ------------------------------------------------------------------ */

export type HeaderInput = Readonly<Record<string, string>>;

export interface ModernPost {
	readonly method: "POST";
	readonly headers: Readonly<Record<string, string>>;
	readonly body: string;
	/** The request as sent, with the protocol version added to `_meta`. */
	readonly request: RpcRequest;
}

export interface ModernPostInput {
	readonly request: RpcRequest;
	/** Extra `_meta` members such as client info and capabilities. */
	readonly clientMeta?: { readonly [key: string]: JsonValue } | undefined;
	/** Downstream headers to pass on after `filterForwardedHeaders`. */
	readonly extraHeaders?: HeaderInput | undefined;
	/** `Mcp-Param-*` headers produced by `mirrorToolHeaders`. */
	readonly paramHeaders?: HeaderInput | undefined;
}

export interface ModernHeaderCheck {
	readonly method: string;
	/** Decoded `Mcp-Name`, or null for methods that carry no name or uri. */
	readonly name: string | null;
}

const MAX_HEADERS = 128;

/** Visible ASCII, space or horizontal tab: RFC 9110 field value text. */
function isFieldText(text: string): boolean {
	for (let index = 0; index < text.length; index += 1) {
		const code = text.charCodeAt(index);
		if (code !== 0x09 && (code < 0x20 || code > 0x7e)) {
			return false;
		}
	}
	return true;
}

/**
 * Lower-cased field name to value. Names must be tokens, values plain field
 * text, and two names that differ only in case are ambiguous and rejected.
 */
function indexHeaders(headers: HeaderInput): Map<string, string> {
	if (typeof headers !== "object" || headers === null) {
		throw new ModernError("INVALID_HEADER");
	}
	const entries = Object.entries(headers);
	if (entries.length > MAX_HEADERS) {
		throw new ModernError("INVALID_HEADER");
	}
	const index = new Map<string, string>();
	for (const [name, value] of entries) {
		if (
			!isToken(name, MAX_HEADER_NAME_CHARS) ||
			typeof value !== "string" ||
			value.length > MAX_HEADER_VALUE_CHARS ||
			!isFieldText(value)
		) {
			throw new ModernError("INVALID_HEADER");
		}
		const key = name.toLowerCase();
		if (index.has(key)) {
			throw new ModernError("INVALID_HEADER");
		}
		index.set(key, value);
	}
	return index;
}

function nameField(method: string): "name" | "uri" | null {
	switch (method) {
		case "tools/call":
		case "prompts/get":
			return "name";
		case "resources/read":
			return "uri";
		default:
			return null;
	}
}

/** Body value that `Mcp-Name` must mirror, or null when the method has none. */
function applicableName(request: RpcRequest): string | null {
	const field = nameField(request.method);
	if (field === null) {
		return null;
	}
	const value = Object.hasOwn(request.params, field)
		? request.params[field]
		: undefined;
	if (
		typeof value !== "string" ||
		value.length < 1 ||
		value.length > LIMITS.maxUriChars
	) {
		throw new ModernError("INVALID_REQUEST");
	}
	return value;
}

function bodyVersion(request: RpcRequest): string | undefined {
	const meta = Object.hasOwn(request.params, "_meta")
		? request.params._meta
		: undefined;
	if (!isJsonObject(meta) || !Object.hasOwn(meta, PROTOCOL_VERSION_META_KEY)) {
		return undefined;
	}
	const version = meta[PROTOCOL_VERSION_META_KEY];
	return typeof version === "string" ? version : undefined;
}

function assertRequestShape(request: RpcRequest): void {
	if (
		typeof request !== "object" ||
		request === null ||
		request.jsonrpc !== "2.0" ||
		(typeof request.id !== "string" && typeof request.id !== "number") ||
		typeof request.method !== "string" ||
		request.method.length < 1 ||
		request.method.length > LIMITS.maxId ||
		!isPlainAscii(request.method) ||
		!isJsonObject(request.params)
	) {
		throw new ModernError("INVALID_REQUEST");
	}
}

function assertParamHeaders(headers: HeaderInput): Array<[string, string]> {
	const entries: Array<[string, string]> = [];
	for (const [name, value] of indexHeaderEntries(headers)) {
		if (
			!name.toLowerCase().startsWith(PARAM_HEADER_PREFIX.toLowerCase()) ||
			name.length === PARAM_HEADER_PREFIX.length
		) {
			throw new ModernError("INVALID_HEADER");
		}
		decodeHeaderValue(value);
		entries.push([name, value]);
	}
	return entries;
}

/** Validates `headers` and returns their entries with the original names. */
function indexHeaderEntries(headers: HeaderInput): Array<[string, string]> {
	indexHeaders(headers);
	return Object.entries(headers);
}

/**
 * Builds one modern POST. The caller's request is never mutated: the result
 * carries a copy whose `params._meta` holds the protocol version, and the
 * headers mirror the method and, where applicable, the name or uri.
 */
export function buildModernPost(input: ModernPostInput): ModernPost {
	const { request } = input;
	assertRequestShape(request);
	const existing = Object.hasOwn(request.params, "_meta")
		? request.params._meta
		: undefined;
	if (existing !== undefined && !isJsonObject(existing)) {
		throw new ModernError("INVALID_REQUEST");
	}
	const meta: JsonObject = { ...(existing ?? {}), ...(input.clientMeta ?? {}) };
	const declared = meta[PROTOCOL_VERSION_META_KEY];
	if (declared !== undefined && declared !== MODERN_REVISION) {
		throw new ModernError("HEADER_MISMATCH");
	}
	meta[PROTOCOL_VERSION_META_KEY] = MODERN_REVISION;
	const name = applicableName(request);
	const entries: Array<[string, string]> = [
		["Accept", MODERN_ACCEPT],
		["Content-Type", "application/json"],
		["MCP-Protocol-Version", MODERN_REVISION],
		["Mcp-Method", request.method],
	];
	if (name !== null) {
		entries.push(["Mcp-Name", encodeHeaderValue(name)]);
	}
	if (input.paramHeaders !== undefined) {
		entries.push(...assertParamHeaders(input.paramHeaders));
	}
	if (input.extraHeaders !== undefined) {
		entries.push(...Object.entries(filterForwardedHeaders(input.extraHeaders)));
	}
	const seen = new Set<string>();
	for (const [headerName] of entries) {
		const key = headerName.toLowerCase();
		if (seen.has(key)) {
			throw new ModernError("INVALID_HEADER");
		}
		seen.add(key);
	}
	const sent: RpcRequest = {
		jsonrpc: "2.0",
		id: request.id,
		method: request.method,
		params: { ...request.params, _meta: meta },
	};
	return {
		method: "POST",
		headers: Object.fromEntries(entries),
		body: JSON.stringify(sent),
		request: sent,
	};
}

/**
 * Server-side style check that the headers agree with the body. Names are
 * matched case-insensitively and values exactly. Throws `INVALID_HEADER` for
 * ambiguous or malformed fields, `HEADER_MISMATCH` for disagreement or a
 * missing required header, and `UNSUPPORTED_VERSION` when header and body
 * agree on a version other than the modern revision.
 */
export function validateModernHeaders(
	headers: HeaderInput,
	request: RpcRequest,
): ModernHeaderCheck {
	const index = indexHeaders(headers);
	const headerVersion = index.get("mcp-protocol-version");
	const declared = bodyVersion(request);
	if (
		headerVersion === undefined ||
		declared === undefined ||
		headerVersion !== declared
	) {
		throw new ModernError("HEADER_MISMATCH");
	}
	if (headerVersion !== MODERN_REVISION) {
		throw new ModernError("UNSUPPORTED_VERSION");
	}
	if (index.get("mcp-method") !== request.method) {
		throw new ModernError("HEADER_MISMATCH");
	}
	const expected = applicableName(request);
	const rawName = index.get("mcp-name");
	if (expected === null) {
		if (rawName !== undefined) {
			throw new ModernError("HEADER_MISMATCH");
		}
		return { method: request.method, name: null };
	}
	if (rawName === undefined || decodeHeaderValue(rawName) !== expected) {
		throw new ModernError("HEADER_MISMATCH");
	}
	return { method: request.method, name: expected };
}

/* ------------------------------------------------------------------ */
/* Forwarded headers and the modern endpoint                           */
/* ------------------------------------------------------------------ */

const HOP_BY_HOP: ReadonlySet<string> = new Set([
	"connection",
	"keep-alive",
	"proxy-authenticate",
	"proxy-connection",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
]);

/** Downstream credentials; upstream authentication is attached separately. */
const CREDENTIAL_HEADERS: ReadonlySet<string> = new Set([
	"authorization",
	"proxy-authorization",
	"cookie",
	"set-cookie",
]);

/** Fields the adapter or the HTTP client owns for the upstream request. */
const ADAPTER_OWNED: ReadonlySet<string> = new Set([
	"accept",
	"content-type",
	"content-length",
	"content-encoding",
	"host",
	"origin",
	"last-event-id",
]);

/**
 * Keeps the downstream headers that are safe to pass upstream. Hop-by-hop
 * fields (and anything the `Connection` header names), credentials, fields
 * the adapter owns and every `Mcp-*` field are dropped. The survivors are
 * unknown to policy and must never be trusted for decisions.
 */
export function filterForwardedHeaders(
	headers: HeaderInput,
): Record<string, string> {
	const index = indexHeaders(headers);
	const connection = index.get("connection");
	const named = new Set<string>();
	if (connection !== undefined) {
		for (const token of connection.split(",")) {
			const trimmed = token.trim().toLowerCase();
			if (trimmed.length > 0) {
				named.add(trimmed);
			}
		}
	}
	const kept: Array<[string, string]> = [];
	for (const [name, value] of Object.entries(headers)) {
		const key = name.toLowerCase();
		if (
			HOP_BY_HOP.has(key) ||
			CREDENTIAL_HEADERS.has(key) ||
			ADAPTER_OWNED.has(key) ||
			named.has(key) ||
			key.startsWith("mcp-")
		) {
			continue;
		}
		kept.push([name, value]);
	}
	return Object.fromEntries(kept);
}

export type EndpointDecision =
	| { readonly kind: "accept" }
	| {
			readonly kind: "reject";
			readonly status: 405;
			readonly headers: { readonly Allow: "POST" };
	  };

/**
 * Method gate for an endpoint that the profile selected as modern. Only POST
 * is served: GET, DELETE and anything else get 405 with `Allow: POST`. The
 * 2025-11-25 endpoint keeps its own GET/DELETE behaviour and does not use this.
 */
export function decideModernEndpoint(httpMethod: string): EndpointDecision {
	if (httpMethod === "POST") {
		return { kind: "accept" };
	}
	return { kind: "reject", status: 405, headers: { Allow: "POST" } };
}

/* ------------------------------------------------------------------ */
/* x-mcp-header projection                                             */
/* ------------------------------------------------------------------ */

export type HeaderParamType = "string" | "integer" | "boolean";

export interface HeaderBinding {
	/** Full header name, `Mcp-Param-` plus the annotation value. */
	readonly headerName: string;
	/** Chain of `properties` keys from the schema root to the property. */
	readonly path: readonly string[];
	readonly type: HeaderParamType;
}

export interface RejectedTool {
	/** Position of the rejected entry in the catalog that was projected. */
	readonly index: number;
	readonly code: "INVALID_ANNOTATION" | "INVALID_TOOL";
	/** Fixed text; never contains tool names, schema text or values. */
	readonly reason: string;
}

export interface ProjectedTool {
	readonly name: string;
	readonly [key: string]: JsonValue;
}

export interface ToolProjection {
	/** Tools that passed, in catalog order. */
	readonly tools: ProjectedTool[];
	/** Header bindings per accepted tool name (empty when none annotated). */
	readonly bindings: ReadonlyMap<string, readonly HeaderBinding[]>;
	readonly rejected: RejectedTool[];
}

/** Keywords whose value is a schema or a list of schemas. */
const SCHEMA_KEYWORDS: ReadonlySet<string> = new Set([
	"items",
	"additionalItems",
	"contains",
	"additionalProperties",
	"propertyNames",
	"not",
	"if",
	"then",
	"else",
	"unevaluatedItems",
	"unevaluatedProperties",
	"contentSchema",
	"allOf",
	"anyOf",
	"oneOf",
	"prefixItems",
]);

/** Keywords whose value maps arbitrary names to schemas. */
const SCHEMA_MAP_KEYWORDS: ReadonlySet<string> = new Set([
	"patternProperties",
	"dependentSchemas",
	"dependencies",
	"$defs",
	"definitions",
]);

interface ScanState {
	nodes: number;
	readonly headers: Set<string>;
	readonly bindings: HeaderBinding[];
}

function primitiveType(value: JsonValue | undefined): HeaderParamType | null {
	switch (value) {
		case "string":
		case "integer":
		case "boolean":
			return value;
		default:
			return null;
	}
}

/** Returns a fixed fault text, or null after recording a valid annotation. */
function recordAnnotation(
	schema: JsonObject,
	path: readonly string[] | null,
	state: ScanState,
): string | null {
	if (path === null || path.length === 0) {
		return "annotation is not on a static properties path";
	}
	const annotation = schema["x-mcp-header"];
	if (
		typeof annotation !== "string" ||
		!isToken(annotation, MAX_ANNOTATION_NAME_CHARS)
	) {
		return "annotation name is not a valid header token";
	}
	const type = primitiveType(schema.type);
	if (type === null) {
		return "annotation is not on a string, integer or boolean property";
	}
	const headerName = `${PARAM_HEADER_PREFIX}${annotation}`;
	const key = headerName.toLowerCase();
	if (state.headers.has(key)) {
		return "annotation name repeats within the tool";
	}
	state.headers.add(key);
	state.bindings.push({ headerName, path, type });
	return null;
}

function scanSchema(
	schema: JsonValue | undefined,
	path: readonly string[] | null,
	state: ScanState,
	depth: number,
): string | null {
	if (!isJsonObject(schema)) {
		return null;
	}
	state.nodes += 1;
	if (state.nodes > MAX_SCHEMA_NODES || depth > LIMITS.maxJsonDepth) {
		return "schema exceeds the scan bounds";
	}
	if (Object.hasOwn(schema, "x-mcp-header")) {
		const fault = recordAnnotation(schema, path, state);
		if (fault !== null) {
			return fault;
		}
	}
	for (const [keyword, value] of Object.entries(schema)) {
		const fault = scanKeyword(keyword, value, path, state, depth);
		if (fault !== null) {
			return fault;
		}
	}
	return null;
}

/**
 * Visits only schema-valued locations. `const`, `default`, `enum`, examples
 * and unknown keywords are data. Only the `properties` keyword keeps a path
 * statically reachable; every other schema location passes `null`.
 */
function scanKeyword(
	keyword: string,
	value: JsonValue,
	path: readonly string[] | null,
	state: ScanState,
	depth: number,
): string | null {
	if (keyword === "properties" && isJsonObject(value)) {
		for (const [property, child] of Object.entries(value)) {
			const next = path === null ? null : [...path, property];
			const fault = scanSchema(child, next, state, depth + 1);
			if (fault !== null) {
				return fault;
			}
		}
		return null;
	}
	if (SCHEMA_MAP_KEYWORDS.has(keyword) && isJsonObject(value)) {
		for (const child of Object.values(value)) {
			const fault = scanSchema(child, null, state, depth + 1);
			if (fault !== null) {
				return fault;
			}
		}
		return null;
	}
	if (SCHEMA_KEYWORDS.has(keyword)) {
		const children = Array.isArray(value) ? value : [value];
		for (const child of children) {
			const fault = scanSchema(child, null, state, depth + 1);
			if (fault !== null) {
				return fault;
			}
		}
	}
	return null;
}

function usableToolName(definition: JsonValue): string | null {
	if (!isJsonObject(definition) || !Object.hasOwn(definition, "name")) {
		return null;
	}
	const name = definition.name;
	if (typeof name !== "string" || name.length < 1) {
		return null;
	}
	return name.length > LIMITS.maxId ? null : name;
}

/**
 * Applies the `x-mcp-header` rules to a tool catalog. A tool whose
 * annotations are invalid is rejected on its own; valid siblings stay. Entries
 * that are not tools, or that reuse an accepted name, are rejected too.
 */
export function projectToolCatalog(
	definitions: readonly JsonValue[],
): ToolProjection {
	const tools: ProjectedTool[] = [];
	const bindings = new Map<string, readonly HeaderBinding[]>();
	const rejected: RejectedTool[] = [];
	for (const [index, definition] of definitions.entries()) {
		const name = usableToolName(definition);
		if (name === null || !isJsonObject(definition)) {
			rejected.push({
				index,
				code: "INVALID_TOOL",
				reason: "entry is not a tool definition with a usable name",
			});
			continue;
		}
		if (bindings.has(name)) {
			rejected.push({
				index,
				code: "INVALID_TOOL",
				reason: "tool name repeats an accepted tool",
			});
			continue;
		}
		const state: ScanState = {
			nodes: 0,
			headers: new Set<string>(),
			bindings: [],
		};
		const schema = Object.hasOwn(definition, "inputSchema")
			? definition.inputSchema
			: undefined;
		const fault = scanSchema(schema, [], state, 0);
		if (fault !== null) {
			rejected.push({ index, code: "INVALID_ANNOTATION", reason: fault });
			continue;
		}
		tools.push({ ...definition, name });
		bindings.set(name, state.bindings);
	}
	return { tools, bindings, rejected };
}

function readPath(
	root: JsonValue,
	path: readonly string[],
): JsonValue | undefined {
	let current: JsonValue | undefined = root;
	for (const key of path) {
		if (!isJsonObject(current) || !Object.hasOwn(current, key)) {
			return undefined;
		}
		current = current[key];
	}
	return current;
}

function primitiveText(type: HeaderParamType, value: JsonValue): string {
	if (type === "string" && typeof value === "string") {
		return value;
	}
	if (type === "integer" && typeof value === "number") {
		if (Number.isSafeInteger(value)) {
			return String(value);
		}
	}
	if (type === "boolean" && typeof value === "boolean") {
		return value ? "true" : "false";
	}
	throw new ModernError("INVALID_REQUEST");
}

/**
 * Mirrors annotated argument values into `Mcp-Param-*` headers. Absent and
 * null values are omitted; a value of the wrong type or outside the safe
 * integer range is `INVALID_REQUEST`. Values are encoded for header safety.
 */
export function mirrorToolHeaders(
	bindings: readonly HeaderBinding[],
	args: JsonValue,
): Record<string, string> {
	const mirrored: Array<[string, string]> = [];
	for (const binding of bindings) {
		const value = readPath(args, binding.path);
		if (value === undefined || value === null) {
			continue;
		}
		mirrored.push([
			binding.headerName,
			encodeHeaderValue(primitiveText(binding.type, value)),
		]);
	}
	return Object.fromEntries(mirrored);
}

/* ------------------------------------------------------------------ */
/* Transport, server/discover and the no-downgrade rule                */
/* ------------------------------------------------------------------ */

export interface ModernHttpResponse {
	readonly status: number;
	readonly headers: HeaderInput;
	/** Complete reply body. `server/discover` answers with a single JSON message. */
	readonly body: string;
}

/** Injected HTTP client. The adapter never opens a socket itself. */
export interface ModernTransport {
	send(post: ModernPost): Promise<ModernHttpResponse>;
}

export type DiscoverRefusal =
	| "AUTHENTICATION"
	| "HEADER_MISMATCH"
	| "UNSUPPORTED_VERSION"
	| "MISSING_CAPABILITY";

export type DiscoverCacheScope = "public" | "private";

export type DiscoverOutcome =
	| {
			readonly kind: "modern";
			readonly supportedVersions: readonly string[];
			readonly capabilities: { readonly [key: string]: JsonValue };
			/** Untrusted freshness hint; null when absent or invalid. */
			readonly ttlMs: number | null;
			readonly cacheScope: DiscoverCacheScope | null;
	  }
	| {
			/** A recognised failure. Falling back to legacy is never allowed. */
			readonly kind: "refused";
			readonly reason: DiscoverRefusal;
			readonly status: number;
			readonly rpcCode: number | null;
			readonly supportedVersions: readonly string[];
	  }
	| {
			/** The server does not know `server/discover` and the caller allowed legacy. */
			readonly kind: "legacy_fallback";
			readonly status: number;
	  }
	| { readonly kind: "unavailable"; readonly status: number };

export interface DiscoverInput {
	readonly transport: ModernTransport;
	/** Fresh JSON-RPC id for the probe. */
	readonly requestId: JsonRpcId;
	readonly clientMeta?: { readonly [key: string]: JsonValue } | undefined;
	readonly extraHeaders?: HeaderInput | undefined;
	/**
	 * Permits a legacy attempt after a reply that merely shows the server does
	 * not know `server/discover` (HTTP 404, 405 or `-32601`). Defaults to false.
	 */
	readonly allowLegacyFallback?: boolean | undefined;
}

interface FailureReport {
	readonly code: number | null;
	readonly data: JsonValue | undefined;
}

function assertHttpResponse(response: ModernHttpResponse): void {
	if (
		typeof response !== "object" ||
		response === null ||
		!Number.isSafeInteger(response.status) ||
		response.status < 100 ||
		response.status > 599 ||
		typeof response.body !== "string"
	) {
		throw new ModernError("INVALID_RESPONSE");
	}
}

/**
 * Reads the JSON-RPC error out of a reply body without matching ids, so a
 * server that answers a refused request with `id: null` is still recognised.
 * A body that is not JSON carries no recognisable failure (`null`).
 */
function readFailure(body: string): FailureReport | null {
	let parsed: JsonValue;
	try {
		parsed = parseBounded(body, DEFAULT_MAX_RPC_BYTES);
	} catch (error) {
		if (error instanceof CanonicalError) {
			return null;
		}
		throw error;
	}
	if (!isJsonObject(parsed) || !Object.hasOwn(parsed, "error")) {
		return null;
	}
	const failure = parsed.error;
	if (!isJsonObject(failure)) {
		return { code: null, data: undefined };
	}
	const code = failure.code;
	return {
		code: typeof code === "number" && Number.isSafeInteger(code) ? code : null,
		data: Object.hasOwn(failure, "data") ? failure.data : undefined,
	};
}

function isVersionText(value: JsonValue): value is string {
	return typeof value === "string" && value.length <= 64 && isPlainAscii(value);
}

function versionList(value: JsonValue | undefined): string[] | null {
	if (!Array.isArray(value) || value.length > MAX_VERSIONS) {
		return null;
	}
	const versions: string[] = [];
	for (const entry of value) {
		if (!isVersionText(entry)) {
			return null;
		}
		versions.push(entry);
	}
	return versions;
}

function advertisedVersions(data: JsonValue | undefined): string[] {
	if (!isJsonObject(data) || !Object.hasOwn(data, "supported")) {
		return [];
	}
	return versionList(data.supported) ?? [];
}

function classifyFailure(
	status: number,
	failure: FailureReport | null,
	allowLegacyFallback: boolean,
): DiscoverOutcome {
	const rpcCode = failure === null ? null : failure.code;
	const supportedVersions =
		failure === null ? [] : advertisedVersions(failure.data);
	const refuse = (reason: DiscoverRefusal): DiscoverOutcome => ({
		kind: "refused",
		reason,
		status,
		rpcCode,
		supportedVersions,
	});
	if (status === 401 || status === 403) {
		return refuse("AUTHENTICATION");
	}
	if (rpcCode === RPC_ERROR_CODES.HEADER_MISMATCH) {
		return refuse("HEADER_MISMATCH");
	}
	if (rpcCode === UNSUPPORTED_PROTOCOL_VERSION_CODE) {
		return refuse("UNSUPPORTED_VERSION");
	}
	if (rpcCode === MISSING_CLIENT_CAPABILITY_CODE) {
		return refuse("MISSING_CAPABILITY");
	}
	const unknownMethod =
		status === 404 ||
		status === 405 ||
		rpcCode === RPC_ERROR_CODES.METHOD_NOT_FOUND;
	if (unknownMethod && allowLegacyFallback) {
		return { kind: "legacy_fallback", status };
	}
	return { kind: "unavailable", status };
}

function parseReply(body: string, id: JsonRpcId): RpcResponse {
	try {
		const parsed = parseRpcMessage(body, {
			direction: "server_to_client",
			activeIds: new Set<JsonRpcId>([id]),
			maxBytes: DEFAULT_MAX_RPC_BYTES,
		});
		if (parsed.kind === "response") {
			return parsed.message;
		}
	} catch (error) {
		if (!(error instanceof WireError)) {
			throw error;
		}
	}
	throw new ModernError("INVALID_RESPONSE");
}

function readDiscoverResult(
	result: JsonValue,
	status: number,
): DiscoverOutcome {
	if (!isJsonObject(result) || result.resultType !== "complete") {
		throw new ModernError("INVALID_RESPONSE");
	}
	const versions = versionList(result.supportedVersions);
	const capabilities = result.capabilities;
	if (versions === null || versions.length < 1 || !isJsonObject(capabilities)) {
		throw new ModernError("INVALID_RESPONSE");
	}
	if (!versions.includes(MODERN_REVISION)) {
		return {
			kind: "refused",
			reason: "UNSUPPORTED_VERSION",
			status,
			rpcCode: null,
			supportedVersions: versions,
		};
	}
	const ttl = result.ttlMs;
	const scope = result.cacheScope;
	return {
		kind: "modern",
		supportedVersions: versions,
		capabilities,
		ttlMs:
			typeof ttl === "number" && Number.isSafeInteger(ttl) && ttl >= 0
				? ttl
				: null,
		cacheScope: scope === "public" || scope === "private" ? scope : null,
	};
}

/**
 * Probes a server with `server/discover`. No `initialize` is ever sent. A
 * header mismatch, an authentication failure, an unsupported version or a
 * missing capability is a `refused` outcome and never a reason to try the
 * legacy era. Only a reply showing the server does not know `server/discover`
 * may become `legacy_fallback`, and only when the caller permits it.
 */
export async function discoverServer(
	input: DiscoverInput,
): Promise<DiscoverOutcome> {
	const post = buildModernPost({
		request: {
			jsonrpc: "2.0",
			id: input.requestId,
			method: "server/discover",
			params: {},
		},
		clientMeta: input.clientMeta,
		extraHeaders: input.extraHeaders,
	});
	const response = await input.transport.send(post);
	assertHttpResponse(response);
	const allowLegacy = input.allowLegacyFallback === true;
	const failure = readFailure(response.body);
	if (failure !== null || response.status < 200 || response.status > 299) {
		return classifyFailure(response.status, failure, allowLegacy);
	}
	const reply = parseReply(response.body, input.requestId);
	if ("error" in reply) {
		return classifyFailure(
			response.status,
			{ code: reply.error.code, data: reply.error.data },
			allowLegacy,
		);
	}
	return readDiscoverResult(reply.result, response.status);
}

/* ------------------------------------------------------------------ */
/* subscriptions/listen                                                */
/* ------------------------------------------------------------------ */

export type SubscriptionFilter = {
	toolsListChanged?: boolean;
	promptsListChanged?: boolean;
	resourcesListChanged?: boolean;
	resourceSubscriptions?: string[];
};

export type CatalogScope = "tools" | "prompts" | "resources" | "resource";

/** A catalog (or one resource) that a subscription says is now stale. */
export interface CatalogInvalidation {
	readonly serverId: string;
	readonly subscriptionId: JsonRpcId;
	readonly scope: CatalogScope;
	/** Resource uri for `resource`; null for list-level scopes. */
	readonly uri: string | null;
	readonly observedAtUtc: string;
}

export interface ModernSubscriptionOptions {
	readonly serverId: string;
	/** Id of the `subscriptions/listen` request; it is the subscription id. */
	readonly listenId: JsonRpcId;
	readonly clock: Clock;
	readonly notifications: SubscriptionFilter;
	/** Lifetime in milliseconds. Defaults to, and never exceeds, 30 minutes. */
	readonly maxMs?: number | undefined;
}

interface ActiveFilter {
	readonly tools: boolean;
	readonly prompts: boolean;
	readonly resources: boolean;
	readonly uris: ReadonlySet<string>;
}

type SubscriptionState = "awaiting_ack" | "open" | "closed";

function validRpcId(value: JsonValue | undefined): value is JsonRpcId {
	if (typeof value === "string") {
		return value.length >= 1 && value.length <= LIMITS.maxId;
	}
	return typeof value === "number" && Number.isSafeInteger(value);
}

function buildFilter(
	flags: ReadonlyArray<JsonValue | undefined>,
	uris: JsonValue | undefined,
	failure: ModernErrorCode,
): ActiveFilter {
	for (const flag of flags) {
		if (flag !== undefined && typeof flag !== "boolean") {
			throw new ModernError(failure);
		}
	}
	const wanted = new Set<string>();
	if (uris !== undefined) {
		if (!Array.isArray(uris) || uris.length > MAX_RESOURCE_SUBSCRIPTIONS) {
			throw new ModernError(failure);
		}
		for (const uri of uris) {
			if (
				typeof uri !== "string" ||
				uri.length < 1 ||
				uri.length > LIMITS.maxUriChars
			) {
				throw new ModernError(failure);
			}
			wanted.add(uri);
		}
	}
	return {
		tools: flags[0] === true,
		prompts: flags[1] === true,
		resources: flags[2] === true,
		uris: wanted,
	};
}

function filterOfOptions(filter: SubscriptionFilter): ActiveFilter {
	if (typeof filter !== "object" || filter === null) {
		throw new ModernError("INVALID_OPTIONS");
	}
	return buildFilter(
		[
			filter.toolsListChanged,
			filter.promptsListChanged,
			filter.resourcesListChanged,
		],
		filter.resourceSubscriptions,
		"INVALID_OPTIONS",
	);
}

function filterOfAcknowledgment(value: JsonValue | undefined): ActiveFilter {
	if (value === undefined) {
		return buildFilter([], undefined, "SUBSCRIPTION_VIOLATION");
	}
	if (!isJsonObject(value)) {
		throw new ModernError("SUBSCRIPTION_VIOLATION");
	}
	return buildFilter(
		[
			value.toolsListChanged,
			value.promptsListChanged,
			value.resourcesListChanged,
		],
		value.resourceSubscriptions,
		"SUBSCRIPTION_VIOLATION",
	);
}

function isSubset(honored: ActiveFilter, requested: ActiveFilter): boolean {
	if (
		(honored.tools && !requested.tools) ||
		(honored.prompts && !requested.prompts) ||
		(honored.resources && !requested.resources)
	) {
		return false;
	}
	for (const uri of honored.uris) {
		if (!requested.uris.has(uri)) {
			return false;
		}
	}
	return true;
}

function filterParams(filter: SubscriptionFilter): JsonObject {
	const params: JsonObject = {};
	if (filter.toolsListChanged !== undefined) {
		params.toolsListChanged = filter.toolsListChanged;
	}
	if (filter.promptsListChanged !== undefined) {
		params.promptsListChanged = filter.promptsListChanged;
	}
	if (filter.resourcesListChanged !== undefined) {
		params.resourcesListChanged = filter.resourcesListChanged;
	}
	if (filter.resourceSubscriptions !== undefined) {
		params.resourceSubscriptions = [...filter.resourceSubscriptions];
	}
	return params;
}

/**
 * One `subscriptions/listen` stream from one server. It turns the stream's
 * change notifications into catalog invalidations and nothing else.
 *
 * - A message must come from the bound server and carry the subscription id
 *   of this stream; anything else throws `SUBSCRIPTION_MISMATCH` and leaves
 *   the stream alone, because it is not this stream's message.
 * - The first message must be the acknowledgment. A notification before it, a
 *   type the client did not ask for (or the server did not acknowledge), a
 *   resource uri that was not subscribed or an unknown method is a
 *   `SUBSCRIPTION_VIOLATION` and cancels the stream.
 * - A reply to the listen request ends the stream gracefully.
 * - The stream is cancelled when `close` is called or 30 minutes pass.
 */
export class ModernSubscription {
	readonly serverId: string;
	readonly subscriptionId: JsonRpcId;
	/** Aborts when the stream closes, so the transport can drop the connection. */
	readonly signal: AbortSignal;
	private readonly clock: Clock;
	private readonly requested: SubscriptionFilter;
	private readonly requestedFilter: ActiveFilter;
	private readonly deadlineMs: number;
	private readonly controller = new AbortController();
	private active: ActiveFilter;
	private state: SubscriptionState = "awaiting_ack";

	constructor(options: ModernSubscriptionOptions) {
		if (
			typeof options.serverId !== "string" ||
			options.serverId.length < 1 ||
			options.serverId.length > LIMITS.maxId ||
			!validRpcId(options.listenId) ||
			typeof options.clock !== "object" ||
			options.clock === null ||
			typeof options.clock.nowUtc !== "function" ||
			typeof options.clock.monotonicMs !== "function"
		) {
			throw new ModernError("INVALID_OPTIONS");
		}
		const maxMs = options.maxMs ?? SUBSCRIPTION_MAX_MS;
		if (
			!Number.isSafeInteger(maxMs) ||
			maxMs < 1 ||
			maxMs > SUBSCRIPTION_MAX_MS
		) {
			throw new ModernError("INVALID_OPTIONS");
		}
		this.requestedFilter = filterOfOptions(options.notifications);
		this.requested = options.notifications;
		this.active = this.requestedFilter;
		this.serverId = options.serverId;
		this.subscriptionId = options.listenId;
		this.clock = options.clock;
		this.deadlineMs = options.clock.monotonicMs() + maxMs;
		this.signal = this.controller.signal;
	}

	/** The `subscriptions/listen` POST that opens this stream. */
	buildListenPost(
		extra: {
			readonly clientMeta?: { readonly [key: string]: JsonValue } | undefined;
			readonly extraHeaders?: HeaderInput | undefined;
		} = {},
	): ModernPost {
		return buildModernPost({
			request: {
				jsonrpc: "2.0",
				id: this.subscriptionId,
				method: "subscriptions/listen",
				params: { notifications: filterParams(this.requested) },
			},
			clientMeta: extra.clientMeta,
			extraHeaders: extra.extraHeaders,
		});
	}

	/** True while the stream can still deliver; closes it if its lifetime is up. */
	isOpen(): boolean {
		this.expireIfDue();
		return this.state !== "closed";
	}

	/** Cancels the stream. Safe to call more than once. */
	close(): void {
		this.state = "closed";
		this.controller.abort();
	}

	/**
	 * Handles one message from the stream. Returns the invalidation a change
	 * notification asks for, or null for the acknowledgment and a graceful end.
	 */
	ingest(
		message: RpcNotification | RpcResponse,
		sourceServerId: string,
	): CatalogInvalidation | null {
		if (sourceServerId !== this.serverId) {
			throw new ModernError("SUBSCRIPTION_MISMATCH");
		}
		this.expireIfDue();
		if (this.state === "closed") {
			throw new ModernError("SUBSCRIPTION_CLOSED");
		}
		if ("id" in message) {
			return this.ingestReply(message);
		}
		return this.ingestNotification(message);
	}

	private expireIfDue(): void {
		if (
			this.state !== "closed" &&
			this.clock.monotonicMs() >= this.deadlineMs
		) {
			this.close();
		}
	}

	private violation(): ModernError {
		this.close();
		return new ModernError("SUBSCRIPTION_VIOLATION");
	}

	private ingestReply(reply: RpcResponse): null {
		if (reply.id !== this.subscriptionId) {
			throw new ModernError("SUBSCRIPTION_MISMATCH");
		}
		this.close();
		return null;
	}

	private ingestNotification(
		notification: RpcNotification,
	): CatalogInvalidation | null {
		const meta = Object.hasOwn(notification.params, "_meta")
			? notification.params._meta
			: undefined;
		const claimed =
			isJsonObject(meta) && Object.hasOwn(meta, SUBSCRIPTION_ID_META_KEY)
				? meta[SUBSCRIPTION_ID_META_KEY]
				: undefined;
		if (claimed !== this.subscriptionId) {
			throw new ModernError("SUBSCRIPTION_MISMATCH");
		}
		if (notification.method === "notifications/subscriptions/acknowledged") {
			return this.acknowledge(notification);
		}
		if (this.state !== "open") {
			throw this.violation();
		}
		switch (notification.method) {
			case "notifications/tools/list_changed":
				return this.invalidate(this.active.tools, "tools", null);
			case "notifications/prompts/list_changed":
				return this.invalidate(this.active.prompts, "prompts", null);
			case "notifications/resources/list_changed":
				return this.invalidate(this.active.resources, "resources", null);
			case "notifications/resources/updated": {
				const uri = notification.params.uri;
				if (typeof uri !== "string" || !this.active.uris.has(uri)) {
					throw this.violation();
				}
				return this.invalidate(true, "resource", uri);
			}
			default:
				throw this.violation();
		}
	}

	private acknowledge(notification: RpcNotification): null {
		if (this.state !== "awaiting_ack") {
			throw this.violation();
		}
		let honored: ActiveFilter;
		try {
			honored = filterOfAcknowledgment(
				Object.hasOwn(notification.params, "notifications")
					? notification.params.notifications
					: undefined,
			);
		} catch (error) {
			if (error instanceof ModernError) {
				throw this.violation();
			}
			throw error;
		}
		if (!isSubset(honored, this.requestedFilter)) {
			throw this.violation();
		}
		this.active = honored;
		this.state = "open";
		return null;
	}

	private invalidate(
		allowed: boolean,
		scope: CatalogScope,
		uri: string | null,
	): CatalogInvalidation {
		if (!allowed) {
			throw this.violation();
		}
		return {
			serverId: this.serverId,
			subscriptionId: this.subscriptionId,
			scope,
			uri,
			observedAtUtc: this.clock.nowUtc(),
		};
	}
}
