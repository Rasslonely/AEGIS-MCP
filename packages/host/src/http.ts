/**
 * Loopback authenticated HTTP entrypoint (SYSTEM_ARCHITECTURE §3.3, Phase
 * 10-02). One `POST /mcp` endpoint that turns a single JSON-RPC request into
 * one `HostGateway.dispatch` call.
 *
 * Trust boundaries, in the order a request meets them:
 *
 * 1. The listener binds `127.0.0.1` and nothing else; any other host is
 *    refused before a socket opens.
 * 2. Ambiguous (repeated) security headers are refused, then the exact `Host`
 *    allowlist (`127.0.0.1:<port>`, `localhost:<port>`) is applied.
 * 3. A bearer token is mandatory on every request, with or without an
 *    `Origin`. The comparison is constant time over SHA-256 digests.
 * 4. A present `Origin` must match the reviewed allowlist exactly. It never
 *    replaces the bearer, and no CORS header is ever produced.
 * 5. Path, method (405 with the exact `Allow`), a per-principal token bucket,
 *    media type and body size follow. Bodies are bounded while they stream, so
 *    a chunked body without `Content-Length` is cut off at the cap too.
 * 6. The body is parsed with the bounded, duplicate-key-safe wire parser. The
 *    protocol era comes from the reviewed `LegacyProfile`; a request header can
 *    confirm that era but never select a different one.
 * 7. Principal, context and server come from the host binding and profile,
 *    never from the request. The only way forward is `gateway.dispatch`.
 *
 * Every refusal carries a fixed message. Nothing from the request, the token,
 * the upstream or an exception is echoed back.
 */
import { createHash, timingSafeEqual } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import {
	createServer,
	type IncomingMessage,
	type Server,
	type ServerResponse,
	STATUS_CODES,
} from "node:http";
import type { AddressInfo, Socket } from "node:net";
import { isAbsolute } from "node:path";
import { LIMITS } from "../../core/src/artifacts.js";
import type {
	Clock,
	JsonRpcId,
	JsonValue,
	RpcRequest,
	RuntimeConfig,
} from "../../core/src/contracts.js";
import {
	LEGACY_REVISION,
	LegacyError,
	type LegacyProfile,
	LegacySessionRegistry,
	PROTOCOL_VERSION_HEADER,
	SESSION_HEADER,
	validateLegacyProfile,
} from "../../core/src/legacy.js";
import {
	decideModernEndpoint,
	ModernError,
	PROTOCOL_VERSION_META_KEY,
	UNSUPPORTED_PROTOCOL_VERSION_CODE,
	validateModernHeaders,
} from "../../core/src/modern.js";
import {
	DEFAULT_MAX_RPC_BYTES,
	parseRpcMessage,
	RPC_ERROR_CODES,
	WireError,
} from "../../core/src/wire.js";
import type { CatalogDigestSource } from "./approvals.js";
import {
	type GatewayBinding,
	GatewayError,
	type HostGateway,
} from "./gateway.js";
import { createOsPermissionProvider, type PermissionProvider } from "./keys.js";

/* ------------------------------------------------------------------ */
/* Limits and constants                                                */
/* ------------------------------------------------------------------ */

/** Hard ceiling for one request body, whatever `maxMessageBytes` says: 1 MiB. */
export const HTTP_MAX_BODY_BYTES = DEFAULT_MAX_RPC_BYTES;
/** Largest accepted request header block: 16 KiB. */
export const HTTP_MAX_HEADER_BYTES = 16_384;
/** Requests a principal may make back to back before it is rate limited. */
export const HTTP_RATE_BURST = 8;
/** Sustained rate per principal: 60 requests a minute. */
export const HTTP_RATE_REFILL_PER_SECOND = 1;
/** Most origins a reviewed allowlist may hold. */
export const HTTP_MAX_ALLOWED_ORIGINS = 64;

const LOOPBACK_HOST = "127.0.0.1";
const ENDPOINT_PATH = "/mcp";
const MAX_PORT = 65_535;
const MAX_ORIGIN_CHARS = 256;
const MAX_TOKEN_FILE_BYTES = 1_024;
/** 256 bits of base64url (43 characters) is the shortest accepted secret. */
const MIN_TOKEN_CHARS = 43;
const MIN_TOKEN_DISTINCT_CHARS = 10;
const TOKEN_PATTERN = /^[A-Za-z0-9_-]+$/;
const BEARER_PATTERN = /^bearer ([\x21-\x7e]+)$/i;
const JSON_CONTENT_TYPE = /^application\/json(?:\s*;\s*charset=utf-8)?$/i;
const MILLI = 1_000;
const HEADERS_TIMEOUT_MS = 10_000;
const REQUEST_TIMEOUT_MS = 30_000;
const KEEP_ALIVE_TIMEOUT_MS = 5_000;
const LEGACY_ALLOW = "POST, DELETE";
const SUPPORTED_METHODS: readonly string[] = [
	"tools/call",
	"resources/read",
	"prompts/get",
];
/** Headers whose repetition makes the request ambiguous. */
const SINGLETON_HEADERS: ReadonlySet<string> = new Set([
	"authorization",
	"host",
	"origin",
	"content-type",
	"content-length",
	"content-encoding",
	"transfer-encoding",
	"mcp-protocol-version",
	"mcp-method",
	"mcp-name",
	"mcp-session-id",
]);

/* ------------------------------------------------------------------ */
/* Errors                                                              */
/* ------------------------------------------------------------------ */

const ERROR_MESSAGES = {
	INVALID_BIND: "listener must bind to 127.0.0.1 and nothing else",
	INVALID_CONFIG: "HTTP configuration is invalid",
	TOKEN_UNAVAILABLE: "bearer token file is missing or not owner-only",
	TOKEN_WEAK: "bearer token is not a random secret of at least 256 bits",
	LISTEN_FAILED: "listener could not start",
} as const;

export type HttpErrorCode = keyof typeof ERROR_MESSAGES;

/** Startup failure. Messages are fixed and never carry paths or secrets. */
export class HttpError extends Error {
	readonly code: HttpErrorCode;

	constructor(code: HttpErrorCode) {
		super(`${code}: ${ERROR_MESSAGES[code]}`);
		this.name = "HttpError";
		this.code = code;
	}
}

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

export interface HttpDiscoveryHandlers {
	readonly initialize?: (params: JsonValue) => Promise<JsonValue> | JsonValue;
	readonly ping?: () => Promise<JsonValue> | JsonValue;
	readonly toolsList?: () => Promise<JsonValue> | JsonValue;
	readonly serverDiscover?: () => Promise<JsonValue> | JsonValue;
}

export interface HttpServerOptions {
	readonly config: RuntimeConfig;
	/** The only route a request may take into the host. */
	readonly gateway: Pick<HostGateway, "dispatch">;
	/** Host-owned identity. Nothing in a request can replace it. */
	readonly binding: GatewayBinding;
	/** Reviewed profile of the pinned server. It alone decides the era. */
	readonly profile: LegacyProfile;
	readonly catalog: CatalogDigestSource;
	readonly clock: Clock;
	/** Live legacy sessions; a private empty registry when omitted. */
	readonly sessions?: LegacySessionRegistry | undefined;
	/** Owner-only check for the token file; the OS provider when omitted. */
	readonly permissions?: PermissionProvider | undefined;
	/** Optional MCP discovery/handshake handlers for `serve` mode. */
	readonly discovery?: HttpDiscoveryHandlers | undefined;
	/** Optional alias resolver mapping exposed tool names to `(serverId, name)`. */
	readonly resolveTarget?:
		| ((
				method: "tools/call" | "resources/read" | "prompts/get",
				name: string,
		  ) => { readonly serverId: string; readonly name: string } | null)
		| undefined;
	/** Optional JSON Schema validator for `tools/call` arguments. */
	readonly validateInput?:
		| ((
				serverId: string,
				toolName: string,
				args: JsonValue,
		  ) => Promise<{
				readonly decision: "ALLOW" | "DENY";
				readonly reason?: string;
		  }>)
		| undefined;
	/** Optional pending approval token resolver for the "approve then retry" loop. */
	readonly resolveApprovalToken?:
		| ((target: {
				readonly contextId: string;
				readonly serverId: string;
				readonly method: "tools/call" | "resources/read" | "prompts/get";
				readonly name: string;
				readonly arguments: JsonValue;
				readonly catalogDigest: string;
		  }) => Promise<{
				readonly token: string;
				readonly consume: () => void;
		  } | null>)
		| undefined;
	/** Optional callback invoked when the HTTP endpoint denies before dispatch. */
	readonly onDenied?:
		| ((details: {
				readonly serverId: string;
				readonly method: "tools/call" | "resources/read" | "prompts/get";
				readonly name: string;
				readonly arguments: JsonValue;
				readonly reason: string;
		  }) => Promise<void>)
		| undefined;
	/** Optional callback invoked when dispatch requires operator approval. */
	readonly onApprovalRequired?:
		| ((details: {
				readonly requestId: JsonRpcId;
				readonly contextId: string;
				readonly serverId: string;
				readonly method: "tools/call" | "resources/read" | "prompts/get";
				readonly name: string;
				readonly arguments: JsonValue;
				readonly catalogDigest: string;
		  }) => Promise<void>)
		| undefined;
}

export interface RunningHttpServer {
	readonly host: "127.0.0.1";
	/** The port actually bound, also when the config asked for port 0. */
	readonly port: number;
	/** Stops accepting, drops open connections and resolves. Idempotent. */
	close(): Promise<void>;
}

/* ------------------------------------------------------------------ */
/* Bearer verification                                                 */
/* ------------------------------------------------------------------ */

function digest(text: string): Buffer {
	return createHash("sha256").update(text, "utf8").digest();
}

/** Constant-time check of a `Bearer` header against a stored token digest. */
function bearerMatches(header: string | undefined, expected: Buffer): boolean {
	if (typeof header !== "string") {
		return false;
	}
	const presented = BEARER_PATTERN.exec(header)?.[1];
	if (presented === undefined) {
		return false;
	}
	return timingSafeEqual(digest(presented), expected);
}

/**
 * True only for `Bearer <token>` with a case-insensitive scheme, exactly one
 * space and a credential equal to `token`. The comparison runs over fixed
 * length SHA-256 digests with `timingSafeEqual`, so neither the length nor a
 * shared prefix of the credential shows up in the timing.
 */
export function verifyBearer(
	header: string | undefined,
	token: string,
): boolean {
	return bearerMatches(header, digest(token));
}

/* ------------------------------------------------------------------ */
/* Configuration and token file                                        */
/* ------------------------------------------------------------------ */

function isBoundedId(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length >= 1 &&
		value.length <= LIMITS.maxId
	);
}

/** `scheme://host[:port]` in canonical lower-case form, http or https only. */
function isCanonicalOrigin(value: unknown): value is string {
	if (
		typeof value !== "string" ||
		value.length === 0 ||
		value.length > MAX_ORIGIN_CHARS ||
		!URL.canParse(value)
	) {
		return false;
	}
	const url = new URL(value);
	return (
		(url.protocol === "http:" || url.protocol === "https:") &&
		url.origin === value
	);
}

interface ValidatedSettings {
	readonly port: number;
	readonly maxBodyBytes: number;
	readonly origins: ReadonlySet<string>;
	readonly tokenFile: string;
	readonly profile: LegacyProfile;
}

function validateSettings(options: HttpServerOptions): ValidatedSettings {
	const { config } = options;
	if (typeof config !== "object" || config === null) {
		throw new HttpError("INVALID_CONFIG");
	}
	if (config.host !== LOOPBACK_HOST) {
		throw new HttpError("INVALID_BIND");
	}
	if (
		!Number.isInteger(config.port) ||
		config.port < 0 ||
		config.port > MAX_PORT ||
		!Number.isSafeInteger(config.maxMessageBytes) ||
		config.maxMessageBytes < 1 ||
		!Array.isArray(config.allowedOrigins) ||
		config.allowedOrigins.length > HTTP_MAX_ALLOWED_ORIGINS ||
		!config.allowedOrigins.every(isCanonicalOrigin) ||
		new Set(config.allowedOrigins).size !== config.allowedOrigins.length ||
		typeof config.httpTokenFile !== "string" ||
		!isAbsolute(config.httpTokenFile) ||
		typeof options.gateway?.dispatch !== "function" ||
		typeof options.catalog?.currentDigest !== "function" ||
		typeof options.clock?.monotonicMs !== "function" ||
		!isBoundedId(options.binding?.contextId) ||
		!isBoundedId(options.binding?.principalId)
	) {
		throw new HttpError("INVALID_CONFIG");
	}
	let profile: LegacyProfile;
	try {
		profile = validateLegacyProfile(options.profile);
	} catch (error) {
		if (error instanceof LegacyError) {
			throw new HttpError("INVALID_CONFIG");
		}
		throw error;
	}
	return {
		port: config.port,
		maxBodyBytes: Math.min(config.maxMessageBytes, HTTP_MAX_BODY_BYTES),
		origins: new Set(config.allowedOrigins),
		tokenFile: config.httpTokenFile,
		profile,
	};
}

/** Reads and vets the secret. Failures never include the path or the text. */
function loadToken(path: string, permissions: PermissionProvider): string {
	let text: string;
	try {
		const stat = lstatSync(path);
		if (!stat.isFile() || stat.size > MAX_TOKEN_FILE_BYTES) {
			throw new HttpError("TOKEN_UNAVAILABLE");
		}
		permissions.verifyOwnerOnly(path, "file");
		text = readFileSync(path, "utf8");
	} catch (error) {
		if (error instanceof HttpError) {
			throw error;
		}
		throw new HttpError("TOKEN_UNAVAILABLE");
	}
	const token = text.replace(/\r?\n$/, "");
	if (
		token.length < MIN_TOKEN_CHARS ||
		!TOKEN_PATTERN.test(token) ||
		new Set(token).size < MIN_TOKEN_DISTINCT_CHARS
	) {
		throw new HttpError("TOKEN_WEAK");
	}
	return token;
}

/* ------------------------------------------------------------------ */
/* Rate limit                                                          */
/* ------------------------------------------------------------------ */

/** Token bucket in thousandths of a token, driven by the injected clock. */
class RateBucket {
	#milliTokens = HTTP_RATE_BURST * MILLI;
	#lastMs: number;

	constructor(nowMs: number) {
		this.#lastMs = nowMs;
	}

	/** Returns 0 when the request may proceed, else whole seconds to wait. */
	take(nowMs: number): number {
		const elapsed = Math.max(0, nowMs - this.#lastMs);
		this.#lastMs = nowMs;
		this.#milliTokens = Math.min(
			HTTP_RATE_BURST * MILLI,
			this.#milliTokens + elapsed * HTTP_RATE_REFILL_PER_SECOND,
		);
		if (this.#milliTokens >= MILLI) {
			this.#milliTokens -= MILLI;
			return 0;
		}
		const missing = MILLI - this.#milliTokens;
		return Math.max(
			1,
			Math.ceil(missing / (MILLI * HTTP_RATE_REFILL_PER_SECOND)),
		);
	}
}

/* ------------------------------------------------------------------ */
/* Replies                                                             */
/* ------------------------------------------------------------------ */

interface Refusal {
	readonly status: number;
	readonly rpc: number;
	readonly message: string;
	readonly headers?: Readonly<Record<string, string>>;
}

const INVALID_REQUEST = RPC_ERROR_CODES.INVALID_REQUEST;

const REFUSALS = {
	ambiguous: {
		status: 400,
		rpc: INVALID_REQUEST,
		message: "request headers are ambiguous",
	},
	host: { status: 403, rpc: INVALID_REQUEST, message: "host is not allowed" },
	auth: {
		status: 401,
		rpc: INVALID_REQUEST,
		message: "authentication required",
		headers: { "WWW-Authenticate": "Bearer" },
	},
	origin: {
		status: 403,
		rpc: INVALID_REQUEST,
		message: "origin is not allowed",
	},
	path: { status: 404, rpc: INVALID_REQUEST, message: "not found" },
	session: {
		status: 404,
		rpc: INVALID_REQUEST,
		message: "session was not found",
	},
	sessionMissing: {
		status: 400,
		rpc: INVALID_REQUEST,
		message: "session id is required",
	},
	mediaType: {
		status: 415,
		rpc: INVALID_REQUEST,
		message: "body must be uncompressed application/json",
	},
	tooLarge: {
		status: 413,
		rpc: INVALID_REQUEST,
		message: "message exceeds the byte cap",
	},
	internal: {
		status: 500,
		rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
		message: "internal error",
	},
} as const satisfies Record<string, Refusal>;

function methodNotAllowed(allow: string): Refusal {
	return {
		status: 405,
		rpc: INVALID_REQUEST,
		message: "method not allowed",
		headers: { Allow: allow },
	};
}

function rateLimited(retryAfterSeconds: number): Refusal {
	return {
		status: 429,
		rpc: INVALID_REQUEST,
		message: "rate limit exceeded",
		headers: { "Retry-After": String(retryAfterSeconds) },
	};
}

function errorPayload(
	id: JsonRpcId | null,
	code: number,
	message: string,
): string {
	return JSON.stringify({ jsonrpc: "2.0", id, error: { code, message } });
}

function writeReply(
	res: ServerResponse,
	status: number,
	payload: string | null,
	extra: Readonly<Record<string, string>> = {},
): void {
	if (res.headersSent || res.destroyed) {
		return;
	}
	const headers: Record<string, string> = {
		"Cache-Control": "no-store",
		"X-Content-Type-Options": "nosniff",
		...extra,
	};
	if (status >= 400) {
		headers.Connection = "close";
	}
	if (payload === null) {
		res.writeHead(status, headers);
		res.end();
		return;
	}
	headers["Content-Type"] = "application/json; charset=utf-8";
	headers["Content-Length"] = String(Buffer.byteLength(payload));
	res.writeHead(status, headers);
	res.end(payload);
}

function refuse(
	res: ServerResponse,
	refusal: Refusal,
	id: JsonRpcId | null = null,
): void {
	writeReply(
		res,
		refusal.status,
		errorPayload(id, refusal.rpc, refusal.message),
		refusal.headers,
	);
}

/** JSON-RPC level failure: HTTP 200 with a fixed error object. */
function rpcFailure(
	res: ServerResponse,
	id: JsonRpcId | null,
	code: number,
	message: string,
): void {
	writeReply(res, 200, errorPayload(id, code, message));
}

/** Era or header disagreement: HTTP 400 with the request id. */
function badRequest(
	res: ServerResponse,
	id: JsonRpcId | null,
	code: number,
	message: string,
): void {
	writeReply(res, 400, errorPayload(id, code, message));
}

interface Failure {
	readonly rpc: number;
	readonly message: string;
}

const DENIED: Failure = {
	rpc: RPC_ERROR_CODES.POLICY_DENIED,
	message: "request denied by policy",
};

/** Maps a gateway failure to a fixed reply. The exception text is dropped. */
function describeGatewayFailure(error: unknown): Failure {
	if (!(error instanceof GatewayError)) {
		return { rpc: RPC_ERROR_CODES.INTERNAL_ERROR, message: "internal error" };
	}
	switch (error.code) {
		case "POLICY_DENIED":
		case "CATALOG_MISMATCH":
		case "CONTEXT_FORBIDDEN":
			return DENIED;
		case "APPROVAL_REQUIRED":
			return {
				rpc: RPC_ERROR_CODES.POLICY_DENIED,
				message: "approval required",
			};
		case "APPROVAL_FAILED":
			return {
				rpc: RPC_ERROR_CODES.POLICY_DENIED,
				message: "approval was not accepted",
			};
		case "INVALID_INVOCATION":
			return {
				rpc: RPC_ERROR_CODES.INVALID_PARAMS,
				message: "invocation parameters are invalid",
			};
		case "OUTCOME_FAILED":
			return {
				rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
				message: "upstream call was not sent",
			};
		case "OUTCOME_UNKNOWN":
			return {
				rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
				message: "upstream outcome is unknown",
			};
		default:
			return {
				rpc: RPC_ERROR_CODES.INTERNAL_ERROR,
				message: "request could not be completed",
			};
	}
}

/* ------------------------------------------------------------------ */
/* Request helpers                                                     */
/* ------------------------------------------------------------------ */

function hasAmbiguousHeaders(req: IncomingMessage): boolean {
	const seen = new Set<string>();
	for (let index = 0; index < req.rawHeaders.length; index += 2) {
		const name = (req.rawHeaders[index] ?? "").toLowerCase();
		if (!SINGLETON_HEADERS.has(name)) {
			continue;
		}
		if (seen.has(name)) {
			return true;
		}
		seen.add(name);
	}
	return false;
}

function headerText(req: IncomingMessage, name: string): string | undefined {
	const value = req.headers[name];
	return typeof value === "string" ? value : undefined;
}

type BodyResult =
	| { readonly kind: "body"; readonly bytes: Buffer }
	| { readonly kind: "too_large" }
	| { readonly kind: "aborted" };

/** Collects the body, stopping as soon as it passes `cap` bytes. */
function readBounded(req: IncomingMessage, cap: number): Promise<BodyResult> {
	return new Promise<BodyResult>((resolve) => {
		const chunks: Buffer[] = [];
		let total = 0;
		let settled = false;
		const finish = (result: BodyResult): void => {
			if (settled) {
				return;
			}
			settled = true;
			req.off("data", onData);
			req.off("end", onEnd);
			req.off("error", onAbort);
			req.off("close", onClose);
			resolve(result);
		};
		const onData = (chunk: Buffer): void => {
			total += chunk.length;
			if (total > cap) {
				chunks.length = 0;
				finish({ kind: "too_large" });
				return;
			}
			chunks.push(chunk);
		};
		const onEnd = (): void =>
			finish({ kind: "body", bytes: Buffer.concat(chunks) });
		const onAbort = (): void => finish({ kind: "aborted" });
		const onClose = (): void => {
			if (!req.complete) {
				finish({ kind: "aborted" });
			}
		};
		req.on("data", onData);
		req.on("end", onEnd);
		req.on("error", onAbort);
		req.on("close", onClose);
	});
}

type JsonObject = { [key: string]: JsonValue };

function isJsonObject(value: JsonValue | undefined): value is JsonObject {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

interface RoutedCall {
	readonly method: "tools/call" | "resources/read" | "prompts/get";
	readonly name: string;
	readonly arguments: JsonValue;
}

/** Reads the target and arguments out of `params`, or null when invalid. */
function routeParams(request: RpcRequest): RoutedCall | null {
	const method = request.method as RoutedCall["method"];
	const field = method === "resources/read" ? "uri" : "name";
	const name = Object.hasOwn(request.params, field)
		? request.params[field]
		: undefined;
	if (!isBoundedId(name)) {
		return null;
	}
	if (method === "resources/read") {
		return { method, name, arguments: {} };
	}
	if (!Object.hasOwn(request.params, "arguments")) {
		return { method, name, arguments: {} };
	}
	const args = request.params.arguments;
	if (!isJsonObject(args)) {
		return null;
	}
	return { method, name, arguments: args };
}

/* ------------------------------------------------------------------ */
/* The endpoint                                                        */
/* ------------------------------------------------------------------ */

class LoopbackEndpoint {
	readonly #options: HttpServerOptions;
	readonly #settings: ValidatedSettings;
	readonly #tokenDigest: Buffer;
	readonly #sessions: LegacySessionRegistry;
	readonly #bucket: RateBucket;
	readonly #activeIds = new Set<JsonRpcId>();
	#allowedHosts: ReadonlySet<string> = new Set();

	constructor(
		options: HttpServerOptions,
		settings: ValidatedSettings,
		token: string,
	) {
		this.#options = options;
		this.#settings = settings;
		this.#tokenDigest = digest(token);
		this.#sessions = options.sessions ?? new LegacySessionRegistry();
		this.#bucket = new RateBucket(options.clock.monotonicMs());
	}

	/** Records the bound port so the exact Host allowlist can be built. */
	bindPort(port: number): void {
		this.#allowedHosts = new Set([
			`${LOOPBACK_HOST}:${port}`,
			`localhost:${port}`,
		]);
	}

	get #legacy(): boolean {
		return this.#settings.profile.revision === LEGACY_REVISION;
	}

	handle(req: IncomingMessage, res: ServerResponse): void {
		this.#route(req, res).catch(() => {
			if (res.headersSent) {
				res.destroy();
				return;
			}
			refuse(res, REFUSALS.internal);
		});
	}

	async #route(req: IncomingMessage, res: ServerResponse): Promise<void> {
		if (hasAmbiguousHeaders(req)) {
			return refuse(res, REFUSALS.ambiguous);
		}
		const host = headerText(req, "host")?.toLowerCase();
		if (host === undefined || !this.#allowedHosts.has(host)) {
			return refuse(res, REFUSALS.host);
		}
		if (!bearerMatches(headerText(req, "authorization"), this.#tokenDigest)) {
			return refuse(res, REFUSALS.auth);
		}
		const origin = req.headers.origin;
		if (origin !== undefined && !this.#settings.origins.has(origin)) {
			return refuse(res, REFUSALS.origin);
		}
		if (req.url !== ENDPOINT_PATH) {
			return refuse(res, REFUSALS.path);
		}
		const method = req.method ?? "";
		const gate = this.#methodGate(method);
		if (gate !== null) {
			return refuse(res, gate);
		}
		const wait = this.#bucket.take(this.#options.clock.monotonicMs());
		if (wait > 0) {
			return refuse(res, rateLimited(wait));
		}
		if (method === "DELETE") {
			return this.#terminateSession(req, res);
		}
		return this.#post(req, res);
	}

	#methodGate(method: string): Refusal | null {
		if (this.#legacy) {
			return method === "POST" || method === "DELETE"
				? null
				: methodNotAllowed(LEGACY_ALLOW);
		}
		const decision = decideModernEndpoint(method);
		return decision.kind === "accept"
			? null
			: methodNotAllowed(decision.headers.Allow);
	}

	/** Maps a session lookup failure onto one answer, so it is no oracle. */
	#authorizeSession(sessionId: string, release: boolean): boolean {
		const { serverId } = this.#settings.profile;
		const { principalId } = this.#options.binding;
		try {
			if (release) {
				this.#sessions.release(sessionId, serverId, principalId);
			} else {
				this.#sessions.authorize(sessionId, serverId, principalId);
			}
			return true;
		} catch (error) {
			if (error instanceof LegacyError) {
				return false;
			}
			throw error;
		}
	}

	#terminateSession(req: IncomingMessage, res: ServerResponse): void {
		const sessionId = headerText(req, SESSION_HEADER.toLowerCase());
		if (sessionId === undefined) {
			refuse(res, REFUSALS.sessionMissing);
			return;
		}
		if (!this.#authorizeSession(sessionId, true)) {
			refuse(res, REFUSALS.session);
			return;
		}
		writeReply(res, 204, null);
	}

	async #post(req: IncomingMessage, res: ServerResponse): Promise<void> {
		const contentType = headerText(req, "content-type");
		const encoding = req.headers["content-encoding"];
		if (
			contentType === undefined ||
			!JSON_CONTENT_TYPE.test(contentType) ||
			(encoding !== undefined && encoding.toLowerCase() !== "identity")
		) {
			return refuse(res, REFUSALS.mediaType);
		}
		const cap = this.#settings.maxBodyBytes;
		const declared = headerText(req, "content-length");
		if (declared !== undefined && Number(declared) > cap) {
			return refuse(res, REFUSALS.tooLarge);
		}
		const sessionId = this.#legacy
			? headerText(req, SESSION_HEADER.toLowerCase())
			: undefined;
		if (sessionId !== undefined && !this.#authorizeSession(sessionId, false)) {
			return refuse(res, REFUSALS.session);
		}
		const body = await readBounded(req, cap);
		if (body.kind === "aborted") {
			res.destroy();
			return;
		}
		if (body.kind === "too_large") {
			return refuse(res, REFUSALS.tooLarge);
		}
		return this.#handleMessage(req, res, body.bytes, cap);
	}

	async #handleMessage(
		req: IncomingMessage,
		res: ServerResponse,
		bytes: Buffer,
		cap: number,
	): Promise<void> {
		let message: ReturnType<typeof parseRpcMessage>;
		try {
			message = parseRpcMessage(bytes, {
				direction: "client_to_server",
				activeIds: this.#activeIds,
				maxBytes: cap,
			});
		} catch (error) {
			if (error instanceof WireError) {
				const status = error.code === "PAYLOAD_TOO_LARGE" ? 413 : 400;
				return writeReply(
					res,
					status,
					errorPayload(null, error.rpcCode, error.publicMessage),
				);
			}
			throw error;
		}
		if (message.kind === "notification") {
			return writeReply(res, 202, null);
		}
		if (message.kind !== "request") {
			return refuse(res, REFUSALS.internal);
		}
		const request = message.message;
		this.#activeIds.add(request.id);
		try {
			await this.#serveRequest(req, res, request);
		} finally {
			this.#activeIds.delete(request.id);
		}
	}

	async #serveRequest(
		req: IncomingMessage,
		res: ServerResponse,
		request: RpcRequest,
	): Promise<void> {
		const supported = SUPPORTED_METHODS.includes(request.method);
		const routed = supported ? routeParams(request) : null;
		if (supported && routed === null) {
			return rpcFailure(
				res,
				request.id,
				RPC_ERROR_CODES.INVALID_PARAMS,
				"params are invalid for this method",
			);
		}
		const eraFailure = this.#checkEra(req, request);
		if (eraFailure !== null) {
			return badRequest(res, request.id, eraFailure.rpc, eraFailure.message);
		}
		if (routed === null) {
			const discovery = this.#options.discovery;
			if (discovery !== undefined) {
				let result: JsonValue | undefined;
				let matched = false;
				if (
					request.method === "initialize" &&
					discovery.initialize !== undefined
				) {
					matched = true;
					result = await discovery.initialize(request.params);
				} else if (request.method === "ping" && discovery.ping !== undefined) {
					matched = true;
					result = await discovery.ping();
				} else if (
					request.method === "tools/list" &&
					discovery.toolsList !== undefined
				) {
					matched = true;
					result = await discovery.toolsList();
				} else if (
					request.method === "server/discover" &&
					discovery.serverDiscover !== undefined
				) {
					matched = true;
					result = await discovery.serverDiscover();
				}
				if (matched) {
					return writeReply(
						res,
						200,
						JSON.stringify({
							jsonrpc: "2.0",
							id: request.id,
							result: result ?? {},
						}),
					);
				}
			}
			return rpcFailure(
				res,
				request.id,
				RPC_ERROR_CODES.METHOD_NOT_FOUND,
				"method not found",
			);
		}
		const { profile } = this.#settings;
		const resolvedTarget = this.#options.resolveTarget
			? this.#options.resolveTarget(routed.method, routed.name)
			: { serverId: profile.serverId, name: routed.name };
		if (resolvedTarget === null) {
			await this.#options.onDenied?.({
				serverId: profile.serverId,
				method: routed.method,
				name: routed.name,
				arguments: routed.arguments,
				reason: "TOOL_UNMAPPED",
			});
			return rpcFailure(res, request.id, DENIED.rpc, DENIED.message);
		}
		if (
			routed.method === "tools/call" &&
			this.#options.validateInput !== undefined
		) {
			const inputVerdict = await this.#options.validateInput(
				resolvedTarget.serverId,
				resolvedTarget.name,
				routed.arguments,
			);
			if (inputVerdict.decision !== "ALLOW") {
				await this.#options.onDenied?.({
					serverId: resolvedTarget.serverId,
					method: routed.method,
					name: resolvedTarget.name,
					arguments: routed.arguments,
					reason: inputVerdict.reason ?? "INVALID_PARAMS",
				});
				return rpcFailure(
					res,
					request.id,
					RPC_ERROR_CODES.INVALID_PARAMS,
					"params are invalid for this method",
				);
			}
		}
		const catalogDigest = await this.#options.catalog.currentDigest(
			resolvedTarget.serverId,
		);
		if (catalogDigest === null) {
			await this.#options.onDenied?.({
				serverId: resolvedTarget.serverId,
				method: routed.method,
				name: resolvedTarget.name,
				arguments: routed.arguments,
				reason: "CATALOG_DIGEST_MISSING",
			});
			return rpcFailure(res, request.id, DENIED.rpc, DENIED.message);
		}
		const pendingApproval = this.#options.resolveApprovalToken
			? await this.#options.resolveApprovalToken({
					contextId: this.#options.binding.contextId,
					serverId: resolvedTarget.serverId,
					method: routed.method,
					name: resolvedTarget.name,
					arguments: routed.arguments,
					catalogDigest,
				})
			: null;
		try {
			const result = await this.#options.gateway.dispatch({
				requestId: request.id,
				contextId: this.#options.binding.contextId,
				serverId: resolvedTarget.serverId,
				method: routed.method,
				name: resolvedTarget.name,
				arguments: routed.arguments,
				catalogDigest,
				approvalToken: pendingApproval?.token ?? null,
			});
			pendingApproval?.consume();
			writeReply(
				res,
				200,
				JSON.stringify({ jsonrpc: "2.0", id: request.id, result }),
			);
		} catch (error) {
			if (error instanceof GatewayError) {
				if (error.code === "APPROVAL_REQUIRED" && pendingApproval === null) {
					await this.#options.onApprovalRequired?.({
						requestId: request.id,
						contextId: this.#options.binding.contextId,
						serverId: resolvedTarget.serverId,
						method: routed.method,
						name: resolvedTarget.name,
						arguments: routed.arguments,
						catalogDigest,
					});
				} else if (error.code === "APPROVAL_FAILED") {
					pendingApproval?.consume();
				}
			}
			const failure = describeGatewayFailure(error);
			rpcFailure(res, request.id, failure.rpc, failure.message);
		}
	}

	/**
	 * The reviewed profile fixes the era. Request headers and body metadata may
	 * only agree with it; any other revision is refused, never honoured.
	 */
	#checkEra(req: IncomingMessage, request: RpcRequest): Failure | null {
		return this.#legacy
			? this.#checkLegacyEra(req, request)
			: this.#checkModernEra(req, request);
	}

	#checkModernEra(req: IncomingMessage, request: RpcRequest): Failure | null {
		const mirrored: Record<string, string> = {};
		for (const name of ["mcp-protocol-version", "mcp-method", "mcp-name"]) {
			const value = headerText(req, name);
			if (value !== undefined) {
				mirrored[name] = value;
			}
		}
		try {
			validateModernHeaders(mirrored, request);
			return null;
		} catch (error) {
			if (error instanceof ModernError) {
				return { rpc: error.rpcCode, message: error.publicMessage };
			}
			throw error;
		}
	}

	#checkLegacyEra(req: IncomingMessage, request: RpcRequest): Failure | null {
		const header = headerText(req, PROTOCOL_VERSION_HEADER.toLowerCase());
		if (header !== undefined && header !== LEGACY_REVISION) {
			return {
				rpc: UNSUPPORTED_PROTOCOL_VERSION_CODE,
				message: "protocol version is not supported",
			};
		}
		const meta = Object.hasOwn(request.params, "_meta")
			? request.params._meta
			: undefined;
		if (
			isJsonObject(meta) &&
			Object.hasOwn(meta, PROTOCOL_VERSION_META_KEY) &&
			meta[PROTOCOL_VERSION_META_KEY] !== LEGACY_REVISION
		) {
			return {
				rpc: RPC_ERROR_CODES.HEADER_MISMATCH,
				message: "headers do not match the request body",
			};
		}
		return null;
	}
}

/* ------------------------------------------------------------------ */
/* Listener                                                            */
/* ------------------------------------------------------------------ */

function answerClientError(error: Error, socket: Socket): void {
	if (socket.destroyed || !socket.writable) {
		socket.destroy();
		return;
	}
	const code = (error as NodeJS.ErrnoException).code;
	let status = 400;
	if (code === "HPE_HEADER_OVERFLOW") {
		status = 431;
	} else if (code === "ERR_HTTP_REQUEST_TIMEOUT") {
		status = 408;
	}
	const payload = errorPayload(
		null,
		INVALID_REQUEST,
		status === 431 ? "request headers are too large" : "request is malformed",
	);
	socket.end(
		[
			`HTTP/1.1 ${status} ${STATUS_CODES[status] ?? "Error"}`,
			"Content-Type: application/json; charset=utf-8",
			`Content-Length: ${Buffer.byteLength(payload)}`,
			"Cache-Control: no-store",
			"X-Content-Type-Options: nosniff",
			"Connection: close",
			"",
			payload,
		].join("\r\n"),
	);
}

function listen(server: Server, port: number): Promise<number> {
	return new Promise<number>((resolve, reject) => {
		const onError = (): void => reject(new HttpError("LISTEN_FAILED"));
		server.once("error", onError);
		server.listen({ host: LOOPBACK_HOST, port, exclusive: true }, () => {
			server.off("error", onError);
			const address = server.address() as AddressInfo | null;
			if (address === null || address.address !== LOOPBACK_HOST) {
				server.close();
				reject(new HttpError("LISTEN_FAILED"));
				return;
			}
			resolve(address.port);
		});
	});
}

/**
 * Starts the loopback HTTP entrypoint. Rejects with `HttpError` before any
 * socket opens when the bind host, configuration, profile or bearer token
 * file is unacceptable.
 */
export async function startHttpServer(
	options: HttpServerOptions,
): Promise<RunningHttpServer> {
	const settings = validateSettings(options);
	const token = loadToken(
		settings.tokenFile,
		options.permissions ?? createOsPermissionProvider(),
	);
	const endpoint = new LoopbackEndpoint(options, settings, token);
	const server = createServer(
		{ maxHeaderSize: HTTP_MAX_HEADER_BYTES },
		(req, res) => endpoint.handle(req, res),
	);
	server.headersTimeout = HEADERS_TIMEOUT_MS;
	server.requestTimeout = REQUEST_TIMEOUT_MS;
	server.keepAliveTimeout = KEEP_ALIVE_TIMEOUT_MS;
	server.on("clientError", answerClientError);
	const port = await listen(server, settings.port);
	endpoint.bindPort(port);
	let closing: Promise<void> | null = null;
	return {
		host: LOOPBACK_HOST,
		port,
		close(): Promise<void> {
			closing ??= new Promise<void>((resolve) => {
				server.close(() => resolve());
				server.closeAllConnections();
			});
			return closing;
		},
	};
}
