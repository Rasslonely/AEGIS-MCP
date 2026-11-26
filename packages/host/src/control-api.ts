/**
 * Loopback Control API for the operator console (Phase 15 unit 15-01).
 *
 * Boundary rules:
 * - The listener binds to `127.0.0.1` only. Any other `host` value fails
 *   before a socket is opened.
 * - Every request must carry a `Host` of `127.0.0.1:<port>` or
 *   `localhost:<port>` (DNS rebinding defence). A request that carries an
 *   `Origin` must carry exactly `http://127.0.0.1:<port>` or
 *   `http://localhost:<port>`. No CORS header is ever emitted.
 * - `/api/*` needs `Authorization: Bearer <token>`. The token is at least 256
 *   bits of base64url and is compared in constant time.
 * - `POST /api/approvals/:id/decide` additionally needs the per-process CSRF
 *   token (learned from the authenticated `/api/healthz`) in `X-AEGIS-CSRF`,
 *   `Content-Type: application/json` and a body of at most 16 KiB. The body is
 *   parsed with the strict bounded JSON parser and must hold exactly
 *   `decision` and `argumentsSha256`. The operator identity comes from the
 *   server configuration, never from the request.
 * - Static console assets need no bearer, are served only from `staticDir`
 *   (symlinks that leave it are refused) and always carry the strict CSP.
 * - `/api/events` is a Server-Sent Events stream with a subscriber cap and a
 *   per-subscriber write-buffer cap. A subscriber that does not read is
 *   disconnected instead of buffered without bound.
 */

import { readFile, realpath, stat } from "node:fs/promises";
import {
	createServer,
	type IncomingMessage,
	type ServerResponse,
} from "node:http";
import { extname, isAbsolute, join, relative, sep } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { CanonicalError, parseBounded } from "../../core/src/canonical.js";
import type { RandomBytes } from "../../core/src/context.js";
import {
	type Clock,
	type JsonValue,
	KEYCHAIN_BACKENDS,
	type KeychainBackend,
	SANDBOX_STATUSES,
	type SandboxStatus,
} from "../../core/src/contracts.js";
import { base64urlEncode, constantTimeEqual } from "../../core/src/crypto.js";
import {
	type ApprovalDecision,
	type ApprovalQueue,
	ApprovalQueueError,
	type ApprovalQueueErrorCode,
	type ApprovalStatus,
	type ListFilter,
} from "./approval-queue.js";

/* ------------------------------------------------------------------ */
/* Public constants, errors and types                                  */
/* ------------------------------------------------------------------ */

export const CONTROL_API_LOOPBACK_HOST = "127.0.0.1";
export const CONSOLE_DEFAULT_PORT = 4318;
export const CONSOLE_PORT_ENV = "AEGIS_CONSOLE_PORT";
export const CSRF_HEADER = "X-AEGIS-CSRF";

export const CONSOLE_CSP =
	"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'";

export const CONTROL_API_MAX_BODY_BYTES = 16 * 1024;
export const CONTROL_API_MAX_EVENT_BYTES = 64 * 1024;
export const CONTROL_API_DEFAULT_MAX_SUBSCRIBERS = 8;
export const CONTROL_API_DEFAULT_MAX_BUFFERED_BYTES = 1024 * 1024;

export type ControlApiErrorCode =
	| "INVALID_BIND"
	| "TOKEN_WEAK"
	| "INVALID_CONFIG"
	| "INVALID_PORT"
	| "INVALID_EVENT"
	| "LISTEN_FAILED";

export class ControlApiError extends Error {
	readonly code: ControlApiErrorCode;

	constructor(
		code: ControlApiErrorCode,
		detail: string,
		options?: { cause?: unknown },
	) {
		super(
			`${code}: ${detail}`,
			options?.cause === undefined ? undefined : { cause: options.cause },
		);
		this.name = "ControlApiError";
		this.code = code;
	}
}

export interface ControlEvent {
	/** Lower-case SSE event name, `[a-z][a-z0-9_]{0,63}`. */
	readonly type: string;
	readonly data: JsonValue;
}

export interface ControlApiOptions {
	readonly db: DatabaseSync;
	readonly approvalQueue: Pick<ApprovalQueue, "list" | "decide">;
	readonly clock: Clock;
	readonly random: RandomBytes;
	/** At least 256 bits of base64url. */
	readonly bearerToken: string;
	/** Identity recorded for every decision made through this API. */
	readonly operatorId: string;
	/** Must be `127.0.0.1` when present. */
	readonly host?: string | undefined;
	/** 0 selects a free port. */
	readonly port?: number | undefined;
	readonly sandboxStatus: SandboxStatus;
	readonly keychainBackend: KeychainBackend;
	/** Directory with the built console. Absent means no console is served. */
	readonly staticDir?: string | undefined;
	readonly maxSubscribers?: number | undefined;
	readonly maxBufferedBytes?: number | undefined;
	/** Receives unexpected handler and listener errors. */
	readonly onError?: ((error: unknown) => void) | undefined;
}

export interface ControlApiServer {
	readonly host: string;
	readonly port: number;
	/** Broadcasts one event to every subscriber. Throws `INVALID_EVENT`. */
	publish(event: ControlEvent): void;
	subscriberCount(): number;
	/** Ends every stream, stops listening and resolves when sockets are gone. */
	close(): Promise<void>;
}

/** Console port from `AEGIS_CONSOLE_PORT`, default 4318. */
export function resolveConsolePort(
	env: Readonly<Record<string, string | undefined>>,
): number {
	const raw = env[CONSOLE_PORT_ENV];
	if (raw === undefined) return CONSOLE_DEFAULT_PORT;
	if (!/^[0-9]{1,5}$/.test(raw)) {
		throw new ControlApiError(
			"INVALID_PORT",
			`${CONSOLE_PORT_ENV} must be an integer in 1..65535`,
		);
	}
	const port = Number(raw);
	if (port < 1 || port > 65_535) {
		throw new ControlApiError(
			"INVALID_PORT",
			`${CONSOLE_PORT_ENV} must be an integer in 1..65535`,
		);
	}
	return port;
}

/* ------------------------------------------------------------------ */
/* Responses                                                           */
/* ------------------------------------------------------------------ */

type ReplyCode =
	| ApprovalQueueErrorCode
	| "UNAUTHORIZED"
	| "FORBIDDEN_HOST"
	| "FORBIDDEN_ORIGIN"
	| "FORBIDDEN_CSRF"
	| "BAD_REQUEST"
	| "METHOD_NOT_ALLOWED"
	| "UNSUPPORTED_MEDIA_TYPE"
	| "PAYLOAD_TOO_LARGE"
	| "TOO_MANY_SUBSCRIBERS"
	| "SHUTTING_DOWN"
	| "INTERNAL";

const REPLY_MESSAGES: Readonly<Record<ReplyCode, string>> = {
	INVALID_INPUT: "request input is invalid",
	NOT_FOUND: "resource was not found",
	ALREADY_DECIDED: "approval request was already decided",
	EXPIRED: "approval request has expired",
	DIGEST_MISMATCH: "reviewed digest is not the recorded arguments digest",
	STORAGE_ERROR: "approval storage failed",
	ISSUANCE_FAILED: "approval token could not be issued; the request was denied",
	UNAUTHORIZED: "a valid bearer token is required",
	FORBIDDEN_HOST: "host is not a loopback authority of this server",
	FORBIDDEN_ORIGIN: "origin is not this console",
	FORBIDDEN_CSRF: "anti-CSRF token is missing or wrong",
	BAD_REQUEST: "request is malformed",
	METHOD_NOT_ALLOWED: "method is not allowed for this resource",
	UNSUPPORTED_MEDIA_TYPE: "content type must be application/json",
	PAYLOAD_TOO_LARGE: "request body is too large",
	TOO_MANY_SUBSCRIBERS: "event subscriber limit reached",
	SHUTTING_DOWN: "server is shutting down",
	INTERNAL: "internal error",
};

const QUEUE_STATUS: Readonly<Record<ApprovalQueueErrorCode, number>> = {
	INVALID_INPUT: 400,
	NOT_FOUND: 404,
	ALREADY_DECIDED: 409,
	EXPIRED: 409,
	DIGEST_MISMATCH: 400,
	STORAGE_ERROR: 500,
	ISSUANCE_FAILED: 500,
};

const BASE_HEADERS = {
	"Cache-Control": "no-store",
	"X-Content-Type-Options": "nosniff",
	"Referrer-Policy": "no-referrer",
} as const;

function sendJson(
	res: ServerResponse,
	status: number,
	body: unknown,
	extra: Record<string, string> = {},
): void {
	const payload = Buffer.from(JSON.stringify(body), "utf8");
	res.writeHead(status, {
		...BASE_HEADERS,
		"Content-Type": "application/json; charset=utf-8",
		"Content-Length": payload.length,
		...extra,
	});
	res.end(payload);
}

function sendError(
	res: ServerResponse,
	status: number,
	code: ReplyCode,
	extra: Record<string, string> = {},
): void {
	sendJson(res, status, { error: code, message: REPLY_MESSAGES[code] }, extra);
}

/* ------------------------------------------------------------------ */
/* Validation helpers                                                  */
/* ------------------------------------------------------------------ */

const TOKEN_PATTERN = /^[A-Za-z0-9_-]{43,256}$/;
const MIN_DISTINCT_TOKEN_CHARS = 16;
const EVENT_TYPE_PATTERN = /^[a-z][a-z0-9_]{0,63}$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const DECIDE_PATH = /^\/api\/approvals\/([A-Za-z0-9_-]{1,128})\/decide$/;
const ID_MAX_LENGTH = 128;
const STATUSES: readonly ApprovalStatus[] = [
	"PENDING",
	"APPROVED",
	"DENIED",
	"EXPIRED",
];

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function checkToken(token: unknown): string {
	if (
		typeof token !== "string" ||
		!TOKEN_PATTERN.test(token) ||
		new Set(token).size < MIN_DISTINCT_TOKEN_CHARS
	) {
		throw new ControlApiError(
			"TOKEN_WEAK",
			"bearer token must be at least 256 bits of base64url with no repeating pattern",
		);
	}
	return token;
}

function checkBoundedInt(
	value: number | undefined,
	fallback: number,
	min: number,
	max: number,
	name: string,
): number {
	const chosen = value ?? fallback;
	if (!Number.isSafeInteger(chosen) || chosen < min || chosen > max) {
		throw new ControlApiError(
			"INVALID_CONFIG",
			`${name} must be an integer in ${min}..${max}`,
		);
	}
	return chosen;
}

function textColumn(raw: Record<string, unknown>, name: string): string {
	const value = raw[name];
	if (typeof value !== "string") {
		throw new Error(`column ${name} is not text`);
	}
	return value;
}

function intColumn(raw: Record<string, unknown>, name: string): number {
	const value = raw[name];
	if (typeof value !== "number" || !Number.isSafeInteger(value)) {
		throw new Error(`column ${name} is not an integer`);
	}
	return value;
}

function countOf(raw: Record<string, unknown> | undefined): number {
	if (raw === undefined) throw new Error("count query returned no row");
	return intColumn(raw, "n");
}

function errnoCode(error: unknown): string | undefined {
	return isRecord(error) && typeof error.code === "string"
		? error.code
		: undefined;
}

/* ------------------------------------------------------------------ */
/* Request body and decision body                                      */
/* ------------------------------------------------------------------ */

/** Bytes a rejected oversized body may still be drained before the socket is cut. */
const DRAIN_CAP_BYTES = 1024 * 1024;

type BodyResult =
	| { readonly kind: "ok"; readonly bytes: Buffer }
	| { readonly kind: "too_large"; readonly abandoned: boolean };

/**
 * Reads at most `limit` bytes. An oversized body is never buffered: it is
 * drained (so the client can finish sending and read the 413) up to
 * `DRAIN_CAP_BYTES`, after which the caller cuts the socket.
 */
function readBody(req: IncomingMessage, limit: number): Promise<BodyResult> {
	return new Promise<BodyResult>((resolve, reject) => {
		const declared = Number(req.headers["content-length"] ?? 0);
		const chunks: Buffer[] = [];
		let total = 0;
		let oversized = Number.isFinite(declared) && declared > limit;
		let settled = false;
		const settle = (result: BodyResult): void => {
			if (settled) return;
			settled = true;
			resolve(result);
		};
		req.on("data", (chunk: Buffer) => {
			total += chunk.length;
			if (total > DRAIN_CAP_BYTES) {
				settle({ kind: "too_large", abandoned: true });
				return;
			}
			if (total > limit) {
				oversized = true;
				chunks.length = 0;
			}
			if (!oversized) chunks.push(chunk);
		});
		req.on("end", () => {
			settle(
				oversized
					? { kind: "too_large", abandoned: false }
					: { kind: "ok", bytes: Buffer.concat(chunks) },
			);
		});
		req.on("error", (error) => {
			if (settled) return;
			settled = true;
			reject(error);
		});
		req.on("close", () => {
			if (settled) return;
			settled = true;
			reject(new Error("request closed before the body was complete"));
		});
	});
}

interface DecideBody {
	readonly decision: ApprovalDecision;
	readonly argumentsSha256: string;
}

/** Strict body parse. Returns null for anything but the exact two fields. */
function parseDecideBody(bytes: Buffer): DecideBody | null {
	let text: string;
	let parsed: JsonValue;
	try {
		text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
		parsed = parseBounded(text, CONTROL_API_MAX_BODY_BYTES);
	} catch (error) {
		if (error instanceof TypeError || error instanceof CanonicalError) {
			return null;
		}
		throw error;
	}
	if (!isRecord(parsed)) return null;
	const keys = Object.keys(parsed).sort();
	if (keys.length !== 2 || keys[0] !== "argumentsSha256") return null;
	if (keys[1] !== "decision") return null;
	const { decision, argumentsSha256 } = parsed;
	if (decision !== "APPROVED" && decision !== "DENIED") return null;
	if (
		typeof argumentsSha256 !== "string" ||
		!SHA256_PATTERN.test(argumentsSha256)
	) {
		return null;
	}
	return { decision, argumentsSha256 };
}

function approvalFilter(query: string): ListFilter | null {
	let status: ApprovalStatus | undefined;
	let limit: number | undefined;
	for (const [key, value] of new URLSearchParams(query)) {
		const known = STATUSES.find((candidate) => candidate === value);
		if (key === "status" && status === undefined && known !== undefined) {
			status = known;
		} else if (
			key === "limit" &&
			limit === undefined &&
			/^[0-9]{1,4}$/.test(value)
		) {
			limit = Number(value);
		} else {
			return null;
		}
	}
	return { status, limit };
}

/* ------------------------------------------------------------------ */
/* Static assets                                                       */
/* ------------------------------------------------------------------ */

const ASSET_TYPES: Readonly<Record<string, string>> = {
	".html": "text/html; charset=utf-8",
	".js": "text/javascript; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".json": "application/json; charset=utf-8",
	".svg": "image/svg+xml",
	".png": "image/png",
	".ico": "image/x-icon",
	".woff2": "font/woff2",
};

const ASSET_SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MAX_ASSET_BYTES = 8 * 1024 * 1024;
const MISSING_CODES: readonly string[] = [
	"ENOENT",
	"ENOTDIR",
	"ENAMETOOLONG",
	"EINVAL",
	"ELOOP",
];

/** Path segments of a request path, or null when the path is not servable. */
function assetSegments(path: string): string[] | null {
	if (path === "/") return ["index.html"];
	if (!path.startsWith("/")) return null;
	const segments = path.slice(1).split("/");
	return segments.every((segment) => ASSET_SEGMENT.test(segment))
		? segments
		: null;
}

function isInside(root: string, candidate: string): boolean {
	const rel = relative(root, candidate);
	return (
		rel !== "" &&
		rel !== ".." &&
		!rel.startsWith(`..${sep}`) &&
		!isAbsolute(rel)
	);
}

/* ------------------------------------------------------------------ */
/* SSE frames                                                          */
/* ------------------------------------------------------------------ */

function eventFrame(event: ControlEvent): string {
	if (!isRecord(event) || typeof event.type !== "string") {
		throw new ControlApiError("INVALID_EVENT", "event is not an object");
	}
	if (!EVENT_TYPE_PATTERN.test(event.type)) {
		throw new ControlApiError(
			"INVALID_EVENT",
			"event type must match [a-z][a-z0-9_]{0,63}",
		);
	}
	let json: string | undefined;
	try {
		json = JSON.stringify(event.data);
	} catch (error) {
		throw new ControlApiError("INVALID_EVENT", "event data is not JSON", {
			cause: error,
		});
	}
	if (json === undefined) {
		throw new ControlApiError("INVALID_EVENT", "event data is not JSON");
	}
	if (Buffer.byteLength(json, "utf8") > CONTROL_API_MAX_EVENT_BYTES) {
		throw new ControlApiError(
			"INVALID_EVENT",
			`event data exceeds ${CONTROL_API_MAX_EVENT_BYTES} bytes`,
		);
	}
	return `event: ${event.type}\ndata: ${json}\n\n`;
}

const RECENT_EVENT_LIMIT = 50;
const HEARTBEAT_MS = 15_000;
const FORCE_CLOSE_MS = 1_000;

interface Subscriber {
	readonly res: ServerResponse;
}

/* ------------------------------------------------------------------ */
/* Server                                                              */
/* ------------------------------------------------------------------ */

export async function createControlApiServer(
	options: ControlApiOptions,
): Promise<ControlApiServer> {
	if (!isRecord(options) || !isRecord(options.db)) {
		throw new ControlApiError(
			"INVALID_CONFIG",
			"options must carry a database",
		);
	}
	const host = options.host ?? CONTROL_API_LOOPBACK_HOST;
	if (host !== CONTROL_API_LOOPBACK_HOST) {
		throw new ControlApiError(
			"INVALID_BIND",
			`the Control API binds only to ${CONTROL_API_LOOPBACK_HOST}`,
		);
	}
	const bearerToken = checkToken(options.bearerToken);
	if (
		typeof options.operatorId !== "string" ||
		options.operatorId.length < 1 ||
		options.operatorId.length > ID_MAX_LENGTH
	) {
		throw new ControlApiError("INVALID_CONFIG", "operatorId is invalid");
	}
	if (
		!SANDBOX_STATUSES.includes(options.sandboxStatus) ||
		!KEYCHAIN_BACKENDS.includes(options.keychainBackend)
	) {
		throw new ControlApiError(
			"INVALID_CONFIG",
			"sandboxStatus or keychainBackend is unknown",
		);
	}
	const requestedPort = checkBoundedInt(options.port, 0, 0, 65_535, "port");
	const maxSubscribers = checkBoundedInt(
		options.maxSubscribers,
		CONTROL_API_DEFAULT_MAX_SUBSCRIBERS,
		1,
		64,
		"maxSubscribers",
	);
	const maxBufferedBytes = checkBoundedInt(
		options.maxBufferedBytes,
		CONTROL_API_DEFAULT_MAX_BUFFERED_BYTES,
		1024,
		16 * 1024 * 1024,
		"maxBufferedBytes",
	);
	let staticRoot: string | undefined;
	if (options.staticDir !== undefined) {
		try {
			staticRoot = await realpath(options.staticDir);
		} catch (error) {
			throw new ControlApiError(
				"INVALID_CONFIG",
				"staticDir cannot be resolved",
				{ cause: error },
			);
		}
	}

	const { db, approvalQueue, clock, operatorId } = options;
	const csrfToken = base64urlEncode(options.random(32));
	const countContexts = db.prepare(
		"SELECT COUNT(*) AS n FROM contexts WHERE status = 'ACTIVE'",
	);
	const countPending = db.prepare(
		"SELECT COUNT(*) AS n FROM approval_queue WHERE status = 'PENDING' AND expires_at_utc > ?",
	);
	const selectCatalogs = db.prepare(
		"SELECT cache_key, server_id, revision, catalog_version, manifest_digest, effective_digest, received_at_utc, expires_at_utc, status FROM catalogs ORDER BY server_id ASC, cache_key ASC LIMIT 500",
	);
	const selectRecentEvents = db.prepare(
		"SELECT seq, event_json FROM security_events ORDER BY log_id DESC, seq DESC LIMIT ?",
	);

	const subscribers = new Set<Subscriber>();
	let allowedAuthorities: ReadonlySet<string> = new Set();
	let allowedOrigins: ReadonlySet<string> = new Set();
	let shuttingDown = false;
	const reportError = (error: unknown): void => {
		options.onError?.(error);
	};

	/* ---- SSE ---- */

	const drop = (subscriber: Subscriber): void => {
		subscribers.delete(subscriber);
		subscriber.res.destroy();
	};

	const deliver = (subscriber: Subscriber, chunk: string): void => {
		const { res } = subscriber;
		if (res.destroyed || res.writableEnded) {
			subscribers.delete(subscriber);
			return;
		}
		res.write(chunk);
		if (res.writableLength > maxBufferedBytes) drop(subscriber);
	};

	const broadcast = (chunk: string): void => {
		for (const subscriber of [...subscribers]) deliver(subscriber, chunk);
	};

	const recentEventFrames = (): string[] =>
		selectRecentEvents
			.all(RECENT_EVENT_LIMIT)
			.reverse()
			.map((row) => {
				const parsed: unknown = JSON.parse(textColumn(row, "event_json"));
				return `event: security_event\nid: ${intColumn(row, "seq")}\ndata: ${JSON.stringify(parsed)}\n\n`;
			});

	const handleEvents = (res: ServerResponse): void => {
		if (shuttingDown) {
			sendError(res, 503, "SHUTTING_DOWN");
			return;
		}
		if (subscribers.size >= maxSubscribers) {
			sendError(res, 503, "TOO_MANY_SUBSCRIBERS", { "Retry-After": "5" });
			return;
		}
		const replay = recentEventFrames();
		res.writeHead(200, {
			...BASE_HEADERS,
			"Content-Type": "text/event-stream; charset=utf-8",
			Connection: "close",
			"X-Accel-Buffering": "no",
		});
		const subscriber: Subscriber = { res };
		subscribers.add(subscriber);
		res.on("close", () => {
			subscribers.delete(subscriber);
		});
		deliver(subscriber, "retry: 3000\n\n");
		for (const frame of replay) deliver(subscriber, frame);
	};

	const heartbeat = setInterval(() => {
		broadcast(": keepalive\n\n");
	}, HEARTBEAT_MS);
	heartbeat.unref();

	/* ---- access control ---- */

	const authenticated = (req: IncomingMessage): boolean => {
		const header = req.headers.authorization;
		const presented =
			typeof header === "string" && header.startsWith("Bearer ")
				? header.slice("Bearer ".length)
				: "";
		return constantTimeEqual(presented, bearerToken) && presented.length > 0;
	};

	const csrfValid = (req: IncomingMessage): boolean => {
		const header = req.headers[CSRF_HEADER.toLowerCase()];
		return typeof header === "string" && constantTimeEqual(header, csrfToken);
	};

	const sameOriginOnly = (req: IncomingMessage): ReplyCode | null => {
		const authority = req.headers.host;
		if (authority === undefined || !allowedAuthorities.has(authority)) {
			return "FORBIDDEN_HOST";
		}
		const origin = req.headers.origin;
		if (origin !== undefined && !allowedOrigins.has(origin)) {
			return "FORBIDDEN_ORIGIN";
		}
		return null;
	};

	/* ---- API routes ---- */

	const handleDecide = async (
		req: IncomingMessage,
		res: ServerResponse,
		requestId: string,
	): Promise<void> => {
		if (!csrfValid(req)) {
			sendError(res, 403, "FORBIDDEN_CSRF");
			return;
		}
		const mediaType = (req.headers["content-type"] ?? "")
			.split(";")[0]
			?.trim()
			.toLowerCase();
		if (mediaType !== "application/json") {
			sendError(res, 415, "UNSUPPORTED_MEDIA_TYPE");
			return;
		}
		const body = await readBody(req, CONTROL_API_MAX_BODY_BYTES);
		if (body.kind === "too_large") {
			if (body.abandoned) {
				res.once("finish", () => {
					req.socket.destroy();
				});
			}
			sendError(res, 413, "PAYLOAD_TOO_LARGE", { Connection: "close" });
			return;
		}
		const decision = parseDecideBody(body.bytes);
		if (decision === null) {
			sendError(res, 400, "BAD_REQUEST");
			return;
		}
		try {
			const result = await approvalQueue.decide({
				requestId,
				decision: decision.decision,
				expectedArgumentsSha256: decision.argumentsSha256,
				operatorId,
			});
			sendJson(res, 200, result);
			if (!shuttingDown) {
				broadcast(
					eventFrame({
						type: "approval_decided",
						data: {
							requestId: result.item.requestId,
							contextId: result.item.contextId,
							serverId: result.item.serverId,
							toolName: result.item.toolName,
							argumentsSha256: result.item.argumentsSha256,
							status: result.item.status,
							decidedAtUtc: result.item.decidedAtUtc,
						},
					}),
				);
			}
		} catch (error) {
			if (!(error instanceof ApprovalQueueError)) throw error;
			sendError(res, QUEUE_STATUS[error.code], error.code);
		}
	};

	const handleApprovals = (query: string, res: ServerResponse): void => {
		const filter = approvalFilter(query);
		if (filter === null) {
			sendError(res, 400, "BAD_REQUEST");
			return;
		}
		try {
			sendJson(res, 200, { items: approvalQueue.list(filter) });
		} catch (error) {
			if (!(error instanceof ApprovalQueueError)) throw error;
			sendError(res, QUEUE_STATUS[error.code], error.code);
		}
	};

	const handleHealth = (res: ServerResponse): void => {
		sendJson(res, 200, {
			ok: true,
			sandboxStatus: options.sandboxStatus,
			keychainBackend: options.keychainBackend,
			activeContexts: countOf(countContexts.get()),
			pendingApprovals: countOf(countPending.get(clock.nowUtc())),
			csrfToken,
		});
	};

	const handleCatalogs = (res: ServerResponse): void => {
		const catalogs = selectCatalogs.all().map((row) => ({
			cacheKey: textColumn(row, "cache_key"),
			serverId: textColumn(row, "server_id"),
			revision: textColumn(row, "revision"),
			catalogVersion: intColumn(row, "catalog_version"),
			manifestDigest: textColumn(row, "manifest_digest"),
			effectiveDigest: textColumn(row, "effective_digest"),
			receivedAtUtc: textColumn(row, "received_at_utc"),
			expiresAtUtc: textColumn(row, "expires_at_utc"),
			status: textColumn(row, "status"),
		}));
		sendJson(res, 200, { catalogs });
	};

	const handleApi = async (
		req: IncomingMessage,
		res: ServerResponse,
		path: string,
		query: string,
	): Promise<void> => {
		if (!authenticated(req)) {
			sendError(res, 401, "UNAUTHORIZED", { "WWW-Authenticate": "Bearer" });
			return;
		}
		const method = req.method ?? "";
		const decideMatch = DECIDE_PATH.exec(path);
		const allowed = decideMatch === null ? "GET" : "POST";
		const known =
			decideMatch !== null ||
			path === "/api/healthz" ||
			path === "/api/approvals" ||
			path === "/api/catalogs" ||
			path === "/api/events";
		if (!known) {
			sendError(res, 404, "NOT_FOUND");
			return;
		}
		if (method !== allowed) {
			sendError(res, 405, "METHOD_NOT_ALLOWED", { Allow: allowed });
			return;
		}
		const decideId = decideMatch?.[1];
		if (decideId !== undefined) {
			await handleDecide(req, res, decideId);
		} else if (path === "/api/healthz") {
			handleHealth(res);
		} else if (path === "/api/approvals") {
			handleApprovals(query, res);
		} else if (path === "/api/catalogs") {
			handleCatalogs(res);
		} else {
			handleEvents(res);
		}
	};

	/* ---- static console ---- */

	const handleStatic = async (
		req: IncomingMessage,
		res: ServerResponse,
		path: string,
	): Promise<void> => {
		if (staticRoot === undefined) {
			sendError(res, 404, "NOT_FOUND");
			return;
		}
		if (req.method !== "GET") {
			sendError(res, 405, "METHOD_NOT_ALLOWED", { Allow: "GET" });
			return;
		}
		const segments = assetSegments(path);
		const contentType =
			segments === null
				? undefined
				: ASSET_TYPES[extname(segments.at(-1) ?? "").toLowerCase()];
		if (segments === null || contentType === undefined) {
			sendError(res, 404, "NOT_FOUND");
			return;
		}
		let real: string;
		try {
			real = await realpath(join(staticRoot, ...segments));
		} catch (error) {
			const code = errnoCode(error);
			if (code !== undefined && MISSING_CODES.includes(code)) {
				sendError(res, 404, "NOT_FOUND");
				return;
			}
			throw error;
		}
		if (!isInside(staticRoot, real)) {
			sendError(res, 404, "NOT_FOUND");
			return;
		}
		const info = await stat(real);
		if (!info.isFile() || info.size > MAX_ASSET_BYTES) {
			sendError(res, 404, "NOT_FOUND");
			return;
		}
		const data = await readFile(real);
		res.writeHead(200, {
			...BASE_HEADERS,
			"Content-Type": contentType,
			"Content-Length": data.length,
			"Content-Security-Policy": CONSOLE_CSP,
			"X-Frame-Options": "DENY",
		});
		res.end(data);
	};

	/* ---- dispatch ---- */

	const handle = async (
		req: IncomingMessage,
		res: ServerResponse,
	): Promise<void> => {
		const rejection = sameOriginOnly(req);
		if (rejection !== null) {
			sendError(res, 403, rejection);
			return;
		}
		const target = req.url ?? "";
		if (!target.startsWith("/")) {
			sendError(res, 400, "BAD_REQUEST");
			return;
		}
		const split = target.indexOf("?");
		const path = split === -1 ? target : target.slice(0, split);
		const query = split === -1 ? "" : target.slice(split + 1);
		if (path === "/api" || path.startsWith("/api/")) {
			await handleApi(req, res, path, query);
		} else {
			await handleStatic(req, res, path);
		}
	};

	const server = createServer(
		{
			headersTimeout: 10_000,
			requestTimeout: 15_000,
			keepAliveTimeout: 5_000,
			maxHeaderSize: 16 * 1024,
		},
		(req, res) => {
			handle(req, res).catch((error: unknown) => {
				reportError(error);
				if (res.headersSent) {
					res.destroy();
				} else {
					sendError(res, 500, "INTERNAL", { Connection: "close" });
				}
			});
		},
	);

	await new Promise<void>((resolve, reject) => {
		const failed = (error: Error): void => {
			reject(
				new ControlApiError(
					"LISTEN_FAILED",
					`cannot listen: ${error.message}`,
					{
						cause: error,
					},
				),
			);
		};
		server.once("error", failed);
		server.listen(
			{ host: CONTROL_API_LOOPBACK_HOST, port: requestedPort, exclusive: true },
			() => {
				server.off("error", failed);
				resolve();
			},
		);
	}).catch((error: unknown) => {
		clearInterval(heartbeat);
		throw error;
	});
	server.on("error", reportError);

	const address = server.address();
	if (address === null || typeof address === "string") {
		clearInterval(heartbeat);
		server.close();
		throw new ControlApiError("LISTEN_FAILED", "listener has no TCP address");
	}
	const port = address.port;
	allowedAuthorities = new Set([
		`${CONTROL_API_LOOPBACK_HOST}:${port}`,
		`localhost:${port}`,
	]);
	allowedOrigins = new Set([
		`http://${CONTROL_API_LOOPBACK_HOST}:${port}`,
		`http://localhost:${port}`,
	]);

	let closing: Promise<void> | undefined;
	const shutdown = async (): Promise<void> => {
		shuttingDown = true;
		clearInterval(heartbeat);
		for (const subscriber of [...subscribers]) {
			subscribers.delete(subscriber);
			subscriber.res.end();
		}
		const stopped = new Promise<void>((resolve, reject) => {
			server.close((error) => {
				if (error === undefined) resolve();
				else reject(error);
			});
		});
		server.closeIdleConnections();
		const force = setTimeout(() => {
			server.closeAllConnections();
		}, FORCE_CLOSE_MS);
		force.unref();
		try {
			await stopped;
		} finally {
			clearTimeout(force);
		}
	};

	return {
		host: CONTROL_API_LOOPBACK_HOST,
		port,
		publish(event: ControlEvent): void {
			broadcast(eventFrame(event));
		},
		subscriberCount: () => subscribers.size,
		close(): Promise<void> {
			closing ??= shutdown();
			return closing;
		},
	};
}
