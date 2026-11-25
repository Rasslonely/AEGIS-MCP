/**
 * Real remote Streamable HTTP / SSE client (SYSTEM_ARCHITECTURE Target 1,
 * Phase 13-02). One client talks to one pinned https origin.
 *
 * Transport. The client opens its own TLS socket with `tls.connect` and the
 * pinned options from `tls-pin.ts`, waits for `secureConnect`, and only then
 * hands that socket to `https.request` through `createConnection`. No byte of
 * the request is written before the chain, hostname and SPKI pin have all
 * passed. No `fetch`, no global agent and no proxy agent is involved, so
 * `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (and their lowercase forms) and
 * `NODE_USE_ENV_PROXY` cannot redirect the connection.
 *
 * Outcome classification. A failure before the request is written throws
 * `UpstreamNotSentError` (the gateway records FAILED); its `cause` is an
 * `UpstreamHttpError` with `outcomeUnknown: false`. A failure after the
 * request is written throws `UpstreamHttpError` with `outcomeUnknown: true`
 * (the gateway records OUTCOME_UNKNOWN). Nothing is ever retried here.
 *
 * Response policy. Every 3xx is rejected without following. Any `Set-Cookie`
 * is rejected, no cookie is stored and no `Cookie` header is ever sent.
 * JSON and SSE bodies are capped at 1 MiB cumulatively and the socket is
 * destroyed on overflow. Downstream `Authorization` and
 * `Proxy-Authorization` are dropped; only the per-server upstream credential
 * given at construction is sent.
 *
 * Circuit breaker. `failureThreshold` consecutive transport failures
 * (timeout, socket error, TLS or pin failure) open the circuit for
 * `cooldownMs`. After the cooldown one request flagged `isReadOnlyProbe` is
 * admitted; success closes the circuit and failure reopens it. Every other
 * call is refused before connecting.
 *
 * Messages are fixed strings and never include response or credential bytes.
 */
import { Buffer } from "node:buffer";
import type { ClientRequest, IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import {
	type ConnectionOptions,
	type TLSSocket,
	connect as tlsConnect,
} from "node:tls";
import type { Clock, Revision } from "../../core/src/contracts.js";
import { REVISIONS, type TlsPinConfig } from "../../core/src/contracts.js";
import {
	LEGACY_ACCEPT,
	LEGACY_REVISION,
	PROTOCOL_VERSION_HEADER,
	SESSION_HEADER,
} from "../../core/src/legacy.js";
import {
	decodeHeaderValue,
	encodeHeaderValue,
	filterForwardedHeaders,
	type HeaderInput,
	MODERN_ACCEPT,
	MODERN_REVISION,
	type ModernHttpResponse,
	type ModernPost,
} from "../../core/src/modern.js";
import {
	MAX_RESPONSE_BYTES,
	MAX_UPSTREAM_TIMEOUT_MS,
	UpstreamNotSentError,
} from "./gateway.js";
import {
	MAX_SSE_STREAM_BYTES,
	SseError,
	type SseEvent,
	SseParser,
} from "./sse.js";
import { buildTlsConnectionOptions, TlsPinError } from "./tls-pin.js";

export const DEFAULT_UPSTREAM_TIMEOUT_MS = 30_000;
export const DEFAULT_FAILURE_THRESHOLD = 3;
export const DEFAULT_CIRCUIT_COOLDOWN_MS = 30_000;

const ERROR_MESSAGES = {
	REDIRECT_REJECTED:
		"upstream answered with a redirect, which is never followed",
	COOKIE_REJECTED: "upstream tried to set a cookie, which is never stored",
	RESPONSE_TOO_LARGE: "upstream response exceeds the cumulative byte cap",
	TIMEOUT: "upstream did not finish in time",
	CIRCUIT_OPEN: "upstream circuit breaker is open",
	TRANSPORT_ERROR: "upstream transport failed",
	INVALID_REQUEST: "upstream request or client option is invalid",
	TLS_PIN_FAILED: "upstream TLS verification or pin check failed",
} as const;

export type UpstreamHttpErrorCode = keyof typeof ERROR_MESSAGES;

export class UpstreamHttpError extends Error {
	readonly code: UpstreamHttpErrorCode;
	/** True when the request may already have reached the upstream. */
	readonly outcomeUnknown: boolean;

	constructor(
		code: UpstreamHttpErrorCode,
		outcomeUnknown: boolean,
		options?: ErrorOptions,
	) {
		super(`${code}: ${ERROR_MESSAGES[code]}`, options);
		this.name = "UpstreamHttpError";
		this.code = code;
		this.outcomeUnknown = outcomeUnknown;
	}
}

export interface UpstreamHttpClientOptions {
	readonly tlsPin: TlsPinConfig;
	readonly revision: Revision;
	readonly clock: Clock;
	/** Whole-exchange deadline in milliseconds. Default 30 000. */
	readonly timeoutMs?: number;
	/** Consecutive transport failures that open the circuit. Default 3. */
	readonly failureThreshold?: number;
	/** How long the circuit stays open, in milliseconds. Default 30 000. */
	readonly cooldownMs?: number;
	/** The only credential sent upstream, as a full `Authorization` value. */
	readonly upstreamAuthorization?: string;
}

export interface UpstreamHttpRequest {
	/** JSON-RPC method, carried as `Mcp-Method` on the 2026-07-28 era. */
	readonly method: string;
	/** Tool, prompt or resource name for `Mcp-Name`; 2026-07-28 only. */
	readonly name?: string | null;
	/** Serialized JSON-RPC message. */
	readonly body: string;
	/** Downstream headers. Credentials, hop-by-hop and `Mcp-*` are dropped. */
	readonly headers?: HeaderInput;
	/** Already mirrored `Mcp-Param-*` headers; 2026-07-28 only. */
	readonly paramHeaders?: HeaderInput;
	/** Upstream session id; 2025-11-25 only. */
	readonly sessionId?: string;
	/** Marks a read-only discovery call that may probe a half-open circuit. */
	readonly isReadOnlyProbe?: boolean;
	/** Aborted when the caller stops waiting. */
	readonly signal?: AbortSignal;
}

export type UpstreamBodyKind = "json" | "sse" | "other";

export interface UpstreamHttpResponse {
	readonly status: number;
	/** Lowercase header names; repeated fields are joined with `, `. */
	readonly headers: Readonly<Record<string, string>>;
	readonly kind: UpstreamBodyKind;
	/** The JSON text, or for SSE the data of the final event. */
	readonly body: string;
	/** Every SSE event in order; empty for other kinds. */
	readonly events: readonly SseEvent[];
	/** True when an SSE stream ended before its last blank line. */
	readonly truncated: boolean;
}

export type CircuitState = "closed" | "open" | "half-open";

export interface UpstreamHttpClient {
	request(request: UpstreamHttpRequest): Promise<UpstreamHttpResponse>;
	/** `ModernTransport`-compatible entry point for built modern posts. */
	send(post: ModernPost): Promise<ModernHttpResponse>;
	circuitState(): CircuitState;
}

const COUNTED_FAILURES: ReadonlySet<UpstreamHttpErrorCode> = new Set([
	"TIMEOUT",
	"TRANSPORT_ERROR",
	"TLS_PIN_FAILED",
]);

/** Headers the client never copies from downstream, whatever the case. */
const NEVER_FORWARDED: ReadonlySet<string> = new Set([
	"cookie",
	"set-cookie",
	"authorization",
	"proxy-authorization",
	"content-length",
	"transfer-encoding",
	"host",
	"connection",
]);

const TLS_FAILURE_CODE =
	/^(ERR_TLS_|ERR_SSL_|ERR_OSSL_|CERT_|UNABLE_TO_|DEPTH_ZERO_|SELF_SIGNED_|HOSTNAME_MISMATCH)/;
const VISIBLE_ASCII = /^[\x21-\x7e]+$/;
const FIELD_TEXT = /^[\x20-\x7e]+$/;
const PARAM_PREFIX = "mcp-param-";

function notSent(code: UpstreamHttpErrorCode, cause?: unknown) {
	return new UpstreamNotSentError(`${code}: ${ERROR_MESSAGES[code]}`, {
		cause: new UpstreamHttpError(code, false, { cause }),
	});
}

function circuitCodeOf(error: unknown): UpstreamHttpErrorCode | null {
	const inner =
		error instanceof UpstreamNotSentError &&
		error.cause instanceof UpstreamHttpError
			? error.cause
			: error;
	return inner instanceof UpstreamHttpError ? inner.code : null;
}

function isTlsFailure(error: unknown): boolean {
	if (error instanceof TlsPinError) {
		return true;
	}
	const code = (error as { code?: unknown } | null)?.code;
	return typeof code === "string" && TLS_FAILURE_CODE.test(code);
}

function isPositiveInteger(value: unknown, max: number): value is number {
	return (
		Number.isSafeInteger(value) &&
		(value as number) >= 1 &&
		(value as number) <= max
	);
}

function findHeader(headers: HeaderInput, name: string): string | undefined {
	for (const [key, value] of Object.entries(headers)) {
		if (key.toLowerCase() === name) {
			return value;
		}
	}
	return undefined;
}

function mediaType(contentType: string | undefined): string {
	if (contentType === undefined) {
		return "";
	}
	return (contentType.split(";")[0] ?? "").trim().toLowerCase();
}

function flattenHeaders(raw: IncomingMessage["headers"]) {
	const out: Record<string, string> = {};
	for (const [name, value] of Object.entries(raw)) {
		if (value !== undefined) {
			out[name] = Array.isArray(value) ? value.join(", ") : value;
		}
	}
	return out;
}

function sseFailureCode(error: unknown): UpstreamHttpErrorCode {
	if (error instanceof SseError) {
		if (error.code === "STREAM_TOO_LARGE") {
			return "RESPONSE_TOO_LARGE";
		}
		if (error.code === "DEADLINE_EXCEEDED") {
			return "TIMEOUT";
		}
	}
	return "TRANSPORT_ERROR";
}

interface Prepared {
	readonly host: string;
	readonly port: number;
	readonly path: string;
	readonly servername: string | undefined;
	readonly headers: Record<string, string>;
	readonly payload: Buffer;
}

class Client implements UpstreamHttpClient {
	readonly #revision: Revision;
	readonly #clock: Clock;
	readonly #timeoutMs: number;
	readonly #threshold: number;
	readonly #cooldownMs: number;
	readonly #authorization: string | undefined;
	readonly #connection: ConnectionOptions;
	readonly #url: URL;
	readonly #host: string;
	readonly #port: number;
	readonly #servername: string | undefined;

	#failures = 0;
	#openedAtMs: number | null = null;
	#probeInFlight = false;

	constructor(options: UpstreamHttpClientOptions) {
		const timeoutMs = options.timeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
		const threshold = options.failureThreshold ?? DEFAULT_FAILURE_THRESHOLD;
		const cooldownMs = options.cooldownMs ?? DEFAULT_CIRCUIT_COOLDOWN_MS;
		const authorization = options.upstreamAuthorization;
		if (
			!REVISIONS.includes(options.revision) ||
			typeof options.clock !== "object" ||
			options.clock === null ||
			typeof options.clock.monotonicMs !== "function" ||
			!isPositiveInteger(timeoutMs, MAX_UPSTREAM_TIMEOUT_MS) ||
			!isPositiveInteger(threshold, 1_000) ||
			!isPositiveInteger(cooldownMs, Number.MAX_SAFE_INTEGER) ||
			(authorization !== undefined &&
				(typeof authorization !== "string" || !FIELD_TEXT.test(authorization)))
		) {
			throw new UpstreamHttpError("INVALID_REQUEST", false);
		}
		this.#connection = buildTlsConnectionOptions(options.tlsPin);
		this.#url = this.#parseOrigin(options.tlsPin.origin);
		this.#host = this.#url.hostname.replace(/^\[|\]$/g, "");
		this.#port = this.#url.port === "" ? 443 : Number(this.#url.port);
		this.#servername = isIP(this.#host) === 0 ? this.#host : undefined;
		this.#revision = options.revision;
		this.#clock = options.clock;
		this.#timeoutMs = timeoutMs;
		this.#threshold = threshold;
		this.#cooldownMs = cooldownMs;
		this.#authorization = authorization;
	}

	#parseOrigin(origin: string): URL {
		try {
			const url = new URL(origin);
			if (
				url.protocol !== "https:" ||
				url.username !== "" ||
				url.password !== ""
			) {
				throw new UpstreamHttpError("INVALID_REQUEST", false);
			}
			return url;
		} catch (error) {
			if (error instanceof UpstreamHttpError) {
				throw error;
			}
			throw new UpstreamHttpError("INVALID_REQUEST", false, { cause: error });
		}
	}

	circuitState(): CircuitState {
		if (this.#openedAtMs === null) {
			return "closed";
		}
		return this.#clock.monotonicMs() - this.#openedAtMs < this.#cooldownMs
			? "open"
			: "half-open";
	}

	async send(post: ModernPost): Promise<ModernHttpResponse> {
		let name: string | null = null;
		let method: string | undefined;
		const params: Record<string, string> = {};
		try {
			method = findHeader(post.headers, "mcp-method");
			const encodedName = findHeader(post.headers, "mcp-name");
			name = encodedName === undefined ? null : decodeHeaderValue(encodedName);
			for (const [key, value] of Object.entries(post.headers)) {
				if (key.toLowerCase().startsWith(PARAM_PREFIX)) {
					params[key] = value;
				}
			}
		} catch (error) {
			throw notSent("INVALID_REQUEST", error);
		}
		if (method === undefined) {
			throw notSent("INVALID_REQUEST");
		}
		const response = await this.request({
			method,
			name,
			body: post.body,
			headers: post.headers,
			paramHeaders: params,
		});
		return {
			status: response.status,
			headers: response.headers,
			body: response.body,
		};
	}

	async request(request: UpstreamHttpRequest): Promise<UpstreamHttpResponse> {
		const prepared = this.#prepare(request);
		if (request.signal?.aborted === true) {
			throw notSent("TRANSPORT_ERROR", request.signal.reason);
		}
		const probe = this.#admit(request.isReadOnlyProbe === true);
		try {
			const response = await this.#exchange(prepared, request.signal);
			this.#recordHealthy();
			return response;
		} catch (error) {
			const code = circuitCodeOf(error);
			if (code !== null && COUNTED_FAILURES.has(code)) {
				this.#recordFailure(probe);
			} else {
				this.#recordHealthy();
			}
			throw error;
		}
	}

	#admit(isProbe: boolean): boolean {
		if (this.#openedAtMs === null) {
			return false;
		}
		const elapsed = this.#clock.monotonicMs() - this.#openedAtMs;
		if (elapsed < this.#cooldownMs || !isProbe || this.#probeInFlight) {
			throw notSent("CIRCUIT_OPEN");
		}
		this.#probeInFlight = true;
		return true;
	}

	#recordHealthy(): void {
		this.#failures = 0;
		this.#openedAtMs = null;
		this.#probeInFlight = false;
	}

	#recordFailure(probe: boolean): void {
		if (probe) {
			this.#probeInFlight = false;
			this.#openedAtMs = this.#clock.monotonicMs();
			return;
		}
		this.#failures += 1;
		if (this.#failures >= this.#threshold) {
			this.#openedAtMs = this.#clock.monotonicMs();
		}
	}

	#prepare(request: UpstreamHttpRequest): Prepared {
		const modern = this.#revision === MODERN_REVISION;
		const payload = Buffer.from(
			typeof request.body === "string" ? request.body : "",
			"utf8",
		);
		const name = request.name ?? null;
		const invalid =
			typeof request.body !== "string" ||
			payload.byteLength > MAX_RESPONSE_BYTES ||
			typeof request.method !== "string" ||
			!FIELD_TEXT.test(request.method) ||
			(!modern && (name !== null || request.paramHeaders !== undefined)) ||
			(modern && request.sessionId !== undefined) ||
			(request.sessionId !== undefined &&
				!VISIBLE_ASCII.test(request.sessionId));
		if (invalid) {
			throw notSent("INVALID_REQUEST");
		}
		const merged = new Map<string, [string, string]>();
		const put = (headerName: string, value: string): void => {
			merged.set(headerName.toLowerCase(), [headerName, value]);
		};
		for (const [headerName, value] of Object.entries(
			filterForwardedHeaders(request.headers ?? {}),
		)) {
			if (!NEVER_FORWARDED.has(headerName.toLowerCase())) {
				put(headerName, value);
			}
		}
		for (const [headerName, value] of Object.entries(
			request.paramHeaders ?? {},
		)) {
			if (!headerName.toLowerCase().startsWith(PARAM_PREFIX)) {
				throw notSent("INVALID_REQUEST");
			}
			put(headerName, value);
		}
		put("Host", this.#url.host);
		put("Content-Type", "application/json");
		put("Content-Length", String(payload.byteLength));
		put("Connection", "close");
		if (modern) {
			put("Accept", MODERN_ACCEPT);
			put(PROTOCOL_VERSION_HEADER, MODERN_REVISION);
			put("Mcp-Method", request.method);
			if (name !== null) {
				put("Mcp-Name", encodeHeaderValue(name));
			}
		} else {
			put("Accept", LEGACY_ACCEPT);
			put(PROTOCOL_VERSION_HEADER, LEGACY_REVISION);
			if (request.sessionId !== undefined) {
				put(SESSION_HEADER, request.sessionId);
			}
		}
		if (this.#authorization !== undefined) {
			put("Authorization", this.#authorization);
		}
		return {
			host: this.#host,
			port: this.#port,
			path: `${this.#url.pathname}${this.#url.search}`,
			servername: this.#servername,
			headers: Object.fromEntries(merged.values()),
			payload,
		};
	}

	#exchange(
		prepared: Prepared,
		signal: AbortSignal | undefined,
	): Promise<UpstreamHttpResponse> {
		return new Promise<UpstreamHttpResponse>((resolve, reject) => {
			let settled = false;
			let dispatched = false;
			let outgoing: ClientRequest | undefined;
			let incoming: IncomingMessage | undefined;
			let timer: NodeJS.Timeout | undefined;

			const socket: TLSSocket = tlsConnect({
				...this.#connection,
				host: prepared.host,
				port: prepared.port,
				...(prepared.servername === undefined
					? {}
					: { servername: prepared.servername }),
			});

			const teardown = (): void => {
				clearTimeout(timer);
				signal?.removeEventListener("abort", onAbort);
				incoming?.destroy();
				outgoing?.destroy();
				socket.destroy();
			};
			const fail = (code: UpstreamHttpErrorCode, cause?: unknown): void => {
				if (settled) {
					return;
				}
				settled = true;
				teardown();
				reject(
					dispatched
						? new UpstreamHttpError(code, true, { cause })
						: notSent(code, cause),
				);
			};
			const succeed = (response: UpstreamHttpResponse): void => {
				if (settled) {
					return;
				}
				settled = true;
				teardown();
				resolve(response);
			};
			const failTransport = (error: unknown): void => {
				fail(
					!dispatched && isTlsFailure(error)
						? "TLS_PIN_FAILED"
						: "TRANSPORT_ERROR",
					error,
				);
			};
			const onAbort = (): void => fail("TRANSPORT_ERROR", signal?.reason);

			timer = setTimeout(() => fail("TIMEOUT"), this.#timeoutMs);
			signal?.addEventListener("abort", onAbort, { once: true });
			socket.on("error", failTransport);
			socket.once("close", () => {
				if (incoming === undefined) {
					fail("TRANSPORT_ERROR");
				}
			});

			const onResponse = (response: IncomingMessage): void => {
				incoming = response;
				this.#readResponse(response, fail, succeed);
			};

			socket.once("secureConnect", () => {
				if (settled) {
					return;
				}
				try {
					outgoing = httpsRequest({
						createConnection: () => socket,
						host: prepared.host,
						port: prepared.port,
						path: prepared.path,
						method: "POST",
						headers: prepared.headers,
					});
				} catch (error) {
					fail("INVALID_REQUEST", error);
					return;
				}
				outgoing.on("error", failTransport);
				outgoing.on("response", onResponse);
				dispatched = true;
				outgoing.end(prepared.payload);
			});
		});
	}

	#readResponse(
		response: IncomingMessage,
		fail: (code: UpstreamHttpErrorCode, cause?: unknown) => void,
		succeed: (response: UpstreamHttpResponse) => void,
	): void {
		const status = response.statusCode ?? 0;
		if (status >= 300 && status < 400) {
			fail("REDIRECT_REJECTED");
			return;
		}
		if (response.headers["set-cookie"] !== undefined) {
			fail("COOKIE_REJECTED");
			return;
		}
		const declared = Number(response.headers["content-length"]);
		if (Number.isFinite(declared) && declared > MAX_RESPONSE_BYTES) {
			fail("RESPONSE_TOO_LARGE");
			return;
		}
		const headers = flattenHeaders(response.headers);
		const type = mediaType(headers["content-type"]);
		let ended = false;
		response.on("error", (error) => fail("TRANSPORT_ERROR", error));
		response.on("close", () => {
			if (!ended) {
				fail("TRANSPORT_ERROR");
			}
		});
		if (type === "text/event-stream") {
			this.#readSse(response, headers, status, fail, succeed, () => {
				ended = true;
			});
			return;
		}
		const chunks: Buffer[] = [];
		let total = 0;
		response.on("data", (chunk: Buffer) => {
			total += chunk.byteLength;
			if (total > MAX_RESPONSE_BYTES) {
				fail("RESPONSE_TOO_LARGE");
				return;
			}
			chunks.push(chunk);
		});
		response.on("end", () => {
			ended = true;
			if (!response.complete) {
				fail("TRANSPORT_ERROR");
				return;
			}
			let body: string;
			try {
				body = new TextDecoder("utf-8", { fatal: true }).decode(
					Buffer.concat(chunks),
				);
			} catch (error) {
				fail("TRANSPORT_ERROR", error);
				return;
			}
			succeed({
				status,
				headers,
				kind:
					type === "application/json" || type.endsWith("+json")
						? "json"
						: "other",
				body,
				events: [],
				truncated: false,
			});
		});
	}

	#readSse(
		response: IncomingMessage,
		headers: Record<string, string>,
		status: number,
		fail: (code: UpstreamHttpErrorCode, cause?: unknown) => void,
		succeed: (response: UpstreamHttpResponse) => void,
		markEnded: () => void,
	): void {
		const parser = new SseParser({
			clock: this.#clock,
			timeoutMs: this.#timeoutMs,
			maxBytes: MAX_SSE_STREAM_BYTES,
		});
		const events: SseEvent[] = [];
		response.on("data", (chunk: Buffer) => {
			try {
				for (const event of parser.push(chunk)) {
					events.push(event);
				}
			} catch (error) {
				fail(sseFailureCode(error), error);
			}
		});
		response.on("end", () => {
			markEnded();
			if (!response.complete) {
				fail("TRANSPORT_ERROR");
				return;
			}
			try {
				const tail = parser.finish();
				for (const event of tail.events) {
					events.push(event);
				}
				succeed({
					status,
					headers,
					kind: "sse",
					body: events.at(-1)?.data ?? "",
					events,
					truncated: tail.truncated,
				});
			} catch (error) {
				fail(sseFailureCode(error), error);
			}
		});
	}
}

export function createUpstreamHttpClient(
	options: UpstreamHttpClientOptions,
): UpstreamHttpClient {
	return new Client(options);
}
