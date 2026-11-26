/**
 * Local telemetry for the host (SYSTEM_ARCHITECTURE Target 1, Phase 15-03).
 *
 * Two outputs, both strictly bounded and both unable to affect a dispatch:
 *
 * - A Prometheus text exposition (`formatPrometheusMetrics`). Labels come from
 *   closed enums only (`decision`, `layer`, histogram `le`). Tool names,
 *   arguments, server ids and request ids are never labels.
 * - An OTLP/HTTP JSON span exporter. It propagates a valid W3C version-00
 *   `traceparent` (non-zero trace id and span id) and ignores anything else.
 *   Spans wait in a bounded buffer that drops the oldest entry on overflow.
 *   Export failures and timeouts are counted, never thrown.
 *
 * With no endpoint configured the collector performs no network I/O and
 * buffers no spans.
 */
import { randomBytes } from "node:crypto";
import {
	type ClientRequest,
	request as httpRequest,
	type IncomingMessage,
	type RequestOptions,
} from "node:http";
import { request as httpsRequest } from "node:https";
import { isIP } from "node:net";
import type { ConnectionOptions } from "node:tls";
import {
	type Clock,
	DECISIONS,
	type Decision,
	type TlsPinConfig,
} from "../../core/src/contracts.js";
import { sanitizeTraceparent } from "../../core/src/events.js";
import { buildTlsConnectionOptions } from "./tls-pin.js";

export const PROMETHEUS_CONTENT_TYPE =
	"text/plain; version=0.0.4; charset=utf-8";

/** Fixed upper bounds, in milliseconds, of the dispatch duration histogram. */
export const DISPATCH_BUCKETS_MS = [
	1, 5, 10, 25, 50, 100, 250, 500, 1000, 5000,
] as const;

export const TELEMETRY_LAYERS = [
	"BOOT",
	"PROTOCOL",
	"ATTESTATION",
	"SCHEMA",
	"POLICY",
	"AUDIT",
] as const;
export type TelemetryLayer = (typeof TELEMETRY_LAYERS)[number];

export const DEFAULT_MAX_SPANS = 256;
export const DEFAULT_EXPORT_TIMEOUT_MS = 2000;
export const DEFAULT_AUTO_FLUSH_AT = 64;
export const OTLP_ENDPOINT_ENV = "AEGIS_OTLP_ENDPOINT";

const SPAN_NAME = "aegis.dispatch";
const SCOPE_NAME = "aegis-mcp";
const LOOPBACK_HOSTS: ReadonlySet<string> = new Set([
	"127.0.0.1",
	"localhost",
	"[::1]",
]);

export class TelemetryConfigError extends Error {
	constructor(message: string, options?: ErrorOptions) {
		super(message, options);
		this.name = "TelemetryConfigError";
	}
}

/* ------------------------------------------------------------------ */
/* traceparent                                                         */
/* ------------------------------------------------------------------ */

export interface ParsedTraceparent {
	readonly traceId: string;
	readonly parentSpanId: string;
	readonly traceFlags: string;
}

/**
 * Parses a W3C version-00 `traceparent`. Returns null for any other value,
 * including all-zero trace or span ids. Never fabricates an identifier.
 */
export function parseTraceparent(raw: unknown): ParsedTraceparent | null {
	const clean = sanitizeTraceparent(raw);
	if (clean === null) {
		return null;
	}
	const parts = clean.split("-");
	const [, traceId, parentSpanId, traceFlags] = parts;
	if (
		traceId === undefined ||
		parentSpanId === undefined ||
		traceFlags === undefined
	) {
		return null;
	}
	return { traceId, parentSpanId, traceFlags };
}

function randomHexId(bytes: number): string {
	for (;;) {
		const id = randomBytes(bytes).toString("hex");
		if (/[1-9a-f]/u.test(id)) {
			return id;
		}
	}
}

/* ------------------------------------------------------------------ */
/* Bounded JSON POST                                                   */
/* ------------------------------------------------------------------ */

export interface PostTarget {
	readonly url: URL;
	readonly tlsOptions: ConnectionOptions | null;
}

/**
 * Validates a collector endpoint. https is always allowed (pinned when a
 * `TlsPinConfig` is given, system roots otherwise). Plain http is allowed for
 * loopback hosts only. Credentials in the URL are refused.
 */
export function resolvePostTarget(
	endpoint: string,
	tls: TlsPinConfig | null | undefined,
): PostTarget {
	let url: URL;
	try {
		url = new URL(endpoint);
	} catch (error) {
		throw new TelemetryConfigError("endpoint is not a valid URL", {
			cause: error,
		});
	}
	if (url.username !== "" || url.password !== "") {
		throw new TelemetryConfigError("endpoint must not carry credentials");
	}
	if (url.protocol === "https:") {
		if (tls === undefined || tls === null) {
			return { url, tlsOptions: null };
		}
		if (new URL(tls.origin).origin !== url.origin) {
			throw new TelemetryConfigError("TLS pin origin does not match endpoint");
		}
		const servername = isIP(url.hostname) === 0 ? url.hostname : undefined;
		return { url, tlsOptions: buildTlsConnectionOptions(tls, servername) };
	}
	if (url.protocol !== "http:") {
		throw new TelemetryConfigError("endpoint must use http or https");
	}
	if (!LOOPBACK_HOSTS.has(url.hostname)) {
		throw new TelemetryConfigError("plain http is allowed for loopback only");
	}
	if (tls !== undefined && tls !== null) {
		throw new TelemetryConfigError("TLS pin requires an https endpoint");
	}
	return { url, tlsOptions: null };
}

/**
 * Posts JSON with a hard wall-clock timeout. The returned promise never
 * rejects: it resolves true for a 2xx reply and false for every failure,
 * timeout, TLS rejection or abort.
 */
export class JsonPoster {
	readonly #aborts = new Set<() => void>();

	post(target: PostTarget, body: string, timeoutMs: number): Promise<boolean> {
		return new Promise<boolean>((resolve) => {
			let settled = false;
			let request: ClientRequest | null = null;
			let timer: NodeJS.Timeout | null = null;
			const finish = (ok: boolean): void => {
				if (settled) {
					return;
				}
				settled = true;
				if (timer !== null) {
					clearTimeout(timer);
				}
				this.#aborts.delete(abort);
				resolve(ok);
			};
			const abort = (): void => {
				finish(false);
				request?.destroy();
			};
			this.#aborts.add(abort);
			timer = setTimeout(abort, timeoutMs);

			const { url } = target;
			const secure = url.protocol === "https:";
			const options: RequestOptions = {
				hostname: url.hostname.replace(/^\[|\]$/gu, ""),
				path: `${url.pathname}${url.search}`,
				method: "POST",
				agent: false,
				...(url.port === "" ? {} : { port: Number(url.port) }),
				headers: {
					"content-type": "application/json",
					"content-length": Buffer.byteLength(body),
					connection: "close",
				},
			};
			const onResponse = (response: IncomingMessage): void => {
				const status = response.statusCode ?? 0;
				response.on("error", () => finish(false));
				response.on("end", () => finish(status >= 200 && status < 300));
				response.resume();
			};
			try {
				request = secure
					? httpsRequest(
							{ ...options, ...(target.tlsOptions ?? {}) },
							onResponse,
						)
					: httpRequest(options, onResponse);
				request.on("error", () => finish(false));
				request.end(body);
			} catch {
				finish(false);
			}
		});
	}

	/** Aborts every in-flight request; each resolves false. */
	abortAll(): void {
		for (const abort of [...this.#aborts]) {
			abort();
		}
	}
}

/* ------------------------------------------------------------------ */
/* Collector                                                           */
/* ------------------------------------------------------------------ */

export interface TelemetryOptions {
	/** OTLP/HTTP base URL for traces. Empty or unset disables export. */
	readonly otlpEndpoint?: string;
	readonly tls?: TlsPinConfig;
	readonly clock?: Clock;
	readonly maxSpans?: number;
	readonly timeoutMs?: number;
	readonly autoFlushAt?: number;
	readonly serviceName?: string;
}

export interface DispatchObservation {
	readonly decision: Decision;
	readonly layer: TelemetryLayer;
	readonly durationMs: number;
	readonly traceparent?: unknown;
}

export interface TelemetryStats {
	readonly bufferedSpans: number;
	readonly droppedSpans: number;
	readonly exportedSpans: number;
	readonly failedSpans: number;
}

export interface TelemetryCollector {
	/** Counts one decision. Returns false for a value outside the enums. */
	recordDecision(decision: Decision, layer: TelemetryLayer): boolean;
	/** Adds one histogram sample. Returns false for a negative or non-finite value. */
	observeDispatchDuration(durationMs: number): boolean;
	setActiveChildren(count: number): boolean;
	addArchiveSegments(count?: number): boolean;
	/** Buffers one span. A no-op when no endpoint is configured. */
	recordSpan(observation: DispatchObservation): void;
	/** Counter, histogram and span for one dispatch. */
	recordDispatch(observation: DispatchObservation): void;
	formatPrometheusMetrics(): string;
	/** Exports buffered spans. Never rejects. */
	flush(): Promise<void>;
	/** Aborts in-flight exports and stops accepting spans. */
	close(): Promise<void>;
	stats(): TelemetryStats;
}

interface BufferedSpan {
	readonly traceId: string;
	readonly spanId: string;
	readonly parentSpanId: string | null;
	readonly startNano: string;
	readonly endNano: string;
	readonly decision: Decision;
	readonly layer: TelemetryLayer;
}

const SYSTEM_CLOCK: Clock = {
	nowUtc: () => new Date().toISOString(),
	monotonicMs: () => performance.now(),
};

/** Reads the OTLP endpoint from `AEGIS_OTLP_ENDPOINT`; empty when unset. */
export function resolveOtlpEndpoint(
	env: Readonly<Record<string, string | undefined>>,
): string {
	return (env[OTLP_ENDPOINT_ENV] ?? "").trim();
}

const isDecision = (value: unknown): value is Decision =>
	DECISIONS.some((candidate) => candidate === value);

const isLayer = (value: unknown): value is TelemetryLayer =>
	TELEMETRY_LAYERS.some((candidate) => candidate === value);

const positiveInt = (value: number | undefined, fallback: number): number =>
	value !== undefined && Number.isInteger(value) && value > 0
		? value
		: fallback;

const toNano = (ms: number): string =>
	(BigInt(Math.round(ms)) * 1_000_000n).toString();

class Collector implements TelemetryCollector {
	readonly #clock: Clock;
	readonly #target: PostTarget | null;
	readonly #maxSpans: number;
	readonly #timeoutMs: number;
	readonly #autoFlushAt: number;
	readonly #serviceName: string;
	readonly #poster = new JsonPoster();
	readonly #pending = new Set<Promise<void>>();
	readonly #spans: BufferedSpan[] = [];
	readonly #decisions = new Map<string, number>();
	readonly #buckets: number[] = DISPATCH_BUCKETS_MS.map(() => 0);
	#durationCount = 0;
	#durationSum = 0;
	#activeChildren = 0;
	#archiveSegments = 0;
	#dropped = 0;
	#exported = 0;
	#failed = 0;
	#closed = false;

	constructor(options: TelemetryOptions) {
		this.#clock = options.clock ?? SYSTEM_CLOCK;
		const endpoint = (options.otlpEndpoint ?? "").trim();
		this.#target =
			endpoint === "" ? null : resolvePostTarget(endpoint, options.tls);
		this.#maxSpans = positiveInt(options.maxSpans, DEFAULT_MAX_SPANS);
		this.#timeoutMs = positiveInt(options.timeoutMs, DEFAULT_EXPORT_TIMEOUT_MS);
		this.#autoFlushAt = positiveInt(options.autoFlushAt, DEFAULT_AUTO_FLUSH_AT);
		this.#serviceName = options.serviceName ?? SCOPE_NAME;
	}

	recordDecision(decision: Decision, layer: TelemetryLayer): boolean {
		if (!isDecision(decision) || !isLayer(layer)) {
			return false;
		}
		const key = `${decision}|${layer}`;
		this.#decisions.set(key, (this.#decisions.get(key) ?? 0) + 1);
		return true;
	}

	observeDispatchDuration(durationMs: number): boolean {
		if (!Number.isFinite(durationMs) || durationMs < 0) {
			return false;
		}
		DISPATCH_BUCKETS_MS.forEach((bound, index) => {
			if (durationMs <= bound) {
				this.#buckets[index] = (this.#buckets[index] ?? 0) + 1;
			}
		});
		this.#durationCount += 1;
		this.#durationSum += durationMs;
		return true;
	}

	setActiveChildren(count: number): boolean {
		if (!Number.isInteger(count) || count < 0) {
			return false;
		}
		this.#activeChildren = count;
		return true;
	}

	addArchiveSegments(count = 1): boolean {
		if (!Number.isInteger(count) || count < 0) {
			return false;
		}
		this.#archiveSegments += count;
		return true;
	}

	recordSpan(observation: DispatchObservation): void {
		if (
			this.#target === null ||
			this.#closed ||
			!isDecision(observation.decision) ||
			!isLayer(observation.layer) ||
			!Number.isFinite(observation.durationMs) ||
			observation.durationMs < 0
		) {
			return;
		}
		const parent = parseTraceparent(observation.traceparent);
		const endMs = Date.parse(this.#clock.nowUtc());
		if (Number.isNaN(endMs)) {
			return;
		}
		if (this.#spans.length >= this.#maxSpans) {
			this.#spans.shift();
			this.#dropped += 1;
		}
		this.#spans.push({
			traceId: parent === null ? randomHexId(16) : parent.traceId,
			spanId: randomHexId(8),
			parentSpanId: parent === null ? null : parent.parentSpanId,
			startNano: toNano(endMs - observation.durationMs),
			endNano: toNano(endMs),
			decision: observation.decision,
			layer: observation.layer,
		});
		if (this.#spans.length >= this.#autoFlushAt) {
			void this.flush();
		}
	}

	recordDispatch(observation: DispatchObservation): void {
		this.recordDecision(observation.decision, observation.layer);
		this.observeDispatchDuration(observation.durationMs);
		this.recordSpan(observation);
	}

	formatPrometheusMetrics(): string {
		const lines: string[] = [
			"# HELP aegis_decisions_total Gateway decisions by decision and layer.",
			"# TYPE aegis_decisions_total counter",
		];
		for (const decision of DECISIONS) {
			for (const layer of TELEMETRY_LAYERS) {
				const value = this.#decisions.get(`${decision}|${layer}`) ?? 0;
				lines.push(
					`aegis_decisions_total{decision="${decision}",layer="${layer}"} ${value}`,
				);
			}
		}
		lines.push(
			"# HELP aegis_dispatch_duration_ms Dispatch duration in milliseconds.",
			"# TYPE aegis_dispatch_duration_ms histogram",
		);
		DISPATCH_BUCKETS_MS.forEach((bound, index) => {
			lines.push(
				`aegis_dispatch_duration_ms_bucket{le="${bound}"} ${this.#buckets[index] ?? 0}`,
			);
		});
		lines.push(
			`aegis_dispatch_duration_ms_bucket{le="+Inf"} ${this.#durationCount}`,
			`aegis_dispatch_duration_ms_sum ${this.#durationSum}`,
			`aegis_dispatch_duration_ms_count ${this.#durationCount}`,
			"# HELP aegis_active_children Child processes currently running.",
			"# TYPE aegis_active_children gauge",
			`aegis_active_children ${this.#activeChildren}`,
			"# HELP aegis_archive_segments_total Audit archive segments written.",
			"# TYPE aegis_archive_segments_total counter",
			`aegis_archive_segments_total ${this.#archiveSegments}`,
		);
		return `${lines.join("\n")}\n`;
	}

	flush(): Promise<void> {
		const target = this.#target;
		if (target === null || this.#closed || this.#spans.length === 0) {
			return Promise.resolve();
		}
		const batch = this.#spans.splice(0);
		const task = this.#poster
			.post(target, JSON.stringify(this.#payload(batch)), this.#timeoutMs)
			.then((ok) => {
				if (ok) {
					this.#exported += batch.length;
				} else {
					this.#failed += batch.length;
				}
			})
			.finally(() => {
				this.#pending.delete(task);
			});
		this.#pending.add(task);
		return task;
	}

	async close(): Promise<void> {
		this.#closed = true;
		this.#poster.abortAll();
		await Promise.all([...this.#pending]);
		this.#spans.length = 0;
	}

	stats(): TelemetryStats {
		return {
			bufferedSpans: this.#spans.length,
			droppedSpans: this.#dropped,
			exportedSpans: this.#exported,
			failedSpans: this.#failed,
		};
	}

	#payload(batch: readonly BufferedSpan[]): unknown {
		const text = (key: string, value: string) => ({
			key,
			value: { stringValue: value },
		});
		return {
			resourceSpans: [
				{
					resource: { attributes: [text("service.name", this.#serviceName)] },
					scopeSpans: [
						{
							scope: { name: SCOPE_NAME },
							spans: batch.map((span) => ({
								traceId: span.traceId,
								spanId: span.spanId,
								...(span.parentSpanId === null
									? {}
									: { parentSpanId: span.parentSpanId }),
								name: SPAN_NAME,
								kind: 1,
								startTimeUnixNano: span.startNano,
								endTimeUnixNano: span.endNano,
								attributes: [
									text("aegis.decision", span.decision),
									text("aegis.layer", span.layer),
								],
							})),
						},
					],
				},
			],
		};
	}
}

export function createTelemetryCollector(
	options: TelemetryOptions = {},
): TelemetryCollector {
	return new Collector(options);
}
