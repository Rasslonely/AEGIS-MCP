/**
 * Optional SIEM sink for security events (SYSTEM_ARCHITECTURE Target 1,
 * Phase 15-03).
 *
 * Every event is projected onto the closed `SecurityEvent` field set and
 * scrubbed at `emit` time, so the queue, the files and the wire only ever see
 * redacted data. Raw arguments, tokens, authorization headers and key
 * material have no path out of this module.
 *
 * `emit` is synchronous and never throws. A bounded queue drops the oldest
 * entry on overflow and counts it. Delivery runs on `setImmediate` and every
 * network request has a hard timeout. `flush` waits for the queue to empty;
 * `close` aborts in-flight requests so no handle outlives the sink.
 *
 * Modes: DISABLED (no I/O, no timers), JSONL (owner-only NDJSON file),
 * SYSLOG (RFC 5424 lines to a callback or UDP), WEBHOOK (JSON batch over
 * pinned https, or loopback http).
 */
import { createSocket, type Socket as UdpSocket } from "node:dgram";
import { appendFile, mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import type { SecurityEvent } from "../../core/src/artifacts.js";
import type { Decision, TlsPinConfig } from "../../core/src/contracts.js";
import {
	REDACTED_SENSITIVE_REASON,
	sanitizeReason,
	sanitizeTraceparent,
} from "../../core/src/events.js";
import { scanValue } from "../../core/src/scan.js";
import { JsonPoster, type PostTarget, resolvePostTarget } from "./telemetry.js";

export const SIEM_SINK_MODES = [
	"DISABLED",
	"JSONL",
	"SYSLOG",
	"WEBHOOK",
] as const;
export type SiemSinkMode = (typeof SIEM_SINK_MODES)[number];

export const SIEM_MODE_ENV = "AEGIS_SIEM_MODE";
export const DEFAULT_MAX_QUEUE_SIZE = 512;
export const DEFAULT_BATCH_SIZE = 64;
export const DEFAULT_WEBHOOK_TIMEOUT_MS = 2000;
export const SYSLOG_APP_NAME = "aegis-mcp";

/** RFC 5424 facility 13 (log audit). */
const SYSLOG_FACILITY = 13;
const SEVERITY: Readonly<Record<Decision, number>> = {
	ALLOW: 6,
	REQUIRE_APPROVAL: 5,
	DENY: 4,
	QUARANTINE: 3,
};

const MAX_FIELD_CHARS = 512;

/** The only keys an emitted event may carry. */
const EVENT_KEYS = [
	"schemaVersion",
	"event_id",
	"logId",
	"seq",
	"contextId",
	"agentRunId",
	"serverId",
	"operationId",
	"occurredAtUtc",
	"layer",
	"decision",
	"reason",
	"method",
	"name",
	"payloadSha256",
	"traceparent",
	"scenario",
	"source_reference",
	"execution_mode",
	"is_real_interception",
	"latency_ms",
	"verification",
	"evidenceTier",
] as const;

export class SiemConfigError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "SiemConfigError";
	}
}

/** Reads `AEGIS_SIEM_MODE`. Unset or empty is DISABLED; an unknown value throws. */
export function resolveSiemSinkMode(
	env: Readonly<Record<string, string | undefined>>,
): SiemSinkMode {
	const raw = (env[SIEM_MODE_ENV] ?? "").trim().toUpperCase();
	if (raw === "") {
		return "DISABLED";
	}
	const mode = SIEM_SINK_MODES.find((candidate) => candidate === raw);
	if (mode === undefined) {
		throw new SiemConfigError(`${SIEM_MODE_ENV} is not a known SIEM mode`);
	}
	return mode;
}

/* ------------------------------------------------------------------ */
/* Redaction                                                           */
/* ------------------------------------------------------------------ */

function scrubString(text: string): string {
	if (text.length > MAX_FIELD_CHARS) {
		return REDACTED_SENSITIVE_REASON;
	}
	const findings = scanValue(text).findings;
	return findings.some((finding) => finding.category === "CREDENTIAL")
		? REDACTED_SENSITIVE_REASON
		: text;
}

/**
 * Closed-field projection of an event. Unknown properties (such as raw
 * `arguments`) are dropped, non-primitive values are dropped, `reason` goes
 * through the shared reason sanitizer, `traceparent` through the W3C check,
 * and every other string is replaced when it carries a credential.
 */
export function redactForSiem(event: SecurityEvent): Record<string, unknown> {
	const source = event as unknown as Readonly<Record<string, unknown>>;
	const out: Record<string, unknown> = {};
	for (const key of EVENT_KEYS) {
		if (!Object.hasOwn(source, key)) {
			continue;
		}
		const value = source[key];
		if (key === "reason") {
			out[key] =
				typeof value === "string" ? scrubString(sanitizeReason(value)) : null;
		} else if (key === "traceparent") {
			out[key] = sanitizeTraceparent(value);
		} else if (typeof value === "string") {
			out[key] = scrubString(value);
		} else if (
			value === null ||
			typeof value === "boolean" ||
			(typeof value === "number" && Number.isFinite(value))
		) {
			out[key] = value;
		}
	}
	return out;
}

/* ------------------------------------------------------------------ */
/* RFC 5424                                                            */
/* ------------------------------------------------------------------ */

export interface SyslogFormatOptions {
	readonly hostname?: string;
}

const RFC3339_UTC =
	/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$/u;
const SYSLOG_TOKEN = /^[\x21-\x7e]{1,255}$/u;

/**
 * `<PRI>1 TIMESTAMP HOSTNAME aegis-mcp - MSGID - JSON`, one line. The JSON is
 * the redacted projection, so the line carries no raw arguments or secrets.
 */
export function formatRfc5424Syslog(
	event: SecurityEvent,
	options: SyslogFormatOptions = {},
): string {
	const redacted = redactForSiem(event);
	return formatRedactedSyslog(redacted, options);
}

function formatRedactedSyslog(
	redacted: Readonly<Record<string, unknown>>,
	options: SyslogFormatOptions,
): string {
	const decision = redacted.decision;
	const severity =
		typeof decision === "string" && Object.hasOwn(SEVERITY, decision)
			? (SEVERITY[decision as Decision] ?? 6)
			: 6;
	const pri = SYSLOG_FACILITY * 8 + severity;
	const stamp = redacted.occurredAtUtc;
	const timestamp =
		typeof stamp === "string" && RFC3339_UTC.test(stamp) ? stamp : "-";
	const host = options.hostname;
	const hostname = host !== undefined && SYSLOG_TOKEN.test(host) ? host : "-";
	const msgId = `${String(redacted.layer ?? "EVENT")}_${String(decision ?? "NONE")}`;
	const safeMsgId = /^[A-Z_]{1,32}$/u.test(msgId) ? msgId : "EVENT";
	return `<${pri}>1 ${timestamp} ${hostname} ${SYSLOG_APP_NAME} - ${safeMsgId} - ${JSON.stringify(redacted)}`;
}

/* ------------------------------------------------------------------ */
/* Sink                                                                */
/* ------------------------------------------------------------------ */

export type SyslogWriter = (line: string) => void | Promise<void>;

export interface SiemSinkOptions {
	readonly mode: SiemSinkMode;
	readonly maxQueueSize?: number;
	readonly batchSize?: number;
	readonly jsonl?: { readonly path: string };
	readonly syslog?: {
		readonly writer?: SyslogWriter;
		readonly udp?: { readonly host: string; readonly port: number };
		readonly hostname?: string;
	};
	readonly webhook?: {
		readonly url: string;
		readonly tls?: TlsPinConfig;
		readonly timeoutMs?: number;
	};
}

export interface SiemSinkStats {
	readonly queuedCount: number;
	readonly deliveredCount: number;
	readonly failedCount: number;
	readonly droppedCount: number;
	/** Delivery attempts that threw or were rejected, one per attempt. */
	readonly deliveryErrors: number;
}

export interface SiemSink {
	readonly mode: SiemSinkMode;
	/** Queues one redacted event. Synchronous. Never throws. */
	emit(event: SecurityEvent): void;
	/** Delivers everything queued. Never rejects. */
	flush(): Promise<void>;
	/** Aborts in-flight delivery and releases every handle. Never rejects. */
	close(): Promise<void>;
	stats(): SiemSinkStats;
}

const positiveInt = (value: number | undefined, fallback: number): number =>
	value !== undefined && Number.isInteger(value) && value > 0
		? value
		: fallback;

type Redacted = Record<string, unknown>;

class Sink implements SiemSink {
	readonly mode: SiemSinkMode;
	readonly #maxQueue: number;
	readonly #batchSize: number;
	readonly #options: SiemSinkOptions;
	readonly #target: PostTarget | null;
	readonly #poster = new JsonPoster();
	readonly #queue: Redacted[] = [];
	#udp: UdpSocket | null = null;
	#scheduled: NodeJS.Immediate | null = null;
	#draining: Promise<void> | null = null;
	#closed = false;
	#delivered = 0;
	#failed = 0;
	#dropped = 0;
	#deliveryErrors = 0;
	#lastRedactionError: string | null = null;

	constructor(options: SiemSinkOptions) {
		this.mode = options.mode;
		this.#options = options;
		this.#maxQueue = positiveInt(options.maxQueueSize, DEFAULT_MAX_QUEUE_SIZE);
		this.#batchSize = positiveInt(options.batchSize, DEFAULT_BATCH_SIZE);
		this.#target = null;
		if (options.mode === "JSONL" && !options.jsonl?.path) {
			throw new SiemConfigError("JSONL mode needs jsonl.path");
		}
		if (
			options.mode === "SYSLOG" &&
			options.syslog?.writer === undefined &&
			options.syslog?.udp === undefined
		) {
			throw new SiemConfigError("SYSLOG mode needs a writer or udp target");
		}
		if (options.mode === "WEBHOOK") {
			if (options.webhook === undefined) {
				throw new SiemConfigError("WEBHOOK mode needs webhook.url");
			}
			this.#target = resolvePostTarget(
				options.webhook.url,
				options.webhook.tls,
			);
		}
	}

	emit(event: SecurityEvent): void {
		if (this.mode === "DISABLED") {
			return;
		}
		if (this.#closed) {
			this.#dropped += 1;
			return;
		}
		let redacted: Redacted | null = null;
		try {
			redacted = redactForSiem(event);
		} catch (error) {
			this.#failed += 1;
			this.#lastRedactionError =
				error instanceof Error ? error.message : String(error);
		}
		if (redacted === null) {
			return;
		}
		if (this.#queue.length >= this.#maxQueue) {
			this.#queue.shift();
			this.#dropped += 1;
		}
		this.#queue.push(redacted);
		this.#schedule();
	}

	async flush(): Promise<void> {
		while (
			!this.#closed &&
			(this.#queue.length > 0 || this.#draining !== null)
		) {
			await this.#drain();
		}
	}

	async close(): Promise<void> {
		this.#closed = true;
		if (this.#scheduled !== null) {
			clearImmediate(this.#scheduled);
			this.#scheduled = null;
		}
		this.#poster.abortAll();
		if (this.#draining !== null) {
			await this.#draining;
		}
		this.#queue.length = 0;
		const socket = this.#udp;
		this.#udp = null;
		if (socket !== null) {
			await new Promise<void>((resolve) => {
				socket.close(() => resolve());
			});
		}
	}

	lastRedactionError(): string | null {
		return this.#lastRedactionError;
	}

	stats(): SiemSinkStats {
		return {
			queuedCount: this.#queue.length,
			deliveredCount: this.#delivered,
			failedCount: this.#failed,
			droppedCount: this.#dropped,
			deliveryErrors: this.#deliveryErrors,
		};
	}

	#schedule(): void {
		if (this.#scheduled !== null || this.#draining !== null) {
			return;
		}
		this.#scheduled = setImmediate(() => {
			this.#scheduled = null;
			void this.#drain();
		});
	}

	#drain(): Promise<void> {
		if (this.#draining !== null) {
			return this.#draining;
		}
		const run = this.#runDrain().finally(() => {
			this.#draining = null;
			if (this.#queue.length > 0 && !this.#closed) {
				this.#schedule();
			}
		});
		this.#draining = run;
		return run;
	}

	async #runDrain(): Promise<void> {
		while (!this.#closed && this.#queue.length > 0) {
			const batch = this.#queue.splice(0, this.#batchSize);
			const delivered = await this.#deliver(batch);
			this.#delivered += delivered;
			this.#failed += batch.length - delivered;
		}
	}

	/** Returns how many events of the batch were delivered. Never throws. */
	async #deliver(batch: readonly Redacted[]): Promise<number> {
		try {
			switch (this.mode) {
				case "JSONL":
					return await this.#writeJsonl(batch);
				case "SYSLOG":
					return await this.#writeSyslog(batch);
				case "WEBHOOK":
					return await this.#postWebhook(batch);
				default:
					return 0;
			}
		} catch {
			this.#deliveryErrors += 1;
			return 0;
		}
	}

	async #writeJsonl(batch: readonly Redacted[]): Promise<number> {
		const path = this.#options.jsonl?.path;
		if (path === undefined) {
			return 0;
		}
		await mkdir(dirname(path), { recursive: true, mode: 0o700 });
		const text = `${batch.map((entry) => JSON.stringify(entry)).join("\n")}\n`;
		await appendFile(path, text, { mode: 0o600 });
		return batch.length;
	}

	async #writeSyslog(batch: readonly Redacted[]): Promise<number> {
		const syslog = this.#options.syslog;
		if (syslog === undefined) {
			return 0;
		}
		const format: SyslogFormatOptions =
			syslog.hostname === undefined ? {} : { hostname: syslog.hostname };
		let delivered = 0;
		for (const entry of batch) {
			if (this.#closed) {
				break;
			}
			const line = formatRedactedSyslog(entry, format);
			try {
				if (syslog.writer !== undefined) {
					await syslog.writer(line);
				} else if (syslog.udp !== undefined) {
					await this.#sendUdp(line, syslog.udp);
				}
				delivered += 1;
			} catch {
				this.#deliveryErrors += 1;
				break;
			}
		}
		return delivered;
	}

	#sendUdp(
		line: string,
		target: { readonly host: string; readonly port: number },
	): Promise<void> {
		const socket = this.#udp ?? createSocket("udp4");
		this.#udp = socket;
		return new Promise<void>((resolve, reject) => {
			socket.send(
				Buffer.from(line, "utf8"),
				target.port,
				target.host,
				(error) => {
					if (error === null || error === undefined) {
						resolve();
					} else {
						reject(error);
					}
				},
			);
		});
	}

	async #postWebhook(batch: readonly Redacted[]): Promise<number> {
		const target = this.#target;
		if (target === null) {
			return 0;
		}
		const timeout = positiveInt(
			this.#options.webhook?.timeoutMs,
			DEFAULT_WEBHOOK_TIMEOUT_MS,
		);
		const ok = await this.#poster.post(
			target,
			JSON.stringify({ events: batch }),
			timeout,
		);
		return ok ? batch.length : 0;
	}
}

export function createSiemSink(options: SiemSinkOptions): SiemSink {
	return new Sink(options);
}
