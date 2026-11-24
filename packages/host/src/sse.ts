/**
 * Incremental Server-Sent Events decoder for Streamable HTTP POST responses
 * (SYSTEM_ARCHITECTURE §2, Phase 05). It has no network, gateway or timer
 * dependency: the caller pushes byte chunks and injects a `Clock`.
 *
 * Decoding follows the WHATWG event-stream rules: strict streaming UTF-8
 * (a multibyte character may be split across chunks), CR / LF / CRLF line
 * breaks (also when a CRLF pair is split across chunks), `:` comment lines
 * for keep-alives, repeated fields resolved last-wins (`data` lines are
 * joined with `\n`), and an event is released only when its blank line
 * arrives.
 *
 * Limits apply to the whole stream, not to each chunk: the cumulative byte
 * count may not exceed `maxBytes` (default 1 MiB) and one deadline measured
 * from construction bounds the total time.
 *
 * `finish()` ends the stream. A last event that lacks its final blank line is
 * still released, and `truncated: true` tells the caller that the stream
 * ended mid-event so it can decide whether to trust it.
 *
 * Every rejection is an `SseError` with a stable code and a fixed message.
 * Messages never include stream content.
 */
import { LIMITS } from "../../core/src/artifacts.js";
import type { Clock } from "../../core/src/contracts.js";

/** Cumulative byte cap for one SSE stream: 1 MiB. */
export const MAX_SSE_STREAM_BYTES = LIMITS.maxManifestBytes;

const ERROR_MESSAGES = {
	INVALID_OPTIONS: "parser options are invalid",
	INVALID_CHUNK: "chunk must be a Uint8Array",
	STREAM_TOO_LARGE: "stream exceeds the cumulative byte cap",
	DEADLINE_EXCEEDED: "stream exceeded its deadline",
	INVALID_UTF8: "stream is not valid UTF-8",
	CLOSED: "parser has already finished",
} as const;

export type SseErrorCode = keyof typeof ERROR_MESSAGES;

export class SseError extends Error {
	readonly code: SseErrorCode;

	constructor(code: SseErrorCode) {
		super(`${code}: ${ERROR_MESSAGES[code]}`);
		this.name = "SseError";
		this.code = code;
	}
}

export interface SseEvent {
	/** Event type; `message` when the block had no `event` field. */
	readonly event: string;
	/** `data` field values joined with a line feed. */
	readonly data: string;
	/** Last event id seen on the stream so far; empty before any `id`. */
	readonly id: string;
}

export interface SseParserOptions {
	readonly clock: Clock;
	/** Whole-stream deadline in milliseconds, measured from construction. */
	readonly timeoutMs: number;
	/** Cumulative byte cap. Defaults to `MAX_SSE_STREAM_BYTES`. */
	readonly maxBytes?: number;
}

export interface SseFinish {
	/** Events released by end of stream, in order. */
	readonly events: SseEvent[];
	/** True when the stream ended before the last event's blank line. */
	readonly truncated: boolean;
}

const LF = 0x0a;
const CR = 0x0d;
const COLON = 0x3a;
const SPACE = 0x20;
const DIGIT_ZERO = 0x30;
const DIGIT_NINE = 0x39;

function isPositiveSafeInteger(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function parseRetry(value: string): number | null {
	if (value.length === 0) {
		return null;
	}
	for (let index = 0; index < value.length; index += 1) {
		const unit = value.charCodeAt(index);
		if (unit < DIGIT_ZERO || unit > DIGIT_NINE) {
			return null;
		}
	}
	const parsed = Number(value);
	return Number.isSafeInteger(parsed) ? parsed : null;
}

export class SseParser {
	private readonly decoder = new TextDecoder("utf-8", {
		fatal: true,
		ignoreBOM: false,
	});
	private readonly clock: Clock;
	private readonly timeoutMs: number;
	private readonly maxBytes: number;
	private readonly startedAtMs: number;

	private totalBytes = 0;
	private lineBuffer = "";
	private swallowLineFeed = false;
	private eventType = "";
	private dataLines: string[] = [];
	private blockHasFields = false;
	private lastEventId = "";
	private reconnectMs: number | null = null;
	private finished = false;
	private failure: SseError | null = null;

	constructor(options: SseParserOptions) {
		const maxBytes = options.maxBytes ?? MAX_SSE_STREAM_BYTES;
		if (
			typeof options.clock !== "object" ||
			options.clock === null ||
			typeof options.clock.monotonicMs !== "function" ||
			!Number.isFinite(options.timeoutMs) ||
			options.timeoutMs <= 0 ||
			!isPositiveSafeInteger(maxBytes)
		) {
			throw new SseError("INVALID_OPTIONS");
		}
		this.clock = options.clock;
		this.timeoutMs = options.timeoutMs;
		this.maxBytes = maxBytes;
		this.startedAtMs = options.clock.monotonicMs();
	}

	/** Reconnection delay from the last valid `retry` field, if any. */
	get retryMs(): number | null {
		return this.reconnectMs;
	}

	/**
	 * Throws `DEADLINE_EXCEEDED` once more than `timeoutMs` has elapsed since
	 * construction. `push` and `finish` call it; callers with their own timer
	 * may call it while no chunk is arriving.
	 */
	checkDeadline(): void {
		this.guard(() => this.assertWithinDeadline());
	}

	/** Feeds one chunk and returns the events it completed. */
	push(chunk: Uint8Array): SseEvent[] {
		this.assertUsable();
		return this.guard(() => {
			if (!(chunk instanceof Uint8Array)) {
				throw new SseError("INVALID_CHUNK");
			}
			this.assertWithinDeadline();
			this.totalBytes += chunk.byteLength;
			if (this.totalBytes > this.maxBytes) {
				throw new SseError("STREAM_TOO_LARGE");
			}
			const events: SseEvent[] = [];
			this.feedText(this.decode(chunk, true), events);
			return events;
		});
	}

	/** Ends the stream, flushing the last line and event. */
	finish(): SseFinish {
		this.assertUsable();
		return this.guard(() => {
			this.assertWithinDeadline();
			const events: SseEvent[] = [];
			this.feedText(this.decode(undefined, false), events);
			if (this.lineBuffer.length > 0) {
				const line = this.lineBuffer;
				this.lineBuffer = "";
				this.processLine(line, events);
			}
			const truncated = this.blockHasFields;
			this.dispatch(events);
			this.finished = true;
			return { events, truncated };
		});
	}

	private assertUsable(): void {
		if (this.failure !== null) {
			throw this.failure;
		}
		if (this.finished) {
			throw new SseError("CLOSED");
		}
	}

	private assertWithinDeadline(): void {
		if (this.clock.monotonicMs() - this.startedAtMs > this.timeoutMs) {
			throw new SseError("DEADLINE_EXCEEDED");
		}
	}

	/** Runs `action`; the first `SseError` it raises poisons the parser. */
	private guard<T>(action: () => T): T {
		try {
			return action();
		} catch (error) {
			if (error instanceof SseError && this.failure === null) {
				this.failure = error;
			}
			throw error;
		}
	}

	private decode(chunk: Uint8Array | undefined, stream: boolean): string {
		try {
			return chunk === undefined
				? this.decoder.decode()
				: this.decoder.decode(chunk, { stream });
		} catch {
			throw new SseError("INVALID_UTF8");
		}
	}

	private feedText(text: string, events: SseEvent[]): void {
		let start = 0;
		for (let index = 0; index < text.length; index += 1) {
			const unit = text.charCodeAt(index);
			if (this.swallowLineFeed) {
				this.swallowLineFeed = false;
				if (unit === LF) {
					start = index + 1;
					continue;
				}
			}
			if (unit === LF || unit === CR) {
				const line = this.lineBuffer + text.slice(start, index);
				this.lineBuffer = "";
				start = index + 1;
				this.swallowLineFeed = unit === CR;
				this.processLine(line, events);
			}
		}
		this.lineBuffer += text.slice(start);
	}

	private processLine(line: string, events: SseEvent[]): void {
		if (line.length === 0) {
			this.dispatch(events);
			return;
		}
		if (line.charCodeAt(0) === COLON) {
			return;
		}
		const colon = line.indexOf(":");
		const field = colon === -1 ? line : line.slice(0, colon);
		let value = colon === -1 ? "" : line.slice(colon + 1);
		if (value.charCodeAt(0) === SPACE) {
			value = value.slice(1);
		}
		switch (field) {
			case "event":
				this.eventType = value;
				this.blockHasFields = true;
				break;
			case "data":
				this.dataLines.push(value);
				this.blockHasFields = true;
				break;
			case "id":
				if (!value.includes("\u0000")) {
					this.lastEventId = value;
				}
				this.blockHasFields = true;
				break;
			case "retry": {
				const delay = parseRetry(value);
				if (delay !== null) {
					this.reconnectMs = delay;
				}
				this.blockHasFields = true;
				break;
			}
			default:
				break;
		}
	}

	private dispatch(events: SseEvent[]): void {
		if (this.dataLines.length > 0) {
			events.push({
				event: this.eventType === "" ? "message" : this.eventType,
				data: this.dataLines.join("\n"),
				id: this.lastEventId,
			});
		}
		this.dataLines = [];
		this.eventType = "";
		this.blockHasFields = false;
	}
}
