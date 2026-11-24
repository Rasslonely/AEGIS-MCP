/**
 * Child lifecycle and STDIO framing (SYSTEM_ARCHITECTURE §2.2, §2.x ingress
 * matrix, §3.2).
 *
 * `ChildSession.start` is the only place a validated launch becomes a running
 * process. It requires a `ValidatedLaunch` (issued by `validateLaunch`),
 * builds the reduced environment with `buildChildEnvironment`, and calls
 * `spawn(launch.executable, [...launch.argv], { shell: false, cwd, env,
 * windowsHide: true })`. The executable and every argv element travel as
 * separate values. Nothing is joined into a command line and no shell is
 * involved.
 *
 * Protocol channel: UTF-8, one JSON-RPC object per `\n`-terminated line, at
 * most `MAX_MESSAGE_BYTES` (1 MiB) per message. `StdioFrameDecoder` checks the
 * cap before it copies any byte, so memory per child is bounded no matter how
 * the child chunks its output. A line that is oversized, not valid UTF-8, not
 * strict JSON, not a JSON-RPC 2.0 object, or that is still incomplete when the
 * stream ends is a protocol violation. The decoder then stays failed and the
 * child is shut down; there is no resynchronisation.
 *
 * Diagnostic channel: the child's stderr is decoded as text, split into
 * bounded lines, stripped of control characters, redacted, and handed to an
 * injected sink (default: this process's stderr). stdout of this process is
 * never written. Child stderr is never parsed as protocol.
 *
 * Lifecycle: a launch failure (`error` before `spawn`) closes the session and
 * is never retried. Shutdown closes the child's stdin, waits at most
 * `SHUTDOWN_GRACE_MS` (2 s) for exit, then force-terminates once. Exit,
 * stream or process error, protocol violation and request timeout all take
 * the same close path and reject every pending request. A request is written
 * at most once; after it was dispatched, a timeout or exit never causes a
 * resend or a restart, because the child may already have acted on it.
 *
 * Scope: see `TERMINATION_SCOPE_NOTICE`. This module is not an OS sandbox.
 */
import { spawn } from "node:child_process";
import type { EventEmitter } from "node:events";
import type { Readable, Writable } from "node:stream";
import { CanonicalError, parseBounded } from "../../core/src/canonical.js";
import type { Clock, JsonValue } from "../../core/src/contracts.js";
import type { LaunchSpawner } from "./bootstrap.js";
import {
	buildChildEnvironment,
	type ParentEnvironment,
	type ReviewedBindings,
} from "./environment.js";
import {
	assertValidatedLaunch,
	type ValidatedLaunch,
} from "./launch-profile.js";

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

/** Hard cap per JSON-RPC message in either direction (SYSTEM_ARCHITECTURE §2). */
export const MAX_MESSAGE_BYTES = 1_048_576;
/** Time a child gets to exit after its stdin is closed. */
export const SHUTDOWN_GRACE_MS = 2_000;
/** Upstream request deadline (SYSTEM_ARCHITECTURE §2.2). */
export const DEFAULT_REQUEST_TIMEOUT_MS = 30_000;
/** Longest child diagnostic line kept, in UTF-16 code units, before redaction. */
export const MAX_DIAGNOSTIC_LINE_CHARS = 8_192;

export const TERMINATION_SCOPE_NOTICE =
	"Termination applies to the direct child process only. Descendant " +
	"processes, process groups and Windows job objects are not contained, " +
	"signalled or waited for by this module.";

const NEWLINE = 0x0a;
const TRUNCATION_MARKER = " [truncated]";
const REDACTED = "[REDACTED]";

/* ------------------------------------------------------------------ */
/* Errors                                                              */
/* ------------------------------------------------------------------ */

const ERROR_MESSAGES = {
	SPAWN_FAILED: "child process could not be started",
	STREAMS_UNAVAILABLE: "child process did not provide stdio pipes",
	LAUNCH_ERROR: "child process failed to launch",
	CHILD_EXITED: "child process exited",
	CHILD_ERROR: "child process reported an error",
	CHILD_TERMINATED: "child process was terminated after a request timed out",
	SHUTDOWN: "child process was shut down",
	NOT_RUNNING: "child process is not accepting messages",
	STREAM_ERROR: "child output stream failed",
	STDIN_FAILED: "child input stream failed",
	HANDLER_FAILED: "message or diagnostics handler failed",
	PROTOCOL_VIOLATION: "child violated the STDIO protocol",
	REQUEST_TIMEOUT: "request timed out",
	DUPLICATE_ID: "a request with this id is already pending",
	MESSAGE_INVALID: "message is not a JSON-RPC 2.0 object that can be sent",
	MESSAGE_TOO_LARGE: "message exceeds the byte cap",
	INVALID_UTF8: "message is not valid UTF-8",
	INVALID_JSON: "message is not strict JSON",
	NOT_JSON_RPC: "message is not a single JSON-RPC 2.0 object",
	PARTIAL_FRAME: "stream ended inside a message",
	INVALID_CAP: "message cap is outside the permitted range",
} as const;

export type ProcessErrorCode = keyof typeof ERROR_MESSAGES;

/** Stable code and fixed message. Messages never contain payload content. */
export class ProcessError extends Error {
	readonly code: ProcessErrorCode;

	constructor(code: ProcessErrorCode, options?: { cause?: unknown }) {
		super(`${code}: ${ERROR_MESSAGES[code]}`, options);
		this.name = "ProcessError";
		this.code = code;
	}
}

/* ------------------------------------------------------------------ */
/* Protocol framing                                                    */
/* ------------------------------------------------------------------ */

/** One JSON-RPC 2.0 object. Batches and bare values are not accepted. */
export type ProtocolMessage = { [key: string]: JsonValue };

export interface FrameBatch {
	/** Complete, valid messages found by this call, in order. */
	readonly messages: ProtocolMessage[];
	/** Set once the stream is unusable. Messages before the fault are kept. */
	readonly failure: ProcessError | undefined;
}

function isProtocolMessage(value: JsonValue): value is ProtocolMessage {
	return (
		typeof value === "object" &&
		value !== null &&
		!Array.isArray(value) &&
		value.jsonrpc === "2.0"
	);
}

/**
 * Incremental newline framing with a byte cap enforced before accumulation.
 *
 * Bytes, not text, are buffered until the delimiter. `0x0A` never occurs
 * inside a multibyte UTF-8 sequence, so a character split across chunks is
 * reassembled before it is decoded. After the first fault the decoder keeps
 * returning that fault and discards all input.
 */
export class StdioFrameDecoder {
	readonly #maxBytes: number;
	readonly #utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
	#parts: Uint8Array[] = [];
	#pendingBytes = 0;
	#failure: ProcessError | undefined;

	constructor(maxBytes: number = MAX_MESSAGE_BYTES) {
		if (
			!Number.isSafeInteger(maxBytes) ||
			maxBytes <= 0 ||
			maxBytes > MAX_MESSAGE_BYTES
		) {
			throw new ProcessError("INVALID_CAP");
		}
		this.#maxBytes = maxBytes;
	}

	/** Bytes of the current unterminated line. Never exceeds the cap. */
	get pendingBytes(): number {
		return this.#pendingBytes;
	}

	push(chunk: Uint8Array): FrameBatch {
		const messages: ProtocolMessage[] = [];
		let start = 0;
		while (this.#failure === undefined && start < chunk.length) {
			const newline = chunk.indexOf(NEWLINE, start);
			const end = newline === -1 ? chunk.length : newline;
			if (this.#pendingBytes + (end - start) > this.#maxBytes) {
				this.#poison(new ProcessError("MESSAGE_TOO_LARGE"));
			} else {
				if (end > start) {
					this.#parts.push(new Uint8Array(chunk.subarray(start, end)));
					this.#pendingBytes += end - start;
				}
				if (newline === -1) {
					start = chunk.length;
				} else {
					start = newline + 1;
					this.#takeFrame(messages);
				}
			}
		}
		return { messages, failure: this.#failure };
	}

	/** Call when the stream ends. A partial final line is a fault. */
	end(): FrameBatch {
		if (this.#failure === undefined && this.#pendingBytes > 0) {
			this.#poison(new ProcessError("PARTIAL_FRAME"));
		}
		return { messages: [], failure: this.#failure };
	}

	#poison(error: ProcessError): void {
		this.#failure ??= error;
		this.#parts = [];
		this.#pendingBytes = 0;
	}

	#takeFrame(messages: ProtocolMessage[]): void {
		const bytes = new Uint8Array(this.#pendingBytes);
		let offset = 0;
		for (const part of this.#parts) {
			bytes.set(part, offset);
			offset += part.length;
		}
		this.#parts = [];
		this.#pendingBytes = 0;
		try {
			messages.push(this.#parse(bytes));
		} catch (error) {
			if (error instanceof ProcessError) {
				this.#poison(error);
			} else {
				throw error;
			}
		}
	}

	#parse(bytes: Uint8Array): ProtocolMessage {
		let text: string;
		try {
			text = this.#utf8.decode(bytes);
		} catch (cause) {
			throw new ProcessError("INVALID_UTF8", { cause });
		}
		let value: JsonValue;
		try {
			value = parseBounded(text, this.#maxBytes);
		} catch (cause) {
			if (cause instanceof CanonicalError) {
				throw new ProcessError("INVALID_JSON", { cause });
			}
			throw cause;
		}
		if (!isProtocolMessage(value)) {
			throw new ProcessError("NOT_JSON_RPC");
		}
		return value;
	}
}

/* ------------------------------------------------------------------ */
/* Diagnostics                                                         */
/* ------------------------------------------------------------------ */

/** Receives one redacted diagnostic line at a time. Must not write stdout. */
export type DiagnosticSink = (line: string) => void;

/** Sink that writes `line` plus a newline to a stderr-like stream. */
export function createStderrSink(stream: {
	write(text: string): unknown;
}): DiagnosticSink {
	return (line) => {
		stream.write(`${line}\n`);
	};
}

const BEARER = /\bBearer\s+[^\s\x22\x27,;]+/gi;
const BASIC = /\bBasic\s+[A-Za-z0-9+/=]{8,}/g;
const CREDENTIAL_ASSIGNMENT =
	/\b([A-Za-z0-9_.-]*(?:authorization|api[_-]?key|apikey|secret|token|password|passwd|credential|private[_-]?key|cookie)[A-Za-z0-9_.-]*[\x22\x27]?\s*[:=]\s*)(?:\x22[^\x22]*\x22|\x27[^\x27]*\x27|[^\s,;]+)/gi;
const KNOWN_TOKEN_SHAPES: readonly RegExp[] = [
	/\b(?:sk|pk|rk)-[A-Za-z0-9_-]{8,}/g,
	/\bgh[pousr]_[A-Za-z0-9]{16,}/g,
	/\bgithub_pat_[A-Za-z0-9_]{16,}/g,
	/\bAKIA[0-9A-Z]{16}\b/g,
	/\bxox[abprs]-[A-Za-z0-9-]{8,}/g,
	/\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*/g,
];
/** Any unbroken run this long is treated as key material or a digest. */
const LONG_OPAQUE_RUN = /[A-Za-z0-9+_=-]{32,}/g;

/** Control characters become `?` (tab becomes a space) so a child cannot forge log lines or move the cursor. */
function stripControls(line: string): string {
	let out = "";
	for (let index = 0; index < line.length; index += 1) {
		const unit = line.charCodeAt(index);
		if (unit === 0x09) {
			out += " ";
		} else if (unit < 0x20 || unit === 0x7f) {
			out += "?";
		} else {
			out += line.charAt(index);
		}
	}
	return out;
}

/**
 * Neutralises control characters and replaces bearer tokens, credential
 * assignments, well-known token shapes and long opaque runs. Redaction is
 * pattern based and therefore best effort; the diagnostic channel is for
 * operators, never for protocol data.
 */
export function redactDiagnostic(line: string): string {
	let text = stripControls(line)
		.replace(BEARER, `Bearer ${REDACTED}`)
		.replace(BASIC, `Basic ${REDACTED}`)
		.replace(CREDENTIAL_ASSIGNMENT, `$1${REDACTED}`);
	for (const shape of KNOWN_TOKEN_SHAPES) {
		text = text.replace(shape, REDACTED);
	}
	return text.replace(LONG_OPAQUE_RUN, REDACTED);
}

/**
 * Splits streamed text into lines while holding at most
 * `MAX_DIAGNOSTIC_LINE_CHARS` per line. The rest of an over-long line is
 * dropped up to its newline, and the cut backs up to the last whitespace so a
 * token is not left half-visible.
 */
class LineAssembler {
	#buffer = "";
	#overflowed = false;

	push(text: string): string[] {
		const lines: string[] = [];
		let start = 0;
		while (start <= text.length) {
			const newline = text.indexOf("\n", start);
			const end = newline === -1 ? text.length : newline;
			this.#append(text.slice(start, end));
			if (newline === -1) {
				start = text.length + 1;
			} else {
				lines.push(this.#take());
				start = newline + 1;
			}
		}
		return lines;
	}

	/** The unterminated remainder at end of stream, if any. */
	flush(): string[] {
		return this.#buffer.length > 0 || this.#overflowed ? [this.#take()] : [];
	}

	#append(piece: string): void {
		if (this.#overflowed) {
			return;
		}
		const room = MAX_DIAGNOSTIC_LINE_CHARS - this.#buffer.length;
		if (piece.length <= room) {
			this.#buffer += piece;
		} else {
			const kept = this.#buffer + piece.slice(0, room);
			const cut = Math.max(kept.lastIndexOf(" "), kept.lastIndexOf("\t"));
			this.#buffer = cut > 0 ? kept.slice(0, cut) : "";
			this.#overflowed = true;
		}
	}

	#take(): string {
		const line = this.#overflowed
			? `${this.#buffer}${TRUNCATION_MARKER}`
			: this.#buffer;
		this.#buffer = "";
		this.#overflowed = false;
		return line;
	}
}

/* ------------------------------------------------------------------ */
/* Seams: spawn, clock, timers                                         */
/* ------------------------------------------------------------------ */

/** Options passed to spawn. Exactly these four keys, always. */
export interface SpawnRequestOptions {
	readonly shell: false;
	readonly cwd: string;
	readonly env: Readonly<Record<string, string>>;
	readonly windowsHide: true;
}

/** What the session needs from a spawned child. `ChildProcess` satisfies it. */
export interface ChildHandle extends EventEmitter {
	readonly stdin: Writable | null;
	readonly stdout: Readable | null;
	readonly stderr: Readable | null;
	kill(signal?: NodeJS.Signals | number): boolean;
}

export type SpawnFunction = (
	executable: string,
	argv: readonly string[],
	options: SpawnRequestOptions,
) => ChildHandle;

const spawnNodeChild: SpawnFunction = (executable, argv, options) =>
	spawn(executable, argv, options);

export interface ScheduledTask {
	cancel(): void;
}

/** Timer seam. Tests drive it by hand. */
export interface Scheduler {
	schedule(callback: () => void, delayMs: number): ScheduledTask;
}

const systemScheduler: Scheduler = {
	schedule(callback, delayMs) {
		const handle = setTimeout(callback, delayMs);
		return {
			cancel: () => {
				clearTimeout(handle);
			},
		};
	},
};

const systemClock: Clock = {
	nowUtc: () => new Date().toISOString(),
	monotonicMs: () => performance.now(),
};

/* ------------------------------------------------------------------ */
/* Session                                                             */
/* ------------------------------------------------------------------ */

export interface ChildSessionOptions {
	/** Never copied; see `buildChildEnvironment`. */
	readonly parentEnv: ParentEnvironment;
	readonly platform?: NodeJS.Platform;
	readonly bindings?: ReviewedBindings;
	readonly spawn?: SpawnFunction;
	readonly clock?: Clock;
	readonly scheduler?: Scheduler;
	/** Redacted child stderr and host lifecycle lines. Default: stderr. */
	readonly diagnostics?: DiagnosticSink;
	/** Receives every message that is not the response to a pending request. */
	readonly onMessage?: (message: ProtocolMessage) => void;
}

export type SessionState = "starting" | "running" | "stopping" | "closed";

export interface ChildCloseReport {
	readonly serverId: string;
	/** First cause that ended the session. */
	readonly reason: ProcessErrorCode;
	readonly exitCode: number | null;
	readonly signal: NodeJS.Signals | null;
	/** True when `SIGKILL` was issued. At most once per session. */
	readonly forced: boolean;
	/** False when the session closed without seeing the child exit. */
	readonly exitObserved: boolean;
	readonly elapsedMs: number;
	readonly closedAtUtc: string;
}

interface PendingRequest {
	readonly resolve: (message: ProtocolMessage) => void;
	readonly reject: (error: ProcessError) => void;
	readonly timer: ScheduledTask;
}

interface Deferred<T> {
	readonly promise: Promise<T>;
	resolve(value: T): void;
}

function deferred<T>(): Deferred<T> {
	const resolvers: ((value: T) => void)[] = [];
	const promise = new Promise<T>((resolve) => {
		resolvers.push(resolve);
	});
	return {
		promise,
		resolve: (value) => {
			for (const resolve of resolvers) {
				resolve(value);
			}
		},
	};
}

function idKey(id: JsonValue | undefined): string | undefined {
	if (typeof id === "string") {
		return `s:${id}`;
	}
	return typeof id === "number" && Number.isFinite(id) ? `n:${id}` : undefined;
}

function isResponse(message: ProtocolMessage): boolean {
	return !("method" in message) && ("result" in message || "error" in message);
}

/** A pending request that did not time out is told why the child went away. */
function pendingCode(reason: ProcessErrorCode): ProcessErrorCode {
	return reason === "REQUEST_TIMEOUT" ? "CHILD_TERMINATED" : reason;
}

/**
 * One child process and its two text channels. Create with
 * `ChildSession.start`.
 */
export class ChildSession {
	readonly #child: ChildHandle;
	readonly #stdin: Writable;
	readonly #stdout: Readable;
	readonly #stderr: Readable;
	readonly #serverId: string;
	readonly #clock: Clock;
	readonly #scheduler: Scheduler;
	readonly #sink: DiagnosticSink;
	readonly #onMessage: ((message: ProtocolMessage) => void) | undefined;
	readonly #startedAtMs: number;
	readonly #decoder = new StdioFrameDecoder();
	readonly #lines = new LineAssembler();
	readonly #stderrText = new TextDecoder("utf-8");
	readonly #pending = new Map<string, PendingRequest>();
	readonly #closed = deferred<ChildCloseReport>();
	#state: SessionState = "starting";
	#reason: ProcessErrorCode | undefined;
	#grace: ScheduledTask | undefined;
	#killIssued = false;
	#exit: { code: number | null; signal: NodeJS.Signals | null } | undefined;
	#stdoutClosed = false;
	#stderrClosed = false;

	private constructor(
		child: ChildHandle,
		streams: { stdin: Writable; stdout: Readable; stderr: Readable },
		serverId: string,
		options: ChildSessionOptions,
	) {
		this.#child = child;
		this.#stdin = streams.stdin;
		this.#stdout = streams.stdout;
		this.#stderr = streams.stderr;
		this.#serverId = serverId;
		this.#clock = options.clock ?? systemClock;
		this.#scheduler = options.scheduler ?? systemScheduler;
		this.#sink = options.diagnostics ?? createStderrSink(process.stderr);
		this.#onMessage = options.onMessage;
		this.#startedAtMs = this.#clock.monotonicMs();
		this.#attach();
	}

	/**
	 * Starts the child for `launch`. Throws `LaunchError` (`NOT_VALIDATED`)
	 * for a value that `validateLaunch` did not issue, `EnvironmentError` for
	 * an unusable environment, and `ProcessError` when spawn throws or yields
	 * no pipes. Asynchronous launch failures arrive as the `closed` report
	 * with reason `LAUNCH_ERROR`. There is no retry.
	 */
	static start(
		launch: ValidatedLaunch,
		options: ChildSessionOptions,
	): ChildSession {
		assertValidatedLaunch(launch);
		const env = buildChildEnvironment(launch, {
			parentEnv: options.parentEnv,
			platform: options.platform ?? process.platform,
			...(options.bindings === undefined ? {} : { bindings: options.bindings }),
		});
		const spawnChild = options.spawn ?? spawnNodeChild;
		let child: ChildHandle;
		try {
			child = spawnChild(launch.executable, [...launch.argv], {
				shell: false,
				cwd: launch.cwd,
				env,
				windowsHide: true,
			});
		} catch (cause) {
			throw new ProcessError("SPAWN_FAILED", { cause });
		}
		const { stdin, stdout, stderr } = child;
		if (stdin === null || stdout === null || stderr === null) {
			child.kill("SIGKILL");
			throw new ProcessError("STREAMS_UNAVAILABLE");
		}
		return new ChildSession(
			child,
			{ stdin, stdout, stderr },
			launch.serverId,
			options,
		);
	}

	get state(): SessionState {
		return this.#state;
	}

	/** Resolves once, with the report, when the session is closed. Never rejects. */
	get closed(): Promise<ChildCloseReport> {
		return this.#closed.promise;
	}

	/** Writes one message. Resolves when the bytes were handed to the pipe. */
	send(message: ProtocolMessage): Promise<void> {
		return new Promise<void>((resolve, reject) => {
			const line = this.#encode(message);
			this.#write(line, (error) => {
				if (error === undefined) {
					resolve();
				} else {
					reject(error);
				}
			});
		});
	}

	/**
	 * Writes a request once and resolves with the response carrying the same
	 * id. Rejects with a `ProcessError` when the child exits, fails, violates
	 * the protocol, is shut down, or `timeoutMs` passes. A timeout shuts the
	 * child down because its state after the dispatch is unknown. The request
	 * is never written a second time.
	 */
	request(
		message: ProtocolMessage,
		timeoutMs: number = DEFAULT_REQUEST_TIMEOUT_MS,
	): Promise<ProtocolMessage> {
		return new Promise<ProtocolMessage>((resolve, reject) => {
			const key = idKey(message.id);
			if (
				key === undefined ||
				typeof message.method !== "string" ||
				!Number.isSafeInteger(timeoutMs) ||
				timeoutMs <= 0
			) {
				throw new ProcessError("MESSAGE_INVALID");
			}
			if (this.#pending.has(key)) {
				throw new ProcessError("DUPLICATE_ID");
			}
			const line = this.#encode(message);
			const timer = this.#scheduler.schedule(() => {
				this.#onRequestTimeout(key);
			}, timeoutMs);
			this.#pending.set(key, { resolve, reject, timer });
			this.#write(line, (error) => {
				if (error !== undefined) {
					this.#settle(key)?.reject(error);
				}
			});
		});
	}

	/**
	 * Closes stdin, waits up to `SHUTDOWN_GRACE_MS`, then force-terminates
	 * once. Safe to call repeatedly; every call returns the same report.
	 */
	shutdown(): Promise<ChildCloseReport> {
		this.#beginClose("SHUTDOWN");
		return this.#closed.promise;
	}

	/* -------------------------------------------------------------- */
	/* Wiring                                                         */
	/* -------------------------------------------------------------- */

	#attach(): void {
		const child = this.#child;
		child.on("spawn", () => {
			if (this.#state === "starting") {
				this.#state = "running";
			}
		});
		child.on("error", () => {
			this.#onChildError();
		});
		child.on("exit", (code: number | null, signal: NodeJS.Signals | null) => {
			this.#onExit(code, signal);
		});
		child.on("close", (code: number | null, signal: NodeJS.Signals | null) => {
			this.#onExit(code, signal);
			this.#finalize();
		});
		this.#stdout.on("data", (chunk: Uint8Array | string) => {
			this.#onStdout(chunk);
		});
		this.#stdout.on("end", () => {
			this.#onStdoutEnd();
		});
		this.#stdout.on("error", () => {
			this.#beginClose("STREAM_ERROR");
		});
		this.#stdout.on("close", () => {
			this.#stdoutClosed = true;
			this.#finalizeIfDrained();
		});
		this.#stderr.on("data", (chunk: Uint8Array | string) => {
			this.#onStderr(chunk);
		});
		this.#stderr.on("end", () => {
			this.#flushStderr();
		});
		this.#stderr.on("error", () => {
			this.#beginClose("STREAM_ERROR");
		});
		this.#stderr.on("close", () => {
			this.#stderrClosed = true;
			this.#finalizeIfDrained();
		});
		this.#stdin.on("error", () => {
			this.#beginClose("STDIN_FAILED");
		});
	}

	#active(): boolean {
		return this.#state === "starting" || this.#state === "running";
	}

	/* -------------------------------------------------------------- */
	/* Output                                                         */
	/* -------------------------------------------------------------- */

	#onStdout(chunk: Uint8Array | string): void {
		if (this.#active()) {
			const bytes = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
			const batch = this.#decoder.push(bytes);
			for (const message of batch.messages) {
				if (this.#active()) {
					this.#route(message);
				}
			}
			if (batch.failure !== undefined) {
				this.#violation(batch.failure);
			}
		}
	}

	#onStdoutEnd(): void {
		if (this.#active()) {
			const batch = this.#decoder.end();
			if (batch.failure !== undefined) {
				this.#violation(batch.failure);
			}
		}
	}

	#violation(error: ProcessError): void {
		this.#diagnose(`[aegis] protocol violation: ${error.code}`);
		this.#beginClose("PROTOCOL_VIOLATION");
		this.#stdout.destroy();
	}

	#route(message: ProtocolMessage): void {
		const key = isResponse(message) ? idKey(message.id) : undefined;
		const waiting = key === undefined ? undefined : this.#settle(key);
		if (waiting === undefined) {
			try {
				this.#onMessage?.(message);
			} catch {
				this.#diagnose("[aegis] message handler failed");
				this.#beginClose("HANDLER_FAILED");
			}
		} else {
			waiting.resolve(message);
		}
	}

	#onStderr(chunk: Uint8Array | string): void {
		const text =
			typeof chunk === "string"
				? chunk
				: this.#stderrText.decode(chunk, { stream: true });
		for (const line of this.#lines.push(text)) {
			this.#emitChildLine(line);
		}
	}

	#flushStderr(): void {
		const tail = this.#stderrText.decode();
		for (const line of this.#lines.push(tail)) {
			this.#emitChildLine(line);
		}
		for (const line of this.#lines.flush()) {
			this.#emitChildLine(line);
		}
	}

	#emitChildLine(line: string): void {
		const clean = redactDiagnostic(line);
		if (clean.trim().length > 0) {
			this.#diagnose(`[child:${this.#serverId}] ${clean}`);
		}
	}

	#diagnose(line: string): void {
		try {
			this.#sink(line);
		} catch {
			this.#beginClose("HANDLER_FAILED");
		}
	}

	/* -------------------------------------------------------------- */
	/* Input                                                          */
	/* -------------------------------------------------------------- */

	#encode(message: ProtocolMessage): string {
		if (!this.#active()) {
			throw new ProcessError("NOT_RUNNING");
		}
		let text: string;
		try {
			text = JSON.stringify(message);
		} catch (cause) {
			throw new ProcessError("MESSAGE_INVALID", { cause });
		}
		if (typeof text !== "string" || message.jsonrpc !== "2.0") {
			throw new ProcessError("MESSAGE_INVALID");
		}
		if (Buffer.byteLength(text, "utf8") > MAX_MESSAGE_BYTES) {
			throw new ProcessError("MESSAGE_TOO_LARGE");
		}
		return text;
	}

	#write(line: string, done: (error: ProcessError | undefined) => void): void {
		this.#stdin.write(`${line}\n`, (error) => {
			done(
				error === null || error === undefined
					? undefined
					: new ProcessError("STDIN_FAILED", { cause: error }),
			);
		});
	}

	#settle(key: string): PendingRequest | undefined {
		const entry = this.#pending.get(key);
		if (entry !== undefined) {
			this.#pending.delete(key);
			entry.timer.cancel();
		}
		return entry;
	}

	#rejectAll(code: ProcessErrorCode): void {
		for (const key of [...this.#pending.keys()]) {
			this.#settle(key)?.reject(new ProcessError(code));
		}
	}

	#onRequestTimeout(key: string): void {
		const entry = this.#settle(key);
		if (entry !== undefined) {
			entry.reject(new ProcessError("REQUEST_TIMEOUT"));
			this.#beginClose("REQUEST_TIMEOUT");
		}
	}

	/* -------------------------------------------------------------- */
	/* Close path                                                     */
	/* -------------------------------------------------------------- */

	#onChildError(): void {
		if (this.#state === "starting") {
			// No `spawn` event yet: there is no process to wait for or to kill.
			this.#reason ??= "LAUNCH_ERROR";
			this.#state = "stopping";
			this.#rejectAll("LAUNCH_ERROR");
			this.#finalize();
		} else {
			this.#beginClose("CHILD_ERROR");
		}
	}

	#onExit(code: number | null, signal: NodeJS.Signals | null): void {
		if (this.#exit === undefined && this.#state !== "closed") {
			this.#exit = { code, signal };
			this.#beginClose("CHILD_EXITED");
			this.#finalizeIfDrained();
		}
	}

	/**
	 * First caller wins the reason. Rejects pending requests, closes stdin and
	 * arms the grace timer. The timer's expiry is the only force-termination
	 * path.
	 */
	#beginClose(reason: ProcessErrorCode): void {
		if (this.#active()) {
			this.#state = "stopping";
			this.#reason = reason;
			this.#rejectAll(pendingCode(reason));
			if (!this.#stdin.writableEnded && !this.#stdin.destroyed) {
				this.#stdin.end();
			}
			this.#grace = this.#scheduler.schedule(() => {
				this.#onGraceExpired();
			}, SHUTDOWN_GRACE_MS);
		}
	}

	#onGraceExpired(): void {
		if (this.#state === "stopping") {
			if (this.#exit === undefined && !this.#killIssued) {
				this.#killIssued = true;
				try {
					this.#child.kill("SIGKILL");
				} catch (error) {
					this.#diagnose(
						`[aegis] force termination failed: ${error instanceof Error ? error.name : "unknown"}`,
					);
				}
			}
			this.#finalize();
		}
	}

	#finalizeIfDrained(): void {
		if (this.#exit !== undefined && this.#stdoutClosed && this.#stderrClosed) {
			this.#finalize();
		}
	}

	#finalize(): void {
		if (this.#state !== "closed") {
			this.#state = "closed";
			this.#grace?.cancel();
			this.#grace = undefined;
			this.#reason ??= "CHILD_EXITED";
			this.#rejectAll(pendingCode(this.#reason));
			this.#flushStderr();
			this.#stdin.destroy();
			this.#stdout.destroy();
			this.#stderr.destroy();
			this.#closed.resolve({
				serverId: this.#serverId,
				reason: this.#reason,
				exitCode: this.#exit?.code ?? null,
				signal: this.#exit?.signal ?? null,
				forced: this.#killIssued,
				exitObserved: this.#exit !== undefined,
				elapsedMs: this.#clock.monotonicMs() - this.#startedAtMs,
				closedAtUtc: this.#clock.nowUtc(),
			});
		}
	}
}

/**
 * `LaunchSpawner` for `bootstrapLaunch`. `bootstrapLaunch` calls it at most
 * once per bootstrap, and a failed launch is reported through
 * `ChildSession.closed`; nothing here starts a second process.
 */
export function createChildSpawner(
	options: ChildSessionOptions,
): LaunchSpawner<ChildSession> {
	return (launch) => ChildSession.start(launch, options);
}
