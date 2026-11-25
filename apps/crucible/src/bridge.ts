/**
 * Main-thread RPC bridge to the browser controller worker (execution unit
 * 12-01, SYSTEM_ARCHITECTURE v1.2).
 *
 * The bridge forwards only bounded raw strings and scalar fields. It never
 * parses a manifest or a receipt, never holds a secret and never persists a
 * trust decision. The controller worker is launched only from the stable
 * build asset URL, never from a blob or data URL, and the pinned verification
 * key travels as its own request field.
 *
 * Fail-closed rules:
 * - A terminated worker is gone. A timeout, a reset, a fault, a malformed
 *   response and a dispose each terminate it and settle every pending call
 *   with a failure. The next call starts a fresh worker.
 * - Every call carries a bridge-assigned request ID. A response for an ID
 *   that is not pending, and any message from a retired worker, is dropped
 *   and counted. A late answer can never resolve a newer call.
 */
import {
	validateWorkerRequest,
	validateWorkerResponse,
	type WorkerRequest,
} from "../../../packages/core/src/artifacts.js";
import type { JsonValue } from "../../../packages/core/src/contracts.js";

/** Stable asset URLs produced by the build (execution unit 01-01). */
export const CONTROLLER_WORKER_URL = "/assets/aegis-worker.js";
export const SCHEMA_WORKER_URL = "/assets/schema-worker.js";

export const BRIDGE_DEFAULT_DEADLINE_MS = 30_000;
export const BRIDGE_MAX_DEADLINE_MS = 120_000;

const PERMITTED_WORKER_URLS: ReadonlySet<string> = new Set([
	CONTROLLER_WORKER_URL,
	SCHEMA_WORKER_URL,
]);
const MAX_DETAIL_CHARS = 200;

/* ------------------------------------------------------------------ */
/* Injected seams                                                      */
/* ------------------------------------------------------------------ */

export interface TimerApi {
	setTimer(callback: () => void, delayMs: number): number;
	clearTimer(id: number): void;
}

/** The only surface of a worker that the bridge and the supervisor use. */
export interface WorkerHandle {
	postMessage(message: unknown): void;
	terminate(): void;
	onMessage(listener: (data: unknown) => void): void;
	onFault(listener: (reason: string) => void): void;
}

export type BridgeOutcome =
	| { readonly ok: true; readonly data: JsonValue }
	| { readonly ok: false; readonly reason: string };

export interface BridgeOptions {
	readonly createWorker?: (url: string) => WorkerHandle;
	readonly timers?: TimerApi;
	/** Per-call deadline in whole milliseconds, 1..BRIDGE_MAX_DEADLINE_MS. */
	readonly deadlineMs?: number;
}

export interface WorkerBridge {
	inspect(manifestText: string): Promise<BridgeOutcome>;
	verify(
		receiptText: string,
		pinnedSpkiBase64url: string,
	): Promise<BridgeOutcome>;
	runFixture(fixtureId: string, seed: number): Promise<BridgeOutcome>;
	/** Cancels pending work, terminates the worker and drops late answers. */
	reset(): Promise<BridgeOutcome>;
	/** Accepts an untrusted request body without a request ID. */
	request(body: unknown): Promise<BridgeOutcome>;
	/** Count of messages discarded as stale, unknown or already answered. */
	readonly droppedMessages: number;
	dispose(): void;
}

/* ------------------------------------------------------------------ */
/* Browser adapters                                                    */
/* ------------------------------------------------------------------ */

/** Timers backed by the platform timer functions. */
export function createDefaultTimers(): TimerApi {
	let nextId = 1;
	const handles = new Map<number, ReturnType<typeof setTimeout>>();
	return {
		setTimer(callback: () => void, delayMs: number): number {
			const id = nextId;
			nextId += 1;
			handles.set(
				id,
				setTimeout(() => {
					handles.delete(id);
					callback();
				}, delayMs),
			);
			return id;
		},
		clearTimer(id: number): void {
			const handle = handles.get(id);
			if (handle !== undefined) {
				clearTimeout(handle);
				handles.delete(id);
			}
		},
	};
}

/**
 * Starts a module worker from one of the two stable asset URLs. Any other
 * URL, including blob, data, remote, query-suffixed and traversal forms, is
 * refused before the platform constructor is reached.
 */
export function createBrowserWorker(url: string): WorkerHandle {
	if (!PERMITTED_WORKER_URLS.has(url)) {
		throw new Error("worker url is not permitted");
	}
	const worker = new Worker(url, { type: "module" });
	return {
		postMessage(message: unknown): void {
			worker.postMessage(message);
		},
		terminate(): void {
			worker.terminate();
		},
		onMessage(listener: (data: unknown) => void): void {
			worker.addEventListener("message", (event) => {
				listener(event.data);
			});
		},
		onFault(listener: (reason: string) => void): void {
			worker.addEventListener("error", () => {
				listener("WORKER_ERROR");
			});
			worker.addEventListener("messageerror", () => {
				listener("MESSAGE_ERROR");
			});
		},
	};
}

/* ------------------------------------------------------------------ */
/* Bridge                                                              */
/* ------------------------------------------------------------------ */

interface PendingCall {
	readonly resolve: (outcome: BridgeOutcome) => void;
	readonly timerId: number;
}

function failure(code: string, detail: string): BridgeOutcome {
	return { ok: false, reason: `${code}: ${detail}` };
}

function isRequestBody(value: unknown): value is { [key: string]: unknown } {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function boundedDetail(text: string): string {
	let out = "";
	for (const symbol of text) {
		const code = symbol.codePointAt(0) ?? 0;
		out += code >= 0x20 && code <= 0x7e ? symbol : "?";
		if (out.length >= MAX_DETAIL_CHARS) {
			break;
		}
	}
	return out;
}

export function createWorkerBridge(options: BridgeOptions = {}): WorkerBridge {
	const deadlineMs = options.deadlineMs ?? BRIDGE_DEFAULT_DEADLINE_MS;
	if (
		!Number.isInteger(deadlineMs) ||
		deadlineMs < 1 ||
		deadlineMs > BRIDGE_MAX_DEADLINE_MS
	) {
		throw new RangeError("deadlineMs is outside the supported range");
	}
	const timers = options.timers ?? createDefaultTimers();
	const createWorker = options.createWorker ?? createBrowserWorker;

	const pending = new Map<string, PendingCall>();
	let worker: WorkerHandle | null = null;
	let generation = 0;
	let counter = 0;
	let dropped = 0;
	let disposed = false;

	/** Terminates the current worker; its late messages become stale. */
	function retireWorker(): void {
		generation += 1;
		const current = worker;
		worker = null;
		if (current !== null) {
			current.terminate();
		}
	}

	/** Settles every pending call, then retires the worker. */
	function settleAll(outcomeFor: (requestId: string) => BridgeOutcome): void {
		const entries = [...pending.entries()];
		pending.clear();
		retireWorker();
		for (const [requestId, call] of entries) {
			timers.clearTimer(call.timerId);
			call.resolve(outcomeFor(requestId));
		}
	}

	function onDeadline(requestId: string): void {
		if (!pending.has(requestId)) {
			return;
		}
		settleAll((other) =>
			other === requestId
				? failure(
						"TIMEOUT",
						"no response before the deadline; worker terminated",
					)
				: failure("CANCELLED", "cancelled because another call timed out"),
		);
	}

	function onFault(owner: number): void {
		if (owner !== generation) {
			return;
		}
		settleAll(() =>
			failure("WORKER_FAULT", "worker reported an error and was terminated"),
		);
	}

	function onMessage(owner: number, data: unknown): void {
		if (owner !== generation) {
			dropped += 1;
			return;
		}
		const checked = validateWorkerResponse(data);
		if (!checked.ok) {
			settleAll(() =>
				failure(
					"MALFORMED_RESPONSE",
					"worker message is outside the response schema; worker terminated",
				),
			);
			return;
		}
		const response = checked.value;
		const call = pending.get(response.requestId);
		if (call === undefined) {
			dropped += 1;
			return;
		}
		pending.delete(response.requestId);
		timers.clearTimer(call.timerId);
		call.resolve(
			response.ok
				? { ok: true, data: response.data }
				: { ok: false, reason: response.reason },
		);
	}

	function ensureWorker():
		| { readonly ok: true; readonly worker: WorkerHandle }
		| {
				readonly ok: false;
				readonly errorName: string;
				readonly detail: string;
		  } {
		if (worker !== null) {
			return { ok: true, worker };
		}
		let created: WorkerHandle;
		try {
			created = createWorker(CONTROLLER_WORKER_URL);
		} catch (error) {
			const errorName =
				error instanceof Error && error.name.length > 0 ? error.name : "Error";
			return {
				ok: false,
				errorName,
				detail: "the controller worker did not start",
			};
		}
		const owner = generation;
		worker = created;
		created.onMessage((data) => {
			onMessage(owner, data);
		});
		created.onFault(() => {
			onFault(owner);
		});
		return { ok: true, worker: created };
	}

	function submit(message: WorkerRequest): Promise<BridgeOutcome> {
		return new Promise<BridgeOutcome>((resolve) => {
			const started = ensureWorker();
			if (!started.ok) {
				resolve(failure("WORKER_START_FAILED", started.detail));
				return;
			}
			const active = started.worker;
			const timerId = timers.setTimer(() => {
				onDeadline(message.requestId);
			}, deadlineMs);
			pending.set(message.requestId, { resolve, timerId });
			try {
				active.postMessage(message);
			} catch {
				settleAll(() =>
					failure(
						"WORKER_FAULT",
						"message could not be posted; worker terminated",
					),
				);
			}
		});
	}

	function reset(): Promise<BridgeOutcome> {
		if (disposed) {
			return Promise.resolve(failure("DISPOSED", "the bridge was disposed"));
		}
		settleAll(() => failure("RESET", "call cancelled by reset"));
		return Promise.resolve({ ok: true, data: { reset: true, sequence: 0 } });
	}

	function dispatch(body: unknown): Promise<BridgeOutcome> {
		if (disposed) {
			return Promise.resolve(failure("DISPOSED", "the bridge was disposed"));
		}
		if (!isRequestBody(body) || Object.hasOwn(body, "requestId")) {
			return Promise.resolve(
				failure(
					"REQUEST_REJECTED",
					"body must be an object without a caller-supplied request id",
				),
			);
		}
		counter += 1;
		const candidate: unknown = { ...body, requestId: `req-${counter}` };
		const checked = validateWorkerRequest(candidate);
		if (!checked.ok) {
			return Promise.resolve(
				failure("REQUEST_REJECTED", boundedDetail(checked.reason)),
			);
		}
		if (checked.value.type === "RESET") {
			return reset();
		}
		return submit(checked.value);
	}

	return {
		inspect: (manifestText) => dispatch({ type: "INSPECT", manifestText }),
		verify: (receiptText, pinnedSpkiBase64url) =>
			dispatch({ type: "VERIFY", receiptText, pinnedSpkiBase64url }),
		runFixture: (fixtureId, seed) =>
			dispatch({ type: "RUN_FIXTURE", fixtureId, seed }),
		reset,
		request: dispatch,
		get droppedMessages(): number {
			return dropped;
		},
		dispose(): void {
			disposed = true;
			settleAll(() => failure("DISPOSED", "the bridge was disposed"));
		},
	};
}
