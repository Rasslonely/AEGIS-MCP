/**
 * Node `worker_threads` runner for killable schema work (SYSTEM_ARCHITECTURE
 * §3.5, execution unit 07-02).
 *
 * Two halves live in this module.
 *
 * Worker side: when this file is started as a worker with the boot marker in
 * `workerData`, it builds the shared engine from the core package, warms it
 * up, announces `ready` and answers every request through
 * `handleSchemaWorkerMessage`. Importing the module in the main thread does
 * nothing. The worker imports no file-system, process or network module,
 * never evaluates schema text as code (Ajv compiles only validated schemas),
 * and receives an empty environment, so it holds no key material.
 *
 * Supervisor side: `createSchemaWorkerSupervisor` implements the core
 * `SchemaWorkerRunner` contract over an injected worker factory and injected
 * timers, so it is tested without a gateway. It keeps one worker, runs one
 * request at a time and enforces:
 * - a 5 s startup deadline, ended by the worker's `ready` message;
 * - a 100 ms work deadline (configurable 10 to 100 ms) that starts only after
 *   the request is posted to a ready worker;
 * - termination: when a deadline passes, the supervisor calls
 *   `terminate()` on the worker and resolves with a failure at once. It does
 *   not wait for the termination promise, so a runtime that ignores
 *   termination still yields a failure, and a result that arrives later is
 *   dropped because the worker is already closed;
 * - correlation: a response whose request ID differs from the one in flight,
 *   an unexpected message, an early exit or an error kills the worker and
 *   fails the request. The core client turns every failure into DENY.
 * A killed or crashed worker is replaced on the next request.
 */

import {
	isMainThread,
	parentPort,
	Worker,
	workerData,
} from "node:worker_threads";
import {
	createSchemaEngine,
	handleSchemaWorkerMessage,
	SCHEMA_MIN_WORK_DEADLINE_MS,
	SCHEMA_STARTUP_DEADLINE_MS,
	SCHEMA_WORK_DEADLINE_MS,
	type SchemaRequest,
	type SchemaRunnerFailureCode,
	type SchemaRunnerResult,
	type SchemaWorkerInbound,
	type SchemaWorkerOutbound,
	type SchemaWorkerRunner,
} from "../../core/src/schema.js";

const BOOT_MARKER = "aegis.schema-worker.v1";
const DEFAULT_MAX_PENDING = 64;
const MAX_PENDING_CEILING = 1024;
const WORKER_HEAP_MB = 128;
const WORKER_YOUNG_MB = 32;
const WORKER_STACK_MB = 4;

/* ------------------------------------------------------------------ */
/* Worker side                                                         */
/* ------------------------------------------------------------------ */

function bootSchemaWorker(): void {
	if (isMainThread || parentPort === null) {
		return;
	}
	const data: unknown = workerData;
	if (
		typeof data !== "object" ||
		data === null ||
		!("boot" in data) ||
		data.boot !== BOOT_MARKER
	) {
		return;
	}
	const port = parentPort;
	const engine = createSchemaEngine();
	engine.warmUp();
	port.on("message", (message: unknown) => {
		port.postMessage(handleSchemaWorkerMessage(engine, message));
	});
	const ready: SchemaWorkerOutbound = { type: "ready" };
	port.postMessage(ready);
}

bootSchemaWorker();

/* ------------------------------------------------------------------ */
/* Handle and timer contracts                                          */
/* ------------------------------------------------------------------ */

export interface SchemaWorkerListener {
	message(data: unknown): void;
	error(error: unknown): void;
	exit(code: number): void;
}

/** The part of a worker the supervisor relies on. */
export interface SchemaWorkerHandle {
	postMessage(message: SchemaWorkerInbound): void;
	/** Must stop the thread even if it is stuck in synchronous code. */
	terminate(): Promise<unknown>;
	listen(listener: SchemaWorkerListener): void;
}

export interface SchemaTimers {
	setTimer(callback: () => void, delayMs: number): number;
	clearTimer(id: number): void;
}

export type SchemaWorkerEvent =
	| { readonly kind: "spawned" | "ready" | "terminate_failed" }
	| { readonly kind: "terminated"; readonly reason: SchemaRunnerFailureCode };

function createDefaultTimers(): SchemaTimers {
	const live = new Map<number, ReturnType<typeof setTimeout>>();
	let nextId = 1;
	return {
		setTimer(callback: () => void, delayMs: number): number {
			const id = nextId;
			nextId += 1;
			live.set(
				id,
				setTimeout(() => {
					live.delete(id);
					callback();
				}, delayMs),
			);
			return id;
		},
		clearTimer(id: number): void {
			const handle = live.get(id);
			if (handle !== undefined) {
				clearTimeout(handle);
				live.delete(id);
			}
		},
	};
}

/* ------------------------------------------------------------------ */
/* Node worker adapter                                                 */
/* ------------------------------------------------------------------ */

export interface NodeSchemaWorkerOptions {
	/** Module to run as the worker; defaults to this module. */
	readonly entry?: URL;
	/** Node flags for the worker thread; defaults to none. */
	readonly execArgv?: readonly string[];
}

export function createNodeSchemaWorker(
	options: NodeSchemaWorkerOptions = {},
): SchemaWorkerHandle {
	const worker = new Worker(options.entry ?? new URL(import.meta.url), {
		workerData: { boot: BOOT_MARKER },
		env: {},
		argv: [],
		execArgv: [...(options.execArgv ?? [])],
		resourceLimits: {
			maxOldGenerationSizeMb: WORKER_HEAP_MB,
			maxYoungGenerationSizeMb: WORKER_YOUNG_MB,
			stackSizeMb: WORKER_STACK_MB,
		},
	});
	worker.unref();
	return {
		postMessage(message: SchemaWorkerInbound): void {
			worker.postMessage(message);
		},
		terminate(): Promise<number> {
			return worker.terminate();
		},
		listen(listener: SchemaWorkerListener): void {
			worker.on("message", (data: unknown) => listener.message(data));
			worker.on("error", (error: unknown) => listener.error(error));
			worker.on("exit", (code: number) => listener.exit(code));
		},
	};
}

/* ------------------------------------------------------------------ */
/* Supervisor                                                          */
/* ------------------------------------------------------------------ */

export interface SchemaSupervisorOptions {
	readonly createWorker: () => SchemaWorkerHandle;
	readonly timers?: SchemaTimers;
	/** 1..5000, default 5000. */
	readonly startupDeadlineMs?: number;
	/** 10..100, default 100. */
	readonly workDeadlineMs?: number;
	/** Queued requests allowed behind the one in flight; default 64. */
	readonly maxPending?: number;
	/** Trusted diagnostic hook. It must not throw. */
	readonly observe?: (event: SchemaWorkerEvent) => void;
}

export interface SchemaWorkerSupervisor extends SchemaWorkerRunner {
	/** Terminates the worker and fails queued and future requests. */
	dispose(): void;
}

interface ActiveWorker {
	readonly handle: SchemaWorkerHandle;
	ready: boolean;
	closed: boolean;
}

interface Job {
	readonly request: SchemaRequest;
	readonly resolve: (result: SchemaRunnerResult) => void;
	phase: "queued" | "startup" | "work";
	timer: number | null;
	done: boolean;
	worker: ActiveWorker | null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readResponseId(data: unknown): string | null {
	if (!isRecord(data) || data.type !== "response") {
		return null;
	}
	const response = data.response;
	if (!isRecord(response) || typeof response.requestId !== "string") {
		return null;
	}
	return response.requestId;
}

function requireRange(
	name: string,
	value: number,
	min: number,
	max: number,
): number {
	if (!Number.isInteger(value) || value < min || value > max) {
		throw new RangeError(`${name} must be an integer in ${min}..${max}`);
	}
	return value;
}

function failure(code: SchemaRunnerFailureCode): SchemaRunnerResult {
	return { status: "failure", code };
}

export function createSchemaWorkerSupervisor(
	options: SchemaSupervisorOptions,
): SchemaWorkerSupervisor {
	const startupMs = requireRange(
		"startupDeadlineMs",
		options.startupDeadlineMs ?? SCHEMA_STARTUP_DEADLINE_MS,
		1,
		SCHEMA_STARTUP_DEADLINE_MS,
	);
	const workMs = requireRange(
		"workDeadlineMs",
		options.workDeadlineMs ?? SCHEMA_WORK_DEADLINE_MS,
		SCHEMA_MIN_WORK_DEADLINE_MS,
		SCHEMA_WORK_DEADLINE_MS,
	);
	const maxPending = requireRange(
		"maxPending",
		options.maxPending ?? DEFAULT_MAX_PENDING,
		1,
		MAX_PENDING_CEILING,
	);
	const timers = options.timers ?? createDefaultTimers();
	const queue: Job[] = [];
	let active: ActiveWorker | null = null;
	let running: Job | null = null;
	let disposed = false;

	const emit = (event: SchemaWorkerEvent): void => {
		options.observe?.(event);
	};

	const clearJobTimer = (job: Job): void => {
		if (job.timer !== null) {
			timers.clearTimer(job.timer);
			job.timer = null;
		}
	};

	const finish = (job: Job, result: SchemaRunnerResult): void => {
		if (job.done) {
			return;
		}
		job.done = true;
		clearJobTimer(job);
		if (running === job) {
			running = null;
		}
		job.resolve(result);
		pump();
	};

	/** Closes the worker and calls terminate() without waiting for it. */
	const kill = (
		worker: ActiveWorker,
		reason: SchemaRunnerFailureCode,
	): void => {
		if (worker.closed) {
			return;
		}
		worker.closed = true;
		if (active === worker) {
			active = null;
		}
		let settled: Promise<unknown>;
		try {
			settled = Promise.resolve(worker.handle.terminate());
		} catch {
			emit({ kind: "terminate_failed" });
			return;
		}
		void settled.then(
			() => emit({ kind: "terminated", reason }),
			() => emit({ kind: "terminate_failed" }),
		);
	};

	/** Kills the worker and fails the request it is serving, if any. */
	const fail = (worker: ActiveWorker, code: SchemaRunnerFailureCode): void => {
		const job = running;
		kill(worker, code);
		if (job !== null && job.worker === worker) {
			finish(job, failure(code));
		}
	};

	/** The worker is already gone, so there is nothing to terminate. */
	const lost = (worker: ActiveWorker, code: SchemaRunnerFailureCode): void => {
		if (worker.closed) {
			return;
		}
		worker.closed = true;
		if (active === worker) {
			active = null;
		}
		const job = running;
		if (job !== null && job.worker === worker) {
			finish(job, failure(code));
		}
	};

	const beginWork = (job: Job, worker: ActiveWorker): void => {
		clearJobTimer(job);
		job.phase = "work";
		job.timer = timers.setTimer(() => {
			if (job.done || job.worker !== worker) {
				return;
			}
			job.timer = null;
			fail(worker, "WORK_TIMEOUT");
		}, workMs);
		try {
			worker.handle.postMessage({ type: "request", request: job.request });
		} catch {
			fail(worker, "WORKER_ERROR");
		}
	};

	const onMessage = (worker: ActiveWorker, data: unknown): void => {
		if (worker.closed) {
			return;
		}
		const job = running;
		const serving = job !== null && job.worker === worker ? job : null;
		if (!worker.ready) {
			if (
				serving !== null &&
				serving.phase === "startup" &&
				isRecord(data) &&
				data.type === "ready"
			) {
				worker.ready = true;
				emit({ kind: "ready" });
				beginWork(serving, worker);
				return;
			}
			fail(worker, "MALFORMED_RESPONSE");
			return;
		}
		if (serving === null || serving.phase !== "work") {
			fail(worker, "MALFORMED_RESPONSE");
			return;
		}
		const responseId = readResponseId(data);
		if (responseId === null || responseId !== serving.request.requestId) {
			fail(worker, "MALFORMED_RESPONSE");
			return;
		}
		finish(serving, { status: "response", response: responseOf(data) });
	};

	const spawn = (): ActiveWorker => {
		const handle = options.createWorker();
		const worker: ActiveWorker = { handle, ready: false, closed: false };
		active = worker;
		handle.listen({
			message: (data) => onMessage(worker, data),
			error: () => fail(worker, "WORKER_ERROR"),
			exit: () => lost(worker, "WORKER_EXIT"),
		});
		emit({ kind: "spawned" });
		return worker;
	};

	const start = (job: Job): void => {
		let worker = active;
		if (worker === null) {
			try {
				worker = spawn();
			} catch {
				active = null;
				finish(job, failure("WORKER_ERROR"));
				return;
			}
		}
		job.worker = worker;
		if (worker.ready) {
			beginWork(job, worker);
			return;
		}
		job.phase = "startup";
		const starting = worker;
		job.timer = timers.setTimer(() => {
			if (job.done || job.worker !== starting) {
				return;
			}
			job.timer = null;
			fail(starting, "STARTUP_TIMEOUT");
		}, startupMs);
	};

	function pump(): void {
		if (running !== null || disposed) {
			return;
		}
		const next = queue.shift();
		if (next === undefined) {
			return;
		}
		running = next;
		start(next);
	}

	return {
		run(request: SchemaRequest): Promise<SchemaRunnerResult> {
			return new Promise<SchemaRunnerResult>((resolve) => {
				if (disposed) {
					resolve(failure("DISPOSED"));
					return;
				}
				if (queue.length >= maxPending) {
					resolve(failure("QUEUE_FULL"));
					return;
				}
				queue.push({
					request,
					resolve,
					phase: "queued",
					timer: null,
					done: false,
					worker: null,
				});
				pump();
			});
		},
		dispose(): void {
			if (disposed) {
				return;
			}
			disposed = true;
			const current = running;
			const worker = active;
			if (worker !== null) {
				kill(worker, "DISPOSED");
			}
			if (current !== null) {
				finish(current, failure("DISPOSED"));
			}
			for (const job of queue.splice(0)) {
				finish(job, failure("DISPOSED"));
			}
		},
	};
}

/** The raw response object forwarded to the core client for verification. */
function responseOf(data: unknown): unknown {
	return isRecord(data) ? data.response : undefined;
}
