/**
 * Deterministic process-tree termination (zero orphans).
 *
 * `terminateProcessTree` ends a child and every descendant it started, and it
 * reports success only after it observed that none of them is alive.
 *
 * POSIX: the root must have been spawned with `detached: true`, so its PID is
 * also its process-group ID. The tree is signalled with `kill(-pgid, SIGTERM)`,
 * polled for `graceMs`, then signalled with `kill(-pgid, SIGKILL)` and polled
 * until `hardDeadlineMs`. Liveness covers the whole group, so a grandchild that
 * outlives its parent still counts as alive.
 *
 * Windows: `taskkill.exe /T` walks the parent-child links, so it must run while
 * the root is still alive. `process.kill` is not used because it terminates
 * only the root and would orphan the grandchildren. The graceful phase is
 * `taskkill /PID n /T`; the forced phase adds `/F`.
 *
 * A tree that is still alive at the hard deadline raises `TERMINATION_TIMEOUT`.
 * Nothing here reports success without having observed death.
 */
import { execFile } from "node:child_process";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import type { Clock } from "../../core/src/contracts.js";

/* ------------------------------------------------------------------ */
/* Errors and types                                                    */
/* ------------------------------------------------------------------ */

export type ProcessTreeErrorCode =
	| "INVALID_PID"
	| "TERMINATION_TIMEOUT"
	| "TERMINATION_FAILED";

export class ProcessTreeError extends Error {
	readonly code: ProcessTreeErrorCode;

	constructor(code: ProcessTreeErrorCode, message: string, cause?: unknown) {
		super(message, cause === undefined ? undefined : { cause });
		this.name = "ProcessTreeError";
		this.code = code;
	}
}

/** Delivers termination requests to one process tree. Both return whether a signal reached a target. */
export interface TreeTerminator {
	requestExit(pid: number): Promise<boolean>;
	forceKill(pid: number): Promise<boolean>;
}

export interface TerminateTreeOptions {
	/** Time the tree gets to exit after the graceful request. Default 2000. */
	readonly graceMs?: number;
	/** Total time from the call until the tree must be dead. Default 5000. */
	readonly hardDeadlineMs?: number;
	/** Poll interval for liveness checks. Default 25. */
	readonly pollMs?: number;
	/** Extra PIDs (known descendants) that must also be dead. */
	readonly descendants?: readonly number[];
	readonly platform?: NodeJS.Platform;
	readonly terminator?: TreeTerminator;
	/** Per-PID liveness probe. Defaults to `isProcessAlive` plus a POSIX group check. */
	readonly isAlive?: (pid: number) => boolean;
	readonly clock?: Clock;
	readonly sleep?: (ms: number) => Promise<void>;
}

export interface TerminationReport {
	readonly pid: number;
	readonly platform: NodeJS.Platform;
	/** Phases that were run, in order: `graceful`, `forced`. */
	readonly phases: readonly ("graceful" | "forced")[];
	readonly alreadyDead: boolean;
	readonly escalated: boolean;
	readonly elapsedMs: number;
	readonly checkedPids: readonly number[];
}

export const DEFAULT_GRACE_MS = 2_000;
export const DEFAULT_HARD_DEADLINE_MS = 5_000;
export const DEFAULT_POLL_MS = 25;
const MAX_PID = 2_147_483_647;

const systemClock: Clock = {
	nowUtc: () => new Date().toISOString(),
	monotonicMs: () => performance.now(),
};

const realSleep = (ms: number): Promise<void> =>
	new Promise((resolve) => {
		setTimeout(resolve, ms);
	});

/* ------------------------------------------------------------------ */
/* Liveness                                                            */
/* ------------------------------------------------------------------ */

function isErrnoException(error: unknown): error is NodeJS.ErrnoException {
	return error instanceof Error && "code" in error;
}

function assertPid(pid: number, label = "pid"): void {
	if (!Number.isSafeInteger(pid) || pid <= 0 || pid > MAX_PID) {
		throw new ProcessTreeError(
			"INVALID_PID",
			`${label} must be a positive 31-bit integer`,
		);
	}
}

/** `kill(pid, 0)` probe: ESRCH means dead, EPERM means alive but not ours. */
export function isProcessAlive(pid: number): boolean {
	assertPid(pid);
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		if (isErrnoException(error)) {
			if (error.code === "ESRCH") return false;
			if (error.code === "EPERM") return true;
		}
		throw new ProcessTreeError(
			"TERMINATION_FAILED",
			`liveness probe failed for pid ${pid}`,
			error,
		);
	}
}

/** True while any member of the POSIX process group `pgid` exists. */
function isGroupAlive(pgid: number): boolean {
	try {
		process.kill(-pgid, 0);
		return true;
	} catch (error) {
		if (isErrnoException(error)) {
			if (error.code === "ESRCH") return false;
			if (error.code === "EPERM") return true;
		}
		throw new ProcessTreeError(
			"TERMINATION_FAILED",
			`group liveness probe failed for pgid ${pgid}`,
			error,
		);
	}
}

/* ------------------------------------------------------------------ */
/* Platform terminators                                                */
/* ------------------------------------------------------------------ */

/** Sends `signal`; returns false when the target does not exist. */
function sendSignal(target: number, signal: NodeJS.Signals): boolean {
	try {
		process.kill(target, signal);
		return true;
	} catch (error) {
		if (isErrnoException(error) && error.code === "ESRCH") return false;
		throw new ProcessTreeError(
			"TERMINATION_FAILED",
			`${signal} failed for target ${target}`,
			error,
		);
	}
}

function signalGroup(pgid: number, signal: NodeJS.Signals): boolean {
	if (sendSignal(-pgid, signal)) return true;
	// No group with this ID: the root was not spawned detached. Signal the root alone.
	return sendSignal(pgid, signal);
}

export const posixTerminator: TreeTerminator = {
	requestExit: (pid) => Promise.resolve(signalGroup(pid, "SIGTERM")),
	forceKill: (pid) => Promise.resolve(signalGroup(pid, "SIGKILL")),
};

function taskkillPath(): string {
	const root = process.env.SystemRoot ?? process.env.windir ?? "C:\\Windows";
	return join(root, "System32", "taskkill.exe");
}

function runTaskkill(
	args: readonly string[],
): Promise<{ delivered: boolean; detail: string }> {
	return new Promise((resolve, reject) => {
		execFile(
			taskkillPath(),
			[...args],
			{ shell: false, windowsHide: true, timeout: 10_000 },
			(error, _stdout, stderr) => {
				if (error === null) {
					resolve({ delivered: true, detail: "" });
					return;
				}
				if (typeof error.code === "number") {
					resolve({ delivered: false, detail: stderr.trim() });
					return;
				}
				reject(
					new ProcessTreeError(
						"TERMINATION_FAILED",
						"taskkill.exe could not be run",
						error,
					),
				);
			},
		);
	});
}

export const windowsTerminator: TreeTerminator = {
	async requestExit(pid) {
		const result = await runTaskkill(["/PID", String(pid), "/T"]);
		return result.delivered;
	},
	async forceKill(pid) {
		const result = await runTaskkill(["/PID", String(pid), "/T", "/F"]);
		if (!result.delivered && isProcessAlive(pid)) {
			throw new ProcessTreeError(
				"TERMINATION_FAILED",
				`taskkill /T /F did not terminate pid ${pid}: ${result.detail}`,
			);
		}
		return result.delivered;
	},
};

/* ------------------------------------------------------------------ */
/* terminateProcessTree                                                */
/* ------------------------------------------------------------------ */

function readDuration(
	value: number | undefined,
	fallback: number,
	name: string,
): number {
	const resolved = value ?? fallback;
	if (!Number.isFinite(resolved) || resolved < 0) {
		throw new ProcessTreeError(
			"TERMINATION_FAILED",
			`${name} must be a non-negative finite number`,
		);
	}
	return resolved;
}

export async function terminateProcessTree(
	pid: number,
	options: TerminateTreeOptions = {},
): Promise<TerminationReport> {
	assertPid(pid);
	if (pid === process.pid) {
		throw new ProcessTreeError(
			"INVALID_PID",
			"refusing to terminate the current process",
		);
	}
	const descendants = options.descendants ?? [];
	for (const descendant of descendants) assertPid(descendant, "descendant pid");

	const graceMs = readDuration(options.graceMs, DEFAULT_GRACE_MS, "graceMs");
	const hardDeadlineMs = Math.max(
		graceMs,
		readDuration(
			options.hardDeadlineMs,
			DEFAULT_HARD_DEADLINE_MS,
			"hardDeadlineMs",
		),
	);
	const pollMs = Math.max(
		1,
		readDuration(options.pollMs, DEFAULT_POLL_MS, "pollMs"),
	);
	const platform = options.platform ?? process.platform;
	const terminator =
		options.terminator ??
		(platform === "win32" ? windowsTerminator : posixTerminator);
	const clock = options.clock ?? systemClock;
	const sleep = options.sleep ?? realSleep;
	const injectedAlive = options.isAlive;
	const probe = injectedAlive ?? isProcessAlive;
	const checkedPids = [pid, ...descendants.filter((d) => d !== pid)];

	const aliveNow = (): boolean => {
		if (checkedPids.some((p) => probe(p))) return true;
		return (
			injectedAlive === undefined && platform !== "win32" && isGroupAlive(pid)
		);
	};

	const start = clock.monotonicMs();
	const waitUntilDead = async (deadlineMs: number): Promise<boolean> => {
		for (;;) {
			if (!aliveNow()) return true;
			const remaining = start + deadlineMs - clock.monotonicMs();
			if (remaining <= 0) return false;
			await sleep(Math.min(pollMs, remaining));
		}
	};
	const report = (
		phases: readonly ("graceful" | "forced")[],
		alreadyDead: boolean,
	): TerminationReport => ({
		pid,
		platform,
		phases,
		alreadyDead,
		escalated: phases.includes("forced"),
		elapsedMs: clock.monotonicMs() - start,
		checkedPids,
	});

	if (!aliveNow()) return report([], true);

	await terminator.requestExit(pid);
	if (await waitUntilDead(graceMs)) return report(["graceful"], false);

	await terminator.forceKill(pid);
	if (await waitUntilDead(hardDeadlineMs))
		return report(["graceful", "forced"], false);

	const survivors = checkedPids.filter((p) => probe(p));
	throw new ProcessTreeError(
		"TERMINATION_TIMEOUT",
		`process tree rooted at ${pid} still alive after ${hardDeadlineMs} ms` +
			(survivors.length > 0
				? ` (alive: ${survivors.join(", ")})`
				: " (group members remain)"),
	);
}

/* ------------------------------------------------------------------ */
/* Tracker                                                             */
/* ------------------------------------------------------------------ */

/** Handle for an OS job that owns a tree. Closed after the tree is confirmed dead. */
export interface JobHandle {
	close(): Promise<void>;
}

export interface TrackOptions {
	readonly descendants?: readonly number[];
	readonly job?: JobHandle;
}

export interface ProcessTreeTracker {
	register(pid: number, options?: TrackOptions): void;
	unregister(pid: number): boolean;
	trackedPids(): readonly number[];
	/** Terminates every tracked tree. Trees that fail stay tracked and the call rejects. */
	terminateAll(): Promise<readonly TerminationReport[]>;
}

export function createProcessTreeTracker(
	options: TerminateTreeOptions = {},
): ProcessTreeTracker {
	const tracked = new Map<number, TrackOptions>();

	return {
		register(pid, trackOptions = {}) {
			assertPid(pid);
			for (const d of trackOptions.descendants ?? [])
				assertPid(d, "descendant pid");
			tracked.set(pid, trackOptions);
		},
		unregister: (pid) => tracked.delete(pid),
		trackedPids: () => [...tracked.keys()],
		async terminateAll() {
			const entries = [...tracked.entries()];
			const outcomes = await Promise.allSettled(
				entries.map(async ([pid, entry]) => {
					const report = await terminateProcessTree(pid, {
						...options,
						descendants: [
							...(options.descendants ?? []),
							...(entry.descendants ?? []),
						],
					});
					if (entry.job !== undefined) await entry.job.close();
					tracked.delete(pid);
					return report;
				}),
			);
			const reports: TerminationReport[] = [];
			const failures: unknown[] = [];
			for (const outcome of outcomes) {
				if (outcome.status === "fulfilled") reports.push(outcome.value);
				else failures.push(outcome.reason);
			}
			if (failures.length > 0) {
				const first = failures[0];
				const code =
					first instanceof ProcessTreeError ? first.code : "TERMINATION_FAILED";
				throw new ProcessTreeError(
					code,
					`${failures.length} of ${entries.length} tracked process trees were not terminated`,
					first,
				);
			}
			return reports;
		},
	};
}
