/**
 * OS containment planning for upstream MCP server launches.
 *
 * `planContainment` turns a validated launch (executable + argv) into a
 * `ContainmentPlan` that says exactly what the OS enforces, and it never claims
 * more than that.
 *
 * Modes (`AEGIS_OS_SANDBOX_MODE`):
 * - `DISABLED`: direct launch, `HOST_UNCONTAINED`.
 * - `REQUIRED`: containment must be verified and trusted, otherwise the plan
 *   throws and the caller must not spawn.
 * - `AUTO` (default): contained when verified, otherwise direct launch that is
 *   reported as `HOST_UNCONTAINED`.
 *
 * Linux: `bwrap` (and `prlimit` when resource limits are requested) are used
 * only from fixed system directories. The binary must resolve inside those
 * directories, be owned by root, and not be writable by group or others, nor
 * sit under a directory that is. A `bwrap` found only through `PATH` (for
 * example `/tmp/bwrap`) is never executed.
 *
 * Windows: a Job Object with `KILL_ON_JOB_CLOSE` (plus optional process memory
 * and active-process limits) is created by the built-in Windows PowerShell
 * from its fixed System32 path. The bridge puts itself in the job before it
 * starts the target, so the target and all its descendants are in the job from
 * their first instruction. When the bridge dies the OS kills the whole tree.
 * This scope is process lifetime and resource limits only: the Job Object
 * gives no filesystem or network isolation, so a request for explicit network
 * denial or filesystem roots is reported as not containable on Windows.
 *
 * Other platforms have no containment mechanism here.
 */
import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, realpathSync, statSync } from "node:fs";
import { delimiter, posix, win32 } from "node:path";
import { LIMITS } from "../../core/src/artifacts.js";
import {
	SANDBOX_STATUSES,
	type SandboxStatus,
} from "../../core/src/contracts.js";

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

export const OS_SANDBOX_MODES = ["AUTO", "REQUIRED", "DISABLED"] as const;
export type OsSandboxMode = (typeof OS_SANDBOX_MODES)[number];
export const OS_SANDBOX_MODE_ENV = "AEGIS_OS_SANDBOX_MODE";

export type OsSandboxErrorCode =
	| "SANDBOX_REQUIRED_UNAVAILABLE"
	| "UNTRUSTED_SANDBOX_BINARY"
	| "INVALID_SANDBOX_SPEC"
	| "INVALID_LIMITS"
	| "FALSE_CONTAINMENT_CLAIM";

export class OsSandboxError extends Error {
	readonly code: OsSandboxErrorCode;

	constructor(code: OsSandboxErrorCode, message: string) {
		super(message);
		this.name = "OsSandboxError";
		this.code = code;
	}
}

export interface SandboxLimits {
	readonly maxMemoryBytes?: number;
	readonly maxProcesses?: number;
	/** Linux denies the network unless this is `true`. */
	readonly allowNetwork?: boolean;
	readonly readOnlyRoots?: readonly string[];
	readonly writableRoots?: readonly string[];
}

/** Facts about a file on disk, gathered without following the caller's PATH. */
export interface BinaryFacts {
	/** Fully resolved path (symlinks followed). */
	readonly realPath: string;
	readonly ownerUid: number;
	/** `st_mode` permission bits. */
	readonly mode: number;
	/** True when any ancestor directory of `realPath` is writable by group or others, or not root-owned. */
	readonly ancestorsUntrusted: boolean;
}

export interface JobObjectCapability {
	readonly systemRoot: string | undefined;
	readonly powershellPath: string | undefined;
	/** True only after a Job Object with KILL_ON_JOB_CLOSE was actually created. */
	readonly killOnCloseVerified: boolean;
	readonly detail: string;
}

/** Everything the planner needs to know about the host. Inject a fixed one in tests. */
export interface SandboxProbe {
	readonly platform: NodeJS.Platform;
	inspectBinary(path: string): BinaryFacts | undefined;
	/** First absolute match for `name` through the caller's PATH, if any. */
	findOnPath(name: string): string | undefined;
	windowsJobObject(): JobObjectCapability;
}

export interface JobObjectDescriptor {
	readonly kind: "powershell-bridge";
	readonly killOnJobClose: true;
	readonly maxMemoryBytes?: number;
	readonly maxProcesses?: number;
}

export interface ContainmentPlan {
	readonly status: SandboxStatus;
	readonly mechanism: "linux-bwrap" | "windows-job-object" | "none";
	readonly executable: string;
	readonly argv: readonly string[];
	readonly shell: false;
	readonly reason: string;
	readonly jobHandle?: JobObjectDescriptor;
}

export interface ContainmentRequest {
	readonly mode: OsSandboxMode;
	readonly executable: string;
	readonly argv: readonly string[];
	readonly limits?: SandboxLimits;
	readonly probe?: SandboxProbe;
}

/* ------------------------------------------------------------------ */
/* Mode parsing and honesty check                                      */
/* ------------------------------------------------------------------ */

export function resolveOsSandboxMode(
	env: Readonly<Record<string, string | undefined>>,
): OsSandboxMode {
	const raw = env[OS_SANDBOX_MODE_ENV];
	if (raw === undefined || raw === "") return "AUTO";
	const mode = OS_SANDBOX_MODES.find((m) => m === raw);
	if (mode === undefined) {
		throw new OsSandboxError(
			"INVALID_SANDBOX_SPEC",
			`${OS_SANDBOX_MODE_ENV} must be one of ${OS_SANDBOX_MODES.join(", ")}`,
		);
	}
	return mode;
}

export function assertHonestSandboxStatus(
	plan: Pick<ContainmentPlan, "status" | "mechanism">,
): void {
	if (!SANDBOX_STATUSES.some((s) => s === plan.status)) {
		throw new OsSandboxError(
			"FALSE_CONTAINMENT_CLAIM",
			"sandbox status is not a known status",
		);
	}
	if (plan.status === "OS_CONTAINED" && plan.mechanism === "none") {
		throw new OsSandboxError(
			"FALSE_CONTAINMENT_CLAIM",
			"OS_CONTAINED claimed without a containment mechanism",
		);
	}
	if (plan.status === "HOST_UNCONTAINED" && plan.mechanism !== "none") {
		throw new OsSandboxError(
			"FALSE_CONTAINMENT_CLAIM",
			"HOST_UNCONTAINED reported while a containment mechanism is set",
		);
	}
}

/* ------------------------------------------------------------------ */
/* Validation                                                          */
/* ------------------------------------------------------------------ */

function assertText(
	value: unknown,
	label: string,
	max: number,
): asserts value is string {
	if (
		typeof value !== "string" ||
		value.length === 0 ||
		value.length > max ||
		value.includes("\0")
	) {
		throw new OsSandboxError(
			"INVALID_SANDBOX_SPEC",
			`${label} must be a non-empty string of at most ${max} characters without NUL`,
		);
	}
}

function assertLaunch(executable: string, argv: readonly string[]): void {
	assertText(executable, "executable", LIMITS.maxPathChars);
	if (!Array.isArray(argv) || argv.length > LIMITS.maxEntrypointArgs) {
		throw new OsSandboxError(
			"INVALID_SANDBOX_SPEC",
			`argv must be an array of at most ${LIMITS.maxEntrypointArgs} entries`,
		);
	}
	for (const arg of argv) {
		if (
			typeof arg !== "string" ||
			arg.length > LIMITS.maxText ||
			arg.includes("\0")
		) {
			throw new OsSandboxError(
				"INVALID_SANDBOX_SPEC",
				"every argv entry must be a string without NUL",
			);
		}
	}
}

function assertLimitInt(
	value: number | undefined,
	label: string,
	max: number,
): void {
	if (value === undefined) return;
	if (!Number.isSafeInteger(value) || value <= 0 || value > max) {
		throw new OsSandboxError(
			"INVALID_LIMITS",
			`${label} must be a positive integer of at most ${max}`,
		);
	}
}

function assertRoots(
	roots: readonly string[] | undefined,
	label: string,
): readonly string[] {
	if (roots === undefined) return [];
	if (!Array.isArray(roots) || roots.length > LIMITS.maxScopes) {
		throw new OsSandboxError(
			"INVALID_SANDBOX_SPEC",
			`${label} must be an array of at most ${LIMITS.maxScopes} paths`,
		);
	}
	for (const root of roots) {
		assertText(root, `${label} entry`, LIMITS.maxPathChars);
		if (
			root === "/" ||
			!posix.isAbsolute(root) ||
			posix.normalize(root) !== root ||
			root.endsWith("/")
		) {
			throw new OsSandboxError(
				"INVALID_SANDBOX_SPEC",
				`${label} entries must be normalized absolute paths other than "/"`,
			);
		}
	}
	return roots;
}

function assertLimits(limits: SandboxLimits): void {
	assertLimitInt(
		limits.maxMemoryBytes,
		"maxMemoryBytes",
		Number.MAX_SAFE_INTEGER,
	);
	assertLimitInt(limits.maxProcesses, "maxProcesses", LIMITS.maxUint32);
	if (
		limits.allowNetwork !== undefined &&
		typeof limits.allowNetwork !== "boolean"
	) {
		throw new OsSandboxError(
			"INVALID_LIMITS",
			"allowNetwork must be a boolean",
		);
	}
}

/* ------------------------------------------------------------------ */
/* Planner                                                             */
/* ------------------------------------------------------------------ */

type Availability =
	| { kind: "contained"; plan: ContainmentPlan }
	| { kind: "unavailable"; reason: string }
	| { kind: "untrusted"; reason: string };

function uncontained(
	request: ContainmentRequest,
	reason: string,
): ContainmentPlan {
	return {
		status: "HOST_UNCONTAINED",
		mechanism: "none",
		executable: request.executable,
		argv: [...request.argv],
		shell: false,
		reason,
	};
}

export function planContainment(request: ContainmentRequest): ContainmentPlan {
	if (!OS_SANDBOX_MODES.some((m) => m === request.mode)) {
		throw new OsSandboxError("INVALID_SANDBOX_SPEC", "unknown sandbox mode");
	}
	assertLaunch(request.executable, request.argv);
	const limits = request.limits ?? {};
	assertLimits(limits);
	const readOnlyRoots = assertRoots(limits.readOnlyRoots, "readOnlyRoots");
	const writableRoots = assertRoots(limits.writableRoots, "writableRoots");

	if (request.mode === "DISABLED") {
		const plan = uncontained(request, "OS sandbox disabled by operator");
		assertHonestSandboxStatus(plan);
		return plan;
	}

	const probe = request.probe ?? createSystemProbe();
	const availability =
		probe.platform === "linux"
			? planLinux(request, probe, limits, readOnlyRoots, writableRoots)
			: probe.platform === "win32"
				? planWindows(request, probe, limits, readOnlyRoots, writableRoots)
				: ({
						kind: "unavailable",
						reason: `no OS containment mechanism for platform ${probe.platform}`,
					} satisfies Availability);

	if (availability.kind === "contained") {
		assertHonestSandboxStatus(availability.plan);
		return availability.plan;
	}
	if (request.mode === "REQUIRED") {
		throw new OsSandboxError(
			availability.kind === "untrusted"
				? "UNTRUSTED_SANDBOX_BINARY"
				: "SANDBOX_REQUIRED_UNAVAILABLE",
			availability.reason,
		);
	}
	const plan = uncontained(request, availability.reason);
	assertHonestSandboxStatus(plan);
	return plan;
}

/* ------------------------------------------------------------------ */
/* Linux: bwrap + prlimit                                              */
/* ------------------------------------------------------------------ */

export const TRUSTED_LINUX_BWRAP_PATHS = [
	"/usr/bin/bwrap",
	"/bin/bwrap",
] as const;
export const TRUSTED_LINUX_PRLIMIT_PATHS = [
	"/usr/bin/prlimit",
	"/bin/prlimit",
] as const;
const TRUSTED_LINUX_DIRS: readonly string[] = ["/usr/bin", "/bin"];

type BinaryLookup =
	| { kind: "found"; path: string }
	| { kind: "missing" }
	| { kind: "untrusted"; reason: string };

function lookupTrustedBinary(
	probe: SandboxProbe,
	name: string,
	candidates: readonly string[],
): BinaryLookup {
	for (const candidate of candidates) {
		const facts = probe.inspectBinary(candidate);
		if (facts === undefined) continue;
		if (!TRUSTED_LINUX_DIRS.includes(posix.dirname(facts.realPath))) {
			return {
				kind: "untrusted",
				reason: `${candidate} resolves to ${facts.realPath}, outside the trusted system directories`,
			};
		}
		if (
			facts.ownerUid !== 0 ||
			(facts.mode & 0o022) !== 0 ||
			(facts.mode & 0o111) === 0
		) {
			return {
				kind: "untrusted",
				reason: `${facts.realPath} is not an executable root-owned file that is closed to group and other writers`,
			};
		}
		if (facts.ancestorsUntrusted) {
			return {
				kind: "untrusted",
				reason: `a parent directory of ${facts.realPath} is writable by non-root users`,
			};
		}
		return { kind: "found", path: candidate };
	}
	const spoof = probe.findOnPath(name);
	if (spoof !== undefined) {
		return {
			kind: "untrusted",
			reason: `${name} was found only at ${spoof}, which is not a trusted system path`,
		};
	}
	return { kind: "missing" };
}

function planLinux(
	request: ContainmentRequest,
	probe: SandboxProbe,
	limits: SandboxLimits,
	readOnlyRoots: readonly string[],
	writableRoots: readonly string[],
): Availability {
	if (!posix.isAbsolute(request.executable)) {
		throw new OsSandboxError(
			"INVALID_SANDBOX_SPEC",
			"a contained launch needs an absolute executable path",
		);
	}
	const bwrap = lookupTrustedBinary(probe, "bwrap", TRUSTED_LINUX_BWRAP_PATHS);
	if (bwrap.kind === "untrusted") return bwrap;
	if (bwrap.kind === "missing") {
		return {
			kind: "unavailable",
			reason: "bwrap is not installed in a trusted system directory",
		};
	}

	const wantsLimits =
		limits.maxMemoryBytes !== undefined || limits.maxProcesses !== undefined;
	let prlimitArgs: string[] = [];
	if (wantsLimits) {
		const prlimit = lookupTrustedBinary(
			probe,
			"prlimit",
			TRUSTED_LINUX_PRLIMIT_PATHS,
		);
		if (prlimit.kind === "untrusted") return prlimit;
		if (prlimit.kind === "missing") {
			return {
				kind: "unavailable",
				reason:
					"resource limits were requested but prlimit is not installed in a trusted system directory",
			};
		}
		prlimitArgs = [prlimit.path];
		if (limits.maxMemoryBytes !== undefined)
			prlimitArgs.push(`--as=${limits.maxMemoryBytes}`);
		if (limits.maxProcesses !== undefined)
			prlimitArgs.push(`--nproc=${limits.maxProcesses}`);
		prlimitArgs.push("--");
	}

	const argv: string[] = [
		"--die-with-parent",
		"--new-session",
		"--ro-bind",
		"/",
		"/",
		"--dev",
		"/dev",
		"--proc",
		"/proc",
	];
	if (limits.allowNetwork !== true) argv.push("--unshare-net");
	for (const root of readOnlyRoots) argv.push("--ro-bind", root, root);
	for (const root of writableRoots) argv.push("--bind", root, root);
	argv.push("--", ...prlimitArgs, request.executable, ...request.argv);

	return {
		kind: "contained",
		plan: {
			status: "OS_CONTAINED",
			mechanism: "linux-bwrap",
			executable: bwrap.path,
			argv,
			shell: false,
			reason:
				limits.allowNetwork === true
					? "bwrap: read-only root, network allowed"
					: "bwrap: read-only root, network unshared",
		},
	};
}

/* ------------------------------------------------------------------ */
/* Windows: Job Object bridge                                          */
/* ------------------------------------------------------------------ */

const JOB_FLAG_ACTIVE_PROCESS = 0x8;
const JOB_FLAG_PROCESS_MEMORY = 0x100;
const JOB_FLAG_KILL_ON_JOB_CLOSE = 0x2000;
const POWERSHELL_COMMAND_LIMIT_CHARS = 30_000;

const JOB_CSHARP = [
	"using System;",
	"using System.Runtime.InteropServices;",
	"public static class AegisJob {",
	"[StructLayout(LayoutKind.Sequential)] struct BASIC { public long PerProcessUserTimeLimit; public long PerJobUserTimeLimit; public uint LimitFlags; public UIntPtr MinimumWorkingSetSize; public UIntPtr MaximumWorkingSetSize; public uint ActiveProcessLimit; public UIntPtr Affinity; public uint PriorityClass; public uint SchedulingClass; }",
	"[StructLayout(LayoutKind.Sequential)] struct IOC { public ulong A; public ulong B; public ulong C; public ulong D; public ulong E; public ulong F; }",
	"[StructLayout(LayoutKind.Sequential)] struct EXT { public BASIC Basic; public IOC Io; public UIntPtr ProcessMemoryLimit; public UIntPtr JobMemoryLimit; public UIntPtr PeakProcessMemoryUsed; public UIntPtr PeakJobMemoryUsed; }",
	'[DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr CreateJobObjectW(IntPtr attrs, string name);',
	'[DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job, int infoClass, ref EXT info, int length);',
	'[DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);',
	"public static IntPtr Create(ulong mem, uint procs) {",
	"IntPtr job = CreateJobObjectW(IntPtr.Zero, null);",
	"if (job == IntPtr.Zero) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());",
	"EXT info = new EXT();",
	`info.Basic.LimitFlags = ${JOB_FLAG_KILL_ON_JOB_CLOSE};`,
	`if (mem > 0) { info.Basic.LimitFlags |= ${JOB_FLAG_PROCESS_MEMORY}; info.ProcessMemoryLimit = new UIntPtr(mem); }`,
	`if (procs > 0) { info.Basic.LimitFlags |= ${JOB_FLAG_ACTIVE_PROCESS}; info.Basic.ActiveProcessLimit = procs; }`,
	"if (!SetInformationJobObject(job, 9, ref info, Marshal.SizeOf(typeof(EXT)))) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());",
	"return job;",
	"}",
	"public static void AssignSelf(IntPtr job) {",
	"if (!AssignProcessToJobObject(job, System.Diagnostics.Process.GetCurrentProcess().Handle)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());",
	"}",
	"}",
];

const JOB_PROBE_MARKER = "AEGIS_JOB_OBJECT_OK";

function jobDefinition(): string[] {
	return [
		"$ProgressPreference = 'SilentlyContinue'",
		"$ErrorActionPreference = 'Stop'",
		"Add-Type -TypeDefinition @'",
		...JOB_CSHARP,
		"'@",
	];
}

function encodePowerShell(lines: readonly string[]): string {
	return Buffer.from(lines.join("\n"), "utf16le").toString("base64");
}

/** Script that creates a real Job Object with KILL_ON_JOB_CLOSE, then reports success. */
export function buildJobProbeScript(): string {
	return encodePowerShell([
		...jobDefinition(),
		"$job = [AegisJob]::Create([uint64]0, [uint32]0)",
		`Write-Output '${JOB_PROBE_MARKER}'`,
	]);
}

/** Quotes one argument for CreateProcess using the CommandLineToArgvW rules. */
export function quoteWindowsArgument(arg: string): string {
	if (arg.length > 0 && !/[\s"]/.test(arg)) return arg;
	let out = '"';
	let backslashes = 0;
	for (const ch of arg) {
		if (ch === "\\") {
			backslashes += 1;
		} else if (ch === '"') {
			out += `${"\\".repeat(backslashes * 2 + 1)}"`;
			backslashes = 0;
		} else {
			out += "\\".repeat(backslashes) + ch;
			backslashes = 0;
		}
	}
	return `${out}${"\\".repeat(backslashes * 2)}"`;
}

/** Script that joins a new Job Object, then runs the target and returns its exit code. */
export function buildJobBridgeScript(
	executable: string,
	argv: readonly string[],
	limits: SandboxLimits,
): string {
	const spec = Buffer.from(
		JSON.stringify({
			file: executable,
			args: argv,
		}),
		"utf8",
	).toString("base64");
	const mem = limits.maxMemoryBytes ?? 0;
	// The bridge itself is a member of the job, so it takes one slot of the process budget.
	const procs = limits.maxProcesses === undefined ? 0 : limits.maxProcesses + 1;
	return encodePowerShell([
		...jobDefinition(),
		`$spec = [System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${spec}')) | ConvertFrom-Json`,
		`$job = [AegisJob]::Create([uint64]${mem}, [uint32]${procs})`,
		"[AegisJob]::AssignSelf($job)",
		"$a = @($spec.args)",
		"& ([string]$spec.file) @a",
		"exit $LASTEXITCODE",
	]);
}

function planWindows(
	request: ContainmentRequest,
	probe: SandboxProbe,
	limits: SandboxLimits,
	readOnlyRoots: readonly string[],
	writableRoots: readonly string[],
): Availability {
	if (!win32.isAbsolute(request.executable)) {
		throw new OsSandboxError(
			"INVALID_SANDBOX_SPEC",
			"a contained launch needs an absolute executable path",
		);
	}
	if (
		readOnlyRoots.length > 0 ||
		writableRoots.length > 0 ||
		limits.allowNetwork === false
	) {
		return {
			kind: "unavailable",
			reason:
				"the Windows Job Object bridge cannot enforce filesystem roots or network denial",
		};
	}
	const capability = probe.windowsJobObject();
	const { systemRoot, powershellPath } = capability;
	if (
		systemRoot === undefined ||
		powershellPath === undefined ||
		!win32.isAbsolute(systemRoot)
	) {
		return {
			kind: "unavailable",
			reason: `Windows PowerShell not found: ${capability.detail}`,
		};
	}
	const expected = win32.normalize(
		win32.join(
			systemRoot,
			"System32",
			"WindowsPowerShell",
			"v1.0",
			"powershell.exe",
		),
	);
	if (
		win32.normalize(powershellPath).toLowerCase() !== expected.toLowerCase()
	) {
		return {
			kind: "untrusted",
			reason: `powershell.exe at ${powershellPath} is not the System32 binary`,
		};
	}
	if (!capability.killOnCloseVerified) {
		return {
			kind: "unavailable",
			reason: `Job Object with KILL_ON_JOB_CLOSE not verified: ${capability.detail}`,
		};
	}
	const encoded = buildJobBridgeScript(
		request.executable,
		request.argv,
		limits,
	);
	if (encoded.length > POWERSHELL_COMMAND_LIMIT_CHARS) {
		throw new OsSandboxError(
			"INVALID_SANDBOX_SPEC",
			"launch is too large for the Job Object bridge command line",
		);
	}
	const descriptor: JobObjectDescriptor = {
		kind: "powershell-bridge",
		killOnJobClose: true,
		...(limits.maxMemoryBytes === undefined
			? {}
			: { maxMemoryBytes: limits.maxMemoryBytes }),
		...(limits.maxProcesses === undefined
			? {}
			: { maxProcesses: limits.maxProcesses }),
	};
	return {
		kind: "contained",
		plan: {
			status: "OS_CONTAINED",
			mechanism: "windows-job-object",
			executable: powershellPath,
			argv: [
				"-NoLogo",
				"-NoProfile",
				"-NonInteractive",
				"-EncodedCommand",
				encoded,
			],
			shell: false,
			reason:
				"Job Object KILL_ON_JOB_CLOSE: process-tree lifetime and resource limits only, no filesystem or network isolation",
			jobHandle: descriptor,
		},
	};
}

/* ------------------------------------------------------------------ */
/* System probe                                                        */
/* ------------------------------------------------------------------ */

function inspectPosixBinary(path: string): BinaryFacts | undefined {
	if (!existsSync(path)) return undefined;
	const realPath = realpathSync(path);
	const stat = statSync(realPath);
	if (!stat.isFile()) return undefined;
	let ancestorsUntrusted = false;
	for (let dir = posix.dirname(realPath); ; dir = posix.dirname(dir)) {
		const dirStat = lstatSync(dir);
		if (dirStat.uid !== 0 || (dirStat.mode & 0o022) !== 0)
			ancestorsUntrusted = true;
		if (dir === "/") break;
	}
	return {
		realPath,
		ownerUid: stat.uid,
		mode: stat.mode & 0o7777,
		ancestorsUntrusted,
	};
}

function findOnSystemPath(name: string): string | undefined {
	const entries = (process.env.PATH ?? "").split(delimiter);
	for (const entry of entries) {
		if (!posix.isAbsolute(entry)) continue;
		const candidate = posix.join(entry, name);
		if (existsSync(candidate)) return candidate;
	}
	return undefined;
}

let cachedJobCapability: JobObjectCapability | undefined;

function detectWindowsJobObject(): JobObjectCapability {
	if (cachedJobCapability !== undefined) return cachedJobCapability;
	const systemRoot = process.env.SystemRoot ?? process.env.windir;
	if (systemRoot === undefined) {
		cachedJobCapability = {
			systemRoot,
			powershellPath: undefined,
			killOnCloseVerified: false,
			detail: "SystemRoot is not set",
		};
		return cachedJobCapability;
	}
	const powershellPath = win32.join(
		systemRoot,
		"System32",
		"WindowsPowerShell",
		"v1.0",
		"powershell.exe",
	);
	if (!existsSync(powershellPath)) {
		cachedJobCapability = {
			systemRoot,
			powershellPath: undefined,
			killOnCloseVerified: false,
			detail: `${powershellPath} does not exist`,
		};
		return cachedJobCapability;
	}
	try {
		execFileSync(
			powershellPath,
			[
				"-NoLogo",
				"-NoProfile",
				"-NonInteractive",
				"-InputFormat",
				"None",
				"-EncodedCommand",
				buildJobProbeScript(),
			],
			{
				shell: false,
				windowsHide: true,
				timeout: 5_000,
				stdio: "ignore",
			},
		);
		cachedJobCapability = {
			systemRoot,
			powershellPath,
			killOnCloseVerified: true,
			detail: "Job Object created",
		};
	} catch (error) {
		cachedJobCapability = {
			systemRoot,
			powershellPath,
			killOnCloseVerified: false,
			detail:
				error instanceof Error ? error.message : "Job Object probe failed",
		};
	}
	return cachedJobCapability;
}

export function createSystemProbe(): SandboxProbe {
	return {
		platform: process.platform,
		inspectBinary: inspectPosixBinary,
		findOnPath: findOnSystemPath,
		windowsJobObject: detectWindowsJobObject,
	};
}
