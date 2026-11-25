/**
 * Multi-runtime launch grammars (SYSTEM_ARCHITECTURE §3.1, §3.4).
 *
 * The node grammar lives in `launch-profile.ts` and stays signed-envelope
 * based. This module adds the `python`, `oci` and `native` grammars and one
 * brand, `ValidatedRuntimeLaunch`, that all four runtime kinds share. The
 * process layer spawns only from that brand, always with `shell: false`.
 *
 * - python: a venv interpreter (`python`, `python3`, `python3.N`), either one
 *   reviewed `.py` script or one reviewed `-m <module>`, and a dependency lock
 *   (`requirements.txt`, `uv.lock` or `pyproject.toml`) pinned by SHA-256.
 *   Inline code (`-c`, clustered `-Ic`, `-Im`), `-X`, `-W`, `-i`, `-`, package
 *   managers as modules (`-m pip`, `-m uv`, ...), downloaders anywhere in argv
 *   and `PYTHON*` / `PIP_*` / `UV_*` environment names are refused. A venv
 *   whose interpreter is a link to a system interpreter fails the real-path
 *   check, so the reviewed venv must hold a copy of its interpreter.
 * - oci: a `docker` or `podman` executable pinned by SHA-256 plus an
 *   `OciLaunchSpec` whose argv is built by `oci-pin.ts` from a digest pinned
 *   image. Mutable tags, sandbox widening options and runtime sockets never
 *   reach the argv.
 * - native: a binary under an operator-owned root, pinned by SHA-256, with the
 *   exact reviewed argv. Shells, interpreters, downloaders, batch launchers
 *   and files that are not native executables are refused.
 *
 * Common to all grammars: canonical absolute real paths without links, closed
 * environment name allowlists, untrusted-writer checks, two digest passes with
 * a real-path recheck between them, and `LaunchError` with a stable code and
 * a fixed message. `HASH_TO_EXEC_NOTICE` applies unchanged: the interval
 * between hashing and `exec` is narrowed, not closed.
 */
import {
	basename,
	dirname,
	isAbsolute,
	join,
	normalize,
	parse,
	sep,
} from "node:path";
import { LIMITS } from "../../core/src/artifacts.js";
import { CanonicalError, sha256 } from "../../core/src/canonical.js";
import type { OciLaunchSpec, RuntimeKind } from "../../core/src/contracts.js";
import { CryptoError, constantTimeEqual } from "../../core/src/crypto.js";
import { createNodeInstallInspector } from "./bootstrap.js";
import {
	type InstallInspector,
	LaunchError,
	type LaunchErrorCode,
	type ValidatedLaunch,
	type ValidateLaunchOptions,
	validateLaunch,
} from "./launch-profile.js";
import { buildOciLaunchArgs, parseOciLaunchSpec } from "./oci-pin.js";

/* ------------------------------------------------------------------ */
/* Input contracts                                                     */
/* ------------------------------------------------------------------ */

export interface PythonRuntimeInput {
	runtimeKind: "python";
	/** Canonical real directory that must contain `cwd`, the script and the lock. */
	installRoot: string;
	/** Canonical real venv directory that must contain the interpreter. */
	venvRoot: string;
	executable: string;
	executableSha256: string;
	/** Interpreter arguments, without the interpreter itself. */
	argv: readonly string[];
	/** When present, `argv` must equal this exactly. */
	expectedArgv?: readonly string[];
	cwd: string;
	envAllowlist: readonly string[];
	/** Required when `argv` launches a script file. Not allowed for `-m`. */
	entrypointSha256?: string;
	lockfilePath: string;
	lockfileSha256: string;
}

export interface OciRuntimeInput {
	runtimeKind: "oci";
	/** The `docker` or `podman` binary. */
	executable: string;
	executableSha256: string;
	/** Parsed by `oci-pin.ts`. Anything that is not a pinned spec is refused. */
	ociSpec: unknown;
	/** Reviewed container network for `egress_reviewed`. */
	egressNetwork?: string;
	cwd: string;
	envAllowlist: readonly string[];
}

export interface NativeRuntimeInput {
	runtimeKind: "native";
	/** Canonical real directory owned by the operator that holds the binary. */
	operatorRoot: string;
	executable: string;
	executableSha256: string;
	argv: readonly string[];
	/** The exact reviewed argv. `argv` must equal it. */
	expectedArgv: readonly string[];
	cwd: string;
	envAllowlist: readonly string[];
}

export interface NodeRuntimeInput {
	runtimeKind: "node";
	/** Signed launch envelope, parsed and verified by `validateLaunch`. */
	envelope: unknown;
	options: ValidateLaunchOptions;
}

export type RuntimeInput =
	| NodeRuntimeInput
	| PythonRuntimeInput
	| OciRuntimeInput
	| NativeRuntimeInput;

export interface RuntimeValidationOptions {
	/** Replaces the real file system and ACL view. Used by tests and tooling. */
	inspector?: InstallInspector;
}

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

const MAX_ARG_CHARS = LIMITS.maxPathChars;
const MAX_ENV_NAMES = 64;
const MAX_ENV_NAME_CHARS = 128;
const MAX_EXECUTABLE_BYTES = 256 * 1024 * 1024;
const MAX_ENTRYPOINT_BYTES = 32 * 1024 * 1024;
const MAX_LOCK_BYTES = 16 * 1024 * 1024;
const NODE_LOCK_FILE_NAME = "package-lock.json";

const WINDOWS = process.platform === "win32";
const HEX_64 = /^[0-9a-f]{64}$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const BATCH_EXTENSION = /\.(?:cmd|bat)$/i;
const PYTHON_SCRIPT_EXTENSION = /\.py$/;
/** Characters permitted in an argument. No whitespace, quotes or shell syntax. */
const ARG_CHARS = /^[A-Za-z0-9_./:\\=+@,-]+$/;
const LONG_OPTION = /^--([A-Za-z0-9][A-Za-z0-9-]*)(?:=.*)?$/;
const PYTHON_MODULE = /^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$/;
const PYTHON_NAME = WINDOWS
	? /^python(?:3(?:\.[0-9]{1,2})?)?\.exe$/i
	: /^python(?:3(?:\.[0-9]{1,2})?)?$/;
const LOCK_FILE_NAMES: ReadonlySet<string> = new Set([
	"requirements.txt",
	"uv.lock",
	"pyproject.toml",
]);
/** Interpreter flags that cannot run inline code, load extensions or open a REPL. */
const PYTHON_FLAGS: ReadonlySet<string> = new Set([
	"-I",
	"-u",
	"-B",
	"-E",
	"-s",
	"-S",
	"-O",
	"-OO",
	"-q",
]);
/** Modules that install packages, run arbitrary code or open an interpreter. */
const DENIED_PYTHON_MODULES: ReadonlySet<string> = new Set([
	"pip",
	"pipx",
	"uv",
	"uvx",
	"ensurepip",
	"venv",
	"virtualenv",
	"runpy",
	"code",
	"codeop",
	"idlelib",
	"pdb",
	"timeit",
	"trace",
	"cprofile",
	"profile",
	"setuptools",
	"easy_install",
	"pkg_resources",
	"poetry",
	"pdm",
	"conda",
]);
const DENIED_LONG_OPTIONS =
	/^(?:command|eval|exec|code|shell|install|index-url|extra-index-url|find-links|trusted-host)$/;
const DOWNLOADER_NAMES: ReadonlySet<string> = new Set([
	"uvx",
	"uv",
	"pip",
	"pipx",
	"npx",
	"npm",
	"pnpm",
	"yarn",
	"bunx",
	"bun",
	"pdm",
	"poetry",
	"conda",
]);
const DOWNLOADER_PATTERN = /^pip[0-9]+(?:\.[0-9]+)*$/;
/** Shells, interpreters, downloaders and launchers that are never a native tool. */
const DENIED_NATIVE_NAMES: ReadonlySet<string> = new Set([
	"sh",
	"bash",
	"zsh",
	"dash",
	"ash",
	"ksh",
	"csh",
	"tcsh",
	"fish",
	"busybox",
	"env",
	"cmd",
	"powershell",
	"pwsh",
	"wscript",
	"cscript",
	"mshta",
	"rundll32",
	"regsvr32",
	"node",
	"nodejs",
	"deno",
	"ruby",
	"perl",
	"php",
	"lua",
	"sudo",
	"su",
	"doas",
	"curl",
	"wget",
	...DOWNLOADER_NAMES,
]);
const DENIED_NATIVE_PATTERN = /^(?:python|pypy)[0-9.]*w?$|^pip[0-9.]*$/;
const OCI_RUNTIME_NAMES: ReadonlySet<string> = new Set(["docker", "podman"]);

/* ------------------------------------------------------------------ */
/* Strict shape parsing                                                */
/* ------------------------------------------------------------------ */

function shapeInvalid(): LaunchError {
	return new LaunchError("SHAPE_INVALID");
}

/**
 * Own enumerable data properties on a plain object. `required` must all be
 * present, `optional` may be absent or `undefined`. Accessors, symbols, extra
 * keys and exotic prototypes are rejected.
 */
function exactRecord(
	value: unknown,
	required: readonly string[],
	optional: readonly string[] = [],
): Record<string, unknown> {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw shapeInvalid();
	}
	const prototype = Object.getPrototypeOf(value);
	if (prototype !== Object.prototype && prototype !== null) {
		throw shapeInvalid();
	}
	const allowed = new Set([...required, ...optional]);
	const copy: Record<string, unknown> = Object.create(null);
	for (const key of Reflect.ownKeys(value)) {
		if (typeof key !== "string" || !allowed.has(key)) {
			throw shapeInvalid();
		}
		const descriptor = Object.getOwnPropertyDescriptor(value, key);
		if (
			descriptor === undefined ||
			!("value" in descriptor) ||
			descriptor.enumerable !== true
		) {
			throw shapeInvalid();
		}
		if (descriptor.value !== undefined) {
			copy[key] = descriptor.value;
		}
	}
	for (const key of required) {
		if (!(key in copy)) {
			throw shapeInvalid();
		}
	}
	return copy;
}

/** Printable, well-formed UTF-16 text within `[min, max]` code units. */
function cleanText(value: unknown, min: number, max: number): string {
	if (typeof value !== "string" || value.length < min || value.length > max) {
		throw shapeInvalid();
	}
	for (let index = 0; index < value.length; index += 1) {
		const unit = value.charCodeAt(index);
		if (unit < 0x20 || unit === 0x7f) {
			throw shapeInvalid();
		}
		if (unit >= 0xd800 && unit <= 0xdbff) {
			const next = value.charCodeAt(index + 1);
			if (!(next >= 0xdc00 && next <= 0xdfff)) {
				throw shapeInvalid();
			}
			index += 1;
		} else if (unit >= 0xdc00 && unit <= 0xdfff) {
			throw shapeInvalid();
		}
	}
	return value;
}

function hex64(value: unknown): string {
	if (typeof value !== "string" || !HEX_64.test(value)) {
		throw shapeInvalid();
	}
	return value;
}

function pathText(value: unknown): string {
	return cleanText(value, 1, LIMITS.maxPathChars);
}

function stringArray(value: unknown, maxLength: number): string[] {
	if (!Array.isArray(value) || value.length > maxLength) {
		throw shapeInvalid();
	}
	if (Reflect.ownKeys(value).length !== value.length + 1) {
		throw shapeInvalid();
	}
	const items: string[] = [];
	for (let index = 0; index < value.length; index += 1) {
		const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
		if (descriptor === undefined || !("value" in descriptor)) {
			throw shapeInvalid();
		}
		items.push(cleanText(descriptor.value, 0, MAX_ARG_CHARS));
	}
	return items;
}

function envNames(value: unknown): string[] {
	const names = stringArray(value, MAX_ENV_NAMES).map((name) => {
		if (name.length === 0 || name.length > MAX_ENV_NAME_CHARS) {
			throw shapeInvalid();
		}
		if (!ENV_NAME.test(name)) {
			throw shapeInvalid();
		}
		return name;
	});
	const folded = new Set(names.map((name) => name.toUpperCase()));
	if (folded.size !== names.length) {
		throw shapeInvalid();
	}
	return names;
}

function parsePythonInput(input: unknown): PythonRuntimeInput {
	const record = exactRecord(
		input,
		[
			"runtimeKind",
			"installRoot",
			"venvRoot",
			"executable",
			"executableSha256",
			"argv",
			"cwd",
			"envAllowlist",
			"lockfilePath",
			"lockfileSha256",
		],
		["expectedArgv", "entrypointSha256"],
	);
	if (record.runtimeKind !== "python") {
		throw shapeInvalid();
	}
	const parsed: PythonRuntimeInput = {
		runtimeKind: "python",
		installRoot: pathText(record.installRoot),
		venvRoot: pathText(record.venvRoot),
		executable: pathText(record.executable),
		executableSha256: hex64(record.executableSha256),
		argv: stringArray(record.argv, LIMITS.maxEntrypointArgs),
		cwd: pathText(record.cwd),
		envAllowlist: envNames(record.envAllowlist),
		lockfilePath: pathText(record.lockfilePath),
		lockfileSha256: hex64(record.lockfileSha256),
	};
	if (record.expectedArgv !== undefined) {
		parsed.expectedArgv = stringArray(
			record.expectedArgv,
			LIMITS.maxEntrypointArgs,
		);
	}
	if (record.entrypointSha256 !== undefined) {
		parsed.entrypointSha256 = hex64(record.entrypointSha256);
	}
	return parsed;
}

function parseOciInput(input: unknown): OciRuntimeInput {
	const record = exactRecord(
		input,
		[
			"runtimeKind",
			"executable",
			"executableSha256",
			"ociSpec",
			"cwd",
			"envAllowlist",
		],
		["egressNetwork"],
	);
	if (record.runtimeKind !== "oci") {
		throw shapeInvalid();
	}
	const parsed: OciRuntimeInput = {
		runtimeKind: "oci",
		executable: pathText(record.executable),
		executableSha256: hex64(record.executableSha256),
		ociSpec: record.ociSpec,
		cwd: pathText(record.cwd),
		envAllowlist: envNames(record.envAllowlist),
	};
	if (record.egressNetwork !== undefined) {
		parsed.egressNetwork = cleanText(record.egressNetwork, 0, 128);
	}
	return parsed;
}

function parseNativeInput(input: unknown): NativeRuntimeInput {
	const record = exactRecord(input, [
		"runtimeKind",
		"operatorRoot",
		"executable",
		"executableSha256",
		"argv",
		"expectedArgv",
		"cwd",
		"envAllowlist",
	]);
	if (record.runtimeKind !== "native") {
		throw shapeInvalid();
	}
	return {
		runtimeKind: "native",
		operatorRoot: pathText(record.operatorRoot),
		executable: pathText(record.executable),
		executableSha256: hex64(record.executableSha256),
		argv: stringArray(record.argv, LIMITS.maxEntrypointArgs),
		expectedArgv: stringArray(record.expectedArgv, LIMITS.maxEntrypointArgs),
		cwd: pathText(record.cwd),
		envAllowlist: envNames(record.envAllowlist),
	};
}

function parseNodeInput(input: unknown): NodeRuntimeInput {
	const record = exactRecord(input, ["runtimeKind", "envelope", "options"]);
	const options = record.options;
	if (record.runtimeKind !== "node" || typeof options !== "object") {
		throw shapeInvalid();
	}
	if (options === null || Array.isArray(options)) {
		throw shapeInvalid();
	}
	return {
		runtimeKind: "node",
		envelope: record.envelope,
		options: options as ValidateLaunchOptions,
	};
}

/* ------------------------------------------------------------------ */
/* Path helpers                                                        */
/* ------------------------------------------------------------------ */

function pathKey(path: string): string {
	return process.platform === "linux" ? path : path.toLowerCase();
}

function isInsideOrEqual(child: string, parent: string): boolean {
	const c = pathKey(child);
	const p = pathKey(parent);
	return c === p || c.startsWith(p.endsWith(sep) ? p : p + sep);
}

/** Absolute, already normalized, no `..`, no trailing separator, not a root. */
function isCanonicalAbsolutePath(path: string): boolean {
	if (!isAbsolute(path) || normalize(path) !== path) {
		return false;
	}
	const root = parse(path).root;
	if (path === root || path.endsWith(sep)) {
		return false;
	}
	const segments = path.slice(root.length).split(sep);
	if (segments.some((s) => s === "" || s === "." || s === "..")) {
		return false;
	}
	if (WINDOWS) {
		if (!/^[A-Za-z]:\\/.test(path)) {
			return false;
		}
		if (segments.some((s) => /[<>:"|?*]/.test(s) || /[. ]$/.test(s))) {
			return false;
		}
	}
	return true;
}

function assertCanonicalPath(path: string): void {
	if (!isCanonicalAbsolutePath(path)) {
		throw new LaunchError("PATH_INVALID");
	}
}

function assertContained(
	child: string,
	parent: string,
	allowEqual: boolean,
): void {
	const equal = pathKey(child) === pathKey(parent);
	if (!isInsideOrEqual(child, parent) || (equal && !allowEqual)) {
		throw new LaunchError("PATH_OUTSIDE_ROOT");
	}
}

/** Directories from `dirname(path)` up to and including `root`. */
function directoriesUpTo(path: string, root: string): string[] {
	const directories: string[] = [];
	let current = dirname(path);
	while (isInsideOrEqual(current, root)) {
		directories.push(current);
		if (pathKey(current) === pathKey(root)) {
			break;
		}
		const parent = dirname(current);
		if (parent === current) {
			break;
		}
		current = parent;
	}
	return directories;
}

/* ------------------------------------------------------------------ */
/* Grammar                                                             */
/* ------------------------------------------------------------------ */

function argvDenied(): LaunchError {
	return new LaunchError("ARGV_NOT_ALLOWED");
}

function isDownloaderToken(arg: string): boolean {
	const last = arg.split(/[\\/]/).pop() ?? arg;
	const name = last.toLowerCase().replace(/\.(?:exe|cmd|bat|js|py)$/, "");
	return DOWNLOADER_NAMES.has(name) || DOWNLOADER_PATTERN.test(name);
}

/**
 * One argument. Plain characters only, never a downloader. With `strict`,
 * single-dash flags and long options that evaluate or install are refused.
 */
function assertPlainArg(arg: string, strict: boolean): void {
	if (
		typeof arg !== "string" ||
		arg.length === 0 ||
		arg.length > MAX_ARG_CHARS ||
		!ARG_CHARS.test(arg)
	) {
		throw argvDenied();
	}
	if (isDownloaderToken(arg)) {
		throw argvDenied();
	}
	if (strict && arg.startsWith("-")) {
		const name = LONG_OPTION.exec(arg)?.[1];
		if (name === undefined || DENIED_LONG_OPTIONS.test(name.toLowerCase())) {
			throw argvDenied();
		}
	}
}

function sameArgv(a: readonly string[], b: readonly string[]): boolean {
	return a.length === b.length && a.every((value, index) => value === b[index]);
}

function assertExpectedArgv(
	argv: readonly string[],
	expectedArgv: readonly string[] | undefined,
): void {
	if (expectedArgv !== undefined && !sameArgv(argv, expectedArgv)) {
		throw new LaunchError("ARGV_MISMATCH");
	}
}

function isForbiddenEnvName(name: string): boolean {
	const upper = name.toUpperCase();
	return (
		(upper.startsWith("NODE_") && upper !== "NODE_ENV") ||
		upper.startsWith("LD_") ||
		upper.startsWith("DYLD_") ||
		upper.startsWith("PYTHON") ||
		upper.startsWith("PIP_") ||
		upper.startsWith("UV_") ||
		upper.startsWith("NPM_CONFIG_") ||
		upper.startsWith("DOCKER_") ||
		upper.startsWith("CONTAINER_") ||
		upper.startsWith("CONTAINERS_") ||
		upper.startsWith("PODMAN_") ||
		upper.startsWith("PERL5") ||
		upper === "REGISTRY_AUTH_FILE" ||
		upper === "RUBYOPT" ||
		upper === "RUBYLIB" ||
		upper === "JAVA_TOOL_OPTIONS" ||
		upper === "_JAVA_OPTIONS" ||
		upper === "BASH_ENV" ||
		upper === "ENV"
	);
}

function assertEnvAllowed(names: readonly string[]): void {
	if (names.some(isForbiddenEnvName)) {
		throw new LaunchError("ENV_NAME_NOT_ALLOWED");
	}
}

/** Executable name without the platform suffix, or `undefined` when it has no valid suffix. */
function executableStem(path: string): string | undefined {
	const name = basename(path);
	if (!WINDOWS) {
		return name;
	}
	return name.toLowerCase().endsWith(".exe") ? name.slice(0, -4) : undefined;
}

function assertNotBatch(path: string): void {
	if (BATCH_EXTENSION.test(path)) {
		throw new LaunchError("BATCH_LAUNCH_UNSUPPORTED");
	}
}

function assertPythonExecutable(path: string): void {
	assertNotBatch(path);
	if (!PYTHON_NAME.test(basename(path))) {
		throw new LaunchError("EXECUTABLE_NOT_ALLOWED");
	}
}

function assertOciExecutable(path: string): void {
	assertNotBatch(path);
	const stem = executableStem(path);
	if (
		stem === undefined ||
		!OCI_RUNTIME_NAMES.has(WINDOWS ? stem.toLowerCase() : stem)
	) {
		throw new LaunchError("EXECUTABLE_NOT_ALLOWED");
	}
}

function assertNativeExecutable(path: string): void {
	assertNotBatch(path);
	const stem = executableStem(path)?.toLowerCase();
	if (
		stem === undefined ||
		stem.length === 0 ||
		DENIED_NATIVE_NAMES.has(stem) ||
		DENIED_NATIVE_PATTERN.test(stem)
	) {
		throw new LaunchError("EXECUTABLE_NOT_ALLOWED");
	}
}

/** Mach-O thin and fat magic numbers, both byte orders. */
const MACH_O_MAGICS: readonly (readonly number[])[] = [
	[0xcf, 0xfa, 0xed, 0xfe],
	[0xce, 0xfa, 0xed, 0xfe],
	[0xfe, 0xed, 0xfa, 0xcf],
	[0xfe, 0xed, 0xfa, 0xce],
	[0xca, 0xfe, 0xba, 0xbe],
];

function startsWithBytes(bytes: Uint8Array, magic: readonly number[]): boolean {
	return (
		bytes.length >= magic.length &&
		magic.every((value, index) => bytes[index] === value)
	);
}

/** True when the bytes start like a native executable of this platform. */
function hasNativeHeader(bytes: Uint8Array): boolean {
	if (process.platform === "win32") {
		return startsWithBytes(bytes, [0x4d, 0x5a]);
	}
	if (process.platform === "darwin") {
		return MACH_O_MAGICS.some((magic) => startsWithBytes(bytes, magic));
	}
	return startsWithBytes(bytes, [0x7f, 0x45, 0x4c, 0x46]);
}

interface PythonTarget {
	entrypoint: string | undefined;
	module: string | undefined;
}

/**
 * Python argv is `[...flags, <script> | -m <module>, ...args]`. Flags come
 * from a closed set of exact tokens, so clustered forms such as `-Ic` or `-Im`
 * never match. The remaining arguments are plain tokens or `--name[=value]`
 * options, never single-dash flags.
 */
function parsePythonArgv(argv: readonly string[]): PythonTarget {
	if (argv.length === 0 || argv.length > LIMITS.maxEntrypointArgs) {
		throw argvDenied();
	}
	let target: PythonTarget | undefined;
	let rest: readonly string[] = [];
	for (let index = 0; index < argv.length; index += 1) {
		const arg = argv[index];
		if (arg === undefined) {
			throw argvDenied();
		}
		if (arg === "-m") {
			const module = argv[index + 1];
			if (
				module === undefined ||
				!PYTHON_MODULE.test(module) ||
				DENIED_PYTHON_MODULES.has(
					(module.split(".")[0] ?? module).toLowerCase(),
				)
			) {
				throw argvDenied();
			}
			target = { entrypoint: undefined, module };
			rest = argv.slice(index + 2);
			break;
		}
		if (arg.startsWith("-")) {
			if (!PYTHON_FLAGS.has(arg)) {
				throw argvDenied();
			}
			continue;
		}
		target = { entrypoint: arg, module: undefined };
		rest = argv.slice(index + 1);
		break;
	}
	if (target === undefined) {
		throw argvDenied();
	}
	for (const arg of argv.slice(0, argv.length - rest.length)) {
		if (isDownloaderToken(arg)) {
			throw argvDenied();
		}
	}
	for (const arg of rest) {
		assertPlainArg(arg, true);
	}
	return target;
}

function assertLockName(path: string): void {
	if (!LOCK_FILE_NAMES.has(basename(path))) {
		throw new LaunchError("LOCK_MISSING");
	}
}

/* ------------------------------------------------------------------ */
/* ValidatedRuntimeLaunch                                              */
/* ------------------------------------------------------------------ */

const ISSUE_TOKEN: symbol = Symbol("aegis.runtime.issue");

/** A reviewed container spec with every nested value frozen. */
export type PinnedOciSpec = Readonly<Omit<OciLaunchSpec, "entrypointArgs">> & {
	readonly entrypointArgs: readonly string[];
};

export interface ValidatedRuntimeLaunchFields {
	runtimeKind: RuntimeKind;
	executable: string;
	executableSha256: string;
	argv: readonly string[];
	cwd: string;
	envAllowlist: readonly string[];
	lockfilePath?: string | undefined;
	lockfileSha256?: string | undefined;
	ociSpec?: OciLaunchSpec | PinnedOciSpec | undefined;
	approvedProfileSha256?: string | undefined;
}

function pinOciSpec(spec: OciLaunchSpec | PinnedOciSpec): PinnedOciSpec {
	return Object.freeze({
		schemaVersion: spec.schemaVersion,
		imageRef: spec.imageRef,
		imageDigestSha256: spec.imageDigestSha256,
		readOnlyRootfs: spec.readOnlyRootfs,
		dropCapabilities: spec.dropCapabilities,
		networkMode: spec.networkMode,
		entrypointArgs: Object.freeze([...spec.entrypointArgs]),
	});
}

/**
 * The only value the process layer may spawn from for any runtime kind.
 * Issued exclusively by the validators in this module: the constructor refuses
 * callers without the module private token, and brand membership is an ES
 * private field that `JSON.parse`, spread, `Object.assign` and forged
 * prototypes cannot reproduce. Instances are deeply frozen.
 */
export class ValidatedRuntimeLaunch {
	readonly #issued = true;
	readonly runtimeKind: RuntimeKind;
	readonly executable: string;
	readonly executableSha256: string;
	readonly argv: readonly string[];
	readonly cwd: string;
	readonly envAllowlist: readonly string[];
	readonly lockfilePath: string | undefined;
	readonly lockfileSha256: string | undefined;
	readonly ociSpec: PinnedOciSpec | undefined;
	readonly approvedProfileSha256: string | undefined;
	/** Spawn contract: `spawn(executable, argv, { shell: false, cwd, env, windowsHide: true })`. */
	readonly shell = false;
	readonly windowsHide = true;

	constructor(token: symbol, fields: ValidatedRuntimeLaunchFields) {
		if (token !== ISSUE_TOKEN) {
			throw new LaunchError("NOT_VALIDATED");
		}
		this.runtimeKind = fields.runtimeKind;
		this.executable = fields.executable;
		this.executableSha256 = fields.executableSha256;
		this.argv = Object.freeze([...fields.argv]);
		this.cwd = fields.cwd;
		this.envAllowlist = Object.freeze([...fields.envAllowlist]);
		this.lockfilePath = fields.lockfilePath;
		this.lockfileSha256 = fields.lockfileSha256;
		this.ociSpec =
			fields.ociSpec === undefined ? undefined : pinOciSpec(fields.ociSpec);
		this.approvedProfileSha256 = fields.approvedProfileSha256;
		Object.freeze(this);
	}

	static isIssued(value: unknown): value is ValidatedRuntimeLaunch {
		return typeof value === "object" && value !== null && #issued in value;
	}
}

export function isValidatedRuntimeLaunch(
	value: unknown,
): value is ValidatedRuntimeLaunch {
	return ValidatedRuntimeLaunch.isIssued(value);
}

export function assertValidatedRuntimeLaunch(
	value: unknown,
): asserts value is ValidatedRuntimeLaunch {
	if (!ValidatedRuntimeLaunch.isIssued(value)) {
		throw new LaunchError("NOT_VALIDATED");
	}
}

/* ------------------------------------------------------------------ */
/* Shared file system checks                                           */
/* ------------------------------------------------------------------ */

/** Maps any non-LaunchError failure from the inspector to `code`. */
function inspect<T>(code: LaunchErrorCode, operation: () => T): T {
	try {
		return operation();
	} catch (error) {
		if (error instanceof LaunchError) {
			throw error;
		}
		throw new LaunchError(code, { cause: error });
	}
}

/** Runs a crypto operation; an unusable runtime is "unavailable", not a verdict. */
async function cryptoGuard<T>(operation: () => Promise<T>): Promise<T> {
	try {
		return await operation();
	} catch (error) {
		if (error instanceof CryptoError || error instanceof CanonicalError) {
			throw new LaunchError("VERIFICATION_UNAVAILABLE", { cause: error });
		}
		throw error;
	}
}

function assertRoot(root: string, inspector: InstallInspector): void {
	if (!isCanonicalAbsolutePath(root)) {
		throw new LaunchError("INSTALL_ROOT_INVALID");
	}
	if (
		inspect("INSTALL_ROOT_INVALID", () => inspector.realpath(root)) !== root
	) {
		throw new LaunchError("INSTALL_ROOT_INVALID");
	}
	if (
		inspect("INSTALL_ROOT_INVALID", () => inspector.kind(root)) !== "directory"
	) {
		throw new LaunchError("INSTALL_ROOT_INVALID");
	}
}

/** The path must be its own real path and the expected kind of entry. */
function assertRealEntry(
	path: string,
	expected: "file" | "directory",
	inspector: InstallInspector,
): void {
	let resolved: string;
	try {
		resolved = inspector.realpath(path);
	} catch (cause) {
		throw new LaunchError("PATH_NOT_REAL", { cause });
	}
	if (resolved !== path) {
		throw new LaunchError("PATH_NOT_REAL");
	}
	if (inspect("PATH_KIND_INVALID", () => inspector.kind(path)) !== expected) {
		throw new LaunchError("PATH_KIND_INVALID");
	}
}

function assertNoUntrustedWriters(
	paths: Iterable<string>,
	trees: Iterable<string>,
	inspector: InstallInspector,
): void {
	for (const path of new Set(paths)) {
		const writers = inspect("PERMISSION_UNVERIFIED", () =>
			inspector.untrustedWritersOf(path),
		);
		if (writers.length > 0) {
			throw new LaunchError("UNTRUSTED_WRITABLE");
		}
	}
	for (const root of new Set(trees)) {
		const writers = inspect("PERMISSION_UNVERIFIED", () =>
			inspector.untrustedWritersInTree(root),
		);
		if (writers.length > 0) {
			throw new LaunchError("UNTRUSTED_WRITABLE");
		}
	}
}

interface PinnedFile {
	path: string;
	maxBytes: number;
	digest: string;
	mismatch: LaunchErrorCode;
	/** Refuse the file unless it starts like a native executable. */
	nativeHeader?: boolean;
}

async function digestOf(
	file: PinnedFile,
	inspector: InstallInspector,
	checkHeader: boolean,
): Promise<string> {
	const bytes = inspect("FILE_UNREADABLE", () =>
		inspector.readFile(file.path, file.maxBytes),
	);
	if (bytes.length > file.maxBytes) {
		throw new LaunchError("FILE_TOO_LARGE");
	}
	if (checkHeader && file.nativeHeader === true && !hasNativeHeader(bytes)) {
		throw new LaunchError("EXECUTABLE_NOT_ALLOWED");
	}
	return cryptoGuard(() => sha256(bytes));
}

/**
 * Digest every pinned file, confirm the real paths did not move, then digest
 * again. This narrows the window; it does not close the hash-to-exec race
 * (see `HASH_TO_EXEC_NOTICE`).
 */
async function verifyPinnedFiles(
	files: readonly PinnedFile[],
	inspector: InstallInspector,
	extraRealPaths: readonly string[],
): Promise<void> {
	for (const file of files) {
		const actual = await digestOf(file, inspector, true);
		if (!constantTimeEqual(actual, file.digest)) {
			throw new LaunchError(file.mismatch);
		}
	}
	for (const path of [...extraRealPaths, ...files.map((file) => file.path)]) {
		let resolved: string;
		try {
			resolved = inspector.realpath(path);
		} catch (cause) {
			throw new LaunchError("CHANGED_DURING_VALIDATION", { cause });
		}
		if (resolved !== path) {
			throw new LaunchError("CHANGED_DURING_VALIDATION");
		}
	}
	for (const file of files) {
		const again = await digestOf(file, inspector, false);
		if (!constantTimeEqual(again, file.digest)) {
			throw new LaunchError("CHANGED_DURING_VALIDATION");
		}
	}
}

function inspectorOf(
	options: RuntimeValidationOptions | undefined,
): InstallInspector {
	return options?.inspector ?? createNodeInstallInspector();
}

/* ------------------------------------------------------------------ */
/* Python                                                              */
/* ------------------------------------------------------------------ */

export async function validatePythonLaunch(
	input: PythonRuntimeInput,
	options?: RuntimeValidationOptions,
): Promise<ValidatedRuntimeLaunch> {
	const parsed = parsePythonInput(input);
	const inspector = inspectorOf(options);
	const { executable, cwd, venvRoot, installRoot, lockfilePath } = parsed;

	assertCanonicalPath(executable);
	assertCanonicalPath(cwd);
	assertCanonicalPath(lockfilePath);
	assertPythonExecutable(executable);
	const target = parsePythonArgv(parsed.argv);
	const entrypoint = target.entrypoint;
	if (entrypoint !== undefined) {
		assertNotBatch(entrypoint);
		assertCanonicalPath(entrypoint);
		if (!PYTHON_SCRIPT_EXTENSION.test(entrypoint)) {
			throw new LaunchError("ENTRYPOINT_NOT_ALLOWED");
		}
		if (parsed.entrypointSha256 === undefined) {
			throw new LaunchError("ENTRYPOINT_DIGEST_MISMATCH");
		}
	} else if (parsed.entrypointSha256 !== undefined) {
		throw new LaunchError("SHAPE_INVALID");
	}
	assertEnvAllowed(parsed.envAllowlist);
	assertExpectedArgv(parsed.argv, parsed.expectedArgv);
	assertLockName(lockfilePath);

	assertRoot(installRoot, inspector);
	assertRoot(venvRoot, inspector);
	assertContained(executable, venvRoot, false);
	assertContained(cwd, installRoot, true);
	assertContained(lockfilePath, cwd, false);
	if (entrypoint !== undefined) {
		assertContained(entrypoint, cwd, false);
	}

	assertRealEntry(cwd, "directory", inspector);
	if (entrypoint !== undefined) {
		assertRealEntry(entrypoint, "file", inspector);
	}
	assertRealEntry(executable, "file", inspector);
	if (
		inspect("PATH_KIND_INVALID", () => inspector.kind(lockfilePath)) ===
		"missing"
	) {
		throw new LaunchError("LOCK_MISSING");
	}
	assertRealEntry(lockfilePath, "file", inspector);

	const links = inspect("PERMISSION_UNVERIFIED", () =>
		inspector.linksInTree(cwd),
	);
	if (links.length > 0) {
		throw new LaunchError("SYMLINK_IN_TREE");
	}

	const guarded = new Set<string>([
		executable,
		...directoriesUpTo(executable, venvRoot),
		installRoot,
		cwd,
		lockfilePath,
		...directoriesUpTo(lockfilePath, cwd),
	]);
	if (entrypoint !== undefined) {
		guarded.add(entrypoint);
		for (const directory of directoriesUpTo(entrypoint, cwd)) {
			guarded.add(directory);
		}
	}
	assertNoUntrustedWriters(guarded, [venvRoot, cwd], inspector);

	const pinned: PinnedFile[] = [
		{
			path: executable,
			maxBytes: MAX_EXECUTABLE_BYTES,
			digest: parsed.executableSha256,
			mismatch: "EXECUTABLE_DIGEST_MISMATCH",
		},
	];
	if (entrypoint !== undefined && parsed.entrypointSha256 !== undefined) {
		pinned.push({
			path: entrypoint,
			maxBytes: MAX_ENTRYPOINT_BYTES,
			digest: parsed.entrypointSha256,
			mismatch: "ENTRYPOINT_DIGEST_MISMATCH",
		});
	}
	pinned.push({
		path: lockfilePath,
		maxBytes: MAX_LOCK_BYTES,
		digest: parsed.lockfileSha256,
		mismatch: "LOCK_DIGEST_MISMATCH",
	});
	await verifyPinnedFiles(pinned, inspector, [cwd]);

	return new ValidatedRuntimeLaunch(ISSUE_TOKEN, {
		runtimeKind: "python",
		executable,
		executableSha256: parsed.executableSha256,
		argv: parsed.argv,
		cwd,
		envAllowlist: parsed.envAllowlist,
		lockfilePath,
		lockfileSha256: parsed.lockfileSha256,
	});
}

/* ------------------------------------------------------------------ */
/* OCI                                                                 */
/* ------------------------------------------------------------------ */

export async function validateOciRuntimeLaunch(
	input: OciRuntimeInput,
	options?: RuntimeValidationOptions,
): Promise<ValidatedRuntimeLaunch> {
	const parsed = parseOciInput(input);
	const inspector = inspectorOf(options);
	const { executable, cwd } = parsed;

	assertCanonicalPath(executable);
	assertCanonicalPath(cwd);
	assertOciExecutable(executable);
	assertEnvAllowed(parsed.envAllowlist);
	const spec = parseOciLaunchSpec(parsed.ociSpec);
	const argv = buildOciLaunchArgs(
		spec,
		parsed.egressNetwork === undefined
			? undefined
			: { egressNetwork: parsed.egressNetwork },
	);

	assertRealEntry(cwd, "directory", inspector);
	assertRealEntry(executable, "file", inspector);
	assertNoUntrustedWriters([executable, dirname(executable)], [], inspector);
	await verifyPinnedFiles(
		[
			{
				path: executable,
				maxBytes: MAX_EXECUTABLE_BYTES,
				digest: parsed.executableSha256,
				mismatch: "EXECUTABLE_DIGEST_MISMATCH",
				nativeHeader: true,
			},
		],
		inspector,
		[cwd],
	);

	return new ValidatedRuntimeLaunch(ISSUE_TOKEN, {
		runtimeKind: "oci",
		executable,
		executableSha256: parsed.executableSha256,
		argv,
		cwd,
		envAllowlist: parsed.envAllowlist,
		ociSpec: spec,
	});
}

/* ------------------------------------------------------------------ */
/* Native                                                              */
/* ------------------------------------------------------------------ */

export async function validateNativeLaunch(
	input: NativeRuntimeInput,
	options?: RuntimeValidationOptions,
): Promise<ValidatedRuntimeLaunch> {
	const parsed = parseNativeInput(input);
	const inspector = inspectorOf(options);
	const { executable, cwd, operatorRoot } = parsed;

	assertCanonicalPath(executable);
	assertCanonicalPath(cwd);
	assertNativeExecutable(executable);
	if (parsed.argv.length > LIMITS.maxEntrypointArgs) {
		throw argvDenied();
	}
	for (const arg of parsed.argv) {
		assertPlainArg(arg, false);
	}
	assertEnvAllowed(parsed.envAllowlist);
	assertExpectedArgv(parsed.argv, parsed.expectedArgv);

	assertRoot(operatorRoot, inspector);
	assertContained(executable, operatorRoot, false);
	assertRealEntry(executable, "file", inspector);
	assertRealEntry(cwd, "directory", inspector);
	assertNoUntrustedWriters(
		[executable, ...directoriesUpTo(executable, operatorRoot)],
		[],
		inspector,
	);
	await verifyPinnedFiles(
		[
			{
				path: executable,
				maxBytes: MAX_EXECUTABLE_BYTES,
				digest: parsed.executableSha256,
				mismatch: "EXECUTABLE_DIGEST_MISMATCH",
				nativeHeader: true,
			},
		],
		inspector,
		[cwd],
	);

	return new ValidatedRuntimeLaunch(ISSUE_TOKEN, {
		runtimeKind: "native",
		executable,
		executableSha256: parsed.executableSha256,
		argv: parsed.argv,
		cwd,
		envAllowlist: parsed.envAllowlist,
	});
}

/* ------------------------------------------------------------------ */
/* Node (delegates to the signed launch profile)                       */
/* ------------------------------------------------------------------ */

function fromNodeLaunch(launch: ValidatedLaunch): ValidatedRuntimeLaunch {
	return new ValidatedRuntimeLaunch(ISSUE_TOKEN, {
		runtimeKind: "node",
		executable: launch.executable,
		executableSha256: launch.executableSha256,
		argv: launch.argv,
		cwd: launch.cwd,
		envAllowlist: launch.environmentNames,
		lockfilePath: join(launch.cwd, NODE_LOCK_FILE_NAME),
		lockfileSha256: launch.dependencyLockSha256,
		approvedProfileSha256: launch.approvedProfileSha256,
	});
}

export async function validateNodeRuntimeLaunch(
	input: NodeRuntimeInput,
): Promise<ValidatedRuntimeLaunch> {
	const parsed = parseNodeInput(input);
	return fromNodeLaunch(await validateLaunch(parsed.envelope, parsed.options));
}

/* ------------------------------------------------------------------ */
/* Dispatch                                                            */
/* ------------------------------------------------------------------ */

/** Routes one runtime input to the validator for its `runtimeKind`. */
export async function validateRuntimeLaunch(
	input: RuntimeInput,
	options?: RuntimeValidationOptions,
): Promise<ValidatedRuntimeLaunch> {
	if (typeof input !== "object" || input === null) {
		throw shapeInvalid();
	}
	const kind: unknown = Reflect.get(input, "runtimeKind");
	switch (kind) {
		case "node":
			return validateNodeRuntimeLaunch(input as NodeRuntimeInput);
		case "python":
			return validatePythonLaunch(input as PythonRuntimeInput, options);
		case "oci":
			return validateOciRuntimeLaunch(input as OciRuntimeInput, options);
		case "native":
			return validateNativeLaunch(input as NativeRuntimeInput, options);
		default:
			throw shapeInvalid();
	}
}
