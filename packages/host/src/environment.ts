/**
 * Child environment minimization (SYSTEM_ARCHITECTURE §3.2).
 *
 * `buildChildEnvironment` builds the `env` object for
 * `spawn(executable, argv, { shell: false, cwd, env, windowsHide: true })`.
 * It starts from nothing and adds only:
 *
 *  1. names that the operator-signed profile lists in `environmentNames`,
 *     with the value taken from a reviewed per-server binding;
 *  2. on Windows, `SystemRoot`, which the approved runtime needs;
 *  3. on POSIX, a fixed minimal `PATH`, only when the profile names `PATH`.
 *
 * The parent environment is injected and is never copied. It is consulted
 * for exactly one value (Windows `SystemRoot`) and is never modified. A
 * profile name without a binding is omitted rather than filled from the
 * parent, so no ambient credential, loader hook, proxy setting or poisoned
 * `PATH` can arrive through a name that merely looks harmless.
 *
 * There is no free-text override: authority comes only from a
 * `ValidatedLaunch`, which `validateLaunch` issues after checking the
 * operator signature. A name on the explicit denylist is refused even when
 * the profile lists it.
 *
 * Errors are `EnvironmentError` with a stable `code` and a fixed message.
 * Messages never contain variable names or values. This module is not an OS
 * sandbox and does not claim to contain the child.
 */
import {
	assertValidatedLaunch,
	type ValidatedLaunch,
} from "./launch-profile.js";

/* ------------------------------------------------------------------ */
/* Contract types                                                      */
/* ------------------------------------------------------------------ */

/** Shape of an injected parent environment, compatible with `NodeJS.ProcessEnv`. */
export type ParentEnvironment = Readonly<Record<string, string | undefined>>;

/** Reviewed values keyed by environment name, supplied per server. */
export type ReviewedBindings = Readonly<Record<string, string>>;

export interface ChildEnvironmentOptions {
	/** Never copied or modified. Only Windows `SystemRoot` is read from it. */
	readonly parentEnv: ParentEnvironment;
	/** Injected so both rule sets are testable on any host. */
	readonly platform: NodeJS.Platform;
	/** Reviewed values for names in the signed profile. Absent means none. */
	readonly bindings?: ReviewedBindings;
}

/** Fixed value used when a POSIX profile names `PATH`. */
export const POSIX_MINIMAL_PATH = "/usr/bin:/bin";

/* ------------------------------------------------------------------ */
/* Errors                                                              */
/* ------------------------------------------------------------------ */

const ERROR_MESSAGES = {
	ENV_NAME_INVALID: "environment name list or name is malformed",
	ENV_NAME_DUPLICATE: "environment name is listed more than once",
	ENV_NAME_DENIED: "environment name is on the child denylist",
	BINDINGS_INVALID: "reviewed bindings are not a plain data record",
	BINDING_NOT_IN_PROFILE: "binding names a variable the profile does not list",
	BINDING_RESERVED: "binding targets a host-managed variable",
	BINDING_DUPLICATE: "binding names differ only by case",
	BINDING_VALUE_INVALID: "binding value is not an acceptable string",
	SYSTEMROOT_MISSING: "SystemRoot is required and absent from the parent",
	SYSTEMROOT_AMBIGUOUS: "SystemRoot appears with conflicting values",
	SYSTEMROOT_INVALID: "SystemRoot is not a plain drive-rooted path",
} as const;

export type EnvironmentErrorCode = keyof typeof ERROR_MESSAGES;

export class EnvironmentError extends Error {
	readonly code: EnvironmentErrorCode;

	constructor(code: EnvironmentErrorCode) {
		super(`${code}: ${ERROR_MESSAGES[code]}`);
		this.name = "EnvironmentError";
		this.code = code;
	}
}

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

const MAX_NAMES = 64;
const MAX_NAME_CHARS = 128;
const MAX_VALUE_CHARS = 8192;
const MAX_SYSTEM_ROOT_CHARS = 260;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const PATH_FOLDED = "PATH";
const SYSTEM_ROOT_FOLDED = "SYSTEMROOT";
const SYSTEM_ROOT_NAME = "SystemRoot";
const PATH_NAME = "PATH";
/** Characters Windows forbids in a path segment, plus the drive colon. */
const WINDOWS_FORBIDDEN_PATH_CHARS = "<>|?*:\x22";

/**
 * Upper-case prefixes that are never passed to a child: code-loading hooks,
 * dynamic linker controls, cloud and source-host credentials, SSH and git
 * transport settings, ambient npm configuration, and AEGIS host settings.
 * `NODE_ENV` is the one `NODE_` name that is allowed, as in launch
 * validation.
 */
const DENIED_PREFIXES: readonly string[] = [
	"NODE_",
	"LD_",
	"DYLD",
	"PYTHON",
	"NPM_",
	"AEGIS_",
	"AWS_",
	"AZURE_",
	"GCP_",
	"GOOGLE_",
	"GCLOUD_",
	"CLOUDSDK_",
	"GITHUB_",
	"GITLAB_",
	"GH_",
	"GIT_",
	"SSH_",
];

const DENIED_EXACT: ReadonlySet<string> = new Set([
	"BASH_ENV",
	"ENV",
	"SHELLOPTS",
	"BASHOPTS",
	"PROMPT_COMMAND",
	"PERL5OPT",
	"PERL5LIB",
	"PERLLIB",
	"RUBYOPT",
	"RUBYLIB",
	"JAVA_TOOL_OPTIONS",
	"_JAVA_OPTIONS",
	"JDK_JAVA_OPTIONS",
	"GCONV_PATH",
	"PROXY",
]);

/* ------------------------------------------------------------------ */
/* Names                                                               */
/* ------------------------------------------------------------------ */

/**
 * True when `name` must never reach a child, in any casing. Proxy settings
 * are matched by shape (`*_PROXY`) because every spelling carries
 * credentials or redirects traffic.
 */
export function isDeniedEnvName(name: string): boolean {
	const upper = name.toUpperCase();
	if (upper === "NODE_ENV") {
		return false;
	}
	if (DENIED_EXACT.has(upper) || upper.endsWith("_PROXY")) {
		return true;
	}
	return DENIED_PREFIXES.some((prefix) => upper.startsWith(prefix));
}

/**
 * Checks grammar, uniqueness (casing is not identity) and the denylist, and
 * returns a fresh list in the original order. Used by the builder and
 * exported so each rule can be exercised without a profile.
 */
export function normalizeEnvironmentNames(
	names: readonly string[],
): readonly string[] {
	if (!Array.isArray(names) || names.length > MAX_NAMES) {
		throw new EnvironmentError("ENV_NAME_INVALID");
	}
	const seen = new Set<string>();
	const result: string[] = [];
	for (const name of names) {
		if (
			typeof name !== "string" ||
			name.length === 0 ||
			name.length > MAX_NAME_CHARS ||
			!ENV_NAME.test(name)
		) {
			throw new EnvironmentError("ENV_NAME_INVALID");
		}
		const folded = name.toUpperCase();
		if (seen.has(folded)) {
			throw new EnvironmentError("ENV_NAME_DUPLICATE");
		}
		seen.add(folded);
		if (isDeniedEnvName(name)) {
			throw new EnvironmentError("ENV_NAME_DENIED");
		}
		result.push(name);
	}
	return result;
}

function isHostManaged(name: string): boolean {
	const folded = name.toUpperCase();
	return folded === PATH_FOLDED || folded === SYSTEM_ROOT_FOLDED;
}

/* ------------------------------------------------------------------ */
/* Reviewed bindings                                                   */
/* ------------------------------------------------------------------ */

/** Own enumerable data properties on a plain or null-prototype object. */
function readBindingEntries(bindings: unknown): [string, unknown][] {
	if (
		typeof bindings !== "object" ||
		bindings === null ||
		Array.isArray(bindings)
	) {
		throw new EnvironmentError("BINDINGS_INVALID");
	}
	const prototype = Object.getPrototypeOf(bindings);
	if (prototype !== Object.prototype && prototype !== null) {
		throw new EnvironmentError("BINDINGS_INVALID");
	}
	const keys = Object.keys(bindings);
	if (
		keys.length > MAX_NAMES ||
		Reflect.ownKeys(bindings).length !== keys.length
	) {
		throw new EnvironmentError("BINDINGS_INVALID");
	}
	return keys.map((key) => {
		const descriptor = Object.getOwnPropertyDescriptor(bindings, key);
		if (descriptor === undefined || !("value" in descriptor)) {
			throw new EnvironmentError("BINDINGS_INVALID");
		}
		return [key, descriptor.value];
	});
}

function assertBindingValue(value: unknown): string {
	if (
		typeof value !== "string" ||
		value.length > MAX_VALUE_CHARS ||
		value.includes("\u0000")
	) {
		throw new EnvironmentError("BINDING_VALUE_INVALID");
	}
	return value;
}

/**
 * Maps each binding to the profile spelling of its name. Windows matches
 * names without regard to case; POSIX matches exactly.
 */
function resolveBindings(
	bindings: ReviewedBindings | undefined,
	names: readonly string[],
	windows: boolean,
): Map<string, string> {
	const resolved = new Map<string, string>();
	if (bindings === undefined) {
		return resolved;
	}
	const entries = readBindingEntries(bindings);
	const keyOf = (name: string): string => (windows ? name.toUpperCase() : name);
	const byKey = new Map(names.map((name) => [keyOf(name), name]));
	for (const [key, rawValue] of entries) {
		const profileName = byKey.get(keyOf(key));
		if (profileName === undefined) {
			throw new EnvironmentError("BINDING_NOT_IN_PROFILE");
		}
		if (isHostManaged(profileName)) {
			throw new EnvironmentError("BINDING_RESERVED");
		}
		if (resolved.has(profileName)) {
			throw new EnvironmentError("BINDING_DUPLICATE");
		}
		resolved.set(profileName, assertBindingValue(rawValue));
	}
	return resolved;
}

/* ------------------------------------------------------------------ */
/* Windows SystemRoot                                                  */
/* ------------------------------------------------------------------ */

function isAsciiLetter(code: number): boolean {
	return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

/**
 * `X:\segment[\segment...]` with no UNC, device or relative form, no control
 * or reserved characters, and no empty, `.` or `..` segment.
 */
function isPlainDriveRootedPath(value: string): boolean {
	if (value.length < 4 || value.length > MAX_SYSTEM_ROOT_CHARS) {
		return false;
	}
	if (
		!isAsciiLetter(value.charCodeAt(0)) ||
		value.charAt(1) !== ":" ||
		value.charAt(2) !== "\\"
	) {
		return false;
	}
	for (let index = 3; index < value.length; index += 1) {
		const code = value.charCodeAt(index);
		if (code < 0x20 || code === 0x7f) {
			return false;
		}
		if (WINDOWS_FORBIDDEN_PATH_CHARS.includes(value.charAt(index))) {
			return false;
		}
	}
	return value
		.slice(3)
		.split("\\")
		.every((segment) => segment !== "" && segment !== "." && segment !== "..");
}

/**
 * Reads `SystemRoot` under any casing. Equal duplicates collapse to one
 * value; conflicting duplicates are refused instead of picking a winner.
 */
function readSystemRoot(parentEnv: ParentEnvironment): string {
	const found = new Set<string>();
	for (const key of Object.keys(parentEnv)) {
		if (key.toUpperCase() !== SYSTEM_ROOT_FOLDED) {
			continue;
		}
		const value = parentEnv[key];
		if (typeof value === "string") {
			found.add(value);
		}
	}
	const [first, ...rest] = [...found];
	if (first === undefined) {
		throw new EnvironmentError("SYSTEMROOT_MISSING");
	}
	if (rest.length > 0) {
		throw new EnvironmentError("SYSTEMROOT_AMBIGUOUS");
	}
	if (!isPlainDriveRootedPath(first)) {
		throw new EnvironmentError("SYSTEMROOT_INVALID");
	}
	return first;
}

/* ------------------------------------------------------------------ */
/* Builder                                                             */
/* ------------------------------------------------------------------ */

/**
 * Returns a new frozen environment for the child of `launch`. Throws
 * `LaunchError` (`NOT_VALIDATED`) for anything `validateLaunch` did not
 * issue, and `EnvironmentError` for every other refusal.
 *
 * Host-managed names: `SystemRoot` is supplied on Windows and omitted on
 * POSIX; `PATH` is the fixed minimal value on POSIX when listed and omitted
 * on Windows. Neither can be set through a binding.
 */
export function buildChildEnvironment(
	launch: ValidatedLaunch,
	options: ChildEnvironmentOptions,
): Readonly<Record<string, string>> {
	assertValidatedLaunch(launch);
	const names = normalizeEnvironmentNames(launch.environmentNames);
	const windows = options.platform === "win32";
	const bound = resolveBindings(options.bindings, names, windows);

	const child = new Map<string, string>();
	if (windows) {
		child.set(SYSTEM_ROOT_NAME, readSystemRoot(options.parentEnv));
	}
	for (const name of names) {
		if (isHostManaged(name)) {
			if (!windows && name.toUpperCase() === PATH_FOLDED) {
				child.set(PATH_NAME, POSIX_MINIMAL_PATH);
			}
			continue;
		}
		const value = bound.get(name);
		if (value !== undefined) {
			child.set(name, value);
		}
	}
	return Object.freeze(Object.fromEntries(child));
}
