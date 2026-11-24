/**
 * Launch profile contract and validation (SYSTEM_ARCHITECTURE §3.2, §3.4).
 *
 * A `LaunchProfile` pins exactly what the host may start: one `node` runtime,
 * one approved script and the exact reviewed argv. It travels inside a signed
 * envelope `{ profile, keyId, signature }`. The signature is an Ed25519
 * signature by a pinned `operator` key under the `AEGIS-LAUNCH-v1` domain over
 * `JCS({ profile, keyId })`.
 *
 * `approvedProfileSha256` is the SHA-256 of the JCS bytes of the unsigned
 * profile with that one field removed. The digest never covers itself and the
 * signature is never part of any digest.
 *
 * `validateLaunch` is the only producer of `ValidatedLaunch`. The value is
 * issued after, in order: strict shape parsing, operator signature, profile
 * digest, grammar (executable, entrypoint, argv, environment names), install
 * root and path containment, real-path and no-link checks, ownership and
 * writability policy, executable / entrypoint / dependency lock digests, and a
 * final re-check that nothing moved while the digests were computed. Parsed
 * JSON, structural copies and cast objects are never accepted as authority.
 *
 * Scope of the V1 grammar: a pinned `node` binary plus one approved
 * `.js` / `.mjs` / `.cjs` script and its exact reviewed argv. Alternate node
 * flags, loaders, package managers, shells, batch launchers and other
 * runtimes are refused until a separate grammar and pinning exist.
 *
 * Residual risk, stated plainly: see `HASH_TO_EXEC_NOTICE`. This module checks
 * digests before spawn and cannot make the interval between hashing and
 * `exec` atomic. It is not an OS sandbox.
 *
 * Errors are `LaunchError` with a stable `code` and a fixed message. Messages
 * never contain paths, digests or profile content.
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
import { LIMITS, type Signature } from "../../core/src/artifacts.js";
import {
	CanonicalError,
	canonicalBytes,
	parseBounded,
	sha256,
} from "../../core/src/canonical.js";
import {
	base64urlDecode,
	CryptoError,
	constantTimeEqual,
	DOMAINS,
	type DomainVerification,
	verifyDomainPayload,
} from "../../core/src/crypto.js";
import { type KeyRole, KeysError, type TrustedKey } from "./keys.js";

/* ------------------------------------------------------------------ */
/* Contract types                                                      */
/* ------------------------------------------------------------------ */

/** §3.2 field order. The tuple is the single source for shape checks. */
export const LAUNCH_PROFILE_FIELDS = [
	"serverId",
	"executableRealPath",
	"executableSha256",
	"entrypointRealPath",
	"entrypointSha256",
	"argv",
	"cwdRealPath",
	"dependencyLockSha256",
	"environmentNames",
	"approvedProfileSha256",
] as const;

/**
 * Declared as a type alias (not an interface) so a profile is assignable to
 * `JsonValue` and can be signed and canonicalized without casts.
 */
export type LaunchProfile = {
	serverId: string;
	executableRealPath: string;
	executableSha256: string;
	entrypointRealPath: string;
	entrypointSha256: string;
	argv: string[];
	cwdRealPath: string;
	dependencyLockSha256: string;
	environmentNames: string[];
	approvedProfileSha256: string;
};

export type UnsignedLaunchProfile = Omit<
	LaunchProfile,
	"approvedProfileSha256"
>;

export type SignedLaunchEnvelope = {
	profile: LaunchProfile;
	keyId: string;
	signature: Signature;
};

export const HASH_TO_EXEC_NOTICE =
	"The hash-to-exec race is not closed by this validation: digests are " +
	"checked before spawn, but the operating system may open different bytes " +
	"afterwards. V1 assumes an immutable install tree and runtime that only " +
	"trusted principals can write. Neither a process sandbox nor an atomic " +
	"verify-and-exec is provided.";

/* ------------------------------------------------------------------ */
/* Errors                                                              */
/* ------------------------------------------------------------------ */

const ERROR_MESSAGES = {
	SHAPE_INVALID: "launch envelope is malformed",
	SIGNER_UNTRUSTED: "signing key is not a trusted operator key",
	SIGNATURE_KEY_MISMATCH: "signature keyId does not match the envelope keyId",
	SIGNATURE_INVALID: "operator signature does not verify",
	VERIFICATION_UNAVAILABLE: "signature verification could not be performed",
	PROFILE_DIGEST_MISMATCH: "approvedProfileSha256 does not match the profile",
	PATH_INVALID: "path is not an absolute canonical path",
	PATH_OUTSIDE_ROOT: "path is outside its permitted root",
	PATH_NOT_REAL: "path is missing or is not its own real path",
	PATH_KIND_INVALID: "path is not the expected kind of file system entry",
	INSTALL_ROOT_INVALID: "install root is not a canonical real directory",
	SYMLINK_IN_TREE: "link or reparse point found in the package tree",
	TREE_TOO_LARGE: "package tree exceeds the inspection limit",
	UNTRUSTED_WRITABLE: "location is writable by an untrusted principal",
	PERMISSION_UNVERIFIED: "access control state could not be established",
	EXECUTABLE_NOT_ALLOWED: "executable is not the pinned node runtime",
	BATCH_LAUNCH_UNSUPPORTED: "batch launchers are not supported",
	ENTRYPOINT_NOT_ALLOWED: "entrypoint is not an approved script type",
	ARGV_NOT_ALLOWED: "argv is outside the approved grammar",
	ARGV_MISMATCH: "argv differs from the exact reviewed argv",
	ENV_NAME_NOT_ALLOWED: "environment name can alter code loading",
	FILE_UNREADABLE: "file could not be read",
	FILE_TOO_LARGE: "file exceeds the digest size limit",
	LOCK_MISSING: "dependency lock file is missing",
	EXECUTABLE_DIGEST_MISMATCH: "executable digest does not match the profile",
	ENTRYPOINT_DIGEST_MISMATCH: "entrypoint digest does not match the profile",
	LOCK_DIGEST_MISMATCH: "dependency lock digest does not match the profile",
	CHANGED_DURING_VALIDATION: "a file or path changed during validation",
	NOT_VALIDATED: "value was not issued by launch validation",
} as const;

export type LaunchErrorCode = keyof typeof ERROR_MESSAGES;

export class LaunchError extends Error {
	readonly code: LaunchErrorCode;

	constructor(code: LaunchErrorCode, options?: { cause?: unknown }) {
		super(`${code}: ${ERROR_MESSAGES[code]}`, options);
		this.name = "LaunchError";
		this.code = code;
	}
}

/* ------------------------------------------------------------------ */
/* Install inspection seam                                             */
/* ------------------------------------------------------------------ */

export type EntryKind = "file" | "directory" | "link" | "other" | "missing";

/**
 * File system and access-control view of the install. The real
 * implementation lives in bootstrap.ts. Tests and tooling can replace single
 * members to observe or perturb one question at a time.
 */
export interface InstallInspector {
	/** Fully resolved path. Throws when the path does not exist. */
	realpath(path: string): string;
	/** `lstat`-based kind. Never follows a final link. */
	kind(path: string): EntryKind;
	/** Reads at most `maxBytes + 1` bytes so oversize input can be detected. */
	readFile(path: string, maxBytes: number): Uint8Array;
	/** Links, junctions and reparse points anywhere below `root`. */
	linksInTree(root: string): string[];
	/** Principals (or descriptors) that can write `path` and are not trusted. */
	untrustedWritersOf(path: string): string[];
	/** The same question for `root` and every entry below it. */
	untrustedWritersInTree(root: string): string[];
}

/** Anything that can resolve a pinned key for a role, normally `KeyTrustStore`. */
export interface SignerResolver {
	resolve(keyId: string, role: KeyRole): Promise<TrustedKey>;
}

export interface ValidateLaunchOptions {
	trustStore: SignerResolver;
	/** Canonical real directory that must contain the working directory. */
	installRoot: string;
	inspector: InstallInspector;
	/** When present, the profile argv must equal this exactly. */
	expectedArgv?: readonly string[];
}

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

const MAX_ENVELOPE_BYTES = 65_536;
const MAX_ARG_CHARS = 256;
const MAX_ENV_NAMES = 64;
const MAX_ENV_NAME_CHARS = 128;
const ED25519_SIGNATURE_BYTES = 64;
const MAX_EXECUTABLE_BYTES = 256 * 1024 * 1024;
const MAX_ENTRYPOINT_BYTES = 32 * 1024 * 1024;
const MAX_LOCK_BYTES = 16 * 1024 * 1024;
const LOCK_FILE_NAME = "package-lock.json";

const HEX_64 = /^[0-9a-f]{64}$/;
const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/;
const BATCH_EXTENSION = /\.(?:cmd|bat)$/i;
const SCRIPT_EXTENSION = /\.(?:js|mjs|cjs)$/;
/** Characters permitted in an argument after the script path. */
const ARG_CHARS = /^[A-Za-z0-9_./:\\=+@,-]+$/;
const LONG_OPTION = /^--([A-Za-z0-9][A-Za-z0-9-]*)(?:=.*)?$/;
/** Option names that load code, evaluate code or open a debugger. */
const DENIED_OPTIONS =
	/^(?:eval|print|require|import|loader|experimental-.*|inspect.*|input-type|node-options|env-file.*|run|test|watch.*|interactive|check|conditions)$/;
const SIGNER_UNTRUSTED_KEY_CODES: ReadonlySet<string> = new Set([
	"UNKNOWN_KEY",
	"KEY_REVOKED",
	"ROLE_MISMATCH",
]);

/* ------------------------------------------------------------------ */
/* Strict shape parsing                                                */
/* ------------------------------------------------------------------ */

function shapeInvalid(cause?: unknown): LaunchError {
	return new LaunchError(
		"SHAPE_INVALID",
		cause === undefined ? undefined : { cause },
	);
}

/**
 * Own enumerable data properties, exactly `fields`, on a plain object.
 * Accessors, symbols, extra keys and exotic prototypes are all rejected.
 */
function exactRecord(
	value: unknown,
	fields: readonly string[],
): Record<string, unknown> {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw shapeInvalid();
	}
	const prototype = Object.getPrototypeOf(value);
	if (prototype !== Object.prototype && prototype !== null) {
		throw shapeInvalid();
	}
	if (Reflect.ownKeys(value).length !== fields.length) {
		throw shapeInvalid();
	}
	const copy: Record<string, unknown> = Object.create(null);
	for (const field of fields) {
		const descriptor = Object.getOwnPropertyDescriptor(value, field);
		if (
			descriptor === undefined ||
			!("value" in descriptor) ||
			descriptor.enumerable !== true
		) {
			throw shapeInvalid();
		}
		copy[field] = descriptor.value;
	}
	return copy;
}

function dataArray(value: unknown, maxLength: number): unknown[] {
	if (!Array.isArray(value) || value.length > maxLength) {
		throw shapeInvalid();
	}
	if (Reflect.ownKeys(value).length !== value.length + 1) {
		throw shapeInvalid();
	}
	const items: unknown[] = [];
	for (let index = 0; index < value.length; index += 1) {
		const descriptor = Object.getOwnPropertyDescriptor(value, String(index));
		if (descriptor === undefined || !("value" in descriptor)) {
			throw shapeInvalid();
		}
		items.push(descriptor.value);
	}
	return items;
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

function parseSignature(value: unknown): Signature {
	const record = exactRecord(value, ["algorithm", "keyId", "valueBase64url"]);
	if (record.algorithm !== "Ed25519") {
		throw shapeInvalid();
	}
	const keyId = hex64(record.keyId);
	const valueBase64url = record.valueBase64url;
	if (typeof valueBase64url !== "string") {
		throw shapeInvalid();
	}
	try {
		if (base64urlDecode(valueBase64url).length !== ED25519_SIGNATURE_BYTES) {
			throw shapeInvalid();
		}
	} catch (error) {
		if (error instanceof CryptoError) {
			throw shapeInvalid(error);
		}
		throw error;
	}
	return { algorithm: "Ed25519", keyId, valueBase64url };
}

function parseProfile(value: unknown): LaunchProfile {
	const record = exactRecord(value, LAUNCH_PROFILE_FIELDS);
	const argv = dataArray(record.argv, LIMITS.maxEntrypointArgs).map((entry) =>
		cleanText(entry, 0, LIMITS.maxPathChars),
	);
	const environmentNames = dataArray(
		record.environmentNames,
		MAX_ENV_NAMES,
	).map((entry) => {
		const name = cleanText(entry, 1, MAX_ENV_NAME_CHARS);
		if (!ENV_NAME.test(name)) {
			throw shapeInvalid();
		}
		return name;
	});
	const folded = new Set(environmentNames.map((name) => name.toUpperCase()));
	if (folded.size !== environmentNames.length) {
		throw shapeInvalid();
	}
	return {
		serverId: cleanText(record.serverId, 1, LIMITS.maxId),
		executableRealPath: cleanText(
			record.executableRealPath,
			1,
			LIMITS.maxPathChars,
		),
		executableSha256: hex64(record.executableSha256),
		entrypointRealPath: cleanText(
			record.entrypointRealPath,
			1,
			LIMITS.maxPathChars,
		),
		entrypointSha256: hex64(record.entrypointSha256),
		argv,
		cwdRealPath: cleanText(record.cwdRealPath, 1, LIMITS.maxPathChars),
		dependencyLockSha256: hex64(record.dependencyLockSha256),
		environmentNames,
		approvedProfileSha256: hex64(record.approvedProfileSha256),
	};
}

/**
 * Validates the envelope shape and returns a fresh copy that shares no
 * references with `input`. Only the shape is checked here; nothing about the
 * result is trusted until `validateLaunch` has run.
 */
export function parseLaunchEnvelope(input: unknown): SignedLaunchEnvelope {
	const record = exactRecord(input, ["profile", "keyId", "signature"]);
	return {
		profile: parseProfile(record.profile),
		keyId: hex64(record.keyId),
		signature: parseSignature(record.signature),
	};
}

/** Strict JSON text (duplicate and forbidden keys rejected) then shape check. */
export function parseLaunchEnvelopeText(text: string): SignedLaunchEnvelope {
	let parsed: unknown;
	try {
		parsed = parseBounded(text, MAX_ENVELOPE_BYTES);
	} catch (error) {
		if (error instanceof CanonicalError) {
			throw shapeInvalid(error);
		}
		throw error;
	}
	return parseLaunchEnvelope(parsed);
}

/* ------------------------------------------------------------------ */
/* Digest rule                                                         */
/* ------------------------------------------------------------------ */

/**
 * SHA-256 of the JCS bytes of the profile without `approvedProfileSha256`.
 * Built from an explicit projection of the nine other fields, so a stored
 * digest or any extra property can never influence the result.
 */
export async function computeApprovedProfileSha256(
	profile: UnsignedLaunchProfile & { approvedProfileSha256?: string },
): Promise<string> {
	const unsigned: UnsignedLaunchProfile = {
		serverId: profile.serverId,
		executableRealPath: profile.executableRealPath,
		executableSha256: profile.executableSha256,
		entrypointRealPath: profile.entrypointRealPath,
		entrypointSha256: profile.entrypointSha256,
		argv: [...profile.argv],
		cwdRealPath: profile.cwdRealPath,
		dependencyLockSha256: profile.dependencyLockSha256,
		environmentNames: [...profile.environmentNames],
	};
	return sha256(canonicalBytes(unsigned));
}

/* ------------------------------------------------------------------ */
/* Grammar: argv, environment, executable, entrypoint                  */
/* ------------------------------------------------------------------ */

function argvDenied(): LaunchError {
	return new LaunchError("ARGV_NOT_ALLOWED");
}

/**
 * V1 argv is `[entrypoint, ...args]`: element 0 is exactly the pinned
 * entrypoint, and every argument is a plain token or a `--name[=value]`
 * option whose name cannot evaluate, preload, import, inspect or run code.
 * Single-dash flags, `-`, `--`, whitespace and shell metacharacters are
 * refused outright, so there is nothing for a shell or a clustered short
 * flag to interpret.
 */
export function assertApprovedArgv(
	argv: readonly string[],
	entrypointRealPath: string,
): void {
	if (
		!Array.isArray(argv) ||
		argv.length === 0 ||
		argv.length > LIMITS.maxEntrypointArgs
	) {
		throw argvDenied();
	}
	if (argv[0] !== entrypointRealPath) {
		throw argvDenied();
	}
	for (const arg of argv.slice(1)) {
		if (
			typeof arg !== "string" ||
			arg.length === 0 ||
			arg.length > MAX_ARG_CHARS ||
			!ARG_CHARS.test(arg)
		) {
			throw argvDenied();
		}
		if (arg.startsWith("-")) {
			const option = LONG_OPTION.exec(arg);
			const name = option?.[1];
			if (name === undefined || DENIED_OPTIONS.test(name.toLowerCase())) {
				throw argvDenied();
			}
		}
	}
}

function isForbiddenEnvName(name: string): boolean {
	const upper = name.toUpperCase();
	return (
		(upper.startsWith("NODE_") && upper !== "NODE_ENV") ||
		upper.startsWith("LD_") ||
		upper.startsWith("DYLD_") ||
		upper.startsWith("PYTHON") ||
		upper.startsWith("NPM_CONFIG_") ||
		upper === "BASH_ENV" ||
		upper === "ENV"
	);
}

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
	if (process.platform === "win32") {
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

function assertExecutableAllowed(path: string): void {
	if (BATCH_EXTENSION.test(path)) {
		throw new LaunchError("BATCH_LAUNCH_UNSUPPORTED");
	}
	const name = basename(path);
	const allowed =
		process.platform === "win32"
			? name.toLowerCase() === "node.exe"
			: name === "node";
	if (!allowed) {
		throw new LaunchError("EXECUTABLE_NOT_ALLOWED");
	}
}

function assertEntrypointAllowed(path: string): void {
	if (BATCH_EXTENSION.test(path)) {
		throw new LaunchError("BATCH_LAUNCH_UNSUPPORTED");
	}
	if (!SCRIPT_EXTENSION.test(path.toLowerCase())) {
		throw new LaunchError("ENTRYPOINT_NOT_ALLOWED");
	}
}

function sameArgv(a: readonly string[], b: readonly string[]): boolean {
	return a.length === b.length && a.every((value, index) => value === b[index]);
}

function assertStaticGrammar(
	profile: LaunchProfile,
	expectedArgv: readonly string[] | undefined,
): void {
	assertCanonicalPath(profile.executableRealPath);
	assertCanonicalPath(profile.entrypointRealPath);
	assertCanonicalPath(profile.cwdRealPath);
	assertExecutableAllowed(profile.executableRealPath);
	assertEntrypointAllowed(profile.entrypointRealPath);
	assertApprovedArgv(profile.argv, profile.entrypointRealPath);
	if (profile.environmentNames.some(isForbiddenEnvName)) {
		throw new LaunchError("ENV_NAME_NOT_ALLOWED");
	}
	if (expectedArgv !== undefined && !sameArgv(profile.argv, expectedArgv)) {
		throw new LaunchError("ARGV_MISMATCH");
	}
}

/* ------------------------------------------------------------------ */
/* ValidatedLaunch                                                     */
/* ------------------------------------------------------------------ */

const ISSUE_TOKEN: symbol = Symbol("aegis.launch.issue");

interface ValidatedLaunchFields {
	serverId: string;
	executable: string;
	executableSha256: string;
	entrypoint: string;
	entrypointSha256: string;
	argv: readonly string[];
	cwd: string;
	dependencyLockSha256: string;
	environmentNames: readonly string[];
	approvedProfileSha256: string;
	signerKeyId: string;
}

/**
 * The only value the process layer may spawn from. It is issued exclusively
 * by `validateLaunch`: the constructor refuses callers without the module
 * private token, and brand membership is an ES private field, which neither
 * `JSON.parse`, object spread, `Object.assign` nor a forged prototype can
 * reproduce. Instances are deeply frozen.
 */
export class ValidatedLaunch {
	readonly #issued = true;
	readonly serverId: string;
	readonly executable: string;
	readonly executableSha256: string;
	readonly entrypoint: string;
	readonly entrypointSha256: string;
	readonly argv: readonly string[];
	readonly cwd: string;
	readonly dependencyLockSha256: string;
	readonly environmentNames: readonly string[];
	readonly approvedProfileSha256: string;
	readonly signerKeyId: string;
	/** Spawn contract: `spawn(executable, argv, { shell: false, cwd, env, windowsHide: true })`. */
	readonly shell = false;
	readonly windowsHide = true;

	constructor(token: symbol, fields: ValidatedLaunchFields) {
		if (token !== ISSUE_TOKEN) {
			throw new LaunchError("NOT_VALIDATED");
		}
		this.serverId = fields.serverId;
		this.executable = fields.executable;
		this.executableSha256 = fields.executableSha256;
		this.entrypoint = fields.entrypoint;
		this.entrypointSha256 = fields.entrypointSha256;
		this.argv = Object.freeze([...fields.argv]);
		this.cwd = fields.cwd;
		this.dependencyLockSha256 = fields.dependencyLockSha256;
		this.environmentNames = Object.freeze([...fields.environmentNames]);
		this.approvedProfileSha256 = fields.approvedProfileSha256;
		this.signerKeyId = fields.signerKeyId;
		Object.freeze(this);
	}

	static isIssued(value: unknown): value is ValidatedLaunch {
		return typeof value === "object" && value !== null && #issued in value;
	}
}

export function isValidatedLaunch(value: unknown): value is ValidatedLaunch {
	return ValidatedLaunch.isIssued(value);
}

export function assertValidatedLaunch(
	value: unknown,
): asserts value is ValidatedLaunch {
	if (!ValidatedLaunch.isIssued(value)) {
		throw new LaunchError("NOT_VALIDATED");
	}
}

/* ------------------------------------------------------------------ */
/* Validation pipeline                                                 */
/* ------------------------------------------------------------------ */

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

async function verifyEnvelope(
	envelope: SignedLaunchEnvelope,
	trustStore: SignerResolver,
): Promise<TrustedKey> {
	let trusted: TrustedKey;
	try {
		trusted = await trustStore.resolve(envelope.keyId, "operator");
	} catch (error) {
		if (
			error instanceof KeysError &&
			SIGNER_UNTRUSTED_KEY_CODES.has(error.code)
		) {
			throw new LaunchError("SIGNER_UNTRUSTED", { cause: error });
		}
		throw new LaunchError("VERIFICATION_UNAVAILABLE", { cause: error });
	}
	if (!constantTimeEqual(envelope.signature.keyId, envelope.keyId)) {
		throw new LaunchError("SIGNATURE_KEY_MISMATCH");
	}
	const verdict: DomainVerification = await cryptoGuard(() =>
		verifyDomainPayload(
			DOMAINS.LAUNCH,
			{ profile: envelope.profile, keyId: envelope.keyId },
			envelope.signature,
			trusted.spki,
		),
	);
	if (!verdict.ok) {
		throw new LaunchError(
			verdict.reason === "KEY_ID_MISMATCH"
				? "SIGNATURE_KEY_MISMATCH"
				: "SIGNATURE_INVALID",
		);
	}
	return trusted;
}

function assertInstallRoot(
	installRoot: string,
	inspector: InstallInspector,
): void {
	if (
		typeof installRoot !== "string" ||
		!isCanonicalAbsolutePath(installRoot)
	) {
		throw new LaunchError("INSTALL_ROOT_INVALID");
	}
	const resolved = inspect("INSTALL_ROOT_INVALID", () =>
		inspector.realpath(installRoot),
	);
	if (resolved !== installRoot) {
		throw new LaunchError("INSTALL_ROOT_INVALID");
	}
	if (
		inspect("INSTALL_ROOT_INVALID", () => inspector.kind(installRoot)) !==
		"directory"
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

function assertNotUntrustedWritable(
	path: string,
	inspector: InstallInspector,
): void {
	const writers = inspect("PERMISSION_UNVERIFIED", () =>
		inspector.untrustedWritersOf(path),
	);
	if (writers.length > 0) {
		throw new LaunchError("UNTRUSTED_WRITABLE");
	}
}

async function digestOf(
	path: string,
	maxBytes: number,
	inspector: InstallInspector,
): Promise<string> {
	const bytes = inspect("FILE_UNREADABLE", () =>
		inspector.readFile(path, maxBytes),
	);
	if (bytes.length > maxBytes) {
		throw new LaunchError("FILE_TOO_LARGE");
	}
	return cryptoGuard(() => sha256(bytes));
}

interface PinnedFile {
	path: string;
	maxBytes: number;
	digest: string;
	mismatch: LaunchErrorCode;
}

/**
 * Validates a signed launch envelope and, only if every check passes, issues
 * a `ValidatedLaunch`. Never spawns. Throws `LaunchError` for every refusal.
 */
export async function validateLaunch(
	input: unknown,
	options: ValidateLaunchOptions,
): Promise<ValidatedLaunch> {
	const { trustStore, installRoot, inspector, expectedArgv } = options;
	const envelope = parseLaunchEnvelope(input);
	const { profile } = envelope;
	const signer = await verifyEnvelope(envelope, trustStore);

	const computed = await cryptoGuard(() =>
		computeApprovedProfileSha256(profile),
	);
	if (!constantTimeEqual(computed, profile.approvedProfileSha256)) {
		throw new LaunchError("PROFILE_DIGEST_MISMATCH");
	}

	assertStaticGrammar(profile, expectedArgv);
	assertInstallRoot(installRoot, inspector);

	const { cwdRealPath: cwd, entrypointRealPath: entrypoint } = profile;
	const executable = profile.executableRealPath;
	const lock = join(cwd, LOCK_FILE_NAME);

	assertContained(cwd, installRoot, true);
	assertRealEntry(cwd, "directory", inspector);
	assertContained(entrypoint, cwd, false);
	assertRealEntry(entrypoint, "file", inspector);
	assertRealEntry(executable, "file", inspector);
	const lockKind = inspect("PATH_KIND_INVALID", () => inspector.kind(lock));
	if (lockKind === "missing") {
		throw new LaunchError("LOCK_MISSING");
	}
	assertRealEntry(lock, "file", inspector);

	const links = inspect("PERMISSION_UNVERIFIED", () =>
		inspector.linksInTree(cwd),
	);
	if (links.length > 0) {
		throw new LaunchError("SYMLINK_IN_TREE");
	}

	for (const path of [
		executable,
		dirname(executable),
		installRoot,
		cwd,
		entrypoint,
		lock,
	]) {
		assertNotUntrustedWritable(path, inspector);
	}
	const treeWriters = inspect("PERMISSION_UNVERIFIED", () =>
		inspector.untrustedWritersInTree(cwd),
	);
	if (treeWriters.length > 0) {
		throw new LaunchError("UNTRUSTED_WRITABLE");
	}

	const pinned: PinnedFile[] = [
		{
			path: executable,
			maxBytes: MAX_EXECUTABLE_BYTES,
			digest: profile.executableSha256,
			mismatch: "EXECUTABLE_DIGEST_MISMATCH",
		},
		{
			path: entrypoint,
			maxBytes: MAX_ENTRYPOINT_BYTES,
			digest: profile.entrypointSha256,
			mismatch: "ENTRYPOINT_DIGEST_MISMATCH",
		},
		{
			path: lock,
			maxBytes: MAX_LOCK_BYTES,
			digest: profile.dependencyLockSha256,
			mismatch: "LOCK_DIGEST_MISMATCH",
		},
	];
	for (const file of pinned) {
		const actual = await digestOf(file.path, file.maxBytes, inspector);
		if (!constantTimeEqual(actual, file.digest)) {
			throw new LaunchError(file.mismatch);
		}
	}

	// Detect movement between realpath and hash. This narrows the window; it
	// does not close the hash-to-exec race (see HASH_TO_EXEC_NOTICE).
	for (const path of [cwd, ...pinned.map((file) => file.path)]) {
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
	for (const file of pinned) {
		const again = await digestOf(file.path, file.maxBytes, inspector);
		if (!constantTimeEqual(again, file.digest)) {
			throw new LaunchError("CHANGED_DURING_VALIDATION");
		}
	}

	return new ValidatedLaunch(ISSUE_TOKEN, {
		serverId: profile.serverId,
		executable,
		executableSha256: profile.executableSha256,
		entrypoint,
		entrypointSha256: profile.entrypointSha256,
		argv: profile.argv,
		cwd,
		dependencyLockSha256: profile.dependencyLockSha256,
		environmentNames: profile.environmentNames,
		approvedProfileSha256: profile.approvedProfileSha256,
		signerKeyId: signer.keyId,
	});
}
