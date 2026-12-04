#!/usr/bin/env node
import { randomBytes } from "node:crypto";
/**
 * AEGIS host CLI (SYSTEM_ARCHITECTURE section 3, execution unit 10-03).
 *
 * Subcommands: `init`, `proxy --profile`, `serve --profile`, `review`,
 * `approve`, `export`, `verify` and `hook-gate --profile <reviewed-file>`.
 *
 * Trust boundaries:
 * - Command lines are closed grammars. Unknown commands, unknown or repeated
 *   flags, `--flag=value`, extra operands, shell metacharacters and control
 *   characters are rejected before any file, key, database or runtime is
 *   touched.
 * - This module is the only trusted configuration loader. It reads the
 *   documented `AEGIS_*` names, rejects every other `AEGIS_` name, and hands
 *   the core an explicit `RuntimeConfig`.
 * - `proxy` and `serve` hand the runtime only a policy whose operator
 *   signature verified against the pinned registry.
 * - `approve` needs a terminal and an exact typed confirmation of the escaped
 *   action. The approval token is written only to `AEGIS_HOME/approvals`,
 *   never to stdout or stderr.
 * - `verify` is offline: it reads exactly two files and pins the key the
 *   operator names.
 * - `hook-gate` answers a Kiro `PreToolUse` hook. stdout is always empty, exit
 *   0 allows, exit 2 denies, and the redacted reason on stderr is at most 256
 *   printable ASCII characters. It never dispatches, spawns or consumes an
 *   approval nonce.
 */
import {
	existsSync,
	mkdirSync,
	readFileSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
	LIMITS,
	type VerificationReport,
	validateCatalogSnapshot,
} from "../../core/src/artifacts.js";
import {
	CanonicalError,
	canonicalBytes,
	parseBounded,
	sha256,
} from "../../core/src/canonical.js";
import {
	type Clock,
	type Invocation,
	type JsonValue,
	type RuntimeConfig,
	TRUST_MODES,
} from "../../core/src/contracts.js";
import {
	base64urlDecode,
	base64urlEncode,
	CryptoError,
	computeKeyId,
} from "../../core/src/crypto.js";
import {
	HARD_DENY_CAPABILITIES,
	type VerifiedPolicy,
	verifyPolicyProfile,
} from "../../core/src/policy.js";
import { inspectCatalog, scanDecision } from "../../core/src/scan.js";
import {
	type ConfusablesTable,
	loadConfusablesTable,
} from "../../core/src/unicode.js";
import { verifyReceipt } from "../../core/src/verifier.js";
import {
	ApprovalError,
	ApprovalIssuer,
	type ApprovalSigner,
	decodeApprovalToken,
	escapedArgumentPreview,
	type OperatorIdentity,
	SqliteApprovalLedger,
} from "./approvals.js";
import { AuditChain } from "./audit.js";
import {
	createOsPermissionProvider,
	KeysError,
	KeyTrustStore,
} from "./keys.js";
import { migrate, openDatabase } from "./migrate.js";
import { exportSignedReceipt } from "./receipt.js";
import { loadRolePrivateKey, sealRolePrivateKey } from "./sealed-keys.js";
import {
	acquireLease,
	releaseLease,
	SqliteStateRepository,
	StoreError,
} from "./store.js";

/* ------------------------------------------------------------------ */
/* Public contract                                                     */
/* ------------------------------------------------------------------ */

export const EXIT = Object.freeze({
	OK: 0,
	OPERATIONAL: 1,
	DENIED: 2,
	UNSUPPORTED_CRYPTO: 3,
	USAGE: 64,
} as const);

export const SUBCOMMANDS = [
	"init",
	"proxy",
	"serve",
	"review",
	"approve",
	"export",
	"verify",
	"hook-gate",
] as const;
export type Subcommand = (typeof SUBCOMMANDS)[number];

/** The exact hook command line Kiro configuration must carry. */
export const HOOK_GATE_COMMAND =
	"aegis-mcp-proxy hook-gate --profile <reviewed-file>";
export const HOOK_GATE_DEADLINE_MS = 5000;
export const HOOK_CONFIG_TIMEOUT_SECONDS = 10;
export const HOOK_STDIN_MAX_BYTES = 1_048_576;
export const HOOK_REASON_MAX_CHARS = 256;

export interface CliWritable {
	write(text: string): void;
}

export interface RuntimeOperations {
	readonly consolePort: number;
	readonly maxChildProcesses: number;
	readonly maxInflightRequests: number;
	readonly archiveThresholdMb: number;
	readonly osSandboxMode: "AUTO" | "REQUIRED" | "DISABLED";
	readonly keychainBackend: "AUTO" | "OS_KEYCHAIN" | "FILE_ACL";
	readonly otlpEndpoint: string | null;
	readonly siemSinkMode: "DISABLED" | "JSONL" | "SYSLOG" | "WEBHOOK";
}

export interface RuntimeLaunch {
	readonly command: "proxy" | "serve";
	readonly policy: VerifiedPolicy;
	readonly profilePath: string;
	readonly home: string;
	readonly config: RuntimeConfig;
	readonly operations: RuntimeOperations;
}

/** The upstream runtime (gateway, HTTP, child processes). Resolves to an exit code. */
export interface CliRuntime {
	run(launch: RuntimeLaunch): Promise<number>;
}

export interface CliIo {
	readonly env: Readonly<Record<string, string | undefined>>;
	readonly homedir: string;
	readonly stdin: AsyncIterable<Uint8Array | string>;
	readonly stdout: CliWritable;
	readonly stderr: CliWritable;
	readonly interactive: boolean;
	readLine(): Promise<string | null>;
	readonly hookDeadlineMs?: number;
	readonly runtime?: CliRuntime;
	readonly subtle?: SubtleCrypto;
}

/* ------------------------------------------------------------------ */
/* Failures and small helpers                                          */
/* ------------------------------------------------------------------ */

/** A failure with a fixed, secret-free code. `message` is safe to print. */
class CliFailure extends Error {
	readonly exitCode: number;
	readonly code: string;

	constructor(exitCode: number, code: string, message: string = code) {
		super(message);
		this.name = "CliFailure";
		this.exitCode = exitCode;
		this.code = code;
	}
}

const systemClock: Clock = {
	nowUtc: () => new Date().toISOString(),
	monotonicMs: () => performance.now(),
};

/** Escapes every UTF-16 unit outside printable ASCII as `\uXXXX`. */
function printable(text: string): string {
	let out = "";
	for (let index = 0; index < text.length; index += 1) {
		const unit = text.charCodeAt(index);
		out +=
			unit >= 0x20 && unit <= 0x7e
				? text.charAt(index)
				: `\\u${unit.toString(16).padStart(4, "0")}`;
	}
	return out;
}

function isJsonObject(value: unknown): value is { [key: string]: JsonValue } {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactKeys(
	value: { [key: string]: JsonValue },
	keys: readonly string[],
): boolean {
	const actual = Object.keys(value);
	return (
		actual.length === keys.length &&
		keys.every((key) => Object.hasOwn(value, key))
	);
}

function errorCodeOf(error: unknown): string {
	if (error instanceof CliFailure) return error.code;
	if (error instanceof KeysError) return `KEYS_${error.code}`;
	if (error instanceof StoreError) return `STORE_${error.code}`;
	if (error instanceof CryptoError) return `CRYPTO_${error.code}`;
	if (error instanceof ApprovalError) return `APPROVAL_${error.code}`;
	if (error instanceof CanonicalError) return `JSON_${error.code}`;
	return "INTERNAL_ERROR";
}

/** A diagnostic that never echoes file content, paths or key material. */
function describeError(error: unknown): string {
	if (error instanceof CliFailure) return error.message;
	if (
		error instanceof KeysError ||
		error instanceof StoreError ||
		error instanceof CryptoError ||
		error instanceof ApprovalError ||
		error instanceof CanonicalError
	) {
		return error.message;
	}
	if (typeof error === "object" && error !== null && "code" in error) {
		const code = (error as { code: unknown }).code;
		if (typeof code === "string" && /^[A-Z0-9_]{1,40}$/.test(code)) {
			return `operation failed (${code})`;
		}
	}
	return "unexpected internal error";
}

function exitCodeOf(error: unknown): number {
	return error instanceof CliFailure ? error.exitCode : EXIT.OPERATIONAL;
}

/* ------------------------------------------------------------------ */
/* Command parsing                                                     */
/* ------------------------------------------------------------------ */

export type ParsedArgv =
	| {
			readonly ok: true;
			readonly command: Subcommand;
			readonly options: Readonly<Record<string, string>>;
	  }
	| { readonly ok: false; readonly reason: string };

const COMMAND_FLAGS: ReadonlyMap<Subcommand, readonly string[]> = new Map([
	["init", []],
	["proxy", ["profile"]],
	["serve", ["profile"]],
	["review", ["catalog", "profile"]],
	["approve", ["request"]],
	["export", ["log", "out"]],
	["verify", ["receipt", "key"]],
	["hook-gate", ["profile"]],
]);

const UUID_PATTERN =
	/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// Shell metacharacters, quotes, C0/C1 controls and invisible or bidi controls.
const UNSAFE_OPERAND = /[\p{Cc}\p{Cf}\u2028\u2029;&|`$<>"]/u;

function isSafeOperand(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length >= 1 &&
		value.length <= LIMITS.maxPathChars &&
		!value.startsWith("-") &&
		!UNSAFE_OPERAND.test(value)
	);
}

const failParse = (reason: string): ParsedArgv => ({ ok: false, reason });

/** Parses a command line into a command and its closed set of operands. */
export function parseArgv(argv: readonly string[]): ParsedArgv {
	if (!Array.isArray(argv) || argv.length === 0) {
		return failParse("a subcommand is required");
	}
	const name: unknown = argv[0];
	if (typeof name !== "string") return failParse("subcommand is invalid");
	const command = SUBCOMMANDS.find((candidate) => candidate === name);
	if (command === undefined) return failParse("unknown subcommand");
	const flags = COMMAND_FLAGS.get(command) ?? [];
	if (argv.length !== 1 + flags.length * 2) {
		return failParse("unexpected or missing operands");
	}
	const options: Record<string, string> = Object.create(null);
	for (let index = 1; index < argv.length; index += 2) {
		const flag: unknown = argv[index];
		const value: unknown = argv[index + 1];
		if (typeof flag !== "string" || !flag.startsWith("--")) {
			return failParse("expected a --flag");
		}
		const key = flag.slice(2);
		if (!flags.includes(key) || key in options) {
			return failParse("unknown or repeated flag");
		}
		if (!isSafeOperand(value)) return failParse("operand is not acceptable");
		if (key === "log" && !UUID_PATTERN.test(value)) {
			return failParse("--log must be a lower-case UUID");
		}
		options[key] = value;
	}
	return { ok: true, command, options };
}

/* ------------------------------------------------------------------ */
/* Environment and AEGIS_HOME                                          */
/* ------------------------------------------------------------------ */

const KNOWN_ENV = new Set([
	"AEGIS_HOME",
	"AEGIS_TRUST_MODE",
	"AEGIS_HTTP_HOST",
	"AEGIS_HTTP_PORT",
	"AEGIS_ALLOWED_ORIGINS",
	"AEGIS_HTTP_TOKEN_FILE",
	"AEGIS_MAX_MESSAGE_BYTES",
	"AEGIS_SCHEMA_TIMEOUT_MS",
	"AEGIS_UPSTREAM_TIMEOUT_MS",
	"AEGIS_CONSOLE_PORT",
	"AEGIS_MAX_CHILD_PROCESSES",
	"AEGIS_MAX_INFLIGHT_REQUESTS",
	"AEGIS_ARCHIVE_THRESHOLD_MB",
	"AEGIS_OS_SANDBOX_MODE",
	"AEGIS_KEYCHAIN_BACKEND",
	"AEGIS_OTLP_ENDPOINT",
	"AEGIS_SIEM_SINK_MODE",
]);

/**
 * `AEGIS_HOME` against the OS home, never the working directory. Traversal
 * segments are refused.
 */
export function resolveAegisHome(
	env: Readonly<Record<string, string | undefined>>,
	osHome: string,
): string {
	const raw = env.AEGIS_HOME;
	if (raw === undefined || raw === "") return join(osHome, ".aegis-mcp");
	if (raw.includes("\0") || raw.split(/[\\/]/).includes("..")) {
		throw new CliFailure(EXIT.USAGE, "INVALID_AEGIS_HOME");
	}
	if (raw === "~" || raw.startsWith("~/") || raw.startsWith("~\\")) {
		return join(osHome, raw.slice(2));
	}
	return isAbsolute(raw) ? resolve(raw) : join(osHome, raw);
}

function assertKnownEnv(
	env: Readonly<Record<string, string | undefined>>,
): void {
	for (const name of Object.keys(env)) {
		if (name.toLowerCase().startsWith("aegis_") && !KNOWN_ENV.has(name)) {
			throw new CliFailure(
				EXIT.USAGE,
				"UNKNOWN_ENV",
				`unknown environment name ${printable(name.slice(0, 64))}`,
			);
		}
	}
}

function envValue(
	env: Readonly<Record<string, string | undefined>>,
	name: string,
): string | undefined {
	const value = env[name];
	return value === undefined || value === "" ? undefined : value;
}

function badEnv(name: string): CliFailure {
	return new CliFailure(
		EXIT.USAGE,
		"INVALID_ENV",
		`${name} has an unsafe value`,
	);
}

function intEnv(
	env: Readonly<Record<string, string | undefined>>,
	name: string,
	min: number,
	max: number,
	fallback: number,
): number {
	const raw = envValue(env, name);
	if (raw === undefined) return fallback;
	if (!/^\d{1,9}$/.test(raw)) throw badEnv(name);
	const value = Number(raw);
	if (value < min || value > max) throw badEnv(name);
	return value;
}

function enumEnv<T extends string>(
	env: Readonly<Record<string, string | undefined>>,
	name: string,
	allowed: readonly T[],
	fallback: T,
): T {
	const raw = envValue(env, name);
	if (raw === undefined) return fallback;
	const match = allowed.find((candidate) => candidate === raw);
	if (match === undefined) throw badEnv(name);
	return match;
}

function parseOrigins(raw: string | undefined): string[] {
	if (raw === undefined) return [];
	let parsed: JsonValue;
	try {
		parsed = parseBounded(raw, 16384);
	} catch {
		throw badEnv("AEGIS_ALLOWED_ORIGINS");
	}
	if (!Array.isArray(parsed) || parsed.length > LIMITS.maxOrigins) {
		throw badEnv("AEGIS_ALLOWED_ORIGINS");
	}
	const origins: string[] = [];
	for (const entry of parsed) {
		if (typeof entry !== "string" || entry.length > LIMITS.maxUriChars) {
			throw badEnv("AEGIS_ALLOWED_ORIGINS");
		}
		let url: URL;
		try {
			url = new URL(entry);
		} catch {
			throw badEnv("AEGIS_ALLOWED_ORIGINS");
		}
		if (
			(url.protocol !== "http:" && url.protocol !== "https:") ||
			url.origin !== entry
		) {
			throw badEnv("AEGIS_ALLOWED_ORIGINS");
		}
		origins.push(entry);
	}
	return origins;
}

function tokenFileOf(raw: string | undefined, home: string): string {
	const relativePath = raw ?? "trust/http-token.key";
	if (
		relativePath.length > LIMITS.maxPathChars ||
		relativePath.includes("\0") ||
		isAbsolute(relativePath) ||
		/^[A-Za-z]:/.test(relativePath) ||
		relativePath
			.split(/[\\/]/)
			.some((segment) => segment === "" || segment === ".." || segment === ".")
	) {
		throw badEnv("AEGIS_HTTP_TOKEN_FILE");
	}
	return join(home, relativePath);
}

function parseOtlp(raw: string | undefined): string | null {
	if (raw === undefined) return null;
	try {
		const url = new URL(raw);
		if (url.protocol === "http:" || url.protocol === "https:") return raw;
	} catch {
		throw badEnv("AEGIS_OTLP_ENDPOINT");
	}
	throw badEnv("AEGIS_OTLP_ENDPOINT");
}

function buildRuntime(
	env: Readonly<Record<string, string | undefined>>,
	home: string,
): { config: RuntimeConfig; operations: RuntimeOperations } {
	const host = envValue(env, "AEGIS_HTTP_HOST") ?? "127.0.0.1";
	if (host !== "127.0.0.1") throw badEnv("AEGIS_HTTP_HOST");
	const config: RuntimeConfig = {
		home,
		trustMode: enumEnv(env, "AEGIS_TRUST_MODE", TRUST_MODES, "REVIEW"),
		host: "127.0.0.1",
		port: intEnv(env, "AEGIS_HTTP_PORT", 1024, 65535, 4317),
		allowedOrigins: parseOrigins(envValue(env, "AEGIS_ALLOWED_ORIGINS")),
		httpTokenFile: tokenFileOf(envValue(env, "AEGIS_HTTP_TOKEN_FILE"), home),
		maxMessageBytes: intEnv(
			env,
			"AEGIS_MAX_MESSAGE_BYTES",
			1024,
			1_048_576,
			1_048_576,
		),
		schemaTimeoutMs: intEnv(env, "AEGIS_SCHEMA_TIMEOUT_MS", 10, 100, 100),
		upstreamTimeoutMs: intEnv(
			env,
			"AEGIS_UPSTREAM_TIMEOUT_MS",
			1000,
			30000,
			30000,
		),
	};
	const operations: RuntimeOperations = {
		consolePort: intEnv(env, "AEGIS_CONSOLE_PORT", 1024, 65535, 4318),
		maxChildProcesses: intEnv(env, "AEGIS_MAX_CHILD_PROCESSES", 1, 32, 16),
		maxInflightRequests: intEnv(env, "AEGIS_MAX_INFLIGHT_REQUESTS", 1, 128, 32),
		archiveThresholdMb: intEnv(env, "AEGIS_ARCHIVE_THRESHOLD_MB", 16, 1024, 96),
		osSandboxMode: enumEnv(
			env,
			"AEGIS_OS_SANDBOX_MODE",
			["AUTO", "REQUIRED", "DISABLED"],
			"AUTO",
		),
		keychainBackend: enumEnv(
			env,
			"AEGIS_KEYCHAIN_BACKEND",
			["AUTO", "OS_KEYCHAIN", "FILE_ACL"],
			"AUTO",
		),
		otlpEndpoint: parseOtlp(envValue(env, "AEGIS_OTLP_ENDPOINT")),
		siemSinkMode: enumEnv(
			env,
			"AEGIS_SIEM_SINK_MODE",
			["DISABLED", "JSONL", "SYSLOG", "WEBHOOK"],
			"DISABLED",
		),
	};
	if (config.port === operations.consolePort) {
		throw badEnv("AEGIS_CONSOLE_PORT");
	}
	return { config, operations };
}

/* ------------------------------------------------------------------ */
/* Files and verified policy                                           */
/* ------------------------------------------------------------------ */

/** Reads a regular file of at most `maxBytes`. `null` means it is larger. */
function readBounded(path: string, maxBytes: number): Uint8Array | null {
	try {
		const stats = statSync(path);
		if (!stats.isFile()) {
			throw new CliFailure(
				EXIT.OPERATIONAL,
				"FILE_UNREADABLE",
				"not a regular file",
			);
		}
		if (stats.size > maxBytes) return null;
		return new Uint8Array(readFileSync(path));
	} catch (error) {
		if (error instanceof CliFailure) throw error;
		throw new CliFailure(
			EXIT.OPERATIONAL,
			"FILE_UNREADABLE",
			"file cannot be read",
		);
	}
}

function decodeStrict(bytes: Uint8Array, code: string): string {
	try {
		return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
			bytes,
		);
	} catch {
		throw new CliFailure(EXIT.DENIED, code);
	}
}

function parseStrictJson(
	bytes: Uint8Array,
	maxBytes: number,
	code: string,
): JsonValue {
	const text = decodeStrict(bytes, code);
	try {
		return parseBounded(text, maxBytes);
	} catch (error) {
		if (error instanceof CanonicalError)
			throw new CliFailure(EXIT.DENIED, code);
		throw error;
	}
}

async function loadVerifiedPolicy(
	path: string,
	home: string,
	subtle: SubtleCrypto | undefined,
): Promise<VerifiedPolicy> {
	const bytes = readBounded(path, LIMITS.maxManifestBytes);
	if (bytes === null) throw new CliFailure(EXIT.DENIED, "PROFILE_TOO_LARGE");
	const profile = parseStrictJson(
		bytes,
		LIMITS.maxManifestBytes,
		"PROFILE_MALFORMED",
	);
	const store = KeyTrustStore.open({
		aegisHome: home,
		...(subtle === undefined ? {} : { subtle }),
	});
	const records = await store.load();
	const verdict = await verifyPolicyProfile(profile, records, subtle);
	if (!verdict.ok) {
		throw new CliFailure(EXIT.DENIED, `POLICY_${verdict.code}`, verdict.reason);
	}
	return verdict.policy;
}

/* ------------------------------------------------------------------ */
/* init                                                                */
/* ------------------------------------------------------------------ */

async function initCommand(home: string, io: CliIo): Promise<number> {
	const store = KeyTrustStore.open({
		aegisHome: home,
		...(io.subtle === undefined ? {} : { subtle: io.subtle }),
	});
	const result = await store.init();
	if (io.env.AEGIS_KEYCHAIN_BACKEND === "OS_KEYCHAIN") {
		for (const role of ["operator", "approval"] as const) {
			await sealRolePrivateKey(role, {
				aegisHome: store.home,
				mode: "OS_KEYCHAIN",
			});
		}
	}
	const db = openDatabase(join(store.home, "state.sqlite"));
	try {
		migrate(db);
	} finally {
		db.close();
	}
	const lines = [
		`initialized ${printable(store.home)}`,
		...result.records.map((record) => `${record.role} key ${record.keyId}`),
	];
	io.stdout.write(`${lines.join("\n")}\n`);
	return EXIT.OK;
}

/* ------------------------------------------------------------------ */
/* verify (offline)                                                    */
/* ------------------------------------------------------------------ */

const KEY_FILE_MAX_BYTES = 4096;

function report(
	status: VerificationReport["status"],
	reason: string,
): VerificationReport {
	return {
		schemaVersion: 1,
		status,
		reason,
		verifiedEvents: 0,
		keyId: null,
		freshness: "NOT_EXTERNALLY_ANCHORED",
	};
}

function verifyExit(status: VerificationReport["status"]): number {
	switch (status) {
		case "SIGNATURE_AND_CHAIN_VALID":
			return EXIT.OK;
		case "UNSUPPORTED_CRYPTO":
			return EXIT.UNSUPPORTED_CRYPTO;
		default:
			return EXIT.DENIED;
	}
}

const PEM_SPKI_HEADER = "-----BEGIN PUBLIC KEY-----";
const PEM_SPKI_FOOTER = "-----END PUBLIC KEY-----";
const SPKI_DER_BYTES = 44;

function parsePinnedPublicKey(rawText: string): {
	readonly spkiBytes: Uint8Array;
	readonly spkiBase64url: string;
} {
	const trimmed = rawText.trim();
	if (
		trimmed.startsWith(PEM_SPKI_HEADER) &&
		trimmed.endsWith(PEM_SPKI_FOOTER)
	) {
		const inner = trimmed
			.slice(PEM_SPKI_HEADER.length, trimmed.length - PEM_SPKI_FOOTER.length)
			.replace(/\s+/gu, "");
		if (inner.length === 0 || !/^[A-Za-z0-9+/]+={0,2}$/u.test(inner)) {
			throw new CliFailure(EXIT.DENIED, "KEY_MALFORMED");
		}
		const decoded = Buffer.from(inner, "base64");
		if (decoded.length !== SPKI_DER_BYTES) {
			throw new CliFailure(EXIT.DENIED, "KEY_MALFORMED");
		}
		const spkiBytes = new Uint8Array(decoded);
		return { spkiBytes, spkiBase64url: base64urlEncode(spkiBytes) };
	}
	const spkiBytes = base64urlDecode(trimmed);
	return { spkiBytes, spkiBase64url: trimmed };
}

async function evaluateReceipt(
	receiptBytes: Uint8Array | null,
	keyBytes: Uint8Array | null,
	subtle: SubtleCrypto | undefined,
): Promise<VerificationReport> {
	if (receiptBytes === null)
		return report("INVALID", "receipt exceeds the size limit");
	let receipt: JsonValue;
	try {
		receipt = parseStrictJson(
			receiptBytes,
			LIMITS.maxReceiptBytes,
			"RECEIPT_MALFORMED",
		);
	} catch (error) {
		if (error instanceof CliFailure) {
			return report("INVALID", "receipt is not strict bounded JSON");
		}
		throw error;
	}
	if (keyBytes === null)
		return report("UNTRUSTED_KEY", "pinned key file is too large");
	let keyText: string;
	let keyId: string;
	try {
		const rawKey = decodeStrict(keyBytes, "KEY_MALFORMED");
		const parsed = parsePinnedPublicKey(rawKey);
		keyText = parsed.spkiBase64url;
		keyId = await computeKeyId(parsed.spkiBytes);
	} catch (error) {
		if (error instanceof CryptoError && error.code === "UNSUPPORTED_CRYPTO") {
			return report(
				"UNSUPPORTED_CRYPTO",
				"WebCrypto is unavailable; no verdict was produced",
			);
		}
		if (error instanceof CryptoError || error instanceof CliFailure) {
			return report(
				"UNTRUSTED_KEY",
				"pinned key is not an Ed25519 SPKI (base64url or PEM)",
			);
		}
		throw error;
	}
	return verifyReceipt(receipt, { [keyId]: keyText }, subtle);
}

async function verifyCommand(
	options: Readonly<Record<string, string>>,
	io: CliIo,
): Promise<number> {
	const receiptBytes = readBounded(
		options.receipt ?? "",
		LIMITS.maxReceiptBytes,
	);
	const keyBytes = readBounded(options.key ?? "", KEY_FILE_MAX_BYTES);
	const verdict = await evaluateReceipt(receiptBytes, keyBytes, io.subtle);
	io.stdout.write(`${JSON.stringify(verdict)}\n`);
	return verifyExit(verdict.status);
}

/* ------------------------------------------------------------------ */
/* export                                                              */
/* ------------------------------------------------------------------ */

function assertExportTarget(home: string, target: string): void {
	const inside = relative(home, target);
	const insideHome =
		inside !== "" && !inside.startsWith("..") && !isAbsolute(inside);
	if (inside === "" || (insideHome && inside.split(/[\\/]/)[0] !== "exports")) {
		throw new CliFailure(
			EXIT.OPERATIONAL,
			"EXPORT_TARGET_REFUSED",
			"export output must be outside AEGIS_HOME or inside AEGIS_HOME/exports",
		);
	}
}

async function exportCommand(
	options: Readonly<Record<string, string>>,
	home: string,
	io: CliIo,
): Promise<number> {
	const logId = options.log ?? "";
	const target = resolve(options.out ?? "");
	const stateFile = join(home, "state.sqlite");
	if (!existsSync(stateFile)) {
		throw new CliFailure(EXIT.OPERATIONAL, "NOT_INITIALIZED", "run init first");
	}
	assertExportTarget(home, target);
	const db = openDatabase(stateFile);
	let text: string;
	let events: number;
	try {
		const chain = AuditChain.open({ db, logId, aegisHome: home });
		try {
			const receipt = await exportSignedReceipt(chain, {
				aegisHome: home,
				...(io.subtle === undefined ? {} : { subtle: io.subtle }),
			});
			events = receipt.events.length;
			text = `${JSON.stringify(receipt)}\n`;
		} finally {
			chain.close();
		}
	} finally {
		db.close();
	}
	writeFileSync(target, text, { flag: "wx" });
	io.stdout.write(`exported ${events} events\n`);
	return EXIT.OK;
}

/* ------------------------------------------------------------------ */
/* review                                                              */
/* ------------------------------------------------------------------ */

let cachedConfusables: ConfusablesTable | undefined;

async function resolveReviewConfusables(): Promise<
	ConfusablesTable | undefined
> {
	if (cachedConfusables !== undefined) {
		return cachedConfusables;
	}
	const candidates = [
		fileURLToPath(new URL("../../core/data/confusables.txt", import.meta.url)),
		fileURLToPath(
			new URL(
				"../../../../packages/core/data/confusables.txt",
				import.meta.url,
			),
		),
	];
	for (const candidate of candidates) {
		if (!existsSync(candidate)) continue;
		const bytes = readFileSync(candidate);
		cachedConfusables = await loadConfusablesTable(bytes);
		return cachedConfusables;
	}
	return undefined;
}

async function reviewCommand(
	options: Readonly<Record<string, string>>,
	home: string,
	io: CliIo,
): Promise<number> {
	const profileBytes = readBounded(
		options.profile ?? "",
		LIMITS.maxManifestBytes,
	);
	const catalogBytes = readBounded(
		options.catalog ?? "",
		LIMITS.maxReceiptBytes,
	);
	if (profileBytes === null || catalogBytes === null) {
		throw new CliFailure(EXIT.DENIED, "INPUT_TOO_LARGE");
	}
	const policy = await loadVerifiedPolicy(
		options.profile ?? "",
		home,
		io.subtle,
	);
	const checked = validateCatalogSnapshot(
		parseStrictJson(catalogBytes, LIMITS.maxReceiptBytes, "CATALOG_MALFORMED"),
	);
	if (!checked.ok) throw new CliFailure(EXIT.DENIED, "CATALOG_INVALID");
	const snapshot = checked.value;
	let confusablesTable: ConfusablesTable | undefined;
	try {
		confusablesTable = await resolveReviewConfusables();
	} catch {
		throw new CliFailure(
			EXIT.DENIED,
			"CONFUSABLES_INVALID",
			"confusables database failed integrity verification",
		);
	}
	const scan = await inspectCatalog(snapshot, {
		clock: systemClock,
		...(confusablesTable === undefined ? {} : { confusablesTable }),
	});
	const server = policy.profile.servers.find(
		(entry) => entry.serverId === snapshot.serverId,
	);
	const declared = new Set(
		(server?.tools ?? [])
			.filter((tool) => tool.method === "tools/call")
			.map((tool) => tool.name),
	);
	const undeclared: string[] = [];
	for (const tool of snapshot.effectiveTools) {
		const name = isJsonObject(tool) ? tool.name : undefined;
		if (typeof name !== "string" || !declared.has(name)) {
			undeclared.push(typeof name === "string" ? name : "<unnamed>");
		}
	}
	const decision = undeclared.length > 0 ? "DENY" : scanDecision(scan);
	const lines = [
		`server: ${printable(snapshot.serverId)}`,
		`tools: ${snapshot.effectiveTools.length}`,
		`findings: ${scan.findings.length + undeclared.length}`,
	];
	for (const finding of scan.findings.slice(0, 100)) {
		lines.push(
			`- [${finding.severity}] ${finding.category} ${printable(finding.pointer)} ${finding.codePoints.join(",")} ${printable(finding.message)}`,
		);
	}
	for (const name of undeclared) {
		lines.push(
			`- [DENY] UNDECLARED tool ${printable(name)} is not declared in the signed policy`,
		);
	}
	lines.push(`decision: ${decision}`);
	io.stdout.write(`${lines.join("\n")}\n`);
	return decision === "ALLOW" ? EXIT.OK : EXIT.DENIED;
}

/* ------------------------------------------------------------------ */
/* proxy / serve                                                       */
/* ------------------------------------------------------------------ */

async function launchCommand(
	command: "proxy" | "serve",
	options: Readonly<Record<string, string>>,
	home: string,
	io: CliIo,
): Promise<number> {
	const { config, operations } = buildRuntime(io.env, home);
	const profilePath = options.profile ?? "";
	const policy = await loadVerifiedPolicy(profilePath, home, io.subtle);
	if (io.runtime === undefined) {
		throw new CliFailure(
			EXIT.OPERATIONAL,
			"NO_RUNTIME",
			"no upstream runtime is wired; refusing to start",
		);
	}
	return io.runtime.run({
		command,
		policy,
		profilePath,
		home,
		config,
		operations,
	});
}

/* ------------------------------------------------------------------ */
/* approve                                                             */
/* ------------------------------------------------------------------ */

const REQUEST_KEYS = [
	"schemaVersion",
	"profile",
	"invocation",
	"argumentsSha256",
];
const INVOCATION_KEYS = [
	"requestId",
	"contextId",
	"serverId",
	"method",
	"name",
	"arguments",
	"catalogDigest",
	"approvalToken",
];
const METHODS: readonly Invocation["method"][] = [
	"tools/call",
	"resources/read",
	"prompts/get",
];
const SHA256_PATTERN = /^[0-9a-f]{64}$/;

interface ApprovalRequest {
	readonly profile: string;
	readonly invocation: Invocation;
	readonly argumentsSha256: string;
}

function isId(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length >= 1 &&
		value.length <= LIMITS.maxId
	);
}

async function parseApprovalRequest(
	bytes: Uint8Array,
): Promise<ApprovalRequest> {
	const fail = (): CliFailure => new CliFailure(EXIT.DENIED, "REQUEST_INVALID");
	const raw = parseStrictJson(
		bytes,
		LIMITS.maxManifestBytes,
		"REQUEST_INVALID",
	);
	if (!isJsonObject(raw) || !hasExactKeys(raw, REQUEST_KEYS)) throw fail();
	const invocation = raw.invocation;
	if (
		raw.schemaVersion !== 1 ||
		!isSafeOperand(raw.profile) ||
		typeof raw.argumentsSha256 !== "string" ||
		!SHA256_PATTERN.test(raw.argumentsSha256) ||
		!isJsonObject(invocation) ||
		!hasExactKeys(invocation, INVOCATION_KEYS)
	) {
		throw fail();
	}
	const method = METHODS.find((candidate) => candidate === invocation.method);
	const requestId = invocation.requestId;
	if (
		method === undefined ||
		!(
			isId(requestId) ||
			(typeof requestId === "number" && Number.isSafeInteger(requestId))
		) ||
		!isId(invocation.contextId) ||
		!isId(invocation.serverId) ||
		!isId(invocation.name) ||
		typeof invocation.catalogDigest !== "string" ||
		!SHA256_PATTERN.test(invocation.catalogDigest) ||
		invocation.approvalToken !== null
	) {
		throw fail();
	}
	let digest: string;
	try {
		digest = await sha256(canonicalBytes(invocation.arguments ?? null));
	} catch {
		throw fail();
	}
	if (digest !== raw.argumentsSha256) throw fail();
	return {
		profile: raw.profile,
		argumentsSha256: digest,
		invocation: {
			requestId,
			contextId: invocation.contextId,
			serverId: invocation.serverId,
			method,
			name: invocation.name,
			arguments: invocation.arguments ?? null,
			catalogDigest: invocation.catalogDigest,
			approvalToken: null,
		},
	};
}

/** The approval private key, proven to be the registry's TRUSTED `approval` key. */
async function loadApprovalSigner(
	home: string,
	io: CliIo,
): Promise<ApprovalSigner> {
	return loadRolePrivateKey(home, "approval", {
		env: io.env,
		...(io.subtle === undefined ? {} : { subtle: io.subtle }),
	});
}

/** Writes the token to `AEGIS_HOME/approvals`, owner-only, never overwriting. */
function storeApprovalToken(home: string, token: string): void {
	const permissions = createOsPermissionProvider();
	const dir = join(home, "approvals");
	mkdirSync(dir, { recursive: true, mode: 0o700 });
	permissions.enforceOwnerOnly(dir, "directory");
	const file = join(dir, `${decodeApprovalToken(token).claims.nonce}.token`);
	writeFileSync(file, `${token}\n`, { flag: "wx", mode: 0o600 });
	permissions.verifyOwnerOnly(file, "file");
}

function reviewText(request: ApprovalRequest, preview: string): string {
	const { invocation } = request;
	return [
		"AEGIS approval request",
		`server: ${printable(invocation.serverId)}`,
		`method: ${invocation.method}`,
		`tool: ${printable(invocation.name)}`,
		`context: ${printable(invocation.contextId)}`,
		`arguments (escaped): ${preview}`,
		`arguments sha256: ${request.argumentsSha256}`,
		"",
	].join("\n");
}

async function issueApproval(
	request: ApprovalRequest,
	preview: string,
	home: string,
	io: CliIo,
): Promise<void> {
	const policy = await loadVerifiedPolicy(request.profile, home, io.subtle);
	const signer = await loadApprovalSigner(home, io);
	const stateFile = join(home, "state.sqlite");
	if (!existsSync(stateFile)) {
		throw new CliFailure(EXIT.OPERATIONAL, "NOT_INITIALIZED", "run init first");
	}
	const db = openDatabase(stateFile);
	try {
		const ownerId = `cli-approve-${randomBytes(8).toString("hex")}`;
		let lease: ReturnType<typeof acquireLease> | null = null;
		let leaseHeldByRuntime = false;
		try {
			lease = acquireLease(db, systemClock, ownerId);
		} catch (error) {
			if (error instanceof StoreError && error.code === "LEASE_HELD") {
				leaseHeldByRuntime = true;
			} else {
				throw error;
			}
		}
		try {
			const provider = () => {
				if (lease === null) {
					throw new CliFailure(EXIT.OPERATIONAL, "LEASE_UNAVAILABLE");
				}
				return { ownerId: lease.ownerId, fence: lease.fence };
			};
			const ledger = leaseHeldByRuntime
				? {
						async record(): Promise<void> {
							// Running proxy/serve holds the writer_lease and admits the signed token nonce on retry.
						},
					}
				: new SqliteApprovalLedger(db, systemClock, provider);
			const issuer = new ApprovalIssuer({
				clock: systemClock,
				random: (length) => new Uint8Array(randomBytes(length)),
				signer,
				ledger,
				repository: new SqliteStateRepository(db, systemClock, provider),
				policy,
				catalog: {
					currentDigest: (serverId) => {
						const row = db
							.prepare(
								"SELECT effective_digest FROM catalogs WHERE server_id = ? AND status = 'APPROVED' ORDER BY catalog_version DESC, received_at_utc DESC LIMIT 1",
							)
							.get(serverId);
						return Promise.resolve(
							row === undefined ? null : String(row.effective_digest),
						);
					},
				},
			});
			const operator: OperatorIdentity = {
				operatorId: "local-operator",
				channel: "TRUSTED_CONSOLE",
				authenticated: true,
				explicitConfirmation: true,
				reviewedEscapedArguments: preview,
				reviewedArgumentsSha256: request.argumentsSha256,
			};
			const token = await issuer.issueApproval(request.invocation, operator);
			storeApprovalToken(home, token);
		} finally {
			if (lease !== null) {
				releaseLease(db, lease);
			}
		}
	} finally {
		db.close();
	}
}

async function approveCommand(
	options: Readonly<Record<string, string>>,
	home: string,
	io: CliIo,
): Promise<number> {
	if (!io.interactive) {
		io.stderr.write("denied: approval requires an interactive terminal\n");
		return EXIT.DENIED;
	}
	const bytes = readBounded(options.request ?? "", LIMITS.maxManifestBytes);
	if (bytes === null) throw new CliFailure(EXIT.DENIED, "REQUEST_INVALID");
	const request = await parseApprovalRequest(bytes);
	const preview = escapedArgumentPreview(request.invocation.arguments);
	const phrase = `approve ${request.argumentsSha256.slice(0, 12)}`;
	io.stdout.write(
		`${reviewText(request, preview)}Type exactly "${phrase}" to approve; anything else denies: `,
	);
	const answer = await io.readLine();
	if (answer === null || answer.replace(/\r?\n$|\r$/, "") !== phrase) {
		io.stderr.write("denied: confirmation was not given\n");
		return EXIT.DENIED;
	}
	try {
		await issueApproval(request, preview, home, io);
	} catch (error) {
		if (error instanceof ApprovalError) {
			io.stderr.write(`denied: ${printable(error.message).slice(0, 300)}\n`);
			return EXIT.DENIED;
		}
		throw error;
	}
	io.stdout.write("\napproval recorded in protected host state\n");
	return EXIT.OK;
}

/* ------------------------------------------------------------------ */
/* hook-gate                                                           */
/* ------------------------------------------------------------------ */

const HOOK_EVENT_KEYS = [
	"hook_event_name",
	"cwd",
	"session_id",
	"tool_name",
	"tool_input",
];

/** Kiro alias of a proxy MCP tool: `mcp_<server>_<tool>` with non-alphanumerics as `_`. */
export function mcpToolAlias(serverId: string, toolName: string): string {
	const clean = (text: string): string => text.replace(/[^A-Za-z0-9]/g, "_");
	return `mcp_${clean(serverId)}_${clean(toolName)}`;
}

function isHardDenyCapability(capability: string): boolean {
	const normalized = capability
		.normalize("NFKC")
		.toLowerCase()
		.replace(/[:/\\]/g, ".");
	return HARD_DENY_CAPABILITIES.some(
		(reserved) =>
			normalized === reserved || normalized.startsWith(`${reserved}.`),
	);
}

async function readBoundedStdin(
	source: AsyncIterable<Uint8Array | string>,
	maxBytes: number,
): Promise<Uint8Array> {
	const iterator = source[Symbol.asyncIterator]();
	const encoder = new TextEncoder();
	const parts: Uint8Array[] = [];
	let total = 0;
	let finished = false;
	try {
		for (;;) {
			const step = await iterator.next();
			if (step.done === true) {
				finished = true;
				break;
			}
			const chunk =
				typeof step.value === "string"
					? encoder.encode(step.value)
					: step.value;
			total += chunk.byteLength;
			if (total > maxBytes) {
				throw new CliFailure(EXIT.DENIED, "STDIN_TOO_LARGE");
			}
			parts.push(chunk);
		}
	} finally {
		if (!finished) {
			Promise.resolve(iterator.return?.()).catch(() => undefined);
		}
	}
	const joined = new Uint8Array(total);
	let offset = 0;
	for (const part of parts) {
		joined.set(part, offset);
		offset += part.byteLength;
	}
	return joined;
}

interface HookEvent {
	readonly toolName: string;
}

function parseHookEvent(bytes: Uint8Array): HookEvent {
	const event = parseStrictJson(bytes, HOOK_STDIN_MAX_BYTES, "EVENT_MALFORMED");
	if (
		!isJsonObject(event) ||
		!hasExactKeys(event, HOOK_EVENT_KEYS) ||
		event.hook_event_name !== "PreToolUse" ||
		typeof event.cwd !== "string" ||
		typeof event.session_id !== "string" ||
		typeof event.tool_name !== "string" ||
		event.tool_name.length === 0
	) {
		throw new CliFailure(EXIT.DENIED, "EVENT_MALFORMED");
	}
	return { toolName: event.tool_name };
}

/** Allows only a tool the signed profile explicitly maps; never guesses by splitting. */
function assertMappedProxyTool(policy: VerifiedPolicy, toolName: string): void {
	if (!toolName.startsWith("mcp_")) {
		throw new CliFailure(EXIT.DENIED, "NATIVE_TOOL_DENIED");
	}
	const matches = policy.profile.servers.flatMap((server) =>
		server.tools.filter(
			(tool) =>
				tool.method === "tools/call" &&
				mcpToolAlias(server.serverId, tool.name) === toolName,
		),
	);
	if (matches.length === 0) throw new CliFailure(EXIT.DENIED, "UNMAPPED_TOOL");
	const [tool] = matches;
	if (matches.length > 1 || tool === undefined) {
		throw new CliFailure(EXIT.DENIED, "AMBIGUOUS_MAPPING");
	}
	if (tool.hardDeny || tool.requiredCapabilities.some(isHardDenyCapability)) {
		throw new CliFailure(EXIT.DENIED, "HARD_DENY");
	}
}

function withDeadline<T>(work: Promise<T>, ms: number): Promise<T> {
	return new Promise<T>((resolvePromise, reject) => {
		const timer = setTimeout(() => {
			reject(new CliFailure(EXIT.DENIED, "DEADLINE_EXCEEDED"));
		}, ms);
		work.then(
			(value) => {
				clearTimeout(timer);
				resolvePromise(value);
			},
			(error: unknown) => {
				clearTimeout(timer);
				reject(error);
			},
		);
	});
}

async function hookGateCommand(
	options: Readonly<Record<string, string>> | null,
	io: CliIo,
): Promise<number> {
	const deny = (code: string): number => {
		io.stderr.write(
			`${`aegis-gate deny ${code}`.slice(0, HOOK_REASON_MAX_CHARS - 1)}\n`,
		);
		return EXIT.DENIED;
	};
	if (options === null) return deny("BAD_ARGV");
	try {
		assertKnownEnv(io.env);
		const deadline = io.hookDeadlineMs ?? HOOK_GATE_DEADLINE_MS;
		if (
			!Number.isSafeInteger(deadline) ||
			deadline < 1 ||
			deadline > HOOK_GATE_DEADLINE_MS
		) {
			return deny("HOOK_TIMING_INVALID");
		}
		const home = resolveAegisHome(io.env, io.homedir);
		await withDeadline(
			(async () => {
				const event = parseHookEvent(
					await readBoundedStdin(io.stdin, HOOK_STDIN_MAX_BYTES),
				);
				const policy = await loadVerifiedPolicy(
					options.profile ?? "",
					home,
					io.subtle,
				);
				assertMappedProxyTool(policy, event.toolName);
			})(),
			deadline,
		);
		return EXIT.OK;
	} catch (error) {
		return deny(errorCodeOf(error));
	}
}

/* ------------------------------------------------------------------ */
/* Entry points                                                        */
/* ------------------------------------------------------------------ */

async function dispatch(
	command: Subcommand,
	options: Readonly<Record<string, string>>,
	io: CliIo,
): Promise<number> {
	if (command === "verify") return verifyCommand(options, io);
	assertKnownEnv(io.env);
	const home = resolveAegisHome(io.env, io.homedir);
	switch (command) {
		case "init":
			return initCommand(home, io);
		case "proxy":
		case "serve":
			return launchCommand(command, options, home, io);
		case "review":
			return reviewCommand(options, home, io);
		case "approve":
			return approveCommand(options, home, io);
		case "export":
			return exportCommand(options, home, io);
		default:
			throw new CliFailure(EXIT.USAGE, "UNKNOWN_COMMAND");
	}
}

/** Runs one command line and resolves to the process exit code. */
export async function runCli(
	argv: readonly string[],
	io: CliIo,
): Promise<number> {
	const parsed = parseArgv(argv);
	if (argv[0] === "hook-gate") {
		return hookGateCommand(parsed.ok ? parsed.options : null, io);
	}
	if (!parsed.ok) {
		io.stderr.write(`usage error: ${parsed.reason}\n`);
		return EXIT.USAGE;
	}
	try {
		return await dispatch(parsed.command, parsed.options, io);
	} catch (error) {
		io.stderr.write(
			`error: ${printable(describeError(error)).slice(0, 500)}\n`,
		);
		return exitCodeOf(error);
	}
}

function readOneLine(): Promise<string | null> {
	return new Promise((resolvePromise) => {
		const lines = createInterface({
			input: process.stdin,
			crlfDelay: Number.POSITIVE_INFINITY,
		});
		let answered = false;
		lines.once("line", (line) => {
			answered = true;
			lines.close();
			resolvePromise(line);
		});
		lines.once("close", () => {
			if (!answered) resolvePromise(null);
		});
	});
}

function processIo(): CliIo {
	return {
		env: process.env,
		homedir: homedir(),
		stdin: process.stdin,
		stdout: { write: (text) => void process.stdout.write(text) },
		stderr: { write: (text) => void process.stderr.write(text) },
		interactive: process.stdin.isTTY === true && process.stdout.isTTY === true,
		readLine: readOneLine,
	};
}

if (
	process.argv[1] !== undefined &&
	import.meta.url === pathToFileURL(process.argv[1]).href
) {
	const argv = process.argv.slice(2);
	const io = processIo();
	const runMain = async (): Promise<number> => {
		const { OPS_SUBCOMMANDS, runOpsCli } = await import("./ops-cli.js");
		if (
			argv[0] !== undefined &&
			(OPS_SUBCOMMANDS as readonly string[]).includes(argv[0])
		) {
			const consoleStaticDir = resolve(
				dirname(fileURLToPath(import.meta.url)),
				"../../../../dist/console",
			);
			return runOpsCli(argv, io, {
				...(existsSync(consoleStaticDir) ? { consoleStaticDir } : {}),
			});
		}
		const { createDefaultRuntime } = await import("./runtime.js");
		return runCli(argv, { ...io, runtime: createDefaultRuntime() });
	};
	runMain().then((code) => {
		process.exitCode = code;
	});
}
