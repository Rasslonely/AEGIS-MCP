/**
 * Host keychain sealing (SYSTEM_ARCHITECTURE §3.4, execution unit 14-02).
 *
 * A `KeychainSealer` wraps secrets with AES-256-GCM under a 32-byte master key
 * that never leaves the sealer. The master key lives in one of two backends:
 *
 * - `OS_KEYCHAIN`: Windows DPAPI (`CurrentUser`), the macOS `security` CLI or
 *   the Linux `secret-tool` CLI. Every tool is started by absolute path
 *   without a shell, with a fixed argument vector and validated inputs.
 * - `FILE_ACL`: a 32-byte file inside an owner-only directory (POSIX
 *   0700/0600, Windows single-owner DACL), checked through `PermissionProvider`.
 *
 * Backend policy (fail closed):
 * - `OS_KEYCHAIN` never degrades. An unavailable keychain is
 *   `OS_KEYCHAIN_UNAVAILABLE`, any driver failure is `OS_KEYCHAIN_FAILED`.
 * - `AUTO` uses the OS keychain and falls back to `FILE_ACL` only when the
 *   driver reports `isAvailable() === false`. A keychain that claims to be
 *   available and then fails is `OS_KEYCHAIN_FAILED`, never a fallback.
 * - `FILE_ACL` never contacts the OS keychain.
 * The active backend is exposed as `sealer.backend` and stamped in each blob.
 *
 * Context binding: `context` (`purpose`, `keyName`, optional `serverId`) and
 * the active backend are bound as GCM additional authenticated data. A blob
 * opened with another context fails as `AAD_MISMATCH` (detected through a
 * plaintext SHA-256 of the AAD) and any ciphertext, tag or nonce change fails
 * as `UNSEAL_FAILED`. Errors never carry key material.
 *
 * Known limit: the macOS `security` CLI accepts the secret only as an argument,
 * so the hex master key is visible in the process table for the few
 * milliseconds that command runs. Windows and Linux pass it through stdin.
 */
import { spawn } from "node:child_process";
import {
	closeSync,
	existsSync,
	fsyncSync,
	linkSync,
	mkdirSync,
	openSync,
	readSync,
	renameSync,
	unlinkSync,
	writeSync,
} from "node:fs";
import { basename, dirname, isAbsolute, join } from "node:path";
import {
	canonicalBytes,
	parseBounded,
	sha256,
} from "../../core/src/canonical.js";
import {
	KEYCHAIN_BACKENDS,
	type KeychainBackend,
} from "../../core/src/contracts.js";
import {
	base64urlDecode,
	base64urlEncode,
	constantTimeEqual,
} from "../../core/src/crypto.js";
import { createOsPermissionProvider, type PermissionProvider } from "./keys.js";
import type { SealingKeyProvider } from "./token-vault.js";

/* ------------------------------------------------------------------ */
/* Modes and errors                                                    */
/* ------------------------------------------------------------------ */

export const KEYCHAIN_MODES = ["AUTO", "OS_KEYCHAIN", "FILE_ACL"] as const;
export type KeychainMode = (typeof KEYCHAIN_MODES)[number];

/** Environment variable that selects the keychain mode. */
export const KEYCHAIN_ENV = "AEGIS_KEYCHAIN_BACKEND";

const ERROR_MESSAGES = {
	OS_KEYCHAIN_UNAVAILABLE: "the OS keychain is not available",
	OS_KEYCHAIN_FAILED: "the OS keychain operation failed",
	INVALID_MODE: "keychain mode is not one of AUTO, OS_KEYCHAIN, FILE_ACL",
	UNSEAL_FAILED: "sealed data failed authentication",
	AAD_MISMATCH: "sealed data is bound to a different context",
	INVALID_SEALED_BLOB: "sealed blob is malformed",
	FILE_ACL_FAILED: "owner-only key file storage could not be established",
	INVALID_KEY_LENGTH: "key material is not exactly 32 bytes",
	INVALID_CONTEXT: "seal context is invalid",
} as const;

export type KeychainErrorCode = keyof typeof ERROR_MESSAGES;

export class KeychainError extends Error {
	readonly code: KeychainErrorCode;

	constructor(
		code: KeychainErrorCode,
		options?: { cause?: unknown; detail?: string },
	) {
		const detail = options?.detail === undefined ? "" : ` (${options.detail})`;
		super(
			`${code}: ${ERROR_MESSAGES[code]}${detail}`,
			options?.cause === undefined ? undefined : { cause: options.cause },
		);
		this.name = "KeychainError";
		this.code = code;
	}
}

/**
 * Reads `AEGIS_KEYCHAIN_BACKEND`. Unset or empty is `AUTO`; any other value
 * must match a mode exactly, otherwise `INVALID_MODE`.
 */
export function resolveKeychainMode(
	env: Readonly<Record<string, string | undefined>> = process.env,
): KeychainMode {
	const raw = env[KEYCHAIN_ENV];
	if (raw === undefined || raw === "") {
		return "AUTO";
	}
	const mode = KEYCHAIN_MODES.find((candidate) => candidate === raw);
	if (mode === undefined) {
		throw new KeychainError("INVALID_MODE");
	}
	return mode;
}

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

const MASTER_KEY_BYTES = 32;
const NONCE_BYTES = 12;
const TAG_BYTES = 16;
const MAX_PLAINTEXT_BYTES = 1024 * 1024;
const MAX_BLOB_BYTES = 2 * 1024 * 1024;
const MAX_TOOL_OUTPUT_BYTES = 64 * 1024;
const TOOL_TIMEOUT_MS = 15_000;
const MAX_CONTEXT_CHARS = 256;
const AAD_DOMAIN = "AEGIS-KEYCHAIN-v1";
const SERVICE = "aegis-mcp";
const DEFAULT_ACCOUNT = "aegis-mcp-master";
const ACCOUNT_PATTERN = /^[A-Za-z0-9._-]{1,128}$/;
const HEX_KEY_PATTERN = /^[0-9a-f]{64}$/;
const DIR_MODE = 0o700;
const FILE_MODE = 0o600;

const WINDOWS_POWERSHELL =
	"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
const MACOS_SECURITY = "/usr/bin/security";
const LINUX_SECRET_TOOL = "/usr/bin/secret-tool";
/** `security` exit code for "item not found". */
const MACOS_NOT_FOUND = 44;

/* ------------------------------------------------------------------ */
/* Driver contract                                                     */
/* ------------------------------------------------------------------ */

/**
 * Narrow OS keychain surface. Production drivers wrap DPAPI, `security` and
 * `secret-tool`; tests inject deterministic drivers.
 */
export interface OsKeychainDriver {
	readonly name: string;
	/** True when the keychain can be used on this host. Must not throw for "no". */
	isAvailable(): Promise<boolean>;
	/** The stored secret, or `null` when `account` has none. */
	load(account: string): Promise<Uint8Array | null>;
	store(account: string, secret: Uint8Array): Promise<void>;
}

function assertAccount(account: string): void {
	if (!ACCOUNT_PATTERN.test(account)) {
		throw new KeychainError("OS_KEYCHAIN_FAILED", {
			detail: "account name is invalid",
		});
	}
}

function toHex(bytes: Uint8Array): string {
	return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
		"",
	);
}

function fromHexKey(text: string): Uint8Array {
	const trimmed = text.trim();
	if (!HEX_KEY_PATTERN.test(trimmed)) {
		throw new KeychainError("OS_KEYCHAIN_FAILED", {
			detail: "stored secret is not a 32-byte hex key",
		});
	}
	const out = new Uint8Array(MASTER_KEY_BYTES);
	for (let index = 0; index < out.length; index += 1) {
		out[index] = Number.parseInt(trimmed.slice(index * 2, index * 2 + 2), 16);
	}
	return out;
}

function errnoCode(error: unknown): string | undefined {
	if (typeof error === "object" && error !== null && "code" in error) {
		const code = (error as { code: unknown }).code;
		return typeof code === "string" ? code : undefined;
	}
	return undefined;
}

/* ------------------------------------------------------------------ */
/* Tool runner (no shell, bounded output, hard timeout)                */
/* ------------------------------------------------------------------ */

interface ToolResult {
	code: number | null;
	stdout: string;
	stderrBytes: number;
}

function runTool(
	executable: string,
	args: readonly string[],
	stdin: string,
): Promise<ToolResult> {
	return new Promise((resolve, reject) => {
		const child = spawn(executable, [...args], {
			shell: false,
			windowsHide: true,
			stdio: ["pipe", "pipe", "pipe"],
		});
		const chunks: Buffer[] = [];
		let outBytes = 0;
		let stderrBytes = 0;
		let settled = false;
		const settle = (action: () => void): void => {
			if (!settled) {
				settled = true;
				clearTimeout(timer);
				action();
			}
		};
		const fail = (code: KeychainErrorCode, detail: string): void => {
			settle(() => {
				child.kill();
				reject(new KeychainError(code, { detail }));
			});
		};
		const timer = setTimeout(
			() => fail("OS_KEYCHAIN_FAILED", "tool timed out"),
			TOOL_TIMEOUT_MS,
		);
		child.stdout.on("data", (chunk: Buffer) => {
			outBytes += chunk.length;
			if (outBytes > MAX_TOOL_OUTPUT_BYTES) {
				fail("OS_KEYCHAIN_FAILED", "tool output too large");
				return;
			}
			chunks.push(chunk);
		});
		child.stderr.on("data", (chunk: Buffer) => {
			stderrBytes += chunk.length;
		});
		child.on("error", () =>
			fail("OS_KEYCHAIN_UNAVAILABLE", "tool not startable"),
		);
		child.stdin.on("error", () =>
			fail("OS_KEYCHAIN_FAILED", "tool closed stdin"),
		);
		child.on("close", (code) => {
			settle(() =>
				resolve({
					code,
					stdout: Buffer.concat(chunks).toString("utf8"),
					stderrBytes,
				}),
			);
		});
		child.stdin.end(stdin);
	});
}

/* ------------------------------------------------------------------ */
/* Atomic file helpers                                                 */
/* ------------------------------------------------------------------ */

function writeFileExclusive(
	path: string,
	bytes: Uint8Array,
	mode: number,
): void {
	const fd = openSync(path, "wx", mode);
	try {
		writeSync(fd, bytes);
		fsyncSync(fd);
	} finally {
		closeSync(fd);
	}
}

function removeIfPresent(path: string): void {
	try {
		unlinkSync(path);
	} catch (error) {
		if (errnoCode(error) !== "ENOENT") {
			throw error;
		}
	}
}

const RENAME_RETRYABLE = ["EPERM", "EBUSY", "EACCES"];

function pause(ms: number): void {
	Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

/** Replaces `path` atomically via a sibling temp file; retries Windows sharing errors. */
function replaceFile(path: string, bytes: Uint8Array, mode: number): void {
	const temp = `${path}.tmp`;
	removeIfPresent(temp);
	writeFileExclusive(temp, bytes, mode);
	for (let attempt = 1; ; attempt += 1) {
		try {
			renameSync(temp, path);
			return;
		} catch (error) {
			const retryable = RENAME_RETRYABLE.includes(errnoCode(error) ?? "");
			if (!retryable || attempt >= 6) {
				removeIfPresent(temp);
				throw error;
			}
			pause(25 * attempt);
		}
	}
}

/** Reads at most `maxBytes + 1` bytes so callers can detect oversize files. */
function readBounded(path: string, maxBytes: number): Uint8Array {
	const fd = openSync(path, "r");
	try {
		const buffer = Buffer.alloc(maxBytes + 1);
		let total = 0;
		while (total < buffer.length) {
			const read = readSync(fd, buffer, total, buffer.length - total, null);
			if (read === 0) {
				break;
			}
			total += read;
		}
		return new Uint8Array(buffer.subarray(0, total));
	} finally {
		closeSync(fd);
	}
}

/* ------------------------------------------------------------------ */
/* OS drivers                                                          */
/* ------------------------------------------------------------------ */

export interface OsKeychainDriverOptions {
	/** Absolute directory for driver-owned files (the DPAPI blob on Windows). */
	storageDir: string;
	platform?: NodeJS.Platform;
	permissions?: PermissionProvider;
}

const DPAPI_SCRIPT = [
	"$ErrorActionPreference = 'Stop'",
	"$ProgressPreference = 'SilentlyContinue'",
	"Add-Type -AssemblyName System.Security",
	"$lines = [Console]::In.ReadToEnd().Split([char]10)",
	"$data = [Convert]::FromBase64String($lines[1].Trim())",
	"$entropy = [Convert]::FromBase64String($lines[2].Trim())",
	"$scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser",
	"if ($lines[0].Trim() -eq 'protect') { $out = [System.Security.Cryptography.ProtectedData]::Protect($data, $entropy, $scope) } else { $out = [System.Security.Cryptography.ProtectedData]::Unprotect($data, $entropy, $scope) }",
	"[Console]::Out.Write([Convert]::ToBase64String($out))",
].join("\n");

const DPAPI_ENCODED_COMMAND = Buffer.from(DPAPI_SCRIPT, "utf16le").toString(
	"base64",
);

async function dpapi(
	operation: "protect" | "unprotect",
	data: Uint8Array,
	account: string,
): Promise<Uint8Array> {
	const entropy = Buffer.from(`${AAD_DOMAIN}:${account}`, "utf8");
	const result = await runTool(
		WINDOWS_POWERSHELL,
		[
			"-NoLogo",
			"-NoProfile",
			"-NonInteractive",
			"-InputFormat",
			"None",
			"-EncodedCommand",
			DPAPI_ENCODED_COMMAND,
		],
		`${operation}\n${Buffer.from(data).toString("base64")}\n${entropy.toString("base64")}\n`,
	);
	const text = result.stdout.trim();
	if (
		result.code !== 0 ||
		text.length === 0 ||
		!/^[A-Za-z0-9+/]+=*$/.test(text)
	) {
		throw new KeychainError("OS_KEYCHAIN_FAILED", {
			detail: `DPAPI ${operation} exited with ${String(result.code)}`,
		});
	}
	return new Uint8Array(Buffer.from(text, "base64"));
}

function createWindowsDriver(
	options: OsKeychainDriverOptions,
): OsKeychainDriver {
	const permissions = options.permissions ?? createOsPermissionProvider();
	const blobPath = (account: string): string =>
		join(options.storageDir, `${account}.dpapi`);
	return {
		name: "windows-dpapi",
		async isAvailable() {
			return existsSync(WINDOWS_POWERSHELL);
		},
		async load(account) {
			assertAccount(account);
			const path = blobPath(account);
			if (!existsSync(path)) {
				return null;
			}
			const blob = readBounded(path, MAX_TOOL_OUTPUT_BYTES);
			const text = Buffer.from(blob).toString("utf8").trim();
			return dpapi(
				"unprotect",
				new Uint8Array(Buffer.from(text, "base64")),
				account,
			);
		},
		async store(account, secret) {
			assertAccount(account);
			const protectedBlob = await dpapi("protect", secret, account);
			mkdirSync(options.storageDir, { recursive: true, mode: DIR_MODE });
			permissions.enforceOwnerOnly(options.storageDir, "directory");
			replaceFile(
				blobPath(account),
				new TextEncoder().encode(Buffer.from(protectedBlob).toString("base64")),
				FILE_MODE,
			);
		},
	};
}

function createMacosDriver(): OsKeychainDriver {
	return {
		name: "macos-security",
		async isAvailable() {
			return existsSync(MACOS_SECURITY);
		},
		async load(account) {
			assertAccount(account);
			const result = await runTool(
				MACOS_SECURITY,
				["find-generic-password", "-s", SERVICE, "-a", account, "-w"],
				"",
			);
			if (result.code === MACOS_NOT_FOUND) {
				return null;
			}
			if (result.code !== 0) {
				throw new KeychainError("OS_KEYCHAIN_FAILED", {
					detail: `security exited with ${String(result.code)}`,
				});
			}
			return fromHexKey(result.stdout);
		},
		async store(account, secret) {
			assertAccount(account);
			const result = await runTool(
				MACOS_SECURITY,
				[
					"add-generic-password",
					"-U",
					"-s",
					SERVICE,
					"-a",
					account,
					"-w",
					toHex(secret),
				],
				"",
			);
			if (result.code !== 0) {
				throw new KeychainError("OS_KEYCHAIN_FAILED", {
					detail: `security exited with ${String(result.code)}`,
				});
			}
		},
	};
}

function createLinuxDriver(): OsKeychainDriver {
	const lookup = (account: string): Promise<ToolResult> =>
		runTool(
			LINUX_SECRET_TOOL,
			["lookup", "service", SERVICE, "account", account],
			"",
		);
	return {
		name: "linux-secret-tool",
		async isAvailable() {
			if (!existsSync(LINUX_SECRET_TOOL)) {
				return false;
			}
			try {
				const probe = await lookup("availability-probe");
				return (
					probe.code === 0 || (probe.code === 1 && probe.stderrBytes === 0)
				);
			} catch (error) {
				if (error instanceof KeychainError) {
					return false;
				}
				throw error;
			}
		},
		async load(account) {
			assertAccount(account);
			const result = await lookup(account);
			if (result.code === 1 && result.stderrBytes === 0) {
				return null;
			}
			if (result.code !== 0) {
				throw new KeychainError("OS_KEYCHAIN_FAILED", {
					detail: `secret-tool exited with ${String(result.code)}`,
				});
			}
			return fromHexKey(result.stdout);
		},
		async store(account, secret) {
			assertAccount(account);
			const result = await runTool(
				LINUX_SECRET_TOOL,
				[
					"store",
					"--label=AEGIS-MCP master key",
					"service",
					SERVICE,
					"account",
					account,
				],
				toHex(secret),
			);
			if (result.code !== 0) {
				throw new KeychainError("OS_KEYCHAIN_FAILED", {
					detail: `secret-tool exited with ${String(result.code)}`,
				});
			}
		},
	};
}

function createUnsupportedDriver(platform: string): OsKeychainDriver {
	const refuse = (): never => {
		throw new KeychainError("OS_KEYCHAIN_UNAVAILABLE", {
			detail: `unsupported platform ${platform}`,
		});
	};
	return {
		name: "unsupported",
		async isAvailable() {
			return false;
		},
		async load() {
			return refuse();
		},
		async store() {
			return refuse();
		},
	};
}

/** Default driver for the running OS. Unsupported platforms report unavailable. */
export function createOsKeychainDriver(
	options: OsKeychainDriverOptions,
): OsKeychainDriver {
	const platform = options.platform ?? process.platform;
	if (platform === "win32") {
		return createWindowsDriver(options);
	}
	if (platform === "darwin") {
		return createMacosDriver();
	}
	if (platform === "linux") {
		return createLinuxDriver();
	}
	return createUnsupportedDriver(platform);
}

/* ------------------------------------------------------------------ */
/* Sealer                                                              */
/* ------------------------------------------------------------------ */

/** Binds a sealed blob to the purpose it was created for. */
export interface SealContext {
	purpose: string;
	keyName: string;
	serverId?: string;
}

export interface SealedBlob {
	version: 1;
	backend: KeychainBackend;
	/** SHA-256 hex of the AAD; lets a wrong context report `AAD_MISMATCH`. */
	contextDigest: string;
	nonce: string;
	/** AES-256-GCM ciphertext followed by the 16-byte tag. */
	ciphertext: string;
}

export interface KeychainSealer {
	readonly mode: KeychainMode;
	/** The backend actually holding the master key. */
	readonly backend: KeychainBackend;
	seal(plaintext: Uint8Array, context: SealContext): Promise<SealedBlob>;
	unseal(blob: SealedBlob, context: SealContext): Promise<Uint8Array>;
}

export interface KeychainSealerOptions {
	/** Explicit mode; otherwise read from `env`. */
	mode?: KeychainMode;
	env?: Readonly<Record<string, string | undefined>>;
	/** Absolute directory for the `FILE_ACL` master key and the Windows DPAPI blob. */
	storageDir: string;
	/** Keychain item name. Defaults to `aegis-mcp-master`. */
	account?: string;
	driver?: OsKeychainDriver;
	permissions?: PermissionProvider;
}

function assertContext(context: SealContext): void {
	const valid = (value: unknown): boolean =>
		typeof value === "string" &&
		value.length > 0 &&
		value.length <= MAX_CONTEXT_CHARS;
	if (
		typeof context !== "object" ||
		context === null ||
		!valid(context.purpose) ||
		!valid(context.keyName) ||
		(context.serverId !== undefined && !valid(context.serverId))
	) {
		throw new KeychainError("INVALID_CONTEXT");
	}
}

function aadFor(context: SealContext, backend: KeychainBackend): Uint8Array {
	assertContext(context);
	return canonicalBytes({
		domain: AAD_DOMAIN,
		backend,
		purpose: context.purpose,
		keyName: context.keyName,
		serverId: context.serverId ?? null,
	});
}

const BLOB_FIELDS = [
	"version",
	"backend",
	"contextDigest",
	"nonce",
	"ciphertext",
] as const;

function invalidBlob(detail: string): never {
	throw new KeychainError("INVALID_SEALED_BLOB", { detail });
}

function decodeField(value: unknown, name: string): Uint8Array {
	if (typeof value !== "string") {
		return invalidBlob(`${name} is not a string`);
	}
	try {
		return base64urlDecode(value);
	} catch {
		return invalidBlob(`${name} is not base64url`);
	}
}

/** Validates an untrusted blob (for example one read from disk). */
export function validateSealedBlob(value: unknown): SealedBlob {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		return invalidBlob("not an object");
	}
	const record = value as Record<string, unknown>;
	const keys = Object.keys(record);
	if (
		keys.length !== BLOB_FIELDS.length ||
		!BLOB_FIELDS.every((field) => Object.hasOwn(record, field))
	) {
		return invalidBlob("unexpected fields");
	}
	if (record.version !== 1) {
		return invalidBlob("unsupported version");
	}
	const backend = KEYCHAIN_BACKENDS.find((entry) => entry === record.backend);
	if (backend === undefined) {
		return invalidBlob("unknown backend");
	}
	if (
		typeof record.contextDigest !== "string" ||
		!HEX_KEY_PATTERN.test(record.contextDigest)
	) {
		return invalidBlob("contextDigest is malformed");
	}
	if (decodeField(record.nonce, "nonce").length !== NONCE_BYTES) {
		return invalidBlob("nonce length");
	}
	const ciphertext = decodeField(record.ciphertext, "ciphertext");
	if (ciphertext.length < TAG_BYTES || ciphertext.length > MAX_BLOB_BYTES) {
		return invalidBlob("ciphertext length");
	}
	return {
		version: 1,
		backend,
		contextDigest: record.contextDigest,
		nonce: record.nonce as string,
		ciphertext: record.ciphertext as string,
	};
}

/** Parses the JSON text of a sealed blob. */
export function parseSealedBlob(text: string): SealedBlob {
	let parsed: unknown;
	try {
		parsed = parseBounded(text, MAX_BLOB_BYTES);
	} catch {
		return invalidBlob("not valid bounded JSON");
	}
	return validateSealedBlob(parsed);
}

function randomKey(): Uint8Array {
	return globalThis.crypto.getRandomValues(new Uint8Array(MASTER_KEY_BYTES));
}

function wrapDriverError(error: unknown): KeychainError {
	return error instanceof KeychainError
		? error
		: new KeychainError("OS_KEYCHAIN_FAILED", { cause: error });
}

async function loadOsMasterKey(
	driver: OsKeychainDriver,
	account: string,
): Promise<Uint8Array> {
	try {
		const existing = await driver.load(account);
		if (existing !== null) {
			return existing;
		}
		const created = randomKey();
		await driver.store(account, created);
		const confirmed = await driver.load(account);
		if (confirmed === null || !constantTimeEqual(confirmed, created)) {
			throw new KeychainError("OS_KEYCHAIN_FAILED", {
				detail: "stored key did not read back",
			});
		}
		created.fill(0);
		return confirmed;
	} catch (error) {
		throw wrapDriverError(error);
	}
}

function loadFileMasterKey(
	storageDir: string,
	account: string,
	permissions: PermissionProvider,
): Uint8Array {
	const keyPath = join(storageDir, `${account}.master`);
	try {
		mkdirSync(storageDir, { recursive: true, mode: DIR_MODE });
		permissions.enforceOwnerOnly(storageDir, "directory");
		if (!existsSync(keyPath)) {
			try {
				writeFileExclusive(keyPath, randomKey(), FILE_MODE);
			} catch (error) {
				if (errnoCode(error) !== "EEXIST") {
					throw error;
				}
			}
			permissions.enforceOwnerOnly(keyPath, "file");
		}
		permissions.verifyOwnerOnly(keyPath, "file");
		const bytes = readBounded(keyPath, MASTER_KEY_BYTES);
		if (bytes.length !== MASTER_KEY_BYTES) {
			bytes.fill(0);
			throw new KeychainError("INVALID_KEY_LENGTH");
		}
		return bytes;
	} catch (error) {
		if (error instanceof KeychainError) {
			throw error;
		}
		throw new KeychainError("FILE_ACL_FAILED", { cause: error });
	}
}

async function importMasterKey(bytes: Uint8Array): Promise<CryptoKey> {
	if (bytes.length !== MASTER_KEY_BYTES) {
		throw new KeychainError("INVALID_KEY_LENGTH");
	}
	try {
		return await globalThis.crypto.subtle.importKey(
			"raw",
			bytes.slice(),
			{ name: "AES-GCM" },
			false,
			["encrypt", "decrypt"],
		);
	} finally {
		bytes.fill(0);
	}
}

/**
 * Resolves the backend per the fail-closed policy and loads (or creates) the
 * master key. Rejects with `KeychainError`.
 */
export async function createKeychainSealer(
	options: KeychainSealerOptions,
): Promise<KeychainSealer> {
	const mode = options.mode ?? resolveKeychainMode(options.env ?? process.env);
	const account = options.account ?? DEFAULT_ACCOUNT;
	if (!ACCOUNT_PATTERN.test(account)) {
		throw new KeychainError("OS_KEYCHAIN_FAILED", {
			detail: "account name is invalid",
		});
	}
	if (!isAbsolute(options.storageDir)) {
		throw new KeychainError("FILE_ACL_FAILED", {
			detail: "storageDir must be absolute",
		});
	}
	const permissions = options.permissions ?? createOsPermissionProvider();

	let backend: KeychainBackend = "FILE_ACL";
	let masterBytes: Uint8Array | undefined;
	if (mode !== "FILE_ACL") {
		const driver =
			options.driver ??
			createOsKeychainDriver({ storageDir: options.storageDir, permissions });
		let available: boolean;
		try {
			available = await driver.isAvailable();
		} catch (error) {
			throw wrapDriverError(error);
		}
		if (available) {
			masterBytes = await loadOsMasterKey(driver, account);
			backend = "OS_KEYCHAIN";
		} else if (mode === "OS_KEYCHAIN") {
			throw new KeychainError("OS_KEYCHAIN_UNAVAILABLE");
		}
	}
	if (masterBytes === undefined) {
		masterBytes = loadFileMasterKey(options.storageDir, account, permissions);
	}
	const masterKey = await importMasterKey(masterBytes);
	const activeBackend = backend;

	return {
		mode,
		backend: activeBackend,
		async seal(plaintext, context) {
			if (
				!(plaintext instanceof Uint8Array) ||
				plaintext.length > MAX_PLAINTEXT_BYTES
			) {
				throw new KeychainError("INVALID_SEALED_BLOB", {
					detail: "plaintext is missing or too large",
				});
			}
			const aad = aadFor(context, activeBackend);
			const nonce = globalThis.crypto.getRandomValues(
				new Uint8Array(NONCE_BYTES),
			);
			const encrypted = await globalThis.crypto.subtle.encrypt(
				{
					name: "AES-GCM",
					iv: nonce,
					additionalData: aad.slice(),
					tagLength: TAG_BYTES * 8,
				},
				masterKey,
				plaintext.slice(),
			);
			return {
				version: 1,
				backend: activeBackend,
				contextDigest: await sha256(aad),
				nonce: base64urlEncode(nonce),
				ciphertext: base64urlEncode(new Uint8Array(encrypted)),
			};
		},
		async unseal(blob, context) {
			const checked = validateSealedBlob(blob);
			const aad = aadFor(context, activeBackend);
			if (checked.backend !== activeBackend) {
				throw new KeychainError("UNSEAL_FAILED", {
					detail: "blob was sealed by another backend",
				});
			}
			if (!constantTimeEqual(checked.contextDigest, await sha256(aad))) {
				throw new KeychainError("AAD_MISMATCH");
			}
			try {
				const decrypted = await globalThis.crypto.subtle.decrypt(
					{
						name: "AES-GCM",
						iv: base64urlDecode(checked.nonce).slice(),
						additionalData: aad.slice(),
						tagLength: TAG_BYTES * 8,
					},
					masterKey,
					base64urlDecode(checked.ciphertext).slice(),
				);
				return new Uint8Array(decrypted);
			} catch (error) {
				throw new KeychainError("UNSEAL_FAILED", { cause: error });
			}
		},
	};
}

/* ------------------------------------------------------------------ */
/* Sealing key provider for the token vault                            */
/* ------------------------------------------------------------------ */

function readSealedKeyFile(path: string): SealedBlob | undefined {
	let bytes: Uint8Array;
	try {
		bytes = readBounded(path, MAX_BLOB_BYTES);
	} catch (error) {
		if (errnoCode(error) === "ENOENT") {
			return undefined;
		}
		throw new KeychainError("FILE_ACL_FAILED", { cause: error });
	}
	return parseSealedBlob(Buffer.from(bytes).toString("utf8"));
}

/**
 * A `SealingKeyProvider` whose 32-byte key is stored sealed at `keyPath`.
 * The first call creates the key; a later corrupt, tampered or foreign file
 * fails closed instead of being regenerated. Each call returns a fresh copy
 * the caller may zero.
 */
export function createKeychainSealingKeyProvider(
	sealer: KeychainSealer,
	keyPath: string,
	context: SealContext,
): SealingKeyProvider {
	if (!isAbsolute(keyPath)) {
		throw new KeychainError("FILE_ACL_FAILED", {
			detail: "keyPath must be absolute",
		});
	}
	const open = async (blob: SealedBlob): Promise<Uint8Array> => {
		const key = await sealer.unseal(blob, context);
		if (key.length !== MASTER_KEY_BYTES) {
			key.fill(0);
			throw new KeychainError("INVALID_KEY_LENGTH");
		}
		return key;
	};
	return {
		async getSealingKey() {
			const existing = readSealedKeyFile(keyPath);
			if (existing !== undefined) {
				return open(existing);
			}
			const fresh = randomKey();
			const blob = await sealer.seal(fresh, context);
			const temp = join(
				dirname(keyPath),
				`.${basename(keyPath)}.${Date.now()}.tmp`,
			);
			try {
				mkdirSync(dirname(keyPath), { recursive: true, mode: DIR_MODE });
				writeFileExclusive(
					temp,
					new TextEncoder().encode(JSON.stringify(blob)),
					FILE_MODE,
				);
				try {
					linkSync(temp, keyPath);
				} catch (error) {
					if (errnoCode(error) !== "EEXIST") {
						throw error;
					}
					fresh.fill(0);
					const winner = readSealedKeyFile(keyPath);
					if (winner === undefined) {
						throw new KeychainError("FILE_ACL_FAILED", {
							detail: "key file vanished during creation",
						});
					}
					return open(winner);
				}
			} catch (error) {
				fresh.fill(0);
				throw error instanceof KeychainError
					? error
					: new KeychainError("FILE_ACL_FAILED", { cause: error });
			} finally {
				removeIfPresent(temp);
			}
			return fresh;
		},
	};
}

/** Re-exported so callers can persist a blob without importing node:fs helpers twice. */
export function serializeSealedBlob(blob: SealedBlob): string {
	return JSON.stringify(blob);
}
