/**
 * Host key trust store (SYSTEM_ARCHITECTURE §3.4, §4.2).
 *
 * The operator-pinned public key registry lives at
 * `AEGIS_HOME/trust/public-keys.json`, next to the locally generated private
 * material (`operator.pkcs8`, `receipt.pkcs8`, `approval.pkcs8`,
 * `log-hmac.key`, `cache-hmac.key`). The registry is a JSON array of records
 * with exactly `{keyId, role, spkiBase64url, status, approvedAtUtc}`.
 *
 * Trust rules:
 * - Keys come from explicit `init` or explicit `pinKey`. Nothing is read from
 *   `.kiro/settings/mcp-lock.json`, `.env`, receipts or fixtures, and a
 *   missing, partial or corrupt registry never becomes empty trust.
 * - `keyId` must equal `sha256(SPKI bytes)`. Any unknown field, role, status,
 *   timestamp, encoding, fingerprint or duplicate `keyId` rejects the whole
 *   registry.
 * - Every key-bearing operation first proves owner-only access to
 *   `AEGIS_HOME` and `AEGIS_HOME/trust` (POSIX 0700/0600, Windows owner-only
 *   DACL through icacls). If that cannot be established the operation is
 *   refused.
 * - `AEGIS_HOME` must be an absolute path without traversal, outside any git
 *   working tree and outside the repository that contains this module.
 *
 * Persistence: the registry is replaced by write-temp, fsync, rename, then
 * directory fsync where the platform supports it. POSIX `rename` replaces the
 * target atomically. On Windows Node maps `rename` to MoveFileEx with
 * MOVEFILE_REPLACE_EXISTING, which replaces the target but can fail with
 * EPERM/EBUSY/EACCES while another process holds the file open, so those are
 * retried briefly before the failure is reported. Windows has no directory
 * fsync, so that step is skipped there. A failed write or rename leaves the
 * previous registry byte-identical.
 *
 * Mutations are serialized per store instance. Cross-process exclusion is the
 * host single-writer lease (§4.3), not this module.
 *
 * Errors are `KeysError` with a stable code and never carry key material.
 */
import { execFileSync } from "node:child_process";
import {
	chmodSync,
	closeSync,
	constants,
	fsyncSync,
	lstatSync,
	mkdirSync,
	openSync,
	readdirSync,
	readSync,
	realpathSync,
	renameSync,
	type Stats,
	unlinkSync,
	writeSync,
} from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { CanonicalError, parseBounded } from "../../core/src/canonical.js";
import type { Clock } from "../../core/src/contracts.js";
import {
	base64urlDecode,
	base64urlEncode,
	CryptoError,
	computeKeyId,
	constantTimeEqual,
	exportPrivateKeyPkcs8,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	importPublicKeySpki,
	isEd25519Supported,
} from "../../core/src/crypto.js";

/* ------------------------------------------------------------------ */
/* Public types and errors                                             */
/* ------------------------------------------------------------------ */

export type KeyRole = "publisher" | "operator" | "receipt" | "approval";
export type KeyStatus = "TRUSTED" | "REVOKED";

/** Public Key Registry record, exactly as specified in §4.2. */
export interface PublicKeyRecord {
	keyId: string;
	role: KeyRole;
	spkiBase64url: string;
	status: KeyStatus;
	approvedAtUtc: string;
}

/** A key that passed every trust check for the requested `(keyId, role)`. */
export interface TrustedKey {
	keyId: string;
	role: KeyRole;
	approvedAtUtc: string;
	spki: Uint8Array;
	publicKey: CryptoKey;
}

export interface InitResult {
	records: readonly PublicKeyRecord[];
}

const ERROR_MESSAGES = {
	INVALID_HOME: "AEGIS_HOME is not a valid absolute location",
	HOME_IN_REPOSITORY: "AEGIS_HOME must be outside the repository",
	NOT_INITIALIZED: "AEGIS_HOME trust directory has not been initialized",
	ALREADY_INITIALIZED: "key material already exists; refusing to overwrite",
	PERMISSION_UNVERIFIED: "owner-only access could not be established",
	REGISTRY_MISSING: "public key registry file is missing",
	REGISTRY_CORRUPT: "public key registry is corrupt or partial",
	RECORD_INVALID: "public key registry record is invalid",
	FINGERPRINT_MISMATCH: "keyId is not sha256 of the SPKI bytes",
	DUPLICATE_KEY_ID: "public key registry contains a duplicate keyId",
	UNKNOWN_KEY: "keyId is not in the public key registry",
	KEY_REVOKED: "key is revoked",
	ROLE_MISMATCH: "key is not registered for the requested role",
	KEY_ALREADY_REGISTERED: "keyId is already registered",
	BUSY: "another key trust store mutation is in progress",
	WRITE_FAILED: "registry write failed; previous registry preserved",
	RENAME_FAILED: "registry replacement failed; previous registry preserved",
	DURABILITY_UNCONFIRMED: "directory sync failed after registry replacement",
	UNSUPPORTED_CRYPTO: "WebCrypto or Ed25519 is unavailable",
	IO_FAILED: "filesystem operation failed",
} as const;

export type KeysErrorCode = keyof typeof ERROR_MESSAGES;

export class KeysError extends Error {
	readonly code: KeysErrorCode;

	constructor(
		code: KeysErrorCode,
		options?: { cause?: unknown; detail?: string },
	) {
		const detail = options?.detail === undefined ? "" : ` (${options.detail})`;
		super(
			`${code}: ${ERROR_MESSAGES[code]}${detail}`,
			options?.cause === undefined ? undefined : { cause: options.cause },
		);
		this.name = "KeysError";
		this.code = code;
	}
}

/* ------------------------------------------------------------------ */
/* Injectable providers                                                */
/* ------------------------------------------------------------------ */

export type PathKind = "directory" | "file";

/** Establishes and verifies owner-only access. Must throw when unsure. */
export interface PermissionProvider {
	enforceOwnerOnly(path: string, kind: PathKind): void;
	verifyOwnerOnly(path: string, kind: PathKind): void;
}

/** Minimal synchronous filesystem surface used by the trust store. */
export interface FsProvider {
	/** Creates the directory and missing parents; idempotent. */
	mkdir(path: string, mode: number): void;
	/** True when something (including a dangling link) exists at `path`. */
	exists(path: string): boolean;
	realpath(path: string): string;
	list(path: string): string[];
	/** Reads at most `maxBytes + 1` bytes so callers can detect oversize. */
	readFile(path: string, maxBytes: number): Uint8Array;
	/** Exclusive create, write all bytes, fsync, close. Never overwrites. */
	writeNew(path: string, bytes: Uint8Array, mode: number): void;
	/** Replaces `to` with `from`. */
	rename(from: string, to: string): void;
	/** Removes a file; a missing file is not an error. */
	remove(path: string): void;
	/** Flushes directory metadata where the platform supports it. */
	syncDir(path: string): void;
}

export interface KeyTrustStoreOptions {
	aegisHome?: string;
	fs?: FsProvider;
	permissions?: PermissionProvider;
	clock?: Clock;
	/** Repository roots AEGIS_HOME must not overlap. Defaults to the module and cwd git roots. */
	repoRoots?: readonly string[];
	subtle?: SubtleCrypto;
}

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

const TRUST_DIR = "trust";
const REGISTRY_FILE = "public-keys.json";
const MAX_REGISTRY_BYTES = 1024 * 1024;
const DIR_MODE = 0o700;
const FILE_MODE = 0o600;
const HMAC_KEY_BYTES = 32;
const SPKI_BYTES = 44;

const ROLES: readonly KeyRole[] = [
	"publisher",
	"operator",
	"receipt",
	"approval",
];
const STATUSES: readonly KeyStatus[] = ["TRUSTED", "REVOKED"];
const RECORD_FIELDS = [
	"keyId",
	"role",
	"spkiBase64url",
	"status",
	"approvedAtUtc",
] as const;
const SIGNING_ROLES = ["operator", "receipt", "approval"] as const;
const PRIVATE_KEY_FILES: Readonly<
	Record<(typeof SIGNING_ROLES)[number], string>
> = {
	operator: "operator.pkcs8",
	receipt: "receipt.pkcs8",
	approval: "approval.pkcs8",
};
const HMAC_KEY_FILES = ["log-hmac.key", "cache-hmac.key"] as const;
/** Entries an AEGIS_HOME may already contain before `init` takes ownership of its ACL. */
const KNOWN_HOME_ENTRIES: readonly string[] = [
	TRUST_DIR,
	"state.sqlite",
	"state.sqlite-wal",
	"state.sqlite-shm",
	"security_events.jsonl",
	"quarantine",
	"exports",
	"archives",
	"backups",
];

const KEY_ID_PATTERN = /^[0-9a-f]{64}$/;
const UTC_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

/* ------------------------------------------------------------------ */
/* Node filesystem provider                                            */
/* ------------------------------------------------------------------ */

function errorCode(error: unknown): string | undefined {
	if (typeof error === "object" && error !== null && "code" in error) {
		const code = (error as { code: unknown }).code;
		return typeof code === "string" ? code : undefined;
	}
	return undefined;
}

function pause(ms: number): void {
	Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms);
}

const NO_FOLLOW = constants.O_NOFOLLOW ?? 0;
const RENAME_RETRYABLE = ["EPERM", "EBUSY", "EACCES"];
const RENAME_ATTEMPTS = 6;

/** Real-disk provider used by default. */
export function createNodeFsProvider(): FsProvider {
	return {
		mkdir(path, mode) {
			mkdirSync(path, { recursive: true, mode });
		},
		exists(path) {
			try {
				lstatSync(path);
				return true;
			} catch (error) {
				if (errorCode(error) === "ENOENT") {
					return false;
				}
				throw error;
			}
		},
		realpath(path) {
			return realpathSync(path);
		},
		list(path) {
			return readdirSync(path);
		},
		readFile(path, maxBytes) {
			const fd = openSync(path, constants.O_RDONLY | NO_FOLLOW);
			try {
				const buffer = new Uint8Array(maxBytes + 1);
				let total = 0;
				while (total < buffer.length) {
					const read = readSync(fd, buffer, total, buffer.length - total, null);
					if (read === 0) {
						break;
					}
					total += read;
				}
				return buffer.slice(0, total);
			} finally {
				closeSync(fd);
			}
		},
		writeNew(path, bytes, mode) {
			const flags =
				constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | NO_FOLLOW;
			const fd = openSync(path, flags, mode);
			try {
				let offset = 0;
				while (offset < bytes.length) {
					offset += writeSync(fd, bytes, offset, bytes.length - offset);
				}
				fsyncSync(fd);
			} finally {
				closeSync(fd);
			}
		},
		rename(from, to) {
			for (let attempt = 1; ; attempt += 1) {
				try {
					renameSync(from, to);
					return;
				} catch (error) {
					const code = errorCode(error);
					const retry =
						process.platform === "win32" &&
						code !== undefined &&
						RENAME_RETRYABLE.includes(code) &&
						attempt < RENAME_ATTEMPTS;
					if (!retry) {
						throw error;
					}
					pause(25 * attempt);
				}
			}
		},
		remove(path) {
			try {
				unlinkSync(path);
			} catch (error) {
				if (errorCode(error) !== "ENOENT") {
					throw error;
				}
			}
		},
		syncDir(path) {
			if (process.platform === "win32") {
				return;
			}
			const fd = openSync(path, constants.O_RDONLY);
			try {
				fsyncSync(fd);
			} catch (error) {
				const code = errorCode(error);
				if (code !== "EINVAL" && code !== "ENOTSUP") {
					throw error;
				}
			} finally {
				closeSync(fd);
			}
		},
	};
}

/* ------------------------------------------------------------------ */
/* Owner-only permission providers                                     */
/* ------------------------------------------------------------------ */

function assertKind(path: string, kind: PathKind): Stats {
	const stat = lstatSync(path);
	if (stat.isSymbolicLink()) {
		throw new KeysError("PERMISSION_UNVERIFIED", { detail: "link refused" });
	}
	const matches = kind === "directory" ? stat.isDirectory() : stat.isFile();
	if (!matches) {
		throw new KeysError("PERMISSION_UNVERIFIED", {
			detail: `expected a ${kind}`,
		});
	}
	return stat;
}

function createPosixPermissionProvider(): PermissionProvider {
	const verifyOwnerOnly = (path: string, kind: PathKind): void => {
		const stat = assertKind(path, kind);
		if ((stat.mode & 0o077) !== 0) {
			throw new KeysError("PERMISSION_UNVERIFIED", {
				detail: "group or other access present",
			});
		}
		const uid = typeof process.getuid === "function" ? process.getuid() : null;
		if (uid === null || stat.uid !== uid) {
			throw new KeysError("PERMISSION_UNVERIFIED", {
				detail: "not owned by the current user",
			});
		}
	};
	return {
		enforceOwnerOnly(path, kind) {
			assertKind(path, kind);
			chmodSync(path, kind === "directory" ? DIR_MODE : FILE_MODE);
			verifyOwnerOnly(path, kind);
		},
		verifyOwnerOnly,
	};
}

export interface AclScan {
	/** Principals other than the owner that hold an ACE, in listing order. */
	foreign: string[];
	/** Number of ACEs that belong to the owner. */
	ownerEntries: number;
}

/**
 * Parses `icacls <path>` output. Every ACE principal other than `owner`
 * (compared case-insensitively) is foreign, including SYSTEM and
 * Administrators. Lines that are not ACEs are ignored; output with no owner
 * ACE reports `ownerEntries: 0` so it can never count as verified.
 */
export function findForeignAclPrincipals(
	output: string,
	target: string,
	owner: string,
): AclScan {
	const foreign: string[] = [];
	let ownerEntries = 0;
	const ownerKey = owner.toLowerCase();
	const targetKey = target.toLowerCase();
	for (const rawLine of output.split(/\r?\n/)) {
		let line = rawLine.trimEnd();
		if (line.toLowerCase().startsWith(targetKey)) {
			line = line.slice(target.length);
		}
		const match = /^\s*(.+?):\(/.exec(line);
		const principal = match?.[1]?.trim();
		if (principal === undefined || principal.length === 0) {
			continue;
		}
		if (principal.toLowerCase() === ownerKey) {
			ownerEntries += 1;
		} else {
			foreign.push(principal);
		}
	}
	return { foreign, ownerEntries };
}

const WINDOWS_SYSTEM32 = "C:\\Windows\\System32";
const ICACLS = `${WINDOWS_SYSTEM32}\\icacls.exe`;
const WHOAMI = `${WINDOWS_SYSTEM32}\\whoami.exe`;

function runWindowsTool(executable: string, args: readonly string[]): string {
	return execFileSync(executable, [...args], {
		encoding: "latin1",
		windowsHide: true,
		timeout: 60_000,
		maxBuffer: 1024 * 1024,
		stdio: ["ignore", "pipe", "pipe"],
	});
}

function createWindowsPermissionProvider(): PermissionProvider {
	let identity: { name: string; sid: string } | undefined;
	const currentIdentity = (): { name: string; sid: string } => {
		if (identity === undefined) {
			const output = runWindowsTool(WHOAMI, ["/user", "/fo", "csv", "/nh"]);
			const match = /^"([^"]+)","(S-1-[0-9-]+)"\s*$/.exec(output.trim());
			if (match?.[1] === undefined || match[2] === undefined) {
				throw new KeysError("PERMISSION_UNVERIFIED", {
					detail: "current user identity could not be resolved",
				});
			}
			identity = { name: match[1], sid: match[2] };
		}
		return identity;
	};
	const scanAcl = (nativePath: string, ownerName: string): AclScan =>
		findForeignAclPrincipals(
			runWindowsTool(ICACLS, [nativePath]),
			nativePath,
			ownerName,
		);
	const verifyOwnerOnly = (path: string, kind: PathKind): void => {
		assertKind(path, kind);
		const nativePath = realpathSync.native(path);
		const owner = currentIdentity();
		const scan = scanAcl(nativePath, owner.name);
		if (scan.ownerEntries === 0) {
			throw new KeysError("PERMISSION_UNVERIFIED", {
				detail: "no owner entry in the access control list",
			});
		}
		if (scan.foreign.length > 0) {
			throw new KeysError("PERMISSION_UNVERIFIED", {
				detail: `access control list grants other principals access: ${scan.foreign.join(", ")}`,
			});
		}
	};
	return {
		enforceOwnerOnly(path, kind) {
			assertKind(path, kind);
			const nativePath = realpathSync.native(path);
			const owner = currentIdentity();
			if (kind === "file") {
				const existing = scanAcl(nativePath, owner.name);
				if (existing.ownerEntries > 0 && existing.foreign.length === 0) {
					return;
				}
			}
			const grant =
				kind === "directory" ? `*${owner.sid}:(OI)(CI)F` : `*${owner.sid}:F`;
			runWindowsTool(ICACLS, [nativePath, "/inheritance:r", "/grant:r", grant]);
			// Strip explicit foreign ACEs (e.g. CREATOR OWNER or Administrators when elevated).
			const after = scanAcl(nativePath, owner.name);
			if (after.foreign.length > 0) {
				const removeArgs = [...new Set(after.foreign)].flatMap((principal) => [
					"/remove",
					/^S-1-[0-9-]+$/i.test(principal) ? `*${principal}` : principal,
				]);
				runWindowsTool(ICACLS, [nativePath, ...removeArgs]);
			}
			verifyOwnerOnly(nativePath, kind);
		},
		verifyOwnerOnly,
	};
}

/**
 * Default provider for the running OS. Platforms other than POSIX and Windows
 * get a provider that refuses, so key-bearing operations fail closed there.
 */
export function createOsPermissionProvider(
	platform: NodeJS.Platform = process.platform,
): PermissionProvider {
	if (platform === "win32") {
		return createWindowsPermissionProvider();
	}
	if (
		platform === "linux" ||
		platform === "darwin" ||
		platform === "freebsd" ||
		platform === "openbsd"
	) {
		return createPosixPermissionProvider();
	}
	const refuse = (): never => {
		throw new KeysError("PERMISSION_UNVERIFIED", {
			detail: `unsupported platform ${platform}`,
		});
	};
	return { enforceOwnerOnly: refuse, verifyOwnerOnly: refuse };
}

/* ------------------------------------------------------------------ */
/* AEGIS_HOME location                                                 */
/* ------------------------------------------------------------------ */

/** `AEGIS_HOME` when set and non-empty, otherwise `~/.aegis-mcp`. */
export function defaultAegisHome(
	env: Readonly<Record<string, string | undefined>> = process.env,
): string {
	const configured = env.AEGIS_HOME;
	if (configured !== undefined && configured.length > 0) {
		return configured;
	}
	return join(homedir(), ".aegis-mcp");
}

function pathKey(path: string): string {
	return process.platform === "linux" ? path : path.toLowerCase();
}

function isInside(child: string, parent: string): boolean {
	const c = pathKey(child);
	const p = pathKey(parent);
	return c === p || c.startsWith(p.endsWith(sep) ? p : p + sep);
}

/** Resolves symlinks in the deepest existing ancestor and re-appends the rest. */
function canonicalize(path: string, fs: FsProvider): string {
	let current = path;
	const tail: string[] = [];
	for (;;) {
		if (fs.exists(current)) {
			return join(fs.realpath(current), ...tail.reverse());
		}
		const parent = dirname(current);
		if (parent === current) {
			return path;
		}
		tail.push(basename(current));
		current = parent;
	}
}

function findGitRoot(start: string, fs: FsProvider): string | null {
	let current = resolve(start);
	for (;;) {
		if (fs.exists(join(current, ".git"))) {
			return current;
		}
		const parent = dirname(current);
		if (parent === current) {
			return null;
		}
		current = parent;
	}
}

function defaultRepoRoots(fs: FsProvider): string[] {
	const moduleDir = dirname(fileURLToPath(import.meta.url));
	const roots = [
		findGitRoot(moduleDir, fs) ?? resolve(moduleDir, "..", "..", ".."),
		findGitRoot(process.cwd(), fs),
	];
	return roots.filter((root): root is string => root !== null);
}

function resolveHome(
	raw: unknown,
	fs: FsProvider,
	repoRoots: readonly string[] | undefined,
): string {
	if (typeof raw !== "string" || raw.length === 0 || raw.includes("\0")) {
		throw new KeysError("INVALID_HOME");
	}
	if (raw.split(/[\\/]/).includes("..")) {
		throw new KeysError("INVALID_HOME", { detail: "path traversal" });
	}
	if (
		!isAbsolute(raw) ||
		(process.platform === "win32" && raw.startsWith("\\\\"))
	) {
		throw new KeysError("INVALID_HOME", {
			detail: "absolute local path required",
		});
	}
	let home: string;
	let roots: string[];
	try {
		home = canonicalize(resolve(raw), fs);
		roots = (repoRoots ?? defaultRepoRoots(fs)).map((root) =>
			canonicalize(resolve(root), fs),
		);
		for (const root of roots) {
			if (isInside(home, root) || isInside(root, home)) {
				throw new KeysError("HOME_IN_REPOSITORY");
			}
		}
		for (let dir = home; ; dir = dirname(dir)) {
			if (fs.exists(join(dir, ".git"))) {
				throw new KeysError("HOME_IN_REPOSITORY", {
					detail: "git working tree",
				});
			}
			if (dirname(dir) === dir) {
				break;
			}
		}
	} catch (error) {
		if (error instanceof KeysError) {
			throw error;
		}
		throw new KeysError("INVALID_HOME", { cause: error });
	}
	return home;
}

/* ------------------------------------------------------------------ */
/* Record and registry validation                                      */
/* ------------------------------------------------------------------ */

function isCanonicalUtc(value: string): boolean {
	if (!UTC_PATTERN.test(value)) {
		return false;
	}
	const time = Date.parse(value);
	return !Number.isNaN(time) && new Date(time).toISOString() === value;
}

function recordInvalid(detail: string, cause?: unknown): KeysError {
	return new KeysError("RECORD_INVALID", {
		detail,
		...(cause === undefined ? {} : { cause }),
	});
}

function cryptoFailure(error: unknown, detail: string): KeysError {
	if (error instanceof CryptoError && error.code === "UNSUPPORTED_CRYPTO") {
		return new KeysError("UNSUPPORTED_CRYPTO", { cause: error });
	}
	return recordInvalid(detail, error);
}

async function decodeAndImportSpki(
	spkiBase64url: string,
	subtle: SubtleCrypto | undefined,
): Promise<{ spki: Uint8Array; publicKey: CryptoKey }> {
	try {
		const spki = base64urlDecode(spkiBase64url);
		if (spki.length !== SPKI_BYTES) {
			throw recordInvalid("spkiBase64url");
		}
		const publicKey = await importPublicKeySpki(spki, subtle);
		return { spki, publicKey };
	} catch (error) {
		if (error instanceof KeysError) {
			throw error;
		}
		throw cryptoFailure(error, "spkiBase64url");
	}
}

/**
 * Validates one registry record against §4.2: closed object, role, status,
 * canonical UTC timestamp, strict unpadded base64url Ed25519 SPKI and
 * `keyId === sha256(SPKI bytes)`. Returns a fresh record.
 */
export async function validatePublicKeyRecord(
	value: unknown,
	subtle?: SubtleCrypto,
): Promise<PublicKeyRecord> {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw recordInvalid("record must be an object");
	}
	const keys = Object.keys(value);
	if (
		keys.length !== RECORD_FIELDS.length ||
		!RECORD_FIELDS.every((field) => keys.includes(field))
	) {
		throw recordInvalid("fields must be exactly the registry record fields");
	}
	const { keyId, role, spkiBase64url, status, approvedAtUtc } = value as Record<
		(typeof RECORD_FIELDS)[number],
		unknown
	>;
	if (typeof keyId !== "string" || !KEY_ID_PATTERN.test(keyId)) {
		throw recordInvalid("keyId");
	}
	if (typeof role !== "string" || !ROLES.includes(role as KeyRole)) {
		throw recordInvalid("role");
	}
	if (typeof status !== "string" || !STATUSES.includes(status as KeyStatus)) {
		throw recordInvalid("status");
	}
	if (typeof approvedAtUtc !== "string" || !isCanonicalUtc(approvedAtUtc)) {
		throw recordInvalid("approvedAtUtc");
	}
	if (typeof spkiBase64url !== "string") {
		throw recordInvalid("spkiBase64url");
	}
	const { spki } = await decodeAndImportSpki(spkiBase64url, subtle);
	let derived: string;
	try {
		derived = await computeKeyId(spki);
	} catch (error) {
		throw cryptoFailure(error, "spkiBase64url");
	}
	if (!constantTimeEqual(keyId, derived)) {
		throw new KeysError("FINGERPRINT_MISMATCH");
	}
	return {
		keyId,
		role: role as KeyRole,
		spkiBase64url,
		status: status as KeyStatus,
		approvedAtUtc,
	};
}

/**
 * Parses and validates the whole registry document. Any defect rejects the
 * document; records are never dropped, repaired or defaulted.
 */
export async function parseRegistry(
	bytes: Uint8Array,
	subtle?: SubtleCrypto,
): Promise<PublicKeyRecord[]> {
	let parsed: unknown;
	try {
		const text = new TextDecoder("utf-8", {
			fatal: true,
			ignoreBOM: true,
		}).decode(bytes);
		if (text.charCodeAt(0) === 0xfeff) {
			throw new KeysError("REGISTRY_CORRUPT", { detail: "byte order mark" });
		}
		parsed = parseBounded(text, MAX_REGISTRY_BYTES);
	} catch (error) {
		if (error instanceof KeysError) {
			throw error;
		}
		if (error instanceof CanonicalError || error instanceof TypeError) {
			throw new KeysError("REGISTRY_CORRUPT", { cause: error });
		}
		throw error;
	}
	if (!Array.isArray(parsed)) {
		throw new KeysError("REGISTRY_CORRUPT", { detail: "array expected" });
	}
	const records: PublicKeyRecord[] = [];
	const seen = new Set<string>();
	for (const entry of parsed) {
		const record = await validatePublicKeyRecord(entry, subtle);
		if (seen.has(record.keyId)) {
			throw new KeysError("DUPLICATE_KEY_ID");
		}
		seen.add(record.keyId);
		records.push(record);
	}
	return records;
}

/* ------------------------------------------------------------------ */
/* Key trust store                                                     */
/* ------------------------------------------------------------------ */

const systemClock: Clock = {
	nowUtc: () => new Date().toISOString(),
	monotonicMs: () => performance.now(),
};

function randomHex(bytes: number): string {
	return Array.from(
		globalThis.crypto.getRandomValues(new Uint8Array(bytes)),
		(b) => b.toString(16).padStart(2, "0"),
	).join("");
}

export class KeyTrustStore {
	readonly #home: string;
	readonly #trust: string;
	readonly #registry: string;
	readonly #fs: FsProvider;
	readonly #permissions: PermissionProvider;
	readonly #clock: Clock;
	readonly #subtle: SubtleCrypto | undefined;
	#busy = false;

	private constructor(
		home: string,
		fs: FsProvider,
		permissions: PermissionProvider,
		clock: Clock,
		subtle: SubtleCrypto | undefined,
	) {
		this.#home = home;
		this.#trust = join(home, TRUST_DIR);
		this.#registry = join(this.#trust, REGISTRY_FILE);
		this.#fs = fs;
		this.#permissions = permissions;
		this.#clock = clock;
		this.#subtle = subtle;
	}

	/**
	 * Validates the AEGIS_HOME location without touching the disk beyond
	 * reads. Throws `INVALID_HOME` or `HOME_IN_REPOSITORY`.
	 */
	static open(options: KeyTrustStoreOptions = {}): KeyTrustStore {
		const fs = options.fs ?? createNodeFsProvider();
		const home = resolveHome(
			"aegisHome" in options ? options.aegisHome : defaultAegisHome(),
			fs,
			options.repoRoots,
		);
		return new KeyTrustStore(
			home,
			fs,
			options.permissions ?? createOsPermissionProvider(),
			options.clock ?? systemClock,
			options.subtle,
		);
	}

	/** Canonical AEGIS_HOME this store operates on. */
	get home(): string {
		return this.#home;
	}

	/**
	 * Explicit local initialization: separate Ed25519 keys for the operator,
	 * receipt and approval roles, separate 32-byte log and cache HMAC keys,
	 * and a registry that pins the three public keys as TRUSTED. Refuses to
	 * touch existing key material.
	 */
	init(): Promise<InitResult> {
		return this.#exclusive(async () => {
			if (!(await isEd25519Supported(this.#subtle))) {
				throw new KeysError("UNSUPPORTED_CRYPTO");
			}
			this.#prepareDirectories();
			const targets = [
				...SIGNING_ROLES.map((role) => PRIVATE_KEY_FILES[role]),
				...HMAC_KEY_FILES,
				REGISTRY_FILE,
			].map((name) => join(this.#trust, name));
			if (targets.some((path) => this.#io(() => this.#fs.exists(path)))) {
				throw new KeysError("ALREADY_INITIALIZED");
			}

			const written: string[] = [];
			const secrets: Uint8Array[] = [];
			try {
				const records: PublicKeyRecord[] = [];
				const approvedAtUtc = this.#clock.nowUtc();
				for (const role of SIGNING_ROLES) {
					const pair = await generateEd25519KeyPair(this.#subtle);
					const pkcs8 = await exportPrivateKeyPkcs8(
						pair.privateKey,
						this.#subtle,
					);
					secrets.push(pkcs8);
					const spki = await exportPublicKeySpki(pair.publicKey, this.#subtle);
					records.push(
						await validatePublicKeyRecord(
							{
								keyId: await computeKeyId(spki),
								role,
								spkiBase64url: base64urlEncode(spki),
								status: "TRUSTED",
								approvedAtUtc,
							},
							this.#subtle,
						),
					);
					this.#writeSecret(
						join(this.#trust, PRIVATE_KEY_FILES[role]),
						pkcs8,
						written,
					);
				}
				for (const name of HMAC_KEY_FILES) {
					const key = globalThis.crypto.getRandomValues(
						new Uint8Array(HMAC_KEY_BYTES),
					);
					secrets.push(key);
					this.#writeSecret(join(this.#trust, name), key, written);
				}
				this.#writeRegistry(records);
				return { records };
			} catch (error) {
				this.#discardPartialInit(written, error);
				throw error;
			} finally {
				for (const secret of secrets) {
					secret.fill(0);
				}
			}
		});
	}

	/** Loads and fully validates the registry. Refuses without owner-only access. */
	async load(): Promise<readonly PublicKeyRecord[]> {
		this.#prepare();
		return this.#readRegistry();
	}

	/**
	 * Resolves `(keyId, role)` to a trusted key. Unknown, revoked and
	 * wrong-role keys are rejected, as is any registry defect.
	 */
	async resolve(keyId: string, role: KeyRole): Promise<TrustedKey> {
		const records = await this.load();
		if (typeof keyId !== "string" || !KEY_ID_PATTERN.test(keyId)) {
			throw new KeysError("UNKNOWN_KEY");
		}
		if (typeof role !== "string" || !ROLES.includes(role)) {
			throw new KeysError("ROLE_MISMATCH");
		}
		const record = records.find((entry) =>
			constantTimeEqual(entry.keyId, keyId),
		);
		if (record === undefined) {
			throw new KeysError("UNKNOWN_KEY");
		}
		if (record.status !== "TRUSTED") {
			throw new KeysError("KEY_REVOKED");
		}
		if (record.role !== role) {
			throw new KeysError("ROLE_MISMATCH");
		}
		const { spki, publicKey } = await decodeAndImportSpki(
			record.spkiBase64url,
			this.#subtle,
		);
		return {
			keyId: record.keyId,
			role: record.role,
			approvedAtUtc: record.approvedAtUtc,
			spki,
			publicKey,
		};
	}

	/**
	 * Explicit operator pin of an external public key (for example a
	 * publisher key). The keyId is derived from the SPKI, never supplied.
	 */
	pinKey(input: {
		role: KeyRole;
		spkiBase64url: string;
	}): Promise<PublicKeyRecord> {
		return this.#exclusive(async () => {
			this.#prepare();
			const records = await this.#readRegistry();
			const { spki } = await decodeAndImportSpki(
				input.spkiBase64url,
				this.#subtle,
			);
			let keyId: string;
			try {
				keyId = await computeKeyId(spki);
			} catch (error) {
				throw cryptoFailure(error, "spkiBase64url");
			}
			const record = await validatePublicKeyRecord(
				{
					keyId,
					role: input.role,
					spkiBase64url: input.spkiBase64url,
					status: "TRUSTED",
					approvedAtUtc: this.#clock.nowUtc(),
				},
				this.#subtle,
			);
			if (records.some((entry) => entry.keyId === record.keyId)) {
				throw new KeysError("KEY_ALREADY_REGISTERED");
			}
			this.#writeRegistry([...records, record]);
			return record;
		});
	}

	/**
	 * Moves a key from TRUSTED to REVOKED and keeps its record. Revoking an
	 * already revoked key changes nothing.
	 */
	revokeKey(keyId: string): Promise<PublicKeyRecord> {
		return this.#exclusive(async () => {
			this.#prepare();
			const records = await this.#readRegistry();
			const index = records.findIndex(
				(entry) =>
					typeof keyId === "string" && constantTimeEqual(entry.keyId, keyId),
			);
			const current = records[index];
			if (current === undefined) {
				throw new KeysError("UNKNOWN_KEY");
			}
			if (current.status === "REVOKED") {
				return current;
			}
			const revoked: PublicKeyRecord = { ...current, status: "REVOKED" };
			this.#writeRegistry(
				records.map((entry, i) => (i === index ? revoked : entry)),
			);
			return revoked;
		});
	}

	/* -------------------------------------------------------------- */
	/* Internals                                                       */
	/* -------------------------------------------------------------- */

	async #exclusive<T>(operation: () => Promise<T>): Promise<T> {
		if (this.#busy) {
			throw new KeysError("BUSY");
		}
		this.#busy = true;
		try {
			return await operation();
		} finally {
			this.#busy = false;
		}
	}

	#io<T>(operation: () => T): T {
		try {
			return operation();
		} catch (error) {
			if (error instanceof KeysError) {
				throw error;
			}
			throw new KeysError("IO_FAILED", { cause: error });
		}
	}

	#verifyPermissions(path: string, kind: PathKind): void {
		try {
			this.#permissions.verifyOwnerOnly(path, kind);
		} catch (error) {
			throw error instanceof KeysError
				? error
				: new KeysError("PERMISSION_UNVERIFIED", { cause: error });
		}
	}

	#enforcePermissions(path: string, kind: PathKind): void {
		try {
			this.#permissions.enforceOwnerOnly(path, kind);
		} catch (error) {
			throw error instanceof KeysError
				? error
				: new KeysError("PERMISSION_UNVERIFIED", { cause: error });
		}
	}

	/** Gate for every key-bearing read or write. */
	#prepare(): void {
		this.#io(() => {
			if (!this.#fs.exists(this.#home) || !this.#fs.exists(this.#trust)) {
				throw new KeysError("NOT_INITIALIZED");
			}
			let homeReal: string;
			let trustReal: string;
			try {
				homeReal = this.#fs.realpath(this.#home);
				trustReal = this.#fs.realpath(this.#trust);
			} catch (error) {
				throw new KeysError("INVALID_HOME", { cause: error });
			}
			if (
				pathKey(homeReal) !== pathKey(this.#home) ||
				pathKey(trustReal) !== pathKey(join(homeReal, TRUST_DIR))
			) {
				throw new KeysError("INVALID_HOME", {
					detail: "location resolves outside AEGIS_HOME",
				});
			}
		});
		this.#verifyPermissions(this.#home, "directory");
		this.#verifyPermissions(this.#trust, "directory");
	}

	async #readRegistry(): Promise<PublicKeyRecord[]> {
		const exists = this.#io(() => this.#fs.exists(this.#registry));
		if (!exists) {
			throw new KeysError("REGISTRY_MISSING");
		}
		this.#verifyPermissions(this.#registry, "file");
		let bytes: Uint8Array;
		try {
			bytes = this.#fs.readFile(this.#registry, MAX_REGISTRY_BYTES);
		} catch (error) {
			throw errorCode(error) === "ENOENT"
				? new KeysError("REGISTRY_MISSING", { cause: error })
				: new KeysError("IO_FAILED", { cause: error });
		}
		if (bytes.length > MAX_REGISTRY_BYTES) {
			throw new KeysError("REGISTRY_CORRUPT", {
				detail: "size bound exceeded",
			});
		}
		return parseRegistry(bytes, this.#subtle);
	}

	/** Creates AEGIS_HOME and trust with owner-only access, or refuses. */
	#prepareDirectories(): void {
		this.#io(() => {
			if (this.#fs.exists(this.#home)) {
				const foreign = this.#fs
					.list(this.#home)
					.filter((name) => !KNOWN_HOME_ENTRIES.includes(name));
				if (foreign.length > 0) {
					throw new KeysError("INVALID_HOME", {
						detail: "existing directory contains unrelated entries",
					});
				}
			} else {
				this.#fs.mkdir(this.#home, DIR_MODE);
			}
		});
		this.#enforcePermissions(this.#home, "directory");
		this.#io(() => {
			if (!this.#fs.exists(this.#trust)) {
				this.#fs.mkdir(this.#trust, DIR_MODE);
			}
		});
		this.#enforcePermissions(this.#trust, "directory");
		this.#prepare();
	}

	#writeSecret(path: string, bytes: Uint8Array, written: string[]): void {
		written.push(path);
		try {
			this.#fs.writeNew(path, bytes, FILE_MODE);
		} catch (error) {
			throw new KeysError("WRITE_FAILED", { cause: error });
		}
		this.#verifyPermissions(path, "file");
	}

	#discardPartialInit(written: readonly string[], primary: unknown): void {
		const leftovers: unknown[] = [];
		for (const path of written) {
			try {
				this.#fs.remove(path);
			} catch (error) {
				leftovers.push(error);
			}
		}
		if (leftovers.length > 0) {
			throw new KeysError("WRITE_FAILED", {
				detail: "partial key files could not be removed",
				cause: new AggregateError([primary, ...leftovers]),
			});
		}
	}

	/** Write-temp, fsync, rename, directory sync. The old registry survives any failure. */
	#writeRegistry(records: readonly PublicKeyRecord[]): void {
		const bytes = new TextEncoder().encode(`${JSON.stringify(records)}\n`);
		const temp = `${this.#registry}.tmp.${randomHex(8)}`;
		const abandon = (primary: KeysError): never => {
			try {
				this.#fs.remove(temp);
			} catch (cleanup) {
				throw new KeysError(primary.code, {
					detail: "temporary file could not be removed",
					cause: new AggregateError([primary, cleanup]),
				});
			}
			throw primary;
		};
		try {
			this.#fs.writeNew(temp, bytes, FILE_MODE);
		} catch (error) {
			abandon(new KeysError("WRITE_FAILED", { cause: error }));
		}
		try {
			this.#verifyPermissions(temp, "file");
		} catch (error) {
			abandon(
				error instanceof KeysError
					? error
					: new KeysError("WRITE_FAILED", { cause: error }),
			);
		}
		try {
			this.#fs.rename(temp, this.#registry);
		} catch (error) {
			abandon(new KeysError("RENAME_FAILED", { cause: error }));
		}
		try {
			this.#fs.syncDir(this.#trust);
		} catch (error) {
			throw new KeysError("DURABILITY_UNCONFIRMED", { cause: error });
		}
	}
}
