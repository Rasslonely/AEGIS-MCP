/**
 * Production operations dispatcher (Phase 16 unit 16-02). Subcommands:
 * `console`, `rotate-key`, `archive`, `backup`, `restore`, `oauth-login`,
 * `service` and `doctor`.
 *
 * Invariants:
 * - Closed grammar. Each subcommand has a fixed set of value flags, boolean
 *   flags and positional choices. Unknown or repeated flags, missing values,
 *   extra operands and control characters exit `EXIT.USAGE`.
 * - Nothing here dispatches an MCP tool call or contacts an upstream server.
 * - Output carries only fixed codes, public key ids and counts. Bearer
 *   tokens, key material, OAuth tokens and file paths are never printed. The
 *   console bearer token goes to an owner-only file under `AEGIS_HOME`.
 * - `restore` accepts a backup id token and resolves both files inside
 *   `AEGIS_HOME/backups` only.
 * - `doctor` fails closed: any trust ACL, database, sandbox probe or audit
 *   mirror fault exits non-zero.
 */
import {
	existsSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { validateOAuthClientProfile } from "../../core/src/artifacts.js";
import { parseBounded } from "../../core/src/canonical.js";
import type { Clock } from "../../core/src/contracts.js";
import {
	computeKeyId,
	exportPublicKeySpki,
	importPrivateKeyPkcs8,
} from "../../core/src/crypto.js";
import { createApprovalQueue } from "./approval-queue.js";
import { AuditChain } from "./audit.js";
import {
	BackupError,
	createHotBackup,
	restoreBackup,
	verifyBackup,
} from "./backup.js";
import { type CliIo, EXIT, resolveAegisHome } from "./cli.js";
import { createControlApiServer, resolveConsolePort } from "./control-api.js";
import { createKeyRotationManager, ROTATION_ROLES } from "./key-rotation.js";
import {
	createKeychainSealer,
	createKeychainSealingKeyProvider,
} from "./keychain.js";
import {
	createNodeFsProvider,
	createOsPermissionProvider,
	KeyTrustStore,
} from "./keys.js";
import { migrate, openDatabase, SCHEMA_VERSION } from "./migrate.js";
import { createOAuthClient } from "./oauth-client.js";
import {
	createSystemProbe,
	planContainment,
	resolveOsSandboxMode,
} from "./os-sandbox.js";
import { fileMirrorIO, MAX_STORAGE_BYTES } from "./recovery.js";
import {
	installService,
	renderServiceDefinition,
	type ServicePlatform,
	type ServiceSpec,
	uninstallService,
} from "./service-manager.js";
import {
	rotateStorageIfNeeded,
	verifyLedgerContinuity,
} from "./storage-lifecycle.js";
import { acquireLease, releaseLease } from "./store.js";
import { createOAuthTokenVault } from "./token-vault.js";

/* ------------------------------------------------------------------ */
/* Public contract                                                     */
/* ------------------------------------------------------------------ */

export const OPS_SUBCOMMANDS = [
	"console",
	"rotate-key",
	"archive",
	"backup",
	"restore",
	"oauth-login",
	"service",
	"doctor",
] as const;
export type OpsSubcommand = (typeof OPS_SUBCOMMANDS)[number];

export const STATE_FILE = "state.sqlite";
export const SEALING_DIR = "sealing";
export const ROTATION_DIR = "rotation";
export const BACKUP_DIR = "backups";
export const CONSOLE_TOKEN_FILE = "console.token";
export const OPS_OPERATOR_ID = "local-operator";
const MAX_PROFILE_BYTES = 65_536;

export interface OpsOptions {
	readonly clock?: Clock;
	readonly platform?: string;
	readonly nodePath?: string;
	readonly entrypoint?: string;
	/** Directory with the built console. Absent serves the API only. */
	readonly consoleStaticDir?: string;
	/** Ends the `console` command. Defaults to SIGINT and SIGTERM. */
	readonly signal?: AbortSignal;
}

/** Audit mirror location for one log: `AEGIS_HOME/mirror/<logId>.jsonl`. */
export function mirrorPathFor(aegisHome: string, logId: string): string {
	return join(aegisHome, "mirror", `${logId}.jsonl`);
}

/* ------------------------------------------------------------------ */
/* Failures                                                            */
/* ------------------------------------------------------------------ */

class OpsFailure extends Error {
	readonly exitCode: number;
	readonly code: string;

	constructor(exitCode: number, code: string) {
		super(code);
		this.name = "OpsFailure";
		this.exitCode = exitCode;
		this.code = code;
	}
}

const CODE_PATTERN = /^[A-Z][A-Z0-9_]{1,63}$/u;
const USAGE_SERVICE_CODES: ReadonlySet<string> = new Set([
	"INVALID_PLATFORM",
	"PATH_NOT_ABSOLUTE",
	"PATH_UNSAFE",
	"ENV_NOT_ALLOWED",
	"ENV_VALUE_UNSAFE",
]);

function codeOf(error: unknown): string {
	if (typeof error === "object" && error !== null && "code" in error) {
		const code = (error as { code: unknown }).code;
		if (typeof code === "string" && CODE_PATTERN.test(code)) return code;
	}
	return "OPERATION_FAILED";
}

function exitOf(error: unknown): number {
	if (error instanceof OpsFailure) return error.exitCode;
	if (typeof error === "object" && error !== null) {
		const named = error as { exitCode?: unknown; name?: unknown };
		if (typeof named.exitCode === "number") return named.exitCode;
		if (
			named.name === "ServiceError" &&
			USAGE_SERVICE_CODES.has(codeOf(error))
		) {
			return EXIT.USAGE;
		}
	}
	return EXIT.OPERATIONAL;
}

const usage = (code: string): OpsFailure => new OpsFailure(EXIT.USAGE, code);

/* ------------------------------------------------------------------ */
/* Argument grammar                                                    */
/* ------------------------------------------------------------------ */

interface Grammar {
	readonly positional: readonly string[] | null;
	readonly required: readonly string[];
	readonly values: readonly string[];
	readonly switches: readonly string[];
}

const GRAMMAR: Readonly<Record<OpsSubcommand, Grammar>> = {
	console: { positional: null, required: [], values: [], switches: [] },
	"rotate-key": {
		positional: null,
		required: ["role", "previous-key-id", "log"],
		values: ["role", "previous-key-id", "log", "policy"],
		switches: [],
	},
	archive: {
		positional: null,
		required: ["log"],
		values: ["log"],
		switches: ["force"],
	},
	backup: { positional: null, required: [], values: ["id"], switches: [] },
	restore: {
		positional: null,
		required: ["backup-id"],
		values: ["backup-id"],
		switches: [],
	},
	"oauth-login": {
		positional: null,
		required: ["profile"],
		values: ["profile"],
		switches: [],
	},
	service: {
		positional: ["install", "uninstall", "print"],
		required: ["profile"],
		values: ["profile"],
		switches: ["activate"],
	},
	doctor: { positional: null, required: [], values: ["log"], switches: [] },
};

const MAX_OPERAND_CHARS = 1024;
// Shell metacharacters, quotes, C0/C1 controls, invisible and bidi controls.
const UNSAFE_OPERAND = /[\p{Cc}\p{Cf}\u2028\u2029;&|`$<>"]/u;
const UUID_PATTERN =
	/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const KEY_ID_PATTERN = /^[0-9a-f]{64}$/u;
const BACKUP_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/u;

interface OpsCommand {
	readonly command: OpsSubcommand;
	readonly action: string | undefined;
	readonly options: Readonly<Record<string, string>>;
	readonly switches: ReadonlySet<string>;
}

function isSafeOperand(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length >= 1 &&
		value.length <= MAX_OPERAND_CHARS &&
		!value.startsWith("-") &&
		!UNSAFE_OPERAND.test(value)
	);
}

/** Closed-grammar parser. Throws a usage failure for anything else. */
export function parseOpsArgv(argv: readonly string[]): OpsCommand {
	if (!Array.isArray(argv) || argv.length === 0) {
		throw usage("SUBCOMMAND_REQUIRED");
	}
	const name: unknown = argv[0];
	const command = OPS_SUBCOMMANDS.find((candidate) => candidate === name);
	if (command === undefined) throw usage("UNKNOWN_SUBCOMMAND");
	const grammar = GRAMMAR[command];
	let index = 1;
	let action: string | undefined;
	if (grammar.positional !== null) {
		const candidate: unknown = argv[index];
		action = grammar.positional.find((choice) => choice === candidate);
		if (action === undefined) throw usage("ACTION_REQUIRED");
		index += 1;
	}
	const options: Record<string, string> = Object.create(null);
	const switches = new Set<string>();
	while (index < argv.length) {
		const flag: unknown = argv[index];
		if (typeof flag !== "string" || !flag.startsWith("--")) {
			throw usage("UNEXPECTED_OPERAND");
		}
		const key = flag.slice(2);
		if (key in options || switches.has(key)) throw usage("REPEATED_FLAG");
		if (grammar.switches.includes(key)) {
			switches.add(key);
			index += 1;
			continue;
		}
		if (!grammar.values.includes(key)) throw usage("UNKNOWN_FLAG");
		const value: unknown = argv[index + 1];
		if (!isSafeOperand(value)) throw usage("OPERAND_NOT_ACCEPTABLE");
		options[key] = value;
		index += 2;
	}
	for (const key of grammar.required) {
		if (!(key in options)) throw usage("MISSING_FLAG");
	}
	const log = options.log;
	if (log !== undefined && !UUID_PATTERN.test(log)) throw usage("INVALID_LOG");
	return { command, action, options, switches };
}

/* ------------------------------------------------------------------ */
/* Shared helpers                                                      */
/* ------------------------------------------------------------------ */

const systemClock: Clock = {
	nowUtc: () => new Date().toISOString(),
	monotonicMs: () => Math.round(performance.now()),
};

function randomBytes(length: number): Uint8Array {
	return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

function opsOwnerId(): string {
	return `ops-${process.pid}-${Buffer.from(randomBytes(4)).toString("hex")}`;
}

function trustedHome(io: CliIo): string {
	const home = resolveAegisHome(io.env, io.homedir);
	return KeyTrustStore.open({
		aegisHome: home,
		...(io.subtle === undefined ? {} : { subtle: io.subtle }),
	}).home;
}

function openState(home: string): ReturnType<typeof openDatabase> {
	const file = join(home, STATE_FILE);
	if (!existsSync(file))
		throw new OpsFailure(EXIT.OPERATIONAL, "NOT_INITIALIZED");
	const db = openDatabase(file);
	try {
		migrate(db, systemClock);
	} catch (error) {
		db.close();
		throw error;
	}
	return db;
}

function insideDirectory(parent: string, child: string): boolean {
	const rel = relative(parent, child);
	return (
		rel !== "" &&
		!rel.startsWith("..") &&
		!isAbsolute(rel) &&
		!rel.includes(`..${sep}`)
	);
}

function readBoundedFile(path: string, maxBytes: number): string {
	const info = statSync(path);
	if (!info.isFile() || info.size > maxBytes) {
		throw new OpsFailure(EXIT.OPERATIONAL, "FILE_NOT_ACCEPTABLE");
	}
	return readFileSync(path, "utf8");
}

function headDigestOf(
	db: ReturnType<typeof openDatabase>,
	logId: string,
): string {
	const row = db
		.prepare("SELECT public_digest FROM audit_heads WHERE log_id = ?")
		.get(logId);
	const digest = row?.public_digest;
	if (typeof digest !== "string" || !KEY_ID_PATTERN.test(digest)) {
		throw new OpsFailure(EXIT.OPERATIONAL, "NO_AUDIT_HEAD");
	}
	return digest;
}

/* ------------------------------------------------------------------ */
/* backup and restore                                                  */
/* ------------------------------------------------------------------ */

async function backupCommand(
	cmd: OpsCommand,
	io: CliIo,
	clock: Clock,
): Promise<number> {
	const home = trustedHome(io);
	const id = cmd.options.id;
	if (id !== undefined && !BACKUP_ID_PATTERN.test(id))
		throw usage("INVALID_ID");
	const db = openState(home);
	try {
		const lease = acquireLease(db, clock, opsOwnerId());
		try {
			const result = await createHotBackup({
				db,
				aegisHome: home,
				clock,
				lease: { ownerId: lease.ownerId, fence: lease.fence },
				...(id === undefined ? {} : { backupId: id }),
			});
			io.stdout.write(`backup created id=${result.manifest.backupId}\n`);
		} finally {
			releaseLease(db, lease);
		}
	} finally {
		db.close();
	}
	return EXIT.OK;
}

async function restoreCommand(
	cmd: OpsCommand,
	io: CliIo,
	clock: Clock,
): Promise<number> {
	const backupId = cmd.options["backup-id"] ?? "";
	if (!BACKUP_ID_PATTERN.test(backupId)) throw usage("INVALID_BACKUP_ID");
	const home = trustedHome(io);
	const directory = join(home, BACKUP_DIR);
	const dbPath = resolve(directory, `${backupId}.sqlite`);
	const manifestPath = resolve(directory, `${backupId}.manifest.json`);
	if (
		!insideDirectory(directory, dbPath) ||
		!insideDirectory(directory, manifestPath)
	) {
		throw usage("BACKUP_PATH_OUTSIDE");
	}
	if (!existsSync(dbPath) || !existsSync(manifestPath)) {
		throw new OpsFailure(EXIT.OPERATIONAL, "BACKUP_NOT_FOUND");
	}
	await verifyBackup({ dbPath, manifestPath });
	const target = join(home, STATE_FILE);
	if (existsSync(target)) {
		// Refuses while another live writer holds the lease, then frees the handle.
		const db = openDatabase(target);
		try {
			const lease = acquireLease(db, clock, opsOwnerId());
			releaseLease(db, lease);
		} finally {
			db.close();
		}
	}
	await restoreBackup({ dbPath, manifestPath, targetDbPath: target });
	io.stdout.write(`backup restored id=${backupId}\n`);
	return EXIT.OK;
}

/* ------------------------------------------------------------------ */
/* archive                                                             */
/* ------------------------------------------------------------------ */

function archiveThresholdBytes(io: CliIo): number {
	const raw = io.env.AEGIS_ARCHIVE_THRESHOLD_MB;
	if (raw === undefined || raw === "") return 96 * 1024 * 1024;
	if (!/^[0-9]{1,4}$/u.test(raw)) throw usage("INVALID_ARCHIVE_THRESHOLD");
	const megabytes = Number(raw);
	if (megabytes < 16 || megabytes > 1024)
		throw usage("INVALID_ARCHIVE_THRESHOLD");
	return megabytes * 1024 * 1024;
}

async function loadReceiptSigner(home: string, io: CliIo) {
	const fs = createNodeFsProvider();
	const permissions = createOsPermissionProvider();
	const store = KeyTrustStore.open({
		aegisHome: home,
		fs,
		permissions,
		...(io.subtle === undefined ? {} : { subtle: io.subtle }),
	});
	const trustDir = join(store.home, "trust");
	const keyPath = join(trustDir, "receipt.pkcs8");
	permissions.verifyOwnerOnly(store.home, "directory");
	permissions.verifyOwnerOnly(trustDir, "directory");
	permissions.verifyOwnerOnly(keyPath, "file");
	const bytes = fs.readFile(keyPath, 48);
	const provider = io.subtle ?? globalThis.crypto.subtle;
	try {
		const probe = await importPrivateKeyPkcs8(bytes, io.subtle, true);
		const jwk = await provider.exportKey("jwk", probe);
		if (jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || jwk.x === undefined) {
			throw new OpsFailure(EXIT.OPERATIONAL, "RECEIPT_KEY_INVALID");
		}
		const publicKey = await provider.importKey(
			"jwk",
			{ kty: "OKP", crv: "Ed25519", x: jwk.x },
			{ name: "Ed25519" },
			true,
			["verify"],
		);
		const spki = await exportPublicKeySpki(publicKey, io.subtle);
		const keyId = await computeKeyId(spki);
		const privateKey = await importPrivateKeyPkcs8(bytes, io.subtle);
		await store.resolve(keyId, "receipt");
		return { keyId, privateKey, spki };
	} finally {
		bytes.fill(0);
	}
}

async function archiveCommand(
	cmd: OpsCommand,
	io: CliIo,
	clock: Clock,
): Promise<number> {
	const logId = cmd.options.log ?? "";
	const thresholdBytes = archiveThresholdBytes(io);
	const home = trustedHome(io);
	const signer = await loadReceiptSigner(home, io);
	const db = openState(home);
	try {
		const lease = acquireLease(db, clock, opsOwnerId());
		try {
			const result = await rotateStorageIfNeeded({
				db,
				aegisHome: home,
				logId,
				mirrorPath: mirrorPathFor(home, logId),
				clock,
				lease: { ownerId: lease.ownerId, fence: lease.fence },
				signer,
				thresholdBytes,
				force: cmd.switches.has("force"),
			});
			io.stdout.write(
				result.rotated
					? `archive rotated bytes=${result.activeBytesBefore}\n`
					: `archive not needed bytes=${result.activeBytes}\n`,
			);
		} finally {
			releaseLease(db, lease);
		}
	} finally {
		db.close();
	}
	return EXIT.OK;
}

/* ------------------------------------------------------------------ */
/* rotate-key                                                          */
/* ------------------------------------------------------------------ */

async function rotateKeyCommand(
	cmd: OpsCommand,
	io: CliIo,
	clock: Clock,
): Promise<number> {
	const role = cmd.options.role ?? "";
	if (!ROTATION_ROLES.some((candidate) => candidate === role)) {
		throw usage("INVALID_ROLE");
	}
	const previousKeyId = cmd.options["previous-key-id"] ?? "";
	if (!KEY_ID_PATTERN.test(previousKeyId)) throw usage("INVALID_KEY_ID");
	const policy = cmd.options.policy;
	if (
		policy !== undefined &&
		policy !== "RETIRED_VERIFY_ONLY" &&
		policy !== "REVOKED"
	) {
		throw usage("INVALID_POLICY");
	}
	const home = trustedHome(io);
	const db = openState(home);
	try {
		const headDigest = headDigestOf(db, cmd.options.log ?? "");
		const sealer = await createKeychainSealer({
			env: io.env,
			storageDir: join(home, SEALING_DIR),
		});
		const manager = createKeyRotationManager({
			db,
			clock,
			keyDir: join(home, ROTATION_DIR),
			sealer,
		});
		const record = await manager.rotateKey({
			role,
			previousKeyId,
			headDigest,
			...(policy === undefined ? {} : { policy }),
		});
		io.stdout.write(
			`key rotated role=${record.role} next=${record.nextKeyId}\n`,
		);
	} finally {
		db.close();
	}
	return EXIT.OK;
}

/* ------------------------------------------------------------------ */
/* oauth-login                                                         */
/* ------------------------------------------------------------------ */

async function oauthLoginCommand(
	cmd: OpsCommand,
	io: CliIo,
	clock: Clock,
): Promise<number> {
	const profilePath = resolve(cmd.options.profile ?? "");
	const parsed = parseBounded(
		readBoundedFile(profilePath, MAX_PROFILE_BYTES),
		MAX_PROFILE_BYTES,
	);
	const validated = validateOAuthClientProfile(parsed);
	if (!validated.ok) throw new OpsFailure(EXIT.OPERATIONAL, "PROFILE_INVALID");
	const home = trustedHome(io);
	const db = openState(home);
	try {
		const sealer = await createKeychainSealer({
			env: io.env,
			storageDir: join(home, SEALING_DIR),
		});
		const keyProvider = createKeychainSealingKeyProvider(
			sealer,
			join(home, SEALING_DIR, "oauth-token.key"),
			{ purpose: "oauth-token-vault", keyName: "oauth-token" },
		);
		const vault = createOAuthTokenVault({ db, clock, keyProvider });
		const client = createOAuthClient({ vault, clock });
		const result = await client.authorize(validated.value, {
			ephemeralRedirectPort: true,
			onAuthorizationUrl: (url) => {
				io.stdout.write(`open this URL in your browser: ${url}\n`);
			},
		});
		io.stdout.write(
			`oauth authorized expires=${result.expiresAtUtc} refresh=${result.hasRefreshToken}\n`,
		);
	} finally {
		db.close();
	}
	return EXIT.OK;
}

/* ------------------------------------------------------------------ */
/* console                                                             */
/* ------------------------------------------------------------------ */

function waitForAbort(signal: AbortSignal): Promise<void> {
	return new Promise((resolveWait) => {
		if (signal.aborted) {
			resolveWait();
			return;
		}
		signal.addEventListener("abort", () => resolveWait(), { once: true });
	});
}

function processSignal(): { signal: AbortSignal; release(): void } {
	const controller = new AbortController();
	const stop = (): void => controller.abort();
	process.once("SIGINT", stop);
	process.once("SIGTERM", stop);
	return {
		signal: controller.signal,
		release: () => {
			process.off("SIGINT", stop);
			process.off("SIGTERM", stop);
		},
	};
}

async function consoleCommand(
	io: CliIo,
	clock: Clock,
	options: OpsOptions,
): Promise<number> {
	const port = resolveConsolePort(io.env);
	const home = trustedHome(io);
	const permissions = createOsPermissionProvider();
	const db = openState(home);
	const own = options.signal === undefined ? processSignal() : undefined;
	const signal = options.signal ?? own?.signal;
	const tokenPath = join(home, CONSOLE_TOKEN_FILE);
	try {
		const plan = planContainment({
			mode: resolveOsSandboxMode(io.env),
			executable: options.nodePath ?? process.execPath,
			argv: [],
			probe: createSystemProbe(),
		});
		const sealer = await createKeychainSealer({
			env: io.env,
			storageDir: join(home, SEALING_DIR),
		});
		const bearerToken = Buffer.from(randomBytes(32)).toString("base64url");
		const server = await createControlApiServer({
			db,
			approvalQueue: createApprovalQueue({ db, clock, random: randomBytes }),
			clock,
			random: randomBytes,
			bearerToken,
			operatorId: OPS_OPERATOR_ID,
			port,
			sandboxStatus: plan.status,
			keychainBackend: sealer.backend,
			staticDir: options.consoleStaticDir,
		});
		try {
			writeFileSync(tokenPath, bearerToken, { mode: 0o600 });
			permissions.enforceOwnerOnly(tokenPath, "file");
			io.stdout.write(
				`console listening on http://${server.host}:${server.port}/ token file=${CONSOLE_TOKEN_FILE}\n`,
			);
			if (signal !== undefined) await waitForAbort(signal);
		} finally {
			await server.close();
			rmSync(tokenPath, { force: true });
		}
	} finally {
		own?.release();
		db.close();
	}
	return EXIT.OK;
}

/* ------------------------------------------------------------------ */
/* service                                                             */
/* ------------------------------------------------------------------ */

/** Cross-platform rendering needs an explicit absolute AEGIS_HOME for the target. */
function serviceAegisHome(io: CliIo, platform: string): string {
	if (platform === process.platform)
		return resolveAegisHome(io.env, io.homedir);
	const raw = io.env.AEGIS_HOME;
	if (raw === undefined || raw === "") throw usage("AEGIS_HOME_REQUIRED");
	return raw;
}

function serviceCommand(
	cmd: OpsCommand,
	io: CliIo,
	options: OpsOptions,
): number {
	const platform = options.platform ?? process.platform;
	const entrypoint = options.entrypoint ?? process.argv[1];
	if (entrypoint === undefined) throw usage("ENTRYPOINT_REQUIRED");
	const spec: ServiceSpec = {
		platform: platform as ServicePlatform,
		nodePath: options.nodePath ?? process.execPath,
		entrypoint,
		profilePath: cmd.options.profile ?? "",
		aegisHome: serviceAegisHome(io, platform),
		userHome: io.homedir,
		env: io.env,
	};
	const host = {
		uid: typeof process.getuid === "function" ? process.getuid() : undefined,
		systemRoot: io.env.SystemRoot,
	};
	const activate = cmd.switches.has("activate");
	if (cmd.action === "print") {
		for (const file of renderServiceDefinition(spec, host).files) {
			io.stdout.write(`# ${file.role}\n${file.content}\n`);
		}
		return EXIT.OK;
	}
	if (cmd.action === "install") {
		const result = installService(spec, { ...host, activate });
		io.stdout.write(
			`service installed files=${result.files.length} activated=${result.activated}\n`,
		);
		return EXIT.OK;
	}
	const result = uninstallService(spec, { ...host, activate });
	io.stdout.write(`service removed files=${result.removed.length}\n`);
	return EXIT.OK;
}

/* ------------------------------------------------------------------ */
/* doctor                                                              */
/* ------------------------------------------------------------------ */

interface CheckResult {
	readonly name: string;
	readonly ok: boolean;
	readonly code: string;
}

async function runCheck(
	name: string,
	body: () => Promise<string | undefined> | string | undefined,
): Promise<CheckResult> {
	try {
		const note = await body();
		return { name, ok: true, code: note ?? "OK" };
	} catch (error) {
		return { name, ok: false, code: codeOf(error) };
	}
}

function checkTrust(home: string, io: CliIo): Promise<string | undefined> {
	const fs = createNodeFsProvider();
	const permissions = createOsPermissionProvider();
	const store = KeyTrustStore.open({
		aegisHome: home,
		fs,
		permissions,
		...(io.subtle === undefined ? {} : { subtle: io.subtle }),
	});
	const trustDir = join(store.home, "trust");
	if (!fs.exists(trustDir)) {
		throw new OpsFailure(EXIT.OPERATIONAL, "NOT_INITIALIZED");
	}
	permissions.verifyOwnerOnly(store.home, "directory");
	permissions.verifyOwnerOnly(trustDir, "directory");
	for (const entry of fs.list(trustDir)) {
		permissions.verifyOwnerOnly(join(trustDir, entry), "file");
	}
	return store.load().then(() => undefined);
}

function checkDatabase(home: string): string | undefined {
	const file = join(home, STATE_FILE);
	if (!existsSync(file)) throw new OpsFailure(EXIT.OPERATIONAL, "DB_MISSING");
	const db = openDatabase(file);
	try {
		const integrity = db.prepare("PRAGMA integrity_check").all();
		const first = integrity[0];
		if (integrity.length !== 1 || first?.integrity_check !== "ok") {
			throw new OpsFailure(EXIT.OPERATIONAL, "DB_INTEGRITY_FAILED");
		}
		const row = db
			.prepare("SELECT MAX(version) AS v FROM schema_version")
			.get();
		if (Number(row?.v) !== SCHEMA_VERSION) {
			throw new OpsFailure(EXIT.OPERATIONAL, "DB_SCHEMA_MISMATCH");
		}
	} finally {
		db.close();
	}
	return undefined;
}

function checkSandbox(io: CliIo, options: OpsOptions): string {
	const plan = planContainment({
		mode: resolveOsSandboxMode(io.env),
		executable: options.nodePath ?? process.execPath,
		argv: [],
		probe: createSystemProbe(),
	});
	return plan.status;
}

function lastMirrorSeq(path: string): number {
	const mirror = fileMirrorIO(path);
	if (mirror.size() > MAX_STORAGE_BYTES) {
		throw new OpsFailure(EXIT.OPERATIONAL, "MIRROR_TOO_LARGE");
	}
	const text = Buffer.from(mirror.read()).toString("utf8");
	if (text.length === 0) return 0;
	if (!text.endsWith("\n"))
		throw new OpsFailure(EXIT.OPERATIONAL, "MIRROR_TRUNCATED");
	const lines = text.split("\n").filter((line) => line.length > 0);
	const last = lines[lines.length - 1];
	if (last === undefined) return 0;
	const parsed: unknown = JSON.parse(last);
	const event = (parsed as { event?: { seq?: unknown } }).event;
	if (typeof event?.seq !== "number") {
		throw new OpsFailure(EXIT.OPERATIONAL, "MIRROR_INVALID");
	}
	return event.seq;
}

async function checkAudit(
	home: string,
	onlyLog: string | undefined,
): Promise<string | undefined> {
	const file = join(home, STATE_FILE);
	if (!existsSync(file)) throw new OpsFailure(EXIT.OPERATIONAL, "DB_MISSING");
	const db = openDatabase(file);
	try {
		const rows = db
			.prepare(
				"SELECT log_id, last_seq, mirrored_seq FROM audit_heads ORDER BY log_id",
			)
			.all();
		const selected =
			onlyLog === undefined
				? rows
				: rows.filter((row) => row.log_id === onlyLog);
		if (onlyLog !== undefined && selected.length === 0) {
			throw new OpsFailure(EXIT.OPERATIONAL, "NO_AUDIT_HEAD");
		}
		for (const row of selected) {
			const logId = String(row.log_id);
			const lastSeq = Number(row.last_seq);
			const archived = db
				.prepare("SELECT COUNT(*) AS n FROM archive_segments WHERE log_id = ?")
				.get(logId);
			if (Number(archived?.n ?? 0) > 0) {
				// Rotation removed the archived prefix from security_events, so the
				// chain no longer starts at seq 1. Check the archived segments, the
				// retained tail and the head as one continuous ledger instead.
				const ledger = await verifyLedgerContinuity(db);
				const summary = ledger.heads.find((head) => head.logId === logId);
				if (summary === undefined || summary.lastSeq !== lastSeq) {
					throw new OpsFailure(EXIT.OPERATIONAL, "AUDIT_HEAD_MISMATCH");
				}
			} else {
				const chain = AuditChain.open({ db, logId, aegisHome: home });
				try {
					const head = await chain.verify();
					if (head.seq !== lastSeq) {
						throw new OpsFailure(EXIT.OPERATIONAL, "AUDIT_HEAD_MISMATCH");
					}
				} finally {
					chain.close();
				}
			}
			if (Number(row.mirrored_seq) < lastSeq) {
				throw new OpsFailure(EXIT.OPERATIONAL, "MIRROR_LAGS");
			}
			const mirrored =
				lastSeq === 0 ? 0 : lastMirrorSeq(mirrorPathFor(home, logId));
			if (mirrored < lastSeq)
				throw new OpsFailure(EXIT.OPERATIONAL, "MIRROR_LAGS");
			if (mirrored > lastSeq)
				throw new OpsFailure(EXIT.OPERATIONAL, "MIRROR_AHEAD");
		}
		return `logs=${selected.length}`;
	} finally {
		db.close();
	}
}

async function doctorCommand(
	cmd: OpsCommand,
	io: CliIo,
	options: OpsOptions,
): Promise<number> {
	const home = trustedHome(io);
	const results: CheckResult[] = [];
	results.push(await runCheck("trust", () => checkTrust(home, io)));
	const database = await runCheck("database", () => checkDatabase(home));
	results.push(database);
	results.push(await runCheck("sandbox", () => checkSandbox(io, options)));
	results.push(
		database.ok
			? await runCheck("audit", () => checkAudit(home, cmd.options.log))
			: { name: "audit", ok: false, code: "SKIPPED_DATABASE_UNHEALTHY" },
	);
	for (const result of results) {
		io.stdout.write(
			`doctor ${result.name} ${result.ok ? "OK" : "FAIL"} ${result.code}\n`,
		);
	}
	const healthy = results.every((result) => result.ok);
	io.stdout.write(healthy ? "doctor healthy\n" : "doctor unhealthy\n");
	return healthy ? EXIT.OK : EXIT.OPERATIONAL;
}

/* ------------------------------------------------------------------ */
/* Dispatcher                                                          */
/* ------------------------------------------------------------------ */

/** Runs one ops subcommand and returns the process exit code. */
export async function runOpsCli(
	argv: readonly string[],
	io: CliIo,
	options: OpsOptions = {},
): Promise<number> {
	try {
		const cmd = parseOpsArgv(argv);
		const clock = options.clock ?? systemClock;
		switch (cmd.command) {
			case "console":
				return await consoleCommand(io, clock, options);
			case "rotate-key":
				return await rotateKeyCommand(cmd, io, clock);
			case "archive":
				return await archiveCommand(cmd, io, clock);
			case "backup":
				return await backupCommand(cmd, io, clock);
			case "restore":
				return await restoreCommand(cmd, io, clock);
			case "oauth-login":
				return await oauthLoginCommand(cmd, io, clock);
			case "service":
				return serviceCommand(cmd, io, options);
			case "doctor":
				return await doctorCommand(cmd, io, options);
		}
	} catch (error) {
		io.stderr.write(`error ${codeOf(error)}\n`);
		return error instanceof BackupError ? EXIT.OPERATIONAL : exitOf(error);
	}
}
