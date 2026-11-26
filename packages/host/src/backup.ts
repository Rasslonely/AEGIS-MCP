/**
 * Hot backup and fail-closed restore of the state database
 * (SYSTEM_ARCHITECTURE §4, execution unit 14-03).
 *
 * `createHotBackup` snapshots a live WAL database with `VACUUM INTO`, which
 * never blocks readers. The snapshot is opened read-only and must pass
 * `PRAGMA integrity_check`, carry `schema_version = 1`, and hold an unbroken
 * ledger: archived segments chain from genesis and the surviving events
 * continue to the stored audit head. The writer lease is re-checked after that
 * verification, so a takeover mid-backup discards the snapshot instead of
 * publishing it. Only then are the database and its manifest moved into place.
 *
 * `restoreBackup` trusts nothing about the source: it checks the manifest's
 * SHA-256 against the bytes, stages exactly those bytes beside the target,
 * re-runs every database check on the staged copy, and swaps it in only after
 * all of them pass. The previous target and its `-wal`/`-shm` sidecars are
 * kept until the swap succeeds, so a failed restore leaves the target intact.
 * The caller must close its own handle on the target before restoring.
 */
import { randomBytes } from "node:crypto";
import {
	existsSync,
	mkdirSync,
	readFileSync,
	renameSync,
	rmSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { sha256 } from "../../core/src/canonical.js";
import type { Clock } from "../../core/src/contracts.js";
import { constantTimeEqual } from "../../core/src/crypto.js";
import { SCHEMA_VERSION } from "./migrate.js";
import {
	discardFile,
	holdsWriterLease,
	type LedgerSummary,
	verifyLedgerContinuity,
	writeFileDurable,
} from "./storage-lifecycle.js";
import type { LeaseIdentity } from "./store.js";

/* ------------------------------------------------------------------ */
/* Public types                                                        */
/* ------------------------------------------------------------------ */

export type BackupErrorCode =
	| "LEASE_FENCE_LOST"
	| "BACKUP_FAILED"
	| "INTEGRITY_CHECK_FAILED"
	| "SCHEMA_VERSION_MISMATCH"
	| "MANIFEST_INVALID"
	| "CHAIN_CORRUPT"
	| "RESTORE_FAILED";

export class BackupError extends Error {
	readonly code: BackupErrorCode;

	constructor(code: BackupErrorCode, message: string, options?: ErrorOptions) {
		super(`${code}: ${message}`, options);
		this.name = "BackupError";
		this.code = code;
	}
}

export interface BackupAuditHead {
	logId: string;
	lastSeq: number;
	publicDigest: string;
}

export interface BackupManifest {
	schemaVersion: 1;
	backupId: string;
	dbSchemaVersion: 1;
	dbSha256: string;
	auditHeads: BackupAuditHead[];
	archiveCount: number;
	createdAtUtc: string;
}

export interface BackupHooks {
	/** Runs after the snapshot is verified and before the final lease check. */
	afterVerify?: () => void | Promise<void>;
}

export interface CreateBackupOptions {
	db: DatabaseSync;
	aegisHome: string;
	clock: Clock;
	lease: LeaseIdentity;
	/** Defaults to a clock-and-random id. Must be a plain file-name token. */
	backupId?: string;
	hooks?: BackupHooks;
}

export interface BackupResult {
	manifest: BackupManifest;
	dbPath: string;
	manifestPath: string;
}

export interface VerifyBackupOptions {
	dbPath: string;
	manifestPath: string;
}

export interface RestoreBackupOptions extends VerifyBackupOptions {
	/** Database file to replace. Its handle must already be closed. */
	targetDbPath: string;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

const BACKUP_DIR = "backups";
const BACKUP_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$/u;
const HEX_64 = /^[0-9a-f]{64}$/u;
const UTC_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u;
const SIDECARS = ["-wal", "-shm", "-journal"] as const;
const MANIFEST_KEYS = [
	"schemaVersion",
	"backupId",
	"dbSchemaVersion",
	"dbSha256",
	"auditHeads",
	"archiveCount",
	"createdAtUtc",
] as const;
const HEAD_KEYS = ["logId", "lastSeq", "publicDigest"] as const;

const SQL = {
	integrity: "PRAGMA integrity_check",
	version: "SELECT version FROM schema_version",
	vacuumInto: "VACUUM INTO ?",
} as const;

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasExactKeys(
	value: Record<string, unknown>,
	keys: readonly string[],
): boolean {
	const own = Object.keys(value);
	return (
		own.length === keys.length && keys.every((key) => Object.hasOwn(value, key))
	);
}

function isCount(value: unknown): value is number {
	return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function parseHead(value: unknown): BackupAuditHead {
	if (
		!isRecord(value) ||
		!hasExactKeys(value, HEAD_KEYS) ||
		typeof value.logId !== "string" ||
		!isCount(value.lastSeq) ||
		typeof value.publicDigest !== "string" ||
		!HEX_64.test(value.publicDigest)
	) {
		throw new BackupError("MANIFEST_INVALID", "audit head entry is malformed");
	}
	return {
		logId: value.logId,
		lastSeq: value.lastSeq,
		publicDigest: value.publicDigest,
	};
}

/** Closed-schema parse of a manifest document. */
function parseManifest(text: string): BackupManifest {
	let value: unknown;
	try {
		value = JSON.parse(text);
	} catch (error) {
		throw new BackupError("MANIFEST_INVALID", "manifest is not JSON", {
			cause: error,
		});
	}
	if (!isRecord(value) || !hasExactKeys(value, MANIFEST_KEYS)) {
		throw new BackupError(
			"MANIFEST_INVALID",
			"manifest is not a closed object",
		);
	}
	const heads = value.auditHeads;
	const ok =
		value.schemaVersion === 1 &&
		typeof value.backupId === "string" &&
		BACKUP_ID_PATTERN.test(value.backupId) &&
		value.dbSchemaVersion === 1 &&
		typeof value.dbSha256 === "string" &&
		HEX_64.test(value.dbSha256) &&
		Array.isArray(heads) &&
		isCount(value.archiveCount) &&
		typeof value.createdAtUtc === "string" &&
		UTC_PATTERN.test(value.createdAtUtc);
	if (!ok || !Array.isArray(heads)) {
		throw new BackupError("MANIFEST_INVALID", "manifest fields are malformed");
	}
	return {
		schemaVersion: 1,
		backupId: String(value.backupId),
		dbSchemaVersion: 1,
		dbSha256: String(value.dbSha256),
		auditHeads: heads.map(parseHead),
		archiveCount: Number(value.archiveCount),
		createdAtUtc: String(value.createdAtUtc),
	};
}

/** Removes a database file and any SQLite sidecars next to it. */
function discardDatabase(path: string): void {
	discardFile(path);
	for (const suffix of SIDECARS) discardFile(`${path}${suffix}`);
}

function readBytes(path: string, what: string, code: BackupErrorCode): Buffer {
	try {
		return readFileSync(path);
	} catch (error) {
		throw new BackupError(code, `${what} is unreadable`, { cause: error });
	}
}

/* ------------------------------------------------------------------ */
/* Database inspection                                                 */
/* ------------------------------------------------------------------ */

function checkIntegrity(db: DatabaseSync): void {
	let rows: Record<string, unknown>[];
	try {
		rows = db.prepare(SQL.integrity).all();
	} catch (error) {
		throw new BackupError("INTEGRITY_CHECK_FAILED", "database is unreadable", {
			cause: error,
		});
	}
	if (rows.length !== 1 || rows[0]?.integrity_check !== "ok") {
		throw new BackupError(
			"INTEGRITY_CHECK_FAILED",
			"PRAGMA integrity_check did not return ok",
		);
	}
}

function checkSchemaVersion(db: DatabaseSync): void {
	let rows: Record<string, unknown>[];
	try {
		rows = db.prepare(SQL.version).all();
	} catch (error) {
		throw new BackupError("SCHEMA_VERSION_MISMATCH", "schema_version missing", {
			cause: error,
		});
	}
	if (rows.length !== 1 || rows[0]?.version !== SCHEMA_VERSION) {
		throw new BackupError(
			"SCHEMA_VERSION_MISMATCH",
			`schema_version must be exactly ${SCHEMA_VERSION}`,
		);
	}
}

async function checkLedger(db: DatabaseSync): Promise<LedgerSummary> {
	try {
		return await verifyLedgerContinuity(db);
	} catch (error) {
		throw new BackupError("CHAIN_CORRUPT", "audit ledger is not continuous", {
			cause: error,
		});
	}
}

/**
 * Opens `path` read-only and runs every database check. Sidecars created by
 * the read-only open are removed afterwards: a snapshot carries no WAL.
 */
async function inspectDatabase(path: string): Promise<LedgerSummary> {
	let db: DatabaseSync | undefined;
	try {
		try {
			db = new DatabaseSync(path, { readOnly: true });
		} catch (error) {
			throw new BackupError("INTEGRITY_CHECK_FAILED", "database cannot open", {
				cause: error,
			});
		}
		checkIntegrity(db);
		checkSchemaVersion(db);
		return await checkLedger(db);
	} finally {
		if (db?.isOpen) db.close();
		for (const suffix of SIDECARS) discardFile(`${path}${suffix}`);
	}
}

function sameHeads(a: BackupAuditHead[], b: BackupAuditHead[]): boolean {
	return (
		a.length === b.length &&
		a.every((head, index) => {
			const other = b[index];
			return (
				other !== undefined &&
				head.logId === other.logId &&
				head.lastSeq === other.lastSeq &&
				head.publicDigest === other.publicDigest
			);
		})
	);
}

/** Inspects `path` and requires the manifest to describe exactly what it holds. */
async function checkAgainstManifest(
	path: string,
	manifest: BackupManifest,
): Promise<void> {
	const summary = await inspectDatabase(path);
	if (
		manifest.archiveCount !== summary.archiveCount ||
		!sameHeads(manifest.auditHeads, summary.heads)
	) {
		throw new BackupError(
			"MANIFEST_INVALID",
			"manifest heads or archive count differ from the database",
		);
	}
}

/** Reads the manifest and the database bytes and proves they match by SHA-256. */
async function loadSealed(
	options: VerifyBackupOptions,
): Promise<{ manifest: BackupManifest; bytes: Buffer }> {
	const manifest = parseManifest(
		readBytes(options.manifestPath, "manifest", "MANIFEST_INVALID").toString(
			"utf8",
		),
	);
	const bytes = readBytes(options.dbPath, "backup database", "RESTORE_FAILED");
	if (!constantTimeEqual(await sha256(bytes), manifest.dbSha256)) {
		throw new BackupError("MANIFEST_INVALID", "database SHA-256 differs");
	}
	return { manifest, bytes };
}

/* ------------------------------------------------------------------ */
/* Backup                                                              */
/* ------------------------------------------------------------------ */

function defaultBackupId(clock: Clock): string {
	const stamp = clock.nowUtc().replace(/[-:.]/gu, "");
	return `backup-${stamp}-${randomBytes(4).toString("hex")}`;
}

function requireLease(options: CreateBackupOptions): void {
	if (!holdsWriterLease(options.db, options.lease, options.clock)) {
		throw new BackupError(
			"LEASE_FENCE_LOST",
			"caller does not hold the writer lease",
		);
	}
}

function snapshot(db: DatabaseSync, tmpDb: string): void {
	if (db.isTransaction) {
		throw new BackupError("BACKUP_FAILED", "a transaction is open");
	}
	try {
		db.prepare(SQL.vacuumInto).run(tmpDb);
	} catch (error) {
		throw new BackupError("BACKUP_FAILED", "VACUUM INTO failed", {
			cause: error,
		});
	}
}

/**
 * Takes a verified hot backup under `AEGIS_HOME/backups`. Fails with
 * `LEASE_FENCE_LOST` when the writer lease changed at any point, and leaves no
 * temp file behind on any failure.
 */
export async function createHotBackup(
	options: CreateBackupOptions,
): Promise<BackupResult> {
	const backupId = options.backupId ?? defaultBackupId(options.clock);
	if (!BACKUP_ID_PATTERN.test(backupId)) {
		throw new BackupError(
			"BACKUP_FAILED",
			"backupId must be a file-name token",
		);
	}
	requireLease(options);
	const dir = join(options.aegisHome, BACKUP_DIR);
	const dbPath = join(dir, `${backupId}.sqlite`);
	const manifestPath = join(dir, `${backupId}.manifest.json`);
	const tmpDb = `${dbPath}.tmp`;
	const tmpManifest = `${manifestPath}.tmp`;
	if (existsSync(dbPath) || existsSync(manifestPath)) {
		throw new BackupError("BACKUP_FAILED", `backup ${backupId} already exists`);
	}
	let published = false;
	try {
		mkdirSync(dir, { recursive: true, mode: 0o700 });
		discardDatabase(tmpDb);
		snapshot(options.db, tmpDb);
		const summary = await inspectDatabase(tmpDb);
		await options.hooks?.afterVerify?.();
		requireLease(options);
		const manifest: BackupManifest = {
			schemaVersion: 1,
			backupId,
			dbSchemaVersion: 1,
			dbSha256: await sha256(readFileSync(tmpDb)),
			auditHeads: summary.heads,
			archiveCount: summary.archiveCount,
			createdAtUtc: options.clock.nowUtc(),
		};
		writeFileDurable(
			tmpManifest,
			Buffer.from(JSON.stringify(manifest, null, 2), "utf8"),
		);
		renameSync(tmpDb, dbPath);
		published = true;
		renameSync(tmpManifest, manifestPath);
		return { manifest, dbPath, manifestPath };
	} catch (error) {
		if (published) discardFile(dbPath);
		throw error instanceof BackupError
			? error
			: new BackupError("BACKUP_FAILED", "backup could not be created", {
					cause: error,
				});
	} finally {
		discardDatabase(tmpDb);
		discardFile(tmpManifest);
	}
}

/* ------------------------------------------------------------------ */
/* Verify and restore                                                  */
/* ------------------------------------------------------------------ */

/**
 * Verifies a backup without touching any live database: manifest schema,
 * database SHA-256, integrity, schema version, ledger continuity, and that the
 * manifest describes what the database holds. Returns the manifest.
 */
export async function verifyBackup(
	options: VerifyBackupOptions,
): Promise<BackupManifest> {
	const { manifest } = await loadSealed(options);
	await checkAgainstManifest(options.dbPath, manifest);
	return manifest;
}

function swapIn(staged: string, target: string): void {
	const parked: string[] = [];
	try {
		for (const suffix of ["", ...SIDECARS]) {
			const path = `${target}${suffix}`;
			if (existsSync(path)) {
				renameSync(path, `${path}.restore.bak`);
				parked.push(path);
			}
		}
		renameSync(staged, target);
	} catch (error) {
		for (const path of parked) {
			discardFile(path);
			renameSync(`${path}.restore.bak`, path);
		}
		throw new BackupError("RESTORE_FAILED", "target could not be replaced", {
			cause: error,
		});
	}
	for (const path of parked) discardFile(`${path}.restore.bak`);
}

/**
 * Restores a verified backup over `targetDbPath`. Every check runs on the
 * staged copy that is then installed, and the target is untouched until all of
 * them pass. Throws `BackupError`; no failure leaves a partial target.
 */
export async function restoreBackup(
	options: RestoreBackupOptions,
): Promise<BackupManifest> {
	const { manifest, bytes } = await loadSealed(options);
	const staged = `${options.targetDbPath}.restore.tmp`;
	try {
		mkdirSync(dirname(options.targetDbPath), { recursive: true, mode: 0o700 });
		discardDatabase(staged);
		try {
			writeFileDurable(staged, bytes);
		} catch (error) {
			throw new BackupError("RESTORE_FAILED", "staged copy not written", {
				cause: error,
			});
		}
		if (
			!constantTimeEqual(await sha256(readFileSync(staged)), manifest.dbSha256)
		) {
			throw new BackupError(
				"RESTORE_FAILED",
				"staged copy differs from source",
			);
		}
		await checkAgainstManifest(staged, manifest);
		swapIn(staged, options.targetDbPath);
		return manifest;
	} catch (error) {
		throw error instanceof BackupError
			? error
			: new BackupError("RESTORE_FAILED", "restore failed", { cause: error });
	} finally {
		discardDatabase(staged);
	}
}

/** Exposed for callers that must remove an abandoned backup pair. */
export function removeBackupFiles(aegisHome: string, backupId: string): void {
	if (!BACKUP_ID_PATTERN.test(backupId)) {
		throw new BackupError(
			"BACKUP_FAILED",
			"backupId must be a file-name token",
		);
	}
	const dir = join(aegisHome, BACKUP_DIR);
	rmSync(join(dir, `${backupId}.sqlite`), { force: true });
	rmSync(join(dir, `${backupId}.manifest.json`), { force: true });
}
