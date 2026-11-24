import {
	chmodSync,
	closeSync,
	mkdirSync,
	openSync,
	readFileSync,
	statSync,
} from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { Clock } from "../../core/src/contracts.js";

export const SCHEMA_VERSION = 1;

const PRAGMA_LINE = /^PRAGMA\s.+;$/;
const CREATE_TABLE = /^CREATE TABLE (\w+) \(/gm;
const IS_WINDOWS = process.platform === "win32";

export class UnsupportedSchemaVersionError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "UnsupportedSchemaVersionError";
	}
}

export class SchemaIntegrityError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "SchemaIntegrityError";
	}
}

interface SchemaSource {
	pragmas: string[];
	ddl: string;
	tables: string[];
}

let cachedSchema: SchemaSource | undefined;

// schema.sql is the verbatim SYSTEM_ARCHITECTURE.md §4.1 DDL. PRAGMA lines are split out
// because foreign_keys and journal_mode cannot change inside a transaction.
function loadSchema(): SchemaSource {
	if (cachedSchema !== undefined) return cachedSchema;
	const text = readFileSync(new URL("./schema.sql", import.meta.url), "utf8");
	const lines = text.split(/\r?\n/);
	const pragmas = lines.filter((line) => PRAGMA_LINE.test(line));
	const ddl = lines.filter((line) => !PRAGMA_LINE.test(line)).join("\n");
	const tables = [...ddl.matchAll(CREATE_TABLE)].map((m) => String(m[1]));
	cachedSchema = { pragmas, ddl, tables };
	return cachedSchema;
}

export function applyPragmas(db: DatabaseSync): void {
	for (const pragma of loadSchema().pragmas) db.exec(pragma);
}

// Opens a file-backed state database inside an owner-only directory.
// POSIX: directory 0700 (a pre-existing wider directory is refused), file 0600.
// Windows: POSIX modes do not apply; DACL verification belongs to the key-bearing
// storage units, not to this migration unit.
export function openDatabase(path: string): DatabaseSync {
	if (path === "" || path === ":memory:") {
		throw new RangeError("openDatabase requires a file path");
	}
	const dir = dirname(path);
	mkdirSync(dir, { recursive: true, mode: 0o700 });
	if (!IS_WINDOWS) {
		const mode = statSync(dir).mode & 0o777;
		if ((mode & 0o077) !== 0) {
			throw new Error(
				`State directory ${dir} must be owner-only (0700), found ${mode.toString(8)}`,
			);
		}
	}
	closeSync(openSync(path, "a", 0o600));
	if (!IS_WINDOWS) chmodSync(path, 0o600);
	const db = new DatabaseSync(path);
	applyPragmas(db);
	return db;
}

const defaultClock: Pick<Clock, "nowUtc"> = {
	nowUtc: () => new Date().toISOString(),
};

// Transactional v1 migration. Fresh DB: install the full schema and record version 1.
// Existing v1 DB: verify and leave data untouched. Anything else aborts; the DB is never
// downgraded or rewritten.
export function migrate(
	db: DatabaseSync,
	clock: Pick<Clock, "nowUtc"> = defaultClock,
): number {
	const schema = loadSchema();
	applyPragmas(db);
	db.exec("BEGIN IMMEDIATE");
	try {
		const version = installOrVerify(db, schema, clock);
		db.exec("COMMIT");
		return version;
	} catch (error) {
		if (db.isTransaction) db.exec("ROLLBACK");
		throw error;
	}
}

function installOrVerify(
	db: DatabaseSync,
	schema: SchemaSource,
	clock: Pick<Clock, "nowUtc">,
): number {
	const objects = db
		.prepare(
			"SELECT name FROM sqlite_master WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\' ORDER BY name",
		)
		.all()
		.map((row) => String(row.name));

	if (!objects.includes("schema_version")) {
		if (objects.length > 0) {
			throw new UnsupportedSchemaVersionError(
				`Refusing to migrate an unversioned database that already contains: ${objects.join(", ")}`,
			);
		}
		db.exec(schema.ddl);
		db.prepare(
			"INSERT INTO schema_version(version, installed_at_utc) VALUES(?, ?)",
		).run(SCHEMA_VERSION, clock.nowUtc());
		return SCHEMA_VERSION;
	}

	const versions = db
		.prepare("SELECT version FROM schema_version")
		.all()
		.map((row) => row.version);
	if (versions.length !== 1 || versions[0] !== SCHEMA_VERSION) {
		throw new UnsupportedSchemaVersionError(
			`Unsupported schema_version state [${versions.map(String).join(", ")}]; only version ${SCHEMA_VERSION} is supported and downgrade is never attempted`,
		);
	}
	const missing = schema.tables.filter((table) => !objects.includes(table));
	if (missing.length > 0) {
		throw new SchemaIntegrityError(
			`Version ${SCHEMA_VERSION} database is missing tables: ${missing.join(", ")}`,
		);
	}
	return SCHEMA_VERSION;
}
