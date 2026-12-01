import {
	chmodSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	rmSync,
	statSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterEach, describe, expect, it } from "vitest";
import {
	migrate,
	openDatabase,
	SCHEMA_VERSION,
	UnsupportedSchemaVersionError,
} from "../../packages/host/src/migrate.js";

const TABLES = [
	"approval_queue",
	"approvals",
	"archive_segments",
	"audit_heads",
	"catalogs",
	"checkpoints",
	"contexts",
	"continuations",
	"key_rotations",
	"oauth_tokens",
	"operations",
	"schema_version",
	"security_events",
	"writer_lease",
];

// "name:TYPE" with a trailing "!" when the column is declared NOT NULL.
const COLUMNS: Record<string, string[]> = {
	schema_version: ["version:INTEGER", "installed_at_utc:TEXT!"],
	contexts: [
		"context_id:TEXT!",
		"principal_id:TEXT!",
		"agent_run_id:TEXT!",
		"context_version:INTEGER!",
		"tainted:INTEGER!",
		"status:TEXT!",
		"state_json:TEXT!",
		"updated_at_utc:TEXT!",
	],
	approvals: [
		"nonce:TEXT!",
		"context_id:TEXT!",
		"arguments_sha256:TEXT!",
		"claims_json:TEXT!",
		"expires_at_utc:TEXT!",
		"used_at_utc:TEXT",
		"operation_id:TEXT",
	],
	operations: [
		"operation_id:TEXT!",
		"context_id:TEXT!",
		"server_id:TEXT!",
		"request_id_json:TEXT!",
		"arguments_sha256:TEXT!",
		"status:TEXT!",
		"created_at_utc:TEXT!",
		"completed_at_utc:TEXT",
	],
	continuations: [
		"continuation_id:TEXT!",
		"context_id:TEXT!",
		"server_id:TEXT!",
		"state_json:TEXT!",
		"expires_at_utc:TEXT!",
		"consumed:INTEGER!",
	],
	catalogs: [
		"cache_key:TEXT!",
		"server_id:TEXT!",
		"auth_fingerprint:TEXT!",
		"revision:TEXT!",
		"catalog_version:INTEGER!",
		"manifest_digest:TEXT!",
		"effective_digest:TEXT!",
		"snapshot_json:TEXT!",
		"received_at_utc:TEXT!",
		"expires_at_utc:TEXT!",
		"status:TEXT!",
	],
	audit_heads: [
		"log_id:TEXT!",
		"last_seq:INTEGER!",
		"public_digest:TEXT!",
		"private_hmac:TEXT!",
		"mirrored_seq:INTEGER!",
	],
	security_events: [
		"log_id:TEXT!",
		"seq:INTEGER!",
		"event_id:TEXT!",
		"context_id:TEXT",
		"event_json:TEXT!",
		"public_digest:TEXT!",
		"private_hmac:TEXT!",
	],
	checkpoints: [
		"receipt_id:TEXT!",
		"log_id:TEXT!",
		"last_seq:INTEGER!",
		"head_digest:TEXT!",
		"key_id:TEXT!",
		"receipt_json:TEXT!",
		"created_at_utc:TEXT!",
	],
	writer_lease: [
		"singleton:INTEGER",
		"owner_id:TEXT!",
		"fence:INTEGER!",
		"expires_at_utc:TEXT!",
	],
	oauth_tokens: [
		"token_key:TEXT!",
		"server_id:TEXT!",
		"issuer_uri:TEXT!",
		"audience:TEXT!",
		"sealed_payload_json:TEXT!",
		"expires_at_utc:TEXT!",
		"updated_at_utc:TEXT!",
	],
	approval_queue: [
		"request_id:TEXT!",
		"context_id:TEXT!",
		"server_id:TEXT!",
		"tool_name:TEXT!",
		"arguments_sha256:TEXT!",
		"request_json:TEXT!",
		"status:TEXT!",
		"created_at_utc:TEXT!",
		"expires_at_utc:TEXT!",
		"decided_at_utc:TEXT",
	],
	archive_segments: [
		"segment_id:TEXT!",
		"log_id:TEXT!",
		"first_seq:INTEGER!",
		"last_seq:INTEGER!",
		"head_digest:TEXT!",
		"archive_sha256:TEXT!",
		"archive_rel_path:TEXT!",
		"checkpoint_json:TEXT!",
		"created_at_utc:TEXT!",
	],
	key_rotations: [
		"rotation_id:TEXT!",
		"role:TEXT!",
		"previous_key_id:TEXT!",
		"next_key_id:TEXT!",
		"rollover_digest:TEXT!",
		"rotated_at_utc:TEXT!",
	],
};

// "fromColumn->table.toColumn"
const FOREIGN_KEYS: Record<string, string[]> = {
	approvals: ["context_id->contexts.context_id"],
	operations: ["context_id->contexts.context_id"],
	continuations: ["context_id->contexts.context_id"],
	security_events: [
		"context_id->contexts.context_id",
		"log_id->audit_heads.log_id",
	],
	checkpoints: ["log_id->audit_heads.log_id"],
	approval_queue: ["context_id->contexts.context_id"],
	archive_segments: ["log_id->audit_heads.log_id"],
};

// Explicit (origin 'c') indexes: name -> table(columns).
const INDEXES: Record<string, string> = {
	approvals_context_expiry: "approvals(context_id,expires_at_utc)",
	operations_context: "operations(context_id,created_at_utc)",
	approval_queue_status_expiry: "approval_queue(status,expires_at_utc)",
};

const H64 = "a".repeat(64);
const NOW = "2026-11-24T00:00:00.000Z";

type Row = Record<string, unknown>;

const cleanups: Array<() => void> = [];

afterEach(() => {
	for (const cleanup of cleanups.splice(0).reverse()) cleanup();
});

function memoryDb(): DatabaseSync {
	const db = new DatabaseSync(":memory:");
	cleanups.push(() => db.close());
	return db;
}

function tempDir(): string {
	const dir = mkdtempSync(join(tmpdir(), "aegis-02-01-"));
	cleanups.push(() => rmSync(dir, { recursive: true, force: true }));
	return dir;
}

function migrated(): DatabaseSync {
	const db = memoryDb();
	migrate(db);
	return db;
}

function rows(db: DatabaseSync, sql: string, ...params: string[]): Row[] {
	return db.prepare(sql).all(...params) as Row[];
}

function pragmaValue(db: DatabaseSync, name: string): unknown {
	const row = db.prepare(`PRAGMA ${name}`).get() as Row;
	return Object.values(row)[0];
}

function userTableNames(db: DatabaseSync): string[] {
	return rows(
		db,
		"SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
	).map((r) => String(r.name));
}

function insertContext(db: DatabaseSync, id = "ctx-1", run = "run-1"): void {
	db.prepare(
		"INSERT INTO contexts(context_id,principal_id,agent_run_id,context_version,tainted,status,state_json,updated_at_utc) VALUES(?,?,?,?,?,?,?,?)",
	).run(id, "principal", run, 0, 0, "ACTIVE", "{}", NOW);
}

function insertHead(db: DatabaseSync, logId = "log-1"): void {
	db.prepare(
		"INSERT INTO audit_heads(log_id,last_seq,public_digest,private_hmac,mirrored_seq) VALUES(?,?,?,?,?)",
	).run(logId, 5, H64, H64, 3);
}

function insertApproval(
	db: DatabaseSync,
	nonce = "nonce-1",
	operationId: string | null = null,
	hash = H64,
	claims = "{}",
): void {
	db.prepare(
		"INSERT INTO approvals(nonce,context_id,arguments_sha256,claims_json,expires_at_utc,used_at_utc,operation_id) VALUES(?,?,?,?,?,?,?)",
	).run(nonce, "ctx-1", hash, claims, NOW, null, operationId);
}

function insertOperation(
	db: DatabaseSync,
	id = "op-1",
	status = "INTENT",
	requestIdJson = "1",
	contextId = "ctx-1",
): void {
	db.prepare(
		"INSERT INTO operations(operation_id,context_id,server_id,request_id_json,arguments_sha256,status,created_at_utc,completed_at_utc) VALUES(?,?,?,?,?,?,?,?)",
	).run(id, contextId, "srv", requestIdJson, H64, status, NOW, null);
}

function insertEvent(
	db: DatabaseSync,
	seq: number,
	eventId: string,
	logId = "log-1",
	digest = H64,
): void {
	db.prepare(
		"INSERT INTO security_events(log_id,seq,event_id,context_id,event_json,public_digest,private_hmac) VALUES(?,?,?,?,?,?,?)",
	).run(logId, seq, eventId, null, "{}", digest, H64);
}

describe("02-01 PRAGMA configuration", () => {
	it("applies foreign_keys, synchronous=FULL and busy_timeout on an in-memory DB", () => {
		const db = migrated();
		expect(pragmaValue(db, "foreign_keys")).toBe(1);
		expect(pragmaValue(db, "synchronous")).toBe(2);
		expect(pragmaValue(db, "busy_timeout")).toBe(2000);
		expect(pragmaValue(db, "journal_mode")).toBe("memory");
	});

	it("enables WAL with the same PRAGMAs on a file-backed DB", () => {
		const dir = tempDir();
		const db = openDatabase(join(dir, "state", "state.sqlite"));
		cleanups.push(() => db.close());
		migrate(db);
		expect(pragmaValue(db, "journal_mode")).toBe("wal");
		expect(pragmaValue(db, "foreign_keys")).toBe(1);
		expect(pragmaValue(db, "synchronous")).toBe(2);
		expect(pragmaValue(db, "busy_timeout")).toBe(2000);
	});

	it("keeps the DB file and its directory owner-only on POSIX", () => {
		const dir = tempDir();
		const stateDir = join(dir, "state");
		const file = join(stateDir, "state.sqlite");
		const db = openDatabase(file);
		cleanups.push(() => db.close());
		migrate(db);
		expect(existsSync(file)).toBe(true);
		if (process.platform !== "win32") {
			expect(statSync(stateDir).mode & 0o777).toBe(0o700);
			expect(statSync(file).mode & 0o777).toBe(0o600);
		}
	});

	it("refuses a pre-existing group/world-accessible directory on POSIX", () => {
		const dir = tempDir();
		const stateDir = join(dir, "open");
		mkdirSync(stateDir);
		chmodSync(stateDir, 0o755);
		const open = () => openDatabase(join(stateDir, "state.sqlite"));
		if (process.platform === "win32") {
			const db = open();
			cleanups.push(() => db.close());
			expect(existsSync(join(stateDir, "state.sqlite"))).toBe(true);
		} else {
			expect(open).toThrow(/owner-only|permission/i);
		}
	});
});

describe("02-01 schema shape", () => {
	it("creates exactly the 14 specified tables, all STRICT", () => {
		const db = migrated();
		expect(userTableNames(db)).toEqual(TABLES);
		const list = rows(db, "PRAGMA table_list").filter(
			(r) => r.type === "table" && !String(r.name).startsWith("sqlite_"),
		);
		expect(list).toHaveLength(14);
		for (const entry of list) expect(entry.strict, String(entry.name)).toBe(1);
	});

	for (const [table, expected] of Object.entries(COLUMNS)) {
		it(`defines exact columns for ${table}`, () => {
			const db = migrated();
			const actual = rows(db, `PRAGMA table_info(${table})`).map(
				(c) => `${c.name}:${c.type}${c.notnull === 1 ? "!" : ""}`,
			);
			expect(actual).toEqual(expected);
		});
	}

	it("defines exactly the specified foreign keys", () => {
		const db = migrated();
		for (const table of TABLES) {
			const actual = rows(db, `PRAGMA foreign_key_list(${table})`)
				.map((f) => `${f.from}->${f.table}.${f.to}`)
				.sort();
			expect(actual, table).toEqual((FOREIGN_KEYS[table] ?? []).sort());
		}
	});

	it("defines exactly the three explicit indexes with exact columns", () => {
		const db = migrated();
		const found: Record<string, string> = {};
		for (const table of TABLES) {
			for (const idx of rows(db, `PRAGMA index_list(${table})`)) {
				if (idx.origin !== "c") continue;
				const cols = rows(db, `PRAGMA index_info(${String(idx.name)})`)
					.map((c) => String(c.name))
					.join(",");
				found[String(idx.name)] = `${table}(${cols})`;
			}
		}
		expect(found).toEqual(INDEXES);
	});

	it("defines the specified unique constraints", () => {
		const db = migrated();
		const uniques = (table: string): string[] =>
			rows(db, `PRAGMA index_list(${table})`)
				.filter((i) => i.unique === 1 && i.origin !== "pk")
				.map((i) =>
					rows(db, `PRAGMA index_info(${String(i.name)})`)
						.map((c) => String(c.name))
						.join(","),
				)
				.sort();
		expect(uniques("contexts")).toEqual(["agent_run_id"]);
		expect(uniques("approvals")).toEqual(["operation_id"]);
		expect(uniques("security_events")).toEqual(["event_id"]);
		expect(uniques("checkpoints")).toEqual(["log_id,last_seq"]);
		expect(uniques("archive_segments")).toEqual(["log_id,first_seq,last_seq"]);
	});

	it("uses a composite primary key (log_id, seq) for security_events", () => {
		const db = migrated();
		const pk = rows(db, "PRAGMA table_info(security_events)")
			.filter((c) => Number(c.pk) > 0)
			.sort((a, b) => Number(a.pk) - Number(b.pk))
			.map((c) => String(c.name));
		expect(pk).toEqual(["log_id", "seq"]);
	});
});

describe("02-01 migration lifecycle", () => {
	it("writes exactly schema version 1 on first migration", () => {
		const db = memoryDb();
		const result = migrate(db, { nowUtc: () => NOW });
		expect(result).toBe(SCHEMA_VERSION);
		expect(SCHEMA_VERSION).toBe(1);
		expect(
			rows(db, "SELECT version, installed_at_utc FROM schema_version"),
		).toEqual([{ version: 1, installed_at_utc: NOW }]);
	});

	it("is idempotent and preserves existing data and the original install time", () => {
		const db = memoryDb();
		migrate(db, { nowUtc: () => NOW });
		insertContext(db);
		insertApproval(db);
		migrate(db, { nowUtc: () => "2027-01-01T00:00:00.000Z" });
		migrate(db);
		expect(rows(db, "SELECT context_id FROM contexts")).toEqual([
			{ context_id: "ctx-1" },
		]);
		expect(rows(db, "SELECT nonce FROM approvals")).toEqual([
			{ nonce: "nonce-1" },
		]);
		expect(
			rows(db, "SELECT version, installed_at_utc FROM schema_version"),
		).toEqual([{ version: 1, installed_at_utc: NOW }]);
		expect(userTableNames(db)).toEqual(TABLES);
	});

	it("persists across reopen of a file-backed DB", () => {
		const dir = tempDir();
		const file = join(dir, "state.sqlite");
		const first = openDatabase(file);
		migrate(first);
		insertContext(first);
		first.close();
		const second = openDatabase(file);
		cleanups.push(() => second.close());
		expect(migrate(second)).toBe(1);
		expect(rows(second, "SELECT context_id FROM contexts")).toHaveLength(1);
	});

	it("rejects an unsupported schema version without downgrading or altering the DB", () => {
		const db = memoryDb();
		db.exec(
			"CREATE TABLE schema_version (version INTEGER PRIMARY KEY, installed_at_utc TEXT NOT NULL) STRICT; INSERT INTO schema_version VALUES (2, '2030-01-01T00:00:00.000Z');",
		);
		expect(() => migrate(db)).toThrow(UnsupportedSchemaVersionError);
		expect(
			rows(db, "SELECT version, installed_at_utc FROM schema_version"),
		).toEqual([{ version: 2, installed_at_utc: "2030-01-01T00:00:00.000Z" }]);
		expect(userTableNames(db)).toEqual(["schema_version"]);
	});

	it("rejects an empty schema_version table instead of reinstalling", () => {
		const db = memoryDb();
		db.exec(
			"CREATE TABLE schema_version (version INTEGER PRIMARY KEY, installed_at_utc TEXT NOT NULL) STRICT;",
		);
		expect(() => migrate(db)).toThrow(UnsupportedSchemaVersionError);
		expect(userTableNames(db)).toEqual(["schema_version"]);
	});

	it("rejects multiple schema_version rows", () => {
		const db = memoryDb();
		db.exec(
			"CREATE TABLE schema_version (version INTEGER PRIMARY KEY, installed_at_utc TEXT NOT NULL) STRICT; INSERT INTO schema_version VALUES (1, 'a'), (2, 'b');",
		);
		expect(() => migrate(db)).toThrow(UnsupportedSchemaVersionError);
		expect(rows(db, "SELECT version FROM schema_version")).toHaveLength(2);
	});

	it("rejects a v1 DB that is missing required tables", () => {
		const db = migrated();
		db.exec("DROP TABLE key_rotations");
		expect(() => migrate(db)).toThrow(/key_rotations/);
		expect(userTableNames(db)).not.toContain("key_rotations");
	});

	it("rejects an unversioned DB that already holds foreign objects", () => {
		const db = memoryDb();
		db.exec(
			"CREATE TABLE contexts (x TEXT) STRICT; INSERT INTO contexts VALUES ('keep');",
		);
		expect(() => migrate(db)).toThrow(UnsupportedSchemaVersionError);
		expect(rows(db, "SELECT x FROM contexts")).toEqual([{ x: "keep" }]);
		expect(userTableNames(db)).toEqual(["contexts"]);
	});

	it("rolls back every table when the migration fails after the DDL ran", () => {
		const db = memoryDb();
		const failure = new Error("clock failure");
		expect(() =>
			migrate(db, {
				nowUtc: () => {
					throw failure;
				},
			}),
		).toThrow(failure);
		expect(userTableNames(db)).toEqual([]);
		expect(db.isTransaction).toBe(false);
		// A later migration with a working clock still succeeds from a clean slate.
		expect(migrate(db, { nowUtc: () => NOW })).toBe(1);
		expect(userTableNames(db)).toEqual(TABLES);
	});
});

describe("02-01 adversarial constraint rejection", () => {
	it("rejects malformed JSON in every json_valid column", () => {
		const db = migrated();
		insertContext(db);
		insertHead(db);
		expect(() =>
			db
				.prepare(
					"INSERT INTO contexts(context_id,principal_id,agent_run_id,context_version,tainted,status,state_json,updated_at_utc) VALUES('c2','p','r2',0,0,'ACTIVE','{broken',?)",
				)
				.run(NOW),
		).toThrow(/CHECK constraint/);
		expect(() => insertApproval(db, "n-bad", null, H64, "{broken")).toThrow(
			/CHECK constraint/,
		);
		expect(() => insertOperation(db, "op-bad", "INTENT", "{broken")).toThrow(
			/CHECK constraint/,
		);
		expect(() =>
			db
				.prepare(
					"INSERT INTO continuations(continuation_id,context_id,server_id,state_json,expires_at_utc) VALUES('k1','ctx-1','srv','nope',?)",
				)
				.run(NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO oauth_tokens(token_key,server_id,issuer_uri,audience,sealed_payload_json,expires_at_utc,updated_at_utc) VALUES('t','s','i','a','nope',?,?)",
				)
				.run(NOW, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO approval_queue(request_id,context_id,server_id,tool_name,arguments_sha256,request_json,status,created_at_utc,expires_at_utc) VALUES('q','ctx-1','s','t',?,'nope','PENDING',?,?)",
				)
				.run(H64, NOW, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO checkpoints(receipt_id,log_id,last_seq,head_digest,key_id,receipt_json,created_at_utc) VALUES('r','log-1',1,?,'k','nope',?)",
				)
				.run(H64, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO archive_segments(segment_id,log_id,first_seq,last_seq,head_digest,archive_sha256,archive_rel_path,checkpoint_json,created_at_utc) VALUES('s','log-1',1,2,?,?,'p','nope',?)",
				)
				.run(H64, H64, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO catalogs(cache_key,server_id,auth_fingerprint,revision,catalog_version,manifest_digest,effective_digest,snapshot_json,received_at_utc,expires_at_utc,status) VALUES('ck','s','f','2026-07-28',1,'m','e','nope',?,?,'APPROVED')",
				)
				.run(NOW, NOW),
		).toThrow(/CHECK constraint/);
		expect(() => insertEvent(db, 1, "evt-json")).not.toThrow();
		expect(() =>
			db
				.prepare(
					"INSERT INTO security_events(log_id,seq,event_id,context_id,event_json,public_digest,private_hmac) VALUES('log-1',2,'evt-bad',NULL,'nope',?,?)",
				)
				.run(H64, H64),
		).toThrow(/CHECK constraint/);
	});

	it("rejects out-of-enum status values", () => {
		const db = migrated();
		insertContext(db);
		expect(() =>
			db
				.prepare(
					"INSERT INTO contexts(context_id,principal_id,agent_run_id,context_version,tainted,status,state_json,updated_at_utc) VALUES('c2','p','r2',0,0,'ROGUE','{}',?)",
				)
				.run(NOW),
		).toThrow(/CHECK constraint/);
		expect(() => insertOperation(db, "op-x", "ROGUE")).toThrow(
			/CHECK constraint/,
		);
		expect(() =>
			db
				.prepare(
					"INSERT INTO catalogs(cache_key,server_id,auth_fingerprint,revision,catalog_version,manifest_digest,effective_digest,snapshot_json,received_at_utc,expires_at_utc,status) VALUES('ck','s','f','1999-01-01',1,'m','e','{}',?,?,'APPROVED')",
				)
				.run(NOW, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO catalogs(cache_key,server_id,auth_fingerprint,revision,catalog_version,manifest_digest,effective_digest,snapshot_json,received_at_utc,expires_at_utc,status) VALUES('ck','s','f','2025-11-25',1,'m','e','{}',?,?,'ROGUE')",
				)
				.run(NOW, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO approval_queue(request_id,context_id,server_id,tool_name,arguments_sha256,request_json,status,created_at_utc,expires_at_utc) VALUES('q','ctx-1','s','t',?,'{}','ROGUE',?,?)",
				)
				.run(H64, NOW, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO key_rotations(rotation_id,role,previous_key_id,next_key_id,rollover_digest,rotated_at_utc) VALUES('rot','ROGUE','a','b',?,?)",
				)
				.run(H64, NOW),
		).toThrow(/CHECK constraint/);
	});

	it("accepts every legal enum value", () => {
		const db = migrated();
		for (const [i, status] of [
			"ACTIVE",
			"CLOSED",
			"BLOCKED_RECOVERY",
		].entries()) {
			insertContext(db, `c-${i}`, `r-${i}`);
			db.prepare("UPDATE contexts SET status=? WHERE context_id=?").run(
				status,
				`c-${i}`,
			);
		}
		insertContext(db);
		for (const [i, status] of [
			"INTENT",
			"COMPLETED",
			"DENIED",
			"FAILED",
			"OUTCOME_UNKNOWN",
		].entries()) {
			insertOperation(db, `op-${i}`, status);
		}
		for (const [i, role] of [
			"publisher",
			"operator",
			"receipt",
			"approval",
			"log_hmac",
			"cache_hmac",
		].entries()) {
			db.prepare(
				"INSERT INTO key_rotations(rotation_id,role,previous_key_id,next_key_id,rollover_digest,rotated_at_utc) VALUES(?,?,?,?,?,?)",
			).run(`rot-${i}`, role, "a", "b", H64, NOW);
		}
		expect(rows(db, "SELECT count(*) AS n FROM operations")).toEqual([
			{ n: 5 },
		]);
		expect(rows(db, "SELECT count(*) AS n FROM key_rotations")).toEqual([
			{ n: 6 },
		]);
	});

	it("rejects hashes and digests of the wrong length in every length-checked column", () => {
		const db = migrated();
		insertContext(db);
		insertHead(db);
		const short = "a".repeat(63);
		const long = "a".repeat(65);
		expect(() => insertApproval(db, "n1", null, short)).toThrow(
			/CHECK constraint/,
		);
		expect(() => insertApproval(db, "n2", null, long)).toThrow(
			/CHECK constraint/,
		);
		expect(() =>
			db
				.prepare(
					"INSERT INTO operations(operation_id,context_id,server_id,request_id_json,arguments_sha256,status,created_at_utc) VALUES('o','ctx-1','s','1',?,'INTENT',?)",
				)
				.run(short, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO audit_heads(log_id,last_seq,public_digest,private_hmac,mirrored_seq) VALUES('h2',1,?,?,0)",
				)
				.run(short, H64),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO audit_heads(log_id,last_seq,public_digest,private_hmac,mirrored_seq) VALUES('h3',1,?,?,0)",
				)
				.run(H64, long),
		).toThrow(/CHECK constraint/);
		expect(() => insertEvent(db, 1, "e1", "log-1", short)).toThrow(
			/CHECK constraint/,
		);
		expect(() =>
			db
				.prepare(
					"INSERT INTO security_events(log_id,seq,event_id,event_json,public_digest,private_hmac) VALUES('log-1',1,'e2','{}',?,?)",
				)
				.run(H64, short),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO checkpoints(receipt_id,log_id,last_seq,head_digest,key_id,receipt_json,created_at_utc) VALUES('r','log-1',1,?,'k','{}',?)",
				)
				.run(short, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO approval_queue(request_id,context_id,server_id,tool_name,arguments_sha256,request_json,status,created_at_utc,expires_at_utc) VALUES('q','ctx-1','s','t',?,'{}','PENDING',?,?)",
				)
				.run(long, NOW, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO archive_segments(segment_id,log_id,first_seq,last_seq,head_digest,archive_sha256,archive_rel_path,checkpoint_json,created_at_utc) VALUES('s','log-1',1,2,?,?,'p','{}',?)",
				)
				.run(short, H64, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO archive_segments(segment_id,log_id,first_seq,last_seq,head_digest,archive_sha256,archive_rel_path,checkpoint_json,created_at_utc) VALUES('s','log-1',1,2,?,?,'p','{}',?)",
				)
				.run(H64, short, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO key_rotations(rotation_id,role,previous_key_id,next_key_id,rollover_digest,rotated_at_utc) VALUES('rot','operator','a','b',?,?)",
				)
				.run(short, NOW),
		).toThrow(/CHECK constraint/);
	});

	it("rejects orphan foreign keys for every referencing table", () => {
		const db = migrated();
		expect(() => insertApproval(db, "n-orphan")).toThrow(/FOREIGN KEY/);
		expect(() => insertOperation(db, "op-orphan")).toThrow(/FOREIGN KEY/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO continuations(continuation_id,context_id,server_id,state_json,expires_at_utc) VALUES('k','ghost','s','{}',?)",
				)
				.run(NOW),
		).toThrow(/FOREIGN KEY/);
		expect(() => insertEvent(db, 1, "e-orphan", "ghost-log")).toThrow(
			/FOREIGN KEY/,
		);
		expect(() =>
			db
				.prepare(
					"INSERT INTO checkpoints(receipt_id,log_id,last_seq,head_digest,key_id,receipt_json,created_at_utc) VALUES('r','ghost-log',1,?,'k','{}',?)",
				)
				.run(H64, NOW),
		).toThrow(/FOREIGN KEY/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO approval_queue(request_id,context_id,server_id,tool_name,arguments_sha256,request_json,status,created_at_utc,expires_at_utc) VALUES('q','ghost','s','t',?,'{}','PENDING',?,?)",
				)
				.run(H64, NOW, NOW),
		).toThrow(/FOREIGN KEY/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO archive_segments(segment_id,log_id,first_seq,last_seq,head_digest,archive_sha256,archive_rel_path,checkpoint_json,created_at_utc) VALUES('s','ghost-log',1,2,?,?,'p','{}',?)",
				)
				.run(H64, H64, NOW),
		).toThrow(/FOREIGN KEY/);
		expect(rows(db, "SELECT count(*) AS n FROM approvals")[0]).toEqual({
			n: 0,
		});
	});

	it("rejects deleting a referenced context", () => {
		const db = migrated();
		insertContext(db);
		insertOperation(db);
		expect(() =>
			db.exec("DELETE FROM contexts WHERE context_id='ctx-1'"),
		).toThrow(/FOREIGN KEY/);
	});

	it("rejects duplicate nonce, operation, event and agent run identifiers", () => {
		const db = migrated();
		insertContext(db);
		insertHead(db);
		insertOperation(db, "op-1");
		insertApproval(db, "nonce-1", "op-1");
		expect(() => insertApproval(db, "nonce-1")).toThrow(/UNIQUE|PRIMARY KEY/);
		expect(() => insertApproval(db, "nonce-2", "op-1")).toThrow(/UNIQUE/);
		expect(() => insertOperation(db, "op-1")).toThrow(/UNIQUE|PRIMARY KEY/);
		expect(() => insertContext(db, "ctx-2", "run-1")).toThrow(/UNIQUE/);
		insertEvent(db, 1, "evt-1");
		expect(() => insertEvent(db, 2, "evt-1")).toThrow(/UNIQUE/);
		expect(() => insertEvent(db, 1, "evt-other")).toThrow(/UNIQUE|PRIMARY KEY/);
	});

	it("allows several approvals without an operation_id (NULLs are distinct)", () => {
		const db = migrated();
		insertContext(db);
		insertApproval(db, "n-a");
		insertApproval(db, "n-b");
		expect(rows(db, "SELECT count(*) AS n FROM approvals")).toEqual([{ n: 2 }]);
	});

	it("allows only the singleton row 1 in writer_lease", () => {
		const db = migrated();
		const insert = (singleton: number) =>
			db
				.prepare(
					"INSERT INTO writer_lease(singleton,owner_id,fence,expires_at_utc) VALUES(?,?,?,?)",
				)
				.run(singleton, "owner", 1, NOW);
		expect(() => insert(2)).toThrow(/CHECK constraint/);
		expect(() => insert(0)).toThrow(/CHECK constraint/);
		expect(() => insert(1)).not.toThrow();
		expect(() => insert(1)).toThrow(/UNIQUE|PRIMARY KEY/);
		expect(() =>
			db.prepare("UPDATE writer_lease SET fence=0 WHERE singleton=1").run(),
		).toThrow(/CHECK constraint/);
	});

	it("rejects invalid sequence numbers and counters", () => {
		const db = migrated();
		insertContext(db);
		insertHead(db);
		expect(() => insertEvent(db, 0, "e-zero")).toThrow(/CHECK constraint/);
		expect(() => insertEvent(db, -1, "e-neg")).toThrow(/CHECK constraint/);
		const head = (id: string, last: number, mirrored: number) =>
			db
				.prepare(
					"INSERT INTO audit_heads(log_id,last_seq,public_digest,private_hmac,mirrored_seq) VALUES(?,?,?,?,?)",
				)
				.run(id, last, H64, H64, mirrored);
		expect(() => head("h-neg", -1, 0)).toThrow(/CHECK constraint/);
		expect(() => head("h-mirror-neg", 1, -1)).toThrow(/CHECK constraint/);
		expect(() => head("h-ahead", 2, 3)).toThrow(/CHECK constraint/);
		expect(() => head("h-ok", 3, 3)).not.toThrow();
		expect(() =>
			db
				.prepare(
					"INSERT INTO contexts(context_id,principal_id,agent_run_id,context_version,tainted,status,state_json,updated_at_utc) VALUES('c2','p','r2',-1,0,'ACTIVE','{}',?)",
				)
				.run(NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO contexts(context_id,principal_id,agent_run_id,context_version,tainted,status,state_json,updated_at_utc) VALUES('c3','p','r3',0,2,'ACTIVE','{}',?)",
				)
				.run(NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO continuations(continuation_id,context_id,server_id,state_json,expires_at_utc,consumed) VALUES('k','ctx-1','s','{}',?,2)",
				)
				.run(NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO catalogs(cache_key,server_id,auth_fingerprint,revision,catalog_version,manifest_digest,effective_digest,snapshot_json,received_at_utc,expires_at_utc,status) VALUES('ck','s','f','2026-07-28',0,'m','e','{}',?,?,'APPROVED')",
				)
				.run(NOW, NOW),
		).toThrow(/CHECK constraint/);
		expect(() =>
			db
				.prepare(
					"INSERT INTO checkpoints(receipt_id,log_id,last_seq,head_digest,key_id,receipt_json,created_at_utc) VALUES('r','log-1',0,?,'k','{}',?)",
				)
				.run(H64, NOW),
		).toThrow(/CHECK constraint/);
		const segment = (id: string, first: number, last: number) =>
			db
				.prepare(
					"INSERT INTO archive_segments(segment_id,log_id,first_seq,last_seq,head_digest,archive_sha256,archive_rel_path,checkpoint_json,created_at_utc) VALUES(?,'log-1',?,?,?,?,'p','{}',?)",
				)
				.run(id, first, last, H64, H64, NOW);
		expect(() => segment("s0", 0, 1)).toThrow(/CHECK constraint/);
		expect(() => segment("s-inv", 5, 4)).toThrow(/CHECK constraint/);
		expect(() => segment("s-ok", 1, 1)).not.toThrow();
		expect(() => segment("s-dup", 1, 1)).toThrow(/UNIQUE/);
	});

	it("rejects values of the wrong storage type under STRICT", () => {
		const db = migrated();
		expect(() =>
			db
				.prepare(
					"INSERT INTO contexts(context_id,principal_id,agent_run_id,context_version,tainted,status,state_json,updated_at_utc) VALUES('c','p','r','not-a-number',0,'ACTIVE','{}',?)",
				)
				.run(NOW),
		).toThrow(/INTEGER|datatype/i);
	});

	it("applies column defaults for continuations.consumed", () => {
		const db = migrated();
		insertContext(db);
		db.prepare(
			"INSERT INTO continuations(continuation_id,context_id,server_id,state_json,expires_at_utc) VALUES('k','ctx-1','s','{}',?)",
		).run(NOW);
		expect(rows(db, "SELECT consumed FROM continuations")).toEqual([
			{ consumed: 0 },
		]);
	});
});
