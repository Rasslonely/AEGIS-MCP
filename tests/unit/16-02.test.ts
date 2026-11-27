import { spawnSync } from "node:child_process";
import {
	appendFileSync,
	chmodSync,
	existsSync,
	mkdirSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	afterAll,
	afterEach,
	beforeAll,
	describe,
	expect,
	it,
	vi,
} from "vitest";
import type {
	AgentExecutionContext,
	Clock,
} from "../../packages/core/src/contracts.js";
import type { AuditRequest } from "../../packages/host/src/approvals.js";
import { AuditChain } from "../../packages/host/src/audit.js";
import { type CliIo, EXIT } from "../../packages/host/src/cli.js";
import { KeyTrustStore } from "../../packages/host/src/keys.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	mirrorPathFor,
	OPS_SUBCOMMANDS,
	type OpsOptions,
	parseOpsArgv,
	runOpsCli,
} from "../../packages/host/src/ops-cli.js";
import { fileMirrorIO } from "../../packages/host/src/recovery.js";
import {
	installService,
	renderServiceDefinition,
	SERVICE_LABEL,
	type ServicePlatform,
	type ServiceSpec,
	uninstallService,
	validateServiceSpec,
} from "../../packages/host/src/service-manager.js";
import {
	acquireLease,
	releaseLease,
	SqliteStateRepository,
} from "../../packages/host/src/store.js";

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

/* ------------------------------------------------------------------ */
/* Real resources only: real temp directories, real SQLite files, real */
/* key stores, real ACLs, real loopback sockets. Nothing is mocked.     */
/* ------------------------------------------------------------------ */

const T0 = Date.parse("2026-11-26T08:00:00.000Z");
let nowMs = T0;
const clock: Clock = {
	nowUtc: () => new Date(nowMs).toISOString(),
	monotonicMs: () => nowMs,
};
const LOG_ID = "5b0d1a4e-6a53-4c1e-9d3b-0f6f7a1c2d3e";
const ZERO = "0".repeat(64);
const SECRET_MARKER = "sk-live-SECRET-MARKER-9f8e7d6c5b4a";

const scratch: string[] = [];
afterAll(() => {
	for (const dir of scratch.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

function scratchDir(): string {
	const dir = mkdtempSync(join(tmpdir(), "aegis-16-02-"));
	scratch.push(dir);
	return dir;
}

interface Captured {
	io: CliIo;
	out: () => string;
	err: () => string;
}

async function* emptyStdin(): AsyncGenerator<Uint8Array> {
	// No input: the ops CLI never reads stdin.
}

function capture(
	env: Record<string, string | undefined>,
	homedir: string,
): Captured {
	let stdout = "";
	let stderr = "";
	const io: CliIo = {
		env,
		homedir,
		stdin: emptyStdin(),
		stdout: {
			write: (text) => {
				stdout += text;
			},
		},
		stderr: {
			write: (text) => {
				stderr += text;
			},
		},
		interactive: false,
		readLine: async () => null,
	};
	return { io, out: () => stdout, err: () => stderr };
}

async function ops(
	argv: string[],
	env: Record<string, string | undefined>,
	homedir: string,
	options: OpsOptions = { clock },
): Promise<{ code: number; out: string; err: string }> {
	const cap = capture(env, homedir);
	const code = await runOpsCli(argv, cap.io, options);
	return { code, out: cap.out(), err: cap.err() };
}

/* ------------------------------------------------------------------ */
/* service-manager                                                     */
/* ------------------------------------------------------------------ */

const POSIX_SPEC: ServiceSpec = {
	platform: "linux",
	nodePath: "/usr/bin/node",
	entrypoint: "/opt/aegis mcp/cli.js",
	profilePath: "/home/dev user/profile.json",
	aegisHome: "/home/dev user/.aegis-mcp",
	userHome: "/home/dev user",
	env: { AEGIS_TRUST_MODE: "STRICT", AEGIS_HTTP_PORT: "4317" },
};

const WINDOWS_SPEC: ServiceSpec = {
	platform: "win32",
	nodePath: "C:\\Program Files\\nodejs\\node.exe",
	entrypoint: "C:\\Program Files\\AEGIS MCP\\cli.js",
	profilePath: "C:\\Users\\Dev User\\profile.json",
	aegisHome: "C:\\Users\\Dev User\\.aegis-mcp",
	userHome: "C:\\Users\\Dev User",
	env: { AEGIS_TRUST_MODE: "STRICT" },
};

const DARWIN_SPEC: ServiceSpec = {
	platform: "darwin",
	nodePath: "/usr/local/bin/node",
	entrypoint: "/usr/local/lib/aegis/cli.js",
	profilePath: "/Users/dev/profile.json",
	aegisHome: "/Users/dev/.aegis-mcp",
	userHome: "/Users/dev",
	env: { AEGIS_OS_SANDBOX_MODE: "AUTO" },
};

function codeOfThrown(action: () => unknown): string {
	try {
		action();
	} catch (error) {
		return (error as { code?: string }).code ?? "NO_CODE";
	}
	return "DID_NOT_THROW";
}

describe("16-02 service-manager: systemd user unit", () => {
	const unit = renderServiceDefinition(POSIX_SPEC).files[0];

	it("emits an absolute, quoted ExecStart and a user-level install target", () => {
		expect(unit?.path).toBe(
			"/home/dev user/.config/systemd/user/aegis-mcp.service",
		);
		const text = unit?.content ?? "";
		expect(text).toContain(
			'ExecStart="/usr/bin/node" "/opt/aegis mcp/cli.js" "serve" "--profile" "/home/dev user/profile.json"',
		);
		expect(text).toContain("WorkingDirectory=/home/dev user/.aegis-mcp");
		expect(text).toContain(
			'Environment="AEGIS_HOME=/home/dev user/.aegis-mcp"',
		);
		expect(text).toContain("WantedBy=default.target");
	});

	it("escapes systemd specifiers and dollar expansion", () => {
		const text =
			renderServiceDefinition({
				...POSIX_SPEC,
				entrypoint: "/opt/100%/a$b/cli.js",
			}).files[0]?.content ?? "";
		expect(text).toContain('"/opt/100%%/a$$b/cli.js"');
	});

	it("activates through absolute systemctl binaries only", () => {
		const definition = renderServiceDefinition(POSIX_SPEC);
		for (const command of [
			...definition.activation,
			...definition.deactivation,
		]) {
			expect(command.executable.startsWith("/")).toBe(true);
		}
	});
});

describe("16-02 service-manager: launchd plist", () => {
	it("emits ProgramArguments with absolute paths and an XML-escaped dict", () => {
		const definition = renderServiceDefinition(
			{ ...DARWIN_SPEC, entrypoint: "/Users/dev/a&b <x>/cli.js" },
			{ uid: 501 },
		);
		const plist = definition.files[0];
		expect(plist?.path).toBe(
			`/Users/dev/Library/LaunchAgents/${SERVICE_LABEL}.plist`,
		);
		const text = plist?.content ?? "";
		expect(text).toContain("<string>/usr/local/bin/node</string>");
		expect(text).toContain(
			"<string>/Users/dev/a&amp;b &lt;x&gt;/cli.js</string>",
		);
		expect(text).toContain("<key>AEGIS_HOME</key>");
		expect(definition.activation[0]?.args).toEqual([
			"bootstrap",
			"gui/501",
			plist?.path,
		]);
	});
});

describe("16-02 service-manager: Windows scheduled task", () => {
	const definition = renderServiceDefinition(WINDOWS_SPEC, {
		systemRoot: "C:\\Windows",
	});
	const task = definition.files.find((file) => file.role === "definition");
	const env = definition.files.find((file) => file.role === "environment");

	it("emits UTF-16 task XML with an absolute command and quoted arguments", () => {
		expect(task?.encoding).toBe("utf16le");
		const text = task?.content ?? "";
		expect(text).toContain(
			"<Command>C:\\Program Files\\nodejs\\node.exe</Command>",
		);
		expect(text).toContain("&quot;C:\\Program Files\\AEGIS MCP\\cli.js&quot;");
		expect(text).toContain(
			"<WorkingDirectory>C:\\Users\\Dev User\\.aegis-mcp</WorkingDirectory>",
		);
		expect(text).toContain("<RunLevel>LeastPrivilege</RunLevel>");
		expect(definition.activation[0]?.executable).toBe(
			"C:\\Windows\\System32\\schtasks.exe",
		);
	});

	it("carries environment through a single-quoted Node env file", () => {
		expect(env?.content).toContain(
			"AEGIS_HOME='C:\\Users\\Dev User\\.aegis-mcp'",
		);
		expect(env?.content).toContain("AEGIS_TRUST_MODE='STRICT'");
	});
});

describe("16-02 service-manager: rejection of unsafe input", () => {
	const reject = (spec: ServiceSpec): string =>
		codeOfThrown(() => validateServiceSpec(spec));

	it("rejects relative and traversing paths on every platform", () => {
		expect(reject({ ...POSIX_SPEC, nodePath: "node" })).toBe(
			"PATH_NOT_ABSOLUTE",
		);
		expect(
			reject({ ...POSIX_SPEC, aegisHome: "/home/dev/../root/.aegis" }),
		).toBe("PATH_UNSAFE");
		expect(reject({ ...POSIX_SPEC, entrypoint: "./cli.js" })).toBe(
			"PATH_NOT_ABSOLUTE",
		);
		expect(reject({ ...WINDOWS_SPEC, entrypoint: "cli.js" })).toBe(
			"PATH_NOT_ABSOLUTE",
		);
		expect(
			reject({ ...WINDOWS_SPEC, aegisHome: "C:\\Users\\Dev\\..\\Admin\\.a" }),
		).toBe("PATH_UNSAFE");
		expect(
			reject({ ...WINDOWS_SPEC, nodePath: "\\\\server\\share\\node.exe" }),
		).toBe("PATH_NOT_ABSOLUTE");
	});

	it("rejects quotes, control characters and shell or XML metacharacters", () => {
		expect(reject({ ...POSIX_SPEC, aegisHome: '/home/a"b/.aegis' })).toBe(
			"PATH_UNSAFE",
		);
		expect(
			reject({ ...POSIX_SPEC, profilePath: "/home/a\nExecStart=/bin/sh" }),
		).toBe("PATH_UNSAFE");
		expect(reject({ ...WINDOWS_SPEC, aegisHome: 'C:\\Users\\"Dev"\\.a' })).toBe(
			"PATH_UNSAFE",
		);
		expect(
			reject({ ...WINDOWS_SPEC, aegisHome: "C:\\Users\\a&b\\.aegis" }),
		).toBe("PATH_UNSAFE");
		expect(
			reject({ ...WINDOWS_SPEC, aegisHome: "C:\\%APPDATA%\\.aegis" }),
		).toBe("PATH_UNSAFE");
		expect(reject({ ...POSIX_SPEC, aegisHome: "/home/dev\\x/.aegis" })).toBe(
			"PATH_UNSAFE",
		);
	});

	it("rejects non-allowlisted and unsafe environment values", () => {
		expect(
			reject({ ...POSIX_SPEC, env: { AEGIS_HTTP_TOKEN_FILE: "/tmp/token" } }),
		).toBe("ENV_NOT_ALLOWED");
		expect(
			reject({
				...POSIX_SPEC,
				env: { AEGIS_OTLP_ENDPOINT: `https://user:${SECRET_MARKER}@host/v1` },
			}),
		).toBe("ENV_NOT_ALLOWED");
		expect(
			reject({
				...POSIX_SPEC,
				env: { AEGIS_TRUST_MODE: "STRICT\nExecStartPre=/bin/sh" },
			}),
		).toBe("ENV_VALUE_UNSAFE");
		expect(
			reject({ ...POSIX_SPEC, platform: "plan9" as ServicePlatform }),
		).toBe("INVALID_PLATFORM");
	});

	it("never embeds secrets from unrelated environment variables", () => {
		for (const spec of [POSIX_SPEC, WINDOWS_SPEC, DARWIN_SPEC]) {
			const rendered = renderServiceDefinition(
				{
					...spec,
					env: {
						...spec.env,
						OPENAI_API_KEY: SECRET_MARKER,
						AEGIS_BEARER: undefined,
					},
				},
				{ uid: 1, systemRoot: "C:\\Windows" },
			);
			for (const file of rendered.files) {
				expect(file.content).not.toContain(SECRET_MARKER);
				expect(file.content.toLowerCase()).not.toContain("bearer");
			}
		}
	});
});

describe("16-02 service-manager: install and uninstall on disk", () => {
	it("writes definitions for the native platform and removes them", () => {
		const base = scratchDir();
		const platform = process.platform as ServicePlatform;
		if (!["win32", "linux", "darwin"].includes(platform)) return;
		const sep = platform === "win32" ? "\\" : "/";
		const spec: ServiceSpec = {
			platform,
			nodePath: process.execPath,
			entrypoint: join(base, "cli.js"),
			profilePath: join(base, "profile.json"),
			aegisHome: join(base, `aegis home`),
			userHome: join(base, "user home"),
			env: { AEGIS_TRUST_MODE: "STRICT" },
		};
		const result = installService(spec, { activate: false });
		expect(result.activated).toBe(false);
		for (const path of result.files) {
			expect(existsSync(path)).toBe(true);
			expect(path.includes(sep)).toBe(true);
		}
		if (platform === "win32") {
			const raw = readFileSync(
				result.files.find((p) => p.endsWith(".xml")) ?? "",
			);
			expect(raw[0]).toBe(0xff);
			expect(raw[1]).toBe(0xfe);
		}
		const removed = uninstallService(spec, { activate: false });
		for (const path of removed.removed) expect(existsSync(path)).toBe(false);
	});

	it("refuses activation for a foreign platform", () => {
		const foreign = process.platform === "linux" ? "win32" : "linux";
		const spec = foreign === "linux" ? POSIX_SPEC : WINDOWS_SPEC;
		expect(codeOfThrown(() => installService(spec, { activate: true }))).toBe(
			"ACTIVATION_UNAVAILABLE",
		);
	});
});

/* ------------------------------------------------------------------ */
/* ops-cli grammar                                                     */
/* ------------------------------------------------------------------ */

describe("16-02 ops-cli: closed grammar", () => {
	const base = scratchDir();
	const env = { AEGIS_HOME: join(base, "never-used") };

	it("exposes exactly the eight subcommands", () => {
		expect([...OPS_SUBCOMMANDS]).toEqual([
			"console",
			"rotate-key",
			"archive",
			"backup",
			"restore",
			"oauth-login",
			"service",
			"doctor",
		]);
	});

	it("rejects unknown flags, extra operands and control characters with USAGE", async () => {
		const cases: string[][] = [
			[],
			["serve"],
			["console", "--port", "4318"],
			["console", "extra"],
			["doctor", "--bogus", "x"],
			["doctor", "extra"],
			["doctor", "--log", LOG_ID, "--log", LOG_ID],
			["doctor", "--log", "not-a-uuid"],
			["backup", "--id", "a\u0000b"],
			["backup", "--id", "a\nb"],
			["backup", "--id"],
			["backup", "--id", "-x"],
			["backup", "--id", "a;b"],
			["restore"],
			["restore", "--backup-id", "x", "extra"],
			["archive"],
			["archive", "--log", LOG_ID, "--force", "--force"],
			["archive", "--log", LOG_ID, "--force=1"],
			["rotate-key", "--role", "operator"],
			[
				"rotate-key",
				"--role",
				"bogus",
				"--previous-key-id",
				"a",
				"--log",
				LOG_ID,
			],
			["oauth-login"],
			["oauth-login", "--profile", "p.json", "--token", "x"],
			["service"],
			["service", "launch", "--profile", "/p"],
			["service", "print"],
			["service", "print", "--profile", "/p", "extra"],
		];
		for (const argv of cases) {
			const result = await ops(argv, env, base);
			expect(result.code, JSON.stringify(argv)).toBe(EXIT.USAGE);
			expect(result.out).toBe("");
		}
		expect(existsSync(join(base, "never-used"))).toBe(false);
	});

	it("rejects an unknown flag on every subcommand", () => {
		for (const name of OPS_SUBCOMMANDS) {
			const argv =
				name === "service"
					? [name, "print", "--zzz", "x"]
					: [name, "--zzz", "x"];
			expect(() => parseOpsArgv(argv), name).toThrowError();
		}
	});

	it("parses a valid command into options and switches", () => {
		const parsed = parseOpsArgv(["archive", "--log", LOG_ID, "--force"]);
		expect(parsed.command).toBe("archive");
		expect(parsed.options.log).toBe(LOG_ID);
		expect(parsed.switches.has("force")).toBe(true);
	});
});

/* ------------------------------------------------------------------ */
/* Worlds with real keys, SQLite and audit chain                       */
/* ------------------------------------------------------------------ */

interface World {
	base: string;
	home: string;
	env: Record<string, string>;
}

async function createWorld(options: { database: boolean }): Promise<World> {
	const base = scratchDir();
	const home = join(base, "aegis home");
	await KeyTrustStore.open({ aegisHome: home }).init();
	if (options.database) {
		const db = openDatabase(join(home, "state.sqlite"));
		migrate(db, clock);
		db.close();
	}
	return {
		base,
		home,
		env: { AEGIS_HOME: home, AEGIS_KEYCHAIN_BACKEND: "FILE_ACL" },
	};
}

function context(): AgentExecutionContext {
	return {
		contextId: "ctx-0001",
		principalId: "principal-1",
		agentRunId: "run-0001",
		protocolRevision: "2026-07-28",
		trustState: "CLEAN",
		tainted: false,
		privateDataSeen: false,
		activeHandles: {},
		provenanceChain: [],
		grantedCapabilities: ["tools:read"],
		policyVersion: "policy-v1",
		contextVersion: 0,
		status: "ACTIVE",
	};
}

const request = (operationId: string): AuditRequest => ({
	operationId,
	contextId: "ctx-0001",
	agentRunId: "run-0001",
	serverId: "server-a",
	method: "tools/call",
	name: "read_file",
	payloadSha256: "a".repeat(64),
	decision: "ALLOW",
	reason: "POLICY_ALLOW",
	occurredAtUtc: new Date(T0).toISOString(),
});

/** Appends audit events to SQLite and, optionally, to the real JSONL mirror. */
async function seedAudit(
	world: World,
	count: number,
	mirrored: number,
): Promise<void> {
	const db = openDatabase(join(world.home, "state.sqlite"));
	try {
		const lease = acquireLease(db, clock, "owner-16-02-seed");
		db.prepare(
			"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
		).run(LOG_ID, ZERO, ZERO);
		const repo = new SqliteStateRepository(db, clock, () => ({
			ownerId: lease.ownerId,
			fence: lease.fence,
		}));
		await repo.createContext(context());
		const chain = AuditChain.open({ db, logId: LOG_ID, aegisHome: world.home });
		try {
			const mirrorPath = mirrorPathFor(world.home, LOG_ID);
			mkdirSync(join(world.home, "mirror"), { recursive: true });
			const mirror = fileMirrorIO(mirrorPath);
			for (let i = 1; i <= count; i += 1) {
				const prepared = await chain.prepare(request(`op-${i}`));
				await repo.appendEvent(prepared.event, prepared);
				if (i <= mirrored) {
					mirror.append(Buffer.from(chain.mirrorLine(prepared), "utf8"));
					db.prepare(
						"UPDATE audit_heads SET mirrored_seq = ? WHERE log_id = ?",
					).run(i, LOG_ID);
				}
			}
		} finally {
			chain.close();
		}
		releaseLease(db, lease);
	} finally {
		db.close();
	}
}

function makeTrustFilePermissive(home: string): void {
	const file = join(home, "trust", "receipt.pkcs8");
	if (process.platform === "win32") {
		const result = spawnSync("icacls", [file, "/grant", "*S-1-1-0:R"], {
			shell: false,
			encoding: "utf8",
		});
		expect(result.status).toBe(0);
	} else {
		chmodSync(file, 0o644);
	}
}

/* ------------------------------------------------------------------ */
/* doctor                                                              */
/* ------------------------------------------------------------------ */

describe("16-02 ops-cli: doctor fails closed", () => {
	it("reports healthy for a fresh, correctly protected home", async () => {
		const world = await createWorld({ database: true });
		const result = await ops(["doctor"], world.env, world.base);
		expect(result.err).toBe("");
		expect(result.out).toContain("doctor trust OK");
		expect(result.out).toContain("doctor database OK");
		expect(result.out).toContain("doctor healthy");
		expect(result.code).toBe(EXIT.OK);
		expect(result.out).not.toContain(world.home);
	});

	it("is unhealthy when a trust key file has permissive access (0644 or Everyone)", async () => {
		const world = await createWorld({ database: true });
		makeTrustFilePermissive(world.home);
		const result = await ops(["doctor"], world.env, world.base);
		expect(result.code).not.toBe(EXIT.OK);
		expect(result.out).toContain("doctor trust FAIL");
		expect(result.out).toContain("doctor unhealthy");
		expect(result.out).not.toContain("doctor healthy");
	});

	it("is unhealthy when the database has no valid schema", async () => {
		const world = await createWorld({ database: false });
		const db = openDatabase(join(world.home, "state.sqlite"));
		db.close();
		const result = await ops(["doctor"], world.env, world.base);
		expect(result.code).not.toBe(EXIT.OK);
		expect(result.out).toContain("doctor database FAIL");
		expect(result.out).toContain(
			"doctor audit FAIL SKIPPED_DATABASE_UNHEALTHY",
		);
	});

	it("is unhealthy when the database file is missing", async () => {
		const world = await createWorld({ database: false });
		const result = await ops(["doctor"], world.env, world.base);
		expect(result.code).not.toBe(EXIT.OK);
		expect(result.out).toContain("doctor database FAIL DB_MISSING");
	});

	it("is unhealthy when the home was never initialized", async () => {
		const base = scratchDir();
		const result = await ops(
			["doctor"],
			{ AEGIS_HOME: join(base, "empty-home") },
			base,
		);
		expect(result.code).not.toBe(EXIT.OK);
		expect(result.out).toContain("doctor trust FAIL");
	});

	it("passes with a fully mirrored audit chain", async () => {
		const world = await createWorld({ database: true });
		await seedAudit(world, 3, 3);
		const result = await ops(
			["doctor", "--log", LOG_ID],
			world.env,
			world.base,
		);
		expect(result.out).toContain("doctor audit OK logs=1");
		expect(result.code).toBe(EXIT.OK);
	});

	it("is unhealthy when the audit mirror lags behind SQLite", async () => {
		const world = await createWorld({ database: true });
		await seedAudit(world, 3, 2);
		const result = await ops(["doctor"], world.env, world.base);
		expect(result.code).not.toBe(EXIT.OK);
		expect(result.out).toContain("doctor audit FAIL MIRROR_LAGS");
	});

	it("is unhealthy when the mirror file is shorter than its recorded head", async () => {
		const world = await createWorld({ database: true });
		await seedAudit(world, 3, 3);
		const mirrorPath = mirrorPathFor(world.home, LOG_ID);
		const lines = readFileSync(mirrorPath, "utf8").split("\n").filter(Boolean);
		writeFileSync(mirrorPath, `${lines.slice(0, 2).join("\n")}\n`);
		const result = await ops(["doctor"], world.env, world.base);
		expect(result.code).not.toBe(EXIT.OK);
		expect(result.out).toContain("doctor audit FAIL MIRROR_LAGS");
	});

	it("is unhealthy when the mirror ends in a truncated line", async () => {
		const world = await createWorld({ database: true });
		await seedAudit(world, 2, 2);
		appendFileSync(mirrorPathFor(world.home, LOG_ID), '{"event":{"seq":3');
		const result = await ops(["doctor"], world.env, world.base);
		expect(result.code).not.toBe(EXIT.OK);
		expect(result.out).toContain("doctor audit FAIL MIRROR_TRUNCATED");
	});

	it("never prints key material or paths", async () => {
		const world = await createWorld({ database: true });
		makeTrustFilePermissive(world.home);
		const result = await ops(["doctor"], world.env, world.base);
		const text = `${result.out}${result.err}`;
		expect(text).not.toContain(world.home);
		expect(text).not.toContain(world.base);
	});
});

/* ------------------------------------------------------------------ */
/* backup and restore                                                  */
/* ------------------------------------------------------------------ */

describe("16-02 ops-cli: backup and restore", () => {
	it("creates a verified backup and restores it over a changed database", async () => {
		const world = await createWorld({ database: true });
		const made = await ops(
			["backup", "--id", "nightly-1"],
			world.env,
			world.base,
		);
		expect(made.code).toBe(EXIT.OK);
		expect(made.out).toContain("backup created id=nightly-1");
		const dir = join(world.home, "backups");
		expect(readdirSync(dir).sort()).toEqual([
			"nightly-1.manifest.json",
			"nightly-1.sqlite",
		]);

		const db = openDatabase(join(world.home, "state.sqlite"));
		db.exec("CREATE TABLE marker_after_backup (x INTEGER)");
		db.close();

		const restored = await ops(
			["restore", "--backup-id", "nightly-1"],
			world.env,
			world.base,
		);
		expect(restored.code).toBe(EXIT.OK);
		const after = openDatabase(join(world.home, "state.sqlite"));
		try {
			const row = after
				.prepare(
					"SELECT COUNT(*) AS n FROM sqlite_master WHERE name = 'marker_after_backup'",
				)
				.get();
			expect(Number(row?.n)).toBe(0);
		} finally {
			after.close();
		}
	});

	it("rejects restore ids that traverse out of the backup directory", async () => {
		const world = await createWorld({ database: true });
		await ops(["backup", "--id", "keep"], world.env, world.base);
		const outside = join(world.home, "outside.sqlite");
		writeFileSync(outside, "x");
		const attempts = [
			"..",
			"../outside",
			"..\\outside",
			"../../etc/passwd",
			"keep/../../outside",
			"/abs/path",
			"C:\\abs\\path",
			".hidden",
		];
		for (const id of attempts) {
			const result = await ops(
				["restore", "--backup-id", id],
				world.env,
				world.base,
			);
			expect(result.code, id).toBe(EXIT.USAGE);
			expect(result.out).toBe("");
		}
		expect(readFileSync(outside, "utf8")).toBe("x");
	});

	it("fails with OPERATIONAL when the named backup does not exist", async () => {
		const world = await createWorld({ database: true });
		const result = await ops(
			["restore", "--backup-id", "ghost"],
			world.env,
			world.base,
		);
		expect(result.code).toBe(EXIT.OPERATIONAL);
		expect(result.err).toContain("BACKUP_NOT_FOUND");
	});

	it("refuses a backup whose bytes no longer match the manifest", async () => {
		const world = await createWorld({ database: true });
		await ops(["backup", "--id", "tampered"], world.env, world.base);
		appendFileSync(join(world.home, "backups", "tampered.sqlite"), "tamper");
		const result = await ops(
			["restore", "--backup-id", "tampered"],
			world.env,
			world.base,
		);
		expect(result.code).toBe(EXIT.OPERATIONAL);
	});

	it("reports NOT_INITIALIZED for backup without a database", async () => {
		const world = await createWorld({ database: false });
		const result = await ops(["backup"], world.env, world.base);
		expect(result.code).toBe(EXIT.OPERATIONAL);
		expect(result.err).toContain("NOT_INITIALIZED");
	});
});

/* ------------------------------------------------------------------ */
/* archive, rotate-key, oauth-login                                    */
/* ------------------------------------------------------------------ */

describe("16-02 ops-cli: archive, rotate-key and oauth-login", () => {
	it("archives a forced segment with the receipt key and shrinks the mirror", async () => {
		const world = await createWorld({ database: true });
		await seedAudit(world, 6, 6);
		const result = await ops(
			["archive", "--log", LOG_ID, "--force"],
			world.env,
			world.base,
		);
		expect(result.err).toBe("");
		expect(result.out).toContain("archive rotated");
		expect(result.code).toBe(EXIT.OK);
		const db = openDatabase(join(world.home, "state.sqlite"));
		try {
			const row = db
				.prepare("SELECT COUNT(*) AS n FROM archive_segments")
				.get();
			expect(Number(row?.n)).toBe(1);
		} finally {
			db.close();
		}
		const doctor = await ops(["doctor"], world.env, world.base);
		expect(doctor.out).toContain("doctor audit OK");
		expect(doctor.code).toBe(EXIT.OK);
	});

	it("does not rotate below the threshold without --force", async () => {
		const world = await createWorld({ database: true });
		await seedAudit(world, 3, 3);
		const result = await ops(
			["archive", "--log", LOG_ID],
			world.env,
			world.base,
		);
		expect(result.out).toContain("archive not needed");
		expect(result.code).toBe(EXIT.OK);
	});

	it("rejects an out-of-range archive threshold", async () => {
		const world = await createWorld({ database: true });
		const result = await ops(
			["archive", "--log", LOG_ID],
			{
				...world.env,
				AEGIS_ARCHIVE_THRESHOLD_MB: "1",
			},
			world.base,
		);
		expect(result.code).toBe(EXIT.USAGE);
	});

	it("rotate-key fails closed without an audit head and leaks nothing", async () => {
		const world = await createWorld({ database: true });
		const result = await ops(
			[
				"rotate-key",
				"--role",
				"operator",
				"--previous-key-id",
				"b".repeat(64),
				"--log",
				LOG_ID,
			],
			world.env,
			world.base,
		);
		expect(result.code).toBe(EXIT.OPERATIONAL);
		expect(result.err).toContain("NO_AUDIT_HEAD");
		expect(`${result.out}${result.err}`).not.toContain(world.home);
	});

	it("rotate-key rejects an unknown previous key without printing key material", async () => {
		const world = await createWorld({ database: true });
		await seedAudit(world, 1, 1);
		const result = await ops(
			[
				"rotate-key",
				"--role",
				"operator",
				"--previous-key-id",
				"b".repeat(64),
				"--log",
				LOG_ID,
			],
			world.env,
			world.base,
		);
		expect(result.code).toBe(EXIT.OPERATIONAL);
		expect(result.out).toBe("");
		expect(result.err).toMatch(/^error [A-Z][A-Z0-9_]+\n$/u);
	});

	it("oauth-login rejects an invalid or missing profile file", async () => {
		const world = await createWorld({ database: true });
		const bad = join(world.base, "bad-profile.json");
		writeFileSync(bad, JSON.stringify({ clientId: SECRET_MARKER }));
		const invalid = await ops(
			["oauth-login", "--profile", bad],
			world.env,
			world.base,
		);
		expect(invalid.code).toBe(EXIT.OPERATIONAL);
		expect(invalid.err).toContain("PROFILE_INVALID");
		expect(`${invalid.out}${invalid.err}`).not.toContain(SECRET_MARKER);
		const missing = await ops(
			["oauth-login", "--profile", join(world.base, "none.json")],
			world.env,
			world.base,
		);
		expect(missing.code).toBe(EXIT.OPERATIONAL);
	});
});

/* ------------------------------------------------------------------ */
/* service subcommand                                                  */
/* ------------------------------------------------------------------ */

describe("16-02 ops-cli: service", () => {
	const linuxOptions: OpsOptions = {
		clock,
		platform: "linux",
		nodePath: "/usr/bin/node",
		entrypoint: "/opt/aegis/cli.js",
	};

	it("prints an absolute definition without any secret", async () => {
		const result = await ops(
			["service", "print", "--profile", "/home/dev/profile.json"],
			{
				AEGIS_HOME: "/home/dev/.aegis-mcp",
				AEGIS_TRUST_MODE: "STRICT",
				OPENAI_API_KEY: SECRET_MARKER,
			},
			"/home/dev",
			linuxOptions,
		);
		expect(result.code).toBe(EXIT.OK);
		expect(result.out).toContain(
			'ExecStart="/usr/bin/node" "/opt/aegis/cli.js"',
		);
		expect(result.out).not.toContain(SECRET_MARKER);
	});

	it("refuses relative profiles and token-bearing environment with USAGE", async () => {
		const relative = await ops(
			["service", "print", "--profile", "profile.json"],
			{ AEGIS_HOME: "/home/dev/.aegis-mcp" },
			"/home/dev",
			linuxOptions,
		);
		expect(relative.code).toBe(EXIT.USAGE);
		const token = await ops(
			["service", "print", "--profile", "/home/dev/profile.json"],
			{
				AEGIS_HOME: "/home/dev/.aegis-mcp",
				AEGIS_HTTP_TOKEN_FILE: "/home/dev/token",
			},
			"/home/dev",
			linuxOptions,
		);
		expect(token.code).toBe(EXIT.USAGE);
		expect(token.out).toBe("");
	});

	it("installs and uninstalls native definition files without activation", async () => {
		const base = scratchDir();
		const platform = process.platform;
		const aegisHome = join(base, "aegis home");
		const env = { AEGIS_HOME: aegisHome };
		const options: OpsOptions = {
			clock,
			platform,
			nodePath: process.execPath,
			entrypoint: join(base, "cli.js"),
		};
		const profile = join(base, "profile.json");
		const installed = await ops(
			["service", "install", "--profile", profile],
			env,
			join(base, "user home"),
			options,
		);
		expect(installed.code).toBe(EXIT.OK);
		expect(installed.out).toContain("activated=false");
		const removed = await ops(
			["service", "uninstall", "--profile", profile],
			env,
			join(base, "user home"),
			options,
		);
		expect(removed.code).toBe(EXIT.OK);
	});
});

/* ------------------------------------------------------------------ */
/* console                                                             */
/* ------------------------------------------------------------------ */

async function freePort(): Promise<number> {
	return await new Promise((resolvePort, rejectPort) => {
		const server = createServer();
		server.once("error", rejectPort);
		server.listen(0, "127.0.0.1", () => {
			const address = server.address();
			const port =
				typeof address === "object" && address !== null ? address.port : 0;
			server.close(() => resolvePort(port));
		});
	});
}

describe("16-02 ops-cli: console", () => {
	const controllers: AbortController[] = [];
	afterEach(() => {
		for (const controller of controllers.splice(0)) controller.abort();
	});

	it("serves the loopback control API, keeps the token in an owner-only file and cleans up", async () => {
		const world = await createWorld({ database: true });
		const port = await freePort();
		const controller = new AbortController();
		controllers.push(controller);
		const cap = capture(
			{ ...world.env, AEGIS_CONSOLE_PORT: String(port) },
			world.base,
		);
		const running = runOpsCli(["console"], cap.io, {
			clock,
			signal: controller.signal,
		});
		const tokenPath = join(world.home, "console.token");
		const deadline = Date.now() + 20_000;
		while (!cap.out().includes("listening") && Date.now() < deadline) {
			await new Promise((resolveWait) => setTimeout(resolveWait, 50));
		}
		expect(cap.out()).toContain(`http://127.0.0.1:${port}/`);
		const token = readFileSync(tokenPath, "utf8");
		expect(token.length).toBeGreaterThanOrEqual(43);
		expect(cap.out()).not.toContain(token);
		expect(cap.err()).not.toContain(token);

		const denied = await fetch(`http://127.0.0.1:${port}/api/approvals`);
		expect(denied.status).toBeGreaterThanOrEqual(400);
		await denied.arrayBuffer();

		controller.abort();
		expect(await running).toBe(EXIT.OK);
		expect(existsSync(tokenPath)).toBe(false);
	});

	it("fails with OPERATIONAL when the home has no database", async () => {
		const world = await createWorld({ database: false });
		const result = await ops(["console"], world.env, world.base);
		expect(result.code).toBe(EXIT.OPERATIONAL);
		expect(result.err).toContain("NOT_INITIALIZED");
	});

	it("rejects an invalid console port from the environment", async () => {
		const world = await createWorld({ database: true });
		const result = await ops(
			["console"],
			{
				...world.env,
				AEGIS_CONSOLE_PORT: "99999",
			},
			world.base,
		);
		expect(result.code).not.toBe(EXIT.OK);
		expect(result.out).toBe("");
	});
});

beforeAll(() => {
	nowMs = T0;
});
