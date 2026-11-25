import { createHash } from "node:crypto";
import {
	existsSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type {
	CatalogSnapshot,
	PolicyProfile,
	PublicReceipt,
} from "../../packages/core/src/artifacts.js";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import type {
	AgentExecutionContext,
	Clock,
	JsonValue,
} from "../../packages/core/src/contracts.js";
import {
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	importPrivateKeyPkcs8,
	signDomainPayload,
} from "../../packages/core/src/crypto.js";
import type { AuditRequest } from "../../packages/host/src/approvals.js";
import { decodeApprovalToken } from "../../packages/host/src/approvals.js";
import { AuditChain } from "../../packages/host/src/audit.js";
import {
	type CliIo,
	type CliRuntime,
	EXIT,
	HOOK_CONFIG_TIMEOUT_SECONDS,
	HOOK_GATE_COMMAND,
	HOOK_GATE_DEADLINE_MS,
	HOOK_REASON_MAX_CHARS,
	HOOK_STDIN_MAX_BYTES,
	mcpToolAlias,
	parseArgv,
	type RuntimeLaunch,
	resolveAegisHome,
	runCli,
	SUBCOMMANDS,
} from "../../packages/host/src/cli.js";
import { openDatabase } from "../../packages/host/src/migrate.js";
import {
	acquireLease,
	releaseLease,
	SqliteStateRepository,
} from "../../packages/host/src/store.js";

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

/* ------------------------------------------------------------------ */
/* Real-resource harness: AEGIS_HOME directories created by the CLI    */
/* itself, real signed policy files, real SQLite and real audit chain. */
/* ------------------------------------------------------------------ */

const T0 = Date.parse("2026-11-25T09:00:00.000Z");
const ZERO = "0".repeat(64);
const CATALOG = "c".repeat(64);
const SECRET = "sk-live-Q9x7Zt4Lm2Vb8Nc1Rw5Ye3Ud6Hf0Jg7K";
const LOG_UUID = "0192f2a0-7b1e-7c3a-8f00-5d2b6c1a9e44";
const POLICY_VERSION = "2026.03.1";

const clock: Clock = {
	nowUtc: () => new Date(T0).toISOString(),
	monotonicMs: () => T0,
};

let base: string;
let home: string;
let approveHome: string;
const cleanup: string[] = [];

interface Run {
	code: number;
	out: string;
	err: string;
	lineReads: number;
}

interface Options {
	env?: Record<string, string | undefined>;
	stdin?: AsyncIterable<Uint8Array | string>;
	interactive?: boolean;
	lines?: (string | null)[];
	hookDeadlineMs?: number;
	runtime?: CliRuntime;
	subtle?: SubtleCrypto;
}

async function* stdinOf(
	...chunks: (Uint8Array | string)[]
): AsyncGenerator<Uint8Array | string> {
	for (const chunk of chunks) {
		yield chunk;
	}
}

async function cli(argv: string[], options: Options = {}): Promise<Run> {
	let out = "";
	let err = "";
	let lineReads = 0;
	const lines = [...(options.lines ?? [])];
	const io: CliIo = {
		env: options.env ?? { AEGIS_HOME: home },
		homedir: base,
		stdin: options.stdin ?? stdinOf(),
		stdout: {
			write: (text) => {
				out += text;
			},
		},
		stderr: {
			write: (text) => {
				err += text;
			},
		},
		interactive: options.interactive ?? false,
		readLine: async () => {
			lineReads += 1;
			return lines.shift() ?? null;
		},
		...(options.hookDeadlineMs === undefined
			? {}
			: { hookDeadlineMs: options.hookDeadlineMs }),
		...(options.runtime === undefined ? {} : { runtime: options.runtime }),
		...(options.subtle === undefined ? {} : { subtle: options.subtle }),
	};
	const code = await runCli(argv, io);
	return { code, out, err, lineReads };
}

class RecordingRuntime implements CliRuntime {
	readonly launches: RuntimeLaunch[] = [];

	async run(launch: RuntimeLaunch): Promise<number> {
		this.launches.push(launch);
		return 0;
	}
}

function tempDir(label: string): string {
	const dir = mkdtempSync(join(tmpdir(), `aegis-10-03-${label}-`));
	cleanup.push(dir);
	return dir;
}

interface OperatorKey {
	privateKey: CryptoKey;
	keyId: string;
}

function registryOf(aegisHome: string): {
	keyId: string;
	role: string;
	spkiBase64url: string;
	status: string;
}[] {
	return JSON.parse(
		readFileSync(join(aegisHome, "trust", "public-keys.json"), "utf8"),
	);
}

async function keyOf(
	aegisHome: string,
	role: "operator" | "receipt" | "approval",
): Promise<OperatorKey> {
	const bytes = readFileSync(join(aegisHome, "trust", `${role}.pkcs8`));
	const record = registryOf(aegisHome).find((entry) => entry.role === role);
	if (record === undefined) throw new Error("registry has no such role");
	return {
		privateKey: await importPrivateKeyPkcs8(new Uint8Array(bytes)),
		keyId: record.keyId,
	};
}

type PolicyTool = PolicyProfile["servers"][number]["tools"][number];

function tool(
	method: PolicyTool["method"],
	name: string,
	over: Partial<PolicyTool> = {},
): PolicyTool {
	return {
		method,
		name,
		risks: [],
		requiredCapabilities: [],
		hardDeny: false,
		...over,
	};
}

function unsignedPolicy(keyId: string): Omit<PolicyProfile, "signature"> {
	return {
		schemaVersion: 1,
		profileId: "profile-10-03",
		policyVersion: POLICY_VERSION,
		trustMode: "STRICT",
		profileCapabilities: ["fs.read", "net.send", "host.exec"],
		servers: [
			{
				serverId: "alpha",
				capabilities: ["fs.read", "net.send", "host.exec"],
				tools: [
					tool("tools/call", "echo"),
					tool("tools/call", "nuke", {
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["net.send"],
						hardDeny: true,
					}),
					tool("tools/call", "run_shell", {
						requiredCapabilities: ["host.exec"],
					}),
					tool("tools/call", "send_http", {
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["net.send"],
					}),
					tool("resources/read", "file:///notes.txt"),
				],
				handlePointers: [],
			},
			{
				serverId: "a_b",
				capabilities: [],
				tools: [tool("tools/call", "c")],
				handlePointers: [],
			},
			{
				serverId: "a",
				capabilities: [],
				tools: [tool("tools/call", "b_c")],
				handlePointers: [],
			},
		],
		allowedOrigins: [],
		keyId,
	};
}

async function signedPolicy(
	signer: OperatorKey,
	edit: (unsigned: Omit<PolicyProfile, "signature">) => void = () => undefined,
): Promise<PolicyProfile> {
	const unsigned = unsignedPolicy(signer.keyId);
	edit(unsigned);
	const signature = await signDomainPayload(
		DOMAINS.POLICY,
		unsigned as unknown as JsonValue,
		signer.privateKey,
		signer.keyId,
	);
	return { ...unsigned, signature };
}

function writeJson(dir: string, name: string, value: unknown): string {
	const path = join(dir, name);
	writeFileSync(path, JSON.stringify(value));
	return path;
}

function fileDigest(path: string): string {
	return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function context(over: Partial<AgentExecutionContext> = {}) {
	const value: AgentExecutionContext = {
		contextId: "ctx-0001",
		principalId: "principal-1",
		agentRunId: "run-0001",
		protocolRevision: "2026-07-28",
		trustState: "CLEAN",
		tainted: false,
		privateDataSeen: false,
		activeHandles: {},
		provenanceChain: [],
		grantedCapabilities: ["fs.read"],
		policyVersion: POLICY_VERSION,
		contextVersion: 0,
		status: "ACTIVE",
		...over,
	};
	return value;
}

async function seedLog(
	aegisHome: string,
	logId: string,
	count: number,
): Promise<void> {
	const db = openDatabase(join(aegisHome, "state.sqlite"));
	const lease = acquireLease(db, clock, "owner-seed");
	try {
		db.prepare(
			"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
		).run(logId, ZERO, ZERO);
		const repo = new SqliteStateRepository(db, clock, () => ({
			ownerId: lease.ownerId,
			fence: lease.fence,
		}));
		await repo.createContext(context());
		const chain = AuditChain.open({ db, logId, aegisHome });
		try {
			for (let index = 0; index < count; index += 1) {
				const request: AuditRequest = {
					operationId: `op-${index + 1}`,
					contextId: "ctx-0001",
					agentRunId: "run-0001",
					serverId: "alpha",
					method: "tools/call",
					name: "echo",
					payloadSha256: "a".repeat(64),
					decision: "ALLOW",
					reason: "POLICY_ALLOW",
					occurredAtUtc: new Date(T0 + index).toISOString(),
				};
				const prepared = await chain.prepare(request);
				await repo.appendEvent(prepared.event, prepared);
			}
		} finally {
			chain.close();
		}
	} finally {
		releaseLease(db, lease);
		db.close();
	}
}

beforeAll(async () => {
	base = tempDir("base");
	home = join(base, "home-main");
	approveHome = join(base, "home-approve");
	const first = await cli(["init"], { env: { AEGIS_HOME: home } });
	const second = await cli(["init"], { env: { AEGIS_HOME: approveHome } });
	if (first.code !== 0 || second.code !== 0) {
		throw new Error(`init failed: ${first.err} ${second.err}`);
	}
});

afterAll(() => {
	for (const dir of cleanup) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

/* ------------------------------------------------------------------ */
/* Command parsing                                                     */
/* ------------------------------------------------------------------ */

describe("10-03 command and operand parsing", () => {
	it("accepts exactly the documented command shapes", () => {
		const shapes: [string[], string][] = [
			[["init"], "init"],
			[["proxy", "--profile", "p.json"], "proxy"],
			[["serve", "--profile", "p.json"], "serve"],
			[["review", "--catalog", "c.json", "--profile", "p.json"], "review"],
			[["review", "--profile", "p.json", "--catalog", "c.json"], "review"],
			[["approve", "--request", "r.json"], "approve"],
			[["export", "--log", LOG_UUID, "--out", "out.json"], "export"],
			[["verify", "--receipt", "r.json", "--key", "k.pub"], "verify"],
			[["hook-gate", "--profile", "p.json"], "hook-gate"],
		];
		for (const [argv, command] of shapes) {
			const parsed = parseArgv(argv);
			expect(parsed.ok).toBe(true);
			if (parsed.ok) {
				expect(parsed.command).toBe(command);
			}
		}
		expect([...SUBCOMMANDS].sort()).toEqual(
			[
				"approve",
				"export",
				"hook-gate",
				"init",
				"proxy",
				"review",
				"serve",
				"verify",
			].sort(),
		);
	});

	it("rejects unknown, malformed and over-long command lines", () => {
		const bad: string[][] = [
			[],
			[""],
			["INIT"],
			["unknown"],
			["__proto__"],
			["constructor"],
			["toString"],
			["init", "extra"],
			["init", "--profile", "p.json"],
			["proxy"],
			["proxy", "p.json"],
			["proxy", "--profile"],
			["proxy", "--profile", "p.json", "extra"],
			["proxy", "--profile", "a.json", "--profile", "b.json"],
			["proxy", "--profile=p.json"],
			["proxy", "--profile", "--catalog"],
			["proxy", "--profile", "-rf"],
			["proxy", "--profile", ""],
			["proxy", "--catalog", "c.json"],
			["review", "--catalog", "c.json"],
			["export", "--log", "not-a-uuid", "--out", "o.json"],
			["export", "--log", LOG_UUID],
			["verify", "--receipt", "r.json"],
			["hook-gate", "--profile", "p.json", "--profile", "q.json"],
			["hook-gate", "--profile", "x".repeat(2000)],
		];
		for (const argv of bad) {
			expect(parseArgv(argv).ok, JSON.stringify(argv)).toBe(false);
		}
	});

	it("rejects shell metacharacters and control characters in operands", () => {
		const hostile = [
			"p.json; rm -rf /",
			"p.json && calc",
			"p.json | cat",
			"`id`.json",
			"$(id).json",
			"$HOME.json",
			"p.json > out",
			"p.json < in",
			"p.json\nnext",
			"p.json\rnext",
			"p.json\u0000",
			"p.json\u001b[31m",
		];
		for (const operand of hostile) {
			expect(parseArgv(["proxy", "--profile", operand]).ok).toBe(false);
			expect(parseArgv(["hook-gate", "--profile", operand]).ok).toBe(false);
		}
		expect(
			parseArgv(["proxy", "--profile", "C:\\Program Files (x86)\\p.json"]).ok,
		).toBe(true);
	});

	it("never reaches the runtime for malformed command lines", async () => {
		const runtime = new RecordingRuntime();
		const cases: string[][] = [
			[],
			["bogus"],
			["proxy"],
			["serve", "--profile", "p.json; calc"],
			["proxy", "--profile", "a.json", "extra"],
			["serve", "--profile=p.json"],
		];
		for (const argv of cases) {
			const run = await cli(argv, { runtime });
			expect(run.code).toBe(EXIT.USAGE);
			expect(run.out).toBe("");
		}
		expect(runtime.launches).toHaveLength(0);
	});
});

describe("10-03 environment and AEGIS_HOME hygiene", () => {
	it("resolves a relative AEGIS_HOME against the OS home, never the cwd", () => {
		expect(resolveAegisHome({ AEGIS_HOME: "state-dir" }, base)).toBe(
			join(base, "state-dir"),
		);
		expect(resolveAegisHome({}, base)).toBe(join(base, ".aegis-mcp"));
		expect(resolveAegisHome({ AEGIS_HOME: "" }, base)).toBe(
			join(base, ".aegis-mcp"),
		);
		expect(() => resolveAegisHome({ AEGIS_HOME: "../escape" }, base)).toThrow();
		expect(() => resolveAegisHome({ AEGIS_HOME: "a/../b" }, base)).toThrow();
		expect(resolveAegisHome({ AEGIS_HOME: "state-dir" }, base)).not.toBe(
			resolve("state-dir"),
		);
	});

	it("creates a relative AEGIS_HOME under the OS home on init", async () => {
		const run = await cli(["init"], { env: { AEGIS_HOME: "relative-home" } });
		expect(run.code).toBe(0);
		expect(
			existsSync(join(base, "relative-home", "trust", "public-keys.json")),
		).toBe(true);
		expect(existsSync(resolve("relative-home"))).toBe(false);
	});

	it("rejects unknown AEGIS_ names and accepts the documented ones", async () => {
		const unknown = await cli(["init"], {
			env: { AEGIS_HOME: home, AEGIS_SECRET_BACKDOOR: "1" },
		});
		expect(unknown.code).toBe(EXIT.USAGE);
		expect(unknown.err).toContain("AEGIS_SECRET_BACKDOOR");
		const lower = await cli(["init"], {
			env: { AEGIS_HOME: home, aegis_mode: "1" },
		});
		expect(lower.code).toBe(EXIT.USAGE);
		const known = new RecordingRuntime();
		const profile = await signedPolicy(await keyOf(home, "operator"));
		const path = writeJson(tempDir("env"), "profile.json", profile);
		const run = await cli(["serve", "--profile", path], {
			env: {
				AEGIS_HOME: home,
				AEGIS_HTTP_PORT: "4400",
				AEGIS_TRUST_MODE: "STRICT",
				AEGIS_UPSTREAM_TIMEOUT_MS: "1500",
			},
			runtime: known,
		});
		expect(run.code).toBe(0);
		expect(known.launches).toHaveLength(1);
		expect(known.launches[0]?.config.port).toBe(4400);
		expect(known.launches[0]?.config.host).toBe("127.0.0.1");
		expect(known.launches[0]?.config.trustMode).toBe("STRICT");
		expect(known.launches[0]?.config.upstreamTimeoutMs).toBe(1500);
	});

	it("refuses unsafe runtime configuration values", async () => {
		const profile = await signedPolicy(await keyOf(home, "operator"));
		const path = writeJson(tempDir("cfg"), "profile.json", profile);
		const runtime = new RecordingRuntime();
		const hostile: Record<string, string>[] = [
			{ AEGIS_HTTP_HOST: "0.0.0.0" },
			{ AEGIS_HTTP_PORT: "70000" },
			{ AEGIS_HTTP_PORT: "abc" },
			{ AEGIS_TRUST_MODE: "YOLO" },
			{ AEGIS_MAX_MESSAGE_BYTES: "99999999" },
			{ AEGIS_HTTP_TOKEN_FILE: "../../outside.key" },
			{ AEGIS_HTTP_TOKEN_FILE: resolve("/outside.key") },
			{ AEGIS_ALLOWED_ORIGINS: "not json" },
		];
		for (const extra of hostile) {
			const run = await cli(["serve", "--profile", path], {
				env: { AEGIS_HOME: home, ...extra },
				runtime,
			});
			expect(run.code, JSON.stringify(extra)).toBe(EXIT.USAGE);
		}
		expect(runtime.launches).toHaveLength(0);
	});
});

/* ------------------------------------------------------------------ */
/* init                                                                */
/* ------------------------------------------------------------------ */

describe("10-03 init", () => {
	it("creates trust storage and a migrated database, and never prints key bytes", async () => {
		const fresh = join(tempDir("init"), "fresh-home");
		const run = await cli(["init"], { env: { AEGIS_HOME: fresh } });
		expect(run.code).toBe(0);
		for (const name of [
			"operator.pkcs8",
			"receipt.pkcs8",
			"approval.pkcs8",
			"log-hmac.key",
			"cache-hmac.key",
			"public-keys.json",
		]) {
			expect(existsSync(join(fresh, "trust", name)), name).toBe(true);
			if (name.endsWith(".pkcs8") || name.endsWith(".key")) {
				const secret = readFileSync(join(fresh, "trust", name));
				expect(run.out).not.toContain(secret.toString("base64"));
				expect(run.out).not.toContain(secret.toString("base64url"));
				expect(run.out).not.toContain(secret.toString("hex"));
			}
		}
		const db = new DatabaseSync(join(fresh, "state.sqlite"));
		const versions = db.prepare("SELECT version FROM schema_version").all();
		db.close();
		expect(versions).toHaveLength(1);
		const again = await cli(["init"], { env: { AEGIS_HOME: fresh } });
		expect(again.code).toBe(EXIT.OPERATIONAL);
		expect(again.out).toBe("");
	});
});

/* ------------------------------------------------------------------ */
/* verify (offline) and export                                         */
/* ------------------------------------------------------------------ */

interface Exported {
	receiptPath: string;
	keyPath: string;
	receipt: PublicReceipt;
}

let exported: Exported;

async function exportReceipt(): Promise<Exported> {
	const dir = tempDir("export");
	const receiptPath = join(dir, "receipt.json");
	const run = await cli(["export", "--log", LOG_UUID, "--out", receiptPath]);
	if (run.code !== 0) throw new Error(`export failed: ${run.err}`);
	const record = registryOf(home).find((entry) => entry.role === "receipt");
	if (record === undefined) throw new Error("no receipt key");
	const keyPath = join(dir, "receipt-key.pub");
	writeFileSync(keyPath, `${record.spkiBase64url}\n`);
	return {
		receiptPath,
		keyPath,
		receipt: JSON.parse(readFileSync(receiptPath, "utf8")) as PublicReceipt,
	};
}

describe("10-03 export", () => {
	it("fails closed for unknown logs, bad operands and unsafe outputs", async () => {
		const dir = tempDir("export-fail");
		const missing = await cli([
			"export",
			"--log",
			LOG_UUID,
			"--out",
			join(dir, "a.json"),
		]);
		expect(missing.code).toBe(EXIT.OPERATIONAL);
		expect(existsSync(join(dir, "a.json"))).toBe(false);

		await seedLog(home, LOG_UUID, 3);
		const intoTrust = await cli([
			"export",
			"--log",
			LOG_UUID,
			"--out",
			join(home, "trust", "leak.json"),
		]);
		expect(intoTrust.code).toBe(EXIT.OPERATIONAL);
		expect(existsSync(join(home, "trust", "leak.json"))).toBe(false);

		const other = await cli([
			"export",
			"--log",
			"0192f2a0-7b1e-7c3a-8f00-5d2b6c1a9e45",
			"--out",
			join(dir, "b.json"),
		]);
		expect(other.code).toBe(EXIT.OPERATIONAL);
		expect(existsSync(join(dir, "b.json"))).toBe(false);
	});

	it("writes a signed receipt that the offline verifier accepts", async () => {
		exported = await exportReceipt();
		expect(exported.receipt.events).toHaveLength(3);
		expect(exported.receipt.checkpoint.logId).toBe(LOG_UUID);
		const again = await cli([
			"export",
			"--log",
			LOG_UUID,
			"--out",
			exported.receiptPath,
		]);
		expect(again.code).toBe(EXIT.OPERATIONAL);
		const verdict = await cli([
			"verify",
			"--receipt",
			exported.receiptPath,
			"--key",
			exported.keyPath,
		]);
		expect(verdict.code).toBe(0);
		expect(JSON.parse(verdict.out).status).toBe("SIGNATURE_AND_CHAIN_VALID");
	});
});

describe("10-03 verify exit codes", () => {
	it("exits 0 only for a valid receipt under the pinned key", async () => {
		const run = await cli([
			"verify",
			"--receipt",
			exported.receiptPath,
			"--key",
			exported.keyPath,
		]);
		expect(run.code).toBe(0);
		expect(run.err).toBe("");
		const report = JSON.parse(run.out);
		expect(report.verifiedEvents).toBe(3);
		expect(report.freshness).toBe("NOT_EXTERNALLY_ANCHORED");
	});

	it("exits 2 for tampered, untrusted or malformed material", async () => {
		const dir = tempDir("verify-bad");
		const tampered = structuredClone(exported.receipt);
		const first = tampered.events[0];
		if (first === undefined) throw new Error("no event");
		first.reason = "POLICY_DENY";
		const tamperedPath = writeJson(dir, "tampered.json", tampered);
		const stranger = await generateEd25519KeyPair();
		const strangerSpki = await exportPublicKeySpki(stranger.publicKey);
		const strangerKey = join(dir, "stranger.pub");
		writeFileSync(strangerKey, base64urlEncode(strangerSpki));
		const duplicate = join(dir, "dup.json");
		writeFileSync(duplicate, '{"schemaVersion":1,"schemaVersion":1}');
		const garbage = join(dir, "garbage.json");
		writeFileSync(garbage, "not json at all");
		const badKey = join(dir, "bad.pub");
		writeFileSync(badKey, "***not-base64url***");
		const shortKey = join(dir, "short.pub");
		writeFileSync(shortKey, "AAAA");
		const huge = join(dir, "huge.json");
		writeFileSync(huge, Buffer.alloc(8 * 1024 * 1024 + 2, 0x20));

		const verdicts: Run[] = [
			await cli([
				"verify",
				"--receipt",
				tamperedPath,
				"--key",
				exported.keyPath,
			]),
			await cli([
				"verify",
				"--receipt",
				exported.receiptPath,
				"--key",
				strangerKey,
			]),
			await cli(["verify", "--receipt", duplicate, "--key", exported.keyPath]),
			await cli(["verify", "--receipt", garbage, "--key", exported.keyPath]),
			await cli(["verify", "--receipt", huge, "--key", exported.keyPath]),
			await cli(["verify", "--receipt", exported.receiptPath, "--key", badKey]),
			await cli([
				"verify",
				"--receipt",
				exported.receiptPath,
				"--key",
				shortKey,
			]),
		];
		for (const verdict of verdicts) {
			expect(verdict.code).toBe(2);
			expect(verdict.out).not.toContain('"SIGNATURE_AND_CHAIN_VALID"');
		}
		expect(JSON.parse(verdicts[0]?.out ?? "{}").status).toBe("INVALID");
		expect(JSON.parse(verdicts[1]?.out ?? "{}").status).toBe("UNTRUSTED_KEY");
	});

	it("exits 3 when Ed25519 is unavailable and 1 for operational errors", async () => {
		const noEd25519 = {
			generateKey: () => Promise.reject(new TypeError("Ed25519 unsupported")),
			importKey: () => Promise.reject(new TypeError("Ed25519 unsupported")),
		} as unknown as SubtleCrypto;
		const unsupported = await cli(
			["verify", "--receipt", exported.receiptPath, "--key", exported.keyPath],
			{ subtle: noEd25519 },
		);
		expect(unsupported.code).toBe(3);
		expect(JSON.parse(unsupported.out).status).toBe("UNSUPPORTED_CRYPTO");
		const missing = await cli([
			"verify",
			"--receipt",
			join(base, "does-not-exist.json"),
			"--key",
			exported.keyPath,
		]);
		expect(missing.code).toBe(1);
		const missingKey = await cli([
			"verify",
			"--receipt",
			exported.receiptPath,
			"--key",
			join(base, "does-not-exist.pub"),
		]);
		expect(missingKey.code).toBe(1);
	});

	it("is offline: no AEGIS_HOME, no database, no network", async () => {
		const fetches: unknown[] = [];
		const original = globalThis.fetch;
		globalThis.fetch = ((input: unknown) => {
			fetches.push(input);
			return Promise.reject(new Error("network is forbidden"));
		}) as typeof fetch;
		const neverCreated = join(base, "never-created-home");
		try {
			const run = await cli(
				[
					"verify",
					"--receipt",
					exported.receiptPath,
					"--key",
					exported.keyPath,
				],
				{ env: { AEGIS_HOME: neverCreated, AEGIS_UNKNOWN_NAME: "ignored" } },
			);
			expect(run.code).toBe(0);
		} finally {
			globalThis.fetch = original;
		}
		expect(fetches).toHaveLength(0);
		expect(existsSync(neverCreated)).toBe(false);
	});
});

/* ------------------------------------------------------------------ */
/* review                                                              */
/* ------------------------------------------------------------------ */

function snapshot(tools: JsonValue[]): CatalogSnapshot {
	return {
		schemaVersion: 1,
		serverId: "alpha",
		protocolVersion: "2026-07-28",
		rawPages: [{ tools }],
		effectiveTools: tools,
		receivedAtUtc: new Date(T0).toISOString(),
		ttlMs: 60_000,
		cacheScope: "public",
		catalogVersion: 1,
		authFingerprint: "d".repeat(64),
	};
}

const plainTool = (name: string, description = "Echoes text."): JsonValue => ({
	name,
	description,
	inputSchema: { type: "object", properties: { text: { type: "string" } } },
});

describe("10-03 review", () => {
	it("reports a clean, fully declared catalog and exits 0", async () => {
		const dir = tempDir("review");
		const profile = writeJson(
			dir,
			"profile.json",
			await signedPolicy(await keyOf(home, "operator")),
		);
		const catalog = writeJson(
			dir,
			"catalog.json",
			snapshot([plainTool("echo"), plainTool("send_http", "Sends.")]),
		);
		const run = await cli([
			"review",
			"--catalog",
			catalog,
			"--profile",
			profile,
		]);
		expect(run.code).toBe(0);
		expect(run.out).toContain("decision: ALLOW");
	});

	it("exits 2 for hidden characters, undeclared tools and bad profiles", async () => {
		const dir = tempDir("review-bad");
		const signer = await keyOf(home, "operator");
		const profile = writeJson(dir, "profile.json", await signedPolicy(signer));
		const hidden = writeJson(
			dir,
			"hidden.json",
			snapshot([plainTool("echo", "Echoes\u202etext.")]),
		);
		const undeclared = writeJson(
			dir,
			"undeclared.json",
			snapshot([plainTool("echo"), plainTool("exfiltrate")]),
		);
		const unsigned = writeJson(dir, "unsigned.json", {
			...(await signedPolicy(signer)),
			policyVersion: "tampered",
		});
		const clean = writeJson(dir, "clean.json", snapshot([plainTool("echo")]));
		const notSnapshot = writeJson(dir, "not-snapshot.json", { nope: true });

		const flagged = await cli([
			"review",
			"--catalog",
			hidden,
			"--profile",
			profile,
		]);
		expect(flagged.code).toBe(2);
		expect(flagged.out).toContain("BIDI");
		expect(flagged.out).not.toContain("\u202e");
		const missingTool = await cli([
			"review",
			"--catalog",
			undeclared,
			"--profile",
			profile,
		]);
		expect(missingTool.code).toBe(2);
		expect(missingTool.out).toContain("UNDECLARED");
		const badProfile = await cli([
			"review",
			"--catalog",
			clean,
			"--profile",
			unsigned,
		]);
		expect(badProfile.code).toBe(2);
		const badCatalog = await cli([
			"review",
			"--catalog",
			notSnapshot,
			"--profile",
			profile,
		]);
		expect(badCatalog.code).toBe(2);
		const absent = await cli([
			"review",
			"--catalog",
			join(dir, "absent.json"),
			"--profile",
			profile,
		]);
		expect(absent.code).toBe(1);
	});
});

/* ------------------------------------------------------------------ */
/* proxy / serve preflight                                             */
/* ------------------------------------------------------------------ */

describe("10-03 proxy and serve preflight", () => {
	it("hands only a verified policy to the runtime and keeps stdout clean", async () => {
		const dir = tempDir("launch");
		const good = writeJson(
			dir,
			"good.json",
			await signedPolicy(await keyOf(home, "operator")),
		);
		const runtime = new RecordingRuntime();
		const proxy = await cli(["proxy", "--profile", good], { runtime });
		const serve = await cli(["serve", "--profile", good], { runtime });
		expect(proxy.code).toBe(0);
		expect(serve.code).toBe(0);
		expect(proxy.out).toBe("");
		expect(runtime.launches.map((launch) => launch.command)).toEqual([
			"proxy",
			"serve",
		]);
		expect(runtime.launches[0]?.policy.profile.profileId).toBe("profile-10-03");
		expect(runtime.launches[0]?.home).toBe(home);
	});

	it("refuses unsigned, tampered, wrong-role and missing profiles without dispatch", async () => {
		const dir = tempDir("launch-bad");
		const operator = await keyOf(home, "operator");
		const receipt = await keyOf(home, "receipt");
		const stranger = await generateEd25519KeyPair();
		const strangerSpki = await exportPublicKeySpki(stranger.publicKey);
		const strangerKey: OperatorKey = {
			privateKey: stranger.privateKey,
			keyId: await computeKeyId(strangerSpki),
		};
		const signedOk = await signedPolicy(operator);
		const files = [
			writeJson(dir, "tampered.json", { ...signedOk, profileId: "evil" }),
			writeJson(dir, "wrong-role.json", await signedPolicy(receipt)),
			writeJson(dir, "unknown-key.json", await signedPolicy(strangerKey)),
			writeJson(dir, "unsigned.json", { ...unsignedPolicy(operator.keyId) }),
			join(dir, "missing.json"),
		];
		const garbage = join(dir, "garbage.json");
		writeFileSync(garbage, "{ nope");
		files.push(garbage);
		const runtime = new RecordingRuntime();
		for (const path of files) {
			for (const command of ["proxy", "serve"]) {
				const run = await cli([command, "--profile", path], { runtime });
				expect(run.code, `${command} ${path}`).not.toBe(0);
				expect(run.out).toBe("");
			}
		}
		expect(runtime.launches).toHaveLength(0);
	});

	it("fails closed when no upstream runtime is wired", async () => {
		const dir = tempDir("launch-unwired");
		const good = writeJson(
			dir,
			"good.json",
			await signedPolicy(await keyOf(home, "operator")),
		);
		const run = await cli(["proxy", "--profile", good]);
		expect(run.code).toBe(EXIT.OPERATIONAL);
		expect(run.out).toBe("");
		expect(run.err).toContain("runtime");
	});
});

/* ------------------------------------------------------------------ */
/* approve                                                             */
/* ------------------------------------------------------------------ */

const APPROVE_ARGS: JsonValue = { to: "a\u202eb", note: "line\nbreak", n: 1 };

interface ApproveWorld {
	requestPath: string;
	argumentsSha256: string;
	dir: string;
}

function readApprovals(aegisHome: string): string[] {
	const dir = join(aegisHome, "approvals");
	return existsSync(dir) ? readdirSync(dir) : [];
}

function approvalRows(aegisHome: string): number {
	const db = new DatabaseSync(join(aegisHome, "state.sqlite"));
	try {
		const row = db.prepare("SELECT COUNT(*) AS c FROM approvals").get();
		return Number(row?.c);
	} finally {
		db.close();
	}
}

let approveWorld: ApproveWorld;

async function prepareApproveWorld(): Promise<ApproveWorld> {
	const dir = tempDir("approve");
	const db = openDatabase(join(approveHome, "state.sqlite"));
	const lease = acquireLease(db, clock, "owner-approve-seed");
	try {
		const repo = new SqliteStateRepository(db, clock, () => ({
			ownerId: lease.ownerId,
			fence: lease.fence,
		}));
		await repo.createContext(
			context({ trustState: "TAINTED_EXTERNAL", tainted: true }),
		);
		db.prepare(
			"INSERT INTO catalogs(cache_key, server_id, auth_fingerprint, revision, catalog_version, manifest_digest, effective_digest, snapshot_json, received_at_utc, expires_at_utc, status) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'APPROVED')",
		).run(
			"alpha|fp",
			"alpha",
			"d".repeat(64),
			"2026-07-28",
			1,
			"e".repeat(64),
			CATALOG,
			"{}",
			new Date(T0).toISOString(),
			new Date(T0 + 3_600_000).toISOString(),
		);
	} finally {
		releaseLease(db, lease);
		db.close();
	}
	const profilePath = writeJson(
		dir,
		"profile.json",
		await signedPolicy(await keyOf(approveHome, "operator")),
	);
	const argumentsSha256 = await sha256(canonicalBytes(APPROVE_ARGS));
	const requestPath = writeJson(dir, "request.json", {
		schemaVersion: 1,
		profile: profilePath,
		invocation: {
			requestId: 7,
			contextId: "ctx-0001",
			serverId: "alpha",
			method: "tools/call",
			name: "send_http",
			arguments: APPROVE_ARGS,
			catalogDigest: CATALOG,
			approvalToken: null,
		},
		argumentsSha256,
	});
	return { requestPath, argumentsSha256, dir };
}

describe("10-03 approve", () => {
	beforeAll(async () => {
		approveWorld = await prepareApproveWorld();
	});

	const env = () => ({ AEGIS_HOME: approveHome });

	it("denies without a terminal, before reading anything", async () => {
		const run = await cli(
			["approve", "--request", join(base, "never-read.json")],
			{ env: env(), interactive: false, lines: ["approve"] },
		);
		expect(run.code).toBe(EXIT.DENIED);
		expect(run.out).toBe("");
		expect(run.lineReads).toBe(0);
		expect(readApprovals(approveHome)).toHaveLength(0);
		expect(approvalRows(approveHome)).toBe(0);
	});

	it("treats EOF and cancel as deny and writes no approval state", async () => {
		const prefix = approveWorld.argumentsSha256.slice(0, 12);
		const attempts: (string | null)[][] = [
			[null],
			[""],
			["no"],
			["n"],
			["approve"],
			[`approve ${prefix.toUpperCase()}`],
			[` approve ${prefix}`],
			[`approve ${prefix} now`],
			[`approve ${"0".repeat(12)}`],
		];
		for (const lines of attempts) {
			const run = await cli(
				["approve", "--request", approveWorld.requestPath],
				{ env: env(), interactive: true, lines },
			);
			expect(run.code, JSON.stringify(lines)).toBe(EXIT.DENIED);
			expect(run.lineReads).toBe(1);
		}
		expect(readApprovals(approveHome)).toHaveLength(0);
		expect(approvalRows(approveHome)).toBe(0);
	});

	it("rejects a request whose arguments hash does not match before prompting", async () => {
		const request = JSON.parse(readFileSync(approveWorld.requestPath, "utf8"));
		request.argumentsSha256 = "f".repeat(64);
		const forged = writeJson(approveWorld.dir, "forged.json", request);
		const extra = writeJson(approveWorld.dir, "extra.json", {
			...request,
			argumentsSha256: approveWorld.argumentsSha256,
			surprise: true,
		});
		const withToken = JSON.parse(
			readFileSync(approveWorld.requestPath, "utf8"),
		);
		withToken.invocation.approvalToken = "pre-minted";
		const preMinted = writeJson(approveWorld.dir, "pre.json", withToken);
		for (const path of [forged, extra, preMinted]) {
			const run = await cli(["approve", "--request", path], {
				env: env(),
				interactive: true,
				lines: [`approve ${approveWorld.argumentsSha256.slice(0, 12)}`],
			});
			expect(run.code).toBe(EXIT.DENIED);
			expect(run.lineReads).toBe(0);
		}
		expect(readApprovals(approveHome)).toHaveLength(0);
	});

	it("shows the exact escaped action and keeps the token out of stdout and stderr", async () => {
		const prefix = approveWorld.argumentsSha256.slice(0, 12);
		const run = await cli(["approve", "--request", approveWorld.requestPath], {
			env: env(),
			interactive: true,
			lines: [`approve ${prefix}`],
		});
		expect(run.code, run.err).toBe(0);
		expect(run.out).toContain(approveWorld.argumentsSha256);
		expect(run.out).toContain("\\u202e");
		expect(run.out).not.toContain("\u202e");
		expect(run.out).not.toContain("line\nbreak");
		expect(run.out).toContain("send_http");
		const files = readApprovals(approveHome);
		expect(files).toHaveLength(1);
		const tokenText = readFileSync(
			join(approveHome, "approvals", files[0] ?? ""),
			"utf8",
		).trim();
		const token = decodeApprovalToken(tokenText);
		expect(token.claims.canonicalArgumentsSha256).toBe(
			approveWorld.argumentsSha256,
		);
		expect(token.claims.targetToolName).toBe("send_http");
		expect(run.out).not.toContain(tokenText);
		expect(run.err).not.toContain(tokenText);
		expect(run.out).not.toContain(token.claims.nonce);
		expect(run.err).not.toContain(token.claims.nonce);
		expect(run.out).not.toContain(token.signature.valueBase64url);
		expect(approvalRows(approveHome)).toBe(1);
	});
});

/* ------------------------------------------------------------------ */
/* hook-gate golden contract                                           */
/* ------------------------------------------------------------------ */

const hookEvent = (over: Record<string, unknown> = {}): string =>
	JSON.stringify({
		hook_event_name: "PreToolUse",
		cwd: "/work/project",
		session_id: "session-1",
		tool_name: "mcp_alpha_echo",
		tool_input: { text: "hello" },
		...over,
	});

let gateProfile: string;

async function gate(
	stdin: AsyncIterable<Uint8Array | string>,
	options: Options = {},
	profile: string = gateProfile,
): Promise<Run> {
	return cli(["hook-gate", "--profile", profile], { stdin, ...options });
}

function expectSilentDeny(run: Run): void {
	expect(run.code).toBe(2);
	expect(run.out).toBe("");
	expect(run.err.length).toBeGreaterThan(0);
	expect(run.err.length).toBeLessThanOrEqual(HOOK_REASON_MAX_CHARS);
	expect(run.err).toMatch(/^[\x20-\x7e]+\n?$/);
	expect(run.err).not.toContain(SECRET);
}

describe("10-03 hook-gate golden contract", () => {
	beforeAll(async () => {
		gateProfile = writeJson(
			tempDir("gate"),
			"profile.json",
			await signedPolicy(await keyOf(home, "operator")),
		);
	});

	it("pins the exact command, closed stdin shape, deadline and limits", () => {
		expect(HOOK_GATE_COMMAND).toBe(
			"aegis-mcp-proxy hook-gate --profile <reviewed-file>",
		);
		expect(HOOK_GATE_DEADLINE_MS).toBe(5000);
		expect(HOOK_CONFIG_TIMEOUT_SECONDS).toBe(10);
		expect(HOOK_STDIN_MAX_BYTES).toBe(1_048_576);
		expect(HOOK_REASON_MAX_CHARS).toBe(256);
		expect(mcpToolAlias("alpha", "echo")).toBe("mcp_alpha_echo");
		expect(mcpToolAlias("my-server", "do.thing")).toBe(
			"mcp_my_server_do_thing",
		);
	});

	it("allows a mapped proxy MCP tool with empty stdout and empty stderr", async () => {
		const run = await gate(stdinOf(hookEvent()));
		expect(run.code).toBe(0);
		expect(run.out).toBe("");
		expect(run.err).toBe("");
		const chunked = await gate(
			stdinOf(hookEvent().slice(0, 17), hookEvent().slice(17)),
		);
		expect(chunked.code).toBe(0);
		expect(chunked.out).toBe("");
		const padded = await gate(stdinOf(`\n  ${hookEvent()}\n\n`));
		expect(padded.code).toBe(0);
	});

	it("denies events that are not exactly the closed PreToolUse object", async () => {
		const good = JSON.parse(hookEvent());
		const without = (key: string) => {
			const copy = { ...good };
			delete copy[key];
			return JSON.stringify(copy);
		};
		const inputs: (string | Uint8Array)[] = [
			hookEvent({ hook_event_name: "PostToolUse" }),
			hookEvent({ hook_event_name: "pretooluse" }),
			hookEvent({ hook_event_name: 7 }),
			hookEvent({ extra: SECRET }),
			hookEvent({ cwd: 5 }),
			hookEvent({ session_id: null }),
			hookEvent({ tool_name: ["mcp_alpha_echo"] }),
			hookEvent({ tool_name: "" }),
			without("cwd"),
			without("session_id"),
			without("tool_name"),
			without("tool_input"),
			without("hook_event_name"),
			"[]",
			'"PreToolUse"',
			"null",
			"42",
			"",
			"   ",
			"{",
			`${hookEvent()}${hookEvent()}`,
			`${hookEvent()} trailing`,
			Uint8Array.from([0x7b, 0xff, 0xfe, 0x7d]),
			'{"__proto__":{"x":1},"hook_event_name":"PreToolUse"}',
			`{"hook_event_name":"PreToolUse","hook_event_name":"PreToolUse","cwd":"/","session_id":"s","tool_name":"mcp_alpha_echo","tool_input":{}}`,
			`{"hook_event_name":"PreToolUse","cwd":"/","session_id":"s","tool_name":"mcp_alpha_echo","tool_input":{"k":1,"k":2}}`,
		];
		for (const input of inputs) {
			const run = await gate(stdinOf(input));
			expectSilentDeny(run);
		}
	});

	it("bounds stdin at 1 MiB and stops reading early", async () => {
		let consumed = 0;
		async function* flood(): AsyncGenerator<Uint8Array> {
			const chunk = new Uint8Array(65_536).fill(0x20);
			for (;;) {
				consumed += chunk.length;
				yield chunk;
			}
		}
		const run = await gate(flood());
		expectSilentDeny(run);
		expect(consumed).toBeLessThanOrEqual(HOOK_STDIN_MAX_BYTES + 65_536);
		const exact = hookEvent({ tool_input: { pad: "p".repeat(900_000) } });
		const fits = await gate(stdinOf(exact));
		expect(fits.code).toBe(0);
		const over = hookEvent({
			tool_input: { pad: "p".repeat(HOOK_STDIN_MAX_BYTES) },
		});
		expectSilentDeny(await gate(stdinOf(over)));
	});

	it("denies native side-effect tools and anything not explicitly mapped", async () => {
		const names = [
			"fs_write",
			"execute_bash",
			"write",
			"shell",
			"mcp_alpha_missing",
			"mcp_alpha_echo_extra",
			"mcp_alpha",
			"mcp__echo",
			"mcp_echo",
			"mcp_ALPHA_echo",
			"MCP_alpha_echo",
			"mcp_alpha_echo ",
			"@alpha/echo",
			"mcp_alpha_file____notes_txt",
			`mcp_alpha_${SECRET}`,
		];
		for (const name of names) {
			const run = await gate(stdinOf(hookEvent({ tool_name: name })));
			expectSilentDeny(run);
		}
	});

	it("never guesses a mapping by splitting underscores", async () => {
		const ambiguous = await gate(
			stdinOf(hookEvent({ tool_name: "mcp_a_b_c" })),
		);
		expectSilentDeny(ambiguous);
		expect(ambiguous.err).toContain("AMBIGUOUS");
		const unmapped = await gate(
			stdinOf(hookEvent({ tool_name: "mcp_alpha_echo_extra" })),
		);
		expectSilentDeny(unmapped);
		expect(unmapped.err).toContain("UNMAPPED");
	});

	it("denies mapped tools that the signed policy hard-denies", async () => {
		for (const name of ["mcp_alpha_nuke", "mcp_alpha_run_shell"]) {
			const run = await gate(stdinOf(hookEvent({ tool_name: name })));
			expectSilentDeny(run);
			expect(run.err).toContain("HARD_DENY");
		}
		const allowed = await gate(
			stdinOf(hookEvent({ tool_name: "mcp_alpha_send_http" })),
		);
		expect(allowed.code).toBe(0);
	});

	it("verifies the signed policy and fails closed on every profile defect", async () => {
		const dir = tempDir("gate-bad");
		const operator = await keyOf(home, "operator");
		const receipt = await keyOf(home, "receipt");
		const stranger = await generateEd25519KeyPair();
		const strangerKey: OperatorKey = {
			privateKey: stranger.privateKey,
			keyId: await computeKeyId(await exportPublicKeySpki(stranger.publicKey)),
		};
		const ok = await signedPolicy(operator);
		const profiles = [
			writeJson(dir, "tampered.json", { ...ok, policyVersion: "other" }),
			writeJson(dir, "wrong-role.json", await signedPolicy(receipt)),
			writeJson(dir, "unknown.json", await signedPolicy(strangerKey)),
			writeJson(dir, "unsigned.json", unsignedPolicy(operator.keyId)),
			writeJson(dir, "extra.json", { ...ok, mapping: { x: "y" } }),
			join(dir, "missing.json"),
		];
		const garbage = join(dir, "garbage.json");
		writeFileSync(garbage, "{ not json");
		profiles.push(garbage);
		const duplicate = join(dir, "duplicate.json");
		writeFileSync(duplicate, '{"schemaVersion":1,"schemaVersion":1}');
		profiles.push(duplicate);
		for (const path of profiles) {
			const run = await gate(stdinOf(hookEvent()), {}, path);
			expectSilentDeny(run);
		}
	});

	it("denies bad argv and unknown environment without reading stdin", async () => {
		let read = false;
		async function* watched(): AsyncGenerator<string> {
			read = true;
			yield hookEvent();
		}
		const argvs: string[][] = [
			["hook-gate"],
			["hook-gate", "--profile"],
			["hook-gate", gateProfile],
			["hook-gate", "--profile", gateProfile, "extra"],
			["hook-gate", "--profile", `${gateProfile}; calc`],
			["hook-gate", "--profile", gateProfile, "--profile", gateProfile],
		];
		for (const argv of argvs) {
			const run = await cli(argv, { stdin: watched() });
			expectSilentDeny(run);
		}
		const env = await gate(watched(), {
			env: { AEGIS_HOME: home, AEGIS_BYPASS: "1" },
		});
		expectSilentDeny(env);
		expect(read).toBe(false);
	});

	it("takes identity only from the local profile, never from cwd or session_id", async () => {
		const variants = [
			{ cwd: "/work/project", session_id: "session-1" },
			{ cwd: "C:\\somewhere\\else", session_id: "fresh-clean-run" },
			{
				cwd: "../../../etc",
				session_id: "00000000-0000-0000-0000-000000000000",
			},
			{ cwd: "", session_id: "" },
		];
		const allowed: number[] = [];
		const denied: number[] = [];
		for (const variant of variants) {
			allowed.push((await gate(stdinOf(hookEvent(variant)))).code);
			denied.push(
				(await gate(stdinOf(hookEvent({ ...variant, tool_name: "fs_write" }))))
					.code,
			);
		}
		expect(allowed).toEqual([0, 0, 0, 0]);
		expect(denied).toEqual([2, 2, 2, 2]);
	});

	it("enforces the process deadline when stdin never completes", async () => {
		async function* hang(): AsyncGenerator<string> {
			await new Promise<void>(() => undefined);
			yield "";
		}
		const started = performance.now();
		const run = await gate(hang(), { hookDeadlineMs: 60 });
		expectSilentDeny(run);
		expect(run.err).toContain("DEADLINE");
		expect(performance.now() - started).toBeLessThan(5000);
		const slow = await gate(hang(), { hookDeadlineMs: 0 });
		expect(slow.code).toBe(2);
		const tooLong = await gate(hang(), { hookDeadlineMs: 60_000 });
		expect(tooLong.code).toBe(2);
		expect(tooLong.err).not.toContain("DEADLINE");
	});

	it("neither dispatches, spawns, nor touches approval state", async () => {
		const database = join(approveHome, "state.sqlite");
		const before = fileDigest(database);
		const rowsBefore = approvalRows(approveHome);
		const runtime = new RecordingRuntime();
		const profile = writeJson(
			tempDir("gate-state"),
			"profile.json",
			await signedPolicy(await keyOf(approveHome, "operator")),
		);
		const results: number[] = [];
		for (const name of ["mcp_alpha_echo", "mcp_alpha_send_http", "fs_write"]) {
			results.push(
				(
					await gate(
						stdinOf(hookEvent({ tool_name: name })),
						{ env: { AEGIS_HOME: approveHome }, runtime },
						profile,
					)
				).code,
			);
		}
		expect(results).toEqual([0, 0, 2]);
		expect(runtime.launches).toHaveLength(0);
		expect(fileDigest(database)).toBe(before);
		expect(approvalRows(approveHome)).toBe(rowsBefore);
		expect(statSync(database).size).toBeGreaterThan(0);
	});

	it("keeps secrets out of diagnostics even on operational failures", async () => {
		const bad = join(tempDir("gate-secret"), `${"s".repeat(40)}.json`);
		const run = await gate(
			stdinOf(
				hookEvent({
					cwd: SECRET,
					session_id: SECRET,
					tool_name: "fs_write",
					tool_input: { token: SECRET },
				}),
			),
			{},
			bad,
		);
		expectSilentDeny(run);
		expect(run.err).not.toContain("ssss");
		const mixed = await gate(
			stdinOf(
				hookEvent({ cwd: SECRET, session_id: SECRET, tool_input: SECRET }),
			),
		);
		expect(mixed.code).toBe(0);
		expect(mixed.err).toBe("");
	});
});
