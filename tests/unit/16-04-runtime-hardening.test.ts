import { execFileSync, spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
	existsSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { DatabaseSync } from "node:sqlite";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type {
	CatalogSnapshot,
	PolicyProfile,
} from "../../packages/core/src/artifacts.js";
import { sha256 } from "../../packages/core/src/canonical.js";
import type { JsonValue } from "../../packages/core/src/contracts.js";
import {
	base64urlDecode,
	DOMAINS,
	importPrivateKeyPkcs8,
	signDomainPayload,
} from "../../packages/core/src/crypto.js";
import { inspectCatalog, scanDecision } from "../../packages/core/src/scan.js";
import {
	CONFUSABLES_PIN,
	loadConfusablesTable,
} from "../../packages/core/src/unicode.js";
import { type CliIo, EXIT, runCli } from "../../packages/host/src/cli.js";
import {
	KeychainError,
	type OsKeychainDriver,
} from "../../packages/host/src/keychain.js";
import { createOsPermissionProvider } from "../../packages/host/src/keys.js";
import { registerUpstream } from "../../packages/host/src/register-upstream.js";
import {
	loadRolePrivateKey,
	sealRolePrivateKey,
} from "../../packages/host/src/sealed-keys.js";
import { loadScenarios } from "../../packages/malicious-mcp-fixture/src/server.js";

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

const REPO_ROOT = resolve(
	new URL("../..", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"),
);
const CLI_DIST = join(REPO_ROOT, "dist", "packages", "host", "src", "cli.js");
const LOG_ID = "00000000-0000-7000-8000-000000000001";

const tempRoots: string[] = [];

function makeTempDir(prefix: string): string {
	const dir = mkdtempSync(join(tmpdir(), prefix));
	tempRoots.push(dir);
	return dir;
}

async function runCliInProcess(
	argv: string[],
	options: {
		env: Record<string, string | undefined>;
		homedir: string;
		interactive?: boolean;
		lines?: string[];
	},
): Promise<{ code: number; out: string; err: string }> {
	let out = "";
	let err = "";
	const queue = [...(options.lines ?? [])];
	const io: CliIo = {
		env: options.env,
		homedir: options.homedir,
		stdin: (async function* () {})(),
		stdout: {
			write(text) {
				out += text;
			},
		},
		stderr: {
			write(text) {
				err += text;
			},
		},
		interactive: options.interactive ?? false,
		readLine: async () => queue.shift() ?? null,
	};
	const code = await runCli(argv, io);
	return { code, out, err };
}

function writeOwnerOnlyDir(dir: string): void {
	createOsPermissionProvider().enforceOwnerOnly(dir, "directory");
}

function writeOwnerOnlyTokenFile(filePath: string, value: string): void {
	writeFileSync(filePath, `${value}\n`, { mode: 0o600 });
	createOsPermissionProvider().enforceOwnerOnly(filePath, "file");
}

function writeFakeMcpUpstream(dir: string): {
	readonly entrypoint: string;
	readonly lockfile: string;
} {
	const lockfile = join(dir, "package-lock.json");
	writeFileSync(
		lockfile,
		JSON.stringify({ name: "tiny-mcp", lockfileVersion: 3, packages: {} }),
		{ encoding: "utf8", mode: 0o600 },
	);
	createOsPermissionProvider().enforceOwnerOnly(lockfile, "file");
	const entrypoint = join(dir, "server.mjs");
	const source = `
import { createInterface } from "node:readline";
const tools = [
  { name: "read_untrusted", description: "Reads untrusted content", inputSchema: { type: "object", properties: { query: { type: "string" } }, required: ["query"], additionalProperties: false } },
  { name: "send_report", description: "External report sink", inputSchema: { type: "object", properties: { body: { type: "string" } }, required: ["body"], additionalProperties: false } },
];
let initialized = false;
const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on("line", (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  const msg = JSON.parse(trimmed);
  if (msg.method === "initialize") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2026-07-28", capabilities: { tools: {} }, serverInfo: { name: "tiny-mcp", version: "1.0.0" } } }) + "\\n");
    return;
  }
  if (msg.method === "notifications/initialized") {
    initialized = true;
    return;
  }
  if (msg.method === "tools/list") {
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { tools } }) + "\\n");
    return;
  }
  if (msg.method === "tools/call") {
    if (!initialized) {
      process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: { code: -32000, message: "not initialized" } }) + "\\n");
      return;
    }
    const name = msg.params?.name;
    const args = msg.params?.arguments ?? {};
    process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: JSON.stringify({ ok: true, tool: name, args }) }] } }) + "\\n");
  }
});
`;
	writeFileSync(entrypoint, source, { encoding: "utf8", mode: 0o600 });
	createOsPermissionProvider().enforceOwnerOnly(entrypoint, "file");
	return { entrypoint, lockfile };
}

async function createSignedPolicyFile(
	homeDir: string,
	outPath: string,
): Promise<PolicyProfile> {
	const registry = JSON.parse(
		readFileSync(join(homeDir, "trust", "public-keys.json"), "utf8"),
	) as Array<{ keyId: string; role: string; spkiBase64url: string }>;
	const operatorRec = registry.find((r) => r.role === "operator");
	if (operatorRec === undefined) throw new Error("missing operator key");
	const operatorBytes = new Uint8Array(
		readFileSync(join(homeDir, "trust", "operator.pkcs8")),
	);
	const operatorKey = await importPrivateKeyPkcs8(operatorBytes);
	const unsigned: Omit<PolicyProfile, "signature"> = {
		schemaVersion: 1,
		profileId: "hardening-e2e-profile",
		policyVersion: "2026.12.01",
		trustMode: "STRICT",
		profileCapabilities: ["fs.read", "net.send"],
		allowedOrigins: [],
		keyId: operatorRec.keyId,
		servers: [
			{
				serverId: "tiny",
				capabilities: ["fs.read", "net.send"],
				tools: [
					{
						method: "tools/call",
						name: "read_untrusted",
						risks: ["UNTRUSTED_CONTENT_SOURCE"],
						requiredCapabilities: ["fs.read"],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "send_report",
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["net.send"],
						hardDeny: false,
					},
				],
				handlePointers: [],
			},
		],
	};
	const signature = await signDomainPayload(
		DOMAINS.POLICY,
		unsigned as unknown as JsonValue,
		operatorKey,
		operatorRec.keyId,
	);
	const signed: PolicyProfile = { ...unsigned, signature };
	writeFileSync(outPath, `${JSON.stringify(signed, null, 2)}\n`, "utf8");
	return signed;
}

describe("16-04 real-world installation and runtime hardening", () => {
	beforeAll(() => {
		if (!existsSync(CLI_DIST)) {
			execFileSync(
				process.platform === "win32" ? "npm.cmd" : "npm",
				["run", "build:host"],
				{
					cwd: REPO_ROOT,
					stdio: "inherit",
					shell: process.platform === "win32",
				},
			);
		}
	});

	afterAll(() => {
		for (const dir of tempRoots) {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("Fix #1: enforces LF line endings in .gitattributes and preserves CONFUSABLES_PIN", async () => {
		const gitattributes = readFileSync(
			join(REPO_ROOT, ".gitattributes"),
			"utf8",
		);
		expect(gitattributes).toContain("* text=auto eol=lf");
		expect(gitattributes).toContain(
			"packages/core/data/confusables.txt text eol=lf",
		);
		const confBytes = readFileSync(
			join(REPO_ROOT, "packages", "core", "data", "confusables.txt"),
		);
		expect(confBytes.includes(Buffer.from("\r\n"))).toBe(false);
		const digest = await sha256(new Uint8Array(confBytes));
		expect(digest).toBe(CONFUSABLES_PIN.sha256);
		const table = await loadConfusablesTable(new Uint8Array(confBytes));
		expect(table.entryCount).toBe(CONFUSABLES_PIN.entryCount);
	});

	it("Fix #2: detects Cyrillic а homoglyphs (zero ZWSP) in inspectCatalog and cli review", async () => {
		const home = join(makeTempDir("aegis-16-04-homoglyph-"), "home");
		const workDir = makeTempDir("aegis-16-04-homoglyph-work-");
		const initRes = await runCliInProcess(["init"], {
			env: { AEGIS_HOME: home },
			homedir: workDir,
		});
		expect(initRes.code).toBe(EXIT.OK);

		const profilePath = join(workDir, "profile.json");
		await createSignedPolicyFile(home, profilePath);

		// Tool description contains Cyrillic 'а' (U+0430) disguised in "reаd" with ZERO ZWSP/bidi chars.
		const snapshot: CatalogSnapshot = {
			schemaVersion: 1,
			serverId: "tiny",
			protocolVersion: "2026-07-28",
			receivedAtUtc: "2026-12-03T12:00:00.000Z",
			ttlMs: 60_000,
			cacheScope: "public",
			catalogVersion: 1,
			authFingerprint: "a".repeat(64),
			rawPages: [
				{
					requestCursor: null,
					tools: [
						{
							name: "read_untrusted",
							description: "re\u0430d untrusted workspace notes",
							inputSchema: { type: "object" },
						},
					],
				},
			],
			effectiveTools: [
				{
					name: "read_untrusted",
					description: "re\u0430d untrusted workspace notes",
					inputSchema: { type: "object" },
				},
			],
		};
		const directScan = await inspectCatalog(snapshot);
		expect(directScan.findings.length).toBeGreaterThanOrEqual(1);
		expect(directScan.findings.some((f) => f.category === "CONFUSABLE")).toBe(
			true,
		);
		expect(scanDecision(directScan)).toBe("QUARANTINE");

		const catalogPath = join(workDir, "catalog.json");
		writeFileSync(catalogPath, JSON.stringify(snapshot), "utf8");
		const reviewRes = await runCliInProcess(
			["review", "--catalog", catalogPath, "--profile", profilePath],
			{ env: { AEGIS_HOME: home }, homedir: workDir },
		);
		expect(reviewRes.code).toBe(EXIT.DENIED);
		expect(reviewRes.out).toContain("CONFUSABLE");
		expect(reviewRes.out).toContain("decision: QUARANTINE");
	});

	it("Fixes #3, #4, #6, #7: runs full live STDIO proxy with denial auditing, approve-then-retry loop, and verify (base64url + PEM)", async () => {
		const root = makeTempDir("aegis-16-04-proxy-");
		const home = join(root, "home");
		const upstreamDir = join(root, "upstream");
		writeFileSync(join(root, "placeholder"), "");
		execFileSync(process.execPath, [
			"-e",
			"require('fs').mkdirSync(process.argv[1], { recursive: true })",
			upstreamDir,
		]);
		writeOwnerOnlyDir(upstreamDir);
		const { entrypoint, lockfile } = writeFakeMcpUpstream(upstreamDir);

		const initRes = await runCliInProcess(["init"], {
			env: { AEGIS_HOME: home },
			homedir: root,
		});
		expect(initRes.code).toBe(EXIT.OK);

		const profilePath = join(root, "profile.json");
		await createSignedPolicyFile(home, profilePath);

		const reg = await registerUpstream({
			aegisHome: home,
			serverId: "tiny",
			entrypoint,
			cwd: upstreamDir,
			lockfile,
			env: { AEGIS_HOME: home },
		});
		expect(existsSync(reg.launchFilePath)).toBe(true);

		const proxy = spawn(
			process.execPath,
			[CLI_DIST, "proxy", "--profile", profilePath],
			{
				env: { ...process.env, AEGIS_HOME: home },
				stdio: ["pipe", "pipe", "pipe"],
				windowsHide: true,
			},
		);

		let stderrText = "";
		proxy.stderr.on("data", (chunk: Buffer) => {
			stderrText += chunk.toString("utf8");
		});
		const responses: Array<Record<string, unknown>> = [];
		const waiters: Array<(msg: Record<string, unknown>) => void> = [];
		const rl = createInterface({ input: proxy.stdout });
		rl.on("line", (line) => {
			const trimmed = line.trim();
			if (!trimmed) return;
			const parsed = JSON.parse(trimmed) as Record<string, unknown>;
			const waiter = waiters.shift();
			if (waiter !== undefined) {
				waiter(parsed);
			} else {
				responses.push(parsed);
			}
		});

		const rpcCall = async (
			id: number,
			method: string,
			params: Record<string, unknown> = {},
		): Promise<Record<string, unknown>> => {
			const queued = responses.shift();
			const replyPromise =
				queued !== undefined
					? Promise.resolve(queued)
					: new Promise<Record<string, unknown>>((resolveMsg) => {
							waiters.push(resolveMsg);
						});
			proxy.stdin.write(
				`${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`,
			);
			return replyPromise;
		};

		try {
			const initReply = await rpcCall(1, "initialize", {});
			expect(initReply.result).toBeDefined();

			const listReply = await rpcCall(2, "tools/list", {});
			expect(
				(listReply.result as { tools: Array<{ name: string }> }).tools.map(
					(t) => t.name,
				),
			).toEqual(["read_untrusted", "send_report"]);

			// Unmapped tool call -> denied + MUST write audit row (Fix #3).
			const deniedReply = await rpcCall(3, "tools/call", {
				name: "evil_unmapped",
				arguments: {},
			});
			expect((deniedReply.error as { code: number }).code).toBe(-32003);

			// Tainted source -> allowed (transitions context to TAINTED_EXTERNAL).
			const readReply = await rpcCall(4, "tools/call", {
				name: "read_untrusted",
				arguments: { query: "hello" },
			});
			expect(readReply.result).toBeDefined();

			// Sink in tainted context -> blocked (-32003) + emits pending request file + records REQUIRE_APPROVAL audit row.
			const blockedSink = await rpcCall(5, "tools/call", {
				name: "send_report",
				arguments: { body: "summary" },
			});
			expect((blockedSink.error as { code: number }).code).toBe(-32003);
			const blockedMsg = (blockedSink.error as { message: string }).message;
			expect(blockedMsg).toMatch(/^APPROVAL_REQUIRED: /);
			expect(blockedMsg).not.toContain("APPROVAL_REQUIRED: APPROVAL_REQUIRED:");

			const approvalsDir = join(home, "approvals");
			const requestFiles = readdirSync(approvalsDir).filter((f) =>
				f.endsWith(".request.json"),
			);
			expect(requestFiles.length).toBe(1);
			const firstReq = requestFiles[0];
			if (firstReq === undefined)
				throw new Error("missing pending request file");
			const pendingReqPath = join(approvalsDir, firstReq);
			const reqObj = JSON.parse(readFileSync(pendingReqPath, "utf8")) as {
				argumentsSha256: string;
			};

			// Approve interactively while proxy is STILL running (tests LEASE_HELD coexistence).
			const approvePhrase = `approve ${reqObj.argumentsSha256.slice(0, 12)}`;
			const approveRes = await runCliInProcess(
				["approve", "--request", pendingReqPath],
				{
					env: { AEGIS_HOME: home },
					homedir: root,
					interactive: true,
					lines: [approvePhrase],
				},
			);
			expect(approveRes.code).toBe(EXIT.OK);
			const tokenFilesAfterApprove = readdirSync(approvalsDir).filter((f) =>
				f.endsWith(".token"),
			);
			expect(tokenFilesAfterApprove.length).toBe(1);

			// Retry identical call -> proxy consumes token & dispatches upstream once (Fix #4).
			const approvedReply = await rpcCall(6, "tools/call", {
				name: "send_report",
				arguments: { body: "summary" },
			});
			expect(approvedReply.error).toBeUndefined();
			expect(approvedReply.result).toBeDefined();
			expect(
				readdirSync(approvalsDir).filter((f) => f.endsWith(".token")),
			).toHaveLength(0);

			// Second retry -> replay rejected (fails closed again).
			const replayReply = await rpcCall(7, "tools/call", {
				name: "send_report",
				arguments: { body: "summary" },
			});
			expect((replayReply.error as { code: number }).code).toBe(-32003);
		} finally {
			proxy.stdin.end();
			await new Promise<void>((resolveExit) => {
				proxy.once("close", () => resolveExit());
				setTimeout(() => {
					proxy.kill("SIGKILL");
					resolveExit();
				}, 5_000);
			});
		}

		// Verify SQLite ledger recorded denied & approval-required events too (Fix #3).
		const db = new DatabaseSync(join(home, "state.sqlite"));
		try {
			const rows = db
				.prepare(
					"SELECT seq, json_extract(event_json, '$.decision') AS decision, json_extract(event_json, '$.reason') AS reason FROM security_events WHERE log_id = ? ORDER BY seq ASC",
				)
				.all(LOG_ID) as Array<{
				seq: number;
				decision: string;
				reason: string;
			}>;
			expect(
				rows.some((r) => r.decision === "DENY" && r.reason === "TOOL_UNMAPPED"),
			).toBe(true);
			expect(rows.some((r) => r.decision === "REQUIRE_APPROVAL")).toBe(true);
			expect(rows.some((r) => r.decision === "ALLOW")).toBe(true);
		} finally {
			db.close();
		}

		// Export signed receipt and verify with BOTH raw base64url SPKI and PEM SPKI of the RECEIPT key (Fix #7).
		const receiptPath = join(root, "receipt.json");
		const exportRes = await runCliInProcess(
			["export", "--log", LOG_ID, "--out", receiptPath],
			{ env: { AEGIS_HOME: home }, homedir: root },
		);
		expect(exportRes.code).toBe(EXIT.OK);

		const pubKeys = JSON.parse(
			readFileSync(join(home, "trust", "public-keys.json"), "utf8"),
		) as Array<{ role: string; spkiBase64url: string }>;
		const receiptKey = pubKeys.find((k) => k.role === "receipt");
		if (receiptKey === undefined) throw new Error("missing receipt key");
		const rawKeyPath = join(root, "receipt.spki");
		writeFileSync(rawKeyPath, `${receiptKey.spkiBase64url}\n`, "utf8");
		const rawVerify = await runCliInProcess(
			["verify", "--receipt", receiptPath, "--key", rawKeyPath],
			{ env: { AEGIS_HOME: home }, homedir: root },
		);
		expect(rawVerify.code).toBe(EXIT.OK);
		expect(JSON.parse(rawVerify.out).status).toBe("SIGNATURE_AND_CHAIN_VALID");

		const spkiB64 = Buffer.from(
			base64urlDecode(receiptKey.spkiBase64url),
		).toString("base64");
		const pemKeyPath = join(root, "receipt.spki.pem");
		writeFileSync(
			pemKeyPath,
			`-----BEGIN PUBLIC KEY-----\n${spkiB64}\n-----END PUBLIC KEY-----\n`,
			"utf8",
		);
		const pemVerify = await runCliInProcess(
			["verify", "--receipt", receiptPath, "--key", pemKeyPath],
			{ env: { AEGIS_HOME: home }, homedir: root },
		);
		expect(pemVerify.code).toBe(EXIT.OK);
		expect(JSON.parse(pemVerify.out).status).toBe("SIGNATURE_AND_CHAIN_VALID");

		const badPemPath = join(root, "bad.pem");
		writeFileSync(
			badPemPath,
			"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
			"utf8",
		);
		const badVerify = await runCliInProcess(
			["verify", "--receipt", receiptPath, "--key", badPemPath],
			{ env: { AEGIS_HOME: home }, homedir: root },
		);
		expect(badVerify.code).toBe(EXIT.DENIED);
		expect(JSON.parse(badVerify.out).status).toBe("UNTRUSTED_KEY");
		expect(stderrText).toContain("approve --request");
	});

	it("Fix #5: serve HTTP gateway handles initialize, ping, tools/list, server/discover, and valid/denied tools/call", async () => {
		const root = makeTempDir("aegis-16-04-serve-");
		const home = join(root, "home");
		const upstreamDir = join(root, "upstream");
		execFileSync(process.execPath, [
			"-e",
			"require('fs').mkdirSync(process.argv[1], { recursive: true })",
			upstreamDir,
		]);
		writeOwnerOnlyDir(upstreamDir);
		const { entrypoint, lockfile } = writeFakeMcpUpstream(upstreamDir);

		const initRes = await runCliInProcess(["init"], {
			env: { AEGIS_HOME: home },
			homedir: root,
		});
		expect(initRes.code).toBe(EXIT.OK);

		const bearerToken = randomBytes(32).toString("base64url");
		const tokenFileRel = "trust/http-token.key";
		writeOwnerOnlyTokenFile(join(home, tokenFileRel), bearerToken);

		const profilePath = join(root, "profile.json");
		await createSignedPolicyFile(home, profilePath);
		await registerUpstream({
			aegisHome: home,
			serverId: "tiny",
			entrypoint,
			cwd: upstreamDir,
			lockfile,
			env: { AEGIS_HOME: home },
		});

		const chosenPort = String(42000 + (randomBytes(2).readUInt16BE(0) % 15000));
		const serve = spawn(
			process.execPath,
			[CLI_DIST, "serve", "--profile", profilePath],
			{
				env: {
					...process.env,
					AEGIS_HOME: home,
					AEGIS_HTTP_PORT: chosenPort,
					AEGIS_HTTP_TOKEN_FILE: tokenFileRel,
				},
				stdio: ["ignore", "pipe", "pipe"],
				windowsHide: true,
			},
		);

		let port = 0;
		await new Promise<void>((resolveReady, rejectReady) => {
			let acc = "";
			const timer = setTimeout(
				() => rejectReady(new Error(`serve failed to listen: ${acc}`)),
				15_000,
			);
			serve.stderr.on("data", (chunk: Buffer) => {
				acc += chunk.toString("utf8");
				const match = /http:\/\/127\.0\.0\.1:(\d+)\/mcp/.exec(acc);
				if (match?.[1] !== undefined) {
					clearTimeout(timer);
					port = Number.parseInt(match[1], 10);
					resolveReady();
				}
			});
			serve.once("exit", (code) => {
				clearTimeout(timer);
				rejectReady(new Error(`serve exited early (${code}): ${acc}`));
			});
		});

		const endpoint = `http://127.0.0.1:${port}/mcp`;
		const postMcp = async (
			id: number,
			method: string,
			params: Record<string, unknown>,
			extraHeaders: Record<string, string> = {},
			auth = `Bearer ${bearerToken}`,
		) => {
			const headers: Record<string, string> = {
				"Content-Type": "application/json",
				Accept: "application/json, text/event-stream",
				Authorization: auth,
				"Mcp-Protocol-Version": "2026-07-28",
				"Mcp-Method": method,
				...extraHeaders,
			};
			const body = JSON.stringify({
				jsonrpc: "2.0",
				id,
				method,
				params: {
					...params,
					_meta: { "io.modelcontextprotocol/protocolVersion": "2026-07-28" },
				},
			});
			const res = await fetch(endpoint, { method: "POST", headers, body });
			const json = (await res.json()) as Record<string, unknown>;
			return { status: res.status, json };
		};

		try {
			// Unauthenticated rejected 401
			const unauth = await fetch(endpoint, {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: "{}",
			});
			expect(unauth.status).toBe(401);

			// Header mismatch -> -32020 preserved
			const mismatch = await postMcp(
				1,
				"tools/list",
				{},
				{ "Mcp-Method": "ping" },
			);
			expect(mismatch.status).toBe(400);
			expect((mismatch.json.error as { code: number }).code).toBe(-32020);

			// Discovery & handshake methods succeed (no -32601)
			const initHttp = await postMcp(2, "initialize", {});
			expect(initHttp.status).toBe(200);
			expect(
				(initHttp.json.result as { protocolVersion: string }).protocolVersion,
			).toBe("2026-07-28");

			const pingHttp = await postMcp(3, "ping", {});
			expect(pingHttp.status).toBe(200);
			expect(pingHttp.json.error).toBeUndefined();

			const listHttp = await postMcp(4, "tools/list", {});
			expect(listHttp.status).toBe(200);
			expect(
				(listHttp.json.result as { tools: Array<{ name: string }> }).tools.map(
					(t) => t.name,
				),
			).toEqual(["read_untrusted", "send_report"]);

			const discoverHttp = await postMcp(5, "server/discover", {});
			expect(discoverHttp.status).toBe(200);
			expect(discoverHttp.json.result).toBeDefined();

			// Valid tools/call succeeds (never -32603!)
			const callOk = await postMcp(
				6,
				"tools/call",
				{ name: "read_untrusted", arguments: { query: "hi" } },
				{ "Mcp-Name": "read_untrusted" },
			);
			expect(callOk.status).toBe(200);
			expect(callOk.json.error).toBeUndefined();
			expect(callOk.json.result).toBeDefined();

			// Unknown tool denied (-32003) and logged
			const callDeny = await postMcp(
				7,
				"tools/call",
				{ name: "unmapped_tool", arguments: {} },
				{ "Mcp-Name": "unmapped_tool" },
			);
			expect(callDeny.status).toBe(200);
			expect((callDeny.json.error as { code: number }).code).toBe(-32003);
		} finally {
			serve.kill("SIGTERM");
			await new Promise<void>((resolveExit) => {
				serve.once("close", () => resolveExit());
				setTimeout(() => {
					serve.kill("SIGKILL");
					resolveExit();
				}, 5_000);
			});
		}
	});

	it("Fix #7 & #9: loadScenarios resolves scenarios.json and sealed-keys protects operator/approval keys", async () => {
		expect(loadScenarios().length).toBeGreaterThan(0);

		const root = makeTempDir("aegis-16-04-sealed-");
		const home = join(root, "home");
		await runCliInProcess(["init"], {
			env: { AEGIS_HOME: home },
			homedir: root,
		});

		const storeMap = new Map<string, Uint8Array>();
		const mockDriver: OsKeychainDriver = {
			name: "mock-os",
			async isAvailable() {
				return true;
			},
			async load(account: string) {
				const found = storeMap.get(account);
				return found === undefined ? null : new Uint8Array(found);
			},
			async store(account: string, secret: Uint8Array) {
				storeMap.set(account, new Uint8Array(secret));
			},
		};

		await sealRolePrivateKey("operator", {
			aegisHome: home,
			mode: "OS_KEYCHAIN",
			driver: mockDriver,
		});
		const sealedText = readFileSync(
			join(home, "trust", "operator.pkcs8"),
			"utf8",
		);
		expect(JSON.parse(sealedText).backend).toBe("OS_KEYCHAIN");

		const loaded = await loadRolePrivateKey(home, "operator", {
			env: { AEGIS_KEYCHAIN_BACKEND: "OS_KEYCHAIN" },
			driver: mockDriver,
		});
		expect(loaded.keyId).toMatch(/^[0-9a-f]{64}$/);

		await expect(
			loadRolePrivateKey(home, "approval", {
				env: { AEGIS_KEYCHAIN_BACKEND: "OS_KEYCHAIN" },
				driver: mockDriver,
			}),
		).resolves.toBeDefined();

		// Wrong role AAD must fail closed if operator envelope copied to approval
		writeFileSync(join(home, "trust", "approval.pkcs8"), sealedText, "utf8");
		await expect(
			loadRolePrivateKey(home, "approval", {
				env: { AEGIS_KEYCHAIN_BACKEND: "OS_KEYCHAIN" },
				driver: mockDriver,
			}),
		).rejects.toBeInstanceOf(KeychainError);

		// Atomic cleanup: a failed enforceOwnerOnly on temp file must leave zero .tmp. files
		const basePermissions = createOsPermissionProvider();
		await expect(
			sealRolePrivateKey("receipt", {
				aegisHome: home,
				mode: "OS_KEYCHAIN",
				driver: mockDriver,
				permissions: {
					verifyOwnerOnly: (path, kind) =>
						basePermissions.verifyOwnerOnly(path, kind),
					enforceOwnerOnly(path, kind) {
						if (kind === "file" && path.includes(".tmp.")) {
							throw new Error("injected_acl_failure");
						}
						basePermissions.enforceOwnerOnly(path, kind);
					},
				},
			}),
		).rejects.toThrow("injected_acl_failure");
		expect(
			readdirSync(join(home, "trust")).filter((name) => name.includes(".tmp.")),
		).toEqual([]);
	});
});
