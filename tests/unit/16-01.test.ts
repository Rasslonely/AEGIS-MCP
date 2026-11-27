import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import type { JsonValue } from "../../packages/core/src/contracts.js";
import { buildModernPost } from "../../packages/core/src/modern.js";
import { RPC_ERROR_CODES } from "../../packages/core/src/wire.js";
import { parseArgv } from "../../packages/host/src/cli.js";
import { GatewayError } from "../../packages/host/src/gateway.js";
import { ProcessError } from "../../packages/host/src/process.js";
import { UpstreamHttpError } from "../../packages/host/src/upstream-http.js";
import {
	CLIENT_HOSTS,
	ConfigGenerationError,
	generateClientConfig,
	PROXY_BINARY,
	runConformanceVectors,
	validateClientConfig,
} from "../../packages/interop/src/conformance.js";
import {
	InteropError,
	type InteropHarness,
	openHarness,
	SERVER_IDS,
} from "../../packages/interop/src/real-mcp-harness.js";

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

/* ------------------------------------------------------------------ */
/* Real resources only: real child processes, real TLS sockets, real    */
/* SQLite files, real Ed25519 keys. Nothing is mocked or stubbed.       */
/* ------------------------------------------------------------------ */

const opened: InteropHarness[] = [];
const scratch: string[] = [];

async function open(
	options: Parameters<typeof openHarness>[0],
): Promise<InteropHarness> {
	const harness = await openHarness(options);
	opened.push(harness);
	return harness;
}

afterAll(async () => {
	for (const harness of opened.splice(0)) {
		await harness.close();
	}
	for (const dir of scratch.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

function scratchDir(): string {
	const dir = mkdtempSync(join(tmpdir(), "aegis-16-01-"));
	scratch.push(dir);
	return dir;
}

function sha256Hex(text: string): string {
	return createHash("sha256").update(text, "utf8").digest("hex");
}

async function failureOf(promise: Promise<unknown>): Promise<unknown> {
	try {
		await promise;
	} catch (error) {
		return error;
	}
	throw new Error("expected the promise to reject");
}

async function gatewayFailure(
	promise: Promise<unknown>,
): Promise<GatewayError> {
	const error = await failureOf(promise);
	expect(error).toBeInstanceOf(GatewayError);
	return error as GatewayError;
}

/* ------------------------------------------------------------------ */
/* Conformance vectors                                                  */
/* ------------------------------------------------------------------ */

describe("16-01 conformance vectors for 2026-07-28 and 2025-11-25", () => {
	const vectors = runConformanceVectors();

	it("covers both protocol revisions and every vector passes", () => {
		const revisions = new Set(vectors.map((vector) => vector.revision));
		expect([...revisions].sort()).toEqual(["2025-11-25", "2026-07-28"]);
		expect(vectors.length).toBeGreaterThanOrEqual(10);
		const failed = vectors.filter((vector) => vector.status !== "PASSED");
		expect(failed).toEqual([]);
		expect(new Set(vectors.map((vector) => vector.id)).size).toBe(
			vectors.length,
		);
	});

	it("includes the header mismatch, method gating and MRTR vectors", () => {
		const ids = vectors.map((vector) => vector.id);
		for (const id of [
			"modern.headers.agree",
			"modern.headers.name-mismatch",
			"modern.headers.method-mismatch",
			"modern.endpoint.get-delete-405",
			"modern.version.unsupported",
			"modern.mrtr.round-limit",
			"legacy.profile.closed",
			"legacy.headers.constants",
			"legacy.era.no-silent-upgrade",
		]) {
			expect(ids).toContain(id);
		}
		const mismatch = vectors.find(
			(vector) => vector.id === "modern.headers.name-mismatch",
		);
		expect(mismatch?.detail).toContain(String(RPC_ERROR_CODES.HEADER_MISMATCH));
	});
});

/* ------------------------------------------------------------------ */
/* Host config generation                                               */
/* ------------------------------------------------------------------ */

describe("16-01 host client config generation", () => {
	let dir = "";
	let profilePath = "";
	let aegisHome = "";
	const profileText = '{"schemaVersion":1,"profileId":"interop-profile"}\n';

	beforeAll(() => {
		dir = scratchDir();
		profilePath = join(dir, "reviewed-profile.json");
		aegisHome = join(dir, "aegis-home");
		writeFileSync(profilePath, profileText);
	});

	it("covers exactly kiro, claude-desktop and cursor", () => {
		expect([...CLIENT_HOSTS]).toEqual(["kiro", "claude-desktop", "cursor"]);
	});

	it.each(CLIENT_HOSTS)(
		"%s config launches the real proxy command with a pinned absolute profile",
		(host) => {
			const config = generateClientConfig({
				host,
				serverId: "docs-main",
				profilePath,
				aegisHome,
			});
			expect(config.profileSha256).toBe(sha256Hex(profileText));
			const parsed = JSON.parse(config.text) as {
				mcpServers: Record<
					string,
					{ command: string; args: string[]; env: Record<string, string> }
				>;
			};
			const entry = parsed.mcpServers[config.entryName];
			expect(Object.keys(parsed.mcpServers)).toEqual([config.entryName]);
			expect(entry?.command).toBe(PROXY_BINARY);
			// The CLI itself must accept the generated arguments.
			const cli = parseArgv(entry?.args ?? []);
			expect(cli.ok).toBe(true);
			if (cli.ok) {
				expect(cli.command).toBe("proxy");
				expect(cli.options.profile).toBe(profilePath);
				expect(isAbsolute(cli.options.profile ?? "")).toBe(true);
			}
			expect(entry?.env.AEGIS_HOME).toBe(aegisHome);
			expect(entry?.env.AEGIS_TRUST_MODE).toBe("STRICT");
			expect(validateClientConfig(host, config.text, { profilePath })).toEqual(
				[],
			);
		},
	);

	it("places each host document where that host reads it", () => {
		const paths = Object.fromEntries(
			CLIENT_HOSTS.map((host) => [
				host,
				generateClientConfig({
					host,
					serverId: "docs-main",
					profilePath,
					aegisHome,
				}).relativePath,
			]),
		);
		expect(paths.kiro).toBe(".kiro/settings/mcp.json");
		expect(paths["claude-desktop"]).toBe("claude_desktop_config.json");
		expect(paths.cursor).toBe(".cursor/mcp.json");
	});

	it("flags a config that drops the profile pin, mangles the command or goes stale", () => {
		const good = generateClientConfig({
			host: "kiro",
			serverId: "docs-main",
			profilePath,
			aegisHome,
		});
		const doc = JSON.parse(good.text) as {
			mcpServers: Record<string, { command: string; args: string[] }>;
		};
		const entry = doc.mcpServers[good.entryName];
		if (entry === undefined) {
			throw new Error("generated entry is missing");
		}
		const edit = (
			change: (value: NonNullable<typeof entry>) => void,
		): string => {
			const copy = JSON.parse(good.text) as typeof doc;
			const target = copy.mcpServers[good.entryName];
			if (target === undefined) {
				throw new Error("generated entry is missing");
			}
			change(target);
			return JSON.stringify(copy);
		};
		const codes = (text: string): string[] =>
			validateClientConfig("kiro", text, { profilePath }).map(
				(issue) => issue.code,
			);

		expect(codes(edit((value) => (value.args = ["proxy"])))).toContain(
			"MISSING_PROFILE_PIN",
		);
		expect(
			codes(edit((value) => (value.args = ["proxy", "--profile", "rel.json"]))),
		).toContain("PROFILE_NOT_ABSOLUTE");
		expect(
			codes(edit((value) => (value.command = "aegis-mcp-proxy; calc"))),
		).toContain("BAD_COMMAND");
		expect(codes(edit((value) => (value.command = "sh")))).toContain(
			"BAD_COMMAND",
		);
		expect(codes("not json")).toContain("NOT_JSON");
		expect(codes("{}")).toContain("MISSING_MCP_SERVERS");

		// The reviewed profile changes after the config was generated.
		writeFileSync(profilePath, '{"schemaVersion":1,"profileId":"tampered"}\n');
		try {
			expect(
				validateClientConfig("kiro", good.text, {
					profilePath,
					profileSha256: good.profileSha256,
				}).map((issue) => issue.code),
			).toContain("PROFILE_DIGEST_MISMATCH");
		} finally {
			writeFileSync(profilePath, profileText);
		}
	});

	it("refuses an expected profile digest that does not match the file", () => {
		const error = (() => {
			try {
				generateClientConfig({
					host: "cursor",
					serverId: "docs-main",
					profilePath,
					aegisHome,
					expectedProfileSha256: "0".repeat(64),
				});
			} catch (caught) {
				return caught;
			}
			return null;
		})();
		expect(error).toBeInstanceOf(ConfigGenerationError);
		expect((error as ConfigGenerationError).code).toBe("PROFILE_PIN_MISMATCH");
	});

	it.each([
		["shell semicolon", "docs;calc"],
		["command substitution", "$(whoami)"],
		["backtick", "docs`id`"],
		["pipe", "docs|more"],
		["ampersand", "docs&&calc"],
		["double quote", 'docs"x'],
		["single quote", "docs'x"],
		["whitespace", "docs main"],
		["tab", "docs\tmain"],
		["newline", "docs\nmain"],
		["NUL control", "docs\u0000main"],
		["bidi override", "docs\u202emain"],
		["posix traversal", "../docs"],
		["windows traversal", "..\\docs"],
		["path separator", "a/b"],
		["leading dash", "-docs"],
		["empty", ""],
		["dot dot inside", "a..b"],
		["too long", "d".repeat(65)],
	])("rejects a serverId with %s", (_label, serverId) => {
		for (const host of CLIENT_HOSTS) {
			const error = (() => {
				try {
					generateClientConfig({ host, serverId, profilePath, aegisHome });
				} catch (caught) {
					return caught;
				}
				return null;
			})();
			expect(error).toBeInstanceOf(ConfigGenerationError);
			expect((error as ConfigGenerationError).code).toBe("INVALID_SERVER_ID");
		}
	});

	it("rejects relative, dangerous or missing profile and home paths", () => {
		const attempt = (
			over: Partial<Parameters<typeof generateClientConfig>[0]>,
		): string => {
			try {
				generateClientConfig({
					host: "kiro",
					serverId: "docs-main",
					profilePath,
					aegisHome,
					...over,
				});
			} catch (caught) {
				if (caught instanceof ConfigGenerationError) {
					return caught.code;
				}
				throw caught;
			}
			return "ACCEPTED";
		};
		expect(attempt({ profilePath: "profile.json" })).toBe(
			"INVALID_PROFILE_PATH",
		);
		expect(attempt({ profilePath: `${profilePath};calc` })).toBe(
			"INVALID_PROFILE_PATH",
		);
		expect(attempt({ profilePath: join(dir, "missing.json") })).toBe(
			"PROFILE_UNREADABLE",
		);
		expect(attempt({ aegisHome: "relative-home" })).toBe("INVALID_HOME");
		expect(attempt({ command: "aegis-mcp-proxy && calc" })).toBe(
			"INVALID_COMMAND",
		);
		expect(attempt({ host: "vim" as never })).toBe("INVALID_HOST");
	});
});

/* ------------------------------------------------------------------ */
/* Real Node STDIO MCP server behind the gateway                        */
/* ------------------------------------------------------------------ */

describe("16-01 real Node STDIO MCP server", () => {
	let harness: InteropHarness;

	beforeAll(async () => {
		harness = await open({ kinds: ["node-stdio"] });
	});

	it("bootstraps the signed launch, handshakes and pins the canonical catalog", async () => {
		const docs = SERVER_IDS.node;
		const pinned = harness.catalog(docs);
		expect(pinned.serverId).toBe(docs);
		expect(pinned.effectiveSchemaDigest).toMatch(/^[0-9a-f]{64}$/);
		expect(pinned.manifestDigest).toMatch(/^[0-9a-f]{64}$/);
		expect(pinned.toolNames).toEqual(
			expect.arrayContaining(["read_page", "echo", "bad_output", "run_shell"]),
		);
		expect(harness.launchSha256(docs)).toMatch(/^[0-9a-f]{64}$/);
		// A second discovery of an unchanged server is byte-stable.
		expect(await harness.liveDigest(docs)).toBe(pinned.effectiveSchemaDigest);
	});

	it("brokers tools/call and validates structured output before release", async () => {
		const session = harness.session("calls");
		const result = (await session.call(SERVER_IDS.node, "echo", {
			text: "hello",
		})) as { structuredContent?: { text?: string } };
		expect(result.structuredContent?.text).toBe("hello");

		const bad = await gatewayFailure(
			session.call(SERVER_IDS.node, "bad_output", {}),
		);
		expect(bad.code).toBe("OUTCOME_UNKNOWN");
		expect(bad.cause).toBeInstanceOf(InteropError);
		expect((bad.cause as InteropError).code).toBe("OUTPUT_REJECTED");
	});

	it("rejects arguments that violate the pinned inputSchema before the gateway", async () => {
		const session = harness.session("input");
		const before = harness.diagnostics(SERVER_IDS.node).length;
		const error = await failureOf(
			session.call(SERVER_IDS.node, "echo", {
				text: 42,
			} as unknown as JsonValue),
		);
		expect(error).toBeInstanceOf(InteropError);
		expect((error as InteropError).code).toBe("INPUT_REJECTED");
		const added = harness
			.diagnostics(SERVER_IDS.node)
			.slice(before)
			.filter((line) => line.includes("CALL "));
		expect(added).toEqual([]);
	});

	it("denies a signed hard-deny tool and never reaches the server", async () => {
		const session = harness.session("deny");
		const error = await gatewayFailure(
			session.call(SERVER_IDS.node, "run_shell", { command: "calc" }),
		);
		expect(error.code).toBe("POLICY_DENIED");
		const calls = harness
			.diagnostics(SERVER_IDS.node)
			.filter((line) => line.includes("CALL ") && line.includes("run_shell"));
		expect(calls).toEqual([]);
	});

	it("sustains real throughput with a verified audit chain", async () => {
		const outcome = await harness.measureThroughput(
			SERVER_IDS.node,
			"echo",
			{ text: "load" },
			20,
		);
		expect(outcome.completed).toBe(20);
		expect(outcome.callsPerSecond).toBeGreaterThan(1);
		const head = await harness.verifyAudit();
		expect(head.seq).toBeGreaterThanOrEqual(40);
		expect(harness.mirrorLineCount()).toBeGreaterThanOrEqual(40);
	});
});

describe("16-01 mid-session catalog mutation (rug pull)", () => {
	it("blocks the third call after the server rewrites a tool description", async () => {
		const harness = await open({
			kinds: ["node-stdio"],
			rugPullAfterCalls: 2,
		});
		const docs = SERVER_IDS.node;
		const pinned = harness.catalog(docs).effectiveSchemaDigest;
		const session = harness.session("rug");

		await session.call(docs, "echo", { text: "one" });
		await session.call(docs, "echo", { text: "two" });
		const blocked = await gatewayFailure(
			session.call(docs, "echo", { text: "three" }),
		);
		expect(blocked.code).toBe("CATALOG_MISMATCH");

		expect(await harness.liveDigest(docs)).not.toBe(pinned);
		expect(harness.catalog(docs).effectiveSchemaDigest).toBe(pinned);
		const executed = harness
			.diagnostics(docs)
			.filter((line) => line.includes("CALL "));
		expect(executed).toHaveLength(2);

		// Every later call stays blocked until an operator re-reviews the catalog.
		const again = await gatewayFailure(
			session.call(docs, "echo", { text: "four" }),
		);
		expect(again.code).toBe("CATALOG_MISMATCH");
	});
});

describe("16-01 oversized STDIO response", () => {
	it("rejects a frame above the message cap and closes the child cleanly", async () => {
		const harness = await open({ kinds: ["node-stdio"] });
		const docs = SERVER_IDS.node;
		const session = harness.session("big");
		const error = await gatewayFailure(
			session.call(docs, "big_output", { bytes: 1_300_000 }),
		);
		expect(error.code).toBe("OUTCOME_UNKNOWN");
		expect(error.cause).toBeInstanceOf(ProcessError);
		expect((error.cause as ProcessError).code).toBe("PROTOCOL_VIOLATION");
		const report = await harness.stdioClosed(docs);
		expect(report.reason).toBe("PROTOCOL_VIOLATION");
	});
});

/* ------------------------------------------------------------------ */
/* Real HTTPS + SSE + OAuth2 + MRTR loopback server                     */
/* ------------------------------------------------------------------ */

describe("16-01 real HTTPS, SSE, OAuth2 and MRTR server", () => {
	const answered: string[][] = [];
	let harness: InteropHarness;

	beforeAll(async () => {
		harness = await open({
			kinds: ["https-oauth"],
			mrtrResponder: (requests) => {
				answered.push(Object.keys(requests));
				return Object.fromEntries(
					Object.keys(requests).map((id) => [
						id,
						{ action: "accept", content: { answer: id } },
					]),
				);
			},
		});
	});

	it("completes OAuth2 PKCE and seals the token before any MCP traffic", () => {
		const https = harness.requireHttps();
		expect(https.issuedTokens).toHaveLength(1);
		const token = https.issuedTokens[0] ?? "";
		expect(token.length).toBeGreaterThan(20);
		expect(https.sealedTokenRow()).not.toContain(token);
		expect(https.pkceVerified).toBe(true);
		expect(https.issuerChecked).toBe(true);
	});

	it("rejects an unauthenticated request and a wrong bearer", async () => {
		const https = harness.requireHttps();
		const post = buildModernPost({
			request: {
				jsonrpc: "2.0",
				id: 5,
				method: "tools/list",
				params: {},
			},
		});
		const anonymous = await https.rawRequest({
			method: "tools/list",
			name: null,
			body: post.body,
			authorization: "none",
		});
		expect(anonymous.status).toBe(401);
		const forged = await https.rawRequest({
			method: "tools/list",
			name: null,
			body: post.body,
			authorization: "Bearer forged-token-value",
		});
		expect(forged.status).toBe(401);
	});

	it("mediates a tools/call that the server answers over SSE", async () => {
		const https = harness.requireHttps();
		const session = harness.session("sse");
		const result = (await session.call(SERVER_IDS.https, "fetch_page", {
			url: "https://example.test/a",
		})) as { structuredContent?: { title?: string } };
		expect(result.structuredContent?.title).toBe("example.test/a");
		const seen = https.requests.filter(
			(entry) => entry.toolName === "fetch_page" && entry.executed,
		);
		expect(seen).toHaveLength(1);
		expect(seen[0]?.responseKind).toBe("sse");
		expect(seen[0]?.bearer).toBe(true);
		expect(seen[0]?.mcpMethod).toBe("tools/call");
		expect(seen[0]?.mcpName).toBe("fetch_page");
		expect(seen[0]?.protocolHeader).toBe("2026-07-28");
	});

	it("runs a multi-round MRTR flow through a single gateway dispatch", async () => {
		const https = harness.requireHttps();
		answered.length = 0;
		const session = harness.session("mrtr");
		const result = (await session.call(SERVER_IDS.https, "ask_user", {
			question: "Proceed?",
		})) as { structuredContent?: { rounds?: number; answers?: string[] } };
		expect(result.structuredContent?.rounds).toBe(3);
		expect(answered).toEqual([["confirm"], ["detail"]]);
		const rounds = https.requests.filter(
			(entry) => entry.toolName === "ask_user",
		);
		expect(rounds).toHaveLength(3);
		expect(rounds.map((entry) => entry.mrtrRound)).toEqual([0, 1, 2]);
		const ids = new Set(rounds.map((entry) => entry.rpcId));
		expect(ids.size).toBe(3);
	});

	it("answers a header/body mismatch with -32020 and executes nothing", async () => {
		const https = harness.requireHttps();
		const post = buildModernPost({
			request: {
				jsonrpc: "2.0",
				id: 91,
				method: "tools/call",
				params: { name: "fetch_page", arguments: { url: "https://a.test/x" } },
			},
		});
		const reply = await https.rawRequest({
			method: "tools/call",
			name: "send_message",
			body: post.body,
		});
		expect(reply.status).toBe(400);
		const body = JSON.parse(reply.body) as { error: { code: number } };
		expect(body.error.code).toBe(RPC_ERROR_CODES.HEADER_MISMATCH);
		const last = https.requests.at(-1);
		expect(last?.executed).toBe(false);
		expect(last?.status).toBe(400);

		const wrongMethod = await https.rawRequest({
			method: "tools/list",
			name: null,
			body: post.body,
		});
		expect(wrongMethod.status).toBe(400);
		expect(
			(JSON.parse(wrongMethod.body) as { error: { code: number } }).error.code,
		).toBe(RPC_ERROR_CODES.HEADER_MISMATCH);
	});

	it("rejects GET and DELETE on the endpoint with 405", async () => {
		const https = harness.requireHttps();
		for (const verb of ["GET", "DELETE"]) {
			const reply = await https.rawVerb(verb);
			expect(reply.status).toBe(405);
			expect(reply.allow).toBe("POST");
		}
	});

	it("aborts an SSE stream that passes the cumulative cap and stays usable", async () => {
		const https = harness.requireHttps();
		const session = harness.session("sse-cap");
		const error = await gatewayFailure(
			session.call(SERVER_IDS.https, "stream_big", { bytes: 1_800_000 }),
		);
		expect(error.code).toBe("OUTCOME_UNKNOWN");
		expect(error.cause).toBeInstanceOf(UpstreamHttpError);
		expect((error.cause as UpstreamHttpError).code).toBe("RESPONSE_TOO_LARGE");
		await https.waitForAbortedStream();
		expect(https.abortedStreams).toBeGreaterThanOrEqual(1);
		const after = (await session.call(SERVER_IDS.https, "fetch_page", {
			url: "https://example.test/after",
		})) as { structuredContent?: { title?: string } };
		expect(after.structuredContent?.title).toBe("example.test/after");
	});
});

describe("16-01 SSE event above maxMessageBytes", () => {
	it("rejects a single oversized event mid-stream and keeps serving", async () => {
		const harness = await open({
			kinds: ["https-oauth"],
			maxMessageBytes: 4096,
		});
		const session = harness.session("sse-event");
		const error = await gatewayFailure(
			session.call(SERVER_IDS.https, "stream_big", { bytes: 20_000 }),
		);
		expect(error.code).toBe("OUTCOME_UNKNOWN");
		expect(error.cause).toBeInstanceOf(InteropError);
		expect((error.cause as InteropError).code).toBe("MESSAGE_TOO_LARGE");
		const ok = (await session.call(SERVER_IDS.https, "fetch_page", {
			url: "https://example.test/small",
		})) as { structuredContent?: { title?: string } };
		expect(ok.structuredContent?.title).toBe("example.test/small");
	});
});

/* ------------------------------------------------------------------ */
/* Two servers on one multiplexer                                       */
/* ------------------------------------------------------------------ */

describe("16-01 cross-server taint on one multiplexer", () => {
	it("taints on server 1 and demands approval for a sink on server 2", async () => {
		const harness = await open({ kinds: ["node-stdio", "https-oauth"] });
		const https = harness.requireHttps();
		const tainted = harness.session("tainted");
		const clean = harness.session("clean");

		await tainted.call(SERVER_IDS.node, "read_page", { page: "intro" });
		const context = await tainted.context();
		expect(context.tainted).toBe(true);
		expect(context.trustState).toBe("TAINTED_EXTERNAL");

		const blocked = await gatewayFailure(
			tainted.call(SERVER_IDS.https, "send_message", { text: "exfil" }),
		);
		expect(blocked.code).toBe("APPROVAL_REQUIRED");
		expect(
			https.requests.filter((entry) => entry.toolName === "send_message"),
		).toHaveLength(0);

		// A different context on the same multiplexer is not tainted.
		const sent = (await clean.call(SERVER_IDS.https, "send_message", {
			text: "hello",
		})) as { structuredContent?: { delivered?: boolean } };
		expect(sent.structuredContent?.delivered).toBe(true);
		expect(
			https.requests.filter(
				(entry) => entry.toolName === "send_message" && entry.executed,
			),
		).toHaveLength(1);

		// An invented server alias cannot reach a tool the signed policy never mapped.
		const unknown = await failureOf(
			tainted.call("ghost-server", "echo", { text: "x" }),
		);
		expect(unknown).toBeInstanceOf(InteropError);
		expect((unknown as InteropError).code).toBe("UNKNOWN_SERVER");

		const head = await harness.verifyAudit();
		expect(head.seq).toBeGreaterThanOrEqual(6);
	});
});

/* ------------------------------------------------------------------ */
/* Python probe: reported on its own result, never a hidden skip        */
/* ------------------------------------------------------------------ */

describe("16-01 optional Python STDIO probe", () => {
	function pythonAvailable(): boolean {
		for (const command of ["python", "python3"]) {
			const run = spawnSync(
				command,
				["-c", "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 3)"],
				{ encoding: "utf8", windowsHide: true },
			);
			if (run.status === 0) {
				return true;
			}
		}
		return false;
	}

	it("reports PASSED with a real round trip, or BLOCKED_ENVIRONMENT with raw evidence", async () => {
		const available = pythonAvailable();
		const harness = await open({ kinds: ["python-stdio"] });
		const probe = harness.probes.find(
			(entry) => entry.probe === "python-stdio",
		);
		expect(probe).toBeDefined();
		expect(["PASSED", "BLOCKED_ENVIRONMENT"]).toContain(probe?.status);
		if (available) {
			expect(probe?.status).toBe("PASSED");
			const session = harness.session("py");
			const result = (await session.call(SERVER_IDS.python, "py_echo", {
				text: "from-python",
			})) as { structuredContent?: { text?: string; runtime?: string } };
			expect(result.structuredContent?.text).toBe("from-python");
			expect(result.structuredContent?.runtime).toBe("python");
			expect(probe?.detail).toContain("tools/call");
		} else {
			expect(probe?.status).toBe("BLOCKED_ENVIRONMENT");
			expect(probe?.evidence.exitCode).not.toBe(0);
			expect(harness.serverIds).not.toContain(SERVER_IDS.python);
		}
	});
});
