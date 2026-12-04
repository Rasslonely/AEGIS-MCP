import { execSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { type Browser, chromium, type Page } from "playwright";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import type { PolicyProfile } from "../../packages/core/src/artifacts.js";
import type {
	AgentExecutionContext,
	Clock,
	Invocation,
	JsonValue,
	KeychainBackend,
	SandboxStatus,
} from "../../packages/core/src/contracts.js";
import {
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	signDomainPayload,
} from "../../packages/core/src/crypto.js";
import {
	type VerifiedPolicy,
	verifyPolicyProfile,
} from "../../packages/core/src/policy.js";
import {
	type ApprovalQueue,
	createApprovalQueue,
} from "../../packages/host/src/approval-queue.js";
import {
	ApprovalIssuer,
	SqliteApprovalLedger,
} from "../../packages/host/src/approvals.js";
import {
	CONSOLE_CSP,
	type ControlApiServer,
	createControlApiServer,
} from "../../packages/host/src/control-api.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	acquireLease,
	SqliteStateRepository,
	type WriterLease,
} from "../../packages/host/src/store.js";

/* ------------------------------------------------------------------ */
/* Real-resource harness: temp-file SQLite, real Ed25519 keys, real    */
/* signed policy, real loopback Control API serving the built console, */
/* real Chromium. Nothing is mocked.                                   */
/* ------------------------------------------------------------------ */

const ROOT = process.cwd();
const DIST = resolve(ROOT, "dist/console");
const MAIN_TS = resolve(ROOT, "apps/console/src/main.ts");

const T0 = Date.parse("2026-11-26T09:00:00.000Z");
const LOG_ID = "log-main";
const CONTEXT_ID = "ctx-0001";
const RUN_ID = "run-0001";
const PRINCIPAL = "principal-1";
const POLICY_VERSION = "2026.11.1";
const CATALOG = "c".repeat(64);
const SERVER = "alpha";
const SEND_ARGS: JsonValue = { to: "ops@example.test", body: "hello" };
const OPERATOR_ID = "operator-farras";
const LOOPBACK = "127.0.0.1";
const XSS_PAYLOAD =
	'<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>';
const TEST_TIMEOUT = 45_000;

const iso = (ms: number): string => new Date(ms).toISOString();
const hex = (n: number): string => n.toString(16).padStart(64, "0");

function createClock(): Clock {
	const wall = T0;
	const mono = 1_000;
	return {
		nowUtc: () => iso(wall),
		monotonicMs: () => mono,
	};
}

function secureRandom(length: number): Uint8Array {
	return new Uint8Array(randomBytes(length));
}

const bearer = base64urlEncode(secureRandom(32));

let browser: Browser;
let policy: VerifiedPolicy;
let approvalKeyId: string;
let approvalKey: CryptoKey;

const openDbs: DatabaseSync[] = [];
const tempDirs: string[] = [];
const servers: ControlApiServer[] = [];
const pages: Page[] = [];

beforeAll(async () => {
	execSync("npm run build:console", {
		cwd: ROOT,
		stdio: "pipe",
		timeout: 150_000,
	});
	browser = await chromium.launch({ headless: true });

	const operatorPair = await generateEd25519KeyPair();
	const operatorSpki = await exportPublicKeySpki(operatorPair.publicKey);
	const operatorKeyId = await computeKeyId(operatorSpki);
	const approvalPair = await generateEd25519KeyPair();
	const approvalSpki = await exportPublicKeySpki(approvalPair.publicKey);
	const unsigned: Omit<PolicyProfile, "signature"> = {
		schemaVersion: 1,
		profileId: "profile-console",
		policyVersion: POLICY_VERSION,
		trustMode: "STRICT",
		profileCapabilities: ["net.send"],
		servers: [
			{
				serverId: SERVER,
				capabilities: ["net.send"],
				tools: [
					{
						method: "tools/call",
						name: "send_http",
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["net.send"],
						hardDeny: false,
					},
				],
				handlePointers: [],
			},
		],
		allowedOrigins: ["http://127.0.0.1:7777"],
		keyId: operatorKeyId,
	};
	const signature = await signDomainPayload(
		DOMAINS.POLICY,
		unsigned,
		operatorPair.privateKey,
		operatorKeyId,
	);
	const verdict = await verifyPolicyProfile({ ...unsigned, signature }, [
		{
			keyId: operatorKeyId,
			role: "operator",
			spkiBase64url: base64urlEncode(operatorSpki),
			status: "TRUSTED",
		},
	]);
	if (!verdict.ok) throw new Error(verdict.reason);
	policy = verdict.policy;
	approvalKeyId = await computeKeyId(approvalSpki);
	approvalKey = approvalPair.privateKey;
}, 200_000);

afterEach(async () => {
	for (const page of pages.splice(0)) await page.context().close();
	for (const server of servers.splice(0)) await server.close();
	for (const db of openDbs.splice(0)) {
		if (db.isOpen) db.close();
	}
	for (const dir of tempDirs.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

afterAll(async () => {
	await browser?.close();
});

interface World {
	clock: Clock;
	db: DatabaseSync;
	lease: WriterLease;
	queue: ApprovalQueue;
}

function taintedContext(): AgentExecutionContext {
	return {
		contextId: CONTEXT_ID,
		principalId: PRINCIPAL,
		agentRunId: RUN_ID,
		protocolRevision: "2026-07-28",
		trustState: "TAINTED_EXTERNAL",
		tainted: true,
		privateDataSeen: false,
		activeHandles: {},
		provenanceChain: [],
		grantedCapabilities: [],
		policyVersion: POLICY_VERSION,
		contextVersion: 0,
		status: "ACTIVE",
	};
}

function invocationFor(
	args: JsonValue = SEND_ARGS,
	name = "send_http",
	serverId = SERVER,
): Invocation {
	return {
		requestId: 7,
		contextId: CONTEXT_ID,
		serverId,
		method: "tools/call",
		name,
		arguments: args,
		catalogDigest: CATALOG,
		approvalToken: null,
	};
}

async function createWorld(): Promise<World> {
	const dir = mkdtempSync(join(tmpdir(), "aegis-15-02-"));
	tempDirs.push(dir);
	const clock = createClock();
	const db = openDatabase(join(dir, "state", "state.sqlite"));
	openDbs.push(db);
	migrate(db, clock);
	const lease = acquireLease(db, clock, "owner-a");
	db.prepare(
		"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
	).run(LOG_ID, hex(1), hex(2));
	const provider = () => ({ ownerId: lease.ownerId, fence: lease.fence });
	const repository = new SqliteStateRepository(db, clock, provider);
	await repository.createContext(taintedContext());
	const issuer = new ApprovalIssuer({
		clock,
		random: secureRandom,
		signer: { keyId: approvalKeyId, privateKey: approvalKey },
		ledger: new SqliteApprovalLedger(db, clock, provider),
		repository,
		policy,
		catalog: { currentDigest: async () => CATALOG },
	});
	const queue = createApprovalQueue({
		db,
		clock,
		random: secureRandom,
		issuer,
	});
	return { clock, db, lease, queue };
}

async function startServer(
	world: World,
	options: {
		port?: number;
		sandboxStatus?: SandboxStatus;
		keychainBackend?: KeychainBackend;
	} = {},
): Promise<ControlApiServer> {
	const server = await createControlApiServer({
		db: world.db,
		approvalQueue: world.queue,
		clock: world.clock,
		random: secureRandom,
		bearerToken: bearer,
		operatorId: OPERATOR_ID,
		host: LOOPBACK,
		port: options.port ?? 0,
		sandboxStatus: options.sandboxStatus ?? "OS_CONTAINED",
		keychainBackend: options.keychainBackend ?? "OS_KEYCHAIN",
		staticDir: DIST,
	});
	servers.push(server);
	return server;
}

interface Stack {
	world: World;
	server: ControlApiServer;
	url: string;
}

async function startStack(
	options: Parameters<typeof startServer>[1] = {},
): Promise<Stack> {
	const world = await createWorld();
	const server = await startServer(world, options);
	return { world, server, url: `http://${LOOPBACK}:${server.port}/` };
}

interface Diagnostics {
	consoleErrors: string[];
	pageErrors: string[];
	failedResponses: string[];
}

async function openConsole(
	stack: Stack,
	viewport = { width: 1280, height: 900 },
): Promise<{ page: Page; diagnostics: Diagnostics }> {
	const context = await browser.newContext({ viewport });
	const page = await context.newPage();
	pages.push(page);
	const diagnostics: Diagnostics = {
		consoleErrors: [],
		pageErrors: [],
		failedResponses: [],
	};
	page.on("console", (message) => {
		if (message.type() === "error")
			diagnostics.consoleErrors.push(message.text());
	});
	page.on("pageerror", (error) => {
		diagnostics.pageErrors.push(error.message);
	});
	page.on("response", (response) => {
		if (response.status() >= 400) {
			diagnostics.failedResponses.push(
				`${response.status()} ${response.url()}`,
			);
		}
	});
	await page.goto(stack.url);
	return { page, diagnostics };
}

async function connectUi(page: Page, token = bearer): Promise<void> {
	await page.locator("#bearer-token-input").fill(token);
	await page.locator("#btn-connect").click();
}

async function waitForText(
	page: Page,
	selector: string,
	text: string,
	timeout = 10_000,
): Promise<void> {
	await page.locator(selector).filter({ hasText: text }).first().waitFor({
		timeout,
	});
}

async function csrfOf(stack: Stack): Promise<string> {
	const response = await fetch(`${stack.url}api/healthz`, {
		headers: { Authorization: `Bearer ${bearer}` },
	});
	const body = (await response.json()) as { csrfToken: string };
	return body.csrfToken;
}

function statusOf(world: World, requestId: string): string {
	const row = world.db
		.prepare("SELECT status FROM approval_queue WHERE request_id = ?")
		.get(requestId);
	return String(row?.status);
}

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

describe("15-02 operator console", () => {
	it("(a) source has no HTML sinks, host imports or synthetic fixtures", () => {
		const source = readFileSync(MAIN_TS, "utf8");
		for (const sink of [
			"innerHTML",
			"outerHTML",
			"insertAdjacentHTML",
			"document.write",
			"eval(",
			"new Function",
		]) {
			expect(source.includes(sink), `forbidden sink ${sink}`).toBe(false);
		}
		expect(source).not.toMatch(/from\s+["']node:/);
		expect(source).not.toMatch(/require\(\s*["']node:/);
		expect(source).not.toMatch(/packages\/host\//);
		expect(source).not.toMatch(/\blocalStorage\b|\bsessionStorage\b/);
		expect(source).not.toContain("FIXTURE-0001");
		expect(source).not.toContain("SYNTHETIC_REPRODUCTION");
		expect(source).not.toMatch(/\bTODO\b|\bFIXME\b/);
		expect(source).toContain('"/api/events"');
		expect(source).toMatch(/Authorization/);

		expect(existsSync(join(DIST, "index.html"))).toBe(true);
		const html = readFileSync(join(DIST, "index.html"), "utf8");
		expect(html).not.toMatch(/<script(?![^>]*\bsrc=)/i);
		expect(html).not.toMatch(/<style[\s>]/i);
		expect(html).not.toMatch(/\son[a-z]+\s*=/i);
		expect(html).not.toContain("\u2014");
		expect(html).toMatch(/<meta\s+name="description"/);
		expect(html).toMatch(/<link\s+rel="icon"/);
	});

	it(
		"serves under the strict CSP, shows real empty states and a real catalog",
		async () => {
			const stack = await startStack({
				sandboxStatus: "HOST_UNCONTAINED",
				keychainBackend: "FILE_ACL",
			});
			const { page, diagnostics } = await openConsole(stack);
			const served = await page.request.get(stack.url);
			expect(served.headers()["content-security-policy"]).toBe(CONSOLE_CSP);

			const scripts = await page.evaluate(() =>
				Array.from(document.scripts).map((script) => ({
					src: script.src,
					inline: script.textContent?.trim().length ?? 0,
				})),
			);
			expect(scripts.length).toBeGreaterThan(0);
			for (const script of scripts) {
				expect(script.src).not.toBe("");
				expect(script.inline).toBe(0);
			}
			expect(await page.locator("style").count()).toBe(0);

			await waitForText(page, "#approval-list", "No pending approvals");
			await waitForText(page, "#catalog-list", "No catalogs loaded");

			await connectUi(page);
			await waitForText(page, "#status-live", "Connected");
			expect(await page.locator("#sandbox-value").textContent()).toBe(
				"HOST_UNCONTAINED",
			);
			expect(await page.locator("#sandbox-note").textContent()).toContain(
				"Warning",
			);
			expect(await page.locator("#keychain-value").textContent()).toBe(
				"FILE_ACL",
			);
			expect(await page.locator("#contexts-value").textContent()).toBe("1");
			expect(await page.locator("#pending-value").textContent()).toBe("0");
			expect(await page.locator("#approval-list").textContent()).toContain(
				"No pending approvals",
			);
			expect(await page.locator("#catalog-list").textContent()).toContain(
				"No catalogs loaded",
			);
			await waitForText(page, "#stream-status", "Stream: connected");
			expect(await page.locator("#btn-connect").textContent()).toBe("Refresh");
			expect(await page.locator("#btn-disconnect").isDisabled()).toBe(false);
			expect(await page.locator("#bearer-token-input").inputValue()).toBe("");

			stack.world.db
				.prepare(
					"INSERT INTO catalogs(cache_key, server_id, auth_fingerprint, revision, catalog_version, manifest_digest, effective_digest, snapshot_json, received_at_utc, expires_at_utc, status) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
				)
				.run(
					"cache-alpha-1",
					SERVER,
					hex(3),
					"2026-07-28",
					4,
					hex(4),
					hex(5),
					"{}",
					iso(T0),
					iso(T0 + 3_600_000),
					"APPROVED",
				);
			await page.locator("#btn-connect").click();
			await waitForText(page, "#catalog-list", SERVER);
			const catalogText =
				(await page.locator("#catalog-list").textContent()) ?? "";
			expect(catalogText).toContain("2026-07-28");
			expect(catalogText).toContain(hex(4));
			expect(catalogText).toContain(hex(5));
			expect(catalogText).toContain("APPROVED");
			expect(catalogText).not.toContain("No catalogs loaded");

			const stored = await page.evaluate(() => ({
				local: window.localStorage.length,
				session: window.sessionStorage.length,
				cookie: document.cookie,
			}));
			expect(stored).toEqual({ local: 0, session: 0, cookie: "" });
			expect(diagnostics.pageErrors).toEqual([]);
			expect(diagnostics.consoleErrors).toEqual([]);
			expect(diagnostics.failedResponses).toEqual([]);
		},
		TEST_TIMEOUT,
	);

	it(
		"(b) renders adversarial tool names, previews and events as text only",
		async () => {
			const stack = await startStack();
			const toolName = `<img src=x onerror="window.__xss=1">`;
			await stack.world.queue.enqueue({
				invocation: invocationFor({ note: XSS_PAYLOAD }, toolName),
			});
			const { page, diagnostics } = await openConsole(stack);
			const scriptsBefore = await page.locator("script").count();
			await connectUi(page);
			await waitForText(page, "#approval-list .item-title", "onerror");
			await waitForText(page, "#stream-status", "Stream: connected");

			stack.server.publish({
				type: "security_event",
				data: {
					schemaVersion: 1,
					event_id: "evt-xss",
					seq: 1,
					serverId: XSS_PAYLOAD,
					occurredAtUtc: iso(T0),
					layer: "POLICY",
					decision: "DENY",
					reason: XSS_PAYLOAD,
					method: "tools/call",
					name: toolName,
					execution_mode: "LIVE_INTERCEPTION",
					verification: "PASSED",
				},
			});
			await waitForText(page, "#event-stream", "Security event: POLICY DENY");

			expect(await page.locator(".item-title").first().textContent()).toBe(
				toolName,
			);
			const preview =
				(await page.locator("#approval-list pre").textContent()) ?? "";
			expect(preview).toContain("<script>window.__xss=2</script>");
			expect(preview).toContain('<img src=x onerror=\\"window.__xss=1\\">');
			const eventText =
				(await page.locator("#event-stream").textContent()) ?? "";
			expect(eventText).toContain(XSS_PAYLOAD);

			expect(
				await page.evaluate(
					() => (window as unknown as { __xss?: unknown }).__xss,
				),
			).toBeUndefined();
			expect(await page.locator("img").count()).toBe(0);
			expect(await page.locator("#approval-list script").count()).toBe(0);
			expect(await page.locator("#event-stream script").count()).toBe(0);
			expect(await page.locator("script").count()).toBe(scriptsBefore);
			expect(await page.locator("[onerror]").count()).toBe(0);
			expect(diagnostics.pageErrors).toEqual([]);
		},
		TEST_TIMEOUT,
	);

	it(
		"(c) approve sends the exact digest, bearer and CSRF token, updates SQLite and the live stream",
		async () => {
			const stack = await startStack();
			const item = await stack.world.queue.enqueue({
				invocation: invocationFor(),
			});
			const csrf = await csrfOf(stack);
			const { page, diagnostics } = await openConsole(stack);
			const decideRequests: {
				method: string;
				url: string;
				headers: Record<string, string>;
				body: string | null;
			}[] = [];
			page.on("request", (request) => {
				if (request.url().includes("/decide")) {
					decideRequests.push({
						method: request.method(),
						url: request.url(),
						headers: request.headers(),
						body: request.postData(),
					});
				}
			});

			await connectUi(page);
			await waitForText(page, "#approval-list .item-title", "send_http");
			await waitForText(page, "#stream-status", "Stream: connected");
			const row = page.locator(`li[data-request-id="${item.requestId}"]`);
			expect(await row.locator(".status-badge").textContent()).toBe(
				"[Pending]",
			);
			expect(await row.textContent()).toContain(item.argumentsSha256);
			expect(await row.textContent()).toContain(item.escapedPreview);
			expect(await page.locator("#pending-value").textContent()).toBe("1");

			await row.locator('button[data-action="approve"]').click();
			await waitForText(page, "#event-stream", "Approval decided: APPROVED");

			expect(decideRequests.length).toBe(1);
			const sent = decideRequests[0];
			expect(sent?.method).toBe("POST");
			expect(new URL(sent?.url ?? "").pathname).toBe(
				`/api/approvals/${item.requestId}/decide`,
			);
			expect(sent?.headers.authorization).toBe(`Bearer ${bearer}`);
			expect(sent?.headers["content-type"]).toContain("application/json");
			expect(sent?.headers["x-aegis-csrf"]).toBeTruthy();
			expect(sent?.headers["x-aegis-csrf"]).toMatch(/^[A-Za-z0-9_-]{43}$/);
			expect(csrf).toMatch(/^[A-Za-z0-9_-]{43}$/);
			expect(JSON.parse(sent?.body ?? "null")).toEqual({
				decision: "APPROVED",
				argumentsSha256: item.argumentsSha256,
			});

			expect(statusOf(stack.world, item.requestId)).toBe("APPROVED");
			await waitForText(
				page,
				`li[data-request-id="${item.requestId}"] .status-badge`,
				"[Approved]",
			);
			expect(await row.locator("button").count()).toBe(0);
			await waitForText(page, "#status-live", "approved");
			await waitForText(page, "#pending-value", "0");
			const streamText =
				(await page.locator("#event-stream").textContent()) ?? "";
			expect(streamText).toContain(item.requestId);
			expect(streamText).toContain(item.argumentsSha256);
			expect(streamText).not.toContain("approvalToken");
			expect(diagnostics.pageErrors).toEqual([]);
			expect(diagnostics.failedResponses).toEqual([]);
		},
		TEST_TIMEOUT,
	);

	it(
		"deny sends DENIED and the failures of stale or forged decisions are shown",
		async () => {
			const stack = await startStack();
			const denied = await stack.world.queue.enqueue({
				invocation: invocationFor({ n: 1 }),
			});
			const stale = await stack.world.queue.enqueue({
				invocation: invocationFor({ n: 2 }),
			});
			const forged = await stack.world.queue.enqueue({
				invocation: invocationFor({ n: 3 }),
			});
			const { page } = await openConsole(stack);
			await connectUi(page);
			await waitForText(page, "#stream-status", "Stream: connected");
			await page
				.locator(`li[data-request-id="${denied.requestId}"] .status-badge`)
				.waitFor();

			await page
				.locator(
					`li[data-request-id="${denied.requestId}"] button[data-action="deny"]`,
				)
				.click();
			await waitForText(page, "#event-stream", "Approval decided: DENIED");
			expect(statusOf(stack.world, denied.requestId)).toBe("DENIED");
			await waitForText(
				page,
				`li[data-request-id="${denied.requestId}"] .status-badge`,
				"[Denied]",
			);

			// Decided behind the console's back: the stale button must surface 409.
			await stack.world.queue.decide({
				requestId: stale.requestId,
				decision: "DENIED",
				expectedArgumentsSha256: stale.argumentsSha256,
				operatorId: OPERATOR_ID,
			});
			await page
				.locator(
					`li[data-request-id="${stale.requestId}"] button[data-action="approve"]`,
				)
				.click();
			await waitForText(page, "#status-live", "HTTP 409");
			expect(await page.locator("#status-live").getAttribute("data-kind")).toBe(
				"error",
			);
			expect(await page.locator("#status-live").textContent()).toContain(
				"ALREADY_DECIDED",
			);
			expect(statusOf(stack.world, stale.requestId)).toBe("DENIED");

			// A wrong anti-CSRF token reaches the real server and is refused with 403.
			await page.route("**/api/approvals/*/decide", async (route) => {
				await route.continue({
					headers: { ...route.request().headers(), "x-aegis-csrf": "wrong" },
				});
			});
			await page
				.locator(
					`li[data-request-id="${forged.requestId}"] button[data-action="approve"]`,
				)
				.click();
			await waitForText(page, "#status-live", "HTTP 403");
			expect(await page.locator("#status-live").textContent()).toContain(
				"FORBIDDEN_CSRF",
			);
			expect(await page.locator("#status-live").getAttribute("data-kind")).toBe(
				"error",
			);
			expect(statusOf(stack.world, forged.requestId)).toBe("PENDING");
		},
		TEST_TIMEOUT,
	);

	it(
		"(d) a wrong bearer token shows an explicit 401 and never looks connected",
		async () => {
			const stack = await startStack();
			const { page } = await openConsole(stack);
			await connectUi(page, "not-the-operator-token");
			await waitForText(page, "#status-live", "HTTP 401");
			const status = (await page.locator("#status-live").textContent()) ?? "";
			expect(status).toContain("Error");
			expect(status).toContain("UNAUTHORIZED");
			expect(await page.locator("#status-live").getAttribute("data-kind")).toBe(
				"error",
			);
			expect(await page.locator("#btn-disconnect").isDisabled()).toBe(true);
			expect(await page.locator("#btn-connect").textContent()).toBe("Connect");
			expect(await page.locator("#stream-status").textContent()).toContain(
				"disconnected",
			);
			expect(await page.locator("#approval-list").textContent()).toContain(
				"No pending approvals",
			);

			await connectUi(page, "");
			await waitForText(
				page,
				"#status-live",
				"enter the operator bearer token",
			);
		},
		TEST_TIMEOUT,
	);

	it(
		"(e) a dropped event stream is reported as reconnecting, then recovers",
		async () => {
			const stack = await startStack();
			const { page } = await openConsole(stack);
			await connectUi(page);
			await waitForText(page, "#stream-status", "Stream: connected");
			const port = stack.server.port;

			await stack.server.close();
			await waitForText(page, "#stream-status", "Reconnecting");
			const live = page.locator("#stream-status");
			expect(await live.getAttribute("data-kind")).toBe("warn");
			expect(await live.getAttribute("aria-live")).toBe("polite");
			expect(await live.textContent()).toContain("disconnected");

			const restarted = await startServer(stack.world, { port });
			expect(restarted.port).toBe(port);
			await waitForText(page, "#stream-status", "Stream: connected", 20_000);
			expect(await live.getAttribute("data-kind")).toBe("ok");

			await stack.world.queue.enqueue({ invocation: invocationFor({ n: 9 }) });
			await page.locator("#btn-connect").click();
			await waitForText(page, "#approval-list .item-title", "send_http");
		},
		TEST_TIMEOUT,
	);

	it(
		"(f) is labelled, keyboard reachable, live-region driven and badges do not rely on color",
		async () => {
			const stack = await startStack();
			const pending = await stack.world.queue.enqueue({
				invocation: invocationFor({ n: 1 }),
			});
			const approved = await stack.world.queue.enqueue({
				invocation: invocationFor({ n: 2 }),
			});
			const denied = await stack.world.queue.enqueue({
				invocation: invocationFor({ n: 3 }),
			});
			const expired = await stack.world.queue.enqueue({
				invocation: invocationFor({ n: 4 }),
				ttlMs: 1,
			});
			stack.world.db
				.prepare(
					"UPDATE approval_queue SET status = 'EXPIRED', decided_at_utc = NULL WHERE request_id = ?",
				)
				.run(expired.requestId);
			for (const [item, decision] of [
				[approved, "APPROVED"],
				[denied, "DENIED"],
			] as const) {
				await stack.world.queue.decide({
					requestId: item.requestId,
					decision,
					expectedArgumentsSha256: item.argumentsSha256,
					operatorId: OPERATOR_ID,
				});
			}
			const { page } = await openConsole(stack);

			expect(await page.getByLabel("Bearer token").count()).toBe(1);
			expect(
				await page.locator("#bearer-token-input").getAttribute("type"),
			).toBe("password");
			for (const landmark of ["header", "nav", "main", "footer"]) {
				expect(await page.locator(landmark).count(), landmark).toBe(1);
			}
			expect(await page.locator("section").count()).toBeGreaterThanOrEqual(5);
			expect(await page.locator("#status-live").getAttribute("aria-live")).toBe(
				"polite",
			);
			expect(
				await page.locator("#stream-status").getAttribute("aria-live"),
			).toBe("polite");
			expect(await page.locator("h1").count()).toBe(1);
			expect(await page.locator("html").getAttribute("lang")).toBe("en");

			await page.keyboard.press("Tab");
			expect(await page.evaluate(() => document.activeElement?.className)).toBe(
				"skip-link",
			);
			let reached = false;
			for (let step = 0; step < 15 && !reached; step += 1) {
				await page.keyboard.press("Tab");
				reached = await page.evaluate(
					() => document.activeElement?.id === "bearer-token-input",
				);
			}
			expect(reached).toBe(true);
			const ring = await page.evaluate(() => {
				const style = window.getComputedStyle(
					document.activeElement ?? document.body,
				);
				return { style: style.outlineStyle, width: style.outlineWidth };
			});
			expect(ring.style).not.toBe("none");
			expect(ring.width).toBe("2px");
			await page.keyboard.type(bearer);
			await page.keyboard.press("Enter");
			await waitForText(page, "#status-live", "Connected");
			await waitForText(page, "#approval-list .item-title", "send_http");

			const badges = await page.evaluate(() =>
				Array.from(document.querySelectorAll(".status-badge")).map((badge) => ({
					text: badge.textContent ?? "",
					status: badge.getAttribute("data-status"),
					borderStyle: window.getComputedStyle(badge).borderTopStyle,
					family: window.getComputedStyle(badge).fontFamily,
					transform: window.getComputedStyle(badge).textTransform,
				})),
			);
			const expectedStyles: Record<string, [string, string]> = {
				PENDING: ["[Pending]", "dashed"],
				APPROVED: ["[Approved]", "solid"],
				DENIED: ["[Denied]", "double"],
				EXPIRED: ["[Expired]", "dotted"],
			};
			expect(badges.map((badge) => badge.status).sort()).toEqual([
				"APPROVED",
				"DENIED",
				"EXPIRED",
				"PENDING",
			]);
			for (const badge of badges) {
				const expectation = expectedStyles[badge.status ?? ""];
				expect(badge.text).toBe(expectation?.[0]);
				expect(badge.borderStyle).toBe(expectation?.[1]);
				expect(badge.transform).toBe("none");
				expect(badge.family).not.toMatch(/mono/i);
			}
			expect(
				await page
					.locator(`li[data-request-id="${pending.requestId}"] button`)
					.count(),
			).toBe(2);
			const approve = page
				.locator(`li[data-request-id="${pending.requestId}"] button`)
				.first();
			expect(await approve.getAttribute("aria-label")).toContain("send_http");
			await approve.focus();
			const buttonRing = await approve.evaluate(
				(element) => window.getComputedStyle(element).outlineStyle,
			);
			expect(buttonRing).not.toBe("none");
		},
		TEST_TIMEOUT,
	);

	it(
		"(f) has no horizontal overflow at 375x812 and 768x1024 and honors reduced motion",
		async () => {
			const stack = await startStack();
			await stack.world.queue.enqueue({
				invocation: invocationFor(
					{ blob: "A".repeat(600), more: "B".repeat(300) },
					"t".repeat(150),
				),
			});
			for (const viewport of [
				{ width: 375, height: 812 },
				{ width: 768, height: 1024 },
			]) {
				const { page } = await openConsole(stack, viewport);
				await page.emulateMedia({ reducedMotion: "reduce" });
				await connectUi(page);
				await waitForText(page, "#approval-list .item-title", "tttt");
				await waitForText(page, "#stream-status", "Stream: connected");

				const metrics = await page.evaluate(() => {
					const width = window.innerWidth;
					const wide = Array.from(document.querySelectorAll("body *"))
						.filter(
							(element) => element.getBoundingClientRect().right > width + 1,
						)
						.map(
							(element) =>
								`${element.tagName.toLowerCase()}.${element.className}`,
						);
					return {
						docOverflow:
							document.documentElement.scrollWidth -
							document.documentElement.clientWidth,
						bodyOverflow: document.body.scrollWidth - document.body.clientWidth,
						wide,
						columns: window
							.getComputedStyle(
								document.querySelector(".metric-band") ?? document.body,
							)
							.gridTemplateColumns.split(" ").length,
						targetHeight:
							document.querySelector("#btn-connect")?.getBoundingClientRect()
								.height ?? 0,
					};
				});
				expect(
					metrics.docOverflow,
					`html @${viewport.width}`,
				).toBeLessThanOrEqual(0);
				expect(
					metrics.bodyOverflow,
					`body @${viewport.width}`,
				).toBeLessThanOrEqual(0);
				expect(metrics.wide, `wide @${viewport.width}`).toEqual([]);
				expect(metrics.targetHeight).toBeGreaterThanOrEqual(44);
				if (viewport.width <= 768) expect(metrics.columns).toBe(1);

				const motion = await page.evaluate(() => {
					const style = window.getComputedStyle(
						document.querySelector("#btn-connect") ?? document.body,
					);
					return {
						transition: style.transitionDuration,
						reduced: window.matchMedia("(prefers-reduced-motion: reduce)")
							.matches,
					};
				});
				expect(motion.reduced).toBe(true);
				expect(motion.transition).toBe("0s");
				await page.context().close();
				pages.splice(pages.indexOf(page), 1);
			}
		},
		TEST_TIMEOUT,
	);
});
