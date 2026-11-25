import { execSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import {
	createServer,
	type IncomingMessage,
	type Server,
	type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import { extname, join, normalize, resolve, sep } from "node:path";
import { expect, test } from "@playwright/test";

const ROOT = process.cwd();
const DIST = resolve(ROOT, "dist/crucible");

const MAIN_CSP =
	"default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; connect-src 'none'; img-src 'self' data:; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'none'";
const CONTROLLER_CSP =
	"default-src 'none'; script-src 'self'; worker-src 'self'; connect-src 'none'";
const SCHEMA_CSP =
	"default-src 'none'; script-src 'self' 'unsafe-eval'; worker-src 'none'; connect-src 'none'";

const ENV_DEFAULTS: Readonly<Record<string, string>> = {
	AEGIS_HOME: "~/.aegis-mcp",
	AEGIS_TRUST_MODE: "REVIEW",
	AEGIS_HTTP_HOST: "127.0.0.1",
	AEGIS_HTTP_PORT: "4317",
	AEGIS_ALLOWED_ORIGINS: "[]",
	AEGIS_HTTP_TOKEN_FILE: "trust/http-token.key",
	AEGIS_MAX_MESSAGE_BYTES: "1048576",
	AEGIS_SCHEMA_TIMEOUT_MS: "100",
	AEGIS_UPSTREAM_TIMEOUT_MS: "30000",
	AEGIS_CONSOLE_PORT: "4318",
	AEGIS_MAX_CHILD_PROCESSES: "16",
	AEGIS_MAX_INFLIGHT_REQUESTS: "32",
	AEGIS_ARCHIVE_THRESHOLD_MB: "96",
	AEGIS_OS_SANDBOX_MODE: "AUTO",
	AEGIS_KEYCHAIN_BACKEND: "AUTO",
	AEGIS_OTLP_ENDPOINT: "",
	AEGIS_SIEM_SINK_MODE: "DISABLED",
};

interface HeaderRule {
	readonly source: string;
	readonly headers: readonly { key: string; value: string }[];
}

interface VercelConfig {
	buildCommand?: string;
	outputDirectory?: string;
	functions?: unknown;
	rewrites?: unknown;
	headers: HeaderRule[];
}

const MIME: Readonly<Record<string, string>> = {
	".html": "text/html; charset=utf-8",
	".js": "text/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".json": "application/json; charset=utf-8",
	".svg": "image/svg+xml",
};

function readVercel(): VercelConfig {
	return JSON.parse(
		readFileSync(resolve(ROOT, "vercel.json"), "utf8"),
	) as VercelConfig;
}

function headersFor(
	config: VercelConfig,
	path: string,
): Record<string, string> {
	const out: Record<string, string> = {};
	for (const rule of config.headers) {
		if (new RegExp(`^${rule.source}$`).test(path)) {
			for (const { key, value } of rule.headers) {
				out[key] = value;
			}
		}
	}
	return out;
}

function listFiles(dir: string): string[] {
	const files: string[] = [];
	for (const name of readdirSync(dir)) {
		const full = join(dir, name);
		if (statSync(full).isDirectory()) {
			files.push(...listFiles(full));
		} else {
			files.push(full);
		}
	}
	return files;
}

function serve(
	config: VercelConfig,
	req: IncomingMessage,
	res: ServerResponse,
): void {
	const pathname = new URL(req.url ?? "/", "http://127.0.0.1").pathname;
	const relative = pathname === "/" ? "/index.html" : pathname;
	const file = normalize(join(DIST, relative));
	const headers = headersFor(config, pathname);
	if (
		!file.startsWith(DIST + sep) ||
		!existsSync(file) ||
		!statSync(file).isFile()
	) {
		res.writeHead(404, headers);
		res.end("not found");
		return;
	}
	res.writeHead(200, {
		...headers,
		"Content-Type": MIME[extname(file)] ?? "application/octet-stream",
	});
	res.end(readFileSync(file));
}

test.describe.configure({ mode: "serial" });

let server: Server;
let baseUrl = "";

test.beforeAll(async () => {
	test.setTimeout(240_000);
	execSync("npm run build:web", { cwd: ROOT, stdio: "pipe" });
	const config = readVercel();
	server = createServer((req, res) => serve(config, req, res));
	await new Promise<void>((done) => {
		server.listen(0, "127.0.0.1", done);
	});
	const address = server.address() as AddressInfo;
	baseUrl = `http://127.0.0.1:${address.port}`;
});

test.afterAll(async () => {
	server.closeAllConnections();
	await new Promise<void>((done) => {
		server.close(() => done());
	});
});

test("env example holds exactly the 17 documented variables and no secrets", () => {
	const text = readFileSync(resolve(ROOT, ".env.example"), "utf8");
	const entries = new Map<string, string>();
	for (const line of text.split(/\r?\n/)) {
		if (line.trim() === "" || line.startsWith("#")) continue;
		const index = line.indexOf("=");
		expect(index).toBeGreaterThan(0);
		entries.set(line.slice(0, index), line.slice(index + 1));
	}
	expect(Object.fromEntries(entries)).toEqual(ENV_DEFAULTS);
	expect(text).not.toMatch(/VITE_/);
	expect(text).not.toMatch(/PRIVATE KEY/);
	expect(text).not.toMatch(/Bearer\s+[A-Za-z0-9._~+/=-]{16,}/i);
	for (const value of entries.values()) {
		expect(value).not.toMatch(/^[A-Za-z0-9_-]{32,}$/);
	}
});

test("vercel.json is static with the three CSP policies", () => {
	const config = readVercel();
	expect(config.buildCommand).toBe("npm run build:web");
	expect(config.outputDirectory).toBe("dist/crucible");
	expect(config.functions).toBeUndefined();
	expect(config.rewrites).toBeUndefined();
	expect(config.headers.map((rule) => rule.source)).toEqual([
		"/(.*)",
		"/assets/aegis-worker.js",
		"/assets/schema-worker.js",
	]);
	const csp = (index: number) =>
		config.headers[index]?.headers.find(
			(h) => h.key === "Content-Security-Policy",
		)?.value;
	expect(csp(0)).toBe(MAIN_CSP);
	expect(csp(1)).toBe(CONTROLLER_CSP);
	expect(csp(2)).toBe(SCHEMA_CSP);
	const mainKeys = config.headers[0]?.headers ?? [];
	expect(mainKeys).toContainEqual({
		key: "X-Content-Type-Options",
		value: "nosniff",
	});
	expect(mainKeys).toContainEqual({
		key: "Referrer-Policy",
		value: "no-referrer",
	});
});

test("quality workflow pins toolchain and runs every gate", () => {
	const text = readFileSync(
		resolve(ROOT, ".github/workflows/quality.yml"),
		"utf8",
	);
	expect(text).toMatch(/push:/);
	expect(text).toMatch(/pull_request:/);
	expect(text).toContain('node-version: "24.16.0"');
	expect(text).toContain("npm@11.13.0");
	for (const command of [
		"npm ci",
		"npm run lint",
		"npm run typecheck",
		"npm test",
		"npm run build",
		"npx playwright install --with-deps chromium",
	]) {
		expect(text).toContain(`run: ${command}`);
	}
	expect(text).toContain("run: npm run test:e2e\n");
	expect(text).not.toMatch(/--project/);
	expect(text).not.toMatch(/continue-on-error/);
});

test("built bundles carry no host imports or blob workers", () => {
	for (const worker of ["aegis-worker.js", "schema-worker.js"]) {
		expect(existsSync(join(DIST, "assets", worker))).toBe(true);
	}
	const scripts = listFiles(DIST).filter((f) => f.endsWith(".js"));
	expect(scripts.length).toBeGreaterThanOrEqual(2);
	for (const file of scripts) {
		const content = readFileSync(file, "utf8");
		expect(content, file).not.toMatch(/node:/);
		expect(content, file).not.toContain("packages/host");
		expect(content, file).not.toContain("blob:");
		expect(content, file).not.toContain("data:text/javascript");
	}
});

test("static server sends the three distinct CSP headers", async ({
	request,
}) => {
	const expected: ReadonlyArray<readonly [string, string]> = [
		["/", MAIN_CSP],
		["/assets/aegis-worker.js", CONTROLLER_CSP],
		["/assets/schema-worker.js", SCHEMA_CSP],
	];
	for (const [path, policy] of expected) {
		const response = await request.get(`${baseUrl}${path}`);
		expect(response.status()).toBe(200);
		expect(response.headers()["content-security-policy"]).toBe(policy);
	}
});

test("crucible runs inspection and fixtures under strict CSP", async ({
	page,
}) => {
	const consoleErrors: string[] = [];
	const badResponses: string[] = [];
	const workerUrls: string[] = [];
	page.on("console", (message) => {
		if (message.type() === "error") consoleErrors.push(message.text());
	});
	page.on("pageerror", (error) => consoleErrors.push(error.message));
	page.on("response", (response) => {
		if (response.status() >= 400) {
			badResponses.push(`${response.status()} ${response.url()}`);
		}
	});
	page.on("worker", (worker) => workerUrls.push(worker.url()));

	await page.goto(`${baseUrl}/`);

	// CDP evaluation bypasses page CSP, so the probe is a same-origin script
	// the page itself loads and runs under the served policy.
	await page.route(`${baseUrl}/__eval-probe.js`, (route) =>
		route.fulfill({
			status: 200,
			contentType: "text/javascript",
			headers: { "content-security-policy": MAIN_CSP },
			body: 'try { window.__evalProbe = String(eval("1 + 1")); } catch (error) { window.__evalProbe = error.name; }',
		}),
	);
	await page.addScriptTag({ url: `${baseUrl}/__eval-probe.js` });
	const evalOutcome = await page.evaluate(
		() => (window as unknown as { __evalProbe?: string }).__evalProbe,
	);
	expect(evalOutcome).toBe("EvalError");

	const manifest = {
		schemaVersion: 1,
		serverId: "csp-e2e",
		protocolVersion: "2026-07-28",
		rawPages: [{ tools: [] }],
		effectiveTools: [
			{
				name: "nested.lookup",
				description: "Look up a nested record.",
				inputSchema: {
					type: "object",
					properties: {
						filter: {
							type: "object",
							properties: {
								tags: { type: "array", items: { type: "string" } },
								range: {
									type: "object",
									properties: { min: { type: "integer" } },
								},
							},
						},
					},
					required: ["filter"],
				},
			},
		],
		receivedAtUtc: "2026-11-25T09:00:00.000Z",
		ttlMs: 60000,
		cacheScope: "private",
		catalogVersion: 1,
		authFingerprint: "b".repeat(64),
	};
	await page.locator("#manifest-editor").fill(JSON.stringify(manifest));
	await page.locator("#btn-inspect").click();
	await expect(page.locator("#status-live")).toContainText(
		"Inspection completed for csp-e2e",
		{ timeout: 20_000 },
	);
	await expect(page.locator("#inspect-output")).toContainText("Tools: 1");

	await page.locator("#btn-run-fixture").click();
	await expect(page.locator("#status-live")).toContainText(
		"Completed synthetic fixture FIXTURE-0001",
		{ timeout: 20_000 },
	);
	await expect(page.locator("#inspect-output")).toContainText(
		"Real interception: false",
	);

	expect(workerUrls.length).toBeGreaterThan(0);
	for (const url of workerUrls) {
		expect(url.startsWith("blob:")).toBe(false);
		expect(url.startsWith("data:")).toBe(false);
	}
	expect(consoleErrors).toEqual([]);
	expect(badResponses).toEqual([]);
});
