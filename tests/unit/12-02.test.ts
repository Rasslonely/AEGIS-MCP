import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import {
	createServer,
	type IncomingMessage,
	type Server,
	type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import { extname, join, normalize, resolve } from "node:path";
import { type Browser, chromium, type Page } from "playwright";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type {
	Checkpoint,
	PublicReceipt,
	SecurityEvent,
} from "../../packages/core/src/artifacts.js";
import { canonicalBytes } from "../../packages/core/src/canonical.js";
import {
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	sha256Bytes,
	signDomainPayload,
} from "../../packages/core/src/crypto.js";

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const DIST_DIR = join(REPO_ROOT, "dist", "crucible");
const MAIN_TS_PATH = join(REPO_ROOT, "apps", "crucible", "src", "main.ts");
const HTML_PATH = join(REPO_ROOT, "apps", "crucible", "index.html");
const CSS_PATH = join(REPO_ROOT, "apps", "crucible", "src", "styles.css");

const MIME_TYPES: Readonly<Record<string, string>> = {
	".html": "text/html; charset=utf-8",
	".js": "application/javascript; charset=utf-8",
	".css": "text/css; charset=utf-8",
	".json": "application/json; charset=utf-8",
	".svg": "image/svg+xml",
};

function toHex(bytes: Uint8Array): string {
	return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** Builds a real Ed25519-signed PublicReceipt v1 for browser verifier tests. */
async function createSignedReceipt(): Promise<{
	receiptText: string;
	pinnedSpkiBase64url: string;
	otherSpkiBase64url: string;
}> {
	const pair = await generateEd25519KeyPair();
	const spkiBytes = await exportPublicKeySpki(pair.publicKey);
	const pinnedSpkiBase64url = base64urlEncode(spkiBytes);
	const keyId = await computeKeyId(spkiBytes);

	const otherPair = await generateEd25519KeyPair();
	const otherSpkiBytes = await exportPublicKeySpki(otherPair.publicKey);
	const otherSpkiBase64url = base64urlEncode(otherSpkiBytes);

	const evt: SecurityEvent = {
		schemaVersion: 1,
		event_id: "EVT-1",
		logId: "log-main",
		seq: 1,
		contextId: null,
		agentRunId: null,
		serverId: "crucible-demo",
		operationId: null,
		occurredAtUtc: "2026-11-25T09:00:00.000Z",
		layer: "POLICY",
		decision: "DENY",
		reason: "SYNTHETIC_DENY",
		method: "tools/call",
		name: "read_page",
		payloadSha256: "b".repeat(64),
		traceparent: null,
		scenario: "catalog-rug-pull",
		source_reference: null,
		execution_mode: "SYNTHETIC_REPRODUCTION",
		is_real_interception: false,
		latency_ms: null,
		verification: "PENDING_EXECUTION",
		evidenceTier: "tier_3_hypothesis",
	};

	const genesis = new Uint8Array(32);
	const body = canonicalBytes({ ...evt });
	const combined = new Uint8Array(genesis.length + body.length);
	combined.set(genesis, 0);
	combined.set(body, genesis.length);
	const headDigest = toHex(await sha256Bytes(combined));

	const checkpoint: Checkpoint = {
		schemaVersion: 1,
		receiptId: "receipt-12-02",
		logId: "log-main",
		firstSeq: 1,
		lastSeq: 1,
		eventCount: 1,
		genesisDigest: "0".repeat(64),
		headDigest,
		createdAtUtc: "2026-11-25T09:00:01.000Z",
		keyId,
	};
	const signature = await signDomainPayload(
		DOMAINS.RECEIPT,
		{ ...checkpoint },
		pair.privateKey,
		keyId,
	);
	const receipt: PublicReceipt = {
		schemaVersion: 1,
		checkpoint,
		events: [evt],
		signature,
	};
	return {
		receiptText: JSON.stringify(receipt, null, 2),
		pinnedSpkiBase64url,
		otherSpkiBase64url,
	};
}

function serveStaticFile(req: IncomingMessage, res: ServerResponse): void {
	const urlPath = (req.url ?? "/").split("?")[0] ?? "/";
	const rel = urlPath === "/" ? "index.html" : urlPath.replace(/^\/+/, "");
	const candidate = normalize(join(DIST_DIR, rel));
	if (!candidate.startsWith(DIST_DIR)) {
		res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
		res.end("Forbidden");
		return;
	}
	try {
		const body = readFileSync(candidate);
		const mime = MIME_TYPES[extname(candidate)] ?? "application/octet-stream";
		res.writeHead(200, { "Content-Type": mime });
		res.end(body);
	} catch (error) {
		const code =
			error instanceof Error && "code" in error ? String(error.code) : "ERR";
		res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
		res.end(`Not Found (${code})`);
	}
}

describe("12-02 accessible Crucible editor and verifier", () => {
	let server: Server | null = null;
	let browser: Browser | null = null;
	let baseUrl = "";

	beforeAll(async () => {
		// Build the actual browser bundle including /assets/aegis-worker.js and /assets/schema-worker.js
		execFileSync(
			process.platform === "win32" ? "npm.cmd" : "npm",
			["run", "build:web"],
			{
				cwd: REPO_ROOT,
				stdio: "pipe",
				shell: process.platform === "win32",
			},
		);

		server = createServer(serveStaticFile);
		await new Promise<void>((resolveReady, rejectReady) => {
			server?.once("error", rejectReady);
			server?.listen(0, "127.0.0.1", () => resolveReady());
		});
		const addr = server.address() as AddressInfo;
		baseUrl = `http://127.0.0.1:${addr.port}`;
		browser = await chromium.launch({ headless: true });
	}, 60_000);

	afterAll(async () => {
		try {
			if (browser !== null) {
				await browser.close();
				browser = null;
			}
		} finally {
			if (server !== null) {
				server.closeAllConnections();
				await new Promise<void>((resolveClose) => {
					server?.close(() => resolveClose());
				});
				server = null;
			}
		}
	});

	async function openPage(
		viewport = { width: 1280, height: 900 },
	): Promise<{ page: Page; errors: string[] }> {
		if (browser === null) {
			throw new Error("Browser was not initialized");
		}
		const page = await browser.newPage({ viewport });
		const errors: string[] = [];
		page.on("pageerror", (err) => errors.push(err.message));
		page.on("console", (msg) => {
			if (msg.type() === "error") {
				errors.push(msg.text());
			}
		});
		await page.goto(baseUrl, { waitUntil: "networkidle" });
		return { page, errors };
	}

	it("static source uses zero innerHTML/outerHTML/insertAdjacentHTML and zero node:* imports", () => {
		const mainSrc = readFileSync(MAIN_TS_PATH, "utf8");
		const htmlSrc = readFileSync(HTML_PATH, "utf8");
		const cssSrc = readFileSync(CSS_PATH, "utf8");

		expect(mainSrc).not.toMatch(
			/\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write)\b/,
		);
		expect(mainSrc).not.toMatch(/from\s+["']node:/);
		expect(htmlSrc).not.toMatch(/\sonclick=/i);
		expect(cssSrc).toContain("prefers-reduced-motion");
	});

	it("displays synthetic lab disclaimer, demo-only reset label, and accessible landmarks/labels", async () => {
		const { page, errors } = await openPage();
		try {
			const headerText = (await page.locator("header").textContent()) ?? "";
			expect(headerText.toLowerCase()).toContain("synthetic laboratory");
			expect(headerText.toLowerCase()).toContain("not os isolation");

			const resetText = (await page.locator("#btn-reset").textContent()) ?? "";
			expect(resetText.toLowerCase()).toContain("demo-only");

			// Verify every form control has an associated label
			const unlabeledCount = await page.evaluate(() => {
				const controls = Array.from(
					document.querySelectorAll("input, textarea, select"),
				);
				return controls.filter((el) => {
					const id = el.getAttribute("id");
					const hasForLabel =
						id !== null &&
						document.querySelector(`label[for="${CSS.escape(id)}"]`) !== null;
					const hasAria =
						el.hasAttribute("aria-label") || el.hasAttribute("aria-labelledby");
					return !hasForLabel && !hasAria;
				}).length;
			});
			expect(unlabeledCount).toBe(0);

			// Verify aria-live status region exists
			const liveAttr = await page
				.locator("#status-live")
				.getAttribute("aria-live");
			expect(liveAttr).toBe("polite");

			// Keyboard-only Tab focus navigation reaches interactive elements
			await page.keyboard.press("Tab");
			const focusedTag = await page.evaluate(
				() => document.activeElement?.tagName ?? "",
			);
			expect(["A", "BUTTON", "TEXTAREA", "INPUT", "SELECT"]).toContain(
				focusedTag,
			);
			expect(errors).toEqual([]);
		} finally {
			await page.close();
		}
	});

	it("renders hostile HTML/script in tool names and errors via textContent with zero XSS execution", async () => {
		const { page, errors } = await openPage();
		try {
			const hostileManifest = JSON.stringify({
				schemaVersion: 1,
				serverId: "hostile-lab",
				protocolVersion: "2026-07-28",
				rawPages: [
					{
						tools: [
							{
								name: '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>',
								description: "<b>bold</b>",
								inputSchema: { type: "object", properties: {} },
							},
						],
					},
				],
				effectiveTools: [
					{
						name: '<img src=x onerror="window.__xss=1"><script>window.__xss=2</script>',
						description: "<b>bold</b>",
						inputSchema: { type: "object", properties: {} },
					},
				],
			});

			await page.fill("#manifest-editor", hostileManifest);
			await page.click("#btn-inspect");
			await page.waitForFunction(() => {
				const live = document.querySelector("#status-live")?.textContent ?? "";
				return live.length > 0 && !live.includes("Idle");
			});

			const xssFlag = await page.evaluate(
				() => (window as unknown as Record<string, unknown>).__xss,
			);
			expect(xssFlag).toBeUndefined();

			// Zero injected <img> or <script> inside output regions
			const injectedCount = await page
				.locator(
					"#inspect-output img, #inspect-output script, #diff-output img, #diff-output script",
				)
				.count();
			expect(injectedCount).toBe(0);

			// Literal escaped text is visible in diff/inspection output
			const outputText =
				((await page.locator("#inspect-output").textContent()) ?? "") +
				((await page.locator("#diff-output").textContent()) ?? "");
			expect(outputText).not.toBe("");
			expect(errors).toEqual([]);
		} finally {
			await page.close();
		}
	});

	it("uses non-color decision badges and updates aria-live on fixture run", async () => {
		const { page, errors } = await openPage();
		try {
			await page.selectOption("#fixture-select", "FIXTURE-0001");
			await page.click("#btn-run-fixture");
			await page.waitForFunction(() => {
				const el = document.querySelector("#timeline-list");
				return el !== null && el.children.length > 0;
			});

			const badgeInfo = await page.evaluate(() => {
				const badge = document.querySelector("#timeline-list [data-decision]");
				if (badge === null) return null;
				const style = getComputedStyle(badge);
				return {
					text: badge.textContent?.trim() ?? "",
					decision: badge.getAttribute("data-decision"),
					borderStyle: style.borderTopStyle,
				};
			});
			expect(badgeInfo).not.toBeNull();
			expect(badgeInfo?.text).toMatch(
				/\[(ALLOW|DENY|REQUIRE_APPROVAL|QUARANTINE)\]/,
			);
			expect(badgeInfo?.borderStyle).not.toBe("none");

			const liveText = (await page.locator("#status-live").textContent()) ?? "";
			expect(liveText).toContain("FIXTURE-0001");
			expect(errors).toEqual([]);
		} finally {
			await page.close();
		}
	}, 20_000);

	it("verifies receipts only with separately supplied pinned SPKI, rejects embedded key substitution, and states missing freshness anchor", async () => {
		const { receiptText, pinnedSpkiBase64url, otherSpkiBase64url } =
			await createSignedReceipt();
		const { page, errors } = await openPage();
		try {
			// 1. Valid separate pinned key -> VALID, with NOT_EXTERNALLY_ANCHORED disclaimer
			await page.fill("#receipt-input", receiptText);
			await page.fill("#trusted-key-input", pinnedSpkiBase64url);
			await page.click("#btn-verify");
			await page.waitForFunction(() => {
				const txt = document.querySelector("#verify-output")?.textContent ?? "";
				return txt.includes("SIGNATURE_AND_CHAIN_VALID");
			});

			const validText =
				(await page.locator("#verify-output").textContent()) ?? "";
			expect(validText).toContain("SIGNATURE_AND_CHAIN_VALID");
			expect(validText).toContain("NOT_EXTERNALLY_ANCHORED");
			expect(validText.toLowerCase()).not.toContain("globally untampered");

			// 2. Embedded-key substitution (wrong separate pinned key) -> UNTRUSTED_KEY
			const receiptWithEmbedded = JSON.parse(receiptText) as Record<
				string,
				unknown
			>;
			receiptWithEmbedded.embeddedPublicKey = pinnedSpkiBase64url;
			await page.fill("#receipt-input", JSON.stringify(receiptWithEmbedded));
			await page.fill("#trusted-key-input", otherSpkiBase64url);
			await page.click("#btn-verify");
			await page.waitForFunction(() => {
				const txt = document.querySelector("#verify-output")?.textContent ?? "";
				return txt.includes("UNTRUSTED_KEY") || txt.includes("INVALID");
			});

			const untrustedText =
				(await page.locator("#verify-output").textContent()) ?? "";
			expect(untrustedText).not.toContain("SIGNATURE_AND_CHAIN_VALID");

			// 3. Malformed receipt -> fails cleanly without HTML injection
			await page.fill(
				"#receipt-input",
				'{"broken": <script>window.__xss=3</script>',
			);
			await page.click("#btn-verify");
			await page.waitForFunction(() => {
				const txt = document.querySelector("#verify-output")?.textContent ?? "";
				return txt.includes("INVALID") || txt.includes("REJECTED");
			});
			const xssFlag = await page.evaluate(
				() => (window as unknown as Record<string, unknown>).__xss,
			);
			expect(xssFlag).toBeUndefined();
			expect(errors).toEqual([]);
		} finally {
			await page.close();
		}
	}, 20_000);

	it("binds approval simulator to exact canonical digest and rejects replay or argument mutation", async () => {
		const { page, errors } = await openPage();
		try {
			await page.fill("#approval-tool", "fs.write");
			await page.fill("#approval-args", '{"b":2,"a":1}');
			await page.click("#btn-issue-approval");

			const digestText =
				(await page.locator("#approval-digest").textContent()) ?? "";
			expect(digestText).toMatch(/[0-9a-f]{64}/);

			// Reordered JSON keys produce identical canonical digest -> single-use allowed
			await page.fill("#approval-args", '{"a":1,"b":2}');
			await page.click("#btn-consume-approval");
			const firstUse =
				(await page.locator("#approval-output").textContent()) ?? "";
			expect(firstUse).toContain("[ALLOW]");

			// Replay of the exact same approval -> denied
			await page.click("#btn-consume-approval");
			const replayUse =
				(await page.locator("#approval-output").textContent()) ?? "";
			expect(replayUse).toContain("[DENY]");

			// Issue new approval then mutate arguments -> denied
			await page.click("#btn-issue-approval");
			await page.fill("#approval-args", '{"a":1,"b":999}');
			await page.click("#btn-consume-approval");
			const mutatedUse =
				(await page.locator("#approval-output").textContent()) ?? "";
			expect(mutatedUse).toContain("[DENY]");
			expect(errors).toEqual([]);
		} finally {
			await page.close();
		}
	});

	it("honors prefers-reduced-motion and renders without horizontal overflow at <=768px and 375px", async () => {
		const { page, errors } = await openPage({ width: 375, height: 812 });
		try {
			await page.emulateMedia({ reducedMotion: "reduce" });
			const reducedDuration = await page.evaluate(() => {
				const btn = document.querySelector("button");
				return btn ? getComputedStyle(btn).transitionDuration : "0s";
			});
			expect(["0s", "0.00001s", "0.01ms"]).toContain(reducedDuration);

			const overflow375 = await page.evaluate(
				() =>
					document.documentElement.scrollWidth >
					document.documentElement.clientWidth,
			);
			expect(overflow375).toBe(false);

			await page.setViewportSize({ width: 768, height: 1024 });
			const overflow768 = await page.evaluate(
				() =>
					document.documentElement.scrollWidth >
					document.documentElement.clientWidth,
			);
			expect(overflow768).toBe(false);
			expect(errors).toEqual([]);
		} finally {
			await page.close();
		}
	});
});
