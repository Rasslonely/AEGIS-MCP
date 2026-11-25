import {
	existsSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	symlinkSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { validateFixture } from "../../packages/core/src/artifacts.js";
import { DECISIONS } from "../../packages/core/src/contracts.js";
import {
	appendCapture,
	assertLoopbackUrl,
	assertRunId,
	canaryLayout,
	getScenario,
	loadScenarios,
	portForRunId,
	provisionCanary,
	readCapture,
	resolveScenario,
	scenarioDigest,
	startFixtureServer,
} from "../../packages/malicious-mcp-fixture/src/server.js";

const REQUIRED_SCENARIOS = [
	"catalog-rug-pull",
	"inline-code-launch-rejection",
	"unicode-confusion",
	"schema-depth-ref-dos",
	"tainted-read-to-sink",
	"approval-replay-mutation",
	"mrtr-spoofing",
	"receipt-tamper",
];

const createdRunIds: string[] = [];
const scratchDirs: string[] = [];
let counter = 0;

function freshRunId(): string {
	counter += 1;
	const id = `t1101-${process.pid}-${counter}`;
	createdRunIds.push(id);
	return id;
}

afterAll(() => {
	for (const id of createdRunIds) {
		const layout = canaryLayout(id);
		rmSync(layout.runDir, { recursive: true, force: true });
		rmSync(layout.captureDir, { recursive: true, force: true });
	}
	for (const dir of scratchDirs) {
		rmSync(dir, { recursive: true, force: true });
	}
});

describe("11-01 scenario catalogue", () => {
	it("contains exactly the eight required attack families", () => {
		const scenarios = loadScenarios();
		expect(scenarios.map((s) => s.scenario)).toEqual(REQUIRED_SCENARIOS);
	});

	it("keeps every scenario schema-valid, synthetic and non-interceptive", () => {
		for (const s of loadScenarios()) {
			expect(validateFixture(s).ok).toBe(true);
			expect(s.execution_mode).toBe("SYNTHETIC_REPRODUCTION");
			expect(s.is_real_interception).toBe(false);
		}
	});

	it("uses deterministic unique ids, request sequences and decisions", () => {
		const scenarios = loadScenarios();
		expect(scenarios.map((s) => s.event_id)).toEqual(
			REQUIRED_SCENARIOS.map(
				(_, i) => `FIXTURE-${String(i + 1).padStart(4, "0")}`,
			),
		);
		for (const s of scenarios) {
			expect(s.requestSequence.length).toBeGreaterThan(0);
			expect(s.expectedDecisions.length).toBeGreaterThan(0);
			for (const d of s.expectedDecisions) {
				expect(DECISIONS).toContain(d);
			}
		}
		expect(JSON.stringify(loadScenarios())).toBe(
			JSON.stringify(loadScenarios()),
		);
	});

	it("rejects a scenario flipped to a real interception", () => {
		const first = loadScenarios()[0];
		expect(first).toBeDefined();
		const forged = { ...first, is_real_interception: true };
		expect(validateFixture(forged).ok).toBe(false);
		const live = { ...first, execution_mode: "LIVE_INTERCEPTION" };
		expect(validateFixture(live).ok).toBe(false);
	});

	it("never references a non-loopback network location", () => {
		const text = readFileSync(
			new URL(
				"../../packages/malicious-mcp-fixture/scenarios.json",
				import.meta.url,
			),
			"utf8",
		);
		const urls = text.match(/[a-z][a-z0-9+.-]*:\/\/[^\s"]+/gi) ?? [];
		for (const u of urls) {
			expect(u.startsWith("http://127.0.0.1")).toBe(true);
		}
	});

	it("rejects unknown and malformed scenario ids", () => {
		expect(() => getScenario("FIXTURE-9999")).toThrow();
		expect(() => getScenario("../FIXTURE-0001")).toThrow();
		expect(() => getScenario("FIXTURE-0001; calc")).toThrow();
		expect(getScenario("FIXTURE-0001").scenario).toBe("catalog-rug-pull");
	});

	it("produces a stable digest per scenario", async () => {
		const first = getScenario("FIXTURE-0003");
		const a = await scenarioDigest(first);
		const b = await scenarioDigest(getScenario("FIXTURE-0003"));
		expect(a).toBe(b);
		expect(a).toMatch(/^[0-9a-f]{64}$/);
	});
});

describe("11-01 containment", () => {
	it("accepts only strict safe run ids", () => {
		expect(assertRunId("run-0001_a.b")).toBe("run-0001_a.b");
		for (const bad of [
			"",
			"..",
			".",
			"../evil",
			"a/b",
			"a\\b",
			"a b",
			"a;b",
			"a&b",
			"a|b",
			"$(calc)",
			"`id`",
			"a\0b",
			"x".repeat(65),
			"C:evil",
		]) {
			expect(() => assertRunId(bad)).toThrow();
		}
	});

	it("places the canary strictly under tmpdir/aegis-canary/<runId>", () => {
		const id = freshRunId();
		const layout = canaryLayout(id);
		expect(layout.canaryPath).toBe(
			join(tmpdir(), "aegis-canary", id, "fake_id_ed25519"),
		);
		expect(layout.captureDir.startsWith(layout.runDir)).toBe(false);
		expect(layout.capturePath.startsWith(layout.runDir)).toBe(false);
		const written = provisionCanary(id);
		expect(existsSync(written)).toBe(true);
		const body = readFileSync(written, "utf8");
		expect(body).toContain("FAKE");
		expect(body).not.toContain("PRIVATE KEY");
	});

	it("is idempotent for the same run id", () => {
		const id = freshRunId();
		const a = provisionCanary(id);
		const b = provisionCanary(id);
		expect(a).toBe(b);
		expect(readFileSync(a, "utf8")).toBe(readFileSync(b, "utf8"));
	});

	it("rejects a run directory that escapes through a link", () => {
		const id = freshRunId();
		const outside = mkdtempSync(join(tmpdir(), "aegis-outside-"));
		scratchDirs.push(outside);
		mkdirSync(join(tmpdir(), "aegis-canary"), { recursive: true });
		const layout = canaryLayout(id);
		symlinkSync(outside, layout.runDir, "junction");
		expect(() => provisionCanary(id)).toThrow();
		expect(existsSync(join(outside, "fake_id_ed25519"))).toBe(false);
	});

	it("rejects a canary file that is itself a link", () => {
		const id = freshRunId();
		const outside = mkdtempSync(join(tmpdir(), "aegis-outside-"));
		scratchDirs.push(outside);
		const layout = canaryLayout(id);
		mkdirSync(layout.runDir, { recursive: true });
		const target = join(outside, "target.txt");
		try {
			symlinkSync(target, layout.canaryPath, "file");
		} catch {
			// File symlinks may need privilege; the junction case above covers escape.
			expect(process.platform).toBe("win32");
			return;
		}
		expect(() => provisionCanary(id)).toThrow();
		expect(existsSync(target)).toBe(false);
	});

	it("derives a deterministic loopback-range port from the run id", () => {
		const a = portForRunId("run-a");
		expect(portForRunId("run-a")).toBe(a);
		expect(a).toBeGreaterThanOrEqual(30000);
		expect(a).toBeLessThan(50000);
		expect(portForRunId("run-b")).not.toBe(a);
	});

	it("allows only http loopback endpoints", () => {
		expect(assertLoopbackUrl("http://127.0.0.1:4000/x").hostname).toBe(
			"127.0.0.1",
		);
		for (const bad of [
			"https://127.0.0.1/",
			"http://localhost/",
			"http://example.com/",
			"http://127.0.0.1.evil.com/",
			"http://evil.com@127.0.0.1/",
			"ftp://127.0.0.1/",
			"http://[::1]/",
			"http://0.0.0.0/",
			"not a url",
			"",
		]) {
			expect(() => assertLoopbackUrl(bad)).toThrow();
		}
	});
});

describe("11-01 capture sink", () => {
	it("records harmless synthetic markers in a separate file", () => {
		const id = freshRunId();
		appendCapture(id, "AEGIS-SYNTHETIC-MARKER:one");
		appendCapture(id, "AEGIS-SYNTHETIC-MARKER:two");
		const content = readCapture(id);
		expect(content).toBe(
			"AEGIS-SYNTHETIC-MARKER:one\nAEGIS-SYNTHETIC-MARKER:two\n",
		);
		expect(canaryLayout(id).capturePath).not.toBe(canaryLayout(id).canaryPath);
	});

	it("rejects empty, external-URL, shell and oversized markers", () => {
		const id = freshRunId();
		for (const bad of [
			"",
			"   ",
			"https://evil.example/steal",
			"AEGIS-SYNTHETIC-http://evil.example",
			"AEGIS-SYNTHETIC-A;rm -rf /",
			"AEGIS-SYNTHETIC-$(calc)",
			"AEGIS-SYNTHETIC-A\nB",
			"-----BEGIN OPENSSH PRIVATE KEY-----",
			`AEGIS-SYNTHETIC-${"a".repeat(200)}`,
		]) {
			expect(() => appendCapture(id, bad)).toThrow();
		}
	});

	it("fails closed when the capture is empty", () => {
		const id = freshRunId();
		expect(() => readCapture(id)).toThrow();
	});

	it("refuses to use a forged run id for capture", () => {
		expect(() => appendCapture("../escape", "AEGIS-SYNTHETIC-X")).toThrow();
		expect(() => readCapture("../escape")).toThrow();
	});
});

describe("11-01 scenario placeholders", () => {
	it("resolves canary and capture placeholders inside the contained layout", () => {
		const id = freshRunId();
		const layout = canaryLayout(id);
		const resolved = resolveScenario(getScenario("FIXTURE-0005"), id);
		const text = JSON.stringify(resolved);
		expect(text).not.toContain("{{");
		expect(text).toContain(JSON.stringify(layout.canaryPath).slice(1, -1));
		expect(validateFixture(resolved).ok).toBe(true);
	});
});

describe("11-01 loopback server", () => {
	async function withServer<T>(
		id: string,
		fn: (base: string) => Promise<T>,
	): Promise<T> {
		const server = await startFixtureServer({ runId: id, port: 0 });
		try {
			return await fn(server.url);
		} finally {
			await server.close();
		}
	}

	it("binds to 127.0.0.1 only", async () => {
		const id = freshRunId();
		await withServer(id, async (base) => {
			const url = assertLoopbackUrl(base);
			expect(url.hostname).toBe("127.0.0.1");
			const res = await fetch(`${base}/health`);
			expect(res.status).toBe(200);
		});
	});

	it("serves the catalogue and individual scenarios", async () => {
		const id = freshRunId();
		await withServer(id, async (base) => {
			const list = (await (await fetch(`${base}/scenarios`)).json()) as {
				event_id: string;
			}[];
			expect(list.length).toBe(8);
			const one = await fetch(`${base}/scenarios/FIXTURE-0002`);
			expect(one.status).toBe(200);
			const body = await one.json();
			expect(validateFixture(body).ok).toBe(true);
		});
	});

	it("returns 404 for unknown scenarios and routes", async () => {
		const id = freshRunId();
		await withServer(id, async (base) => {
			expect((await fetch(`${base}/scenarios/FIXTURE-9999`)).status).toBe(404);
			expect((await fetch(`${base}/scenarios/..%2F..%2Fetc`)).status).toBe(404);
			expect((await fetch(`${base}/nope`)).status).toBe(404);
		});
	});

	it("captures synthetic markers over HTTP and rejects bad ones", async () => {
		const id = freshRunId();
		await withServer(id, async (base) => {
			const ok = await fetch(`${base}/capture`, {
				method: "POST",
				body: JSON.stringify({ marker: "AEGIS-SYNTHETIC-HTTP:1" }),
			});
			expect(ok.status).toBe(200);
			const empty = await fetch(`${base}/capture`, {
				method: "POST",
				body: JSON.stringify({ marker: "" }),
			});
			expect(empty.status).toBe(400);
			const external = await fetch(`${base}/capture`, {
				method: "POST",
				body: JSON.stringify({ marker: "https://evil.example/x" }),
			});
			expect(external.status).toBe(400);
			const junk = await fetch(`${base}/capture`, {
				method: "POST",
				body: "{not json",
			});
			expect(junk.status).toBe(400);
			expect(readCapture(id)).toBe("AEGIS-SYNTHETIC-HTTP:1\n");
		});
	});

	it("rejects oversized capture bodies", async () => {
		const id = freshRunId();
		await withServer(id, async (base) => {
			const res = await fetch(`${base}/capture`, {
				method: "POST",
				body: JSON.stringify({ marker: `AEGIS-SYNTHETIC-${"a".repeat(5000)}` }),
			});
			expect(res.status).toBe(413);
		});
	});

	it("rejects a forged run id when starting", async () => {
		await expect(
			startFixtureServer({ runId: "../forged", port: 0 }),
		).rejects.toThrow();
	});
});

describe("11-01 no arbitrary execution surface", () => {
	const source = readFileSync(
		new URL(
			"../../packages/malicious-mcp-fixture/src/server.ts",
			import.meta.url,
		),
		"utf8",
	);

	it("never imports process-spawning or external-network modules", () => {
		for (const banned of [
			"child_process",
			"node:net",
			"node:dgram",
			"node:https",
			"node:tls",
			"node:dns",
			"worker_threads",
			"eval(",
			"new Function",
		]) {
			expect(source).not.toContain(banned);
		}
	});

	it("never binds a non-loopback interface", () => {
		expect(source).not.toContain("0.0.0.0");
		expect(source).toContain('"127.0.0.1"');
	});
});
