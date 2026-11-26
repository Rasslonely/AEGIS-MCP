import {
	createHash,
	generateKeyPairSync,
	type KeyObject,
	randomBytes,
	sign,
	X509Certificate,
} from "node:crypto";
import { createSocket } from "node:dgram";
import {
	existsSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import {
	createServer as createHttpServer,
	type Server as HttpServer,
	type IncomingMessage,
	type ServerResponse,
} from "node:http";
import {
	createServer as createHttpsServer,
	type Server as HttpsServer,
} from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { SecurityEvent } from "../../packages/core/src/artifacts.js";
import type { TlsPinConfig } from "../../packages/core/src/contracts.js";
import {
	createSiemSink,
	formatRfc5424Syslog,
	redactForSiem,
	resolveSiemSinkMode,
	SIEM_SINK_MODES,
} from "../../packages/host/src/siem-sink.js";
import {
	createTelemetryCollector,
	PROMETHEUS_CONTENT_TYPE,
	parseTraceparent,
} from "../../packages/host/src/telemetry.js";

/* ------------------------------------------------------------------ */
/* Pure-TypeScript X.509 issuance (no openssl CLI, same on Win/Linux)   */
/* ------------------------------------------------------------------ */

function derLength(length: number): Buffer {
	if (length < 0x80) {
		return Buffer.from([length]);
	}
	const bytes: number[] = [];
	for (let value = length; value > 0; value = Math.floor(value / 256)) {
		bytes.unshift(value % 256);
	}
	return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tlv(tag: number, ...parts: Buffer[]): Buffer {
	const content = Buffer.concat(parts);
	return Buffer.concat([
		Buffer.from([tag]),
		derLength(content.length),
		content,
	]);
}

const seq = (...parts: Buffer[]): Buffer => tlv(0x30, ...parts);
const set = (...parts: Buffer[]): Buffer => tlv(0x31, ...parts);

function derInteger(bytes: Buffer): Buffer {
	let start = 0;
	while (start < bytes.length - 1 && bytes[start] === 0) {
		start += 1;
	}
	const trimmed = bytes.subarray(start);
	const padded =
		(trimmed[0] ?? 0) & 0x80
			? Buffer.concat([Buffer.from([0]), trimmed])
			: trimmed;
	return tlv(0x02, padded);
}

function derOid(oid: string): Buffer {
	const arcs = oid.split(".").map(Number);
	const bytes: number[] = [(arcs[0] ?? 0) * 40 + (arcs[1] ?? 0)];
	for (const arc of arcs.slice(2)) {
		const chunk: number[] = [arc & 0x7f];
		for (
			let rest = Math.floor(arc / 128);
			rest > 0;
			rest = Math.floor(rest / 128)
		) {
			chunk.unshift((rest & 0x7f) | 0x80);
		}
		bytes.push(...chunk);
	}
	return tlv(0x06, Buffer.from(bytes));
}

function derUtcTime(date: Date): Buffer {
	const two = (value: number): string => String(value).padStart(2, "0");
	const text = `${two(date.getUTCFullYear() % 100)}${two(date.getUTCMonth() + 1)}${two(date.getUTCDate())}${two(date.getUTCHours())}${two(date.getUTCMinutes())}${two(date.getUTCSeconds())}Z`;
	return tlv(0x17, Buffer.from(text, "ascii"));
}

const nameDer = (commonName: string): Buffer =>
	seq(set(seq(derOid("2.5.4.3"), tlv(0x0c, Buffer.from(commonName, "utf8")))));

function extension(oid: string, critical: boolean, value: Buffer): Buffer {
	return seq(
		derOid(oid),
		...(critical ? [tlv(0x01, Buffer.from([0xff]))] : []),
		tlv(0x04, value),
	);
}

interface Issued {
	readonly certPem: string;
	readonly keyPem: string;
	readonly privateKey: KeyObject;
	readonly subject: Buffer;
	readonly spkiSha256: string;
}

function pem(label: string, der: Buffer): string {
	const lines = der.toString("base64").match(/.{1,64}/g) ?? [];
	return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function issue(
	commonName: string,
	role: "ca" | "server",
	issuer?: Issued,
): Issued {
	const { publicKey, privateKey } = generateKeyPairSync("ec", {
		namedCurve: "P-256",
	});
	const spki = publicKey.export({ type: "spki", format: "der" });
	const subject = nameDer(commonName);
	const extensions: Buffer[] =
		role === "ca"
			? [
					extension("2.5.29.19", true, seq(tlv(0x01, Buffer.from([0xff])))),
					extension("2.5.29.15", true, tlv(0x03, Buffer.from([0x01, 0x06]))),
				]
			: [
					extension("2.5.29.19", true, seq()),
					extension("2.5.29.15", true, tlv(0x03, Buffer.from([0x07, 0x80]))),
					extension("2.5.29.37", false, seq(derOid("1.3.6.1.5.5.7.3.1"))),
					extension(
						"2.5.29.17",
						false,
						seq(
							tlv(0x82, Buffer.from("localhost", "ascii")),
							tlv(0x87, Buffer.from([127, 0, 0, 1])),
						),
					),
				];
	const signatureAlgorithm = seq(derOid("1.2.840.10045.4.3.2"));
	const serial = randomBytes(16);
	serial[0] = (serial[0] ?? 1) & 0x7f;
	const day = 86_400_000;
	const tbs = seq(
		tlv(0xa0, derInteger(Buffer.from([2]))),
		derInteger(serial),
		signatureAlgorithm,
		issuer === undefined ? subject : issuer.subject,
		seq(
			derUtcTime(new Date(Date.now() - day)),
			derUtcTime(new Date(Date.now() + 30 * day)),
		),
		subject,
		Buffer.from(spki),
		tlv(0xa3, seq(...extensions)),
	);
	const signature = sign(
		"sha256",
		tbs,
		issuer === undefined ? privateKey : issuer.privateKey,
	);
	const der = seq(
		tbs,
		signatureAlgorithm,
		tlv(0x03, Buffer.from([0]), signature),
	);
	void new X509Certificate(der);
	return {
		certPem: pem("CERTIFICATE", der),
		keyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
		privateKey,
		subject,
		spkiSha256: createHash("sha256").update(spki).digest("hex"),
	};
}

/* ------------------------------------------------------------------ */
/* Loopback collectors                                                  */
/* ------------------------------------------------------------------ */

type Collector = HttpServer | HttpsServer;

interface Received {
	readonly path: string;
	readonly body: string;
}

function listen(server: Collector): Promise<number> {
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => {
			const address = server.address();
			resolve(
				typeof address === "object" && address !== null ? address.port : 0,
			);
		});
	});
}

function closeServer(server: Collector): Promise<void> {
	return new Promise((resolve) => {
		server.closeAllConnections();
		server.close(() => resolve());
	});
}

function readBody(request: IncomingMessage): Promise<string> {
	return new Promise((resolve) => {
		const chunks: Buffer[] = [];
		request.on("data", (chunk: Buffer) => chunks.push(chunk));
		request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
		request.on("error", () => resolve(""));
	});
}

function handler(
	received: Received[],
	hang: boolean,
): (request: IncomingMessage, response: ServerResponse) => void {
	return (request, response) => {
		void readBody(request).then((body) => {
			received.push({ path: request.url ?? "", body });
			if (hang) {
				return;
			}
			response.writeHead(200, { "content-type": "application/json" });
			response.end("{}");
		});
	};
}

const servers: Collector[] = [];
const tempDirs: string[] = [];

async function startHttp(
	hang = false,
): Promise<{ url: string; received: Received[] }> {
	const received: Received[] = [];
	const server = createHttpServer(handler(received, hang));
	servers.push(server);
	const port = await listen(server);
	return { url: `http://127.0.0.1:${port}`, received };
}

function tempDir(): string {
	const dir = mkdtempSync(join(tmpdir(), "aegis-15-03-"));
	tempDirs.push(dir);
	return dir;
}

let ca: Issued;
let leaf: Issued;
let caPath: string;

beforeAll(() => {
	ca = issue("aegis-test-ca", "ca");
	leaf = issue("localhost", "server", ca);
	caPath = join(tempDir(), "ca.pem");
	writeFileSync(caPath, ca.certPem);
});

afterAll(async () => {
	await Promise.all(servers.map(closeServer));
	for (const dir of tempDirs) {
		rmSync(dir, { recursive: true, force: true });
	}
});

async function startHttps(
	hang = false,
): Promise<{ port: number; received: Received[] }> {
	const received: Received[] = [];
	const server = createHttpsServer(
		{ cert: leaf.certPem, key: leaf.keyPem },
		handler(received, hang),
	);
	servers.push(server);
	return { port: await listen(server), received };
}

function pinConfig(port: number, pins: string[]): TlsPinConfig {
	return {
		schemaVersion: 1,
		origin: `https://localhost:${port}`,
		caBundlePemPath: caPath,
		pinnedSpkiSha256: pins,
		clientCertPath: null,
		clientKeyPath: null,
	};
}

/* ------------------------------------------------------------------ */
/* Fixtures                                                             */
/* ------------------------------------------------------------------ */

const TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736";
const PARENT_ID = "00f067aa0ba902b7";
const GOOD_TRACEPARENT = `00-${TRACE_ID}-${PARENT_ID}-01`;
const ZERO_TRACE = `00-${"0".repeat(32)}-${PARENT_ID}-01`;
const ZERO_SPAN = `00-${TRACE_ID}-${"0".repeat(16)}-01`;

const GITHUB_TOKEN = `ghp_${"a".repeat(36)}`;
const OPENAI_KEY = `sk-${"b".repeat(40)}`;
const BEARER = `Bearer ${"c".repeat(30)}`;

function makeEvent(
	sequence: number,
	extra: Partial<SecurityEvent> = {},
): SecurityEvent {
	return {
		schemaVersion: 1,
		event_id: `evt-${sequence}`,
		logId: "log-1",
		seq: sequence,
		contextId: null,
		agentRunId: null,
		serverId: "docs",
		operationId: null,
		occurredAtUtc: "2026-11-26T10:00:00.000Z",
		layer: "POLICY",
		decision: "DENY",
		reason: "policy_denied",
		method: "tools/call",
		name: "read_page",
		payloadSha256: null,
		traceparent: null,
		scenario: null,
		source_reference: null,
		execution_mode: "LIVE_INTERCEPTION",
		is_real_interception: true,
		latency_ms: 3,
		verification: "PASSED",
		evidenceTier: "tier_1_primary",
		...extra,
	};
}

function secretEvent(): SecurityEvent {
	const base = makeEvent(1, {
		reason: `upstream said ${BEARER} and ${GITHUB_TOKEN} and ${OPENAI_KEY}`,
		name: GITHUB_TOKEN,
	});
	return {
		...base,
		arguments: { token: OPENAI_KEY, note: "raw-argument-marker" },
		Authorization: BEARER,
	} as SecurityEvent;
}

function parsePosted(received: Received[]): Record<string, unknown>[] {
	return received.map(
		(entry) => JSON.parse(entry.body) as Record<string, unknown>,
	);
}

function spansOf(payload: Record<string, unknown>): Record<string, unknown>[] {
	const resource =
		(payload.resourceSpans as Record<string, unknown>[])[0] ?? {};
	const scopes = (resource.scopeSpans ?? []) as Record<string, unknown>[];
	return (scopes[0]?.spans ?? []) as Record<string, unknown>[];
}

/* ------------------------------------------------------------------ */
/* Telemetry                                                            */
/* ------------------------------------------------------------------ */

describe("15-03 Prometheus metrics", () => {
	it("exposes exactly the four metric families with enum labels only", () => {
		const collector = createTelemetryCollector();
		collector.recordDispatch({
			decision: "DENY",
			layer: "POLICY",
			durationMs: 7,
		});
		collector.recordDispatch({
			decision: "ALLOW",
			layer: "PROTOCOL",
			durationMs: 700,
		});
		collector.setActiveChildren(3);
		collector.addArchiveSegments(2);
		const text = collector.formatPrometheusMetrics();

		expect(PROMETHEUS_CONTENT_TYPE).toBe(
			"text/plain; version=0.0.4; charset=utf-8",
		);
		const families = [...text.matchAll(/^# TYPE (\S+) (\S+)$/gmu)].map((m) => [
			m[1],
			m[2],
		]);
		expect(families).toEqual([
			["aegis_decisions_total", "counter"],
			["aegis_dispatch_duration_ms", "histogram"],
			["aegis_active_children", "gauge"],
			["aegis_archive_segments_total", "counter"],
		]);
		expect(text.match(/^# HELP /gmu)?.length).toBe(4);

		const labelNames = new Set<string>();
		for (const match of text.matchAll(/\{([^}]*)\}/gu)) {
			for (const pair of (match[1] ?? "").split(",")) {
				labelNames.add(pair.split("=")[0] ?? "");
			}
		}
		expect([...labelNames].sort()).toEqual(["decision", "layer", "le"]);
		expect(text).toContain(
			'aegis_decisions_total{decision="DENY",layer="POLICY"} 1',
		);
		expect(text).toContain('aegis_dispatch_duration_ms_bucket{le="10"} 1');
		expect(text).toContain('aegis_dispatch_duration_ms_bucket{le="1000"} 2');
		expect(text).toContain('aegis_dispatch_duration_ms_bucket{le="+Inf"} 2');
		expect(text).toContain("aegis_dispatch_duration_ms_sum 707");
		expect(text).toContain("aegis_dispatch_duration_ms_count 2");
		expect(text).toContain("aegis_active_children 3");
		expect(text).toContain("aegis_archive_segments_total 2");
		for (const forbidden of [
			"toolName",
			"arguments",
			"serverId",
			"requestId",
			"read_page",
		]) {
			expect(text).not.toContain(forbidden);
		}
	});

	it("rejects values outside the closed enums and ranges", () => {
		const collector = createTelemetryCollector();
		expect(collector.recordDecision("MAYBE" as never, "POLICY")).toBe(false);
		expect(collector.recordDecision("ALLOW", "tool:read_page" as never)).toBe(
			false,
		);
		expect(collector.observeDispatchDuration(-1)).toBe(false);
		expect(collector.observeDispatchDuration(Number.NaN)).toBe(false);
		expect(collector.formatPrometheusMetrics()).not.toContain("MAYBE");
		expect(collector.formatPrometheusMetrics()).toContain(
			"aegis_dispatch_duration_ms_count 0",
		);
	});
});

describe("15-03 OTLP/HTTP JSON exporter", () => {
	it("parses only non-zero W3C version-00 traceparent values", () => {
		expect(parseTraceparent(GOOD_TRACEPARENT)).toEqual({
			traceId: TRACE_ID,
			parentSpanId: PARENT_ID,
			traceFlags: "01",
		});
		for (const bad of [ZERO_TRACE, ZERO_SPAN, "01-x", 42, null, undefined]) {
			expect(parseTraceparent(bad)).toBeNull();
		}
	});

	it("propagates a valid traceparent and never invents a parent", async () => {
		const { url, received } = await startHttp();
		const collector = createTelemetryCollector({
			otlpEndpoint: `${url}/v1/traces`,
		});
		collector.recordSpan({
			decision: "DENY",
			layer: "POLICY",
			durationMs: 4,
			traceparent: GOOD_TRACEPARENT,
		});
		collector.recordSpan({
			decision: "ALLOW",
			layer: "PROTOCOL",
			durationMs: 2,
			traceparent: ZERO_TRACE,
		});
		collector.recordSpan({
			decision: "ALLOW",
			layer: "AUDIT",
			durationMs: 2,
			traceparent: ZERO_SPAN,
		});
		collector.recordSpan({
			decision: "ALLOW",
			layer: "AUDIT",
			durationMs: 2,
			traceparent: "garbage",
		});
		await collector.flush();
		await collector.close();

		expect(received).toHaveLength(1);
		expect(received[0]?.path).toBe("/v1/traces");
		const spans = spansOf(parsePosted(received)[0] ?? {});
		expect(spans).toHaveLength(4);
		expect(spans[0]?.traceId).toBe(TRACE_ID);
		expect(spans[0]?.parentSpanId).toBe(PARENT_ID);
		for (const span of spans.slice(1)) {
			expect(Object.hasOwn(span, "parentSpanId")).toBe(false);
			expect(span.traceId).toMatch(/^[0-9a-f]{32}$/u);
			expect(span.traceId).not.toBe("0".repeat(32));
			expect(span.spanId).not.toBe("0".repeat(16));
		}
		expect(collector.stats().exportedSpans).toBe(4);
	});

	it("aborts at the bounded timeout when the collector hangs", async () => {
		const { url, received } = await startHttp(true);
		const collector = createTelemetryCollector({
			otlpEndpoint: url,
			timeoutMs: 150,
		});
		collector.recordSpan({ decision: "DENY", layer: "POLICY", durationMs: 1 });
		const started = Date.now();
		await collector.flush();
		expect(Date.now() - started).toBeLessThan(3000);
		expect(received).toHaveLength(1);
		expect(collector.stats().failedSpans).toBe(1);
		expect(collector.stats().exportedSpans).toBe(0);
		await collector.close();
	});

	it("close aborts an in-flight export", async () => {
		const { url } = await startHttp(true);
		const collector = createTelemetryCollector({
			otlpEndpoint: url,
			timeoutMs: 30_000,
		});
		collector.recordSpan({ decision: "DENY", layer: "POLICY", durationMs: 1 });
		const pending = collector.flush();
		const started = Date.now();
		await collector.close();
		await pending;
		expect(Date.now() - started).toBeLessThan(3000);
		expect(collector.stats().failedSpans).toBe(1);
	});

	it("does no network I/O and buffers nothing when the endpoint is empty", async () => {
		const { received } = await startHttp();
		for (const endpoint of [undefined, "", "   "]) {
			const collector = createTelemetryCollector(
				endpoint === undefined ? {} : { otlpEndpoint: endpoint },
			);
			collector.recordSpan({
				decision: "ALLOW",
				layer: "POLICY",
				durationMs: 1,
			});
			await collector.flush();
			expect(collector.stats()).toEqual({
				bufferedSpans: 0,
				droppedSpans: 0,
				exportedSpans: 0,
				failedSpans: 0,
			});
			await collector.close();
		}
		expect(received).toHaveLength(0);
	});

	it("keeps a bounded buffer and counts dropped spans", async () => {
		const { url } = await startHttp();
		const collector = createTelemetryCollector({
			otlpEndpoint: url,
			maxSpans: 3,
			autoFlushAt: 1000,
		});
		for (let index = 0; index < 5; index += 1) {
			collector.recordSpan({
				decision: "ALLOW",
				layer: "POLICY",
				durationMs: index,
			});
		}
		expect(collector.stats().bufferedSpans).toBe(3);
		expect(collector.stats().droppedSpans).toBe(2);
		await collector.close();
	});

	it("refuses non-loopback plain http and URL credentials", () => {
		expect(() =>
			createTelemetryCollector({ otlpEndpoint: "http://example.com/v1" }),
		).toThrow();
		expect(() =>
			createTelemetryCollector({ otlpEndpoint: "https://u:p@example.com/" }),
		).toThrow();
		expect(() =>
			createTelemetryCollector({ otlpEndpoint: "ftp://127.0.0.1/" }),
		).toThrow();
	});

	it("exports over pinned loopback https", async () => {
		const { port, received } = await startHttps();
		const collector = createTelemetryCollector({
			otlpEndpoint: `https://localhost:${port}/v1/traces`,
			tls: pinConfig(port, [leaf.spkiSha256]),
		});
		collector.recordSpan({
			decision: "ALLOW",
			layer: "POLICY",
			durationMs: 1,
			traceparent: GOOD_TRACEPARENT,
		});
		await collector.flush();
		await collector.close();
		expect(received).toHaveLength(1);
		expect(collector.stats().exportedSpans).toBe(1);
	});
});

/* ------------------------------------------------------------------ */
/* SIEM sink                                                            */
/* ------------------------------------------------------------------ */

describe("15-03 SIEM sink", () => {
	it("resolves the mode from the environment and rejects unknown values", () => {
		expect(SIEM_SINK_MODES).toEqual(["DISABLED", "JSONL", "SYSLOG", "WEBHOOK"]);
		expect(resolveSiemSinkMode({})).toBe("DISABLED");
		expect(resolveSiemSinkMode({ AEGIS_SIEM_MODE: " jsonl " })).toBe("JSONL");
		expect(() => resolveSiemSinkMode({ AEGIS_SIEM_MODE: "KAFKA" })).toThrow();
	});

	it("redacts secrets and drops unknown fields", () => {
		const redacted = redactForSiem(secretEvent());
		const text = JSON.stringify(redacted);
		for (const secret of [
			GITHUB_TOKEN,
			OPENAI_KEY,
			BEARER,
			"raw-argument-marker",
		]) {
			expect(text).not.toContain(secret);
		}
		expect(Object.hasOwn(redacted, "arguments")).toBe(false);
		expect(Object.hasOwn(redacted, "Authorization")).toBe(false);
		expect(redacted.reason).toBe("REDACTED_SENSITIVE");
		expect(redacted.name).toBe("REDACTED_SENSITIVE");
		expect(redacted.decision).toBe("DENY");
	});

	it("DISABLED performs no I/O", async () => {
		const dir = join(tempDir(), "never");
		const sink = createSiemSink({
			mode: "DISABLED",
			jsonl: { path: join(dir, "x.jsonl") },
		});
		sink.emit(makeEvent(1));
		await sink.flush();
		await sink.close();
		expect(sink.stats()).toEqual({
			queuedCount: 0,
			deliveredCount: 0,
			failedCount: 0,
			droppedCount: 0,
			deliveryErrors: 0,
		});
		expect(existsSync(dir)).toBe(false);
	});

	it("JSONL appends redacted NDJSON lines", async () => {
		const path = join(tempDir(), "nested", "events.jsonl");
		const sink = createSiemSink({ mode: "JSONL", jsonl: { path } });
		sink.emit(secretEvent());
		sink.emit(makeEvent(2));
		await sink.flush();
		await sink.close();
		const lines = readFileSync(path, "utf8").trimEnd().split("\n");
		expect(lines).toHaveLength(2);
		const first = JSON.parse(lines[0] ?? "") as Record<string, unknown>;
		expect(first.reason).toBe("REDACTED_SENSITIVE");
		for (const secret of [
			GITHUB_TOKEN,
			OPENAI_KEY,
			BEARER,
			"raw-argument-marker",
			"arguments",
		]) {
			expect(readFileSync(path, "utf8")).not.toContain(secret);
		}
		expect(sink.stats().deliveredCount).toBe(2);
	});

	it("SYSLOG formats RFC 5424 lines with a redacted payload", async () => {
		const lines: string[] = [];
		const sink = createSiemSink({
			mode: "SYSLOG",
			syslog: {
				writer: (line) => void lines.push(line),
				hostname: "aegis-host",
			},
		});
		sink.emit(secretEvent());
		await sink.flush();
		await sink.close();
		expect(lines).toHaveLength(1);
		const line = lines[0] ?? "";
		expect(line).toMatch(
			/^<108>1 2026-11-26T10:00:00\.000Z aegis-host aegis-mcp - POLICY_DENY - \{.*\}$/u,
		);
		expect(line).not.toMatch(/\n/u);
		for (const secret of [
			GITHUB_TOKEN,
			OPENAI_KEY,
			BEARER,
			"raw-argument-marker",
		]) {
			expect(line).not.toContain(secret);
		}
		expect(formatRfc5424Syslog(makeEvent(5, { decision: "ALLOW" }))).toMatch(
			/^<110>1 \S+ - aegis-mcp - POLICY_ALLOW - \{/u,
		);
	});

	it("SYSLOG delivers over UDP", async () => {
		const receiver = createSocket("udp4");
		const message = new Promise<string>((resolve) => {
			receiver.once("message", (data) => resolve(data.toString("utf8")));
		});
		await new Promise<void>((resolve) =>
			receiver.bind(0, "127.0.0.1", resolve),
		);
		const port = receiver.address().port;
		const sink = createSiemSink({
			mode: "SYSLOG",
			syslog: { udp: { host: "127.0.0.1", port } },
		});
		sink.emit(makeEvent(1));
		await sink.flush();
		const text = await message;
		await sink.close();
		await new Promise<void>((resolve) => receiver.close(() => resolve()));
		expect(text).toMatch(/^<108>1 .* aegis-mcp - POLICY_DENY - \{/u);
		expect(sink.stats().deliveredCount).toBe(1);
	});

	it("WEBHOOK posts redacted JSON over pinned loopback https", async () => {
		const { port, received } = await startHttps();
		const sink = createSiemSink({
			mode: "WEBHOOK",
			webhook: {
				url: `https://localhost:${port}/siem`,
				tls: pinConfig(port, [leaf.spkiSha256]),
			},
		});
		sink.emit(secretEvent());
		await sink.flush();
		await sink.close();
		expect(received).toHaveLength(1);
		expect(received[0]?.path).toBe("/siem");
		const body = received[0]?.body ?? "";
		for (const secret of [
			GITHUB_TOKEN,
			OPENAI_KEY,
			BEARER,
			"raw-argument-marker",
		]) {
			expect(body).not.toContain(secret);
		}
		expect((JSON.parse(body) as { events: unknown[] }).events).toHaveLength(1);
		expect(sink.stats().deliveredCount).toBe(1);
	});

	it("WEBHOOK fails closed on a bad SPKI pin without throwing", async () => {
		const { port, received } = await startHttps();
		const sink = createSiemSink({
			mode: "WEBHOOK",
			webhook: {
				url: `https://localhost:${port}/siem`,
				tls: pinConfig(port, ["0".repeat(64)]),
			},
		});
		expect(() => sink.emit(makeEvent(1))).not.toThrow();
		await sink.flush();
		await sink.close();
		expect(received).toHaveLength(0);
		expect(sink.stats().deliveredCount).toBe(0);
		expect(sink.stats().failedCount).toBe(1);
	});

	it("WEBHOOK aborts a hung collector at the timeout", async () => {
		const { url, received } = await startHttp(true);
		const sink = createSiemSink({
			mode: "WEBHOOK",
			webhook: { url, timeoutMs: 150 },
		});
		sink.emit(makeEvent(1));
		const started = Date.now();
		await sink.flush();
		expect(Date.now() - started).toBeLessThan(3000);
		expect(received).toHaveLength(1);
		expect(sink.stats().failedCount).toBe(1);
		await sink.close();
	});

	it("close aborts an in-flight webhook request", async () => {
		const { url } = await startHttp(true);
		const sink = createSiemSink({
			mode: "WEBHOOK",
			webhook: { url, timeoutMs: 30_000 },
		});
		sink.emit(makeEvent(1));
		const pending = sink.flush();
		await new Promise<void>((resolve) => setTimeout(resolve, 50));
		const started = Date.now();
		await sink.close();
		await pending;
		expect(Date.now() - started).toBeLessThan(3000);
	});

	it("bounds the queue, drops the oldest and never blocks emit", async () => {
		let release: () => void = () => undefined;
		const gate = new Promise<void>((resolve) => {
			release = resolve;
		});
		const lines: string[] = [];
		const sink = createSiemSink({
			mode: "SYSLOG",
			maxQueueSize: 512,
			syslog: {
				writer: async (line) => {
					await gate;
					lines.push(line);
				},
			},
		});
		const started = performance.now();
		for (let index = 1; index <= 1500; index += 1) {
			sink.emit(makeEvent(index));
		}
		const elapsed = performance.now() - started;
		expect(elapsed).toBeLessThan(1000);
		expect(sink.stats().queuedCount).toBe(512);
		expect(sink.stats().droppedCount).toBe(988);

		release();
		await sink.flush();
		await sink.close();
		expect(lines).toHaveLength(512);
		const firstJson = (lines[0] ?? "").slice(
			(lines[0] ?? "").indexOf(" - {") + 3,
		);
		expect((JSON.parse(firstJson) as { seq: number }).seq).toBe(989);
		expect(sink.stats().deliveredCount).toBe(512);
		expect(sink.stats().queuedCount).toBe(0);
	});

	it("rejects incomplete mode configuration", () => {
		expect(() => createSiemSink({ mode: "JSONL" })).toThrow();
		expect(() => createSiemSink({ mode: "SYSLOG" })).toThrow();
		expect(() => createSiemSink({ mode: "WEBHOOK" })).toThrow();
		expect(() =>
			createSiemSink({
				mode: "WEBHOOK",
				webhook: { url: "http://example.com/x" },
			}),
		).toThrow();
	});
});
