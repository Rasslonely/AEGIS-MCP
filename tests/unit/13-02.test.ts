import {
	createHash,
	generateKeyPairSync,
	type KeyObject,
	randomBytes,
	sign,
	X509Certificate,
} from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import type { ServerResponse } from "node:http";
import {
	createServer as createHttpsServer,
	type Server as HttpsServer,
} from "node:https";
import {
	createServer as createNetServer,
	type Server as NetServer,
} from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { Clock, TlsPinConfig } from "../../packages/core/src/contracts.js";
import { buildModernPost } from "../../packages/core/src/modern.js";
import {
	MAX_RESPONSE_BYTES,
	UpstreamNotSentError,
} from "../../packages/host/src/gateway.js";
import {
	buildTlsConnectionOptions,
	buildTlsSecureContext,
	computeSpkiSha256,
	TlsPinError,
	type TlsPinErrorCode,
	verifyCertificateSpkiPin,
} from "../../packages/host/src/tls-pin.js";
import {
	createUpstreamHttpClient,
	type UpstreamHttpClientOptions,
	UpstreamHttpError,
	type UpstreamHttpErrorCode,
} from "../../packages/host/src/upstream-http.js";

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

type Role = "ca" | "server" | "client";

interface Issued {
	readonly certificate: X509Certificate;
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

function issue(commonName: string, role: Role, issuer?: Issued): Issued {
	const { publicKey, privateKey } = generateKeyPairSync("ec", {
		namedCurve: "P-256",
	});
	const spki = publicKey.export({ type: "spki", format: "der" });
	const subject = nameDer(commonName);
	const extensions: Buffer[] = [];
	if (role === "ca") {
		extensions.push(
			extension("2.5.29.19", true, seq(tlv(0x01, Buffer.from([0xff])))),
			extension("2.5.29.15", true, tlv(0x03, Buffer.from([0x01, 0x06]))),
		);
	} else {
		extensions.push(
			extension("2.5.29.19", true, seq()),
			extension("2.5.29.15", true, tlv(0x03, Buffer.from([0x07, 0x80]))),
			extension(
				"2.5.29.37",
				false,
				seq(
					derOid(role === "server" ? "1.3.6.1.5.5.7.3.1" : "1.3.6.1.5.5.7.3.2"),
				),
			),
		);
		if (role === "server") {
			extensions.push(
				extension(
					"2.5.29.17",
					false,
					seq(
						tlv(0x82, Buffer.from("localhost", "ascii")),
						tlv(0x87, Buffer.from([127, 0, 0, 1])),
					),
				),
			);
		}
	}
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
	return {
		certificate: new X509Certificate(der),
		certPem: pem("CERTIFICATE", der),
		keyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
		privateKey,
		subject,
		spkiSha256: createHash("sha256").update(spki).digest("hex"),
	};
}

/* ------------------------------------------------------------------ */
/* Loopback servers                                                     */
/* ------------------------------------------------------------------ */

interface Seen {
	readonly path: string;
	readonly headers: Readonly<Record<string, string | string[] | undefined>>;
	readonly body: string;
}

const JSON_REPLY = '{"jsonrpc":"2.0","id":1,"result":{"ok":true}}';
const REQUEST_BODY =
	'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_page"}}';

function listen(server: HttpsServer | NetServer, port = 0): Promise<number> {
	return new Promise((resolve, reject) => {
		server.once("error", reject);
		server.listen(port, "127.0.0.1", () => {
			const address = server.address();
			resolve(
				typeof address === "object" && address !== null ? address.port : 0,
			);
		});
	});
}

function closeServer(server: HttpsServer | NetServer): Promise<void> {
	return new Promise((resolve) => {
		if ("closeAllConnections" in server) {
			server.closeAllConnections();
		}
		server.close(() => resolve());
	});
}

function pump(
	response: ServerResponse,
	makeChunk: () => string,
	limit: number,
): void {
	let sent = 0;
	const step = (): void => {
		while (!response.destroyed && sent <= limit) {
			const chunk = makeChunk();
			sent += chunk.length;
			if (!response.write(chunk)) {
				response.once("drain", step);
				return;
			}
		}
		if (!response.destroyed) {
			response.end();
		}
	};
	response.on("error", () => {
		response.destroy();
	});
	step();
}

let seen: Seen[] = [];

function route(path: string, response: ServerResponse): void {
	const json = { "content-type": "application/json" };
	switch (path) {
		case "/mcp":
			response.writeHead(200, json);
			response.end(JSON_REPLY);
			return;
		case "/sse":
			response.writeHead(200, { "content-type": "text/event-stream" });
			response.write(
				'event: message\ndata: {"jsonrpc":"2.0","method":"notifications/progress","params":{}}\n\n',
			);
			response.end(`event: message\ndata: ${JSON_REPLY}\n\n`);
			return;
		case "/r301":
		case "/r302":
		case "/r303":
		case "/r307":
		case "/r308":
			response.writeHead(Number(path.slice(2)), {
				location: "https://169.254.169.254/latest/meta-data",
			});
			response.end();
			return;
		case "/cookie":
			response.writeHead(200, {
				...json,
				"set-cookie": "sid=abc; Path=/; HttpOnly",
			});
			response.end(JSON_REPLY);
			return;
		case "/big-json":
			response.writeHead(200, json);
			pump(response, () => "x".repeat(65_536), MAX_RESPONSE_BYTES + 1024);
			return;
		case "/big-sse":
			response.writeHead(200, { "content-type": "text/event-stream" });
			pump(
				response,
				() => `data: ${"y".repeat(4000)}\n\n`,
				MAX_RESPONSE_BYTES + 8192,
			);
			return;
		case "/declared-big":
			response.writeHead(200, {
				...json,
				"content-length": String(MAX_RESPONSE_BYTES + 1),
			});
			response.write("{");
			return;
		case "/hang":
			return;
		default:
			response.writeHead(404, json);
			response.end("{}");
	}
}

function startServer(
	material: { cert: string; key: string },
	extra: { requestCert?: boolean; ca?: string } = {},
): HttpsServer {
	const server = createHttpsServer(
		{
			cert: material.cert,
			key: material.key,
			...(extra.requestCert === true
				? { requestCert: true, rejectUnauthorized: true, ca: extra.ca ?? "" }
				: {}),
		},
		(request, response) => {
			const chunks: Buffer[] = [];
			request.on("data", (chunk: Buffer) => chunks.push(chunk));
			request.on("end", () => {
				seen.push({
					path: request.url ?? "",
					headers: request.headers,
					body: Buffer.concat(chunks).toString("utf8"),
				});
				route(request.url ?? "", response);
			});
		},
	);
	server.on("tlsClientError", () => {
		seen.push({ path: "<tls-client-error>", headers: {}, body: "" });
	});
	return server;
}

/* ------------------------------------------------------------------ */
/* Fixture                                                              */
/* ------------------------------------------------------------------ */

const realClock: Clock = {
	nowUtc: () => new Date().toISOString(),
	monotonicMs: () => performance.now(),
};

function manualClock(): Clock & { advance(ms: number): void } {
	let now = 1_000;
	return {
		nowUtc: () => "2026-01-01T00:00:00.000Z",
		monotonicMs: () => now,
		advance(ms: number) {
			now += ms;
		},
	};
}

let dir = "";
let caPath = "";
let otherCaPath = "";
let clientCertPath = "";
let clientKeyPath = "";
let serverSpki = "";
let wrongSpki = "";
let mainPort = 0;
let wrongPort = 0;
let mtlsPort = 0;
let serverMaterial = { cert: "", key: "" };
const servers: Array<HttpsServer | NetServer> = [];

function pinConfig(
	port: number,
	overrides: Partial<TlsPinConfig> = {},
	path = "/mcp",
): TlsPinConfig {
	return {
		schemaVersion: 1,
		origin: `https://127.0.0.1:${port}${path}`,
		caBundlePemPath: caPath,
		pinnedSpkiSha256: [serverSpki],
		clientCertPath: null,
		clientKeyPath: null,
		...overrides,
	};
}

function makeClient(
	port: number,
	overrides: Partial<UpstreamHttpClientOptions> = {},
	pin: Partial<TlsPinConfig> = {},
	path = "/mcp",
) {
	return createUpstreamHttpClient({
		tlsPin: pinConfig(port, pin, path),
		revision: "2026-07-28",
		clock: realClock,
		timeoutMs: 5000,
		...overrides,
	});
}

function failureOf(promise: Promise<unknown>): Promise<unknown> {
	return promise.then(
		() => {
			throw new Error("expected the promise to reject");
		},
		(error: unknown) => error,
	);
}

function expectNotSent(
	error: unknown,
	code: UpstreamHttpErrorCode,
): UpstreamHttpError {
	expect(error).toBeInstanceOf(UpstreamNotSentError);
	const cause = (error as UpstreamNotSentError).cause;
	expect(cause).toBeInstanceOf(UpstreamHttpError);
	const typed = cause as UpstreamHttpError;
	expect(typed.code).toBe(code);
	expect(typed.outcomeUnknown).toBe(false);
	return typed;
}

function expectUnknown(error: unknown, code: UpstreamHttpErrorCode): void {
	expect(error).not.toBeInstanceOf(UpstreamNotSentError);
	expect(error).toBeInstanceOf(UpstreamHttpError);
	expect((error as UpstreamHttpError).code).toBe(code);
	expect((error as UpstreamHttpError).outcomeUnknown).toBe(true);
}

function lastSeen(): Seen {
	const entry = seen.at(-1);
	if (entry === undefined) {
		throw new Error("server saw no request");
	}
	return entry;
}

function call(
	client: ReturnType<typeof makeClient>,
	extra: Partial<Parameters<ReturnType<typeof makeClient>["request"]>[0]> = {},
) {
	return client.request({
		method: "tools/call",
		name: "read_page",
		body: REQUEST_BODY,
		...extra,
	});
}

beforeAll(async () => {
	dir = mkdtempSync(join(tmpdir(), "aegis-13-02-"));
	const ca = issue("AEGIS Test CA", "ca");
	const otherCa = issue("Unrelated CA", "ca");
	const server = issue("localhost", "server", ca);
	const wrong = issue("localhost", "server", ca);
	const client = issue("aegis-client", "client", ca);
	caPath = join(dir, "ca.pem");
	otherCaPath = join(dir, "other-ca.pem");
	clientCertPath = join(dir, "client.pem");
	clientKeyPath = join(dir, "client-key.pem");
	writeFileSync(caPath, ca.certPem);
	writeFileSync(otherCaPath, otherCa.certPem);
	writeFileSync(clientCertPath, client.certPem);
	writeFileSync(clientKeyPath, client.keyPem);
	serverSpki = server.spkiSha256;
	serverMaterial = { cert: server.certPem, key: server.keyPem };
	wrongSpki = wrong.spkiSha256;

	const main = startServer({ cert: server.certPem, key: server.keyPem });
	const other = startServer({ cert: wrong.certPem, key: wrong.keyPem });
	const mtls = startServer(
		{ cert: server.certPem, key: server.keyPem },
		{ requestCert: true, ca: ca.certPem },
	);
	servers.push(main, other, mtls);
	mainPort = await listen(main);
	wrongPort = await listen(other);
	mtlsPort = await listen(mtls);
});

afterAll(async () => {
	await Promise.all(servers.map((server) => closeServer(server)));
	rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
	seen = [];
});

/* ------------------------------------------------------------------ */
/* tls-pin.ts                                                           */
/* ------------------------------------------------------------------ */

describe("13-02 tls-pin", () => {
	it("computes the lowercase SHA-256 of the SPKI from DER, PEM and X509 input", () => {
		const pemText = readFileSync(caPath, "utf8");
		const x509 = new X509Certificate(pemText);
		const expected = createHash("sha256")
			.update(x509.publicKey.export({ type: "spki", format: "der" }))
			.digest("hex");
		expect(computeSpkiSha256(x509)).toBe(expected);
		expect(computeSpkiSha256(pemText)).toBe(expected);
		expect(computeSpkiSha256(x509.raw)).toBe(expected);
		expect(expected).toMatch(/^[0-9a-f]{64}$/);
	});

	it("verifies a certificate against any pin and rejects the rest", () => {
		const x509 = new X509Certificate(readFileSync(caPath, "utf8"));
		const actual = computeSpkiSha256(x509);
		expect(verifyCertificateSpkiPin(x509.raw, ["0".repeat(64), actual])).toBe(
			true,
		);
		expect(verifyCertificateSpkiPin(x509.raw, ["0".repeat(64)])).toBe(false);
		expect(verifyCertificateSpkiPin(x509.raw, [])).toBe(false);
		expect(() => verifyCertificateSpkiPin(new Uint8Array(), [actual])).toThrow(
			TlsPinError,
		);
		expect(() => computeSpkiSha256(new Uint8Array([1, 2, 3]))).toThrow(
			TlsPinError,
		);
	});

	const codeOf = (action: () => unknown): TlsPinErrorCode => {
		try {
			action();
		} catch (error) {
			if (error instanceof TlsPinError) {
				return error.code;
			}
			throw error;
		}
		throw new Error("expected a TlsPinError");
	};

	it("refuses http origins, bad pins and half-configured mTLS", () => {
		const base = pinConfig(1);
		expect(
			codeOf(() =>
				buildTlsSecureContext({ ...base, origin: "http://127.0.0.1:1/mcp" }),
			),
		).toBe("UNSUPPORTED_SCHEME");
		expect(
			codeOf(() => buildTlsSecureContext({ ...base, pinnedSpkiSha256: [] })),
		).toBe("INVALID_CONFIG");
		expect(
			codeOf(() =>
				buildTlsSecureContext({ ...base, pinnedSpkiSha256: ["ABC"] }),
			),
		).toBe("INVALID_CONFIG");
		expect(
			codeOf(() => buildTlsSecureContext({ ...base, clientCertPath })),
		).toBe("MTLS_PARTIAL_CONFIG");
		expect(
			codeOf(() => buildTlsConnectionOptions({ ...base, clientKeyPath })),
		).toBe("MTLS_PARTIAL_CONFIG");
		expect(
			codeOf(() =>
				buildTlsSecureContext({
					...base,
					caBundlePemPath: join(dir, "missing.pem"),
				}),
			),
		).toBe("CA_READ_FAILED");
		expect(
			codeOf(() =>
				buildTlsSecureContext({
					...base,
					clientCertPath: join(dir, "missing.pem"),
					clientKeyPath,
				}),
			),
		).toBe("MTLS_READ_FAILED");
	});

	it("builds options that always verify and never go below TLS 1.2", () => {
		const options = buildTlsConnectionOptions(
			pinConfig(1, { clientCertPath, clientKeyPath }),
			"localhost",
		);
		expect(options.rejectUnauthorized).toBe(true);
		expect(options.minVersion).toBe("TLSv1.2");
		expect(options.servername).toBe("localhost");
		expect(typeof options.checkServerIdentity).toBe("function");
		expect(options.secureContext).toBeDefined();
	});

	it("keeps verification on when NODE_TLS_REJECT_UNAUTHORIZED=0 is ambient", async () => {
		const previous = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
		process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
		try {
			const client = makeClient(mainPort, {}, { caBundlePemPath: null });
			expectNotSent(await failureOf(call(client)), "TLS_PIN_FAILED");
			expect(seen).toHaveLength(0);
		} finally {
			if (previous === undefined) {
				delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
			} else {
				process.env.NODE_TLS_REJECT_UNAUTHORIZED = previous;
			}
		}
	});

	it("never disables verification or reads proxy environment in the sources", () => {
		const tls = readFileSync("packages/host/src/tls-pin.ts", "utf8");
		const http = readFileSync("packages/host/src/upstream-http.ts", "utf8");
		expect(tls).not.toMatch(/rejectUnauthorized:\s*false/);
		expect(tls).not.toMatch(/process\.env/);
		expect(http).not.toMatch(/rejectUnauthorized:\s*false/);
		expect(http).not.toMatch(/process\.env/);
		expect(http).not.toMatch(/\bfetch\(|from "undici"|ProxyAgent/);
	});
});

/* ------------------------------------------------------------------ */
/* upstream-http.ts                                                     */
/* ------------------------------------------------------------------ */

describe("13-02 upstream-http success paths", () => {
	it("completes a 2026-07-28 JSON exchange over the custom CA with the exact era headers", async () => {
		const client = makeClient(mainPort);
		const response = await call(client);
		expect(response.status).toBe(200);
		expect(response.kind).toBe("json");
		expect(response.body).toBe(JSON_REPLY);
		const entry = lastSeen();
		expect(entry.path).toBe("/mcp");
		expect(entry.body).toBe(REQUEST_BODY);
		expect(entry.headers.accept).toBe("application/json, text/event-stream");
		expect(entry.headers["content-type"]).toBe("application/json");
		expect(entry.headers["mcp-protocol-version"]).toBe("2026-07-28");
		expect(entry.headers["mcp-method"]).toBe("tools/call");
		expect(entry.headers["mcp-name"]).toBe("read_page");
		expect(entry.headers["mcp-session-id"]).toBeUndefined();
		expect(entry.headers.host).toBe(`127.0.0.1:${mainPort}`);
		expect(entry.headers.cookie).toBeUndefined();
	});

	it("omits Mcp-Name when the method carries none", async () => {
		const client = makeClient(mainPort);
		await client.request({
			method: "tools/list",
			body: '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
		});
		expect(lastSeen().headers["mcp-method"]).toBe("tools/list");
		expect(lastSeen().headers["mcp-name"]).toBeUndefined();
	});

	it("reads a 2026-07-28 SSE response event by event", async () => {
		const client = makeClient(mainPort, {}, {}, "/sse");
		const response = await call(client);
		expect(response.kind).toBe("sse");
		expect(response.events).toHaveLength(2);
		expect(response.body).toBe(JSON_REPLY);
		expect(response.truncated).toBe(false);
	});

	it("emits the 2025-11-25 headers with the session id and no 2026 fields", async () => {
		const client = makeClient(mainPort, { revision: "2025-11-25" });
		const response = await client.request({
			method: "tools/call",
			body: REQUEST_BODY,
			sessionId: "session-abc123",
		});
		expect(response.status).toBe(200);
		const headers = lastSeen().headers;
		expect(headers.accept).toBe("application/json, text/event-stream");
		expect(headers["content-type"]).toBe("application/json");
		expect(headers["mcp-protocol-version"]).toBe("2025-11-25");
		expect(headers["mcp-session-id"]).toBe("session-abc123");
		expect(headers["mcp-method"]).toBeUndefined();
		expect(headers["mcp-name"]).toBeUndefined();
	});

	it("sends a built modern post through the ModernTransport entry point", async () => {
		const post = buildModernPost({
			request: {
				jsonrpc: "2.0",
				id: 7,
				method: "tools/call",
				params: { name: "read_page", arguments: {} },
			},
		});
		const response = await makeClient(mainPort).send(post);
		expect(response.status).toBe(200);
		expect(response.body).toBe(JSON_REPLY);
		expect(lastSeen().body).toBe(post.body);
		expect(lastSeen().headers["mcp-name"]).toBe("read_page");
		expect(lastSeen().headers["mcp-method"]).toBe("tools/call");
	});

	it("rejects invalid options and requests before connecting", async () => {
		const bad = (options: Partial<UpstreamHttpClientOptions>) => () =>
			makeClient(mainPort, options);
		expect(bad({ timeoutMs: 0 })).toThrow(UpstreamHttpError);
		expect(bad({ failureThreshold: 0 })).toThrow(UpstreamHttpError);
		expect(bad({ upstreamAuthorization: "Bearer x\r\nX-Evil: 1" })).toThrow(
			UpstreamHttpError,
		);
		const client = makeClient(mainPort);
		expectNotSent(
			await failureOf(call(client, { method: "tools/call\r\nX-Evil: 1" })),
			"INVALID_REQUEST",
		);
		expectNotSent(
			await failureOf(call(client, { sessionId: "abc" })),
			"INVALID_REQUEST",
		);
		expectNotSent(
			await failureOf(call(client, { paramHeaders: { "X-Other": "1" } })),
			"INVALID_REQUEST",
		);
		expect(seen).toHaveLength(0);
	});
});

describe("13-02 TLS pin and mTLS", () => {
	it("rejects a CA-valid certificate whose SPKI is not pinned, before any byte is sent", async () => {
		expect(wrongSpki).not.toBe(serverSpki);
		const client = makeClient(wrongPort);
		const error = await failureOf(call(client));
		const cause = expectNotSent(error, "TLS_PIN_FAILED");
		expect(cause.cause).toBeInstanceOf(TlsPinError);
		expect((cause.cause as TlsPinError).code).toBe("SPKI_PIN_MISMATCH");
		expect(seen).toHaveLength(0);
	});

	it("accepts the same server once its SPKI is added to the pin set", async () => {
		const client = makeClient(
			wrongPort,
			{},
			{ pinnedSpkiSha256: [serverSpki, wrongSpki] },
		);
		expect((await call(client)).status).toBe(200);
	});

	it("rejects a pinned key when the chain does not validate against the configured CA", async () => {
		const client = makeClient(mainPort, {}, { caBundlePemPath: otherCaPath });
		expectNotSent(await failureOf(call(client)), "TLS_PIN_FAILED");
		expect(seen).toHaveLength(0);
	});

	it("completes mTLS when the client certificate and key are configured", async () => {
		const client = makeClient(mtlsPort, {}, { clientCertPath, clientKeyPath });
		expect((await call(client)).status).toBe(200);
		expect(lastSeen().path).toBe("/mcp");
	});

	it("fails the mTLS handshake without a client certificate and reaches no handler", async () => {
		const client = makeClient(mtlsPort);
		const error = await failureOf(call(client));
		expect(error).toBeInstanceOf(Error);
		expect(seen.filter((entry) => entry.path === "/mcp")).toHaveLength(0);
	});

	it("refuses half-configured mTLS when the client is created", () => {
		expect(() => makeClient(mtlsPort, {}, { clientCertPath })).toThrow(
			TlsPinError,
		);
		expect(() => makeClient(mtlsPort, {}, { clientKeyPath })).toThrow(
			TlsPinError,
		);
	});
});

describe("13-02 redirects, cookies and proxy environment", () => {
	it.each(["301", "302", "303", "307", "308"])(
		"rejects a %s redirect without following it",
		async (status) => {
			const client = makeClient(mainPort, {}, {}, `/r${status}`);
			expectUnknown(await failureOf(call(client)), "REDIRECT_REJECTED");
			expect(seen.map((entry) => entry.path)).toEqual([`/r${status}`]);
		},
	);

	it("rejects Set-Cookie, stores nothing and never sends a cookie back", async () => {
		const cookieClient = makeClient(mainPort, {}, {}, "/cookie");
		expectUnknown(await failureOf(call(cookieClient)), "COOKIE_REJECTED");
		const client = makeClient(mainPort);
		await call(client, {
			headers: { Cookie: "sid=downstream", "X-Trace": "t-1" },
		});
		const headers = lastSeen().headers;
		expect(headers.cookie).toBeUndefined();
		expect(headers["x-trace"]).toBe("t-1");
	});

	it("ignores ambient proxy variables and connects straight to the loopback server", async () => {
		let trapHits = 0;
		const trap = createNetServer((socket) => {
			trapHits += 1;
			socket.destroy();
		});
		servers.push(trap);
		const trapPort = await listen(trap);
		const names = [
			"HTTP_PROXY",
			"HTTPS_PROXY",
			"ALL_PROXY",
			"http_proxy",
			"https_proxy",
			"all_proxy",
			"NODE_USE_ENV_PROXY",
		] as const;
		const saved = names.map((name) => [name, process.env[name]] as const);
		for (const name of names) {
			process.env[name] =
				name === "NODE_USE_ENV_PROXY" ? "1" : `http://127.0.0.1:${trapPort}`;
		}
		try {
			const response = await call(makeClient(mainPort));
			expect(response.status).toBe(200);
			expect(trapHits).toBe(0);
		} finally {
			for (const [name, value] of saved) {
				if (value === undefined) {
					delete process.env[name];
				} else {
					process.env[name] = value;
				}
			}
		}
	});
});

describe("13-02 response size caps", () => {
	it("rejects a JSON body that grows past 1 MiB", async () => {
		const client = makeClient(mainPort, {}, {}, "/big-json");
		expectUnknown(await failureOf(call(client)), "RESPONSE_TOO_LARGE");
	});

	it("rejects an SSE stream that grows past 1 MiB", async () => {
		const client = makeClient(mainPort, {}, {}, "/big-sse");
		expectUnknown(await failureOf(call(client)), "RESPONSE_TOO_LARGE");
	});

	it("rejects a declared Content-Length above 1 MiB without reading the body", async () => {
		const client = makeClient(mainPort, {}, {}, "/declared-big");
		expectUnknown(await failureOf(call(client)), "RESPONSE_TOO_LARGE");
	});
});

describe("13-02 credential isolation", () => {
	const downstream = {
		Authorization: "Bearer client-secret",
		"Proxy-Authorization": "Basic Y2xpZW50OnNlY3JldA==",
		Cookie: "sid=client",
		"X-Request-Tag": "tag-1",
	};

	it("never forwards the downstream bearer token or proxy credentials", async () => {
		await call(makeClient(mainPort), { headers: downstream });
		const headers = lastSeen().headers;
		expect(headers.authorization).toBeUndefined();
		expect(headers["proxy-authorization"]).toBeUndefined();
		expect(headers.cookie).toBeUndefined();
		expect(headers["x-request-tag"]).toBe("tag-1");
		expect(JSON.stringify(headers)).not.toContain("client-secret");
	});

	it("sends only the configured upstream credential instead of the downstream one", async () => {
		const client = makeClient(mainPort, {
			upstreamAuthorization: "Bearer upstream-token",
		});
		await call(client, { headers: downstream });
		const headers = lastSeen().headers;
		expect(headers.authorization).toBe("Bearer upstream-token");
		expect(headers["proxy-authorization"]).toBeUndefined();
		expect(JSON.stringify(headers)).not.toContain("client-secret");
	});
});

describe("13-02 timeout, outcome and circuit breaker", () => {
	it("surfaces a timeout after send as an unknown outcome and never retries", async () => {
		const client = makeClient(mainPort, { timeoutMs: 200 }, {}, "/hang");
		const error = await failureOf(call(client));
		expectUnknown(error, "TIMEOUT");
		await new Promise((resolve) => setTimeout(resolve, 300));
		expect(seen.filter((entry) => entry.path === "/hang")).toHaveLength(1);
	});

	it("aborts through the caller signal and reports an unknown outcome once sent", async () => {
		const controller = new AbortController();
		const client = makeClient(mainPort, {}, {}, "/hang");
		const pending = failureOf(call(client, { signal: controller.signal }));
		await new Promise((resolve) => setTimeout(resolve, 150));
		controller.abort();
		expectUnknown(await pending, "TRANSPORT_ERROR");
		const aborted = new AbortController();
		aborted.abort();
		expectNotSent(
			await failureOf(call(client, { signal: aborted.signal })),
			"TRANSPORT_ERROR",
		);
	});

	it("opens after three transport failures, probes once after the cooldown and recovers", async () => {
		const placeholder = createNetServer();
		const port = await listen(placeholder);
		await closeServer(placeholder);
		const clock = manualClock();
		const client = makeClient(port, {
			clock,
			failureThreshold: 3,
			cooldownMs: 30_000,
			timeoutMs: 2000,
		});
		for (let attempt = 0; attempt < 3; attempt += 1) {
			expect(client.circuitState()).toBe("closed");
			expectNotSent(await failureOf(call(client)), "TRANSPORT_ERROR");
		}
		expect(client.circuitState()).toBe("open");
		expectNotSent(await failureOf(call(client)), "CIRCUIT_OPEN");
		expectNotSent(
			await failureOf(call(client, { isReadOnlyProbe: true })),
			"CIRCUIT_OPEN",
		);

		clock.advance(29_999);
		expectNotSent(
			await failureOf(call(client, { isReadOnlyProbe: true })),
			"CIRCUIT_OPEN",
		);

		clock.advance(1);
		expect(client.circuitState()).toBe("half-open");
		expectNotSent(await failureOf(call(client)), "CIRCUIT_OPEN");

		expectNotSent(
			await failureOf(call(client, { isReadOnlyProbe: true })),
			"TRANSPORT_ERROR",
		);
		expect(client.circuitState()).toBe("open");
		expectNotSent(
			await failureOf(call(client, { isReadOnlyProbe: true })),
			"CIRCUIT_OPEN",
		);

		const live = startServer(serverMaterial);
		servers.push(live);
		await listen(live, port);
		clock.advance(30_000);
		const probe = await call(client, { isReadOnlyProbe: true });
		expect(probe.status).toBe(200);
		expect(client.circuitState()).toBe("closed");
		expect((await call(client)).status).toBe(200);
	});

	it("counts timeouts after send toward the breaker but keeps their outcome unknown", async () => {
		const clock = manualClock();
		const client = makeClient(
			mainPort,
			{ clock, failureThreshold: 3, cooldownMs: 30_000, timeoutMs: 100 },
			{},
			"/hang",
		);
		for (let attempt = 0; attempt < 3; attempt += 1) {
			expectUnknown(await failureOf(call(client)), "TIMEOUT");
		}
		expectNotSent(await failureOf(call(client)), "CIRCUIT_OPEN");
		expect(seen.filter((entry) => entry.path === "/hang")).toHaveLength(3);
	});
});
