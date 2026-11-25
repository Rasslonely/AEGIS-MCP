import {
	createHash,
	generateKeyPairSync,
	type KeyObject,
	randomBytes,
	sign,
	X509Certificate,
} from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { get as httpGet } from "node:http";
import {
	createServer as createHttpsServer,
	type Server as HttpsServer,
	get as httpsGet,
} from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import {
	afterAll,
	afterEach,
	beforeAll,
	beforeEach,
	describe,
	expect,
	it,
} from "vitest";
import type {
	Clock,
	OAuthClientProfile,
	TlsPinConfig,
} from "../../packages/core/src/contracts.js";
import {
	base64urlDecode,
	base64urlEncode,
} from "../../packages/core/src/crypto.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	createOAuthClient,
	createPkcePair,
	OAuthClientError,
	type OAuthClientErrorCode,
} from "../../packages/host/src/oauth-client.js";
import {
	createOAuthTokenVault,
	deriveTokenKey,
	type OAuthTokenSet,
	type OAuthTokenVault,
	type TokenScopeBinding,
	TokenVaultError,
	type TokenVaultErrorCode,
} from "../../packages/host/src/token-vault.js";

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
	expect(new X509Certificate(der).subject).toContain(commonName);
	return {
		certPem: pem("CERTIFICATE", der),
		keyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
		privateKey,
		subject,
		spkiSha256: createHash("sha256").update(spki).digest("hex"),
	};
}

/* ------------------------------------------------------------------ */
/* Mock OAuth 2.1 authorization server (real loopback https)            */
/* ------------------------------------------------------------------ */

const ACCESS_TOKEN = "ACCESS_TOKEN_SECRET_ALPHA";
const REFRESH_TOKEN = "REFRESH_TOKEN_SECRET_BRAVO";
const SCOPE = "mcp.read mcp.write";
const AUDIENCE = "https://mcp.example.test/";
const DELAY_MS = 120;

type TokenMode = "ok" | "redirect" | "deny" | "refresh-deny";

interface MockState {
	authorizeSeen: URLSearchParams[];
	tokenSeen: URLSearchParams[];
	codes: Map<string, { challenge: string; redirectUri: string }>;
	refreshCount: number;
	tokenMode: TokenMode;
}

function freshState(): MockState {
	return {
		authorizeSeen: [],
		tokenSeen: [],
		codes: new Map(),
		refreshCount: 0,
		tokenMode: "ok",
	};
}

let mock = freshState();
let issuer = "";
let server: HttpsServer;
let caPem = "";
let serverSpki = "";
let port = 0;

function s256(verifier: string): string {
	return createHash("sha256").update(verifier, "utf8").digest("base64url");
}

function startMockServer(material: { cert: string; key: string }): HttpsServer {
	return createHttpsServer(material, (request, response) => {
		const chunks: Buffer[] = [];
		request.on("data", (chunk: Buffer) => chunks.push(chunk));
		request.on("end", () => {
			const url = new URL(request.url ?? "/", "https://127.0.0.1");
			const json = { "content-type": "application/json" };
			if (url.pathname === "/authorize") {
				mock.authorizeSeen.push(url.searchParams);
				const redirectUri = url.searchParams.get("redirect_uri") ?? "";
				const state = url.searchParams.get("state") ?? "";
				const challenge = url.searchParams.get("code_challenge") ?? "";
				const code = base64urlEncode(randomBytes(24));
				mock.codes.set(code, { challenge, redirectUri });
				response.writeHead(302, {
					location: `${redirectUri}?code=${code}&state=${encodeURIComponent(state)}&iss=${encodeURIComponent(issuer)}`,
				});
				response.end();
				return;
			}
			if (url.pathname !== "/token" || request.method !== "POST") {
				response.writeHead(404, json);
				response.end("{}");
				return;
			}
			const form = new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
			mock.tokenSeen.push(form);
			if (mock.tokenMode === "redirect") {
				response.writeHead(307, { location: "https://169.254.169.254/token" });
				response.end();
				return;
			}
			if (form.get("grant_type") === "authorization_code") {
				const entry = mock.codes.get(form.get("code") ?? "");
				mock.codes.delete(form.get("code") ?? "");
				const verifier = form.get("code_verifier") ?? "";
				if (
					mock.tokenMode === "deny" ||
					entry === undefined ||
					entry.redirectUri !== form.get("redirect_uri") ||
					entry.challenge !== s256(verifier)
				) {
					response.writeHead(400, json);
					response.end('{"error":"invalid_grant"}');
					return;
				}
				response.writeHead(200, json);
				response.end(
					JSON.stringify({
						access_token: ACCESS_TOKEN,
						token_type: "Bearer",
						expires_in: 3600,
						refresh_token: REFRESH_TOKEN,
						scope: SCOPE,
					}),
				);
				return;
			}
			if (form.get("grant_type") === "refresh_token") {
				mock.refreshCount += 1;
				const count = mock.refreshCount;
				setTimeout(() => {
					if (mock.tokenMode === "refresh-deny") {
						response.writeHead(400, json);
						response.end('{"error":"invalid_grant"}');
						return;
					}
					response.writeHead(200, json);
					response.end(
						JSON.stringify({
							access_token: `REFRESHED_ACCESS_${count}`,
							token_type: "Bearer",
							expires_in: 3600,
							refresh_token: `ROTATED_REFRESH_${count}`,
						}),
					);
				}, DELAY_MS);
				return;
			}
			response.writeHead(400, json);
			response.end('{"error":"unsupported_grant_type"}');
		});
	});
}

interface Fetched {
	status: number;
	location: string | null;
	body: string;
}

function collect(
	response: import("node:http").IncomingMessage,
	resolve: (value: Fetched) => void,
): void {
	const chunks: Buffer[] = [];
	response.on("data", (chunk: Buffer) => chunks.push(chunk));
	response.on("end", () =>
		resolve({
			status: response.statusCode ?? 0,
			location: response.headers.location ?? null,
			body: Buffer.concat(chunks).toString("utf8"),
		}),
	);
}

function secureGet(url: string): Promise<Fetched> {
	return new Promise((resolve, reject) => {
		httpsGet(url, { ca: caPem, agent: false }, (response) =>
			collect(response, resolve),
		).on("error", reject);
	});
}

function plainGet(url: string): Promise<Fetched> {
	return new Promise((resolve, reject) => {
		httpGet(url, { agent: false }, (response) => collect(response, resolve)).on(
			"error",
			reject,
		);
	});
}

/** Plays the user's browser: follows the authorization redirect to the loopback callback. */
async function browser(url: string): Promise<void> {
	const authorization = await secureGet(url);
	expect(authorization.status).toBe(302);
	const callback = await plainGet(authorization.location ?? "");
	expect(callback.status).toBe(200);
}

interface CraftedContext {
	state: string;
	issuerParam: string;
}

let lastCallbackStatus = 0;
let lastRedirectUri = "";

/** Sends a hand-built query string to the loopback callback. */
function crafted(build: (context: CraftedContext) => string) {
	return async (url: string): Promise<void> => {
		const parsed = new URL(url);
		lastRedirectUri = parsed.searchParams.get("redirect_uri") ?? "";
		const query = build({
			state: encodeURIComponent(parsed.searchParams.get("state") ?? ""),
			issuerParam: encodeURIComponent(issuer),
		});
		const response = await plainGet(`${lastRedirectUri}?${query}`);
		lastCallbackStatus = response.status;
	};
}

/* ------------------------------------------------------------------ */
/* Fixture                                                              */
/* ------------------------------------------------------------------ */

const realClock: Clock = {
	nowUtc: () => new Date().toISOString(),
	monotonicMs: () => performance.now(),
};

let dir = "";
let caPath = "";
let db: DatabaseSync;
let sealingKey = new Uint8Array(0);
let vault: OAuthTokenVault;

function profile(
	overrides: Partial<OAuthClientProfile> = {},
): OAuthClientProfile {
	return {
		schemaVersion: 1,
		serverId: "docs",
		issuerUri: issuer,
		authorizationEndpoint: `${issuer}/authorize`,
		tokenEndpoint: `${issuer}/token`,
		clientId: "aegis-client",
		audience: AUDIENCE,
		scopes: ["mcp.read", "mcp.write"],
		redirectPort: 8976,
		...overrides,
	};
}

function pin(overrides: Partial<TlsPinConfig> = {}): TlsPinConfig {
	return {
		schemaVersion: 1,
		origin: `${issuer}/token`,
		caBundlePemPath: caPath,
		pinnedSpkiSha256: [serverSpki],
		clientCertPath: null,
		clientKeyPath: null,
		...overrides,
	};
}

function makeClient(tlsPin: TlsPinConfig = pin(), callbackTimeoutMs = 5000) {
	return createOAuthClient({
		vault,
		clock: realClock,
		tlsPin,
		httpTimeoutMs: 5000,
		callbackTimeoutMs,
	});
}

function bindingOf(p: OAuthClientProfile): TokenScopeBinding {
	return {
		tokenKey: deriveTokenKey(p.serverId, p.issuerUri, p.audience),
		serverId: p.serverId,
		issuerUri: p.issuerUri,
		audience: p.audience,
	};
}

function tokenSet(overrides: Partial<OAuthTokenSet> = {}): OAuthTokenSet {
	return {
		accessToken: "VAULT_ACCESS_SECRET",
		refreshToken: "VAULT_REFRESH_SECRET",
		tokenType: "Bearer",
		scope: SCOPE,
		expiresAtUtc: new Date(Date.now() + 3_600_000).toISOString(),
		...overrides,
	};
}

const EXPIRED = (): string => new Date(Date.now() - 60_000).toISOString();
const SECRETS = [
	ACCESS_TOKEN,
	REFRESH_TOKEN,
	"VAULT_ACCESS_SECRET",
	"VAULT_REFRESH_SECRET",
	"REFRESHED_ACCESS_",
	"ROTATED_REFRESH_",
];

function failureOf(promise: Promise<unknown>): Promise<unknown> {
	return promise.then(
		() => {
			throw new Error("expected the promise to reject");
		},
		(error: unknown) => error,
	);
}

function expectNoSecrets(error: unknown): void {
	expect(error).toBeInstanceOf(Error);
	const text = `${(error as Error).message}\n${(error as Error).stack ?? ""}`;
	for (const secret of SECRETS) {
		expect(text).not.toContain(secret);
	}
}

async function expectOAuth(
	promise: Promise<unknown>,
	code: OAuthClientErrorCode,
): Promise<OAuthClientError> {
	const error = await failureOf(promise);
	expect(error).toBeInstanceOf(OAuthClientError);
	expect((error as OAuthClientError).code).toBe(code);
	expectNoSecrets(error);
	return error as OAuthClientError;
}

async function expectVault(
	promise: Promise<unknown>,
	code: TokenVaultErrorCode,
): Promise<void> {
	const error = await failureOf(promise);
	expect(error).toBeInstanceOf(TokenVaultError);
	expect((error as TokenVaultError).code).toBe(code);
	expectNoSecrets(error);
}

interface Row {
	token_key: string;
	server_id: string;
	issuer_uri: string;
	audience: string;
	sealed_payload_json: string;
	expires_at_utc: string;
	updated_at_utc: string;
}

function rowFor(tokenKey: string): Row {
	const row = db
		.prepare("SELECT * FROM oauth_tokens WHERE token_key = ?")
		.get(tokenKey);
	if (row === undefined) {
		throw new Error("row missing");
	}
	return row as unknown as Row;
}

function rewriteEnvelope(
	tokenKey: string,
	edit: (envelope: Record<string, string | number>) => void,
): void {
	const envelope = JSON.parse(rowFor(tokenKey).sealed_payload_json) as Record<
		string,
		string | number
	>;
	edit(envelope);
	db.prepare(
		"UPDATE oauth_tokens SET sealed_payload_json = ? WHERE token_key = ?",
	).run(JSON.stringify(envelope), tokenKey);
}

function flipBit(
	field: string,
): (envelope: Record<string, string | number>) => void {
	return (envelope) => {
		const bytes = base64urlDecode(String(envelope[field]));
		bytes[0] = (bytes[0] ?? 0) ^ 0x01;
		envelope[field] = base64urlEncode(bytes);
	};
}

beforeAll(async () => {
	dir = mkdtempSync(join(tmpdir(), "aegis-13-03-"));
	const ca = issue("AEGIS Test CA 13-03", "ca");
	const leaf = issue("127.0.0.1", "server", ca);
	caPem = ca.certPem;
	serverSpki = leaf.spkiSha256;
	caPath = join(dir, "ca.pem");
	writeFileSync(caPath, caPem);
	server = startMockServer({ cert: leaf.certPem, key: leaf.keyPem });
	port = await new Promise<number>((resolve, reject) => {
		server.once("error", reject);
		server.listen(0, "127.0.0.1", () => {
			const address = server.address();
			resolve(
				typeof address === "object" && address !== null ? address.port : 0,
			);
		});
	});
	issuer = `https://127.0.0.1:${port}`;
	db = openDatabase(join(dir, "state.db"));
	migrate(db, realClock);
	sealingKey = new Uint8Array(randomBytes(32));
	vault = createOAuthTokenVault({
		db,
		clock: realClock,
		keyProvider: { getSealingKey: () => sealingKey },
	});
});

afterAll(async () => {
	await new Promise<void>((resolve) => {
		server.closeAllConnections();
		server.close(() => resolve());
	});
	db.close();
	rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
	mock = freshState();
	db.exec("DELETE FROM oauth_tokens");
});

afterEach(() => {
	lastCallbackStatus = 0;
	lastRedirectUri = "";
});

/* ------------------------------------------------------------------ */
/* Tests                                                                */
/* ------------------------------------------------------------------ */

describe("PKCE authorization-code flow", () => {
	it("generates S256 pairs with a verifier of at least 43 characters", async () => {
		const a = await createPkcePair();
		const b = await createPkcePair();
		expect(a.codeVerifier.length).toBeGreaterThanOrEqual(43);
		expect(a.codeVerifier).toMatch(/^[A-Za-z0-9_-]+$/);
		expect(a.codeChallengeMethod).toBe("S256");
		expect(a.codeChallenge).toBe(s256(a.codeVerifier));
		expect(a.codeVerifier).not.toBe(b.codeVerifier);
	});

	it("completes PKCE, RFC 9207 iss, exchange and sealed storage", async () => {
		const p = profile();
		const result = await makeClient().authorize(p, {
			onAuthorizationUrl: browser,
			ephemeralRedirectPort: true,
		});
		expect(result.hasRefreshToken).toBe(true);
		expect(result.scope).toBe(SCOPE);

		const authorize = mock.authorizeSeen[0];
		expect(authorize?.get("response_type")).toBe("code");
		expect(authorize?.get("client_id")).toBe("aegis-client");
		expect(authorize?.get("code_challenge_method")).toBe("S256");
		expect(authorize?.get("scope")).toBe("mcp.read mcp.write");
		expect(authorize?.get("resource")).toBe(AUDIENCE);
		expect(authorize?.get("audience")).toBe(AUDIENCE);
		expect(authorize?.get("redirect_uri")).toMatch(
			/^http:\/\/127\.0\.0\.1:\d+\/callback$/,
		);
		expect(authorize?.get("state")?.length).toBeGreaterThanOrEqual(43);

		const exchange = mock.tokenSeen[0];
		const verifier = exchange?.get("code_verifier") ?? "";
		expect(verifier.length).toBeGreaterThanOrEqual(43);
		expect(s256(verifier)).toBe(authorize?.get("code_challenge"));
		expect(exchange?.get("grant_type")).toBe("authorization_code");
		expect(exchange?.get("redirect_uri")).toBe(authorize?.get("redirect_uri"));

		const stored = await vault.get(bindingOf(p));
		expect(stored.accessToken).toBe(ACCESS_TOKEN);
		expect(stored.refreshToken).toBe(REFRESH_TOKEN);
		expect(await makeClient().getValidAccessToken(p)).toBe(ACCESS_TOKEN);
		expect(mock.refreshCount).toBe(0);
	});

	it("draws a fresh state and verifier on every authorization", async () => {
		const client = makeClient();
		await client.authorize(profile(), {
			onAuthorizationUrl: browser,
			ephemeralRedirectPort: true,
		});
		await client.authorize(profile(), {
			onAuthorizationUrl: browser,
			ephemeralRedirectPort: true,
		});
		const [first, second] = mock.authorizeSeen;
		expect(first?.get("state")).not.toBe(second?.get("state"));
		expect(first?.get("code_challenge")).not.toBe(
			second?.get("code_challenge"),
		);
	});

	it("never stores plaintext tokens in SQLite", async () => {
		const p = profile();
		await makeClient().authorize(p, {
			onAuthorizationUrl: browser,
			ephemeralRedirectPort: true,
		});
		const rows = db.prepare("SELECT * FROM oauth_tokens").all();
		expect(rows).toHaveLength(1);
		const dump = JSON.stringify(rows);
		for (const secret of [ACCESS_TOKEN, REFRESH_TOKEN]) {
			expect(dump).not.toContain(secret);
			expect(dump).not.toContain(base64urlEncode(Buffer.from(secret)));
		}
		const row = rowFor(bindingOf(p).tokenKey);
		const envelope = JSON.parse(row.sealed_payload_json) as Record<
			string,
			unknown
		>;
		expect(Object.keys(envelope).sort()).toEqual([
			"alg",
			"ct",
			"iv",
			"tag",
			"v",
		]);
		expect(envelope.v).toBe(1);
		expect(envelope.alg).toBe("A256GCM");
		expect(base64urlDecode(String(envelope.iv))).toHaveLength(12);
		expect(base64urlDecode(String(envelope.tag))).toHaveLength(16);
		expect(row.server_id).toBe("docs");
		expect(row.audience).toBe(AUDIENCE);
	});

	it("closes the loopback listener after the flow", async () => {
		await makeClient()
			.authorize(profile(), {
				onAuthorizationUrl: crafted(
					({ state, issuerParam }) =>
						`code=abc&state=${state}&iss=${issuerParam}`,
				),
				ephemeralRedirectPort: true,
			})
			.catch((error: unknown) => {
				expect(error).toBeInstanceOf(OAuthClientError);
			});
		expect(lastRedirectUri).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/callback$/);
		const probe = await failureOf(plainGet(lastRedirectUri));
		expect((probe as NodeJS.ErrnoException).code).toBe("ECONNREFUSED");
	});
});

describe("callback adversarial cases", () => {
	const cases: Array<
		[string, (context: CraftedContext) => string, OAuthClientErrorCode]
	> = [
		[
			"mismatched state",
			({ issuerParam }) => `code=abc&state=WRONG&iss=${issuerParam}`,
			"INVALID_STATE",
		],
		[
			"missing state",
			({ issuerParam }) => `code=abc&iss=${issuerParam}`,
			"INVALID_STATE",
		],
		[
			"missing iss",
			({ state }) => `code=abc&state=${state}`,
			"ISSUER_MISMATCH",
		],
		[
			"mismatched iss",
			({ state }) =>
				`code=abc&state=${state}&iss=${encodeURIComponent("https://evil.example")}`,
			"ISSUER_MISMATCH",
		],
		[
			"iss with a trailing slash",
			({ state }) =>
				`code=abc&state=${state}&iss=${encodeURIComponent(`${issuer}/`)}`,
			"ISSUER_MISMATCH",
		],
		[
			"duplicate code",
			({ state, issuerParam }) =>
				`code=a&code=b&state=${state}&iss=${issuerParam}`,
			"DUPLICATE_CALLBACK_PARAM",
		],
		[
			"duplicate state",
			({ state, issuerParam }) =>
				`code=a&state=${state}&state=${state}&iss=${issuerParam}`,
			"DUPLICATE_CALLBACK_PARAM",
		],
		[
			"duplicate iss",
			({ state, issuerParam }) =>
				`code=a&state=${state}&iss=${issuerParam}&iss=${issuerParam}`,
			"DUPLICATE_CALLBACK_PARAM",
		],
		[
			"OAuth error response",
			({ state, issuerParam }) =>
				`error=access_denied&state=${state}&iss=${issuerParam}`,
			"CALLBACK_ERROR",
		],
		[
			"missing code",
			({ state, issuerParam }) => `state=${state}&iss=${issuerParam}`,
			"CALLBACK_ERROR",
		],
	];

	it.each(cases)("rejects %s", async (_name, build, code) => {
		await expectOAuth(
			makeClient().authorize(profile(), {
				onAuthorizationUrl: crafted(build),
				ephemeralRedirectPort: true,
			}),
			code,
		);
		expect(lastCallbackStatus).toBe(400);
		expect(mock.tokenSeen).toHaveLength(0);
		expect(
			await vault.get(bindingOf(profile())).catch((e: unknown) => e),
		).toBeInstanceOf(TokenVaultError);
	});

	it("times out when no callback arrives", async () => {
		await expectOAuth(
			makeClient(pin(), 150).authorize(profile(), {
				onAuthorizationUrl: () => undefined,
				ephemeralRedirectPort: true,
			}),
			"CALLBACK_TIMEOUT",
		);
	});

	it("rejects an invalid profile before opening a listener", async () => {
		await expectOAuth(
			makeClient().authorize(
				profile({ issuerUri: "http://insecure.example" }),
				{
					onAuthorizationUrl: () => undefined,
					ephemeralRedirectPort: true,
				},
			),
			"INVALID_PROFILE",
		);
	});
});

describe("token endpoint hardening", () => {
	it("does not follow a token endpoint redirect", async () => {
		mock.tokenMode = "redirect";
		await expectOAuth(
			makeClient().authorize(profile(), {
				onAuthorizationUrl: browser,
				ephemeralRedirectPort: true,
			}),
			"REDIRECT_REJECTED",
		);
		expect(mock.tokenSeen).toHaveLength(1);
	});

	it("fails closed when the exchange is denied", async () => {
		mock.tokenMode = "deny";
		await expectOAuth(
			makeClient().authorize(profile(), {
				onAuthorizationUrl: browser,
				ephemeralRedirectPort: true,
			}),
			"TOKEN_EXCHANGE_FAILED",
		);
		expect(db.prepare("SELECT COUNT(*) AS n FROM oauth_tokens").get()).toEqual({
			n: 0,
		});
	});

	it("rejects a granted scope that does not cover the profile", async () => {
		await expectOAuth(
			makeClient().authorize(profile({ scopes: ["mcp.read", "mcp.admin"] }), {
				onAuthorizationUrl: browser,
				ephemeralRedirectPort: true,
			}),
			"SCOPE_MISMATCH",
		);
	});

	it("fails when the server certificate does not match the SPKI pin", async () => {
		const wrong = makeClient(pin({ pinnedSpkiSha256: ["0".repeat(64)] }));
		const error = await expectOAuth(
			wrong.authorize(profile(), {
				onAuthorizationUrl: browser,
				ephemeralRedirectPort: true,
			}),
			"TOKEN_EXCHANGE_FAILED",
		);
		expect((error.cause as { code?: string } | undefined)?.code).toBe(
			"SPKI_PIN_MISMATCH",
		);
		expect(mock.tokenSeen).toHaveLength(0);
	});

	it("refuses a TLS pin whose origin differs from the token endpoint", async () => {
		const other = makeClient(pin({ origin: "https://127.0.0.1:1/token" }));
		await expectOAuth(
			other.authorize(profile(), {
				onAuthorizationUrl: browser,
				ephemeralRedirectPort: true,
			}),
			"INVALID_PROFILE",
		);
	});
});

describe("sealed token vault", () => {
	let binding: TokenScopeBinding;

	beforeEach(() => {
		binding = bindingOf(profile());
	});

	it("round-trips a token set and uses a fresh IV per seal", async () => {
		await vault.put(binding, tokenSet());
		const first = rowFor(binding.tokenKey).sealed_payload_json;
		expect(await vault.get(binding)).toEqual(
			tokenSet({ expiresAtUtc: (await vault.get(binding)).expiresAtUtc }),
		);
		await vault.put(binding, tokenSet());
		const second = rowFor(binding.tokenKey).sealed_payload_json;
		expect((JSON.parse(first) as { iv: string }).iv).not.toBe(
			(JSON.parse(second) as { iv: string }).iv,
		);
		expect(first).not.toContain("VAULT_ACCESS_SECRET");
	});

	it("deletes a stored token", async () => {
		await vault.put(binding, tokenSet());
		expect(await vault.delete(binding)).toBe(true);
		expect(await vault.delete(binding)).toBe(false);
		await expectVault(vault.get(binding), "NOT_FOUND");
	});

	it.each([
		["ciphertext", "ct"],
		["GCM tag", "tag"],
		["IV", "iv"],
	])("rejects a flipped bit in the %s", async (_name, field) => {
		await vault.put(binding, tokenSet());
		rewriteEnvelope(binding.tokenKey, flipBit(field));
		await expectVault(vault.get(binding), "TAMPERED_OR_MISMATCH");
	});

	it("rejects a row whose server_id was swapped", async () => {
		await vault.put(binding, tokenSet());
		db.prepare("UPDATE oauth_tokens SET server_id = ? WHERE token_key = ?").run(
			"other-server",
			binding.tokenKey,
		);
		await expectVault(vault.get(binding), "TAMPERED_OR_MISMATCH");
	});

	it("rejects a row whose audience was swapped", async () => {
		await vault.put(binding, tokenSet());
		db.prepare("UPDATE oauth_tokens SET audience = ? WHERE token_key = ?").run(
			"https://other.example/",
			binding.tokenKey,
		);
		await expectVault(vault.get(binding), "TAMPERED_OR_MISMATCH");
	});

	it("rejects a row whose issuer_uri was swapped", async () => {
		await vault.put(binding, tokenSet());
		db.prepare(
			"UPDATE oauth_tokens SET issuer_uri = ? WHERE token_key = ?",
		).run("https://other-issuer.example", binding.tokenKey);
		await expectVault(vault.get(binding), "TAMPERED_OR_MISMATCH");
	});

	it("rejects ciphertext moved under another server's key and columns", async () => {
		await vault.put(binding, tokenSet());
		const victim = bindingOf(profile({ serverId: "payments" }));
		const source = rowFor(binding.tokenKey);
		db.prepare(
			"INSERT INTO oauth_tokens (token_key, server_id, issuer_uri, audience, sealed_payload_json, expires_at_utc, updated_at_utc) VALUES (?, ?, ?, ?, ?, ?, ?)",
		).run(
			victim.tokenKey,
			victim.serverId,
			victim.issuerUri,
			victim.audience,
			source.sealed_payload_json,
			source.expires_at_utc,
			source.updated_at_utc,
		);
		await expectVault(vault.get(victim), "TAMPERED_OR_MISMATCH");
	});

	it("refuses another server, audience or a forged token key", async () => {
		await vault.put(binding, tokenSet());
		await expectVault(
			vault.get(bindingOf(profile({ serverId: "payments" }))),
			"NOT_FOUND",
		);
		await expectVault(
			vault.get(bindingOf(profile({ audience: "https://other.example/" }))),
			"NOT_FOUND",
		);
		await expectVault(
			vault.get({ ...binding, serverId: "payments" }),
			"INVALID_RECORD",
		);
		await expectVault(
			vault.get({ ...binding, tokenKey: "a".repeat(64) }),
			"INVALID_RECORD",
		);
	});

	it("fails closed with a wrong or malformed sealing key", async () => {
		await vault.put(binding, tokenSet());
		const wrongKey = createOAuthTokenVault({
			db,
			clock: realClock,
			keyProvider: { getSealingKey: () => new Uint8Array(randomBytes(32)) },
		});
		await expectVault(wrongKey.get(binding), "TAMPERED_OR_MISMATCH");
		for (const length of [0, 16, 31, 33, 64]) {
			const bad = createOAuthTokenVault({
				db,
				clock: realClock,
				keyProvider: { getSealingKey: () => new Uint8Array(length) },
			});
			await expectVault(bad.put(binding, tokenSet()), "INVALID_KEY");
			await expectVault(bad.get(binding), "INVALID_KEY");
		}
	});

	it("rejects a malformed envelope and an invalid token set", async () => {
		await vault.put(binding, tokenSet());
		db.prepare(
			"UPDATE oauth_tokens SET sealed_payload_json = ? WHERE token_key = ?",
		).run('{"v":2}', binding.tokenKey);
		await expectVault(vault.get(binding), "INVALID_RECORD");
		await expectVault(
			vault.put(binding, tokenSet({ accessToken: "" })),
			"INVALID_RECORD",
		);
	});
});

describe("refresh and binding", () => {
	it("sends exactly one upstream refresh for ten concurrent callers", async () => {
		const p = profile();
		await vault.put(bindingOf(p), tokenSet({ expiresAtUtc: EXPIRED() }));
		const client = makeClient();
		const results = await Promise.all(
			Array.from({ length: 10 }, () => client.getValidAccessToken(p)),
		);
		expect(mock.refreshCount).toBe(1);
		expect(new Set(results)).toEqual(new Set(["REFRESHED_ACCESS_1"]));
		expect(mock.tokenSeen[0]?.get("grant_type")).toBe("refresh_token");
		expect(mock.tokenSeen[0]?.get("refresh_token")).toBe(
			"VAULT_REFRESH_SECRET",
		);

		const stored = await vault.get(bindingOf(p));
		expect(stored.accessToken).toBe("REFRESHED_ACCESS_1");
		expect(stored.refreshToken).toBe("ROTATED_REFRESH_1");
		expect(stored.scope).toBe(SCOPE);
		expect(
			JSON.stringify(db.prepare("SELECT * FROM oauth_tokens").all()),
		).not.toContain("REFRESHED_ACCESS_1");

		expect(await client.getValidAccessToken(p)).toBe("REFRESHED_ACCESS_1");
		expect(mock.refreshCount).toBe(1);
	});

	it("releases the single-flight lock after a failed refresh", async () => {
		const p = profile();
		await vault.put(bindingOf(p), tokenSet({ expiresAtUtc: EXPIRED() }));
		const client = makeClient();
		mock.tokenMode = "refresh-deny";
		const failures = await Promise.all(
			Array.from({ length: 5 }, () =>
				expectOAuth(client.getValidAccessToken(p), "TOKEN_REFRESH_FAILED"),
			),
		);
		expect(failures).toHaveLength(5);
		expect(mock.refreshCount).toBe(1);
		mock.tokenMode = "ok";
		expect(await client.getValidAccessToken(p)).toBe("REFRESHED_ACCESS_2");
		expect(mock.refreshCount).toBe(2);
	});

	it("refreshes a token that is inside the expiry skew", async () => {
		const p = profile();
		await vault.put(
			bindingOf(p),
			tokenSet({ expiresAtUtc: new Date(Date.now() + 5_000).toISOString() }),
		);
		expect(await makeClient().getValidAccessToken(p)).toBe(
			"REFRESHED_ACCESS_1",
		);
	});

	it("does not refresh a token that is still valid", async () => {
		const p = profile();
		await vault.put(bindingOf(p), tokenSet());
		expect(await makeClient().getValidAccessToken(p)).toBe(
			"VAULT_ACCESS_SECRET",
		);
		expect(mock.refreshCount).toBe(0);
	});

	it("fails closed for an expired token without a refresh token", async () => {
		const p = profile();
		await vault.put(
			bindingOf(p),
			tokenSet({ refreshToken: null, expiresAtUtc: EXPIRED() }),
		);
		await expectOAuth(
			makeClient().getValidAccessToken(p),
			"TOKEN_EXPIRED_NO_REFRESH",
		);
		expect(mock.refreshCount).toBe(0);
	});

	it("never serves a token to another server or audience", async () => {
		const p = profile();
		await vault.put(bindingOf(p), tokenSet());
		const client = makeClient();
		await expectVault(
			client.getValidAccessToken(profile({ serverId: "payments" })),
			"NOT_FOUND",
		);
		await expectVault(
			client.getValidAccessToken(
				profile({ audience: "https://other.example/" }),
			),
			"NOT_FOUND",
		);
		await expectVault(
			client.getValidAccessToken(
				profile({ issuerUri: "https://other.example" }),
			),
			"NOT_FOUND",
		);
	});

	it("refuses a stored token whose scope does not cover the profile", async () => {
		const p = profile();
		await vault.put(bindingOf(p), tokenSet({ scope: "mcp.read" }));
		await expectOAuth(makeClient().getValidAccessToken(p), "SCOPE_MISMATCH");
	});

	it("refuses a row whose binding columns were swapped in SQLite", async () => {
		const p = profile();
		await vault.put(bindingOf(p), tokenSet());
		db.prepare("UPDATE oauth_tokens SET server_id = ?").run("payments");
		await expectVault(
			makeClient().getValidAccessToken(p),
			"TAMPERED_OR_MISMATCH",
		);
	});
});
