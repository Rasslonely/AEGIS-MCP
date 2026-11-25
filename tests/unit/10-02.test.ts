import { execFileSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import {
	createServer,
	request as httpRequest,
	type IncomingMessage,
	type Server,
} from "node:http";
import { type AddressInfo, connect } from "node:net";
import { networkInterfaces, tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import {
	afterAll,
	afterEach,
	beforeAll,
	describe,
	expect,
	it,
	vi,
} from "vitest";
import type { PolicyProfile } from "../../packages/core/src/artifacts.js";
import type {
	AgentExecutionContext,
	Clock,
	JsonValue,
	RuntimeConfig,
} from "../../packages/core/src/contracts.js";
import {
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	importPublicKeySpki,
	signDomainPayload,
} from "../../packages/core/src/crypto.js";
import {
	type LegacyProfile,
	LegacySessionRegistry,
} from "../../packages/core/src/legacy.js";
import {
	type VerifiedPolicy,
	verifyPolicyProfile,
} from "../../packages/core/src/policy.js";
import { ApprovalDispatcher } from "../../packages/host/src/approvals.js";
import { AuditChain } from "../../packages/host/src/audit.js";
import {
	HostGateway,
	type UpstreamCall,
	UpstreamNotSentError,
	type UpstreamTransport,
} from "../../packages/host/src/gateway.js";
import {
	HTTP_MAX_BODY_BYTES,
	HTTP_RATE_BURST,
	HttpError,
	type HttpServerOptions,
	type RunningHttpServer,
	startHttpServer,
	verifyBearer,
} from "../../packages/host/src/http.js";
import {
	createOsPermissionProvider,
	type KeyRole,
	KeysError,
	KeyTrustStore,
	type TrustedKey,
} from "../../packages/host/src/keys.js";
import type { KeyResolver } from "../../packages/host/src/lockfile.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	fileMirrorIO,
	type RecoveryReport,
	recoverStartup,
} from "../../packages/host/src/recovery.js";
import {
	SqliteStateRepository,
	type WriterLease,
} from "../../packages/host/src/store.js";

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

/* ------------------------------------------------------------------ */
/* Real-resource harness: temp-file SQLite, a real AuditChain with       */
/* on-disk trust storage, a real JSONL mirror, a real signed policy, a   */
/* real owner-only token file, a real HostGateway and a real loopback    */
/* HTTP upstream. Requests reach the server over real TCP sockets.       */
/* Nothing is mocked.                                                    */
/* ------------------------------------------------------------------ */

const T0 = Date.parse("2026-11-25T08:00:00.000Z");
const LOG_ID = "log-main";
const CONTEXT_ID = "ctx-0001";
const OTHER_CONTEXT_ID = "ctx-0002";
const RUN_ID = "run-0001";
const PRINCIPAL = "principal-1";
const POLICY_VERSION = "2026.03.1";
const CATALOG = "c".repeat(64);
const SERVER = "alpha";
const ALLOWED_ORIGIN = "http://127.0.0.1:7777";
const RESOURCE_URI = "file:///notes.txt";
const OK_RESULT: JsonValue = {
	content: [{ type: "text", text: "pong" }],
	isError: false,
};
const MODERN = "2026-07-28";
const LEGACY = "2025-11-25";
const META_KEY = "io.modelcontextprotocol/protocolVersion";
const SECRET_MARKER = "SECRET-MARKER-9f3a7c";

const iso = (ms: number): string => new Date(ms).toISOString();

interface TestClock extends Clock {
	advance(ms: number): void;
}

function createClock(): TestClock {
	let wall = T0;
	let mono = 1_000;
	return {
		nowUtc: () => iso(wall),
		monotonicMs: () => mono,
		advance: (ms) => {
			wall += ms;
			mono += ms;
		},
	};
}

function secureRandom(length: number): Uint8Array {
	return new Uint8Array(randomBytes(length));
}

const openDbs: DatabaseSync[] = [];
const openChains: AuditChain[] = [];
const upstreamServers: Server[] = [];
const runningServers: RunningHttpServer[] = [];
const tempDirs: string[] = [];
let home: string;
let tokenFile: string;
let token: string;

const permissions = createOsPermissionProvider();

function writeTokenFile(dir: string, name: string, text: string): string {
	const path = join(dir, name);
	writeFileSync(path, text, { mode: 0o600 });
	permissions.enforceOwnerOnly(path, "file");
	return path;
}

beforeAll(async () => {
	const base = mkdtempSync(join(tmpdir(), "aegis-10-02-home-"));
	tempDirs.push(base);
	home = join(base, "aegis-home");
	await KeyTrustStore.open({ aegisHome: home }).init();
	token = base64urlEncode(secureRandom(32));
	tokenFile = writeTokenFile(base, "http.token", `${token}\n`);
});

afterEach(async () => {
	for (const running of runningServers.splice(0)) await running.close();
	for (const server of upstreamServers.splice(0)) {
		server.closeAllConnections();
		await new Promise<void>((resolve) => {
			server.close(() => resolve());
		});
	}
	for (const chain of openChains.splice(0)) chain.close();
	for (const db of openDbs.splice(0)) {
		if (db.isOpen) db.close();
	}
});

afterAll(() => {
	for (const dir of tempDirs.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

/* ---- keys and signed policy ---- */

interface TestKey {
	keyId: string;
	spki: Uint8Array;
	privateKey: CryptoKey;
}

async function makeKey(): Promise<TestKey> {
	const pair = await generateEd25519KeyPair();
	const spki = await exportPublicKeySpki(pair.publicKey);
	return {
		keyId: await computeKeyId(spki),
		spki,
		privateKey: pair.privateKey,
	};
}

class PinnedApprovalKeys implements KeyResolver {
	readonly #key: TestKey;

	constructor(key: TestKey) {
		this.#key = key;
	}

	async resolve(keyId: string, role: KeyRole): Promise<TrustedKey> {
		if (keyId !== this.#key.keyId) throw new KeysError("UNKNOWN_KEY");
		if (role !== "approval") throw new KeysError("ROLE_MISMATCH");
		return {
			keyId,
			role,
			approvedAtUtc: iso(T0 - 60_000),
			spki: this.#key.spki,
			publicKey: await importPublicKeySpki(this.#key.spki),
		};
	}
}

function tool(
	method: "tools/call" | "resources/read" | "prompts/get",
	name: string,
	over: {
		risks?: PolicyProfile["servers"][number]["tools"][number]["risks"];
		requiredCapabilities?: string[];
		hardDeny?: boolean;
	} = {},
): PolicyProfile["servers"][number]["tools"][number] {
	return {
		method,
		name,
		risks: over.risks ?? [],
		requiredCapabilities: over.requiredCapabilities ?? [],
		hardDeny: over.hardDeny ?? false,
	};
}

function unsignedProfile(keyId: string): Omit<PolicyProfile, "signature"> {
	return {
		schemaVersion: 1,
		profileId: "profile-http",
		policyVersion: POLICY_VERSION,
		trustMode: "STRICT",
		profileCapabilities: ["fs.read", "net.send"],
		servers: [
			{
				serverId: SERVER,
				capabilities: ["fs.read", "net.send"],
				tools: [
					tool("tools/call", "echo"),
					tool("tools/call", "nuke", {
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["net.send"],
						hardDeny: true,
					}),
					tool("tools/call", "send_http", {
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["net.send"],
					}),
					tool("resources/read", RESOURCE_URI),
					tool("prompts/get", "summarize"),
				],
				handlePointers: [],
			},
		],
		allowedOrigins: [ALLOWED_ORIGIN],
		keyId,
	};
}

interface Keys {
	registry: KeyResolver;
	policy: VerifiedPolicy;
}

let keys: Keys;

beforeAll(async () => {
	const operator = await makeKey();
	const approval = await makeKey();
	const unsigned = unsignedProfile(operator.keyId);
	const signature = await signDomainPayload(
		DOMAINS.POLICY,
		unsigned,
		operator.privateKey,
		operator.keyId,
	);
	const verdict = await verifyPolicyProfile({ ...unsigned, signature }, [
		{
			keyId: operator.keyId,
			role: "operator",
			spkiBase64url: base64urlEncode(operator.spki),
			status: "TRUSTED",
		},
	]);
	if (!verdict.ok) throw new Error(verdict.reason);
	keys = { registry: new PinnedApprovalKeys(approval), policy: verdict.policy };
});

/* ---- world: real SQLite state, audit chain, mirror and gateway ---- */

interface World {
	dir: string;
	clock: TestClock;
	dbA: DatabaseSync;
	lease: WriterLease;
	provider: () => { ownerId: string; fence: number };
	repo: SqliteStateRepository;
	chain: AuditChain;
	mirror: ReturnType<typeof fileMirrorIO>;
	report: RecoveryReport;
}

function baseContext(
	over: Partial<AgentExecutionContext> = {},
): AgentExecutionContext {
	return {
		contextId: CONTEXT_ID,
		principalId: PRINCIPAL,
		agentRunId: RUN_ID,
		protocolRevision: MODERN,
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
}

async function createWorld(
	context: AgentExecutionContext = baseContext(),
): Promise<World> {
	const dir = mkdtempSync(join(tmpdir(), "aegis-10-02-"));
	tempDirs.push(dir);
	const clock = createClock();
	const dbA = openDatabase(join(dir, "state", "state.sqlite"));
	openDbs.push(dbA);
	migrate(dbA, clock);
	dbA
		.prepare(
			"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
		)
		.run(LOG_ID, "0".repeat(64), "0".repeat(64));
	const chain = AuditChain.open({ db: dbA, logId: LOG_ID, aegisHome: home });
	openChains.push(chain);
	const mirror = fileMirrorIO(join(dir, "security_events.jsonl"));
	const report = await recoverStartup({
		db: dbA,
		clock,
		ownerId: "owner-10-02",
		logId: LOG_ID,
		mirror,
		verifier: chain,
	});
	const lease = report.lease;
	const provider = () => ({ ownerId: lease.ownerId, fence: lease.fence });
	const repo = new SqliteStateRepository(dbA, clock, provider);
	await repo.createContext(context);
	await repo.createContext({
		...context,
		contextId: OTHER_CONTEXT_ID,
		agentRunId: "run-0002",
	});
	return { dir, clock, dbA, lease, provider, repo, chain, mirror, report };
}

const catalogAt = (digest: string | null = CATALOG) => ({
	currentDigest: async (_serverId: string): Promise<string | null> => digest,
});

/* ---- real loopback HTTP upstream ---- */

interface UpstreamBody {
	operationId: string;
	serverId: string;
	method: string;
	name: string;
	arguments: JsonValue;
}

interface Upstream {
	url: string;
	received: UpstreamBody[];
	/** Resolves the held request once released. */
	release(): void;
}

async function readJson(req: IncomingMessage): Promise<UpstreamBody> {
	const chunks: Buffer[] = [];
	for await (const chunk of req) chunks.push(chunk as Buffer);
	return JSON.parse(Buffer.concat(chunks).toString("utf8")) as UpstreamBody;
}

async function startUpstream(hold = false): Promise<Upstream> {
	const received: UpstreamBody[] = [];
	let open: () => void = () => undefined;
	const gate = new Promise<void>((resolve) => {
		open = resolve;
	});
	const server = createServer((req, res) => {
		void (async () => {
			received.push(await readJson(req));
			if (hold) await gate;
			res.writeHead(200, { "content-type": "application/json" });
			res.end(JSON.stringify(OK_RESULT));
		})();
	});
	upstreamServers.push(server);
	await new Promise<void>((resolve) => {
		server.listen(0, "127.0.0.1", () => resolve());
	});
	const { port } = server.address() as AddressInfo;
	return {
		url: `http://127.0.0.1:${port}/mcp`,
		received,
		release: () => open(),
	};
}

class HttpUpstream implements UpstreamTransport {
	readonly #url: string;

	constructor(url: string) {
		this.#url = url;
	}

	async send(call: UpstreamCall): Promise<JsonValue> {
		try {
			const response = await fetch(this.#url, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: JSON.stringify({
					operationId: call.operationId,
					serverId: call.serverId,
					method: call.method,
					name: call.name,
					arguments: call.arguments,
				}),
				signal: call.signal,
			});
			return (await response.json()) as JsonValue;
		} catch (error) {
			const cause = error instanceof Error ? error.cause : undefined;
			if (
				(cause as NodeJS.ErrnoException | undefined)?.code === "ECONNREFUSED"
			) {
				throw new UpstreamNotSentError("connection refused", { cause: error });
			}
			throw error;
		}
	}
}

function makeGateway(w: World, upstreamUrl: string): HostGateway {
	return new HostGateway({
		binding: { contextId: CONTEXT_ID, principalId: PRINCIPAL },
		clock: w.clock,
		random: secureRandom,
		repository: w.repo,
		policy: keys.policy,
		catalog: catalogAt(),
		audit: w.chain,
		approvals: new ApprovalDispatcher({
			clock: w.clock,
			random: secureRandom,
			keys: keys.registry,
			repository: w.repo,
			policy: keys.policy,
			catalog: catalogAt(),
			audit: w.chain,
			lease: w.provider,
		}),
		mirror: w.mirror,
		lease: w.provider,
		recovery: w.report,
		upstream: new HttpUpstream(upstreamUrl),
		upstreamTimeoutMs: 5_000,
	});
}

/* ---- HTTP stack ---- */

interface StackOptions {
	era?: "2026-07-28" | "2025-11-25";
	maxMessageBytes?: number;
	upstreamHold?: boolean;
	upstreamUrl?: string;
	context?: AgentExecutionContext;
	sessions?: LegacySessionRegistry;
	config?: Partial<RuntimeConfig>;
	tokenPath?: string;
}

interface Stack {
	world: World;
	upstream: Upstream;
	running: RunningHttpServer;
	port: number;
}

function runtimeConfig(
	port: number,
	over: Partial<RuntimeConfig> = {},
): RuntimeConfig {
	return {
		home,
		trustMode: "STRICT",
		host: "127.0.0.1",
		port,
		allowedOrigins: [ALLOWED_ORIGIN],
		httpTokenFile: tokenFile,
		maxMessageBytes: 4096,
		schemaTimeoutMs: 100,
		upstreamTimeoutMs: 5_000,
		...over,
	};
}

function profileFor(era: "2026-07-28" | "2025-11-25"): LegacyProfile {
	return {
		serverId: SERVER,
		revision: era,
		allowDowngrade: false,
		samplingEnabled: false,
		rootsAllowlist: [],
	};
}

function optionsFor(
	w: World,
	gateway: HostGateway,
	options: StackOptions,
): HttpServerOptions {
	return {
		config: runtimeConfig(0, {
			...(options.maxMessageBytes === undefined
				? {}
				: { maxMessageBytes: options.maxMessageBytes }),
			...options.config,
		}),
		gateway,
		binding: { contextId: CONTEXT_ID, principalId: PRINCIPAL },
		profile: profileFor(options.era ?? MODERN),
		catalog: catalogAt(),
		clock: w.clock,
		sessions: options.sessions,
	};
}

async function startStack(options: StackOptions = {}): Promise<Stack> {
	const world = await createWorld(options.context);
	const upstream = await startUpstream(options.upstreamHold ?? false);
	const gateway = makeGateway(world, options.upstreamUrl ?? upstream.url);
	const running = await startHttpServer(optionsFor(world, gateway, options));
	runningServers.push(running);
	return { world, upstream, running, port: running.port };
}

/* ---- HTTP client over real sockets ---- */

interface Reply {
	status: number;
	headers: Record<string, string | string[] | undefined>;
	text: string;
}

interface Send {
	method?: string;
	path?: string;
	headers?: Record<string, string>;
	body?: string | Uint8Array;
	auth?: string | null;
	authority?: string;
}

function send(port: number, options: Send = {}): Promise<Reply> {
	const headers: Record<string, string> = { ...options.headers };
	if (options.auth !== null) {
		headers.Authorization = options.auth ?? `Bearer ${token}`;
	}
	const body = options.body;
	if (body !== undefined) {
		headers["Content-Length"] = String(Buffer.byteLength(body));
	}
	if (options.authority !== undefined) headers.Host = options.authority;
	return new Promise<Reply>((resolve, reject) => {
		const req = httpRequest(
			{
				host: "127.0.0.1",
				port,
				method: options.method ?? "POST",
				path: options.path ?? "/mcp",
				headers,
				agent: false,
			},
			(res) => {
				const chunks: Buffer[] = [];
				res.on("data", (chunk: Buffer) => chunks.push(chunk));
				res.on("end", () =>
					resolve({
						status: res.statusCode ?? 0,
						headers: res.headers,
						text: Buffer.concat(chunks).toString("utf8"),
					}),
				);
			},
		);
		req.on("error", reject);
		if (body !== undefined) req.write(body);
		req.end();
	});
}

/** Raw TCP exchange for requests that a well-behaved client cannot produce. */
function rawExchange(port: number, payload: string[]): Promise<string> {
	return new Promise<string>((resolve) => {
		const socket = connect({ host: "127.0.0.1", port });
		const chunks: Buffer[] = [];
		socket.on("data", (chunk: Buffer) => chunks.push(chunk));
		socket.on("error", () => socket.destroy());
		socket.on("close", () => resolve(Buffer.concat(chunks).toString("latin1")));
		socket.on("connect", () => {
			for (const part of payload) socket.write(part, "latin1");
		});
		setTimeout(() => socket.destroy(), 4_000).unref();
	});
}

/** A loopback port that was just free, so a connection to it is refused. */
async function closedLoopbackPort(): Promise<number> {
	const probe = createServer();
	await new Promise<void>((resolve) => {
		probe.listen(0, "127.0.0.1", () => resolve());
	});
	const { port } = probe.address() as AddressInfo;
	await new Promise<void>((resolve) => {
		probe.close(() => resolve());
	});
	return port;
}

const rpc = (id: number | string, method: string, params: JsonValue): string =>
	JSON.stringify({ jsonrpc: "2.0", id, method, params });

const JSON_HEADERS = { "Content-Type": "application/json" };

function modernHeaders(method: string, name?: string): Record<string, string> {
	return {
		...JSON_HEADERS,
		"MCP-Protocol-Version": MODERN,
		"Mcp-Method": method,
		...(name === undefined ? {} : { "Mcp-Name": name }),
	};
}

function modernCall(
	id: number | string,
	name: string,
	args: JsonValue = { text: "hello" },
	extra: Record<string, JsonValue> = {},
): { headers: Record<string, string>; body: string } {
	return {
		headers: modernHeaders("tools/call", name),
		body: rpc(id, "tools/call", {
			name,
			arguments: args,
			_meta: { [META_KEY]: MODERN },
			...extra,
		}),
	};
}

function parse(reply: Reply): Record<string, unknown> {
	return JSON.parse(reply.text) as Record<string, unknown>;
}

function errorOf(reply: Reply): { code: number; message: string } {
	return (parse(reply) as { error: { code: number; message: string } }).error;
}

/** Text that must never appear in any reply: the token and the stack paths. */
function leaksSecrets(reply: Reply): boolean {
	const everything = `${reply.text}${JSON.stringify(reply.headers)}`;
	return (
		everything.includes(token) ||
		everything.includes(SECRET_MARKER) ||
		/\bat\s+\S+\s+\(|node_modules|packages[\\/]|\.ts:\d+/.test(everything)
	);
}

describe("10-02 loopback bind and configuration", () => {
	it("refuses every non-loopback bind host before opening a socket", async () => {
		const world = await createWorld();
		const upstream = await startUpstream();
		const gateway = makeGateway(world, upstream.url);
		const probe = createServer();
		await new Promise<void>((resolve) => {
			probe.listen(0, "127.0.0.1", () => resolve());
		});
		const { port } = probe.address() as AddressInfo;
		await new Promise<void>((resolve) => {
			probe.close(() => resolve());
		});
		for (const host of [
			"0.0.0.0",
			"::",
			"::1",
			"localhost",
			"127.0.0.2",
			"192.168.1.20",
			"",
		]) {
			const options = optionsFor(world, gateway, {});
			const attempt = startHttpServer({
				...options,
				config: {
					...options.config,
					port,
					host: host as unknown as "127.0.0.1",
				},
			});
			await expect(attempt).rejects.toBeInstanceOf(HttpError);
			await expect(attempt).rejects.toMatchObject({ code: "INVALID_BIND" });
		}
		const refused = await rawExchange(port, ["GET / HTTP/1.1\r\n\r\n"]);
		expect(refused).toBe("");
	});

	it("listens on 127.0.0.1 and no other interface", async () => {
		const stack = await startStack();
		const external = Object.values(networkInterfaces())
			.flat()
			.filter((entry) => entry?.family === "IPv4" && entry.internal === false)
			.map((entry) => entry?.address ?? "");
		const reachable: string[] = [];
		for (const address of external) {
			const accepted = await new Promise<boolean>((resolve) => {
				const socket = connect({ host: address, port: stack.port });
				socket.setTimeout(1_500);
				socket.on("connect", () => {
					socket.destroy();
					resolve(true);
				});
				socket.on("timeout", () => {
					socket.destroy();
					resolve(false);
				});
				socket.on("error", () => resolve(false));
			});
			if (accepted) reachable.push(address);
		}
		expect(stack.running.host).toBe("127.0.0.1");
		expect(stack.port).toBeGreaterThan(0);
		expect(reachable).toEqual([]);
	});

	it("rejects invalid ports, byte caps, origin lists and profiles", async () => {
		const world = await createWorld();
		const upstream = await startUpstream();
		const gateway = makeGateway(world, upstream.url);
		const base = optionsFor(world, gateway, {});
		const bad: Array<Partial<RuntimeConfig>> = [
			{ port: -1 },
			{ port: 65_536 },
			{ port: 1.5 },
			{ maxMessageBytes: 0 },
			{ maxMessageBytes: 1.5 },
			{ allowedOrigins: ["*"] },
			{ allowedOrigins: ["null"] },
			{ allowedOrigins: ["http://127.0.0.1:7777/"] },
			{ allowedOrigins: ["HTTP://Evil.test"] },
			{
				allowedOrigins: Array.from(
					{ length: 65 },
					(_, index) => `http://h${index}.test`,
				),
			},
			{ httpTokenFile: "relative/http.token" },
		];
		for (const over of bad) {
			await expect(
				startHttpServer({ ...base, config: { ...base.config, ...over } }),
			).rejects.toMatchObject({ code: "INVALID_CONFIG" });
		}
		await expect(
			startHttpServer({
				...base,
				profile: { ...base.profile, revision: "1999-01-01" as never },
			}),
		).rejects.toMatchObject({ code: "INVALID_CONFIG" });
	});

	it("fails closed when the bearer token file is weak, missing or readable by others", async () => {
		const world = await createWorld();
		const upstream = await startUpstream();
		const gateway = makeGateway(world, upstream.url);
		const base = optionsFor(world, gateway, {});
		const dir = mkdtempSync(join(tmpdir(), "aegis-10-02-token-"));
		tempDirs.push(dir);
		const short = writeTokenFile(dir, "short.token", `${"a1".repeat(10)}\n`);
		const repeated = writeTokenFile(dir, "repeat.token", `${"a".repeat(64)}\n`);
		const spaced = writeTokenFile(dir, "space.token", `${token} ${token}\n`);
		const open = join(dir, "open.token");
		writeFileSync(open, `${token}\n`, { mode: 0o644 });
		if (process.platform === "win32") {
			execFileSync("C:\\Windows\\System32\\icacls.exe", [
				open,
				"/grant",
				"*S-1-1-0:R",
			]);
		}
		for (const [path, code] of [
			[short, "TOKEN_WEAK"],
			[repeated, "TOKEN_WEAK"],
			[spaced, "TOKEN_WEAK"],
			[open, "TOKEN_UNAVAILABLE"],
			[join(dir, "missing.token"), "TOKEN_UNAVAILABLE"],
		] as const) {
			const attempt = startHttpServer({
				...base,
				config: { ...base.config, httpTokenFile: path },
			});
			await expect(attempt).rejects.toMatchObject({ code });
			await expect(attempt).rejects.not.toThrow(token);
		}
	});
});

describe("10-02 bearer authentication", () => {
	it("answers 401 for missing or wrong bearers with and without an Origin", async () => {
		const stack = await startStack();
		const call = modernCall(1, "echo");
		const flipped = `${token.slice(0, -1)}${token.endsWith("A") ? "B" : "A"}`;
		const attempts: Array<{ auth: string | null; origin?: string }> = [
			{ auth: null },
			{ auth: null, origin: ALLOWED_ORIGIN },
			{ auth: "" },
			{ auth: "Bearer" },
			{ auth: "Bearer " },
			{ auth: `Basic ${token}` },
			{ auth: `Bearer ${flipped}` },
			{ auth: `Bearer ${token.slice(0, 20)}` },
			{ auth: `Bearer ${token}x` },
			{ auth: `Bearer  ${token}` },
			{ auth: `Bearer ${SECRET_MARKER}`, origin: ALLOWED_ORIGIN },
		];
		for (const attempt of attempts) {
			const reply = await send(stack.port, {
				headers: {
					...call.headers,
					...(attempt.origin === undefined ? {} : { Origin: attempt.origin }),
				},
				body: call.body,
				auth: attempt.auth,
			});
			expect(reply.status).toBe(401);
			expect(reply.headers["www-authenticate"]).toBe("Bearer");
			expect(errorOf(reply).message).toBe("authentication required");
			expect(leaksSecrets(reply)).toBe(false);
		}
		expect(stack.upstream.received).toHaveLength(0);
		const state = await stack.world.repo.loadContext(CONTEXT_ID);
		expect(state.contextVersion).toBe(0);
	});

	it("never lets an allowed Origin stand in for a bearer", async () => {
		const stack = await startStack();
		const call = modernCall(1, "echo");
		const anonymous = await send(stack.port, {
			headers: { ...call.headers, Origin: ALLOWED_ORIGIN },
			body: call.body,
			auth: null,
		});
		const authenticated = await send(stack.port, {
			headers: { ...call.headers, Origin: ALLOWED_ORIGIN },
			body: call.body,
		});
		expect(anonymous.status).toBe(401);
		expect(authenticated.status).toBe(200);
		expect(
			authenticated.headers["access-control-allow-origin"],
		).toBeUndefined();
		expect(stack.upstream.received).toHaveLength(1);
	});

	it("compares bearers exactly, per scheme case, and never against a prefix", () => {
		expect(verifyBearer(`Bearer ${token}`, token)).toBe(true);
		expect(verifyBearer(`bearer ${token}`, token)).toBe(true);
		expect(verifyBearer(`BEARER ${token}`, token)).toBe(true);
		expect(verifyBearer(undefined, token)).toBe(false);
		expect(verifyBearer("", token)).toBe(false);
		expect(verifyBearer(token, token)).toBe(false);
		expect(verifyBearer(`Bearer ${token} `, token)).toBe(false);
		expect(verifyBearer(`Bearer ${token}\t`, token)).toBe(false);
		expect(verifyBearer(`Bearer ${token.toUpperCase()}`, token)).toBe(false);
		expect(verifyBearer(`Bearer ${token.slice(1)}`, token)).toBe(false);
		expect(verifyBearer(`Bearer ${"A".repeat(5_000)}`, token)).toBe(false);
	});

	it("rejects a repeated Authorization header instead of picking one", async () => {
		const stack = await startStack();
		const call = modernCall(1, "echo");
		const lines = [
			"POST /mcp HTTP/1.1",
			`Host: 127.0.0.1:${stack.port}`,
			"Authorization: Bearer wrong",
			`Authorization: Bearer ${token}`,
			"Content-Type: application/json",
			`Mcp-Method: tools/call`,
			`Content-Length: ${Buffer.byteLength(call.body)}`,
			"Connection: close",
			"",
			call.body,
		];
		const text = await rawExchange(stack.port, [lines.join("\r\n")]);
		expect(text.startsWith("HTTP/1.1 400")).toBe(true);
		expect(stack.upstream.received).toHaveLength(0);
	});
});

describe("10-02 Origin and Host allowlists", () => {
	it("allows an absent Origin and the exact allowlisted Origin with a bearer", async () => {
		const stack = await startStack();
		const call = modernCall(1, "echo");
		const absent = await send(stack.port, { ...call });
		const listed = await send(stack.port, {
			headers: { ...call.headers, Origin: ALLOWED_ORIGIN },
			body: modernCall(2, "echo").body,
		});
		expect(absent.status).toBe(200);
		expect(listed.status).toBe(200);
		expect(
			Object.keys(listed.headers).some((name) =>
				name.startsWith("access-control"),
			),
		).toBe(false);
	});

	it("answers 403 for null, wildcard, empty and unlisted Origins even with a valid bearer", async () => {
		const stack = await startStack();
		const call = modernCall(1, "echo");
		for (const origin of [
			"null",
			"*",
			"",
			"http://evil.test",
			"http://127.0.0.1:7778",
			"https://127.0.0.1:7777",
			"HTTP://127.0.0.1:7777",
			`${ALLOWED_ORIGIN}/`,
			`${ALLOWED_ORIGIN}, http://evil.test`,
		]) {
			const reply = await send(stack.port, {
				headers: { ...call.headers, Origin: origin },
				body: call.body,
			});
			expect(reply.status).toBe(403);
			expect(errorOf(reply).message).toBe("origin is not allowed");
			expect(leaksSecrets(reply)).toBe(false);
		}
		expect(stack.upstream.received).toHaveLength(0);
	});

	it("answers 403 for any Host that is not 127.0.0.1:<port> or localhost:<port>", async () => {
		const stack = await startStack();
		const call = modernCall(1, "echo");
		for (const authority of [
			"evil.test",
			`evil.test:${stack.port}`,
			"127.0.0.1",
			"127.0.0.1:1",
			`127.0.0.2:${stack.port}`,
			`localhost.evil.test:${stack.port}`,
			`[::1]:${stack.port}`,
			`127.0.0.1:${stack.port}.evil.test`,
		]) {
			const reply = await send(stack.port, { ...call, authority });
			expect(reply.status).toBe(403);
			expect(errorOf(reply).message).toBe("host is not allowed");
		}
		const named = await send(stack.port, {
			...call,
			authority: `localhost:${stack.port}`,
		});
		const numeric = await send(stack.port, {
			...modernCall(2, "echo"),
			authority: `127.0.0.1:${stack.port}`,
		});
		expect(named.status).toBe(200);
		expect(numeric.status).toBe(200);
		const missing = await rawExchange(stack.port, [
			`POST /mcp HTTP/1.0\r\nAuthorization: Bearer ${token}\r\nContent-Length: 0\r\n\r\n`,
		]);
		expect(missing.startsWith("HTTP/1.1 403")).toBe(true);
	});
});

describe("10-02 method gate", () => {
	it("answers 405 with Allow: POST on the modern endpoint", async () => {
		const stack = await startStack();
		for (const method of ["GET", "DELETE", "PUT", "PATCH", "OPTIONS", "HEAD"]) {
			const reply = await send(stack.port, { method });
			expect(reply.status).toBe(405);
			expect(reply.headers.allow).toBe("POST");
			expect(reply.headers["access-control-allow-origin"]).toBeUndefined();
		}
		const anonymous = await send(stack.port, { method: "GET", auth: null });
		expect(anonymous.status).toBe(401);
		expect(anonymous.headers.allow).toBeUndefined();
	});

	it("answers 404 for any path other than /mcp", async () => {
		const stack = await startStack();
		for (const path of ["/", "/mcp/", "/mcp?x=1", "/MCP", "/api/approvals"]) {
			const reply = await send(stack.port, { path, ...modernCall(1, "echo") });
			expect(reply.status).toBe(404);
		}
		expect(stack.upstream.received).toHaveLength(0);
	});

	it("serves legacy GET with 405 and DELETE against bound sessions only", async () => {
		const sessions = new LegacySessionRegistry();
		sessions.bind("session-own", SERVER, PRINCIPAL);
		sessions.bind("session-foreign", SERVER, "principal-other");
		const stack = await startStack({ era: LEGACY, sessions });
		const get = await send(stack.port, { method: "GET" });
		const noSession = await send(stack.port, { method: "DELETE" });
		const foreign = await send(stack.port, {
			method: "DELETE",
			headers: { "Mcp-Session-Id": "session-foreign" },
		});
		const own = await send(stack.port, {
			method: "DELETE",
			headers: { "Mcp-Session-Id": "session-own" },
		});
		const replay = await send(stack.port, {
			method: "DELETE",
			headers: { "Mcp-Session-Id": "session-own" },
		});
		expect(get.status).toBe(405);
		expect(get.headers.allow).toBe("POST, DELETE");
		expect(noSession.status).toBe(400);
		expect(foreign.status).toBe(404);
		expect(own.status).toBe(204);
		expect(replay.status).toBe(404);
		expect(sessions.has("session-foreign")).toBe(true);
	});
});

describe("10-02 bounded request reading", () => {
	it("accepts a message of exactly the byte cap and rejects one byte more", async () => {
		const stack = await startStack({ maxMessageBytes: 4_096 });
		const envelope = (padding: number): string =>
			rpc(1, "tools/call", {
				name: "echo",
				arguments: { text: "x".repeat(padding) },
				_meta: { [META_KEY]: MODERN },
			});
		const base = Buffer.byteLength(envelope(0));
		const exact = envelope(4_096 - base);
		const over = envelope(4_096 - base + 1);
		const fits = await send(stack.port, {
			headers: modernHeaders("tools/call", "echo"),
			body: exact,
		});
		const spills = await send(stack.port, {
			headers: modernHeaders("tools/call", "echo"),
			body: over,
		});
		expect(Buffer.byteLength(exact)).toBe(4_096);
		expect(fits.status).toBe(200);
		expect(spills.status).toBe(413);
		expect(errorOf(spills).message).toBe("message exceeds the byte cap");
		expect(stack.upstream.received).toHaveLength(1);
	});

	it("caps a configured limit above 1 MiB at 1 MiB from the Content-Length alone", async () => {
		const stack = await startStack({ maxMessageBytes: 8 * 1_048_576 });
		const text = await rawExchange(stack.port, [
			[
				"POST /mcp HTTP/1.1",
				`Host: 127.0.0.1:${stack.port}`,
				`Authorization: Bearer ${token}`,
				"Content-Type: application/json",
				`Content-Length: ${HTTP_MAX_BODY_BYTES + 1}`,
				"Connection: close",
				"",
				"",
			].join("\r\n"),
		]);
		expect(HTTP_MAX_BODY_BYTES).toBe(1_048_576);
		expect(text.startsWith("HTTP/1.1 413")).toBe(true);
		expect(stack.upstream.received).toHaveLength(0);
	});

	it("stops a chunked body that exceeds the cap without a Content-Length", async () => {
		const stack = await startStack({ maxMessageBytes: 4_096 });
		const chunk = "y".repeat(1_500);
		const piece = `${chunk.length.toString(16)}\r\n${chunk}\r\n`;
		const text = await rawExchange(stack.port, [
			[
				"POST /mcp HTTP/1.1",
				`Host: 127.0.0.1:${stack.port}`,
				`Authorization: Bearer ${token}`,
				"Content-Type: application/json",
				"Transfer-Encoding: chunked",
				"Connection: close",
				"",
				"",
			].join("\r\n"),
			piece,
			piece,
			piece,
			"0\r\n\r\n",
		]);
		expect(text.startsWith("HTTP/1.1 413")).toBe(true);
		expect(stack.upstream.received).toHaveLength(0);
	});

	it("answers 431 for request headers above 16 KiB", async () => {
		const stack = await startStack();
		const text = await rawExchange(stack.port, [
			[
				"POST /mcp HTTP/1.1",
				`Host: 127.0.0.1:${stack.port}`,
				`Authorization: Bearer ${token}`,
				`X-Padding: ${"p".repeat(17_000)}`,
				"Content-Length: 0",
				"",
				"",
			].join("\r\n"),
		]);
		expect(text.startsWith("HTTP/1.1 431")).toBe(true);
		expect(stack.upstream.received).toHaveLength(0);
	});

	it("refuses non-JSON and compressed bodies with 415", async () => {
		const stack = await startStack();
		const call = modernCall(1, "echo");
		const types = [
			"text/plain",
			"application/x-www-form-urlencoded",
			"application/json; charset=utf-16",
			"application/jsonx",
		];
		for (const type of types) {
			const reply = await send(stack.port, {
				headers: { ...call.headers, "Content-Type": type },
				body: call.body,
			});
			expect(reply.status).toBe(415);
		}
		const encoded = await send(stack.port, {
			headers: { ...call.headers, "Content-Encoding": "gzip" },
			body: call.body,
		});
		const missing = await send(stack.port, {
			headers: { "Mcp-Method": "tools/call" },
			body: call.body,
		});
		const charset = await send(stack.port, {
			headers: {
				...call.headers,
				"Content-Type": "application/json; charset=utf-8",
			},
			body: call.body,
		});
		expect(encoded.status).toBe(415);
		expect(missing.status).toBe(415);
		expect(charset.status).toBe(200);
	});
});

describe("10-02 bounded JSON-RPC parsing", () => {
	const headers = modernHeaders("tools/call", "echo");

	it("answers 400 with a fixed parse error for malformed or non-UTF-8 bodies", async () => {
		const stack = await startStack();
		const bodies: Array<string | Uint8Array> = [
			"",
			"{",
			`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"${SECRET_MARKER}`,
			new Uint8Array([0x7b, 0xff, 0xfe, 0x7d]),
			new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d]),
		];
		for (const body of bodies) {
			const reply = await send(stack.port, { headers, body });
			expect(reply.status).toBe(400);
			expect(errorOf(reply).code).toBe(-32700);
			expect((parse(reply) as { id: unknown }).id).toBeNull();
			expect(leaksSecrets(reply)).toBe(false);
		}
		expect(stack.upstream.received).toHaveLength(0);
	});

	it("rejects wrong JSON-RPC versions, batches, duplicate keys and bad envelopes", async () => {
		const stack = await startStack();
		const cases: Array<[string, number, string]> = [
			[
				`{"jsonrpc":"1.0","id":1,"method":"tools/call","params":{}}`,
				-32600,
				"jsonrpc member must be the string 2.0",
			],
			[
				`{"id":1,"method":"tools/call","params":{}}`,
				-32600,
				"jsonrpc member must be the string 2.0",
			],
			[
				`{"jsonrpc":2,"id":1,"method":"tools/call","params":{}}`,
				-32600,
				"jsonrpc member must be the string 2.0",
			],
			[
				`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}]`,
				-32600,
				"JSON-RPC batches are not supported",
			],
			[
				`{"jsonrpc":"2.0","id":1,"id":2,"method":"tools/call","params":{}}`,
				-32600,
				"message repeats an object key",
			],
			[
				`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo","name":"nuke"}}`,
				-32600,
				"message repeats an object key",
			],
			[
				`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":"${SECRET_MARKER}"}`,
				-32602,
				"params must be an object",
			],
			[
				`{"jsonrpc":"2.0","id":1,"method":"","params":{}}`,
				-32600,
				"method must be a bounded non-empty string",
			],
			[
				`{"jsonrpc":"2.0","id":1,"method":7,"params":{}}`,
				-32600,
				"method must be a bounded non-empty string",
			],
			[
				`{"jsonrpc":"2.0","id":1.5,"method":"tools/call","params":{}}`,
				-32600,
				"id must be a bounded string or a safe integer",
			],
			[
				`{"jsonrpc":"2.0","id":{"a":1},"method":"tools/call","params":{}}`,
				-32600,
				"id must be a bounded string or a safe integer",
			],
			[
				`{"jsonrpc":"2.0","id":1,"result":{}}`,
				-32600,
				"message kind is not permitted in this direction",
			],
			[
				`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{},"principalId":"x"}`,
				-32600,
				"message is not a single JSON-RPC object",
			],
			[`"${SECRET_MARKER}"`, -32600, "message is not a single JSON-RPC object"],
		];
		for (const [body, code, message] of cases) {
			// Each refill window yields one token, so the burst cap never interferes.
			stack.world.clock.advance(1_000);
			const reply = await send(stack.port, { headers, body });
			expect(reply.status).toBe(400);
			expect(errorOf(reply)).toEqual({ code, message });
			expect(leaksSecrets(reply)).toBe(false);
		}
		expect(stack.upstream.received).toHaveLength(0);
	});

	it("answers JSON-RPC errors with 200 for unknown methods and invalid tool parameters", async () => {
		const stack = await startStack();
		const unknown = await send(stack.port, {
			headers: modernHeaders("tools/list"),
			body: rpc(1, "tools/list", { _meta: { [META_KEY]: MODERN } }),
		});
		const params = (value: { [key: string]: JsonValue }): string =>
			rpc(2, "tools/call", { ...value, _meta: { [META_KEY]: MODERN } });
		const invalid: Array<{ [key: string]: JsonValue }> = [
			{},
			{ name: 7 },
			{ name: "" },
			{ name: "x".repeat(257) },
			{ name: "echo", arguments: [1, 2] },
			{ name: "echo", arguments: "text" },
			{ name: "echo", arguments: null },
		];
		expect(unknown.status).toBe(200);
		expect(errorOf(unknown).code).toBe(-32601);
		for (const value of invalid) {
			const reply = await send(stack.port, { headers, body: params(value) });
			expect(reply.status).toBe(200);
			expect(errorOf(reply).code).toBe(-32602);
			expect((parse(reply) as { id: unknown }).id).toBe(2);
		}
		expect(stack.upstream.received).toHaveLength(0);
	});

	it("acknowledges notifications with 202 and no body or upstream call", async () => {
		const stack = await startStack();
		const reply = await send(stack.port, {
			headers,
			body: JSON.stringify({
				jsonrpc: "2.0",
				method: "notifications/initialized",
			}),
		});
		expect(reply.status).toBe(202);
		expect(reply.text).toBe("");
		expect(stack.upstream.received).toHaveLength(0);
	});

	it("rejects a request id that is still in flight", async () => {
		const stack = await startStack({ upstreamHold: true });
		const first = send(stack.port, modernCall(5, "echo"));
		await vi.waitFor(() => expect(stack.upstream.received).toHaveLength(1));
		const duplicate = await send(stack.port, modernCall(5, "echo"));
		stack.upstream.release();
		const done = await first;
		const reused = await send(stack.port, modernCall(5, "echo"));
		expect(duplicate.status).toBe(400);
		expect(errorOf(duplicate).message).toBe("request id is already active");
		expect(done.status).toBe(200);
		expect(reused.status).toBe(200);
		expect(stack.upstream.received).toHaveLength(2);
	});
});

describe("10-02 routing through gateway.dispatch", () => {
	it("returns the upstream result for the pinned server and bound context", async () => {
		const stack = await startStack();
		const call = modernCall(11, "echo", { text: "hello" });
		const reply = await send(stack.port, call);
		const state = await stack.world.repo.loadContext(CONTEXT_ID);
		expect(reply.status).toBe(200);
		expect(reply.headers["content-type"]).toBe(
			"application/json; charset=utf-8",
		);
		expect(reply.headers["cache-control"]).toBe("no-store");
		expect(reply.headers["x-content-type-options"]).toBe("nosniff");
		expect(parse(reply)).toEqual({ jsonrpc: "2.0", id: 11, result: OK_RESULT });
		expect(stack.upstream.received).toHaveLength(1);
		expect(stack.upstream.received[0]).toMatchObject({
			serverId: SERVER,
			method: "tools/call",
			name: "echo",
			arguments: { text: "hello" },
		});
		expect(state.contextVersion).toBe(1);
	});

	it("ignores principal, context and server fields supplied in the body", async () => {
		const stack = await startStack();
		const call = modernCall(
			12,
			"echo",
			{ text: "x" },
			{
				principalId: "attacker",
				contextId: OTHER_CONTEXT_ID,
				serverId: "evil",
				tainted: false,
				trustState: "CLEAN",
				contextVersion: 99,
			},
		);
		const reply = await send(stack.port, {
			...call,
			headers: {
				...call.headers,
				"X-Principal-Id": "attacker",
				"X-Context-Id": OTHER_CONTEXT_ID,
			},
		});
		const bound = await stack.world.repo.loadContext(CONTEXT_ID);
		const other = await stack.world.repo.loadContext(OTHER_CONTEXT_ID);
		expect(reply.status).toBe(200);
		expect(stack.upstream.received[0]?.serverId).toBe(SERVER);
		expect(bound.contextVersion).toBe(1);
		expect(bound.principalId).toBe(PRINCIPAL);
		expect(other.contextVersion).toBe(0);
	});

	it("maps resources/read and prompts/get onto the gateway", async () => {
		const stack = await startStack();
		const read = await send(stack.port, {
			headers: modernHeaders("resources/read", RESOURCE_URI),
			body: rpc(21, "resources/read", {
				uri: RESOURCE_URI,
				_meta: { [META_KEY]: MODERN },
			}),
		});
		const prompt = await send(stack.port, {
			headers: modernHeaders("prompts/get", "summarize"),
			body: rpc(22, "prompts/get", {
				name: "summarize",
				arguments: { style: "short" },
				_meta: { [META_KEY]: MODERN },
			}),
		});
		expect(read.status).toBe(200);
		expect(prompt.status).toBe(200);
		expect(
			stack.upstream.received.map((item) => [item.method, item.name]),
		).toEqual([
			["resources/read", RESOURCE_URI],
			["prompts/get", "summarize"],
		]);
	});

	it("replies with fixed sanitized errors for denials, approvals and upstream failures", async () => {
		const stack = await startStack();
		const denied = await send(
			stack.port,
			modernCall(31, "nuke", { target: SECRET_MARKER }),
		);
		const unlisted = await send(
			stack.port,
			modernCall(32, "not_in_policy", { target: SECRET_MARKER }),
		);
		const tainted = await startStack({
			context: baseContext({ trustState: "TAINTED_EXTERNAL", tainted: true }),
		});
		const approval = await send(
			tainted.port,
			modernCall(33, "send_http", { to: SECRET_MARKER }),
		);
		const dead = await startStack({
			upstreamUrl: `http://127.0.0.1:${await closedLoopbackPort()}/mcp`,
		});
		const failed = await send(
			dead.port,
			modernCall(34, "echo", { text: SECRET_MARKER }),
		);
		expect(denied.status).toBe(200);
		expect(errorOf(denied)).toEqual({
			code: -32003,
			message: "request denied by policy",
		});
		expect(errorOf(unlisted).code).toBe(-32003);
		expect(errorOf(approval)).toEqual({
			code: -32003,
			message: "approval required",
		});
		expect(errorOf(failed)).toEqual({
			code: -32603,
			message: "upstream call was not sent",
		});
		for (const reply of [denied, unlisted, approval, failed]) {
			expect(leaksSecrets(reply)).toBe(false);
			expect(reply.text).not.toMatch(
				/ECONNREFUSED|127\.0\.0\.1|nuke|GatewayError/,
			);
		}
		expect(stack.upstream.received).toHaveLength(0);
		expect(tainted.upstream.received).toHaveLength(0);
	});
});

describe("10-02 protocol era comes from the reviewed profile", () => {
	it("serves the modern profile only for matching headers and body metadata", async () => {
		const stack = await startStack();
		const call = modernCall(41, "echo");
		const ok = await send(stack.port, call);
		const lowered = await send(stack.port, {
			headers: { ...call.headers, "MCP-Protocol-Version": LEGACY },
			body: modernCall(42, "echo").body,
		});
		const bothLegacy = await send(stack.port, {
			headers: { ...call.headers, "MCP-Protocol-Version": LEGACY },
			body: rpc(43, "tools/call", {
				name: "echo",
				arguments: {},
				_meta: { [META_KEY]: LEGACY },
			}),
		});
		const noMeta = await send(stack.port, {
			headers: { ...call.headers, "MCP-Protocol-Version": LEGACY },
			body: rpc(44, "tools/call", { name: "echo", arguments: {} }),
		});
		const noHeader = await send(stack.port, {
			headers: JSON_HEADERS,
			body: modernCall(45, "echo").body,
		});
		const wrongName = await send(stack.port, {
			headers: modernHeaders("tools/call", "nuke"),
			body: modernCall(46, "echo").body,
		});
		const wrongMethod = await send(stack.port, {
			headers: modernHeaders("resources/read", "echo"),
			body: modernCall(47, "echo").body,
		});
		const upper = await send(stack.port, {
			headers: { ...call.headers, "MCP-Protocol-Version": "2026-07-28.0" },
			body: modernCall(48, "echo").body,
		});
		expect(ok.status).toBe(200);
		for (const reply of [
			lowered,
			noMeta,
			noHeader,
			wrongName,
			wrongMethod,
			upper,
		]) {
			expect(reply.status).toBe(400);
			expect(errorOf(reply).code).toBe(-32020);
		}
		expect(bothLegacy.status).toBe(400);
		expect(errorOf(bothLegacy).code).toBe(-32022);
		expect(stack.upstream.received).toHaveLength(1);
	});

	it("never serves the legacy era to a modern profile or the modern era to a legacy profile", async () => {
		const modern = await startStack();
		const legacy = await startStack({ era: LEGACY });
		const legacyBody = rpc(51, "tools/call", { name: "echo", arguments: {} });
		const downgrade = await send(modern.port, {
			headers: { ...JSON_HEADERS, "MCP-Protocol-Version": LEGACY },
			body: legacyBody,
		});
		const upgrade = await send(legacy.port, {
			headers: { ...JSON_HEADERS, "MCP-Protocol-Version": MODERN },
			body: legacyBody,
		});
		const junk = await send(legacy.port, {
			headers: { ...JSON_HEADERS, "MCP-Protocol-Version": "1999-01-01" },
			body: legacyBody,
		});
		const served = await send(legacy.port, {
			headers: { ...JSON_HEADERS, "MCP-Protocol-Version": LEGACY },
			body: legacyBody,
		});
		const unversioned = await send(legacy.port, {
			headers: JSON_HEADERS,
			body: rpc(52, "tools/call", { name: "echo", arguments: {} }),
		});
		expect(downgrade.status).toBe(400);
		expect(upgrade.status).toBe(400);
		expect(junk.status).toBe(400);
		expect(served.status).toBe(200);
		expect(unversioned.status).toBe(200);
		expect(modern.upstream.received).toHaveLength(0);
		expect(legacy.upstream.received).toHaveLength(2);
	});

	it("binds an optional legacy session to the server and principal", async () => {
		const sessions = new LegacySessionRegistry();
		sessions.bind("session-own", SERVER, PRINCIPAL);
		sessions.bind("session-foreign", SERVER, "principal-other");
		const stack = await startStack({ era: LEGACY, sessions });
		const body = rpc(61, "tools/call", { name: "echo", arguments: {} });
		const base = { ...JSON_HEADERS, "MCP-Protocol-Version": LEGACY };
		const own = await send(stack.port, {
			headers: { ...base, "Mcp-Session-Id": "session-own" },
			body,
		});
		const foreign = await send(stack.port, {
			headers: { ...base, "Mcp-Session-Id": "session-foreign" },
			body: rpc(62, "tools/call", { name: "echo", arguments: {} }),
		});
		const unknown = await send(stack.port, {
			headers: { ...base, "Mcp-Session-Id": "session-nope" },
			body: rpc(63, "tools/call", { name: "echo", arguments: {} }),
		});
		expect(own.status).toBe(200);
		expect(foreign.status).toBe(404);
		expect(unknown.status).toBe(404);
		expect(stack.upstream.received).toHaveLength(1);
	});
});

describe("10-02 per-principal rate limit", () => {
	it("allows a burst of 8, then answers 429 with Retry-After until tokens refill", async () => {
		const stack = await startStack();
		const replies: Reply[] = [];
		for (let index = 0; index < HTTP_RATE_BURST + 1; index += 1) {
			replies.push(
				await send(stack.port, { headers: JSON_HEADERS, body: "{" }),
			);
		}
		const limited = replies[HTTP_RATE_BURST];
		expect(HTTP_RATE_BURST).toBe(8);
		expect(
			replies.slice(0, HTTP_RATE_BURST).map((reply) => reply.status),
		).toEqual(Array(HTTP_RATE_BURST).fill(400));
		expect(limited?.status).toBe(429);
		expect(limited?.headers["retry-after"]).toBe("1");
		expect(limited === undefined ? "" : errorOf(limited).message).toBe(
			"rate limit exceeded",
		);
		stack.world.clock.advance(999);
		const early = await send(stack.port, { headers: JSON_HEADERS, body: "{" });
		stack.world.clock.advance(1_000);
		const later = await send(stack.port, { headers: JSON_HEADERS, body: "{" });
		expect(early.status).toBe(429);
		expect(later.status).toBe(400);
	});

	it("does not charge unauthenticated or disallowed requests to the principal", async () => {
		const stack = await startStack();
		for (let index = 0; index < 30; index += 1) {
			await send(stack.port, {
				auth: "Bearer nope",
				headers: JSON_HEADERS,
				body: "{",
			});
			await send(stack.port, {
				headers: { ...JSON_HEADERS, Origin: "http://evil.test" },
				body: "{",
			});
		}
		const statuses: number[] = [];
		for (let index = 0; index < HTTP_RATE_BURST; index += 1) {
			statuses.push(
				(await send(stack.port, { headers: JSON_HEADERS, body: "{" })).status,
			);
		}
		expect(statuses).toEqual(Array(HTTP_RATE_BURST).fill(400));
	});
});

describe("10-02 server lifecycle", () => {
	it("stops accepting connections after close and closes idempotently", async () => {
		const stack = await startStack();
		const before = await send(stack.port, modernCall(71, "echo"));
		await stack.running.close();
		await stack.running.close();
		const after = await rawExchange(stack.port, ["GET / HTTP/1.1\r\n\r\n"]);
		expect(before.status).toBe(200);
		expect(after).toBe("");
	});
});

describe("10-02 canonical arguments", () => {
	it("forwards the gateway's canonical argument form regardless of key order", async () => {
		const stack = await startStack();
		const reordered = rpc(81, "tools/call", {
			_meta: { [META_KEY]: MODERN },
			arguments: { b: 2, a: 1 },
			name: "echo",
		});
		const reply = await send(stack.port, {
			headers: modernHeaders("tools/call", "echo"),
			body: reordered,
		});
		const forwarded = stack.upstream.received[0]?.arguments;
		expect(reply.status).toBe(200);
		expect(forwarded).toEqual({ a: 1, b: 2 });
		expect(Object.keys(forwarded as object)).toEqual(["a", "b"]);
	});
});
