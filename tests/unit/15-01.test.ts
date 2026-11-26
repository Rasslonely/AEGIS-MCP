import { createHash, randomBytes } from "node:crypto";
import {
	mkdirSync,
	mkdtempSync,
	rmSync,
	symlinkSync,
	writeFileSync,
} from "node:fs";
import { request as httpRequest } from "node:http";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import type { PolicyProfile } from "../../packages/core/src/artifacts.js";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import type {
	AgentExecutionContext,
	Clock,
	Invocation,
	JsonValue,
} from "../../packages/core/src/contracts.js";
import {
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	signDomainPayload,
	verifyDomainPayload,
} from "../../packages/core/src/crypto.js";
import {
	type VerifiedPolicy,
	verifyPolicyProfile,
} from "../../packages/core/src/policy.js";
import {
	ApprovalQueue,
	ApprovalQueueError,
	type ApprovalQueueErrorCode,
	createApprovalQueue,
} from "../../packages/host/src/approval-queue.js";
import {
	ApprovalIssuer,
	decodeApprovalToken,
	SqliteApprovalLedger,
} from "../../packages/host/src/approvals.js";
import {
	CONSOLE_CSP,
	ControlApiError,
	type ControlApiServer,
	createControlApiServer,
	resolveConsolePort,
} from "../../packages/host/src/control-api.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	acquireLease,
	renewLease,
	SqliteStateRepository,
	type WriterLease,
} from "../../packages/host/src/store.js";

/* ------------------------------------------------------------------ */
/* Real-resource harness: temp-file SQLite, real Ed25519 keys, real    */
/* signed policy, real loopback HTTP listener. Nothing is mocked.      */
/* ------------------------------------------------------------------ */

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
const TTL_MS = 30_000;
const LOOPBACK = "127.0.0.1";

const iso = (ms: number): string => new Date(ms).toISOString();
const hex = (n: number): string => n.toString(16).padStart(64, "0");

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
const tempDirs: string[] = [];
const servers: ControlApiServer[] = [];

afterEach(async () => {
	for (const server of servers.splice(0)) await server.close();
	for (const db of openDbs.splice(0)) {
		if (db.isOpen) db.close();
	}
	for (const dir of tempDirs.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

interface Keys {
	approvalSpki: Uint8Array;
	approvalKeyId: string;
	approvalKey: CryptoKey;
	policy: VerifiedPolicy;
}

let keys: Keys;

function unsignedProfile(keyId: string): Omit<PolicyProfile, "signature"> {
	return {
		schemaVersion: 1,
		profileId: "profile-control",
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
		keyId,
	};
}

beforeAll(async () => {
	const operatorPair = await generateEd25519KeyPair();
	const operatorSpki = await exportPublicKeySpki(operatorPair.publicKey);
	const operatorKeyId = await computeKeyId(operatorSpki);
	const approvalPair = await generateEd25519KeyPair();
	const approvalSpki = await exportPublicKeySpki(approvalPair.publicKey);
	const unsigned = unsignedProfile(operatorKeyId);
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
	keys = {
		approvalSpki,
		approvalKeyId: await computeKeyId(approvalSpki),
		approvalKey: approvalPair.privateKey,
		policy: verdict.policy,
	};
});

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

function invocationFor(args: JsonValue = SEND_ARGS): Invocation {
	return {
		requestId: 7,
		contextId: CONTEXT_ID,
		serverId: SERVER,
		method: "tools/call",
		name: "send_http",
		arguments: args,
		catalogDigest: CATALOG,
		approvalToken: null,
	};
}

interface World {
	clock: TestClock;
	db: DatabaseSync;
	lease: WriterLease;
	queue: ApprovalQueue;
	dir: string;
}

/**
 * Advances the clock the way a live host does: in steps shorter than the
 * writer lease, renewing the lease at each step. A single long jump would let
 * the 10 s lease lapse, and token issuance then fails closed.
 */
function advanceRenewingLease(world: World, ms: number): void {
	const step = 5_000;
	let remaining = ms;
	while (remaining > 0) {
		const chunk = Math.min(step, remaining);
		world.clock.advance(chunk);
		remaining -= chunk;
		renewLease(world.db, world.clock, world.lease);
	}
}

async function createWorld(withIssuer = true): Promise<World> {
	const dir = mkdtempSync(join(tmpdir(), "aegis-15-01-"));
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
		signer: { keyId: keys.approvalKeyId, privateKey: keys.approvalKey },
		ledger: new SqliteApprovalLedger(db, clock, provider),
		repository,
		policy: keys.policy,
		catalog: { currentDigest: async () => CATALOG },
	});
	const queue = createApprovalQueue({
		db,
		clock,
		random: secureRandom,
		issuer: withIssuer ? issuer : undefined,
	});
	return { clock, db, lease, queue, dir };
}

const bearer = base64urlEncode(secureRandom(32));

interface Stack {
	world: World;
	server: ControlApiServer;
	port: number;
	csrf: string;
	staticDir: string;
}

interface StackOptions {
	maxSubscribers?: number;
	maxBufferedBytes?: number;
	withIssuer?: boolean;
}

async function startStack(options: StackOptions = {}): Promise<Stack> {
	const world = await createWorld(options.withIssuer ?? true);
	const staticDir = join(world.dir, "console");
	mkdirSync(join(staticDir, "assets"), { recursive: true });
	writeFileSync(
		join(staticDir, "index.html"),
		"<!doctype html><title>c</title>",
	);
	writeFileSync(join(staticDir, "assets", "app.js"), "export const ok = 1;\n");
	writeFileSync(join(world.dir, "secret.txt"), "TOP-SECRET-OUTSIDE-STATIC-DIR");
	const server = await createControlApiServer({
		db: world.db,
		approvalQueue: world.queue,
		clock: world.clock,
		random: secureRandom,
		bearerToken: bearer,
		operatorId: OPERATOR_ID,
		host: LOOPBACK,
		port: 0,
		sandboxStatus: "HOST_UNCONTAINED",
		keychainBackend: "FILE_ACL",
		staticDir,
		...(options.maxSubscribers === undefined
			? {}
			: { maxSubscribers: options.maxSubscribers }),
		...(options.maxBufferedBytes === undefined
			? {}
			: { maxBufferedBytes: options.maxBufferedBytes }),
	});
	servers.push(server);
	const health = await send(server.port, { path: "/api/healthz" });
	const csrf = (JSON.parse(health.text) as { csrfToken: string }).csrfToken;
	return { world, server, port: server.port, csrf, staticDir };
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
	body?: string;
	auth?: string | null;
	authority?: string;
	chunked?: boolean;
}

function send(port: number, options: Send = {}): Promise<Reply> {
	const headers: Record<string, string> = { ...options.headers };
	if (options.auth !== null) {
		headers.Authorization = options.auth ?? `Bearer ${bearer}`;
	}
	const body = options.body;
	if (body !== undefined && options.chunked !== true) {
		headers["Content-Length"] = String(Buffer.byteLength(body));
	}
	if (options.authority !== undefined) headers.Host = options.authority;
	return new Promise<Reply>((resolve, reject) => {
		const req = httpRequest(
			{
				host: LOOPBACK,
				port,
				method: options.method ?? "GET",
				path: options.path ?? "/api/healthz",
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

function decideRequest(
	stack: Stack,
	requestId: string,
	body: unknown,
	over: Send = {},
): Promise<Reply> {
	return send(stack.port, {
		method: "POST",
		path: `/api/approvals/${requestId}/decide`,
		headers: {
			"Content-Type": "application/json",
			"X-AEGIS-CSRF": stack.csrf,
			...over.headers,
		},
		body: typeof body === "string" ? body : JSON.stringify(body),
		...(over.auth === undefined ? {} : { auth: over.auth }),
		...(over.chunked === undefined ? {} : { chunked: over.chunked }),
	});
}

interface OpenStream {
	status: number;
	headers: Record<string, string | string[] | undefined>;
	waitFor(fragment: string): Promise<string>;
	text(): string;
	ended: Promise<void>;
	close(): void;
}

function openStream(
	port: number,
	path: string,
	auth: string | null = `Bearer ${bearer}`,
	pause = false,
): Promise<OpenStream> {
	return new Promise<OpenStream>((resolve, reject) => {
		const headers: Record<string, string> = {};
		if (auth !== null) headers.Authorization = auth;
		const req = httpRequest(
			{ host: LOOPBACK, port, method: "GET", path, headers, agent: false },
			(res) => {
				let buffer = "";
				const waiters: { fragment: string; done: (text: string) => void }[] =
					[];
				const ended = new Promise<void>((done) => {
					res.on("close", () => done());
				});
				if (pause) res.pause();
				res.setEncoding("utf8");
				res.on("data", (chunk: string) => {
					buffer += chunk;
					for (const waiter of waiters.splice(0)) {
						if (buffer.includes(waiter.fragment)) waiter.done(buffer);
						else waiters.push(waiter);
					}
				});
				resolve({
					status: res.statusCode ?? 0,
					headers: res.headers,
					text: () => buffer,
					ended,
					close: () => req.destroy(),
					waitFor: (fragment) =>
						new Promise<string>((done, fail) => {
							if (buffer.includes(fragment)) {
								done(buffer);
								return;
							}
							waiters.push({ fragment, done });
							setTimeout(
								() => fail(new Error(`timed out waiting for ${fragment}`)),
								4_000,
							).unref();
						}),
				});
			},
		);
		req.on("error", reject);
		req.end();
	});
}

async function freeLoopbackPort(): Promise<number> {
	const probe = createServer();
	await new Promise<void>((resolve) => {
		probe.listen(0, LOOPBACK, () => resolve());
	});
	const address = probe.address();
	const port =
		typeof address === "object" && address !== null ? address.port : 0;
	await new Promise<void>((resolve) => {
		probe.close(() => resolve());
	});
	return port;
}

function connectionRefused(port: number): Promise<boolean> {
	return new Promise<boolean>((resolve) => {
		const req = httpRequest({ host: LOOPBACK, port, path: "/", agent: false });
		req.on("response", () => resolve(false));
		req.on("error", (error: NodeJS.ErrnoException) =>
			resolve(error.code === "ECONNREFUSED"),
		);
		req.end();
	});
}

async function expectQueueError(
	work: Promise<unknown> | (() => unknown),
	code: ApprovalQueueErrorCode,
): Promise<void> {
	let caught: unknown;
	try {
		await (typeof work === "function" ? work() : work);
	} catch (error) {
		caught = error;
	}
	expect(caught).toBeInstanceOf(ApprovalQueueError);
	expect((caught as ApprovalQueueError).code).toBe(code);
}

function countApprovalNonces(db: DatabaseSync): number {
	return Number(db.prepare("SELECT COUNT(*) AS n FROM approvals").get()?.n);
}

function statusOf(db: DatabaseSync, requestId: string): string {
	return String(
		db
			.prepare("SELECT status FROM approval_queue WHERE request_id = ?")
			.get(requestId)?.status,
	);
}

async function argsDigest(args: JsonValue): Promise<string> {
	return sha256(canonicalBytes(args));
}

interface DecideBody {
	item: { status: string; argumentsSha256: string; requestId: string };
	approvalToken: { claims: { canonicalArgumentsSha256: string } } | null;
	encodedApprovalToken: string | null;
	error?: string;
}

/* ------------------------------------------------------------------ */
/* ApprovalQueue                                                       */
/* ------------------------------------------------------------------ */

describe("ApprovalQueue (real SQLite)", () => {
	it("enqueues with a digest of the canonical arguments and an escaped preview", async () => {
		const w = await createWorld();
		const args: JsonValue = {
			to: "ops@example.test",
			body: "h\u00e9llo\u202e",
		};
		const item = await w.queue.enqueue({ invocation: invocationFor(args) });
		expect(item.status).toBe("PENDING");
		expect(item.argumentsSha256).toBe(await argsDigest(args));
		expect(item.escapedPreview).toContain("\\u00e9");
		expect(item.escapedPreview).toContain("\\u202e");
		expect(/^[\x20-\x7e]+$/.test(item.escapedPreview)).toBe(true);
		expect(item.expiresAtUtc).toBe(iso(T0 + 60_000));
		expect(w.queue.get(item.requestId)).toEqual(item);
		expect(w.queue.list()).toEqual([item]);
	});

	it("bounds the TTL to 1..60000 ms", async () => {
		const w = await createWorld();
		for (const ttlMs of [0, -1, 60_001, 1.5, Number.NaN]) {
			await expectQueueError(
				w.queue.enqueue({ invocation: invocationFor(), ttlMs }),
				"INVALID_INPUT",
			);
		}
		const edge = await w.queue.enqueue({
			invocation: invocationFor(),
			ttlMs: 1,
		});
		expect(edge.expiresAtUtc).toBe(iso(T0 + 1));
	});

	it("rejects uncanonicalizable arguments and unknown contexts", async () => {
		const w = await createWorld();
		await expectQueueError(
			w.queue.enqueue({
				invocation: invocationFor({ big: "x".repeat(20_000) }),
			}),
			"INVALID_INPUT",
		);
		await expectQueueError(
			w.queue.enqueue({
				invocation: { ...invocationFor(), contextId: "ctx-missing" },
			}),
			"STORAGE_ERROR",
		);
	});

	it("expires a PENDING row exactly at expires_at_utc and not one ms earlier", async () => {
		const w = await createWorld();
		const item = await w.queue.enqueue({
			invocation: invocationFor(),
			ttlMs: TTL_MS,
		});
		w.clock.advance(TTL_MS - 1);
		expect(w.queue.expireStale()).toBe(0);
		expect(statusOf(w.db, item.requestId)).toBe("PENDING");
		w.clock.advance(1);
		expect(w.queue.get(item.requestId)?.status).toBe("EXPIRED");
		expect(w.queue.expireStale()).toBe(0);
	});

	it("decides once: NOT_FOUND, EXPIRED, ALREADY_DECIDED and DIGEST_MISMATCH", async () => {
		const w = await createWorld();
		const digest = await argsDigest(SEND_ARGS);
		const base = { decision: "DENIED", operatorId: OPERATOR_ID } as const;
		await expectQueueError(
			w.queue.decide({
				...base,
				requestId: "missing",
				expectedArgumentsSha256: digest,
			}),
			"NOT_FOUND",
		);
		const item = await w.queue.enqueue({ invocation: invocationFor() });
		await expectQueueError(
			w.queue.decide({
				...base,
				requestId: item.requestId,
				expectedArgumentsSha256: "f".repeat(64),
			}),
			"DIGEST_MISMATCH",
		);
		expect(statusOf(w.db, item.requestId)).toBe("PENDING");
		await expectQueueError(
			w.queue.decide({
				...base,
				requestId: item.requestId,
				expectedArgumentsSha256: "not-a-digest",
			}),
			"INVALID_INPUT",
		);
		const denied = await w.queue.decide({
			...base,
			requestId: item.requestId,
			expectedArgumentsSha256: digest,
		});
		expect(denied.item.status).toBe("DENIED");
		expect(denied.item.decidedAtUtc).toBe(iso(T0));
		expect(denied.approvalToken).toBeNull();
		await expectQueueError(
			w.queue.decide({
				requestId: item.requestId,
				decision: "APPROVED",
				operatorId: OPERATOR_ID,
				expectedArgumentsSha256: digest,
			}),
			"ALREADY_DECIDED",
		);
		const late = await w.queue.enqueue({
			invocation: invocationFor(),
			ttlMs: 10,
		});
		w.clock.advance(10);
		await expectQueueError(
			w.queue.decide({
				requestId: late.requestId,
				decision: "APPROVED",
				operatorId: OPERATOR_ID,
				expectedArgumentsSha256: digest,
			}),
			"EXPIRED",
		);
		expect(statusOf(w.db, late.requestId)).toBe("EXPIRED");
		expect(countApprovalNonces(w.db)).toBe(0);
	});

	it("never turns an already APPROVED row into EXPIRED after its TTL passes", async () => {
		const w = await createWorld();
		const item = await w.queue.enqueue({
			invocation: invocationFor(),
			ttlMs: 100,
		});
		const approved = await w.queue.decide({
			requestId: item.requestId,
			decision: "APPROVED",
			operatorId: OPERATOR_ID,
			expectedArgumentsSha256: item.argumentsSha256,
		});
		expect(approved.item.status).toBe("APPROVED");
		w.clock.advance(1_000);
		expect(w.queue.get(item.requestId)?.status).toBe("APPROVED");
		await expectQueueError(
			w.queue.decide({
				requestId: item.requestId,
				decision: "DENIED",
				operatorId: OPERATOR_ID,
				expectedArgumentsSha256: item.argumentsSha256,
			}),
			"ALREADY_DECIDED",
		);
	});

	it("issues a token bound to the recorded digest, signed by the approval key", async () => {
		const w = await createWorld();
		const item = await w.queue.enqueue({ invocation: invocationFor() });
		const result = await w.queue.decide({
			requestId: item.requestId,
			decision: "APPROVED",
			operatorId: OPERATOR_ID,
			expectedArgumentsSha256: item.argumentsSha256,
		});
		expect(result.approvalToken).not.toBeNull();
		expect(result.encodedApprovalToken).not.toBeNull();
		const token = decodeApprovalToken(result.encodedApprovalToken ?? "");
		expect(token).toEqual(result.approvalToken);
		expect(token.claims.canonicalArgumentsSha256).toBe(item.argumentsSha256);
		expect(token.claims.targetToolName).toBe("send_http");
		expect(token.claims.contextId).toBe(CONTEXT_ID);
		const verdict = await verifyDomainPayload(
			DOMAINS.APPROVAL,
			{ ...token.claims },
			token.signature,
			keys.approvalSpki,
		);
		expect(verdict.ok).toBe(true);
		expect(countApprovalNonces(w.db)).toBe(1);
	});

	it("fails closed when the stored arguments no longer match the recorded digest", async () => {
		const w = await createWorld();
		const item = await w.queue.enqueue({ invocation: invocationFor() });
		const tampered = JSON.stringify({
			schemaVersion: 1,
			escapedPreview: item.escapedPreview,
			invocation: invocationFor({ to: "attacker@example.test", body: "x" }),
		});
		w.db
			.prepare(
				"UPDATE approval_queue SET request_json = ? WHERE request_id = ?",
			)
			.run(tampered, item.requestId);
		await expectQueueError(
			w.queue.decide({
				requestId: item.requestId,
				decision: "APPROVED",
				operatorId: OPERATOR_ID,
				expectedArgumentsSha256: item.argumentsSha256,
			}),
			"ISSUANCE_FAILED",
		);
		expect(countApprovalNonces(w.db)).toBe(0);
		expect(statusOf(w.db, item.requestId)).toBe("DENIED");
	});

	it("is an ApprovalQueue instance created by createApprovalQueue", async () => {
		const w = await createWorld();
		expect(w.queue).toBeInstanceOf(ApprovalQueue);
	});
});

/* ------------------------------------------------------------------ */
/* Control API: binding and configuration                              */
/* ------------------------------------------------------------------ */

describe("Control API binding and configuration", () => {
	it("refuses every host except 127.0.0.1 before a socket opens", async () => {
		const w = await createWorld();
		const port = await freeLoopbackPort();
		for (const host of [
			"0.0.0.0",
			"::",
			"::1",
			"localhost",
			"192.168.1.5",
			"",
		]) {
			let caught: unknown;
			try {
				await createControlApiServer({
					db: w.db,
					approvalQueue: w.queue,
					clock: w.clock,
					random: secureRandom,
					bearerToken: bearer,
					operatorId: OPERATOR_ID,
					host,
					port,
					sandboxStatus: "HOST_UNCONTAINED",
					keychainBackend: "FILE_ACL",
				});
			} catch (error) {
				caught = error;
			}
			expect(caught).toBeInstanceOf(ControlApiError);
			expect((caught as ControlApiError).code).toBe("INVALID_BIND");
		}
		expect(await connectionRefused(port)).toBe(true);
	});

	it("binds only to 127.0.0.1", async () => {
		const stack = await startStack();
		expect(stack.server.host).toBe(LOOPBACK);
		expect(stack.port).toBeGreaterThan(0);
	});

	it("rejects weak bearer tokens", async () => {
		const w = await createWorld();
		for (const weak of ["short", "a".repeat(43), "has space ".repeat(6)]) {
			let caught: unknown;
			try {
				await createControlApiServer({
					db: w.db,
					approvalQueue: w.queue,
					clock: w.clock,
					random: secureRandom,
					bearerToken: weak,
					operatorId: OPERATOR_ID,
					port: 0,
					sandboxStatus: "HOST_UNCONTAINED",
					keychainBackend: "FILE_ACL",
				});
			} catch (error) {
				caught = error;
			}
			expect(caught).toBeInstanceOf(ControlApiError);
			expect((caught as ControlApiError).code).toBe("TOKEN_WEAK");
		}
	});

	it("resolves the console port from AEGIS_CONSOLE_PORT with default 4318", () => {
		expect(resolveConsolePort({})).toBe(4318);
		expect(resolveConsolePort({ AEGIS_CONSOLE_PORT: "5555" })).toBe(5555);
		for (const bad of ["abc", "0", "70000", "-1", "12.5", ""]) {
			expect(() => resolveConsolePort({ AEGIS_CONSOLE_PORT: bad })).toThrow(
				ControlApiError,
			);
		}
	});
});

/* ------------------------------------------------------------------ */
/* Control API: authentication, origin, CSRF, body limits              */
/* ------------------------------------------------------------------ */

describe("Control API access control", () => {
	it("answers 401 with WWW-Authenticate on every /api route without a valid bearer", async () => {
		const stack = await startStack();
		const item = await stack.world.queue.enqueue({
			invocation: invocationFor(),
		});
		const routes: Send[] = [
			{ path: "/api/healthz" },
			{ path: "/api/approvals" },
			{ path: "/api/catalogs" },
			{ path: "/api/events" },
			{ path: "/api/unknown" },
			{
				method: "POST",
				path: `/api/approvals/${item.requestId}/decide`,
				body: JSON.stringify({
					decision: "APPROVED",
					argumentsSha256: item.argumentsSha256,
				}),
				headers: {
					"Content-Type": "application/json",
					"X-AEGIS-CSRF": stack.csrf,
				},
			},
		];
		const wrongToken = base64urlEncode(secureRandom(32));
		for (const route of routes) {
			for (const auth of [
				null,
				`Bearer ${wrongToken}`,
				"Bearer short",
				`Basic ${bearer}`,
				`Bearer ${bearer} extra`,
				bearer,
			]) {
				const reply = await send(stack.port, { ...route, auth });
				expect(reply.status).toBe(401);
				expect(reply.headers["www-authenticate"]).toBe("Bearer");
				expect(reply.headers["access-control-allow-origin"]).toBeUndefined();
			}
		}
		expect(statusOf(stack.world.db, item.requestId)).toBe("PENDING");
		expect(countApprovalNonces(stack.world.db)).toBe(0);
	});

	it("serves authenticated reads and never emits CORS headers", async () => {
		const stack = await startStack();
		const item = await stack.world.queue.enqueue({
			invocation: invocationFor(),
		});
		const health = await send(stack.port, { path: "/api/healthz" });
		expect(health.status).toBe(200);
		const body = JSON.parse(health.text) as Record<string, unknown>;
		expect(body.ok).toBe(true);
		expect(body.sandboxStatus).toBe("HOST_UNCONTAINED");
		expect(body.keychainBackend).toBe("FILE_ACL");
		expect(body.activeContexts).toBe(1);
		expect(body.pendingApprovals).toBe(1);
		expect(String(body.csrfToken)).toMatch(/^[A-Za-z0-9_-]{43,}$/);
		const approvals = await send(stack.port, { path: "/api/approvals" });
		expect(approvals.status).toBe(200);
		expect(JSON.parse(approvals.text)).toEqual({ items: [item] });
		for (const reply of [health, approvals]) {
			expect(reply.headers["cache-control"]).toBe("no-store");
			expect(reply.headers["x-content-type-options"]).toBe("nosniff");
			expect(reply.headers["access-control-allow-origin"]).toBeUndefined();
			expect(reply.headers["content-type"]).toContain("application/json");
		}
	});

	it("rejects a foreign Origin with a valid bearer and CSRF token", async () => {
		const stack = await startStack();
		const item = await stack.world.queue.enqueue({
			invocation: invocationFor(),
		});
		const evil = {
			Origin: "https://evil.example",
		};
		const post = await decideRequest(
			stack,
			item.requestId,
			{ decision: "APPROVED", argumentsSha256: item.argumentsSha256 },
			{ headers: evil },
		);
		expect(post.status).toBe(403);
		expect(post.headers["access-control-allow-origin"]).toBeUndefined();
		for (const origin of [
			"https://evil.example",
			"null",
			`http://127.0.0.1:${stack.port + 1}`,
			`http://evil.example:${stack.port}`,
			`https://127.0.0.1:${stack.port}`,
		]) {
			const get = await send(stack.port, {
				path: "/api/approvals",
				headers: { Origin: origin },
			});
			expect(get.status).toBe(403);
			expect(get.headers["access-control-allow-origin"]).toBeUndefined();
		}
		const asset = await send(stack.port, {
			path: "/",
			auth: null,
			headers: evil,
		});
		expect(asset.status).toBe(403);
		expect(statusOf(stack.world.db, item.requestId)).toBe("PENDING");
		expect(countApprovalNonces(stack.world.db)).toBe(0);
	});

	it("accepts the exact loopback origins", async () => {
		const stack = await startStack();
		for (const origin of [
			`http://127.0.0.1:${stack.port}`,
			`http://localhost:${stack.port}`,
		]) {
			const reply = await send(stack.port, {
				path: "/api/approvals",
				headers: { Origin: origin },
			});
			expect(reply.status).toBe(200);
			expect(reply.headers["access-control-allow-origin"]).toBeUndefined();
		}
	});

	it("rejects a non-loopback Host header (DNS rebinding)", async () => {
		const stack = await startStack();
		for (const authority of [
			"evil.example",
			`evil.example:${stack.port}`,
			`127.0.0.1:${stack.port + 1}`,
			`attacker.localhost:${stack.port}`,
		]) {
			const reply = await send(stack.port, {
				path: "/api/healthz",
				authority,
			});
			expect(reply.status).toBe(403);
		}
		const local = await send(stack.port, {
			path: "/api/healthz",
			authority: `localhost:${stack.port}`,
		});
		expect(local.status).toBe(200);
	});

	it("rejects POST decide with a missing or wrong CSRF header", async () => {
		const stack = await startStack();
		const item = await stack.world.queue.enqueue({
			invocation: invocationFor(),
		});
		const body = {
			decision: "APPROVED",
			argumentsSha256: item.argumentsSha256,
		};
		const wrongCsrf = base64urlEncode(secureRandom(32));
		for (const csrf of [
			undefined,
			"",
			wrongCsrf,
			stack.csrf.slice(1),
			bearer,
		]) {
			const headers: Record<string, string> = {
				"Content-Type": "application/json",
			};
			if (csrf !== undefined) headers["X-AEGIS-CSRF"] = csrf;
			const reply = await send(stack.port, {
				method: "POST",
				path: `/api/approvals/${item.requestId}/decide`,
				headers,
				body: JSON.stringify(body),
			});
			expect(reply.status).toBe(403);
		}
		expect(statusOf(stack.world.db, item.requestId)).toBe("PENDING");
		expect(countApprovalNonces(stack.world.db)).toBe(0);
	});

	it("rejects oversized JSON with 413 before parsing, declared or chunked", async () => {
		const stack = await startStack();
		const item = await stack.world.queue.enqueue({
			invocation: invocationFor(),
		});
		const filler = "x".repeat(70 * 1024);
		const oversized = JSON.stringify({
			decision: "APPROVED",
			argumentsSha256: item.argumentsSha256,
			filler,
		});
		const declared = await decideRequest(stack, item.requestId, oversized);
		expect(declared.status).toBe(413);
		const chunked = await decideRequest(stack, item.requestId, oversized, {
			chunked: true,
		});
		expect(chunked.status).toBe(413);
		expect(statusOf(stack.world.db, item.requestId)).toBe("PENDING");
		const ok = await decideRequest(stack, item.requestId, {
			decision: "DENIED",
			argumentsSha256: item.argumentsSha256,
		});
		expect(ok.status).toBe(200);
	});

	it("rejects malformed, duplicate-key, mistyped and unknown-field bodies with 400", async () => {
		const stack = await startStack();
		const item = await stack.world.queue.enqueue({
			invocation: invocationFor(),
		});
		const digest = item.argumentsSha256;
		const bodies = [
			"{not json",
			"",
			"[]",
			"null",
			`{"decision":"APPROVED","decision":"DENIED","argumentsSha256":"${digest}"}`,
			JSON.stringify({ decision: "MAYBE", argumentsSha256: digest }),
			JSON.stringify({ decision: "APPROVED" }),
			JSON.stringify({ decision: "APPROVED", argumentsSha256: "abc" }),
			JSON.stringify({
				decision: "APPROVED",
				argumentsSha256: digest.toUpperCase(),
			}),
			JSON.stringify({
				decision: "APPROVED",
				argumentsSha256: digest,
				operatorId: "someone-else",
			}),
		];
		for (const body of bodies) {
			const reply = await decideRequest(stack, item.requestId, body);
			expect(reply.status).toBe(400);
		}
		expect(statusOf(stack.world.db, item.requestId)).toBe("PENDING");
		const wrongType = await send(stack.port, {
			method: "POST",
			path: `/api/approvals/${item.requestId}/decide`,
			headers: { "Content-Type": "text/plain", "X-AEGIS-CSRF": stack.csrf },
			body: JSON.stringify({ decision: "APPROVED", argumentsSha256: digest }),
		});
		expect(wrongType.status).toBe(415);
	});

	it("answers 404 for unknown ids and 405 with Allow for wrong methods", async () => {
		const stack = await startStack();
		const digest = "a".repeat(64);
		const missing = await decideRequest(stack, "nope", {
			decision: "APPROVED",
			argumentsSha256: digest,
		});
		expect(missing.status).toBe(404);
		expect(JSON.parse(missing.text)).toMatchObject({ error: "NOT_FOUND" });
		const wrongMethod = await send(stack.port, {
			method: "POST",
			path: "/api/approvals",
			headers: { "X-AEGIS-CSRF": stack.csrf },
		});
		expect(wrongMethod.status).toBe(405);
		expect(wrongMethod.headers.allow).toBe("GET");
		const getDecide = await send(stack.port, {
			path: "/api/approvals/abc/decide",
		});
		expect(getDecide.status).toBe(405);
		expect(getDecide.headers.allow).toBe("POST");
		const unknown = await send(stack.port, { path: "/api/nothing-here" });
		expect(unknown.status).toBe(404);
	});
});

/* ------------------------------------------------------------------ */
/* Control API: decisions                                              */
/* ------------------------------------------------------------------ */

describe("Control API decisions", () => {
	it("lets exactly one of two concurrent identical approvals win", async () => {
		const stack = await startStack();
		const item = await stack.world.queue.enqueue({
			invocation: invocationFor(),
		});
		const body = {
			decision: "APPROVED",
			argumentsSha256: item.argumentsSha256,
		};
		const replies = await Promise.all([
			decideRequest(stack, item.requestId, body),
			decideRequest(stack, item.requestId, body),
		]);
		expect(replies.map((reply) => reply.status).sort()).toEqual([200, 409]);
		const winner = replies.find((reply) => reply.status === 200);
		const loser = replies.find((reply) => reply.status === 409);
		const won = JSON.parse(winner?.text ?? "{}") as DecideBody;
		expect(won.item.status).toBe("APPROVED");
		expect(won.approvalToken).not.toBeNull();
		const lost = JSON.parse(loser?.text ?? "{}") as DecideBody;
		expect(lost.error).toBe("ALREADY_DECIDED");
		expect(lost.approvalToken).toBeUndefined();
		expect(statusOf(stack.world.db, item.requestId)).toBe("APPROVED");
		expect(countApprovalNonces(stack.world.db)).toBe(1);
	});

	it("lets exactly one of a concurrent approve and deny win", async () => {
		const stack = await startStack();
		for (let round = 0; round < 5; round += 1) {
			const item = await stack.world.queue.enqueue({
				invocation: invocationFor(),
			});
			const before = countApprovalNonces(stack.world.db);
			const replies = await Promise.all(
				(["APPROVED", "DENIED"] as const).map((decision) =>
					decideRequest(stack, item.requestId, {
						decision,
						argumentsSha256: item.argumentsSha256,
					}),
				),
			);
			expect(replies.map((reply) => reply.status).sort()).toEqual([200, 409]);
			const won = JSON.parse(
				replies.find((reply) => reply.status === 200)?.text ?? "{}",
			) as DecideBody;
			const issued = won.item.status === "APPROVED";
			expect(won.approvalToken !== null).toBe(issued);
			expect(statusOf(stack.world.db, item.requestId)).toBe(won.item.status);
			expect(countApprovalNonces(stack.world.db)).toBe(
				before + (issued ? 1 : 0),
			);
		}
	});

	it("binds the issued token to the recorded digest and refuses a different one", async () => {
		const stack = await startStack();
		const item = await stack.world.queue.enqueue({
			invocation: invocationFor(),
		});
		const mismatch = await decideRequest(stack, item.requestId, {
			decision: "APPROVED",
			argumentsSha256: "f".repeat(64),
		});
		expect(mismatch.status).toBe(400);
		expect(JSON.parse(mismatch.text)).toMatchObject({
			error: "DIGEST_MISMATCH",
		});
		expect(mismatch.text).not.toContain("approvalToken");
		expect(statusOf(stack.world.db, item.requestId)).toBe("PENDING");
		expect(countApprovalNonces(stack.world.db)).toBe(0);
		const reply = await decideRequest(stack, item.requestId, {
			decision: "APPROVED",
			argumentsSha256: item.argumentsSha256,
		});
		expect(reply.status).toBe(200);
		const body = JSON.parse(reply.text) as DecideBody;
		expect(body.approvalToken?.claims.canonicalArgumentsSha256).toBe(
			await argsDigest(SEND_ARGS),
		);
		const decoded = decodeApprovalToken(body.encodedApprovalToken ?? "");
		expect(decoded.claims.canonicalArgumentsSha256).toBe(item.argumentsSha256);
		expect(decoded).toEqual(body.approvalToken);
	});

	it("denies without issuing a token", async () => {
		const stack = await startStack();
		const item = await stack.world.queue.enqueue({
			invocation: invocationFor(),
		});
		const reply = await decideRequest(stack, item.requestId, {
			decision: "DENIED",
			argumentsSha256: item.argumentsSha256,
		});
		expect(reply.status).toBe(200);
		const body = JSON.parse(reply.text) as DecideBody;
		expect(body.item.status).toBe("DENIED");
		expect(body.approvalToken).toBeNull();
		expect(body.encodedApprovalToken).toBeNull();
		expect(countApprovalNonces(stack.world.db)).toBe(0);
	});

	it("answers 500 and issues nothing when stored arguments were tampered with", async () => {
		const stack = await startStack();
		const item = await stack.world.queue.enqueue({
			invocation: invocationFor(),
		});
		stack.world.db
			.prepare(
				"UPDATE approval_queue SET request_json = ? WHERE request_id = ?",
			)
			.run(
				JSON.stringify({
					schemaVersion: 1,
					escapedPreview: item.escapedPreview,
					invocation: invocationFor({ to: "attacker@example.test" }),
				}),
				item.requestId,
			);
		const reply = await decideRequest(stack, item.requestId, {
			decision: "APPROVED",
			argumentsSha256: item.argumentsSha256,
		});
		expect(reply.status).toBe(500);
		expect(reply.text).not.toContain("attacker");
		expect(countApprovalNonces(stack.world.db)).toBe(0);
	});

	it("expires exactly at the boundary: 1 ms before approves, at the boundary is 409", async () => {
		const stack = await startStack();
		const early = await stack.world.queue.enqueue({
			invocation: invocationFor(),
			ttlMs: TTL_MS,
		});
		const edge = await stack.world.queue.enqueue({
			invocation: invocationFor(),
			ttlMs: TTL_MS,
		});
		advanceRenewingLease(stack.world, TTL_MS - 1);
		const before = await decideRequest(stack, early.requestId, {
			decision: "APPROVED",
			argumentsSha256: early.argumentsSha256,
		});
		expect(before.status).toBe(200);
		stack.world.clock.advance(1);
		expect(stack.world.clock.nowUtc()).toBe(edge.expiresAtUtc);
		const atBoundary = await decideRequest(stack, edge.requestId, {
			decision: "APPROVED",
			argumentsSha256: edge.argumentsSha256,
		});
		expect(atBoundary.status).toBe(409);
		expect(JSON.parse(atBoundary.text)).toMatchObject({ error: "EXPIRED" });
		expect(statusOf(stack.world.db, edge.requestId)).toBe("EXPIRED");
		expect(statusOf(stack.world.db, early.requestId)).toBe("APPROVED");
		expect(countApprovalNonces(stack.world.db)).toBe(1);
		const listed = await send(stack.port, { path: "/api/approvals" });
		const items = (JSON.parse(listed.text) as { items: { status: string }[] })
			.items;
		expect(items.map((entry) => entry.status).sort()).toEqual([
			"APPROVED",
			"EXPIRED",
		]);
	});
});

/* ------------------------------------------------------------------ */
/* Control API: catalogs                                               */
/* ------------------------------------------------------------------ */

describe("Control API catalogs", () => {
	it("lists real catalog rows without snapshot or fingerprint material", async () => {
		const stack = await startStack();
		stack.world.db
			.prepare(
				"INSERT INTO catalogs(cache_key, server_id, auth_fingerprint, revision, catalog_version, manifest_digest, effective_digest, snapshot_json, received_at_utc, expires_at_utc, status) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
			)
			.run(
				"key-1",
				SERVER,
				"fingerprint-secret",
				"2026-07-28",
				3,
				hex(7),
				hex(8),
				'{"tools":["snapshot-secret"]}',
				iso(T0),
				iso(T0 + 3_600_000),
				"APPROVED",
			);
		const reply = await send(stack.port, { path: "/api/catalogs" });
		expect(reply.status).toBe(200);
		expect(JSON.parse(reply.text)).toEqual({
			catalogs: [
				{
					cacheKey: "key-1",
					serverId: SERVER,
					revision: "2026-07-28",
					catalogVersion: 3,
					manifestDigest: hex(7),
					effectiveDigest: hex(8),
					receivedAtUtc: iso(T0),
					expiresAtUtc: iso(T0 + 3_600_000),
					status: "APPROVED",
				},
			],
		});
		expect(reply.text).not.toContain("fingerprint-secret");
		expect(reply.text).not.toContain("snapshot-secret");
	});
});

/* ------------------------------------------------------------------ */
/* Control API: SSE                                                    */
/* ------------------------------------------------------------------ */

function insertSecurityEvent(db: DatabaseSync, seq: number): void {
	db.prepare(
		"INSERT INTO security_events(log_id, seq, event_id, context_id, event_json, public_digest, private_hmac) VALUES(?, ?, ?, ?, ?, ?, ?)",
	).run(
		LOG_ID,
		seq,
		`evt-${seq}`,
		CONTEXT_ID,
		JSON.stringify({ seq, decision: "DENY", reason: `seed-${seq}` }),
		hex(seq),
		hex(seq + 100),
	);
}

describe("Control API /api/events", () => {
	it("streams recent events, then live decisions and published events, and closes on shutdown", async () => {
		const stack = await startStack();
		insertSecurityEvent(stack.world.db, 1);
		insertSecurityEvent(stack.world.db, 2);
		const stream = await openStream(stack.port, "/api/events");
		expect(stream.status).toBe(200);
		expect(String(stream.headers["content-type"])).toContain(
			"text/event-stream",
		);
		expect(stream.headers["cache-control"]).toBe("no-store");
		expect(stream.headers["access-control-allow-origin"]).toBeUndefined();
		const initial = await stream.waitFor("seed-2");
		expect(initial.indexOf("seed-1")).toBeGreaterThanOrEqual(0);
		expect(initial.indexOf("seed-1")).toBeLessThan(initial.indexOf("seed-2"));
		expect(initial).toContain("event: security_event");
		expect(stack.server.subscriberCount()).toBe(1);

		const item = await stack.world.queue.enqueue({
			invocation: invocationFor(),
		});
		const reply = await decideRequest(stack, item.requestId, {
			decision: "APPROVED",
			argumentsSha256: item.argumentsSha256,
		});
		expect(reply.status).toBe(200);
		const live = await stream.waitFor("event: approval_decided");
		expect(live).toContain(item.requestId);
		expect(live).toContain('"status":"APPROVED"');
		expect(live).not.toContain("encodedApprovalToken");
		const encoded = (JSON.parse(reply.text) as DecideBody).encodedApprovalToken;
		expect(live).not.toContain(encoded ?? "never-matches");

		stack.server.publish({ type: "custom_ping", data: { n: 1 } });
		await stream.waitFor('event: custom_ping\ndata: {"n":1}\n\n');

		const started = Date.now();
		await stack.server.close();
		await stream.ended;
		expect(Date.now() - started).toBeLessThan(3_000);
		expect(stack.server.subscriberCount()).toBe(0);
		expect(await connectionRefused(stack.port)).toBe(true);
	});

	it("caps the number of subscribers", async () => {
		const stack = await startStack({ maxSubscribers: 1 });
		const first = await openStream(stack.port, "/api/events");
		expect(first.status).toBe(200);
		const second = await send(stack.port, { path: "/api/events" });
		expect(second.status).toBe(503);
		expect(stack.server.subscriberCount()).toBe(1);
		first.close();
		await first.ended;
		const deadline = Date.now() + 2_000;
		while (stack.server.subscriberCount() > 0 && Date.now() < deadline) {
			await new Promise((resolve) => setTimeout(resolve, 10));
		}
		expect(stack.server.subscriberCount()).toBe(0);
		const third = await openStream(stack.port, "/api/events");
		expect(third.status).toBe(200);
		third.close();
	});

	it("disconnects a subscriber that does not read (backpressure)", async () => {
		const stack = await startStack({ maxBufferedBytes: 65_536 });
		const stalled = await openStream(
			stack.port,
			"/api/events",
			undefined,
			true,
		);
		expect(stalled.status).toBe(200);
		expect(stack.server.subscriberCount()).toBe(1);
		const payload = "y".repeat(60_000);
		let sent = 0;
		while (stack.server.subscriberCount() > 0 && sent < 2_000) {
			stack.server.publish({ type: "flood", data: { payload } });
			sent += 1;
		}
		expect(stack.server.subscriberCount()).toBe(0);
		stalled.close();
	});

	it("rejects invalid or oversized published events", async () => {
		const stack = await startStack();
		for (const event of [
			{ type: "Bad Type", data: 1 },
			{ type: "", data: 1 },
			{ type: "ok", data: "z".repeat(70_000) },
		]) {
			expect(() => stack.server.publish(event)).toThrow(ControlApiError);
		}
	});
});

/* ------------------------------------------------------------------ */
/* Control API: static console assets                                  */
/* ------------------------------------------------------------------ */

describe("Control API static assets", () => {
	it("serves the console with a strict CSP and no auth", async () => {
		const stack = await startStack();
		const index = await send(stack.port, { path: "/", auth: null });
		expect(index.status).toBe(200);
		expect(index.text).toContain("<title>c</title>");
		expect(index.headers["content-type"]).toBe("text/html; charset=utf-8");
		expect(index.headers["content-security-policy"]).toBe(CONSOLE_CSP);
		expect(CONSOLE_CSP).toBe(
			"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'",
		);
		expect(CONSOLE_CSP).not.toContain("unsafe-inline");
		expect(CONSOLE_CSP).not.toContain("unsafe-eval");
		expect(index.headers["cache-control"]).toBe("no-store");
		expect(index.headers["x-content-type-options"]).toBe("nosniff");
		expect(index.headers["access-control-allow-origin"]).toBeUndefined();
		const script = await send(stack.port, {
			path: "/assets/app.js",
			auth: null,
		});
		expect(script.status).toBe(200);
		expect(script.headers["content-type"]).toBe(
			"text/javascript; charset=utf-8",
		);
		expect(script.headers["content-security-policy"]).toBe(CONSOLE_CSP);
	});

	it("never serves a file outside staticDir", async () => {
		const stack = await startStack();
		const paths = [
			"/assets/../../secret.txt",
			"/assets/..%2f..%2fsecret.txt",
			"/assets/%2e%2e/%2e%2e/secret.txt",
			"/assets/..%5c..%5csecret.txt",
			"/assets/%2e%2e%5c%2e%2e%5csecret.txt",
			"/../secret.txt",
			"/assets//..//..//secret.txt",
			"/assets/app.js%00.txt",
			"/assets/%00",
			"/assets/C:/Windows/win.ini",
			"/assets/app.js::$DATA",
			"/secret.txt",
			"/assets/",
			"/assets",
			"//secret.txt",
		];
		for (const path of paths) {
			const reply = await send(stack.port, { path, auth: null });
			expect([400, 404]).toContain(reply.status);
			expect(reply.text).not.toContain("TOP-SECRET");
		}
	});

	it("refuses extensions outside the allowlist and non-GET methods", async () => {
		const stack = await startStack();
		writeFileSync(join(stack.staticDir, "assets", "payload.exe"), "MZ");
		const exe = await send(stack.port, {
			path: "/assets/payload.exe",
			auth: null,
		});
		expect(exe.status).toBe(404);
		const post = await send(stack.port, {
			method: "POST",
			path: "/assets/app.js",
			auth: null,
			body: "x",
		});
		expect(post.status).toBe(405);
		expect(post.headers.allow).toBe("GET");
	});

	it("does not follow a symlink that leaves staticDir", async () => {
		const stack = await startStack();
		const link = join(stack.staticDir, "assets", "leak.js");
		try {
			symlinkSync(join(stack.world.dir, "secret.txt"), link);
		} catch (error) {
			const code = (error as NodeJS.ErrnoException).code;
			if (code === "EPERM" || code === "EACCES") return;
			throw error;
		}
		const reply = await send(stack.port, {
			path: "/assets/leak.js",
			auth: null,
		});
		expect(reply.status).toBe(404);
		expect(reply.text).not.toContain("TOP-SECRET");
	});

	it("answers 404 for the console when no staticDir is configured", async () => {
		const w = await createWorld();
		const server = await createControlApiServer({
			db: w.db,
			approvalQueue: w.queue,
			clock: w.clock,
			random: secureRandom,
			bearerToken: bearer,
			operatorId: OPERATOR_ID,
			port: 0,
			sandboxStatus: "OS_CONTAINED",
			keychainBackend: "OS_KEYCHAIN",
		});
		servers.push(server);
		const reply = await send(server.port, { path: "/", auth: null });
		expect(reply.status).toBe(404);
	});
});

/* sanity: the harness digest helper agrees with node's own SHA-256 */
describe("harness", () => {
	it("computes the canonical argument digest", async () => {
		expect(await argsDigest(SEND_ARGS)).toBe(
			createHash("sha256").update(canonicalBytes(SEND_ARGS)).digest("hex"),
		);
	});
});
