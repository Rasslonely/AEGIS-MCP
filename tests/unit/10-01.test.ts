import { createHash, randomBytes } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import {
	createServer,
	type IncomingMessage,
	type Server,
	type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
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
import type {
	PolicyProfile,
	SecurityEvent,
} from "../../packages/core/src/artifacts.js";
import { canonicalBytes } from "../../packages/core/src/canonical.js";
import type {
	AgentExecutionContext,
	Clock,
	IntentCommit,
	Invocation,
	JsonValue,
	OperationCompletion,
	StateRepository,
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
	type VerifiedPolicy,
	verifyPolicyProfile,
} from "../../packages/core/src/policy.js";
import {
	ApprovalDispatcher,
	ApprovalIssuer,
	escapedArgumentPreview,
	type OperatorIdentity,
	SqliteApprovalLedger,
} from "../../packages/host/src/approvals.js";
import { AuditChain } from "../../packages/host/src/audit.js";
import {
	type GatewayAudit,
	type GatewayConfig,
	GatewayError,
	type GatewayErrorCode,
	HostGateway,
	type UpstreamCall,
	UpstreamNotSentError,
	type UpstreamTransport,
} from "../../packages/host/src/gateway.js";
import {
	type KeyRole,
	KeysError,
	KeyTrustStore,
	type TrustedKey,
} from "../../packages/host/src/keys.js";
import type { KeyResolver } from "../../packages/host/src/lockfile.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	fileMirrorIO,
	type MirrorIO,
	type RecoveryReport,
	recoverStartup,
} from "../../packages/host/src/recovery.js";
import {
	acquireLease,
	releaseLease,
	SqliteStateRepository,
	type StoreErrorCode,
	type WriterLease,
} from "../../packages/host/src/store.js";

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

/* ------------------------------------------------------------------ */
/* Real-resource harness: temp-file SQLite on two connections, a real   */
/* AuditChain with on-disk trust storage, a real JSONL mirror, a real   */
/* signed policy and a real loopback HTTP upstream. Nothing is mocked.  */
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
const ECHO_ARGS: JsonValue = { text: "hello" };
const SEND_ARGS: JsonValue = { to: "ops@example.test", body: "hi" };
const OK_RESULT: JsonValue = {
	content: [{ type: "text", text: "pong" }],
	isError: false,
};

const iso = (ms: number): string => new Date(ms).toISOString();
const sha256Hex = (bytes: Uint8Array): string =>
	createHash("sha256").update(bytes).digest("hex");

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
const servers: Server[] = [];
const tempDirs: string[] = [];
let home: string;

beforeAll(async () => {
	const base = mkdtempSync(join(tmpdir(), "aegis-10-01-home-"));
	tempDirs.push(base);
	home = join(base, "aegis-home");
	await KeyTrustStore.open({ aegisHome: home }).init();
});

afterEach(async () => {
	for (const server of servers.splice(0)) {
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

function unsignedProfile(keyId: string): Omit<PolicyProfile, "signature"> {
	return {
		schemaVersion: 1,
		profileId: "profile-gateway",
		policyVersion: POLICY_VERSION,
		trustMode: "STRICT",
		profileCapabilities: ["fs.read", "net.send"],
		servers: [
			{
				serverId: SERVER,
				capabilities: ["fs.read", "net.send"],
				tools: [
					{
						method: "tools/call",
						name: "echo",
						risks: [],
						requiredCapabilities: [],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "read_notes",
						risks: ["PRIVATE_DATA_ACCESS"],
						requiredCapabilities: ["fs.read"],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "fetch_page",
						risks: ["UNTRUSTED_CONTENT_SOURCE"],
						requiredCapabilities: [],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "send_http",
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["net.send"],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "nuke",
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["net.send"],
						hardDeny: true,
					},
				],
				handlePointers: [],
			},
		],
		allowedOrigins: ["http://127.0.0.1:7777"],
		keyId,
	};
}

interface Keys {
	approval: TestKey;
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
	keys = {
		approval,
		registry: new PinnedApprovalKeys(approval),
		policy: verdict.policy,
	};
});

/* ---- recording repository: real SqliteStateRepository underneath ---- */

class RecordingRepository implements StateRepository {
	readonly calls: string[] = [];
	readonly commits: IntentCommit[] = [];
	readonly completions: OperationCompletion[] = [];
	readonly afterCommit: Array<(input: IntentCommit) => Promise<void> | void> =
		[];
	readonly inner: SqliteStateRepository;

	constructor(inner: SqliteStateRepository) {
		this.inner = inner;
	}

	async commitIntent(input: IntentCommit): Promise<void> {
		this.calls.push("commitIntent");
		this.commits.push(input);
		await this.inner.commitIntent(input);
		for (const hook of this.afterCommit) await hook(input);
	}

	completeOperation(input: OperationCompletion): Promise<void> {
		this.calls.push("completeOperation");
		this.completions.push(input);
		return this.inner.completeOperation(input);
	}

	loadContext(contextId: string): Promise<AgentExecutionContext> {
		this.calls.push("loadContext");
		return this.inner.loadContext(contextId);
	}

	saveContext(
		context: AgentExecutionContext,
		expectedVersion: number,
	): Promise<void> {
		this.calls.push("saveContext");
		return this.inner.saveContext(context, expectedVersion);
	}

	consumeApproval(
		nonce: string,
		contextId: string,
		argumentsSha256: string,
		nowUtc: string,
	): Promise<boolean> {
		this.calls.push("consumeApproval");
		return this.inner.consumeApproval(
			nonce,
			contextId,
			argumentsSha256,
			nowUtc,
		);
	}

	appendEvent(event: SecurityEvent): Promise<void> {
		this.calls.push("appendEvent");
		return this.inner.appendEvent(event);
	}

	callsOtherThan(...allowed: string[]): string[] {
		return this.calls.filter((call) => !allowed.includes(call));
	}
}

/**
 * Real AuditChain that lets a rival writer win the head race: after the gateway's
 * append is prepared, the rival commits its own event, so the prepared append is stale.
 */
class RacingAudit implements GatewayAudit {
	racesRemaining = 0;
	prepares = 0;
	readonly #inner: AuditChain;
	readonly #repository: SqliteStateRepository;

	constructor(inner: AuditChain, repository: SqliteStateRepository) {
		this.#inner = inner;
		this.#repository = repository;
	}

	async prepare(
		request: Parameters<AuditChain["prepare"]>[0],
	): ReturnType<AuditChain["prepare"]> {
		this.prepares += 1;
		const prepared = await this.#inner.prepare(request);
		if (this.racesRemaining > 0) {
			this.racesRemaining -= 1;
			const rival = await this.#inner.prepare({
				...request,
				operationId: `rival-${this.prepares}`,
			});
			await this.#repository.appendEvent(rival.event, rival);
		}
		return prepared;
	}

	mirrorLine(prepared: Parameters<AuditChain["mirrorLine"]>[0]): string {
		return this.#inner.mirrorLine(prepared);
	}
}

/* ---- world ---- */

interface Fence {
	value: number;
}

interface World {
	dir: string;
	clock: TestClock;
	dbA: DatabaseSync;
	dbB: DatabaseSync;
	lease: WriterLease;
	fence: Fence;
	provider: () => { ownerId: string; fence: number };
	repoA: SqliteStateRepository;
	recorder: RecordingRepository;
	chain: AuditChain;
	mirrorPath: string;
	mirror: MirrorIO;
	report: RecoveryReport;
	upstream: Upstream | null;
}

function baseContext(
	over: Partial<AgentExecutionContext> = {},
): AgentExecutionContext {
	return {
		contextId: CONTEXT_ID,
		principalId: PRINCIPAL,
		agentRunId: RUN_ID,
		protocolRevision: "2026-07-28",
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

function taintedContext(): AgentExecutionContext {
	return baseContext({ trustState: "TAINTED_EXTERNAL", tainted: true });
}

interface WorldOptions {
	context?: AgentExecutionContext;
	mirrorSeed?: string;
}

async function createWorld(options: WorldOptions = {}): Promise<World> {
	const dir = mkdtempSync(join(tmpdir(), "aegis-10-01-"));
	tempDirs.push(dir);
	const clock = createClock();
	const path = join(dir, "state", "state.sqlite");
	const dbA = openDatabase(path);
	openDbs.push(dbA);
	migrate(dbA, clock);
	const dbB = openDatabase(path);
	openDbs.push(dbB);
	dbA
		.prepare(
			"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
		)
		.run(LOG_ID, "0".repeat(64), "0".repeat(64));
	const chain = AuditChain.open({ db: dbA, logId: LOG_ID, aegisHome: home });
	openChains.push(chain);
	const mirrorPath = join(dir, "security_events.jsonl");
	const mirror = fileMirrorIO(mirrorPath);
	if (options.mirrorSeed !== undefined) {
		mirror.append(new TextEncoder().encode(options.mirrorSeed));
	}
	const report = await recoverStartup({
		db: dbA,
		clock,
		ownerId: "owner-10-01",
		logId: LOG_ID,
		mirror,
		verifier: chain,
	});
	const lease = report.lease;
	const fence: Fence = { value: lease.fence };
	const provider = () => ({ ownerId: lease.ownerId, fence: fence.value });
	const repoA = new SqliteStateRepository(dbA, clock, provider);
	await repoA.createContext(options.context ?? baseContext());
	return {
		dir,
		clock,
		dbA,
		dbB,
		lease,
		fence,
		provider,
		repoA,
		recorder: new RecordingRepository(repoA),
		chain,
		mirrorPath,
		mirror,
		report,
		upstream: null,
	};
}

function invocationFor(
	name: string,
	args: JsonValue = ECHO_ARGS,
	over: Partial<Invocation> = {},
): Invocation {
	return {
		requestId: 7,
		contextId: CONTEXT_ID,
		serverId: SERVER,
		method: "tools/call",
		name,
		arguments: args,
		catalogDigest: CATALOG,
		approvalToken: null,
		...over,
	};
}

const catalogAt = (digest: string | null = CATALOG) => ({
	currentDigest: async (_serverId: string): Promise<string | null> => digest,
});

/* ---- real loopback HTTP upstream ---- */

interface Observation {
	operations: { id: string; status: string }[];
	eventCount: number;
	mirrorLines: string[];
	context: AgentExecutionContext;
}

interface Received {
	body: Record<string, unknown>;
	observation: Observation;
}

interface Upstream {
	url: string;
	received: Received[];
	maxInFlight: number;
}

type Responder = (res: ServerResponse, index: number) => void | Promise<void>;

const respondOk: Responder = (res) => {
	res.writeHead(200, { "content-type": "application/json" });
	res.end(JSON.stringify(OK_RESULT));
};

const respondNever: Responder = () => new Promise<void>(() => undefined);

function readMirrorLines(path: string): string[] {
	if (!existsSync(path)) return [];
	return readFileSync(path, "utf8")
		.split("\n")
		.filter((line) => line.length > 0);
}

function operationRows(db: DatabaseSync): { id: string; status: string }[] {
	return db
		.prepare(
			"SELECT operation_id, status FROM operations ORDER BY created_at_utc, operation_id",
		)
		.all()
		.map((row) => ({
			id: String(row.operation_id),
			status: String(row.status),
		}));
}

function eventRows(db: DatabaseSync): SecurityEvent[] {
	return db
		.prepare("SELECT event_json FROM security_events ORDER BY seq")
		.all()
		.map((row) => JSON.parse(String(row.event_json)) as SecurityEvent);
}

async function observe(w: World): Promise<Observation> {
	return {
		operations: operationRows(w.dbA),
		eventCount: eventRows(w.dbA).length,
		mirrorLines: readMirrorLines(w.mirrorPath),
		context: await w.repoA.loadContext(CONTEXT_ID),
	};
}

async function readJsonBody(
	req: IncomingMessage,
): Promise<Record<string, unknown>> {
	const chunks: Buffer[] = [];
	for await (const chunk of req) chunks.push(chunk as Buffer);
	return JSON.parse(Buffer.concat(chunks).toString("utf8")) as Record<
		string,
		unknown
	>;
}

async function startUpstream(
	w: World,
	respond: Responder = respondOk,
): Promise<Upstream> {
	const upstream: Upstream = { url: "", received: [], maxInFlight: 0 };
	let inFlight = 0;
	const server = createServer((req, res) => {
		void (async () => {
			const body = await readJsonBody(req);
			const index = upstream.received.length;
			upstream.received.push({ body, observation: await observe(w) });
			inFlight += 1;
			upstream.maxInFlight = Math.max(upstream.maxInFlight, inFlight);
			try {
				await respond(res, index);
			} finally {
				inFlight -= 1;
			}
		})();
	});
	servers.push(server);
	await new Promise<void>((resolve) => {
		server.listen(0, "127.0.0.1", () => resolve());
	});
	const { port } = server.address() as AddressInfo;
	upstream.url = `http://127.0.0.1:${port}/mcp`;
	w.upstream = upstream;
	return upstream;
}

function isConnectionRefused(error: unknown): boolean {
	return (
		error instanceof Error &&
		error.cause instanceof Error &&
		(error.cause as NodeJS.ErrnoException).code === "ECONNREFUSED"
	);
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
			if (isConnectionRefused(error)) {
				throw new UpstreamNotSentError("connection refused", { cause: error });
			}
			throw error;
		}
	}
}

/* ---- gateway and approval wiring ---- */

function makeDispatcher(w: World, audit: GatewayAudit = w.chain) {
	return new ApprovalDispatcher({
		clock: w.clock,
		random: secureRandom,
		keys: keys.registry,
		repository: w.recorder,
		policy: keys.policy,
		catalog: catalogAt(),
		audit,
		lease: w.provider,
	});
}

function makeGateway(w: World, over: Partial<GatewayConfig> = {}): HostGateway {
	const audit = over.audit ?? w.chain;
	const upstreamUrl = w.upstream?.url ?? "http://127.0.0.1:9/mcp";
	return new HostGateway({
		binding: { contextId: CONTEXT_ID, principalId: PRINCIPAL },
		clock: w.clock,
		random: secureRandom,
		repository: w.recorder,
		policy: keys.policy,
		catalog: catalogAt(),
		audit,
		approvals: makeDispatcher(w, audit),
		mirror: w.mirror,
		lease: w.provider,
		recovery: w.report,
		upstream: new HttpUpstream(upstreamUrl),
		upstreamTimeoutMs: 5_000,
		...over,
	});
}

function operatorFor(invocation: Invocation): OperatorIdentity {
	return {
		operatorId: "operator-farras",
		channel: "TRUSTED_CONSOLE",
		authenticated: true,
		explicitConfirmation: true,
		reviewedEscapedArguments: escapedArgumentPreview(invocation.arguments),
		reviewedArgumentsSha256: sha256Hex(canonicalBytes(invocation.arguments)),
	};
}

async function issueToken(w: World, invocation: Invocation): Promise<string> {
	const issuer = new ApprovalIssuer({
		clock: w.clock,
		random: secureRandom,
		signer: {
			keyId: keys.approval.keyId,
			privateKey: keys.approval.privateKey,
		},
		ledger: new SqliteApprovalLedger(w.dbA, w.clock, w.provider),
		repository: w.recorder,
		policy: keys.policy,
		catalog: catalogAt(),
	});
	return issuer.issueApproval(invocation, operatorFor(invocation));
}

function withToken(invocation: Invocation, token: string): Invocation {
	return { ...invocation, approvalToken: token };
}

function codeOf(code: GatewayErrorCode): { code: GatewayErrorCode } {
	return { code };
}

async function rivalSave(w: World, input: IntentCommit): Promise<void> {
	const next = input.nextContext;
	await w.repoA.saveContext(
		{
			...next,
			grantedCapabilities: [...next.grantedCapabilities, "fs.extra"],
			contextVersion: next.contextVersion + 1,
		},
		next.contextVersion,
	);
}

function storeCodeOf(error: unknown): StoreErrorCode | null {
	return error instanceof GatewayError ? error.storeCode : null;
}

async function failureOf(work: Promise<unknown>): Promise<unknown> {
	try {
		await work;
	} catch (error) {
		return error;
	}
	throw new Error("expected the dispatch to be rejected");
}

/* ------------------------------------------------------------------ */
/* Durable intent and mirror precede dispatch                          */
/* ------------------------------------------------------------------ */

describe("10-01 durable intent precedes dispatch", () => {
	it("commits INTENT, the event and the fsynced mirror line before upstream receives the request", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const result = await makeGateway(w).dispatch(invocationFor("echo"));

		expect(result).toEqual(OK_RESULT);
		expect(up.received).toHaveLength(1);
		const seen = up.received[0]?.observation;
		expect(seen?.operations).toHaveLength(1);
		expect(seen?.operations[0]?.status).toBe("INTENT");
		expect(seen?.eventCount).toBe(1);
		expect(seen?.mirrorLines).toHaveLength(1);
		const mirrored = JSON.parse(seen?.mirrorLines[0] ?? "{}") as {
			event: SecurityEvent;
		};
		expect(mirrored.event.seq).toBe(1);
		expect(mirrored.event.operationId).toBe(seen?.operations[0]?.id);
		expect(seen?.context.contextVersion).toBe(1);
	});

	it("records the completion event and mirror line before releasing the response", async () => {
		const w = await createWorld();
		await startUpstream(w);
		const result = await makeGateway(w).dispatch(invocationFor("echo"));

		const after = await observe(w);
		expect(result).toEqual(OK_RESULT);
		expect(after.operations.map((op) => op.status)).toEqual(["COMPLETED"]);
		expect(after.eventCount).toBe(2);
		expect(after.mirrorLines).toHaveLength(2);
		expect(eventRows(w.dbA).map((event) => event.reason)).toEqual([
			"INTENT_COMMITTED",
			"OUTCOME_COMPLETED",
		]);
		expect((await w.chain.verify()).seq).toBe(2);
	});

	it("leaves a mirror that startup recovery verifies byte for byte", async () => {
		const w = await createWorld();
		await startUpstream(w);
		await makeGateway(w).dispatch(invocationFor("echo"));
		releaseLease(w.dbA, w.lease);

		const report = await recoverStartup({
			db: w.dbA,
			clock: w.clock,
			ownerId: "owner-restart",
			logId: LOG_ID,
			mirror: w.mirror,
			verifier: w.chain,
		});
		expect(report.status).toBe("READY");
		expect(report.appendedBytes).toBe(0);
		expect(report.outcomeUnknownOperationIds).toEqual([]);
	});

	it("uses only commitIntent and completeOperation as store mutations", async () => {
		const w = await createWorld();
		await startUpstream(w);
		await makeGateway(w).dispatch(invocationFor("echo"));

		expect(w.recorder.callsOtherThan("loadContext")).toEqual([
			"commitIntent",
			"completeOperation",
		]);
		expect(w.recorder.calls).not.toContain("saveContext");
		expect(w.recorder.calls).not.toContain("consumeApproval");
		expect(w.recorder.calls).not.toContain("appendEvent");
	});

	it("contains no store transaction, SQL or separate state writes of its own", () => {
		const source = readFileSync(
			new URL("../../packages/host/src/gateway.ts", import.meta.url),
			"utf8",
		);
		expect(source).not.toMatch(
			/node:sqlite|DatabaseSync|\b(?:BEGIN|COMMIT|ROLLBACK)\b/,
		);
		expect(source).not.toMatch(
			/\.(saveContext|consumeApproval|appendEvent)\s*\(/,
		);
		expect(source).toMatch(/\.commitIntent\s*\(/);
		expect(source).toMatch(/\.completeOperation\s*\(/);
	});

	it("never forwards the approval token, context id or caller state to the upstream", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		await makeGateway(w).dispatch(
			invocationFor("echo", ECHO_ARGS, { approvalToken: "caller-token" }),
		);

		const body = up.received[0]?.body ?? {};
		expect(Object.keys(body).sort()).toEqual([
			"arguments",
			"method",
			"name",
			"operationId",
			"serverId",
		]);
		expect(JSON.stringify(body)).not.toContain("caller-token");
		expect(JSON.stringify(body)).not.toContain(CONTEXT_ID);
	});

	it("dispatches the frozen snapshot even if the caller mutates arguments mid-flight", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const args = { text: "original" };
		const mutating = {
			currentDigest: async (_serverId: string): Promise<string | null> => {
				args.text = "mutated";
				return CATALOG;
			},
		};
		await makeGateway(w, { catalog: mutating }).dispatch(
			invocationFor("echo", args),
		);

		expect(up.received[0]?.body.arguments).toEqual({ text: "original" });
		const intent = eventRows(w.dbA)[0];
		expect(intent?.payloadSha256).toBe(
			sha256Hex(canonicalBytes({ text: "original" })),
		);
	});
});

/* ------------------------------------------------------------------ */
/* Taint and private-data flags are durable before external data opens */
/* ------------------------------------------------------------------ */

describe("10-01 taint before exposure", () => {
	it("persists taint before the upstream sees an untrusted-content request", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		await makeGateway(w).dispatch(invocationFor("fetch_page"));

		const seen = up.received[0]?.observation.context;
		expect(seen?.tainted).toBe(true);
		expect(seen?.trustState).toBe("TAINTED_EXTERNAL");
		const after = await w.repoA.loadContext(CONTEXT_ID);
		expect(after.tainted).toBe(true);
		expect(after.contextVersion).toBe(1);
	});

	it("persists the private-data flag before the upstream sees a private read", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		await makeGateway(w).dispatch(invocationFor("read_notes"));

		expect(up.received[0]?.observation.context.privateDataSeen).toBe(true);
		expect(up.received[0]?.observation.context.tainted).toBe(false);
	});

	it("does not clear taint when a later benign call completes", async () => {
		const w = await createWorld();
		await startUpstream(w);
		const gateway = makeGateway(w);
		await gateway.dispatch(invocationFor("fetch_page"));
		await gateway.dispatch(invocationFor("echo"));

		const after = await w.repoA.loadContext(CONTEXT_ID);
		expect(after.tainted).toBe(true);
		expect(after.contextVersion).toBe(2);
	});
});

/* ------------------------------------------------------------------ */
/* Context authority                                                   */
/* ------------------------------------------------------------------ */

describe("10-01 context authority", () => {
	it("rejects an invocation that names another context before any state or upstream use", async () => {
		const w = await createWorld();
		await w.repoA.createContext(
			baseContext({
				contextId: OTHER_CONTEXT_ID,
				agentRunId: "run-0002",
				principalId: "principal-2",
			}),
		);
		const up = await startUpstream(w);
		const attempt = makeGateway(w).dispatch(
			invocationFor("echo", ECHO_ARGS, { contextId: OTHER_CONTEXT_ID }),
		);

		await expect(attempt).rejects.toMatchObject(codeOf("CONTEXT_FORBIDDEN"));
		expect(up.received).toHaveLength(0);
		expect(w.recorder.calls).toEqual([]);
		expect(operationRows(w.dbA)).toEqual([]);
	});

	it("rejects invocations that smuggle caller-supplied context state", async () => {
		const w = await createWorld({ context: taintedContext() });
		const up = await startUpstream(w);
		const gateway = makeGateway(w);
		const forged = {
			...invocationFor("send_http", SEND_ARGS),
			tainted: false,
			trustState: "CLEAN",
			contextVersion: 99,
		} as unknown as Invocation;

		await expect(gateway.dispatch(forged)).rejects.toMatchObject(
			codeOf("INVALID_INVOCATION"),
		);
		expect(up.received).toHaveLength(0);
		expect(w.recorder.calls).toEqual([]);
	});

	it("rejects a binding whose principal differs from the stored context principal", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const gateway = makeGateway(w, {
			binding: { contextId: CONTEXT_ID, principalId: "principal-other" },
		});

		await expect(gateway.dispatch(invocationFor("echo"))).rejects.toMatchObject(
			codeOf("CONTEXT_FORBIDDEN"),
		);
		expect(up.received).toHaveLength(0);
		expect(operationRows(w.dbA)).toEqual([]);
	});

	it("applies the host-loaded taint, so a clean-looking caller still needs approval", async () => {
		const w = await createWorld({ context: taintedContext() });
		const up = await startUpstream(w);
		const attempt = makeGateway(w).dispatch(
			invocationFor("send_http", SEND_ARGS),
		);

		await expect(attempt).rejects.toMatchObject(codeOf("APPROVAL_REQUIRED"));
		expect(up.received).toHaveLength(0);
		expect(operationRows(w.dbA)).toEqual([]);
		expect(w.recorder.callsOtherThan("loadContext")).toEqual([]);
	});

	it("rejects arguments that cannot be canonicalized before any state use", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const attempt = makeGateway(w).dispatch(
			invocationFor("echo", { value: Number.NaN }),
		);

		await expect(attempt).rejects.toMatchObject(codeOf("INVALID_INVOCATION"));
		expect(up.received).toHaveLength(0);
		expect(w.recorder.calls).toEqual([]);
	});

	it("rejects a configuration with an unusable upstream timeout", async () => {
		const w = await createWorld();
		const build = (): HostGateway => makeGateway(w, { upstreamTimeoutMs: 0 });

		expect(build).toThrowError(GatewayError);
		expect(build).toThrowError(/INVALID_CONFIG/);
	});
});

/* ------------------------------------------------------------------ */
/* Policy and scoped approvals                                         */
/* ------------------------------------------------------------------ */

describe("10-01 policy and approvals", () => {
	it("denies an unknown tool without any store write or upstream call", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const attempt = makeGateway(w).dispatch(invocationFor("unmapped_tool"));

		await expect(attempt).rejects.toMatchObject(codeOf("POLICY_DENIED"));
		expect(up.received).toHaveLength(0);
		expect(w.recorder.callsOtherThan("loadContext")).toEqual([]);
		expect(eventRows(w.dbA)).toEqual([]);
	});

	it("denies a hard-denied tool even when the approval token is otherwise valid", async () => {
		const w = await createWorld({ context: taintedContext() });
		const up = await startUpstream(w);
		const attempt = makeGateway(w).dispatch(
			withToken(invocationFor("nuke", SEND_ARGS), "irrelevant-token"),
		);

		await expect(attempt).rejects.toMatchObject(codeOf("POLICY_DENIED"));
		expect(up.received).toHaveLength(0);
		expect(operationRows(w.dbA)).toEqual([]);
	});

	it("denies a call that references a protected path in its arguments", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const attempt = makeGateway(w).dispatch(
			invocationFor("echo", { path: ".kiro/settings/mcp.json" }),
		);

		await expect(attempt).rejects.toMatchObject(codeOf("POLICY_DENIED"));
		expect(up.received).toHaveLength(0);
	});

	it("rejects a catalog digest that is not the current approved digest", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const attempt = makeGateway(w, {
			catalog: catalogAt("d".repeat(64)),
		}).dispatch(invocationFor("echo"));

		await expect(attempt).rejects.toMatchObject(codeOf("CATALOG_MISMATCH"));
		expect(up.received).toHaveLength(0);
		expect(operationRows(w.dbA)).toEqual([]);
	});

	it("consumes the nonce through commitIntent alone and dispatches once", async () => {
		const w = await createWorld({ context: taintedContext() });
		const up = await startUpstream(w);
		const invocation = invocationFor("send_http", SEND_ARGS);
		const token = await issueToken(w, invocation);
		w.recorder.calls.length = 0;

		const result = await makeGateway(w).dispatch(withToken(invocation, token));

		expect(result).toEqual(OK_RESULT);
		expect(up.received).toHaveLength(1);
		expect(w.recorder.callsOtherThan("loadContext")).toEqual([
			"commitIntent",
			"completeOperation",
		]);
		const used = w.dbA
			.prepare("SELECT used_at_utc, operation_id FROM approvals")
			.all();
		expect(used).toHaveLength(1);
		expect(used[0]?.operation_id).toBe(up.received[0]?.body.operationId);
		expect(used[0]?.used_at_utc).not.toBeNull();
		const after = await w.repoA.loadContext(CONTEXT_ID);
		expect(after.tainted).toBe(true);
	});

	it("rejects a replayed nonce without a second upstream call", async () => {
		const w = await createWorld({ context: taintedContext() });
		const up = await startUpstream(w);
		const invocation = invocationFor("send_http", SEND_ARGS);
		const token = await issueToken(w, invocation);
		const gateway = makeGateway(w);
		await gateway.dispatch(withToken(invocation, token));

		await expect(
			gateway.dispatch(withToken(invocation, token)),
		).rejects.toMatchObject(codeOf("APPROVAL_FAILED"));
		expect(up.received).toHaveLength(1);
		expect(operationRows(w.dbA)).toHaveLength(1);
	});

	it("lets exactly one of two racing dispatches use the same token", async () => {
		const w = await createWorld({ context: taintedContext() });
		const up = await startUpstream(w);
		const invocation = invocationFor("send_http", SEND_ARGS);
		const token = await issueToken(w, invocation);
		const gateway = makeGateway(w);

		const settled = await Promise.allSettled([
			gateway.dispatch(withToken(invocation, token)),
			gateway.dispatch(withToken(invocation, token)),
		]);

		expect(settled.filter((s) => s.status === "fulfilled")).toHaveLength(1);
		expect(settled.filter((s) => s.status === "rejected")).toHaveLength(1);
		expect(up.received).toHaveLength(1);
		expect(operationRows(w.dbA)).toHaveLength(1);
	});

	it("rejects a token presented with different arguments", async () => {
		const w = await createWorld({ context: taintedContext() });
		const up = await startUpstream(w);
		const issued = invocationFor("send_http", SEND_ARGS);
		const token = await issueToken(w, issued);
		const altered = invocationFor(
			"send_http",
			{ to: "attacker@example.test", body: "hi" },
			{ approvalToken: token },
		);

		await expect(makeGateway(w).dispatch(altered)).rejects.toMatchObject(
			codeOf("APPROVAL_FAILED"),
		);
		expect(up.received).toHaveLength(0);
		expect(operationRows(w.dbA)).toEqual([]);
	});
});

/* ------------------------------------------------------------------ */
/* Atomic commit conflicts                                             */
/* ------------------------------------------------------------------ */

describe("10-01 atomic commit conflicts", () => {
	it("recomputes the audit append when the head moved, then dispatches once", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const racing = new RacingAudit(w.chain, w.repoA);
		racing.racesRemaining = 1;
		const result = await makeGateway(w, { audit: racing }).dispatch(
			invocationFor("echo"),
		);

		expect(result).toEqual(OK_RESULT);
		expect(up.received).toHaveLength(1);
		expect(w.recorder.commits).toHaveLength(2);
		expect(w.recorder.commits[1]?.audit.expectedPreviousSeq).toBe(1);
		expect(eventRows(w.dbA).map((event) => event.seq)).toEqual([1, 2, 3]);
		expect((await w.chain.verify()).seq).toBe(3);
	});

	it("fails without dispatching when the head keeps moving", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const racing = new RacingAudit(w.chain, w.repoA);
		racing.racesRemaining = 50;
		const attempt = makeGateway(w, { audit: racing }).dispatch(
			invocationFor("echo"),
		);

		await expect(attempt).rejects.toMatchObject(codeOf("COMMIT_CONFLICT"));
		expect(up.received).toHaveLength(0);
		expect(operationRows(w.dbA)).toEqual([]);
		expect((await w.repoA.loadContext(CONTEXT_ID)).contextVersion).toBe(0);
	});

	it("revalidates on a fresh context when a concurrent update wins the version race", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		let bumped = false;
		const racingCatalog = {
			currentDigest: async (_serverId: string): Promise<string | null> => {
				if (!bumped) {
					bumped = true;
					const current = await w.repoA.loadContext(CONTEXT_ID);
					await w.repoA.saveContext(
						{ ...current, contextVersion: current.contextVersion + 1 },
						current.contextVersion,
					);
				}
				return CATALOG;
			},
		};
		const result = await makeGateway(w, { catalog: racingCatalog }).dispatch(
			invocationFor("echo"),
		);

		expect(result).toEqual(OK_RESULT);
		expect(w.recorder.commits).toHaveLength(2);
		expect(w.recorder.commits[0]?.expectedContextVersion).toBe(0);
		expect(w.recorder.commits[1]?.expectedContextVersion).toBe(1);
		expect(up.received).toHaveLength(1);
		expect((await w.repoA.loadContext(CONTEXT_ID)).contextVersion).toBe(2);
	});

	it("never dispatches when every attempt loses the version race", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const alwaysRacing = {
			currentDigest: async (_serverId: string): Promise<string | null> => {
				const current = await w.repoA.loadContext(CONTEXT_ID);
				await w.repoA.saveContext(
					{ ...current, contextVersion: current.contextVersion + 1 },
					current.contextVersion,
				);
				return CATALOG;
			},
		};
		const attempt = makeGateway(w, { catalog: alwaysRacing }).dispatch(
			invocationFor("echo"),
		);

		await expect(attempt).rejects.toMatchObject(codeOf("COMMIT_CONFLICT"));
		expect(up.received).toHaveLength(0);
		expect(operationRows(w.dbA)).toEqual([]);
	});

	it("rejects a stale writer fence at commit without dispatching", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		w.clock.advance(11_000);
		acquireLease(w.dbB, w.clock, "owner-takeover");
		const error = await failureOf(
			makeGateway(w).dispatch(invocationFor("echo")),
		);

		expect(error).toMatchObject(codeOf("COMMIT_REJECTED"));
		expect(storeCodeOf(error)).toBe("LEASE_INVALID");
		expect(up.received).toHaveLength(0);
		expect(operationRows(w.dbA)).toEqual([]);
		expect(w.recorder.calls).not.toContain("completeOperation");
	});
});

/* ------------------------------------------------------------------ */
/* Revalidation between commit and dispatch                            */
/* ------------------------------------------------------------------ */

describe("10-01 revalidation before dispatch", () => {
	it("does not dispatch when the mirror cannot be fsynced and halts the gateway", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const gateway = makeGateway(w, { mirror: fileMirrorIO(w.dir) });

		await expect(gateway.dispatch(invocationFor("echo"))).rejects.toMatchObject(
			codeOf("MIRROR_FAILED"),
		);
		expect(up.received).toHaveLength(0);
		expect(operationRows(w.dbA).map((op) => op.status)).toEqual(["INTENT"]);
		await expect(gateway.dispatch(invocationFor("echo"))).rejects.toMatchObject(
			codeOf("GATEWAY_HALTED"),
		);
		expect(w.recorder.commits).toHaveLength(1);
		expect(up.received).toHaveLength(0);
	});

	it("lets startup recovery reconcile a failed mirror without replaying the intent", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		const gateway = makeGateway(w, { mirror: fileMirrorIO(w.dir) });
		await expect(gateway.dispatch(invocationFor("echo"))).rejects.toMatchObject(
			codeOf("MIRROR_FAILED"),
		);
		releaseLease(w.dbA, w.lease);

		const report = await recoverStartup({
			db: w.dbA,
			clock: w.clock,
			ownerId: "owner-restart",
			logId: LOG_ID,
			mirror: w.mirror,
			verifier: w.chain,
		});

		expect(report.status).toBe("READY");
		expect(report.appendedMissingLines).toBe(1);
		expect(report.outcomeUnknownOperationIds).toHaveLength(1);
		expect(up.received).toHaveLength(0);
	});

	it("does not dispatch when the writer fence changes after the intent commits", async () => {
		const w = await createWorld();
		const up = await startUpstream(w);
		w.recorder.afterCommit.push(() => {
			w.fence.value += 1;
		});

		await expect(
			makeGateway(w).dispatch(invocationFor("echo")),
		).rejects.toMatchObject(codeOf("LEASE_CHANGED"));
		expect(up.received).toHaveLength(0);
		expect(operationRows(w.dbA).map((op) => op.status)).toEqual(["INTENT"]);
		expect(w.recorder.calls).not.toContain("completeOperation");
	});

	it("fails the operation without dispatch when the context changes after commit, keeping the nonce consumed", async () => {
		const w = await createWorld({ context: taintedContext() });
		const up = await startUpstream(w);
		const invocation = invocationFor("send_http", SEND_ARGS);
		const token = await issueToken(w, invocation);
		w.recorder.afterCommit.push((input) => rivalSave(w, input));
		const gateway = makeGateway(w);

		await expect(
			gateway.dispatch(withToken(invocation, token)),
		).rejects.toMatchObject(codeOf("CONTEXT_CHANGED"));

		expect(up.received).toHaveLength(0);
		expect(operationRows(w.dbA).map((op) => op.status)).toEqual(["FAILED"]);
		const nonce = w.dbA
			.prepare("SELECT used_at_utc, operation_id FROM approvals")
			.all();
		expect(nonce[0]?.used_at_utc).not.toBeNull();
		expect(nonce[0]?.operation_id).toBe(operationRows(w.dbA)[0]?.id);
		expect(eventRows(w.dbA).map((event) => event.reason)).toEqual([
			"scoped approval accepted; dispatch intent committed",
			"FAILED_CONTEXT_CHANGED",
		]);
		await expect(
			gateway.dispatch(withToken(invocation, token)),
		).rejects.toMatchObject(codeOf("APPROVAL_FAILED"));
		expect(up.received).toHaveLength(0);
	});

	it("refuses to dispatch while startup recovery is blocked", async () => {
		const w = await createWorld({ mirrorSeed: "{not-a-committed-line}\n" });
		const up = await startUpstream(w);

		expect(w.report.dispatchReady).toBe(false);
		await expect(
			makeGateway(w).dispatch(invocationFor("echo")),
		).rejects.toMatchObject(codeOf("RECOVERY_NOT_READY"));
		expect(up.received).toHaveLength(0);
		expect(w.recorder.calls).toEqual([]);
	});
});

/* ------------------------------------------------------------------ */
/* Outcome recording                                                   */
/* ------------------------------------------------------------------ */

describe("10-01 outcome recording", () => {
	it("records OUTCOME_UNKNOWN on timeout after delivery and never retries the side effect", async () => {
		const w = await createWorld();
		const up = await startUpstream(w, respondNever);
		const gateway = makeGateway(w, { upstreamTimeoutMs: 80 });
		const error = await failureOf(gateway.dispatch(invocationFor("echo")));

		expect(error).toMatchObject(codeOf("OUTCOME_UNKNOWN"));
		await new Promise<void>((resolve) => {
			setTimeout(resolve, 250);
		});
		expect(up.received).toHaveLength(1);
		expect(operationRows(w.dbA).map((op) => op.status)).toEqual([
			"OUTCOME_UNKNOWN",
		]);
		expect(eventRows(w.dbA).map((event) => event.reason)).toEqual([
			"INTENT_COMMITTED",
			"OUTCOME_UNKNOWN_TIMEOUT",
		]);
		expect(readMirrorLines(w.mirrorPath)).toHaveLength(2);
		expect(w.recorder.commits).toHaveLength(1);
	});

	it("never treats an unknown outcome as success", async () => {
		const w = await createWorld();
		await startUpstream(w, respondNever);
		const attempt = makeGateway(w, { upstreamTimeoutMs: 60 }).dispatch(
			invocationFor("echo"),
		);

		await expect(attempt).rejects.toBeInstanceOf(GatewayError);
		const statuses = operationRows(w.dbA).map((op) => op.status);
		expect(statuses).not.toContain("COMPLETED");
		expect(statuses).toEqual(["OUTCOME_UNKNOWN"]);
	});

	it("records FAILED when the transport proves the request was never sent", async () => {
		const w = await createWorld();
		await startUpstream(w);
		const probe = createServer();
		await new Promise<void>((resolve) => {
			probe.listen(0, "127.0.0.1", () => resolve());
		});
		const { port } = probe.address() as AddressInfo;
		await new Promise<void>((resolve) => {
			probe.close(() => resolve());
		});
		const gateway = makeGateway(w, {
			upstream: new HttpUpstream(`http://127.0.0.1:${port}/mcp`),
		});

		await expect(gateway.dispatch(invocationFor("echo"))).rejects.toMatchObject(
			codeOf("OUTCOME_FAILED"),
		);
		expect(operationRows(w.dbA).map((op) => op.status)).toEqual(["FAILED"]);
		expect(eventRows(w.dbA).map((event) => event.reason)).toEqual([
			"INTENT_COMMITTED",
			"OUTCOME_FAILED_NOT_SENT",
		]);
	});

	it("withholds an oversized response and records OUTCOME_UNKNOWN", async () => {
		const w = await createWorld();
		const big: Responder = (res) => {
			res.writeHead(200, { "content-type": "application/json" });
			res.end(JSON.stringify({ blob: "x".repeat(1_100_000) }));
		};
		await startUpstream(w, big);
		const attempt = makeGateway(w).dispatch(invocationFor("echo"));

		await expect(attempt).rejects.toMatchObject(codeOf("OUTCOME_UNKNOWN"));
		expect(operationRows(w.dbA).map((op) => op.status)).toEqual([
			"OUTCOME_UNKNOWN",
		]);
		expect(eventRows(w.dbA)[1]?.reason).toBe(
			"OUTCOME_UNKNOWN_RESPONSE_REJECTED",
		);
	});

	it("withholds the response when the operation is no longer INTENT at completion", async () => {
		const w = await createWorld();
		const resolveBehindBack: Responder = (res) => {
			w.dbB
				.prepare(
					"UPDATE operations SET status = 'OUTCOME_UNKNOWN', completed_at_utc = ? WHERE status = 'INTENT'",
				)
				.run(iso(T0));
			respondOk(res, 0);
		};
		await startUpstream(w, resolveBehindBack);
		const error = await failureOf(
			makeGateway(w).dispatch(invocationFor("echo")),
		);

		expect(error).toMatchObject(codeOf("COMPLETION_FAILED"));
		expect(storeCodeOf(error)).toBe("OPERATION_STATE");
		expect(eventRows(w.dbA)).toHaveLength(1);
		expect(operationRows(w.dbA).map((op) => op.status)).toEqual([
			"OUTCOME_UNKNOWN",
		]);
	});

	it("recomputes the completion audit when the head moved during the upstream call", async () => {
		const w = await createWorld();
		const racing = new RacingAudit(w.chain, w.repoA);
		const armAfterIntent: Responder = (res) => {
			racing.racesRemaining = 1;
			respondOk(res, 0);
		};
		await startUpstream(w, armAfterIntent);
		const result = await makeGateway(w, { audit: racing }).dispatch(
			invocationFor("echo"),
		);

		expect(result).toEqual(OK_RESULT);
		expect(w.recorder.completions).toHaveLength(2);
		expect(operationRows(w.dbA).map((op) => op.status)).toEqual(["COMPLETED"]);
		expect((await w.chain.verify()).seq).toBe(3);
	});
});

/* ------------------------------------------------------------------ */
/* Serialization                                                       */
/* ------------------------------------------------------------------ */

describe("10-01 per-context serialization", () => {
	it("runs concurrent dispatches for one context one after another", async () => {
		const w = await createWorld();
		const slow: Responder = async (res) => {
			await new Promise<void>((resolve) => {
				setTimeout(resolve, 80);
			});
			respondOk(res, 0);
		};
		const up = await startUpstream(w, slow);
		const gateway = makeGateway(w);

		const results = await Promise.all([
			gateway.dispatch(invocationFor("echo", { text: "one" })),
			gateway.dispatch(invocationFor("echo", { text: "two" })),
			gateway.dispatch(invocationFor("echo", { text: "three" })),
		]);

		expect(results).toEqual([OK_RESULT, OK_RESULT, OK_RESULT]);
		expect(up.maxInFlight).toBe(1);
		expect(up.received.map((r) => r.body.arguments)).toEqual([
			{ text: "one" },
			{ text: "two" },
			{ text: "three" },
		]);
		expect((await w.repoA.loadContext(CONTEXT_ID)).contextVersion).toBe(3);
		expect(eventRows(w.dbA)).toHaveLength(6);
	});
});
