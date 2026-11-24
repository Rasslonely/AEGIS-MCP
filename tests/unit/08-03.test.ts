import { createHash, randomBytes } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import {
	type ApprovalClaims,
	LIMITS,
	type PolicyProfile,
	type ScopedApprovalToken,
	type SecurityEvent,
	validateScopedApprovalToken,
} from "../../packages/core/src/artifacts.js";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import type {
	AgentExecutionContext,
	Clock,
	IntentCommit,
	Invocation,
	JsonValue,
	OperationCompletion,
	PreparedAuditAppend,
	StateRepository,
} from "../../packages/core/src/contracts.js";
import {
	base64urlDecode,
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	importPublicKeySpki,
	type SignatureDomain,
	signDomainPayload,
	verifyDomainPayload,
} from "../../packages/core/src/crypto.js";
import {
	type VerifiedPolicy,
	verifyPolicyProfile,
} from "../../packages/core/src/policy.js";
import {
	APPROVAL_DEFAULT_TTL_MS,
	APPROVAL_NONCE_BYTES,
	APPROVAL_TOKEN_MAX_CHARS,
	ApprovalDispatcher,
	ApprovalError,
	type ApprovalErrorCode,
	ApprovalIssuer,
	type ApprovalRepository,
	type AuditPreparer,
	type AuditRequest,
	CLOCK_SKEW_TOLERANCE_MS,
	decodeApprovalToken,
	encodeApprovalToken,
	escapedArgumentPreview,
	type OperatorIdentity,
	SqliteApprovalLedger,
} from "../../packages/host/src/approvals.js";
import {
	type KeyRole,
	KeysError,
	type TrustedKey,
} from "../../packages/host/src/keys.js";
import type { KeyResolver } from "../../packages/host/src/lockfile.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	acquireLease,
	releaseLease,
	SqliteStateRepository,
	StoreError,
	type WriterLease,
} from "../../packages/host/src/store.js";

/* ------------------------------------------------------------------ */
/* Real-resource harness: temp-file SQLite, two connections, real keys, */
/* real signed policy. Nothing is module-mocked.                        */
/* ------------------------------------------------------------------ */

const T0 = Date.parse("2026-11-24T10:00:00.000Z");
const LOG_ID = "log-main";
const CONTEXT_ID = "ctx-0001";
const RUN_ID = "run-0001";
const PRINCIPAL = "principal-1";
const POLICY_VERSION = "2026.03.1";
const CATALOG = "c".repeat(64);
const SERVER = "alpha";
const SEND_ARGS: JsonValue = { to: "ops@example.test", body: "hello" };

const iso = (ms: number): string => new Date(ms).toISOString();
const hex = (n: number): string => n.toString(16).padStart(64, "0");

interface TestClock extends Clock {
	advance(ms: number): void;
	rollBackWall(ms: number): void;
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
		rollBackWall: (ms) => {
			wall -= ms;
		},
	};
}

const openDbs: DatabaseSync[] = [];
const tempDirs: string[] = [];

afterEach(() => {
	for (const db of openDbs.splice(0)) {
		if (db.isOpen) db.close();
	}
	for (const dir of tempDirs.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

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

/** Pinned-key registry with the same trust semantics as KeyTrustStore. */
class PinnedKeys implements KeyResolver {
	readonly #records = new Map<
		string,
		{ role: KeyRole; status: "TRUSTED" | "REVOKED"; spki: Uint8Array }
	>();

	pin(key: TestKey, role: KeyRole): void {
		this.#records.set(key.keyId, { role, status: "TRUSTED", spki: key.spki });
	}

	revoke(keyId: string): void {
		const record = this.#records.get(keyId);
		if (record === undefined) throw new Error("cannot revoke an unpinned key");
		record.status = "REVOKED";
	}

	async resolve(keyId: string, role: KeyRole): Promise<TrustedKey> {
		const record = this.#records.get(keyId);
		if (record === undefined) throw new KeysError("UNKNOWN_KEY");
		if (record.status !== "TRUSTED") throw new KeysError("KEY_REVOKED");
		if (record.role !== role) throw new KeysError("ROLE_MISMATCH");
		return {
			keyId,
			role,
			approvedAtUtc: iso(T0 - 60_000),
			spki: record.spki,
			publicKey: await importPublicKeySpki(record.spki),
		};
	}
}

type Unsigned = Omit<PolicyProfile, "signature">;

function unsignedProfile(keyId: string): Unsigned {
	return {
		schemaVersion: 1,
		profileId: "profile-approvals",
		policyVersion: POLICY_VERSION,
		trustMode: "STRICT",
		profileCapabilities: ["fs.read", "net.send", "config.write", "host.exec"],
		servers: [
			{
				serverId: SERVER,
				capabilities: ["fs.read", "net.send", "host.exec", "db.admin"],
				tools: [
					{
						method: "tools/call",
						name: "send_http",
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["net.send"],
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
						name: "fetch_and_send",
						risks: ["EXTERNAL_COMMUNICATION_SINK", "UNTRUSTED_CONTENT_SOURCE"],
						requiredCapabilities: ["net.send"],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "echo",
						risks: [],
						requiredCapabilities: [],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "nuke",
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["net.send"],
						hardDeny: true,
					},
					{
						method: "tools/call",
						name: "run_shell",
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["host.exec"],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "needs_db",
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["db.admin"],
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

interface Keys {
	operator: TestKey;
	approval: TestKey;
	otherApproval: TestKey;
	operatorOnly: TestKey;
	receipt: TestKey;
	unpinned: TestKey;
	registry: PinnedKeys;
	policy: VerifiedPolicy;
}

let keys: Keys;

beforeAll(async () => {
	const operator = await makeKey();
	const approval = await makeKey();
	const otherApproval = await makeKey();
	const operatorOnly = await makeKey();
	const receipt = await makeKey();
	const unpinned = await makeKey();
	const registry = new PinnedKeys();
	registry.pin(approval, "approval");
	registry.pin(otherApproval, "approval");
	registry.pin(operatorOnly, "operator");
	registry.pin(receipt, "receipt");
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
		operator,
		approval,
		otherApproval,
		operatorOnly,
		receipt,
		unpinned,
		registry,
		policy: verdict.policy,
	};
});

function baseContext(
	over: Partial<AgentExecutionContext> = {},
): AgentExecutionContext {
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
		grantedCapabilities: ["fs.read"],
		policyVersion: POLICY_VERSION,
		contextVersion: 0,
		status: "ACTIVE",
		...over,
	};
}

function invocationFor(
	name: string,
	args: JsonValue = SEND_ARGS,
	over: Partial<Invocation> = {},
): Invocation {
	return {
		requestId: 41,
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

/* ---- recording repository: real SqliteStateRepository underneath ---- */

class RecordingRepository implements StateRepository {
	readonly calls: string[] = [];
	readonly commits: IntentCommit[] = [];
	readonly inner: SqliteStateRepository;

	constructor(inner: SqliteStateRepository) {
		this.inner = inner;
	}

	commitIntent(input: IntentCommit): Promise<void> {
		this.calls.push("commitIntent");
		this.commits.push(input);
		return this.inner.commitIntent(input);
	}

	completeOperation(input: OperationCompletion): Promise<void> {
		this.calls.push("completeOperation");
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

/* ---- audit preparer: reads the real head and hash-chains the event ---- */

interface PreparerHooks {
	afterRead?: () => Promise<void> | void;
}

class HeadAuditPreparer implements AuditPreparer {
	readonly requests: AuditRequest[] = [];
	readonly #db: DatabaseSync;
	readonly #hooks: PreparerHooks;

	constructor(db: DatabaseSync, hooks: PreparerHooks = {}) {
		this.#db = db;
		this.#hooks = hooks;
	}

	async prepare(request: AuditRequest): Promise<PreparedAuditAppend> {
		this.requests.push(request);
		const head = readHead(this.#db);
		const event = eventFor(head.seq + 1, request);
		const prepared = chain(head, event);
		await this.#hooks.afterRead?.();
		return prepared;
	}
}

interface Head {
	seq: number;
	publicDigest: string;
	privateHmac: string;
}

function readHead(db: DatabaseSync): Head {
	const row = db
		.prepare(
			"SELECT last_seq, public_digest, private_hmac FROM audit_heads WHERE log_id = ?",
		)
		.get(LOG_ID);
	return {
		seq: Number(row?.last_seq),
		publicDigest: String(row?.public_digest),
		privateHmac: String(row?.private_hmac),
	};
}

function eventFor(
	seq: number,
	request: Pick<
		AuditRequest,
		| "operationId"
		| "contextId"
		| "agentRunId"
		| "serverId"
		| "method"
		| "name"
		| "payloadSha256"
		| "decision"
		| "reason"
		| "occurredAtUtc"
	>,
): SecurityEvent {
	return {
		schemaVersion: 1,
		event_id: `evt-${seq}-${request.operationId}`,
		logId: LOG_ID,
		seq,
		contextId: request.contextId,
		agentRunId: request.agentRunId,
		serverId: request.serverId,
		operationId: request.operationId,
		occurredAtUtc: request.occurredAtUtc,
		layer: "POLICY",
		decision: request.decision,
		reason: request.reason,
		method: request.method,
		name: request.name,
		payloadSha256: request.payloadSha256,
		traceparent: null,
		scenario: null,
		source_reference: null,
		execution_mode: "LIVE_INTERCEPTION",
		is_real_interception: true,
		latency_ms: null,
		verification: "PASSED",
		evidenceTier: "tier_1_primary",
	};
}

function chain(head: Head, event: SecurityEvent): PreparedAuditAppend {
	const body = JSON.stringify(event);
	return {
		event,
		expectedPreviousSeq: head.seq,
		expectedPublicDigest: head.publicDigest,
		expectedPrivateHmac: head.privateHmac,
		publicDigest: createHash("sha256")
			.update(`pub|${head.publicDigest}|${body}`)
			.digest("hex"),
		privateHmac: createHash("sha256")
			.update(`prv|${head.privateHmac}|${body}`)
			.digest("hex"),
	};
}

/* ---- world ---- */

interface World {
	clock: TestClock;
	dbA: DatabaseSync;
	dbB: DatabaseSync;
	lease: WriterLease;
	repoA: SqliteStateRepository;
	repoB: SqliteStateRepository;
	recordA: RecordingRepository;
	ledger: SqliteApprovalLedger;
}

function connect(path: string): DatabaseSync {
	const db = openDatabase(path);
	openDbs.push(db);
	return db;
}

async function createWorld(
	context: AgentExecutionContext = baseContext(),
): Promise<World> {
	const dir = mkdtempSync(join(tmpdir(), "aegis-08-03-"));
	tempDirs.push(dir);
	const path = join(dir, "state", "state.sqlite");
	const clock = createClock();
	const dbA = connect(path);
	migrate(dbA, clock);
	const dbB = connect(path);
	const lease = acquireLease(dbA, clock, "owner-a");
	dbA
		.prepare(
			"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
		)
		.run(LOG_ID, hex(1), hex(2));
	const provider = () => ({ ownerId: lease.ownerId, fence: lease.fence });
	const repoA = new SqliteStateRepository(dbA, clock, provider);
	const repoB = new SqliteStateRepository(dbB, clock, provider);
	await repoA.createContext(context);
	return {
		clock,
		dbA,
		dbB,
		lease,
		repoA,
		repoB,
		recordA: new RecordingRepository(repoA),
		ledger: new SqliteApprovalLedger(dbA, clock, provider),
	};
}

function secureRandom(length: number): Uint8Array {
	return new Uint8Array(randomBytes(length));
}

const catalogAt = (digest: string | null = CATALOG) => ({
	currentDigest: async (_serverId: string): Promise<string | null> => digest,
});

function makeIssuer(
	w: World,
	over: Partial<ConstructorParameters<typeof ApprovalIssuer>[0]> = {},
): ApprovalIssuer {
	return new ApprovalIssuer({
		clock: w.clock,
		random: secureRandom,
		signer: {
			keyId: keys.approval.keyId,
			privateKey: keys.approval.privateKey,
		},
		ledger: w.ledger,
		repository: w.recordA,
		policy: keys.policy,
		catalog: catalogAt(),
		...over,
	});
}

function makeDispatcher(
	w: World,
	over: {
		repository?: ApprovalRepository;
		audit?: AuditPreparer;
		keysResolver?: KeyResolver;
		lease?: () => { ownerId: string; fence: number };
		clock?: Clock;
		catalogDigest?: string | null;
	} = {},
): ApprovalDispatcher {
	return new ApprovalDispatcher({
		clock: over.clock ?? w.clock,
		random: secureRandom,
		keys: over.keysResolver ?? keys.registry,
		repository: over.repository ?? w.recordA,
		policy: keys.policy,
		catalog: catalogAt(
			over.catalogDigest === undefined ? CATALOG : over.catalogDigest,
		),
		audit: over.audit ?? new HeadAuditPreparer(w.dbA),
		lease:
			over.lease ??
			(() => ({ ownerId: w.lease.ownerId, fence: w.lease.fence })),
	});
}

function operatorFor(invocation: Invocation): OperatorIdentity {
	const bytes = canonicalBytes(invocation.arguments);
	return {
		operatorId: "operator-farras",
		channel: "TRUSTED_CONSOLE",
		authenticated: true,
		explicitConfirmation: true,
		reviewedEscapedArguments: escapedArgumentPreview(invocation.arguments),
		reviewedArgumentsSha256: createHash("sha256").update(bytes).digest("hex"),
	};
}

async function issue(
	w: World,
	invocation: Invocation = invocationFor("send_http"),
	issuer: ApprovalIssuer = makeIssuer(w),
): Promise<string> {
	return issuer.issueApproval(invocation, operatorFor(invocation));
}

function withToken(invocation: Invocation, token: string): Invocation {
	return { ...invocation, approvalToken: token };
}

/** Builds a validly encoded token with an arbitrary signing key/domain. */
async function forge(
	claims: ApprovalClaims,
	signer: TestKey = keys.approval,
	domain: SignatureDomain = DOMAINS.APPROVAL,
): Promise<string> {
	const signature = await signDomainPayload(
		domain,
		{ ...claims },
		signer.privateKey,
		signer.keyId,
	);
	return encodeApprovalToken({ claims, signature: { ...signature } });
}

async function claimsOf(token: string): Promise<ApprovalClaims> {
	return decodeApprovalToken(token).claims;
}

async function sendHash(): Promise<string> {
	return sha256(canonicalBytes(SEND_ARGS));
}

async function validClaims(
	over: Partial<ApprovalClaims> = {},
): Promise<ApprovalClaims> {
	return {
		schemaVersion: 1,
		principalId: PRINCIPAL,
		contextId: CONTEXT_ID,
		agentRunId: RUN_ID,
		serverId: SERVER,
		approvedAction: "tools/call",
		targetToolName: "send_http",
		canonicalArgumentsSha256: await sendHash(),
		catalogDigest: CATALOG,
		policyVersion: POLICY_VERSION,
		contextVersion: 0,
		nonce: base64urlEncode(new Uint8Array(randomBytes(32))),
		issuedAtUtc: iso(T0),
		expiresAtUtc: iso(T0 + 30_000),
		keyId: keys.approval.keyId,
		...over,
	};
}

/** Registers a forged token's nonce row so only the dispatcher can refuse it. */
async function persist(w: World, claims: ApprovalClaims): Promise<void> {
	await w.ledger.record(claims);
}

function rowsOf(db: DatabaseSync, sql: string): unknown[] {
	return db.prepare(sql).all();
}

function snapshot(db: DatabaseSync): string {
	return JSON.stringify({
		contexts: rowsOf(db, "SELECT * FROM contexts ORDER BY context_id"),
		approvals: rowsOf(db, "SELECT * FROM approvals ORDER BY nonce"),
		operations: rowsOf(db, "SELECT * FROM operations ORDER BY operation_id"),
		heads: rowsOf(db, "SELECT * FROM audit_heads ORDER BY log_id"),
		events: rowsOf(db, "SELECT * FROM security_events ORDER BY log_id, seq"),
	});
}

function countRows(db: DatabaseSync, table: string): number {
	return Number(db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get()?.n);
}

async function failure(promise: Promise<unknown>): Promise<ApprovalError> {
	try {
		await promise;
	} catch (error) {
		if (error instanceof ApprovalError) return error;
		throw error;
	}
	throw new Error("expected the promise to reject with ApprovalError");
}

async function expectCode(
	promise: Promise<unknown>,
	code: ApprovalErrorCode,
): Promise<ApprovalError> {
	const error = await failure(promise);
	expect(error.code).toBe(code);
	return error;
}

/* ------------------------------------------------------------------ */
/* Escaped exact-argument review                                        */
/* ------------------------------------------------------------------ */

describe("escapedArgumentPreview: readable escaped exact arguments", () => {
	it("prints canonical JSON with every non-ASCII code unit escaped", () => {
		const preview = escapedArgumentPreview({
			b: "x\u202Ey",
			a: "caf\u00e9 \u{1F600}",
		});
		expect(preview).toBe('{"a":"caf\\u00e9 \\ud83d\\ude00","b":"x\\u202ey"}');
		for (const ch of preview) {
			const code = ch.charCodeAt(0);
			expect(code >= 0x20 && code <= 0x7e).toBe(true);
		}
	});

	it("is itself valid JSON that decodes to exactly the reviewed value", () => {
		const value: JsonValue = {
			path: "C:\\tmp\\a\u0000b",
			list: [1, true, null, "\u2028"],
			nested: { "k\u00fc": "line\nbreak" },
		};
		expect(JSON.parse(escapedArgumentPreview(value))).toEqual(value);
	});

	it("is independent of key order and JSON spacing", () => {
		expect(escapedArgumentPreview({ a: 1, b: 2 })).toBe(
			escapedArgumentPreview({ b: 2, a: 1 }),
		);
	});

	it("refuses arguments too large to review in full", () => {
		const big: JsonValue = { blob: "a".repeat(LIMITS.maxPreviewChars) };
		expect(() => escapedArgumentPreview(big)).toThrow(ApprovalError);
		try {
			escapedArgumentPreview(big);
		} catch (error) {
			expect(error).toBeInstanceOf(ApprovalError);
			expect(error instanceof ApprovalError ? error.code : "").toBe(
				"ARGUMENTS_NOT_REVIEWABLE",
			);
		}
	});
});

/* ------------------------------------------------------------------ */
/* Token issue                                                          */
/* ------------------------------------------------------------------ */

describe("issueApproval: signed, bounded, domain-separated token", () => {
	it("issues complete claims bound to the invocation, context, catalog and policy", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const claims = await claimsOf(token);
		expect(claims).toEqual({
			schemaVersion: 1,
			principalId: PRINCIPAL,
			contextId: CONTEXT_ID,
			agentRunId: RUN_ID,
			serverId: SERVER,
			approvedAction: "tools/call",
			targetToolName: "send_http",
			canonicalArgumentsSha256: await sendHash(),
			catalogDigest: CATALOG,
			policyVersion: POLICY_VERSION,
			contextVersion: 0,
			nonce: claims.nonce,
			issuedAtUtc: iso(T0),
			expiresAtUtc: iso(T0 + APPROVAL_DEFAULT_TTL_MS),
			keyId: keys.approval.keyId,
		});
	});

	it("uses a 32 byte cryptographic nonce that differs on every issue", async () => {
		const w = await createWorld();
		const first = await claimsOf(await issue(w));
		const second = await claimsOf(await issue(w));
		expect(APPROVAL_NONCE_BYTES).toBe(32);
		expect(base64urlDecode(first.nonce)).toHaveLength(32);
		expect(base64urlDecode(second.nonce)).toHaveLength(32);
		expect(first.nonce).not.toBe(second.nonce);
	});

	it("keeps the approval window within 60 s", async () => {
		const w = await createWorld();
		const claims = await claimsOf(await issue(w));
		const ttl =
			Date.parse(claims.expiresAtUtc) - Date.parse(claims.issuedAtUtc);
		expect(ttl).toBeGreaterThan(0);
		expect(ttl).toBeLessThanOrEqual(LIMITS.maxApprovalTtlMs);
		expect(LIMITS.maxApprovalTtlMs).toBe(60_000);
	});

	it("signs JCS(claims) under AEGIS-APPROVAL-v1 with the approval key and never negotiates an algorithm", async () => {
		const w = await createWorld();
		const token = await issue(w);
		expect(token).toMatch(/^[A-Za-z0-9_-]+$/);
		expect(token).not.toContain(".");
		const decoded = decodeApprovalToken(token);
		expect(decoded.signature.algorithm).toBe("Ed25519");
		expect(decoded.signature.keyId).toBe(decoded.claims.keyId);
		expect(DOMAINS.APPROVAL).toBe("AEGIS-APPROVAL-v1");
		const verdict = await verifyDomainPayload(
			DOMAINS.APPROVAL,
			{ ...decoded.claims },
			decoded.signature,
			keys.approval.spki,
		);
		expect(verdict.ok).toBe(true);
		for (const other of [DOMAINS.RECEIPT, DOMAINS.POLICY, DOMAINS.LOCK]) {
			const wrongDomain = await verifyDomainPayload(
				other,
				{ ...decoded.claims },
				decoded.signature,
				keys.approval.spki,
			);
			expect(wrongDomain.ok).toBe(false);
		}
		const json = new TextDecoder().decode(base64urlDecode(token));
		expect(Object.keys(JSON.parse(json)).sort()).toEqual([
			"claims",
			"signature",
		]);
		expect(validateScopedApprovalToken(JSON.parse(json)).ok).toBe(true);
	});

	it("binds the canonical argument digest: spacing and key order do not matter, content does", async () => {
		const w = await createWorld();
		const reordered = invocationFor("send_http", {
			body: "hello",
			to: "ops@example.test",
		});
		const same = await claimsOf(await issue(w, reordered));
		expect(same.canonicalArgumentsSha256).toBe(await sendHash());
		const changed = invocationFor("send_http", { to: "evil@example.test" });
		const other = await claimsOf(await issue(w, changed));
		expect(other.canonicalArgumentsSha256).not.toBe(await sendHash());
	});

	it("persists the nonce row before returning the token, unused and bound to the context", async () => {
		const w = await createWorld();
		const claims = await claimsOf(await issue(w));
		const row = w.dbA
			.prepare("SELECT * FROM approvals WHERE nonce = ?")
			.get(claims.nonce);
		expect(row?.context_id).toBe(CONTEXT_ID);
		expect(row?.arguments_sha256).toBe(claims.canonicalArgumentsSha256);
		expect(row?.expires_at_utc).toBe(claims.expiresAtUtc);
		expect(row?.used_at_utc).toBeNull();
		expect(row?.operation_id).toBeNull();
		expect(JSON.parse(String(row?.claims_json))).toEqual(claims);
	});

	it("does not mutate the context while issuing", async () => {
		const w = await createWorld();
		const before = JSON.stringify(rowsOf(w.dbA, "SELECT * FROM contexts"));
		await issue(w);
		expect(JSON.stringify(rowsOf(w.dbA, "SELECT * FROM contexts"))).toBe(
			before,
		);
		expect(w.recordA.callsOtherThan("loadContext")).toEqual([]);
	});

	it("honours a shorter TTL and rejects TTL outside 1..60000 ms", async () => {
		const w = await createWorld();
		const short = await claimsOf(
			await issue(
				w,
				invocationFor("send_http"),
				makeIssuer(w, { ttlMs: 5_000 }),
			),
		);
		expect(Date.parse(short.expiresAtUtc) - Date.parse(short.issuedAtUtc)).toBe(
			5_000,
		);
		for (const ttlMs of [0, -1, 60_001, 1.5, Number.NaN]) {
			expect(() => makeIssuer(w, { ttlMs })).toThrow(ApprovalError);
		}
		expect(() => makeIssuer(w, { ttlMs: 60_000 })).not.toThrow();
	});
});

describe("issueApproval: trusted console, authenticated operator, explicit confirmation", () => {
	async function refusedWith(
		over: Partial<OperatorIdentity>,
		code: ApprovalErrorCode,
	): Promise<ApprovalError> {
		const w = await createWorld();
		const invocation = invocationFor("send_http");
		const before = snapshot(w.dbA);
		const error = await expectCode(
			makeIssuer(w).issueApproval(invocation, {
				...operatorFor(invocation),
				...over,
			}),
			code,
		);
		expect(snapshot(w.dbA)).toBe(before);
		return error;
	}

	it("refuses an unauthenticated operator", async () => {
		const error = await refusedWith(
			{ authenticated: false },
			"OPERATOR_NOT_AUTHORIZED",
		);
		expect(error.code).toBe("OPERATOR_NOT_AUTHORIZED");
	});

	it("refuses without explicit confirmation", async () => {
		const error = await refusedWith(
			{ explicitConfirmation: false },
			"OPERATOR_NOT_AUTHORIZED",
		);
		expect(error.code).toBe("OPERATOR_NOT_AUTHORIZED");
	});

	it("refuses any channel other than the trusted console", async () => {
		const channel = "AGENT_CHANNEL" as unknown as OperatorIdentity["channel"];
		const error = await refusedWith({ channel }, "OPERATOR_NOT_AUTHORIZED");
		expect(error.code).toBe("OPERATOR_NOT_AUTHORIZED");
	});

	it("refuses an empty operator id", async () => {
		const error = await refusedWith(
			{ operatorId: "" },
			"OPERATOR_NOT_AUTHORIZED",
		);
		expect(error.code).toBe("OPERATOR_NOT_AUTHORIZED");
	});

	it("refuses when the reviewed preview is not the exact escaped arguments", async () => {
		const error = await refusedWith(
			{ reviewedEscapedArguments: '{"to":"ops@example.test"}' },
			"REVIEW_MISMATCH",
		);
		expect(error.code).toBe("REVIEW_MISMATCH");
	});

	it("refuses when the reviewed digest is not the canonical argument digest", async () => {
		const error = await refusedWith(
			{ reviewedArgumentsSha256: "0".repeat(64) },
			"REVIEW_MISMATCH",
		);
		expect(error.code).toBe("REVIEW_MISMATCH");
	});

	it("refuses a confirmation that was given for an unescaped look-alike preview", async () => {
		const w = await createWorld();
		const invocation = invocationFor("send_http", {
			to: "ops\u202e@example.test",
		});
		const operator = {
			...operatorFor(invocation),
			reviewedEscapedArguments: '{"to":"ops\u202e@example.test"}',
		};
		await expectCode(
			makeIssuer(w).issueApproval(invocation, operator),
			"REVIEW_MISMATCH",
		);
	});
});

describe("issueApproval: hard deny, ceiling, taint and bindings are checked before any approval", () => {
	it("never approves a signed hard-deny tool", async () => {
		const w = await createWorld();
		const invocation = invocationFor("nuke");
		const before = snapshot(w.dbA);
		const error = await expectCode(
			makeIssuer(w).issueApproval(invocation, operatorFor(invocation)),
			"POLICY_DENIED",
		);
		expect(error.message).toContain("HARD_DENY");
		expect(snapshot(w.dbA)).toBe(before);
	});

	it("never approves host execution capability", async () => {
		const w = await createWorld();
		const invocation = invocationFor("run_shell");
		const error = await expectCode(
			makeIssuer(w).issueApproval(invocation, operatorFor(invocation)),
			"POLICY_DENIED",
		);
		expect(error.message).toContain("HARD_DENY");
	});

	it("never approves a protected path in the arguments", async () => {
		const w = await createWorld();
		const invocation = invocationFor("send_http", { path: "/work/.mcp.json" });
		const error = await expectCode(
			makeIssuer(w).issueApproval(invocation, operatorFor(invocation)),
			"POLICY_DENIED",
		);
		expect(error.message).toContain("HARD_DENY");
	});

	it("never approves a capability outside the effective ceiling", async () => {
		const w = await createWorld();
		const invocation = invocationFor("needs_db");
		const error = await expectCode(
			makeIssuer(w).issueApproval(invocation, operatorFor(invocation)),
			"POLICY_DENIED",
		);
		expect(error.message).toContain("CAPABILITY_CEILING");
	});

	it("refuses unknown targets", async () => {
		const w = await createWorld();
		const invocation = invocationFor("not_mapped");
		await expectCode(
			makeIssuer(w).issueApproval(invocation, operatorFor(invocation)),
			"POLICY_DENIED",
		);
	});

	it("refuses when no approval is required", async () => {
		const w = await createWorld();
		const invocation = invocationFor("echo", {});
		await expectCode(
			makeIssuer(w).issueApproval(invocation, operatorFor(invocation)),
			"APPROVAL_NOT_REQUIRED",
		);
	});

	it("refuses a closed context", async () => {
		const w = await createWorld(baseContext({ status: "CLOSED" }));
		const invocation = invocationFor("send_http");
		await expectCode(
			makeIssuer(w).issueApproval(invocation, operatorFor(invocation)),
			"POLICY_DENIED",
		);
	});

	it("refuses a context created under another policy version", async () => {
		const w = await createWorld(baseContext({ policyVersion: "2025.01.0" }));
		const invocation = invocationFor("send_http");
		await expectCode(
			makeIssuer(w).issueApproval(invocation, operatorFor(invocation)),
			"POLICY_DENIED",
		);
	});

	it("refuses an unknown context", async () => {
		const w = await createWorld();
		const invocation = invocationFor("send_http", SEND_ARGS, {
			contextId: "ctx-missing",
		});
		await expectCode(
			makeIssuer(w).issueApproval(invocation, operatorFor(invocation)),
			"CONTEXT_UNAVAILABLE",
		);
	});

	it("refuses a stale or unknown catalog digest", async () => {
		const w = await createWorld();
		const invocation = invocationFor("send_http");
		await expectCode(
			makeIssuer(w, { catalog: catalogAt("d".repeat(64)) }).issueApproval(
				invocation,
				operatorFor(invocation),
			),
			"CATALOG_MISMATCH",
		);
		await expectCode(
			makeIssuer(w, { catalog: catalogAt(null) }).issueApproval(
				invocation,
				operatorFor(invocation),
			),
			"CATALOG_MISMATCH",
		);
	});

	it("refuses malformed invocations", async () => {
		const w = await createWorld();
		const bad: Invocation[] = [
			invocationFor("send_http", SEND_ARGS, { catalogDigest: "xyz" }),
			invocationFor("send_http", SEND_ARGS, { name: "" }),
			invocationFor("send_http", SEND_ARGS, {
				method: "tools/list" as unknown as Invocation["method"],
			}),
			invocationFor("send_http", { n: Number.NaN }),
		];
		for (const invocation of bad) {
			const error = await failure(
				makeIssuer(w).issueApproval(
					invocation,
					operatorFor(invocationFor("send_http")),
				),
			);
			expect(error.code).toBe("INVALID_INVOCATION");
		}
	});

	it("refuses to reuse a nonce: the ledger row persists and cannot be overwritten", async () => {
		const w = await createWorld();
		const fixed = (length: number): Uint8Array =>
			new Uint8Array(length).fill(7);
		const issuer = makeIssuer(w, { random: fixed });
		await issue(w, invocationFor("send_http"), issuer);
		const before = snapshot(w.dbA);
		await expectCode(
			issue(w, invocationFor("send_http"), issuer),
			"NONCE_REUSED",
		);
		expect(snapshot(w.dbA)).toBe(before);
	});

	it("fails closed on a weak or throwing entropy source", async () => {
		const w = await createWorld();
		const short = makeIssuer(w, { random: (n) => new Uint8Array(n - 1) });
		await expectCode(
			issue(w, invocationFor("send_http"), short),
			"ENTROPY_FAILED",
		);
		const throwing = makeIssuer(w, {
			random: () => {
				throw new Error("entropy unavailable");
			},
		});
		await expectCode(
			issue(w, invocationFor("send_http"), throwing),
			"ENTROPY_FAILED",
		);
		expect(countRows(w.dbA, "approvals")).toBe(0);
	});

	it("does not return a token when the ledger cannot persist it", async () => {
		const w = await createWorld();
		releaseLease(w.dbA, w.lease);
		const error = await expectCode(issue(w), "LEDGER_FAILED");
		expect(error.cause).toBeInstanceOf(StoreError);
		expect(countRows(w.dbA, "approvals")).toBe(0);
	});
});

describe("issueApproval: clock rollback blocks issuance", () => {
	it("blocks when the wall clock moves backwards between calls", async () => {
		const w = await createWorld();
		const issuer = makeIssuer(w);
		await issue(w, invocationFor("send_http"), issuer);
		w.clock.rollBackWall(120_000);
		const before = snapshot(w.dbA);
		await expectCode(
			issue(w, invocationFor("send_http"), issuer),
			"CLOCK_ROLLBACK",
		);
		expect(snapshot(w.dbA)).toBe(before);
	});

	it("blocks when wall time lags monotonic time by more than the tolerance", async () => {
		const w = await createWorld();
		let wall = Date.parse(w.clock.nowUtc());
		let mono = w.clock.monotonicMs();
		const skewed: Clock = {
			nowUtc: () => iso(wall),
			monotonicMs: () => mono,
		};
		const guarded = makeIssuer(w, { clock: skewed });
		await issue(w, invocationFor("send_http"), guarded);
		mono += CLOCK_SKEW_TOLERANCE_MS + 5_000;
		wall += 1_000;
		await expectCode(
			issue(w, invocationFor("send_http"), guarded),
			"CLOCK_ROLLBACK",
		);
	});

	it("blocks when the clock reads before the context's latest provenance", async () => {
		const w = await createWorld(
			baseContext({
				provenanceChain: [
					{
						sourceServerId: SERVER,
						mcpMethod: "tools/call",
						mcpName: "fetch",
						traceparent: null,
						payloadSha256: "a".repeat(64),
						observedAtUtc: iso(T0 + 3_600_000),
					},
				],
			}),
		);
		await expectCode(issue(w), "CLOCK_ROLLBACK");
	});

	it("blocks an unreadable clock", async () => {
		const w = await createWorld();
		const broken: Clock = { nowUtc: () => "not-a-time", monotonicMs: () => 1 };
		await expectCode(
			issue(w, invocationFor("send_http"), makeIssuer(w, { clock: broken })),
			"CLOCK_INVALID",
		);
	});
});

/* ------------------------------------------------------------------ */
/* Token decode                                                         */
/* ------------------------------------------------------------------ */

describe("decodeApprovalToken: bounded strict decoding", () => {
	it("round-trips encode/decode", async () => {
		const claims = await validClaims();
		const signature = await signDomainPayload(
			DOMAINS.APPROVAL,
			{ ...claims },
			keys.approval.privateKey,
			keys.approval.keyId,
		);
		const token: ScopedApprovalToken = { claims, signature };
		expect(decodeApprovalToken(encodeApprovalToken(token))).toEqual(token);
	});

	const malformed: [string, () => string | Promise<string>][] = [
		["empty", () => ""],
		["not a string", () => 5 as unknown as string],
		["padding", () => "e30="],
		["standard base64 alphabet", () => "e+/9"],
		["whitespace", () => "e30 "],
		["JWT-looking three segments", () => "aaaa.bbbb.cccc"],
		["not JSON", () => base64urlEncode(new TextEncoder().encode("not json"))],
		["JSON array", () => base64urlEncode(new TextEncoder().encode("[]"))],
		["empty object", () => base64urlEncode(new TextEncoder().encode("{}"))],
		["invalid UTF-8", () => base64urlEncode(Uint8Array.of(0xff, 0xfe, 0xfd))],
		[
			"duplicate keys",
			() =>
				base64urlEncode(
					new TextEncoder().encode('{"claims":{},"claims":{},"signature":{}}'),
				),
		],
		["oversized", () => "A".repeat(APPROVAL_TOKEN_MAX_CHARS + 1)],
	];

	for (const [label, build] of malformed) {
		it(`rejects ${label}`, async () => {
			const token = await build();
			expect(() => decodeApprovalToken(token)).toThrow(ApprovalError);
			try {
				decodeApprovalToken(token);
			} catch (error) {
				expect(error instanceof ApprovalError ? error.code : "").toBe(
					"TOKEN_MALFORMED",
				);
			}
		});
	}

	it("rejects unknown top-level and claim fields (closed schema)", async () => {
		const claims = await validClaims();
		const signature = await signDomainPayload(
			DOMAINS.APPROVAL,
			{ ...claims },
			keys.approval.privateKey,
			keys.approval.keyId,
		);
		const extraTop = base64urlEncode(
			new TextEncoder().encode(
				JSON.stringify({ claims, signature, alg: "none" }),
			),
		);
		const extraClaim = base64urlEncode(
			new TextEncoder().encode(
				JSON.stringify({ claims: { ...claims, admin: true }, signature }),
			),
		);
		for (const token of [extraTop, extraClaim]) {
			expect(() => decodeApprovalToken(token)).toThrow(ApprovalError);
		}
	});

	it("rejects an approval window beyond 60 s or non-positive", async () => {
		for (const expiresAtUtc of [iso(T0 + 60_001), iso(T0), iso(T0 - 1)]) {
			const claims = await validClaims({ expiresAtUtc });
			const token = await forge(claims);
			const error = (() => {
				try {
					decodeApprovalToken(token);
				} catch (caught) {
					return caught;
				}
				return null;
			})();
			expect(error).toBeInstanceOf(ApprovalError);
			expect(error instanceof ApprovalError ? error.code : "").toBe(
				"TOKEN_MALFORMED",
			);
			expect(error instanceof Error ? error.message : "").toContain("60000");
		}
	});

	it("rejects a signature keyId that differs from the claims keyId", async () => {
		const claims = await validClaims();
		const signature = await signDomainPayload(
			DOMAINS.APPROVAL,
			{ ...claims },
			keys.otherApproval.privateKey,
			keys.otherApproval.keyId,
		);
		expect(() =>
			decodeApprovalToken(encodeApprovalToken({ claims, signature })),
		).toThrow(ApprovalError);
	});
});

/* ------------------------------------------------------------------ */
/* Dispatch: a single commitIntent                                      */
/* ------------------------------------------------------------------ */

describe("commitApprovedIntent: the only dispatch consume is one commitIntent", () => {
	it("calls commitIntent exactly once with a fully bound IntentCommit", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const claims = await claimsOf(token);
		const invocation = withToken(invocationFor("send_http"), token);
		const approved = await makeDispatcher(w).commitApprovedIntent(invocation);

		expect(w.recordA.calls.filter((c) => c === "commitIntent")).toHaveLength(1);
		expect(w.recordA.commits).toHaveLength(1);
		const intent = w.recordA.commits[0];
		if (intent === undefined) throw new Error("no intent recorded");
		expect(approved.intent).toBe(intent);
		expect(approved.claims).toEqual(claims);
		expect(intent.operationId).toBe(approved.operationId);
		expect(intent.operationId).not.toBe(String(invocation.requestId));
		expect(intent.expectedContextVersion).toBe(0);
		expect(intent.nextContext.contextVersion).toBe(1);
		expect(intent.approvalClaims).toEqual(claims);
		expect(intent.invocation).toEqual({
			...invocation,
			arguments: SEND_ARGS,
		});
		expect(intent.invocation.approvalToken).toBe(token);
		expect(intent.leaseOwnerId).toBe(w.lease.ownerId);
		expect(intent.leaseFence).toBe(w.lease.fence);
		expect(intent.nowUtc).toBe(w.clock.nowUtc());
		expect(intent.audit.event.operationId).toBe(intent.operationId);
		expect(intent.audit.event.payloadSha256).toBe(await sendHash());
		expect(intent.audit.expectedPreviousSeq).toBe(0);
		expect(approved.argumentsSha256).toBe(await sendHash());
		expect(await sha256(approved.canonicalArguments)).toBe(await sendHash());
	});

	it("never touches consumeApproval, saveContext, appendEvent or completeOperation", async () => {
		const w = await createWorld();
		const token = await issue(w);
		await makeDispatcher(w).commitApprovedIntent(
			withToken(invocationFor("send_http"), token),
		);
		expect(w.recordA.callsOtherThan("loadContext", "commitIntent")).toEqual([]);
	});

	it("persists context, nonce, operation INTENT, event and head atomically in one commit", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const claims = await claimsOf(token);
		const approved = await makeDispatcher(w).commitApprovedIntent(
			withToken(invocationFor("send_http"), token),
		);
		const context = await w.repoB.loadContext(CONTEXT_ID);
		expect(context.contextVersion).toBe(1);
		expect(context.tainted).toBe(true);
		const nonce = w.dbA
			.prepare(
				"SELECT used_at_utc, operation_id FROM approvals WHERE nonce = ?",
			)
			.get(claims.nonce);
		expect(nonce?.operation_id).toBe(approved.operationId);
		expect(nonce?.used_at_utc).toBe(w.clock.nowUtc());
		const op = w.dbA
			.prepare(
				"SELECT status, arguments_sha256 FROM operations WHERE operation_id = ?",
			)
			.get(approved.operationId);
		expect(op?.status).toBe("INTENT");
		expect(op?.arguments_sha256).toBe(await sendHash());
		expect(countRows(w.dbA, "security_events")).toBe(1);
		expect(readHead(w.dbA).seq).toBe(1);
	});

	it("freezes a canonical snapshot of the arguments that is what gets dispatched", async () => {
		const w = await createWorld();
		const args = { to: "ops@example.test", body: "hello" };
		const token = await issue(w, invocationFor("send_http", args));
		const live = withToken(invocationFor("send_http", args), token);
		const approved = await makeDispatcher(w).commitApprovedIntent(live);
		args.to = "attacker@example.test";
		const frozen = approved.intent.invocation;
		expect(Object.isFrozen(frozen)).toBe(true);
		expect(Object.isFrozen(frozen.arguments)).toBe(true);
		expect(frozen.arguments).toEqual(SEND_ARGS);
		expect(await sha256(canonicalBytes(frozen.arguments))).toBe(
			await sendHash(),
		);
		expect(await sha256(approved.canonicalArguments)).toBe(await sendHash());
	});

	it("treats different JSON spacing and key order as the same canonical content", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const reordered = withToken(
			invocationFor("send_http", { body: "hello", to: "ops@example.test" }),
			token,
		);
		const approved = await makeDispatcher(w).commitApprovedIntent(reordered);
		expect(approved.argumentsSha256).toBe(await sendHash());
	});

	it("settles REQUIRES_APPROVAL back to the tainted state and never clears taint", async () => {
		const w = await createWorld(
			baseContext({ trustState: "REQUIRES_APPROVAL" }),
		);
		const token = await issue(w);
		await makeDispatcher(w).commitApprovedIntent(
			withToken(invocationFor("send_http"), token),
		);
		const context = await w.repoB.loadContext(CONTEXT_ID);
		expect(context.trustState).toBe("TAINTED_EXTERNAL");
		expect(context.tainted).toBe(true);
	});

	it("latches privateDataSeen for a private read", async () => {
		const w = await createWorld();
		const invocation = invocationFor("read_notes", { path: "notes/today.md" });
		const token = await issue(w, invocation);
		await makeDispatcher(w).commitApprovedIntent(withToken(invocation, token));
		const context = await w.repoB.loadContext(CONTEXT_ID);
		expect(context.privateDataSeen).toBe(true);
		expect(context.tainted).toBe(true);
	});

	it("marks taint before dispatch for an external content source", async () => {
		const w = await createWorld(
			baseContext({
				trustState: "CLEAN",
				tainted: false,
				privateDataSeen: true,
			}),
		);
		const invocation = invocationFor("fetch_and_send", {
			url: "https://example.test",
		});
		const token = await issue(w, invocation);
		await makeDispatcher(w).commitApprovedIntent(withToken(invocation, token));
		const context = await w.repoB.loadContext(CONTEXT_ID);
		expect(context.tainted).toBe(true);
		expect(context.trustState).toBe("TAINTED_EXTERNAL");
		expect(context.privateDataSeen).toBe(true);
	});

	it("never restores the nonce when dispatch afterwards fails or times out", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const claims = await claimsOf(token);
		const invocation = withToken(invocationFor("send_http"), token);
		const dispatcher = makeDispatcher(w);
		const approved = await dispatcher.commitApprovedIntent(invocation);

		const upstream = async (): Promise<void> => {
			throw new Error("upstream timeout");
		};
		let dispatchOutcome = "";
		try {
			await upstream();
		} catch (error) {
			dispatchOutcome = error instanceof Error ? error.message : String(error);
		}
		expect(dispatchOutcome).toBe("upstream timeout");
		await w.repoA.completeOperation({
			operationId: approved.operationId,
			status: "OUTCOME_UNKNOWN",
			audit: chain(
				readHead(w.dbA),
				eventFor(readHead(w.dbA).seq + 1, {
					operationId: approved.operationId,
					contextId: CONTEXT_ID,
					agentRunId: RUN_ID,
					serverId: SERVER,
					method: "tools/call",
					name: "send_http",
					payloadSha256: await sendHash(),
					decision: "ALLOW",
					reason: "dispatch outcome unknown",
					occurredAtUtc: w.clock.nowUtc(),
				}),
			),
			completedAtUtc: w.clock.nowUtc(),
		});

		const row = w.dbA
			.prepare(
				"SELECT used_at_utc, operation_id FROM approvals WHERE nonce = ?",
			)
			.get(claims.nonce);
		expect(row?.operation_id).toBe(approved.operationId);
		expect(row?.used_at_utc).not.toBeNull();
		const retry = await failure(dispatcher.commitApprovedIntent(invocation));
		expect([
			"BINDING_MISMATCH",
			"COMMIT_REJECTED",
			"COMMIT_CONFLICT",
		]).toContain(retry.code);
		expect(countRows(w.dbA, "operations")).toBe(1);
	});

	it("refuses the nonce after the standalone helper consumed it, without any dispatch", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const claims = await claimsOf(token);
		// consumeApproval is a standalone, non-dispatch helper: exercised here only as a test fixture.
		const consumed = await w.repoB.consumeApproval(
			claims.nonce,
			CONTEXT_ID,
			claims.canonicalArgumentsSha256,
			w.clock.nowUtc(),
		);
		expect(consumed).toBe(true);
		expect(
			await w.repoB.consumeApproval(
				claims.nonce,
				CONTEXT_ID,
				claims.canonicalArgumentsSha256,
				w.clock.nowUtc(),
			),
		).toBe(false);
		const before = snapshot(w.dbA);
		const error = await expectCode(
			makeDispatcher(w).commitApprovedIntent(
				withToken(invocationFor("send_http"), token),
			),
			"COMMIT_REJECTED",
		);
		expect(error.storeCode).toBe("APPROVAL_REJECTED");
		expect(snapshot(w.dbA)).toBe(before);
		expect(countRows(w.dbA, "operations")).toBe(0);
	});

	it("never calls the standalone helper or separate writers from the dispatch source", () => {
		const source = readFileSync(
			new URL("../../packages/host/src/approvals.ts", import.meta.url),
			"utf8",
		);
		expect(source).not.toMatch(/\.consumeApproval\s*\(/);
		expect(source).not.toMatch(/\.saveContext\s*\(/);
		expect(source).not.toMatch(/\.appendEvent\s*\(/);
		expect(source).not.toMatch(/\.completeOperation\s*\(/);
		expect(source.match(/\.commitIntent\s*\(/g)).toHaveLength(1);
	});
});

/* ------------------------------------------------------------------ */
/* Dispatch: rejections happen before any commit                        */
/* ------------------------------------------------------------------ */

describe("commitApprovedIntent: validation failures never reach commitIntent", () => {
	async function rejected(
		w: World,
		invocation: Invocation,
		code: ApprovalErrorCode,
		dispatcher: ApprovalDispatcher = makeDispatcher(w),
	): Promise<ApprovalError> {
		const before = snapshot(w.dbA);
		const error = await expectCode(
			dispatcher.commitApprovedIntent(invocation),
			code,
		);
		expect(w.recordA.calls).not.toContain("commitIntent");
		expect(snapshot(w.dbA)).toBe(before);
		return error;
	}

	it("requires an approval token", async () => {
		const w = await createWorld();
		const error = await rejected(
			w,
			invocationFor("send_http"),
			"TOKEN_MISSING",
		);
		expect(error.code).toBe("TOKEN_MISSING");
	});

	it("rejects a malformed token", async () => {
		const w = await createWorld();
		const error = await rejected(
			w,
			withToken(invocationFor("send_http"), "!!!"),
			"TOKEN_MALFORMED",
		);
		expect(error.code).toBe("TOKEN_MALFORMED");
	});

	it("rejects a token signed under another domain", async () => {
		const w = await createWorld();
		const claims = await validClaims();
		await persist(w, claims);
		const token = await forge(claims, keys.approval, DOMAINS.RECEIPT);
		const error = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"SIGNATURE_INVALID",
		);
		expect(error.code).toBe("SIGNATURE_INVALID");
	});

	it("rejects a token whose claims were altered after signing", async () => {
		const w = await createWorld();
		const claims = await validClaims();
		await persist(w, claims);
		const signature = await signDomainPayload(
			DOMAINS.APPROVAL,
			{ ...claims },
			keys.approval.privateKey,
			keys.approval.keyId,
		);
		const altered = { ...claims, targetToolName: "echo" };
		const token = encodeApprovalToken({ claims: altered, signature });
		const error = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"SIGNATURE_INVALID",
		);
		expect(error.code).toBe("SIGNATURE_INVALID");
	});

	it("rejects a signature value from a different payload", async () => {
		const w = await createWorld();
		const claims = await validClaims();
		await persist(w, claims);
		const other = await validClaims({ contextVersion: 5 });
		const foreign = await signDomainPayload(
			DOMAINS.APPROVAL,
			{ ...other },
			keys.approval.privateKey,
			keys.approval.keyId,
		);
		const token = encodeApprovalToken({ claims, signature: foreign });
		const error = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"SIGNATURE_INVALID",
		);
		expect(error.code).toBe("SIGNATURE_INVALID");
	});

	it("rejects keys that are unpinned, revoked, or pinned for another role", async () => {
		const w = await createWorld();
		const forgeries: [TestKey, ApprovalErrorCode][] = [
			[keys.unpinned, "KEY_UNTRUSTED"],
			[keys.operatorOnly, "KEY_UNTRUSTED"],
			[keys.receipt, "KEY_UNTRUSTED"],
		];
		for (const [signer, code] of forgeries) {
			const claims = await validClaims({ keyId: signer.keyId });
			await persist(w, claims);
			const token = await forge(claims, signer);
			const error = await rejected(
				w,
				withToken(invocationFor("send_http"), token),
				code,
			);
			expect(error.code).toBe(code);
		}
		const revocable = new PinnedKeys();
		revocable.pin(keys.approval, "approval");
		revocable.revoke(keys.approval.keyId);
		const claims = await validClaims();
		await persist(w, claims);
		const token = await forge(claims);
		const revoked = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"KEY_UNTRUSTED",
			makeDispatcher(w, { keysResolver: revocable }),
		);
		expect(revoked.code).toBe("KEY_UNTRUSTED");
	});

	it("rejects an expired token", async () => {
		const w = await createWorld();
		const token = await issue(w);
		w.clock.advance(APPROVAL_DEFAULT_TTL_MS + 1);
		const error = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"TOKEN_EXPIRED",
		);
		expect(error.code).toBe("TOKEN_EXPIRED");
	});

	it("rejects exactly at the expiry instant", async () => {
		const w = await createWorld();
		const token = await issue(w);
		w.clock.advance(APPROVAL_DEFAULT_TTL_MS);
		const error = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"TOKEN_EXPIRED",
		);
		expect(error.code).toBe("TOKEN_EXPIRED");
	});

	it("rejects a token whose TTL exceeds 60 s even when correctly signed", async () => {
		const w = await createWorld();
		const claims = await validClaims({ expiresAtUtc: iso(T0 + 61_000) });
		const token = await forge(claims);
		const error = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"TOKEN_MALFORMED",
		);
		expect(error.code).toBe("TOKEN_MALFORMED");
	});

	it("blocks verification when the clock rolls back behind the token's issue time", async () => {
		const w = await createWorld();
		w.clock.advance(5_000);
		const token = await issue(w);
		w.clock.rollBackWall(10_000);
		const error = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"CLOCK_ROLLBACK",
		);
		expect(error.code).toBe("CLOCK_ROLLBACK");
	});

	it("blocks verification when the dispatcher's own clock moved backwards", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const dispatcher = makeDispatcher(w);
		const probe = withToken(invocationFor("send_http"), "!!!");
		await expectCode(dispatcher.commitApprovedIntent(probe), "TOKEN_MALFORMED");
		w.clock.rollBackWall(60_000);
		await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"CLOCK_ROLLBACK",
			dispatcher,
		);
	});

	const bindingCases: [string, Partial<ApprovalClaims>][] = [
		["contextId", { contextId: "ctx-other" }],
		["principalId", { principalId: "principal-2" }],
		["agentRunId", { agentRunId: "run-other" }],
		["serverId", { serverId: "beta" }],
		["approvedAction", { approvedAction: "resources/read" }],
		["targetToolName", { targetToolName: "echo" }],
		["canonicalArgumentsSha256", { canonicalArgumentsSha256: "9".repeat(64) }],
		["catalogDigest", { catalogDigest: "d".repeat(64) }],
		["policyVersion", { policyVersion: "2025.01.0" }],
		["contextVersion", { contextVersion: 3 }],
	];

	for (const [field, over] of bindingCases) {
		it(`rejects a validly signed token with a mismatched ${field}`, async () => {
			const w = await createWorld();
			const claims = await validClaims(over);
			const token = await forge(claims);
			const error = await rejected(
				w,
				withToken(invocationFor("send_http"), token),
				"BINDING_MISMATCH",
			);
			expect(error.message).toContain(field);
		});
	}

	it("rejects a correct token presented with a changed invocation", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const variants: Invocation[] = [
			invocationFor("send_http", { to: "evil@example.test", body: "hello" }),
			invocationFor("send_http", SEND_ARGS, { serverId: "beta" }),
			invocationFor("echo", {}),
			invocationFor("send_http", SEND_ARGS, { catalogDigest: "d".repeat(64) }),
		];
		for (const variant of variants) {
			const error = await failure(
				makeDispatcher(w).commitApprovedIntent(withToken(variant, token)),
			);
			expect([
				"BINDING_MISMATCH",
				"POLICY_DENIED",
				"CATALOG_MISMATCH",
				"APPROVAL_NOT_REQUIRED",
			]).toContain(error.code);
		}
		expect(w.recordA.calls).not.toContain("commitIntent");
		expect(countRows(w.dbA, "operations")).toBe(0);
	});

	it("rejects a stale current catalog digest", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const stale = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"CATALOG_MISMATCH",
			makeDispatcher(w, { catalogDigest: "e".repeat(64) }),
		);
		expect(stale.code).toBe("CATALOG_MISMATCH");
		const absent = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"CATALOG_MISMATCH",
			makeDispatcher(w, { catalogDigest: null }),
		);
		expect(absent.code).toBe("CATALOG_MISMATCH");
	});

	it("denies a hard-deny action even with a valid signature", async () => {
		const w = await createWorld();
		const claims = await validClaims({ targetToolName: "nuke" });
		await persist(w, claims);
		const token = await forge(claims);
		const error = await rejected(
			w,
			withToken(invocationFor("nuke"), token),
			"POLICY_DENIED",
		);
		expect(error.message).toContain("HARD_DENY");
	});

	it("denies a capability outside the ceiling even with a valid signature", async () => {
		const w = await createWorld();
		const claims = await validClaims({ targetToolName: "needs_db" });
		await persist(w, claims);
		const token = await forge(claims);
		const error = await rejected(
			w,
			withToken(invocationFor("needs_db"), token),
			"POLICY_DENIED",
		);
		expect(error.message).toContain("CAPABILITY_CEILING");
	});

	it("denies a protected path even with a valid signature", async () => {
		const w = await createWorld();
		const args: JsonValue = { path: ".kiro/settings/mcp.json" };
		const claims = await validClaims({
			canonicalArgumentsSha256: await sha256(canonicalBytes(args)),
		});
		await persist(w, claims);
		const token = await forge(claims);
		const error = await rejected(
			w,
			withToken(invocationFor("send_http", args), token),
			"POLICY_DENIED",
		);
		expect(error.code).toBe("POLICY_DENIED");
	});

	it("does not spend a token when the action no longer needs approval", async () => {
		const w = await createWorld();
		const claims = await validClaims({
			targetToolName: "echo",
			canonicalArgumentsSha256: await sha256(canonicalBytes({})),
		});
		await persist(w, claims);
		const token = await forge(claims);
		await rejected(
			w,
			withToken(invocationFor("echo", {}), token),
			"APPROVAL_NOT_REQUIRED",
		);
		const row = w.dbA.prepare("SELECT used_at_utc FROM approvals").get();
		expect(row?.used_at_utc).toBeNull();
	});

	it("rejects a closed context", async () => {
		const w = await createWorld();
		const token = await issue(w);
		await w.repoA.saveContext(
			baseContext({ status: "CLOSED", contextVersion: 1 }),
			0,
		);
		const error = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"POLICY_DENIED",
		);
		expect(error.code).toBe("POLICY_DENIED");
	});

	it("rejects an unknown context", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const error = await rejected(
			w,
			withToken(
				invocationFor("send_http", SEND_ARGS, { contextId: "ctx-missing" }),
				token,
			),
			"CONTEXT_UNAVAILABLE",
		);
		expect(error.code).toBe("CONTEXT_UNAVAILABLE");
	});

	it("rejects an audit preparation that is not bound to the invocation", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const bad: AuditPreparer = {
			prepare: async (request) => {
				const head = readHead(w.dbA);
				return chain(
					head,
					eventFor(head.seq + 1, { ...request, payloadSha256: "f".repeat(64) }),
				);
			},
		};
		const error = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"AUDIT_FAILED",
			makeDispatcher(w, { audit: bad }),
		);
		expect(error.code).toBe("AUDIT_FAILED");
	});

	it("surfaces an audit preparer failure without committing", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const failing: AuditPreparer = {
			prepare: async () => {
				throw new Error("audit key unavailable");
			},
		};
		const error = await rejected(
			w,
			withToken(invocationFor("send_http"), token),
			"AUDIT_FAILED",
			makeDispatcher(w, { audit: failing }),
		);
		expect(error.cause).toBeInstanceOf(Error);
	});
});

/* ------------------------------------------------------------------ */
/* Atomicity, CAS and races                                             */
/* ------------------------------------------------------------------ */

class Barrier {
	readonly #parties: number;
	#arrived = 0;
	#release: (() => void) | null = null;
	readonly #gate: Promise<void>;

	constructor(parties: number) {
		this.#parties = parties;
		this.#gate = new Promise<void>((resolve) => {
			this.#release = resolve;
		});
	}

	async arrive(): Promise<void> {
		this.#arrived += 1;
		if (this.#arrived >= this.#parties) this.#release?.();
		await this.#gate;
	}
}

describe("commitApprovedIntent: CAS conflicts roll back everything", () => {
	it("lets exactly one of two racing transactions win the same nonce and prepared head", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const claims = await claimsOf(token);
		const barrier = new Barrier(2);
		const recordB = new RecordingRepository(w.repoB);
		const dispatchA = makeDispatcher(w, {
			audit: new HeadAuditPreparer(w.dbA, {
				afterRead: () => barrier.arrive(),
			}),
		});
		const dispatchB = makeDispatcher(w, {
			repository: recordB,
			audit: new HeadAuditPreparer(w.dbB, {
				afterRead: () => barrier.arrive(),
			}),
		});
		const invocation = withToken(invocationFor("send_http"), token);
		const settled = await Promise.allSettled([
			dispatchA.commitApprovedIntent(invocation),
			dispatchB.commitApprovedIntent(invocation),
		]);
		const winners = settled.filter((s) => s.status === "fulfilled");
		const losers = settled.filter((s) => s.status === "rejected");
		expect(winners).toHaveLength(1);
		expect(losers).toHaveLength(1);
		const loser = losers[0];
		if (loser?.status !== "rejected") throw new Error("no loser");
		expect(loser.reason).toBeInstanceOf(ApprovalError);
		expect(["COMMIT_CONFLICT", "COMMIT_REJECTED"]).toContain(
			(loser.reason as ApprovalError).code,
		);
		expect(
			w.recordA.calls.concat(recordB.calls).filter((c) => c === "commitIntent"),
		).toHaveLength(2);
		expect(countRows(w.dbA, "operations")).toBe(1);
		expect(countRows(w.dbA, "security_events")).toBe(1);
		expect(readHead(w.dbA).seq).toBe(1);
		expect((await w.repoA.loadContext(CONTEXT_ID)).contextVersion).toBe(1);
		const used = w.dbA
			.prepare(
				"SELECT COUNT(*) AS n FROM approvals WHERE nonce = ? AND used_at_utc IS NOT NULL",
			)
			.get(claims.nonce);
		expect(Number(used?.n)).toBe(1);
	});

	const staleHeads: [string, string][] = [
		["seq", ""],
		[
			"publicDigest",
			`UPDATE audit_heads SET public_digest = '${hex(77)}' WHERE log_id = 'log-main'`,
		],
		[
			"privateHmac",
			`UPDATE audit_heads SET private_hmac = '${hex(88)}' WHERE log_id = 'log-main'`,
		],
	];

	for (const [label, sql] of staleHeads) {
		it(`rolls back atomically when the prepared head's ${label} is stale, then retries cleanly`, async () => {
			const w = await createWorld();
			const token = await issue(w);
			const claims = await claimsOf(token);
			let advanced = false;
			const racing = new HeadAuditPreparer(w.dbA, {
				afterRead: async () => {
					if (advanced) return;
					advanced = true;
					if (label === "seq") {
						const head = readHead(w.dbB);
						const other = eventFor(head.seq + 1, {
							operationId: "op-intruder",
							contextId: CONTEXT_ID,
							agentRunId: RUN_ID,
							serverId: SERVER,
							method: "tools/call",
							name: "echo",
							payloadSha256: "a".repeat(64),
							decision: "ALLOW",
							reason: "concurrent writer",
							occurredAtUtc: w.clock.nowUtc(),
						});
						await w.repoB.appendEvent(other, chain(head, other));
					} else {
						w.dbB.exec(sql);
					}
				},
			});
			const dispatcher = makeDispatcher(w, { audit: racing });
			const invocation = withToken(invocationFor("send_http"), token);

			let before = "";
			const guarded: AuditPreparer = {
				prepare: async (request) => {
					const prepared = await racing.prepare(request);
					before = snapshot(w.dbA);
					return prepared;
				},
			};
			const failing = makeDispatcher(w, { audit: guarded });
			const error = await expectCode(
				failing.commitApprovedIntent(invocation),
				"COMMIT_CONFLICT",
			);
			expect(error.storeCode).toBe("AUDIT_CONFLICT");
			expect(snapshot(w.dbA)).toBe(before);
			expect(countRows(w.dbA, "operations")).toBe(0);
			const row = w.dbA
				.prepare(
					"SELECT used_at_utc, operation_id FROM approvals WHERE nonce = ?",
				)
				.get(claims.nonce);
			expect(row?.used_at_utc).toBeNull();
			expect(row?.operation_id).toBeNull();
			expect((await w.repoA.loadContext(CONTEXT_ID)).contextVersion).toBe(0);

			const retried = await dispatcher.commitApprovedIntent(invocation);
			expect(retried.operationId).not.toBe("");
			expect(countRows(w.dbA, "operations")).toBe(1);
			expect((await w.repoA.loadContext(CONTEXT_ID)).contextVersion).toBe(1);
		});
	}

	it("rolls back when the context version changes between preparation and commit", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const claims = await claimsOf(token);
		let before = "";
		const preparer = new HeadAuditPreparer(w.dbA, {
			afterRead: async () => {
				await w.repoB.saveContext(
					baseContext({ contextVersion: 1, privateDataSeen: true }),
					0,
				);
				before = snapshot(w.dbA);
			},
		});
		const invocation = withToken(invocationFor("send_http"), token);
		const error = await expectCode(
			makeDispatcher(w, { audit: preparer }).commitApprovedIntent(invocation),
			"COMMIT_CONFLICT",
		);
		expect(error.storeCode).toBe("CONTEXT_CONFLICT");
		expect(snapshot(w.dbA)).toBe(before);
		const row = w.dbA
			.prepare("SELECT used_at_utc FROM approvals WHERE nonce = ?")
			.get(claims.nonce);
		expect(row?.used_at_utc).toBeNull();
		// The approval was bound to context version 0, so a retry must be refused outright.
		await expectCode(
			makeDispatcher(w).commitApprovedIntent(invocation),
			"BINDING_MISMATCH",
		);
		expect(countRows(w.dbA, "operations")).toBe(0);
	});

	it("rolls back when the writer lease fence is taken over mid-flight", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const claims = await claimsOf(token);
		let before = "";
		const preparer = new HeadAuditPreparer(w.dbA, {
			afterRead: () => {
				releaseLease(w.dbA, w.lease);
				acquireLease(w.dbB, w.clock, "owner-b");
				before = snapshot(w.dbA);
			},
		});
		const error = await expectCode(
			makeDispatcher(w, { audit: preparer }).commitApprovedIntent(
				withToken(invocationFor("send_http"), token),
			),
			"COMMIT_REJECTED",
		);
		expect(error.storeCode).toBe("LEASE_INVALID");
		expect(snapshot(w.dbA)).toBe(before);
		const row = w.dbA
			.prepare("SELECT used_at_utc FROM approvals WHERE nonce = ?")
			.get(claims.nonce);
		expect(row?.used_at_utc).toBeNull();
		expect(countRows(w.dbA, "operations")).toBe(0);
	});

	it("surfaces unexpected store failures as COMMIT_FAILED and leaves nothing behind", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const throwing: ApprovalRepository = {
			loadContext: (id) => w.repoA.loadContext(id),
			commitIntent: async () => {
				throw new Error("disk I/O error");
			},
		};
		const before = snapshot(w.dbA);
		const error = await expectCode(
			makeDispatcher(w, { repository: throwing }).commitApprovedIntent(
				withToken(invocationFor("send_http"), token),
			),
			"COMMIT_FAILED",
		);
		expect(error.cause).toBeInstanceOf(Error);
		expect(snapshot(w.dbA)).toBe(before);
	});

	it("serializes calls for the same context inside one dispatcher", async () => {
		const w = await createWorld();
		const first = await issue(w);
		const second = await issue(w);
		const dispatcher = makeDispatcher(w);
		const settled = await Promise.allSettled([
			dispatcher.commitApprovedIntent(
				withToken(invocationFor("send_http"), first),
			),
			dispatcher.commitApprovedIntent(
				withToken(invocationFor("send_http"), second),
			),
		]);
		expect(settled.map((s) => s.status)).toEqual(["fulfilled", "rejected"]);
		const loser = settled[1];
		if (loser?.status !== "rejected") throw new Error("expected a loser");
		expect((loser.reason as ApprovalError).code).toBe("BINDING_MISMATCH");
		expect(countRows(w.dbA, "operations")).toBe(1);
		expect(w.recordA.calls.filter((c) => c === "commitIntent")).toHaveLength(1);
	});

	it("keeps one failed call from blocking the next call for the same context", async () => {
		const w = await createWorld();
		const token = await issue(w);
		const dispatcher = makeDispatcher(w);
		const results = await Promise.allSettled([
			dispatcher.commitApprovedIntent(
				withToken(invocationFor("send_http"), "!!!"),
			),
			dispatcher.commitApprovedIntent(
				withToken(invocationFor("send_http"), token),
			),
		]);
		expect(results.map((r) => r.status)).toEqual(["rejected", "fulfilled"]);
	});
});

/* ------------------------------------------------------------------ */
/* Ledger                                                               */
/* ------------------------------------------------------------------ */

describe("SqliteApprovalLedger", () => {
	it("rejects invalid claims and unknown contexts", async () => {
		const w = await createWorld();
		const bad = { ...(await validClaims()), contextId: "ctx-missing" };
		await expectCode(w.ledger.record(bad), "LEDGER_FAILED");
		const ttl = await validClaims({ expiresAtUtc: iso(T0 + 120_000) });
		await expectCode(w.ledger.record(ttl), "LEDGER_FAILED");
		expect(countRows(w.dbA, "approvals")).toBe(0);
	});

	it("rejects a duplicate nonce even after it was used", async () => {
		const w = await createWorld();
		const claims = await validClaims();
		await w.ledger.record(claims);
		await expectCode(w.ledger.record(claims), "NONCE_REUSED");
		await w.repoA.consumeApproval(
			claims.nonce,
			CONTEXT_ID,
			claims.canonicalArgumentsSha256,
			w.clock.nowUtc(),
		);
		await expectCode(w.ledger.record(claims), "NONCE_REUSED");
		expect(countRows(w.dbA, "approvals")).toBe(1);
	});

	it("requires the active writer lease", async () => {
		const w = await createWorld();
		w.clock.advance(11_000);
		const error = await expectCode(
			w.ledger.record(await validClaims()),
			"LEDGER_FAILED",
		);
		expect(error.cause).toBeInstanceOf(StoreError);
		expect(countRows(w.dbA, "approvals")).toBe(0);
	});
});

/* ------------------------------------------------------------------ */
/* Source hygiene                                                       */
/* ------------------------------------------------------------------ */

describe("approvals.ts hygiene", () => {
	const source = readFileSync(
		new URL("../../packages/host/src/approvals.ts", import.meta.url),
		"utf8",
	);

	it("declares no local copies of shared contract types", () => {
		for (const name of [
			"ApprovalClaims",
			"ScopedApprovalToken",
			"IntentCommit",
			"PreparedAuditAppend",
			"StateRepository",
			"Invocation",
			"Signature",
		]) {
			const declaration = new RegExp(
				`^\\s*(export\\s+)?(interface\\s+${name}\\b|type\\s+${name}\\s*(<[^>]*>)?\\s*=|class\\s+${name}\\b)`,
				"m",
			);
			expect(source).not.toMatch(declaration);
		}
	});

	it("contains no placeholders, suppressions or JWT negotiation", () => {
		expect(source).not.toMatch(
			/TODO|FIXME|implement later|@ts-ignore|@ts-expect-error/i,
		);
		expect(source).not.toMatch(/\.skip\(|\.only\(|vi\.mock|jest\.mock/);
		expect(source).not.toMatch(/catch\s*(\([^)]*\))?\s*\{\s*\}/);
		expect(source).not.toMatch(/\balg\b|jwt/i);
	});

	it("signs and verifies under the approval domain only", () => {
		expect(source).toContain("DOMAINS.APPROVAL");
		expect(source).not.toMatch(
			/DOMAINS\.(RECEIPT|POLICY|LOCK|PUBLISHER|LAUNCH)/,
		);
	});
});
