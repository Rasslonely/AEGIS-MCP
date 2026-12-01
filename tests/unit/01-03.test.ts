import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { Ajv2020 } from "ajv/dist/2020.js";
import { describe, expect, it } from "vitest";
import {
	type ApprovalClaims,
	artifactDescriptors,
	artifactJsonSchemas,
	type BenchmarkReport,
	type CatalogSnapshot,
	type Checkpoint,
	type Fixture,
	LIMITS,
	type LockEntry,
	type LockFile,
	type PolicyProfile,
	type PublicReceipt,
	type PublisherClaim,
	publicReceiptJsonSchema,
	type ScopedApprovalToken,
	type SecurityEvent,
	type Signature,
	toJsonSchema,
	type ValidationResult,
	type VerificationReport,
	validateApprovalClaims,
	validateArchiveSegmentRecord,
	validateBenchmarkReport,
	validateCatalogSnapshot,
	validateCheckpoint,
	validateFixture,
	validateKeyRotationRecord,
	validateLockEntry,
	validateLockFile,
	validateOAuthClientProfile,
	validateOciLaunchSpec,
	validatePendingApprovalItem,
	validatePolicyProfile,
	validatePublicReceipt,
	validatePublisherClaim,
	validateReleaseManifest,
	validateScopedApprovalToken,
	validateSecurityEvent,
	validateSignature,
	validateTelemetryConfig,
	validateTlsPinConfig,
	validateVerificationReport,
	validateWorkerRequest,
	validateWorkerResponse,
	type WorkerRequest,
	type WorkerResponse,
} from "../../packages/core/src/artifacts.js";
import {
	type AgentExecutionContext,
	type ArchiveSegmentRecord as ArchiveSegmentRecordContract,
	type Clock,
	type Continuation,
	DECISIONS,
	type Decision,
	EVIDENCE_TIERS,
	type EvidenceTier,
	type HandleBinding,
	type IntentCommit,
	type Invocation,
	type JsonRpcId,
	type JsonValue,
	KEYCHAIN_BACKENDS,
	type KeychainBackend,
	type KeyRotationRecord as KeyRotationRecordContract,
	type OAuthClientProfile as OAuthClientProfileContract,
	type OciLaunchSpec as OciLaunchSpecContract,
	type OperationCompletion,
	type PendingApprovalItem as PendingApprovalItemContract,
	type PolicyResult,
	type PreparedAuditAppend,
	type ProvenanceRecord,
	REVISIONS,
	type ReleaseManifest as ReleaseManifestContract,
	type Revision,
	RISKS,
	type Risk,
	type RpcRequest,
	RUNTIME_KINDS,
	type RuntimeConfig,
	type RuntimeKind,
	SANDBOX_STATUSES,
	type SandboxStatus,
	type ScanFinding,
	type ScanResult,
	type StateRepository,
	type TelemetryConfig as TelemetryConfigContract,
	type TlsPinConfig as TlsPinConfigContract,
	TRUST_MODES,
	TRUST_STATES,
	type TrustMode,
	type TrustState,
} from "../../packages/core/src/contracts.js";

/* ------------------------------------------------------------------ */
/* Compile-time proofs (checked by `npm run typecheck`)                */
/* ------------------------------------------------------------------ */

type Equal<A, B> =
	(<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2
		? true
		: false;
type Expect<T extends true> = T;
type Not<T extends boolean> = T extends true ? false : true;
type Extends<A, B> = [A] extends [B] ? true : false;

type ExpectedJsonValue =
	| null
	| boolean
	| number
	| string
	| ExpectedJsonValue[]
	| { [key: string]: ExpectedJsonValue };

type CoreContractProofs = [
	Expect<Equal<JsonValue, ExpectedJsonValue>>,
	Expect<Equal<Revision, "2026-07-28" | "2025-11-25">>,
	Expect<Equal<TrustMode, "STRICT" | "REVIEW" | "TOFU">>,
	Expect<Equal<TrustState, "CLEAN" | "TAINTED_EXTERNAL" | "REQUIRES_APPROVAL">>,
	Expect<
		Equal<
			Risk,
			| "PRIVATE_DATA_ACCESS"
			| "UNTRUSTED_CONTENT_SOURCE"
			| "EXTERNAL_COMMUNICATION_SINK"
		>
	>,
	Expect<Equal<Decision, "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "QUARANTINE">>,
	Expect<
		Equal<
			EvidenceTier,
			"tier_1_primary" | "tier_2_corroborated" | "tier_3_hypothesis"
		>
	>,
	Expect<Equal<JsonRpcId, string | number>>,
	Expect<Equal<RuntimeKind, "node" | "python" | "oci" | "native">>,
	Expect<Equal<SandboxStatus, "OS_CONTAINED" | "HOST_UNCONTAINED">>,
	Expect<Equal<KeychainBackend, "OS_KEYCHAIN" | "FILE_ACL">>,
	Expect<
		Equal<
			ProvenanceRecord,
			{
				sourceServerId: string;
				mcpMethod: string;
				mcpName: string | null;
				traceparent: string | null;
				payloadSha256: string;
				observedAtUtc: string;
			}
		>
	>,
	Expect<
		Equal<
			HandleBinding,
			{ serverId: string; valueSha256: string; expiresAtUtc: string }
		>
	>,
	Expect<
		Equal<
			AgentExecutionContext,
			{
				contextId: string;
				principalId: string;
				agentRunId: string;
				protocolRevision: Revision;
				trustState: TrustState;
				tainted: boolean;
				privateDataSeen: boolean;
				activeHandles: Record<string, HandleBinding>;
				provenanceChain: ProvenanceRecord[];
				grantedCapabilities: string[];
				policyVersion: string;
				contextVersion: number;
				status: "ACTIVE" | "CLOSED" | "BLOCKED_RECOVERY";
			}
		>
	>,
	Expect<
		Equal<
			RpcRequest,
			{
				jsonrpc: "2.0";
				id: JsonRpcId;
				method: string;
				params: { [key: string]: JsonValue };
			}
		>
	>,
	Expect<
		Equal<
			Invocation,
			{
				requestId: JsonRpcId;
				contextId: string;
				serverId: string;
				method: "tools/call" | "resources/read" | "prompts/get";
				name: string;
				arguments: JsonValue;
				catalogDigest: string;
				approvalToken: string | null;
			}
		>
	>,
	Expect<
		Equal<
			PolicyResult,
			{
				decision: Decision;
				reason: string;
				effectiveCapabilities: string[];
				risks: Risk[];
				argumentsSha256: string;
				contextVersion: number;
			}
		>
	>,
	Expect<
		Equal<
			Continuation,
			{
				continuationId: string;
				contextId: string;
				serverId: string;
				originalRequestId: JsonRpcId;
				currentRequestId: JsonRpcId;
				method: string;
				name: string;
				argumentsSha256: string;
				inputIds: string[];
				requestState: string | null;
				round: number;
				expiresAtUtc: string;
			}
		>
	>,
	Expect<
		Equal<
			ScanFinding,
			{
				pointer: string;
				category:
					| "INVISIBLE"
					| "BIDI"
					| "CONFUSABLE"
					| "CREDENTIAL"
					| "EXTERNAL_REF"
					| "LIMIT";
				severity: "WARN" | "QUARANTINE" | "DENY";
				codePoints: string[];
				message: string;
			}
		>
	>,
	Expect<
		Equal<
			ScanResult,
			{
				findings: ScanFinding[];
				quarantinedNames: string[];
				elapsedMs: number;
			}
		>
	>,
	Expect<Equal<Clock, { nowUtc(): string; monotonicMs(): number }>>,
	Expect<
		Equal<
			RuntimeConfig,
			{
				home: string;
				trustMode: TrustMode;
				host: "127.0.0.1";
				port: number;
				allowedOrigins: string[];
				httpTokenFile: string;
				maxMessageBytes: number;
				schemaTimeoutMs: number;
				upstreamTimeoutMs: number;
			}
		>
	>,
	Expect<
		Equal<
			PreparedAuditAppend,
			{
				event: SecurityEvent;
				expectedPreviousSeq: number;
				expectedPublicDigest: string;
				expectedPrivateHmac: string;
				publicDigest: string;
				privateHmac: string;
			}
		>
	>,
	Expect<
		Equal<
			IntentCommit,
			{
				operationId: string;
				invocation: Invocation;
				expectedContextVersion: number;
				nextContext: AgentExecutionContext;
				approvalClaims: ApprovalClaims | null;
				audit: PreparedAuditAppend;
				leaseOwnerId: string;
				leaseFence: number;
				nowUtc: string;
			}
		>
	>,
	Expect<
		Equal<
			OperationCompletion,
			{
				operationId: string;
				status: "COMPLETED" | "FAILED" | "OUTCOME_UNKNOWN";
				audit: PreparedAuditAppend;
				completedAtUtc: string;
			}
		>
	>,
	Expect<
		Equal<
			StateRepository,
			{
				commitIntent(input: IntentCommit): Promise<void>;
				completeOperation(input: OperationCompletion): Promise<void>;
				loadContext(contextId: string): Promise<AgentExecutionContext>;
				saveContext(
					context: AgentExecutionContext,
					expectedVersion: number,
				): Promise<void>;
				consumeApproval(
					nonce: string,
					contextId: string,
					argumentsSha256: string,
					nowUtc: string,
				): Promise<boolean>;
				appendEvent(event: SecurityEvent): Promise<void>;
			}
		>
	>,
	// Negative compile-time fixtures: nullability and field presence cannot drift.
	Expect<Not<Equal<Invocation["approvalToken"], string>>>,
	Expect<Not<Equal<Continuation["requestState"], string>>>,
	Expect<Not<Equal<ProvenanceRecord["mcpName"], string>>>,
	Expect<Not<Equal<IntentCommit["approvalClaims"], ApprovalClaims>>>,
	Expect<Not<Extends<Omit<IntentCommit, "leaseFence">, IntentCommit>>>,
	Expect<Not<Extends<Omit<IntentCommit, "leaseOwnerId">, IntentCommit>>>,
	Expect<
		Not<
			Extends<
				Omit<PreparedAuditAppend, "expectedPublicDigest">,
				PreparedAuditAppend
			>
		>
	>,
	Expect<
		Not<
			Extends<
				Omit<PreparedAuditAppend, "expectedPrivateHmac">,
				PreparedAuditAppend
			>
		>
	>,
	Expect<Not<Equal<OperationCompletion["status"], "COMPLETED" | "FAILED">>>,
	Expect<Not<Equal<RuntimeConfig["host"], string>>>,
	// Target 1 additive contracts.
	Expect<
		Equal<
			OciLaunchSpecContract,
			{
				schemaVersion: 1;
				imageRef: string;
				imageDigestSha256: string;
				readOnlyRootfs: true;
				dropCapabilities: "ALL";
				networkMode: "none" | "egress_reviewed";
				entrypointArgs: string[];
			}
		>
	>,
	Expect<
		Equal<
			TlsPinConfigContract,
			{
				schemaVersion: 1;
				origin: string;
				caBundlePemPath: string | null;
				pinnedSpkiSha256: string[];
				clientCertPath: string | null;
				clientKeyPath: string | null;
			}
		>
	>,
	Expect<
		Equal<
			OAuthClientProfileContract,
			{
				schemaVersion: 1;
				serverId: string;
				issuerUri: string;
				authorizationEndpoint: string;
				tokenEndpoint: string;
				clientId: string;
				audience: string;
				scopes: string[];
				redirectPort: number;
			}
		>
	>,
	Expect<
		Equal<
			KeyRotationRecordContract,
			{
				schemaVersion: 1;
				rotationId: string;
				role:
					| "publisher"
					| "operator"
					| "receipt"
					| "approval"
					| "log_hmac"
					| "cache_hmac";
				previousKeyId: string;
				nextKeyId: string;
				rolloverDigest: string;
				rotatedAtUtc: string;
			}
		>
	>,
	Expect<
		Equal<
			ArchiveSegmentRecordContract,
			{
				schemaVersion: 1;
				segmentId: string;
				logId: string;
				firstSeq: number;
				lastSeq: number;
				headDigest: string;
				archiveSha256: string;
				archiveRelPath: string;
				createdAtUtc: string;
			}
		>
	>,
	Expect<
		Equal<
			PendingApprovalItemContract,
			{
				schemaVersion: 1;
				requestId: string;
				contextId: string;
				serverId: string;
				toolName: string;
				argumentsSha256: string;
				escapedPreview: string;
				status: "PENDING" | "APPROVED" | "DENIED" | "EXPIRED";
				createdAtUtc: string;
				expiresAtUtc: string;
				decidedAtUtc: string | null;
			}
		>
	>,
	Expect<
		Equal<
			TelemetryConfigContract,
			{
				schemaVersion: 1;
				otlpEndpoint: string | null;
				prometheusEnabled: boolean;
				siemSinkMode: "DISABLED" | "JSONL" | "SYSLOG" | "WEBHOOK";
				siemTarget: string | null;
			}
		>
	>,
	Expect<
		Equal<
			ReleaseManifestContract,
			{
				schemaVersion: 1;
				version: string;
				createdAtUtc: string;
				tarballSha256: string;
				sbomSha256: string;
				keyId: string;
				signatureValueBase64url: string;
			}
		>
	>,
	// §6.1 artifacts, written independently of artifacts.ts.
	Expect<
		Equal<
			Signature,
			{ algorithm: "Ed25519"; keyId: string; valueBase64url: string }
		>
	>,
	Expect<
		Equal<
			Checkpoint,
			{
				schemaVersion: 1;
				receiptId: string;
				logId: string;
				firstSeq: 1;
				lastSeq: number;
				eventCount: number;
				genesisDigest: string;
				headDigest: string;
				createdAtUtc: string;
				keyId: string;
			}
		>
	>,
	Expect<
		Equal<
			VerificationReport,
			{
				schemaVersion: 1;
				status:
					| "SIGNATURE_AND_CHAIN_VALID"
					| "INVALID"
					| "UNTRUSTED_KEY"
					| "UNSUPPORTED_CRYPTO";
				reason: string;
				verifiedEvents: number;
				keyId: string | null;
				freshness: "NOT_EXTERNALLY_ANCHORED";
			}
		>
	>,
	Expect<
		Equal<
			WorkerRequest,
			| { requestId: string; type: "INSPECT"; manifestText: string }
			| {
					requestId: string;
					type: "RUN_FIXTURE";
					fixtureId: string;
					seed: number;
			  }
			| {
					requestId: string;
					type: "VERIFY";
					receiptText: string;
					pinnedSpkiBase64url: string;
			  }
			| { requestId: string; type: "RESET" }
		>
	>,
	Expect<
		Equal<
			WorkerResponse,
			| { requestId: string; ok: true; data: JsonValue }
			| { requestId: string; ok: false; reason: string }
		>
	>,
	Expect<Equal<Fixture["execution_mode"], "SYNTHETIC_REPRODUCTION">>,
	Expect<Equal<Fixture["is_real_interception"], false>>,
	Expect<Equal<SecurityEvent["is_real_interception"], boolean>>,
	Expect<Equal<SecurityEvent["latency_ms"], number | null>>,
	Expect<Equal<SecurityEvent["source_reference"], string | null>>,
	Expect<Not<Equal<Fixture["is_real_interception"], boolean>>>,
	Expect<Not<Equal<VerificationReport["freshness"], string>>>,
];

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

const root = resolve(import.meta.dirname, "..", "..");

function deepFreeze<T>(value: T): T {
	if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
		Object.freeze(value);
		for (const key of Reflect.ownKeys(value)) {
			deepFreeze(Reflect.get(value, key));
		}
	}
	return value;
}

const REMOVE = Symbol("remove");
type Path = readonly (string | number)[];

function edit(base: unknown, path: Path, value: unknown): unknown {
	const draft: unknown = structuredClone(base);
	let cursor: unknown = draft;
	for (const segment of path.slice(0, -1)) {
		cursor = Reflect.get(Object(cursor), segment);
	}
	const last = path[path.length - 1];
	if (last === undefined) {
		throw new Error("empty path");
	}
	if (value === REMOVE) {
		Reflect.deleteProperty(Object(cursor), last);
	} else {
		Reflect.set(Object(cursor), last, value);
	}
	return deepFreeze(draft);
}

const sha = (c: string): string => c.repeat(64);
const UTC = "2026-07-28T12:34:56.789Z";
const UTC_PLUS_30S = "2026-07-28T12:35:26.789Z";
const KEY = sha("a");
const OP_KEY = sha("b");
const SIG_VALUE = "A".repeat(86);
const TRACEPARENT = `00-${"1".repeat(32)}-${"2".repeat(16)}-01`;

const signature = (keyId: string = KEY): Signature => ({
	algorithm: "Ed25519",
	keyId,
	valueBase64url: SIG_VALUE,
});

const publisherClaim = (): PublisherClaim => ({
	schemaVersion: 1,
	serverId: "srv-1",
	protocolVersion: "2026-07-28",
	manifestDigest: sha("1"),
	launchProfileDigest: sha("2"),
	artifactVersion: "1.0.0",
	keyId: KEY,
});

const lockEntry = (): LockEntry => ({
	schemaVersion: 1,
	serverId: "srv-1",
	protocolVersion: "2026-07-28",
	manifestDigest: sha("1"),
	effectiveSchemaDigest: sha("3"),
	launchProfileDigest: sha("2"),
	catalogVersion: 1,
	ttlMs: 60000,
	cacheScope: "public",
	authFingerprint: sha("4"),
	publisherIdentity: {
		status: "VERIFIED",
		claim: publisherClaim(),
		signature: signature(),
	},
	operatorApproval: {
		approvalStatus: "APPROVED",
		approvedAtUtc: UTC,
		keyId: OP_KEY,
	},
	operatorSignature: signature(OP_KEY),
});

const lockFile = (): LockFile => ({ schemaVersion: 1, entries: [lockEntry()] });

const catalogSnapshot = (): CatalogSnapshot => ({
	schemaVersion: 1,
	serverId: "srv-1",
	protocolVersion: "2025-11-25",
	rawPages: [{ tools: [{ name: "read", inputSchema: { type: "object" } }] }],
	effectiveTools: [{ name: "read", description: "Reads \u200b data" }],
	receivedAtUtc: UTC,
	ttlMs: 0,
	cacheScope: "private",
	catalogVersion: 3,
	authFingerprint: sha("4"),
});

const policyProfile = (): PolicyProfile => ({
	schemaVersion: 1,
	profileId: "profile-1",
	policyVersion: "2026-07-28.1",
	trustMode: "STRICT",
	profileCapabilities: ["fs.read"],
	servers: [
		{
			serverId: "srv-1",
			capabilities: ["fs.read"],
			tools: [
				{
					method: "tools/call",
					name: "read",
					risks: ["PRIVATE_DATA_ACCESS"],
					requiredCapabilities: ["fs.read"],
					hardDeny: false,
				},
			],
			handlePointers: ["/handle"],
		},
	],
	allowedOrigins: ["http://127.0.0.1:4317"],
	keyId: OP_KEY,
	signature: signature(OP_KEY),
});

const approvalClaims = (): ApprovalClaims => ({
	schemaVersion: 1,
	principalId: "principal-1",
	contextId: "ctx-1",
	agentRunId: "run-1",
	serverId: "srv-1",
	approvedAction: "tools/call",
	targetToolName: "send",
	canonicalArgumentsSha256: sha("5"),
	catalogDigest: sha("6"),
	policyVersion: "2026-07-28.1",
	contextVersion: 7,
	nonce: "n".repeat(43),
	issuedAtUtc: UTC,
	expiresAtUtc: UTC_PLUS_30S,
	keyId: KEY,
});

const scopedToken = (): ScopedApprovalToken => ({
	claims: approvalClaims(),
	signature: signature(),
});

const securityEvent = (seq = 1, logId = "log-1"): SecurityEvent => ({
	schemaVersion: 1,
	event_id: `evt-${seq}`,
	logId,
	seq,
	contextId: "ctx-1",
	agentRunId: "run-1",
	serverId: "srv-1",
	operationId: null,
	occurredAtUtc: UTC,
	layer: "POLICY",
	decision: "DENY",
	reason: "UNKNOWN_TOOL",
	method: "tools/call",
	name: "read",
	payloadSha256: sha("7"),
	traceparent: TRACEPARENT,
	scenario: null,
	source_reference: null,
	execution_mode: "LIVE_INTERCEPTION",
	is_real_interception: true,
	latency_ms: 1.25,
	verification: "PASSED",
	evidenceTier: "tier_1_primary",
});

const checkpoint = (): Checkpoint => ({
	schemaVersion: 1,
	receiptId: "rcpt-1",
	logId: "log-1",
	firstSeq: 1,
	lastSeq: 2,
	eventCount: 2,
	genesisDigest: sha("8"),
	headDigest: sha("9"),
	createdAtUtc: UTC,
	keyId: KEY,
});

const publicReceipt = (): PublicReceipt => ({
	schemaVersion: 1,
	checkpoint: checkpoint(),
	events: [securityEvent(1), securityEvent(2)],
	signature: signature(),
});

const verificationReport = (): VerificationReport => ({
	schemaVersion: 1,
	status: "SIGNATURE_AND_CHAIN_VALID",
	reason: "chain and signature verified against pinned key",
	verifiedEvents: 2,
	keyId: KEY,
	freshness: "NOT_EXTERNALLY_ANCHORED",
});

const workerRequests = (): WorkerRequest[] => [
	{ requestId: "req-1", type: "INSPECT", manifestText: '{"tools":[]}' },
	{ requestId: "req-2", type: "RUN_FIXTURE", fixtureId: "fx-1", seed: 42 },
	{
		requestId: "req-3",
		type: "VERIFY",
		receiptText: "{}",
		pinnedSpkiBase64url: `MCowBQYDK2VwAyEA${"A".repeat(43)}`,
	},
	{ requestId: "req-4", type: "RESET" },
];

const workerResponses = (): WorkerResponse[] => [
	{ requestId: "req-1", ok: true, data: { decisions: ["DENY", null, 1.5] } },
	{ requestId: "req-2", ok: false, reason: "WORKER_TIMEOUT" },
];

const fixture = (): Fixture => ({
	schemaVersion: 1,
	event_id: "fx-evt-1",
	scenario: "tool-poisoning",
	source_reference: null,
	execution_mode: "SYNTHETIC_REPRODUCTION",
	is_real_interception: false,
	latency_ms: null,
	verification: "PENDING_EXECUTION",
	evidenceTier: "tier_3_hypothesis",
	requestSequence: [{ method: "tools/call", name: "read" }],
	expectedDecisions: ["DENY"],
});

const benchmarkReport = (): BenchmarkReport => ({
	schemaVersion: 1,
	runId: "run-1",
	startedAtUtc: UTC,
	runtime: "node v24.16.0",
	os: "win32 x64",
	cpu: "test-cpu",
	seed: 42,
	warmupCount: 100,
	sampleCount: 3,
	stageLatencies: [
		{ stage: "TOTAL", p50Ms: 1, p95Ms: 2, p99Ms: 3 },
		{ stage: "JCS_HASH", p50Ms: 0.5, p95Ms: 1, p99Ms: 1.5 },
		{ stage: "POLICY", p50Ms: 0.25, p95Ms: 0.5, p99Ms: 0.75 },
	],
	attacks: { attempted: 4, prevented: 3, ratio: 0.75 },
	benign: { attempted: 0, blocked: 0, falsePositiveRate: null },
	properties: {
		numRuns: 1000,
		seed: 42,
		failures: 0,
		counterexamplePath: null,
	},
	rawSamplesMs: [1.5, 2.5, 3.5],
});

const ociLaunchSpec = (): OciLaunchSpecContract => ({
	schemaVersion: 1,
	imageRef: `registry.example/aegis/server@sha256:${sha("c")}`,
	imageDigestSha256: sha("c"),
	readOnlyRootfs: true,
	dropCapabilities: "ALL",
	networkMode: "none",
	entrypointArgs: ["--stdio"],
});

const tlsPinConfig = (): TlsPinConfigContract => ({
	schemaVersion: 1,
	origin: "https://mcp.example.com",
	caBundlePemPath: null,
	pinnedSpkiSha256: [sha("d")],
	clientCertPath: "/home/op/client.pem",
	clientKeyPath: "/home/op/client.key",
});

const oauthClientProfile = (): OAuthClientProfileContract => ({
	schemaVersion: 1,
	serverId: "srv-1",
	issuerUri: "https://auth.example.com",
	authorizationEndpoint: "https://auth.example.com/authorize",
	tokenEndpoint: "https://auth.example.com/token",
	clientId: "client-1",
	audience: "https://mcp.example.com",
	scopes: ["mcp.read"],
	redirectPort: 8765,
});

const keyRotationRecord = (): KeyRotationRecordContract => ({
	schemaVersion: 1,
	rotationId: "rot-1",
	role: "receipt",
	previousKeyId: sha("a"),
	nextKeyId: sha("b"),
	rolloverDigest: sha("e"),
	rotatedAtUtc: UTC,
});

const archiveSegmentRecord = (): ArchiveSegmentRecordContract => ({
	schemaVersion: 1,
	segmentId: "seg-1",
	logId: "log-1",
	firstSeq: 1,
	lastSeq: 500,
	headDigest: sha("f"),
	archiveSha256: sha("0"),
	archiveRelPath: "archives/log-1/seg-1.jsonl.gz",
	createdAtUtc: UTC,
});

const pendingApprovalItem = (): PendingApprovalItemContract => ({
	schemaVersion: 1,
	requestId: "apr-1",
	contextId: "ctx-1",
	serverId: "srv-1",
	toolName: "send",
	argumentsSha256: sha("5"),
	escapedPreview: '{"to":"a@example.com"}',
	status: "PENDING",
	createdAtUtc: UTC,
	expiresAtUtc: UTC_PLUS_30S,
	decidedAtUtc: null,
});

const telemetryConfig = (): TelemetryConfigContract => ({
	schemaVersion: 1,
	otlpEndpoint: "http://127.0.0.1:4318/v1/traces",
	prometheusEnabled: true,
	siemSinkMode: "JSONL",
	siemTarget: "siem/events.jsonl",
});

const releaseManifest = (): ReleaseManifestContract => ({
	schemaVersion: 1,
	version: "1.0.0",
	createdAtUtc: UTC,
	tarballSha256: sha("1"),
	sbomSha256: sha("2"),
	keyId: KEY,
	signatureValueBase64url: SIG_VALUE,
});

/* ------------------------------------------------------------------ */
/* Artifact table                                                      */
/* ------------------------------------------------------------------ */

type Case = readonly [label: string, path: Path, value: unknown];

interface ArtifactRow {
	readonly name: keyof typeof artifactDescriptors;
	readonly validate: (value: unknown) => ValidationResult<unknown>;
	readonly make: () => unknown;
	readonly bad: readonly Case[];
}

const sharedShaBad = (path: Path): Case[] => [
	[`${path.join(".")} uppercase hex`, path, sha("A")],
	[`${path.join(".")} 63 chars`, path, "a".repeat(63)],
	[`${path.join(".")} 65 chars`, path, "a".repeat(65)],
	[`${path.join(".")} prefixed`, path, `sha256:${sha("a")}`],
	[`${path.join(".")} non-hex`, path, "g".repeat(64)],
];

const sharedUtcBad = (path: Path): Case[] => [
	[`${path.join(".")} no millis`, path, "2026-07-28T12:34:56Z"],
	[`${path.join(".")} offset`, path, "2026-07-28T12:34:56.789+00:00"],
	[`${path.join(".")} impossible day`, path, "2026-02-30T00:00:00.000Z"],
	[`${path.join(".")} hour 24`, path, "2026-07-28T24:00:00.000Z"],
	[`${path.join(".")} month 13`, path, "2026-13-01T00:00:00.000Z"],
	[`${path.join(".")} space separator`, path, "2026-07-28 12:34:56.789Z"],
	[`${path.join(".")} not a string`, path, 1785242096789],
];

const sigBad = (path: Path): Case[] => [
	["algorithm RSA", [...path, "algorithm"], "RSA"],
	["padded base64url", [...path, "valueBase64url"], `${"A".repeat(85)}=`],
	[
		"standard base64 alphabet",
		[...path, "valueBase64url"],
		`${"A".repeat(85)}+`,
	],
	["wrong decoded length", [...path, "valueBase64url"], "A".repeat(84)],
	["non-zero trailing bits", [...path, "valueBase64url"], `${"A".repeat(85)}B`],
	["impossible base64url length", [...path, "valueBase64url"], "A".repeat(85)],
	["empty keyId", [...path, "keyId"], ""],
	["oversized keyId", [...path, "keyId"], "k".repeat(257)],
	["unknown key", [...path, "publicKey"], "embedded"],
];

const rows: readonly ArtifactRow[] = [
	{
		name: "Signature",
		validate: validateSignature,
		make: () => signature(),
		bad: sigBad([]),
	},
	{
		name: "PublisherClaim",
		validate: validatePublisherClaim,
		make: publisherClaim,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["protocolVersion unknown", ["protocolVersion"], "2024-11-05"],
			...sharedShaBad(["manifestDigest"]),
			...sharedShaBad(["launchProfileDigest"]),
		],
	},
	{
		name: "LockEntry",
		validate: validateLockEntry,
		make: lockEntry,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["cacheScope shared", ["cacheScope"], "shared"],
			["catalogVersion 0", ["catalogVersion"], 0],
			["ttlMs negative", ["ttlMs"], -1],
			["ttlMs fractional", ["ttlMs"], 1.5],
			["ttlMs unsafe", ["ttlMs"], Number.MAX_SAFE_INTEGER + 2],
			["status UNKNOWN", ["publisherIdentity", "status"], "UNKNOWN"],
			["VERIFIED without claim", ["publisherIdentity", "claim"], null],
			["VERIFIED without signature", ["publisherIdentity", "signature"], null],
			[
				"claim serverId mismatch",
				["publisherIdentity", "claim", "serverId"],
				"srv-2",
			],
			[
				"claim manifestDigest mismatch",
				["publisherIdentity", "claim", "manifestDigest"],
				sha("e"),
			],
			[
				"claim keyId != signature keyId",
				["publisherIdentity", "claim", "keyId"],
				sha("e"),
			],
			[
				"nested extra claim key",
				["publisherIdentity", "claim", "isTrusted"],
				true,
			],
			["nested extra identity key", ["publisherIdentity", "trusted"], true],
			[
				"approvalStatus PENDING",
				["operatorApproval", "approvalStatus"],
				"PENDING",
			],
			[
				"approval keyId != operatorSignature keyId",
				["operatorApproval", "keyId"],
				sha("e"),
			],
			["operatorSignature null", ["operatorSignature"], null],
			["authFingerprint short", ["authFingerprint"], "abc"],
			...sharedShaBad(["effectiveSchemaDigest"]),
			...sharedUtcBad(["operatorApproval", "approvedAtUtc"]),
			...sigBad(["operatorSignature"]),
		],
	},
	{
		name: "LockFile",
		validate: validateLockFile,
		make: lockFile,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["entries not array", ["entries"], {}],
			["entry with extra key", ["entries", 0, "extra"], 1],
			[
				"too many entries",
				["entries"],
				Array.from({ length: LIMITS.maxLockEntries + 1 }, lockEntry),
			],
		],
	},
	{
		name: "CatalogSnapshot",
		validate: validateCatalogSnapshot,
		make: catalogSnapshot,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["cacheScope other", ["cacheScope"], "global"],
			["catalogVersion 0", ["catalogVersion"], 0],
			["rawPages not array", ["rawPages"], {}],
			[
				"rawPages 65 pages",
				["rawPages"],
				Array.from({ length: LIMITS.maxCatalogPages + 1 }, () => null),
			],
			[
				"effectiveTools 1001 entries",
				["effectiveTools"],
				Array.from({ length: LIMITS.maxCatalogEntries + 1 }, () => null),
			],
			["rawPages with NaN", ["rawPages", 0], Number.NaN],
			["rawPages with Infinity", ["rawPages", 0], Number.POSITIVE_INFINITY],
			["rawPages with undefined", ["rawPages", 0], undefined],
			["rawPages with bigint", ["rawPages", 0], 10n],
			["rawPages with Date", ["rawPages", 0], new Date(0)],
			[
				"rawPages with unsafe integer",
				["rawPages", 0],
				Number.MAX_SAFE_INTEGER + 2,
			],
			["rawPages with lone surrogate", ["rawPages", 0], "\ud800"],
			[
				"rawPages depth > 64",
				["rawPages", 0],
				Array.from({ length: 70 }).reduce<unknown>((acc) => [acc], null),
			],
			...sharedUtcBad(["receivedAtUtc"]),
		],
	},
	{
		name: "PolicyProfile",
		validate: validatePolicyProfile,
		make: policyProfile,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["trustMode YOLO", ["trustMode"], "YOLO"],
			["keyId != signature.keyId", ["keyId"], sha("e")],
			["risk unknown", ["servers", 0, "tools", 0, "risks", 0], "ROOT_ACCESS"],
			["hardDeny not boolean", ["servers", 0, "tools", 0, "hardDeny"], "false"],
			[
				"tool extra authority key",
				["servers", 0, "tools", 0, "allowAll"],
				true,
			],
			["server extra authority key", ["servers", 0, "admin"], true],
			["top-level extra key", ["isAdmin"], true],
			["missing handlePointers", ["servers", 0, "handlePointers"], REMOVE],
			["capability oversized", ["profileCapabilities", 0], "c".repeat(257)],
			[
				"too many servers",
				["servers"],
				Array.from(
					{ length: LIMITS.maxPolicyServers + 1 },
					() => policyProfile().servers[0],
				),
			],
			...sigBad(["signature"]),
		],
	},
	{
		name: "ApprovalClaims",
		validate: validateApprovalClaims,
		make: approvalClaims,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["contextVersion negative", ["contextVersion"], -1],
			["contextVersion fractional", ["contextVersion"], 0.5],
			["expiry equals issue", ["expiresAtUtc"], UTC],
			["expiry before issue", ["expiresAtUtc"], "2026-07-28T12:34:00.000Z"],
			["ttl 60.001 s", ["expiresAtUtc"], "2026-07-28T12:35:56.790Z"],
			["ttl 61 s", ["expiresAtUtc"], "2026-07-28T12:35:57.789Z"],
			["extra scope key", ["scope"], "*"],
			["empty nonce", ["nonce"], ""],
			...sharedShaBad(["canonicalArgumentsSha256"]),
			...sharedShaBad(["catalogDigest"]),
			...sharedUtcBad(["issuedAtUtc"]),
			...sharedUtcBad(["expiresAtUtc"]),
		],
	},
	{
		name: "ScopedApprovalToken",
		validate: validateScopedApprovalToken,
		make: scopedToken,
		bad: [
			["claims keyId != signature keyId", ["signature", "keyId"], sha("e")],
			["claims extra key", ["claims", "extra"], 1],
			["token extra key", ["jwtAlg"], "none"],
			[
				"claims ttl 61 s",
				["claims", "expiresAtUtc"],
				"2026-07-28T12:35:57.789Z",
			],
			["signature null", ["signature"], null],
			...sigBad(["signature"]),
		],
	},
	{
		name: "SecurityEvent",
		validate: validateSecurityEvent,
		make: () => securityEvent(),
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["seq 0", ["seq"], 0],
			["seq fractional", ["seq"], 1.5],
			["seq string", ["seq"], "1"],
			["seq NaN", ["seq"], Number.NaN],
			["layer unknown", ["layer"], "KERNEL"],
			["decision unknown", ["decision"], "MAYBE"],
			["verification unknown", ["verification"], "OK"],
			["evidenceTier unknown", ["evidenceTier"], "tier_0"],
			["execution_mode unknown", ["execution_mode"], "REPLAY"],
			[
				"synthetic cannot be real interception",
				["execution_mode"],
				"SYNTHETIC_REPRODUCTION",
			],
			["latency_ms negative", ["latency_ms"], -1],
			["latency_ms undefined", ["latency_ms"], undefined],
			["is_real_interception string", ["is_real_interception"], "true"],
			["traceparent bad shape", ["traceparent"], "00-abc-def-01"],
			[
				"traceparent zero trace",
				["traceparent"],
				`00-${"0".repeat(32)}-${"2".repeat(16)}-01`,
			],
			[
				"traceparent zero span",
				["traceparent"],
				`00-${"1".repeat(32)}-${"0".repeat(16)}-01`,
			],
			[
				"traceparent uppercase",
				["traceparent"],
				`00-${"A".repeat(32)}-${"2".repeat(16)}-01`,
			],
			["raw arguments leak", ["arguments"], { secret: "x" }],
			["reason oversized", ["reason"], "r".repeat(LIMITS.maxText + 1)],
			["event_id oversized", ["event_id"], "e".repeat(257)],
			["contextId wrong type", ["contextId"], 1],
			...sharedShaBad(["payloadSha256"]),
			...sharedUtcBad(["occurredAtUtc"]),
		],
	},
	{
		name: "Checkpoint",
		validate: validateCheckpoint,
		make: checkpoint,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["firstSeq 0", ["firstSeq"], 0],
			["firstSeq 2", ["firstSeq"], 2],
			["lastSeq 0", ["lastSeq"], 0],
			["eventCount != lastSeq", ["eventCount"], 3],
			["eventCount 0", ["eventCount"], 0],
			["extra key", ["embeddedPublicKey"], "MCow"],
			...sharedShaBad(["genesisDigest"]),
			...sharedShaBad(["headDigest"]),
			...sharedUtcBad(["createdAtUtc"]),
		],
	},
	{
		name: "PublicReceipt",
		validate: validatePublicReceipt,
		make: publicReceipt,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["embedded public key", ["publicKey"], "MCowBQYDK2VwAyEA"],
			["checkpoint extra key", ["checkpoint", "trusted"], true],
			["event extra key", ["events", 0, "arguments"], {}],
			["signature keyId != checkpoint keyId", ["signature", "keyId"], sha("e")],
			["events count != eventCount", ["events"], [securityEvent(1)]],
			["events reordered", ["events"], [securityEvent(2), securityEvent(1)]],
			["events gap", ["events"], [securityEvent(1), securityEvent(3)]],
			[
				"events not starting at 1",
				["events"],
				[securityEvent(2), securityEvent(3)],
			],
			["events logId mismatch", ["events", 1, "logId"], "log-2"],
			[
				"events duplicate seq",
				["events"],
				[securityEvent(1), securityEvent(1)],
			],
			["events not array", ["events"], "[]"],
			[
				"events over cap",
				["events"],
				Array.from({ length: LIMITS.maxReceiptEvents + 1 }, () => null),
			],
			...sigBad(["signature"]),
		],
	},
	{
		name: "VerificationReport",
		validate: validateVerificationReport,
		make: verificationReport,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["status unknown", ["status"], "GLOBALLY_UNTAMPERED"],
			["freshness anchored", ["freshness"], "EXTERNALLY_ANCHORED"],
			["freshness missing", ["freshness"], REMOVE],
			["verifiedEvents negative", ["verifiedEvents"], -1],
			["valid status without key", ["keyId"], null],
			["extra key", ["fresh"], true],
		],
	},
	{
		name: "WorkerRequest",
		validate: validateWorkerRequest,
		make: () => workerRequests()[0],
		bad: [
			["type unknown", ["type"], "EXECUTE"],
			["requestId empty", ["requestId"], ""],
			["manifestText not string", ["manifestText"], {}],
			[
				"manifestText over 1 MiB",
				["manifestText"],
				"m".repeat(LIMITS.maxManifestBytes + 1),
			],
			["extra key", ["pinnedSpkiBase64url"], "AAAA"],
			["missing type", ["type"], REMOVE],
		],
	},
	{
		name: "WorkerResponse",
		validate: validateWorkerResponse,
		make: () => workerResponses()[0],
		bad: [
			["ok string", ["ok"], "true"],
			["ok true with reason", ["reason"], "nope"],
			["data missing", ["data"], REMOVE],
			["data undefined", ["data"], undefined],
			["data NaN", ["data"], Number.NaN],
			["requestId missing", ["requestId"], REMOVE],
		],
	},
	{
		name: "Fixture",
		validate: validateFixture,
		make: fixture,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["is_real_interception true", ["is_real_interception"], true],
			["execution_mode LIVE", ["execution_mode"], "LIVE_INTERCEPTION"],
			["PENDING with latency", ["latency_ms"], 5],
			["expectedDecisions unknown", ["expectedDecisions", 0], "PERMIT"],
			["requestSequence not array", ["requestSequence"], {}],
			["extra key", ["live"], true],
			["evidenceTier unknown", ["evidenceTier"], "tier_9"],
		],
	},
	{
		name: "BenchmarkReport",
		validate: validateBenchmarkReport,
		make: benchmarkReport,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["stage unknown", ["stageLatencies", 0, "stage"], "NETWORK"],
			["stage extra key", ["stageLatencies", 0, "p999Ms"], 1],
			["p50 > p95", ["stageLatencies", 0, "p50Ms"], 9],
			["negative latency", ["stageLatencies", 0, "p99Ms"], -1],
			["NaN latency", ["stageLatencies", 0, "p99Ms"], Number.NaN],
			["duplicate stage", ["stageLatencies", 1, "stage"], "TOTAL"],
			["prevented > attempted", ["attacks", "prevented"], 5],
			["ratio wrong", ["attacks", "ratio"], 0.5],
			["ratio null with denominator", ["attacks", "ratio"], null],
			[
				"fpr non-null with zero denominator",
				["benign", "falsePositiveRate"],
				0,
			],
			["blocked > attempted", ["benign", "blocked"], 1],
			["failures negative", ["properties", "failures"], -1],
			["warmupCount fractional", ["warmupCount"], 1.5],
			["rawSamples string", ["rawSamplesMs", 0], "1"],
			["seed negative", ["seed"], -1],
			...sharedUtcBad(["startedAtUtc"]),
		],
	},
	{
		name: "PendingApprovalItem",
		validate: validatePendingApprovalItem,
		make: pendingApprovalItem,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["status unknown", ["status"], "AUTO_APPROVED"],
			["PENDING with decidedAt", ["decidedAtUtc"], UTC],
			["APPROVED without decidedAt", ["status"], "APPROVED"],
			["expiry before creation", ["expiresAtUtc"], "2026-07-28T12:00:00.000Z"],
			[
				"preview oversized",
				["escapedPreview"],
				"p".repeat(LIMITS.maxPreviewChars + 1),
			],
			["extra key", ["approveToken"], "x"],
			...sharedShaBad(["argumentsSha256"]),
			...sharedUtcBad(["createdAtUtc"]),
		],
	},
	{
		name: "ArchiveSegmentRecord",
		validate: validateArchiveSegmentRecord,
		make: archiveSegmentRecord,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["firstSeq 0", ["firstSeq"], 0],
			["lastSeq < firstSeq", ["lastSeq"], 0],
			["absolute posix path", ["archiveRelPath"], "/etc/passwd"],
			["absolute windows path", ["archiveRelPath"], "C:\\x\\seg.gz"],
			["parent traversal", ["archiveRelPath"], "archives/../../x.gz"],
			["backslash segments", ["archiveRelPath"], "archives\\seg.gz"],
			["empty path", ["archiveRelPath"], ""],
			["extra key", ["deleteAfter"], true],
			...sharedShaBad(["headDigest"]),
			...sharedShaBad(["archiveSha256"]),
			...sharedUtcBad(["createdAtUtc"]),
		],
	},
	{
		name: "KeyRotationRecord",
		validate: validateKeyRotationRecord,
		make: keyRotationRecord,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["role unknown", ["role"], "root"],
			["same previous and next key", ["nextKeyId"], sha("a")],
			["extra key", ["privateKey"], "x"],
			...sharedShaBad(["rolloverDigest"]),
			...sharedUtcBad(["rotatedAtUtc"]),
		],
	},
	{
		name: "ReleaseManifest",
		validate: validateReleaseManifest,
		make: releaseManifest,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["padded signature", ["signatureValueBase64url"], "AA=="],
			["standard alphabet signature", ["signatureValueBase64url"], "AA+/"],
			["empty signature", ["signatureValueBase64url"], ""],
			["extra key", ["publicKey"], "x"],
			...sharedShaBad(["tarballSha256"]),
			...sharedShaBad(["sbomSha256"]),
			...sharedUtcBad(["createdAtUtc"]),
		],
	},
	{
		name: "OciLaunchSpec",
		validate: validateOciLaunchSpec,
		make: ociLaunchSpec,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["readOnlyRootfs false", ["readOnlyRootfs"], false],
			["dropCapabilities NET_ADMIN", ["dropCapabilities"], "NET_ADMIN"],
			["networkMode host", ["networkMode"], "host"],
			[
				"mutable latest tag",
				["imageRef"],
				"registry.example/aegis/server:latest",
			],
			["digest not bound to imageRef", ["imageDigestSha256"], sha("d")],
			["privileged flag", ["privileged"], true],
			["entrypointArgs not strings", ["entrypointArgs", 0], 1],
			...sharedShaBad(["imageDigestSha256"]),
		],
	},
	{
		name: "TlsPinConfig",
		validate: validateTlsPinConfig,
		make: tlsPinConfig,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["http origin", ["origin"], "http://mcp.example.com"],
			["no pins", ["pinnedSpkiSha256"], []],
			["pin uppercase", ["pinnedSpkiSha256", 0], sha("D")],
			["pin colon form", ["pinnedSpkiSha256", 0], "AA:BB"],
			["caBundlePemPath undefined", ["caBundlePemPath"], undefined],
			["extra key", ["insecureSkipVerify"], true],
		],
	},
	{
		name: "OAuthClientProfile",
		validate: validateOAuthClientProfile,
		make: oauthClientProfile,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["http issuer", ["issuerUri"], "http://auth.example.com"],
			[
				"http token endpoint",
				["tokenEndpoint"],
				"http://auth.example.com/token",
			],
			["port 0", ["redirectPort"], 0],
			["port 65536", ["redirectPort"], 65536],
			["port fractional", ["redirectPort"], 80.5],
			["scopes not strings", ["scopes", 0], 7],
			["client secret key", ["clientSecret"], "x"],
		],
	},
	{
		name: "TelemetryConfig",
		validate: validateTelemetryConfig,
		make: telemetryConfig,
		bad: [
			["schemaVersion 2", ["schemaVersion"], 2],
			["siemSinkMode unknown", ["siemSinkMode"], "KAFKA"],
			["DISABLED with target", ["siemSinkMode"], "DISABLED"],
			["active sink without target", ["siemTarget"], null],
			["prometheusEnabled string", ["prometheusEnabled"], "yes"],
			["otlpEndpoint number", ["otlpEndpoint"], 4318],
			["extra key", ["apiKey"], "x"],
		],
	},
];

/* ------------------------------------------------------------------ */
/* Tests                                                               */
/* ------------------------------------------------------------------ */

describe("01-03 contracts.ts runtime-neutral SSOT", () => {
	it("exports the exact closed enumerations", () => {
		expect([...REVISIONS]).toEqual(["2026-07-28", "2025-11-25"]);
		expect([...TRUST_MODES]).toEqual(["STRICT", "REVIEW", "TOFU"]);
		expect([...TRUST_STATES]).toEqual([
			"CLEAN",
			"TAINTED_EXTERNAL",
			"REQUIRES_APPROVAL",
		]);
		expect([...RISKS]).toEqual([
			"PRIVATE_DATA_ACCESS",
			"UNTRUSTED_CONTENT_SOURCE",
			"EXTERNAL_COMMUNICATION_SINK",
		]);
		expect([...DECISIONS]).toEqual([
			"ALLOW",
			"DENY",
			"REQUIRE_APPROVAL",
			"QUARANTINE",
		]);
		expect([...EVIDENCE_TIERS]).toEqual([
			"tier_1_primary",
			"tier_2_corroborated",
			"tier_3_hypothesis",
		]);
		expect([...RUNTIME_KINDS]).toEqual(["node", "python", "oci", "native"]);
		expect([...SANDBOX_STATUSES]).toEqual(["OS_CONTAINED", "HOST_UNCONTAINED"]);
		expect([...KEYCHAIN_BACKENDS]).toEqual(["OS_KEYCHAIN", "FILE_ACL"]);
	});

	it("has no node:* imports and no escape hatches in contracts.ts or artifacts.ts", () => {
		for (const file of ["contracts.ts", "artifacts.ts"]) {
			const text = readFileSync(
				resolve(root, "packages", "core", "src", file),
				"utf8",
			);
			expect(text).not.toMatch(/from\s+["']node:/);
			expect(text).not.toMatch(/import\(\s*["']node:/);
			expect(text).not.toMatch(/require\(/);
			expect(text).not.toMatch(
				/@ts-ignore|@ts-expect-error|\bas any\b|\bas unknown as\b/,
			);
			expect(text).not.toMatch(/\bTODO\b|\bFIXME\b|\.skip\(|\.only\(/);
		}
	});

	it("keeps atomic persistence declarations imported from artifacts via the exact import() form", () => {
		const text = readFileSync(
			resolve(root, "packages", "core", "src", "contracts.ts"),
			"utf8",
		);
		expect(text).toContain('event: import("./artifacts.js").SecurityEvent;');
		expect(text).toContain(
			'approvalClaims: import("./artifacts.js").ApprovalClaims | null;',
		);
		expect(text).toContain("commitIntent(input: IntentCommit): Promise<void>;");
		expect(text).toContain(
			"completeOperation(input: OperationCompletion): Promise<void>;",
		);
	});
});

describe.each(rows)("01-03 validator $name", (row) => {
	const ajv = new Ajv2020({ strict: true, allowUnionTypes: true });
	const schemaValidate = ajv.compile(artifactJsonSchemas[row.name]);

	it("accepts the deep-frozen golden vector without copying or mutating it", () => {
		const input = deepFreeze(row.make());
		const before = JSON.stringify(input);
		const result = row.validate(input);
		expect(result.ok).toBe(true);
		if (result.ok) {
			expect(result.value).toBe(input);
		}
		expect(JSON.stringify(input)).toBe(before);
	});

	it("agrees with its mechanically generated JSON Schema on the golden vector", () => {
		expect(schemaValidate(deepFreeze(row.make()))).toBe(true);
	});

	it("rejects every non-object input", () => {
		class Imposter {
			schemaVersion = 1;
		}
		for (const bad of [null, undefined, 1, "x", true, [], new Imposter()]) {
			expect(row.validate(bad).ok).toBe(false);
		}
	});

	it("rejects extra authority-bearing top-level keys, including __proto__ as own data", () => {
		const base = row.make();
		const extra = edit(base, ["isAdmin"], true);
		expect(row.validate(extra).ok).toBe(false);
		expect(schemaValidate(extra)).toBe(false);
		const polluted: unknown = JSON.parse(
			`${JSON.stringify(base).slice(0, -1)},"__proto__":{"isAdmin":true}}`,
		);
		expect(row.validate(polluted).ok).toBe(false);
		expect(Reflect.get({}, "isAdmin")).toBeUndefined();
	});

	it("rejects every missing or undefined top-level field", () => {
		const base = row.make();
		for (const key of Object.keys(Object(base))) {
			const removed = edit(base, [key], REMOVE);
			expect(row.validate(removed).ok, `missing ${key}`).toBe(false);
			expect(schemaValidate(removed), `schema missing ${key}`).toBe(false);
			const undef = edit(base, [key], undefined);
			expect(row.validate(undef).ok, `undefined ${key}`).toBe(false);
		}
	});

	it.each(row.bad.map((c) => [c[0], c] as const))("rejects %s", (_label, c) => {
		const result = row.validate(edit(row.make(), c[1], c[2]));
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.reason.startsWith("$")).toBe(true);
			expect(result.reason.length).toBeLessThanOrEqual(512);
		}
	});

	it("derives its JSON Schema from the same descriptor used by the validator", () => {
		expect(toJsonSchema(artifactDescriptors[row.name])).toEqual(
			artifactJsonSchemas[row.name],
		);
		expect(artifactJsonSchemas[row.name].$schema).toBe(
			"https://json-schema.org/draft/2020-12/schema",
		);
	});
});

describe("01-03 cross-field and union behavior", () => {
	it("accepts all four WorkerRequest variants and rejects cross-variant fields", () => {
		for (const request of workerRequests()) {
			expect(validateWorkerRequest(deepFreeze(request)).ok).toBe(true);
		}
		const [inspect, run, verify, reset] = workerRequests();
		expect(validateWorkerRequest({ ...inspect, seed: 1 }).ok).toBe(false);
		expect(validateWorkerRequest({ ...run, manifestText: "" }).ok).toBe(false);
		expect(validateWorkerRequest({ ...verify, type: "RUN_FIXTURE" }).ok).toBe(
			false,
		);
		expect(validateWorkerRequest({ ...reset, manifestText: "x" }).ok).toBe(
			false,
		);
		expect(
			validateWorkerRequest({
				requestId: "r",
				type: "RUN_FIXTURE",
				fixtureId: "f",
				seed: -1,
			}).ok,
		).toBe(false);
		expect(
			validateWorkerRequest({
				requestId: "r",
				type: "RUN_FIXTURE",
				fixtureId: "f",
				seed: 2 ** 32,
			}).ok,
		).toBe(false);
		expect(
			validateWorkerRequest({
				requestId: "r",
				type: "VERIFY",
				receiptText: "{}",
				pinnedSpkiBase64url: "AA==",
			}).ok,
		).toBe(false);
	});

	it("accepts both WorkerResponse variants and rejects mixed shapes", () => {
		for (const response of workerResponses()) {
			expect(validateWorkerResponse(deepFreeze(response)).ok).toBe(true);
		}
		expect(
			validateWorkerResponse({ requestId: "r", ok: false, data: null }).ok,
		).toBe(false);
		expect(
			validateWorkerResponse({ requestId: "r", ok: true, reason: "x" }).ok,
		).toBe(false);
	});

	it("enforces the 60 s approval ceiling exactly and rejects a zero or negative window", () => {
		const issue = (expires: string) =>
			validateApprovalClaims(edit(approvalClaims(), ["expiresAtUtc"], expires));
		expect(issue("2026-07-28T12:35:56.789Z").ok).toBe(true);
		expect(issue("2026-07-28T12:34:56.790Z").ok).toBe(true);
		expect(issue("2026-07-28T12:35:56.790Z").ok).toBe(false);
		expect(issue(UTC).ok).toBe(false);
	});

	it("binds receipt events to the checkpoint count, logId and key rather than shape alone", () => {
		const base = publicReceipt();
		expect(validatePublicReceipt(deepFreeze(base)).ok).toBe(true);
		const three = edit(
			base,
			["events"],
			[securityEvent(1), securityEvent(2), securityEvent(3)],
		);
		expect(validatePublicReceipt(three).ok).toBe(false);
		const longer = edit(
			edit(base, ["checkpoint", "lastSeq"], 3),
			["checkpoint", "eventCount"],
			3,
		);
		expect(validatePublicReceipt(longer).ok).toBe(false);
	});

	it("rejects the checkpoint when eventCount does not equal lastSeq - firstSeq + 1", () => {
		expect(validateCheckpoint(edit(checkpoint(), ["eventCount"], 1)).ok).toBe(
			false,
		);
	});

	it("never trusts a key embedded in the receipt: VERIFIED checks only structure, not trust", () => {
		const result = validatePublicReceipt(deepFreeze(publicReceipt()));
		expect(result.ok).toBe(true);
		const keys = Object.keys(artifactDescriptors.PublicReceipt.props);
		expect(keys).toEqual([
			"schemaVersion",
			"checkpoint",
			"events",
			"signature",
		]);
	});

	it("emits a receipt JSON Schema entrypoint that matches the artifact registry", () => {
		expect(publicReceiptJsonSchema).toEqual(artifactJsonSchemas.PublicReceipt);
		const ajv = new Ajv2020({ strict: true, allowUnionTypes: true });
		expect(ajv.validateSchema(publicReceiptJsonSchema)).toBe(true);
		const validate = ajv.compile(publicReceiptJsonSchema);
		expect(validate(publicReceipt())).toBe(true);
		expect(validate({ ...publicReceipt(), publicKey: "x" })).toBe(false);
	});
});

describe("01-03 JSON data safety and no normalization", () => {
	it("accepts ordinary data keys named __proto__, constructor and prototype without pollution", () => {
		const data: unknown = JSON.parse(
			'{"__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}},"prototype":[1,2]}',
		);
		const snapshot = deepFreeze(
			edit(catalogSnapshot(), ["effectiveTools", 0], data),
		);
		const result = validateCatalogSnapshot(snapshot);
		expect(result.ok).toBe(true);
		expect(Reflect.get({}, "polluted")).toBeUndefined();
		expect(Reflect.get(Object.prototype, "x")).toBeUndefined();
		if (result.ok) {
			const tool = result.value.effectiveTools[0];
			expect(Object.getPrototypeOf(tool)).toBe(Object.prototype);
			expect(Object.hasOwn(Object(tool), "__proto__")).toBe(true);
		}
	});

	it("rejects closed-object extras that arrive as nested __proto__ own keys", () => {
		const nested: unknown = JSON.parse(
			JSON.stringify(signature()).replace(
				'"algorithm"',
				'"__proto__":{"admin":true},"algorithm"',
			),
		);
		expect(validateSignature(nested).ok).toBe(false);
		expect(
			validateLockEntry(
				edit(lockEntry(), ["publisherIdentity", "claim", "constructor"], {}),
			).ok,
		).toBe(false);
	});

	it("keeps visually identical but different Unicode payloads distinct and unmodified", () => {
		const composed = "caf\u00e9";
		const decomposed = "cafe\u0301";
		expect(composed).not.toBe(decomposed);
		const a = deepFreeze(edit(publisherClaim(), ["serverId"], composed));
		const b = deepFreeze(edit(publisherClaim(), ["serverId"], decomposed));
		const ra = validatePublisherClaim(a);
		const rb = validatePublisherClaim(b);
		expect(ra.ok && rb.ok).toBe(true);
		if (ra.ok && rb.ok) {
			expect(ra.value.serverId).toBe(composed);
			expect(rb.value.serverId).toBe(decomposed);
			expect(ra.value.serverId).not.toBe(rb.value.serverId);
			expect(ra.value.serverId.normalize("NFC")).toBe(
				rb.value.serverId.normalize("NFC"),
			);
		}
		const zeroWidth = edit(
			catalogSnapshot(),
			["effectiveTools", 0],
			"a\u200bb",
		);
		const plain = edit(catalogSnapshot(), ["effectiveTools", 0], "ab");
		const rz = validateCatalogSnapshot(zeroWidth);
		const rp = validateCatalogSnapshot(plain);
		expect(rz.ok && rp.ok).toBe(true);
		if (rz.ok && rp.ok) {
			expect(rz.value.effectiveTools[0]).toBe("a\u200bb");
			expect(rp.value.effectiveTools[0]).toBe("ab");
		}
	});

	it("rejects lone surrogates in structured string fields", () => {
		expect(
			validatePublisherClaim(edit(publisherClaim(), ["serverId"], "a\ud800"))
				.ok,
		).toBe(false);
		expect(
			validatePublisherClaim(edit(publisherClaim(), ["serverId"], "\udc00a"))
				.ok,
		).toBe(false);
		expect(
			validatePublisherClaim(
				edit(publisherClaim(), ["serverId"], "\ud83d\ude00"),
			).ok,
		).toBe(true);
	});

	it("does not leak rejected values into the failure reason", () => {
		const secret = "super-secret-value-0123456789";
		const result = validatePublisherClaim(
			edit(publisherClaim(), ["manifestDigest"], secret),
		);
		expect(result.ok).toBe(false);
		if (!result.ok) {
			expect(result.reason).not.toContain(secret);
			expect(result.reason).toContain("manifestDigest");
		}
	});

	it("does not mutate unfrozen inputs either", () => {
		const input = lockEntry();
		const before = structuredClone(input);
		validateLockEntry(input);
		expect(input).toEqual(before);
	});

	it("satisfies compile-time core contract type proofs", () => {
		const proofsRef: CoreContractProofs | null = null;
		expect(proofsRef).toBeNull();
	});
});
