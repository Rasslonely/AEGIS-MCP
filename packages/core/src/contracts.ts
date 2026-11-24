/**
 * Runtime-neutral SSOT for shared AEGIS contracts (SYSTEM_ARCHITECTURE §3.1).
 * Browser-safe: no `node:*` imports. The const tuples below are the single
 * source for each closed enumeration; artifacts.ts derives its validators and
 * JSON Schema from them rather than restating the members.
 */

export type JsonValue =
	| null
	| boolean
	| number
	| string
	| JsonValue[]
	| { [key: string]: JsonValue };

export const REVISIONS = ["2026-07-28", "2025-11-25"] as const;
export type Revision = (typeof REVISIONS)[number];

export const TRUST_MODES = ["STRICT", "REVIEW", "TOFU"] as const;
export type TrustMode = (typeof TRUST_MODES)[number];

export const TRUST_STATES = [
	"CLEAN",
	"TAINTED_EXTERNAL",
	"REQUIRES_APPROVAL",
] as const;
export type TrustState = (typeof TRUST_STATES)[number];

export const RISKS = [
	"PRIVATE_DATA_ACCESS",
	"UNTRUSTED_CONTENT_SOURCE",
	"EXTERNAL_COMMUNICATION_SINK",
] as const;
export type Risk = (typeof RISKS)[number];

export const DECISIONS = [
	"ALLOW",
	"DENY",
	"REQUIRE_APPROVAL",
	"QUARANTINE",
] as const;
export type Decision = (typeof DECISIONS)[number];

export const EVIDENCE_TIERS = [
	"tier_1_primary",
	"tier_2_corroborated",
	"tier_3_hypothesis",
] as const;
export type EvidenceTier = (typeof EVIDENCE_TIERS)[number];

export type JsonRpcId = string | number;

export interface ProvenanceRecord {
	sourceServerId: string;
	mcpMethod: string;
	mcpName: string | null;
	traceparent: string | null;
	payloadSha256: string;
	observedAtUtc: string;
}

export interface HandleBinding {
	serverId: string;
	valueSha256: string;
	expiresAtUtc: string;
}

export interface AgentExecutionContext {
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

export interface RpcRequest {
	jsonrpc: "2.0";
	id: JsonRpcId;
	method: string;
	params: { [key: string]: JsonValue };
}

export interface Invocation {
	requestId: JsonRpcId;
	contextId: string;
	serverId: string;
	method: "tools/call" | "resources/read" | "prompts/get";
	name: string;
	arguments: JsonValue;
	catalogDigest: string;
	approvalToken: string | null;
}

export interface PolicyResult {
	decision: Decision;
	reason: string;
	effectiveCapabilities: string[];
	risks: Risk[];
	argumentsSha256: string;
	contextVersion: number;
}

export interface Continuation {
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

export interface ScanFinding {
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

export interface ScanResult {
	findings: ScanFinding[];
	quarantinedNames: string[];
	elapsedMs: number;
}

export interface Clock {
	nowUtc(): string;
	monotonicMs(): number;
}

export interface RuntimeConfig {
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

export interface PreparedAuditAppend {
	event: import("./artifacts.js").SecurityEvent;
	expectedPreviousSeq: number;
	expectedPublicDigest: string;
	expectedPrivateHmac: string;
	publicDigest: string;
	privateHmac: string;
}

export interface IntentCommit {
	operationId: string;
	invocation: Invocation;
	expectedContextVersion: number;
	nextContext: AgentExecutionContext;
	approvalClaims: import("./artifacts.js").ApprovalClaims | null;
	audit: PreparedAuditAppend;
	leaseOwnerId: string;
	leaseFence: number;
	nowUtc: string;
}

export interface OperationCompletion {
	operationId: string;
	status: "COMPLETED" | "FAILED" | "OUTCOME_UNKNOWN";
	audit: PreparedAuditAppend;
	completedAtUtc: string;
}

export interface StateRepository {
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
	appendEvent(event: import("./artifacts.js").SecurityEvent): Promise<void>;
}

/* Target 1 additive contracts (SYSTEM_ARCHITECTURE §3.1, all schemaVersion 1). */

export const RUNTIME_KINDS = ["node", "python", "oci", "native"] as const;
export type RuntimeKind = (typeof RUNTIME_KINDS)[number];

export const SANDBOX_STATUSES = ["OS_CONTAINED", "HOST_UNCONTAINED"] as const;
export type SandboxStatus = (typeof SANDBOX_STATUSES)[number];

export const KEYCHAIN_BACKENDS = ["OS_KEYCHAIN", "FILE_ACL"] as const;
export type KeychainBackend = (typeof KEYCHAIN_BACKENDS)[number];

export interface OciLaunchSpec {
	schemaVersion: 1;
	imageRef: string;
	imageDigestSha256: string;
	readOnlyRootfs: true;
	dropCapabilities: "ALL";
	networkMode: "none" | "egress_reviewed";
	entrypointArgs: string[];
}

export interface TlsPinConfig {
	schemaVersion: 1;
	origin: string;
	caBundlePemPath: string | null;
	pinnedSpkiSha256: string[];
	clientCertPath: string | null;
	clientKeyPath: string | null;
}

export interface OAuthClientProfile {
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

export interface KeyRotationRecord {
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

export interface ArchiveSegmentRecord {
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

export interface PendingApprovalItem {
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

export interface TelemetryConfig {
	schemaVersion: 1;
	otlpEndpoint: string | null;
	prometheusEnabled: boolean;
	siemSinkMode: "DISABLED" | "JSONL" | "SYSLOG" | "WEBHOOK";
	siemTarget: string | null;
}

export interface ReleaseManifest {
	schemaVersion: 1;
	version: string;
	createdAtUtc: string;
	tarballSha256: string;
	sbomSha256: string;
	keyId: string;
	signatureValueBase64url: string;
}
