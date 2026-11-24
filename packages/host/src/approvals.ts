/**
 * Scoped operator approvals and the single dispatch-path consume
 * (SYSTEM_ARCHITECTURE section 3.4, Phase 08 unit 08-03).
 *
 * Token format: base64url(JSON({ claims, signature })), signed with Ed25519
 * over `UTF8("AEGIS-APPROVAL-v1\n") || JCS(claims)`. The format is closed and
 * fixed: there is no header, no algorithm field and no negotiation.
 *
 * Trust boundaries:
 * - Issuance only happens for an authenticated operator on the trusted console
 *   who explicitly confirmed the exact escaped arguments.
 * - Hard-deny and the capability ceiling are re-evaluated by the signed policy
 *   at issue time and again at dispatch time. An approval never lifts either.
 * - Dispatch validates the token and prepares every claim, the frozen
 *   invocation and the prepared audit append first. It then hands one
 *   IntentCommit to the repository. Nonce, context, operation, event, audit
 *   head and writer fence are verified and written by that one transaction,
 *   so a conflict leaves every one of them untouched and a success is never
 *   undone by a later dispatch failure.
 * - A wall clock that moves backwards, or lags the monotonic clock beyond the
 *   skew tolerance, blocks issuance, verification and commit until restart.
 */

import type { DatabaseSync } from "node:sqlite";
import {
	type ApprovalClaims,
	LIMITS,
	type ScopedApprovalToken,
	validateApprovalClaims,
	validateScopedApprovalToken,
} from "../../core/src/artifacts.js";
import {
	CanonicalError,
	canonicalBytes,
	parseBounded,
	sha256,
} from "../../core/src/canonical.js";
import { mintUuidV7, type RandomBytes } from "../../core/src/context.js";
import type {
	AgentExecutionContext,
	Clock,
	Decision,
	IntentCommit,
	Invocation,
	JsonValue,
	PolicyResult,
	PreparedAuditAppend,
	StateRepository,
} from "../../core/src/contracts.js";
import {
	base64urlDecode,
	base64urlEncode,
	DOMAINS,
	signDomainPayload,
	verifyDomainPayload,
} from "../../core/src/crypto.js";
import { evaluate, type VerifiedPolicy } from "../../core/src/policy.js";
import type { KeyResolver } from "./lockfile.js";
import {
	assertActiveLease,
	type LeaseProvider,
	StoreError,
	type StoreErrorCode,
} from "./store.js";

/* ------------------------------------------------------------------ */
/* Constants, errors and public types                                  */
/* ------------------------------------------------------------------ */

export const APPROVAL_NONCE_BYTES = 32;
export const APPROVAL_DEFAULT_TTL_MS = 30_000;
export const APPROVAL_TOKEN_MAX_CHARS = 8192;
/** Largest tolerated lag of the wall clock behind the monotonic clock. */
export const CLOCK_SKEW_TOLERANCE_MS = 2_000;

export type ApprovalErrorCode =
	| "INVALID_CONFIG"
	| "INVALID_INVOCATION"
	| "ARGUMENTS_NOT_REVIEWABLE"
	| "OPERATOR_NOT_AUTHORIZED"
	| "REVIEW_MISMATCH"
	| "POLICY_DENIED"
	| "APPROVAL_NOT_REQUIRED"
	| "CONTEXT_UNAVAILABLE"
	| "CATALOG_MISMATCH"
	| "ENTROPY_FAILED"
	| "SIGNING_FAILED"
	| "NONCE_REUSED"
	| "LEDGER_FAILED"
	| "CLOCK_INVALID"
	| "CLOCK_ROLLBACK"
	| "TOKEN_MISSING"
	| "TOKEN_MALFORMED"
	| "SIGNATURE_INVALID"
	| "KEY_UNTRUSTED"
	| "TOKEN_EXPIRED"
	| "BINDING_MISMATCH"
	| "AUDIT_FAILED"
	| "COMMIT_CONFLICT"
	| "COMMIT_REJECTED"
	| "COMMIT_FAILED";

export class ApprovalError extends Error {
	readonly code: ApprovalErrorCode;
	/** Set when the repository refused the commit with a typed store error. */
	readonly storeCode: StoreErrorCode | null;

	constructor(
		code: ApprovalErrorCode,
		detail: string,
		options?: { cause?: unknown; storeCode?: StoreErrorCode },
	) {
		super(
			`${code}: ${detail}`,
			options?.cause === undefined ? undefined : { cause: options.cause },
		);
		this.name = "ApprovalError";
		this.code = code;
		this.storeCode = options?.storeCode ?? null;
	}
}

/** Trusted-console operator evidence. Every field is checked, none is trusted. */
export interface OperatorIdentity {
	operatorId: string;
	channel: "TRUSTED_CONSOLE";
	authenticated: boolean;
	explicitConfirmation: boolean;
	reviewedEscapedArguments: string;
	reviewedArgumentsSha256: string;
}

/** Current catalog digest per server; `null` when no approved catalog exists. */
export interface CatalogDigestSource {
	currentDigest(serverId: string): Promise<string | null>;
}

export interface ApprovalSigner {
	keyId: string;
	privateKey: CryptoKey;
}

/** Durable store for issued, still unused nonces. */
export interface ApprovalLedger {
	record(claims: ApprovalClaims): Promise<void>;
}

/** The only repository surface the approval flow may use. */
export type ApprovalRepository = Pick<
	StateRepository,
	"loadContext" | "commitIntent"
>;

/** Everything the trusted host needs to chain one audit event. */
export interface AuditRequest {
	operationId: string;
	contextId: string;
	agentRunId: string;
	serverId: string;
	method: Invocation["method"];
	name: string;
	payloadSha256: string;
	decision: Decision;
	reason: string;
	occurredAtUtc: string;
}

/** Trusted-host audit chain: reads the head and returns a prepared append. */
export interface AuditPreparer {
	prepare(request: AuditRequest): Promise<PreparedAuditAppend>;
}

export interface ApprovedIntent {
	readonly operationId: string;
	/** The exact object handed to the repository. */
	readonly intent: IntentCommit;
	readonly claims: ApprovalClaims;
	readonly argumentsSha256: string;
	/** RFC 8785 bytes of the frozen arguments that must be dispatched. */
	readonly canonicalArguments: Uint8Array;
}

/* ------------------------------------------------------------------ */
/* Small validators                                                    */
/* ------------------------------------------------------------------ */

const UTC_PATTERN = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;
const TOKEN_ALPHABET = /^[A-Za-z0-9_-]+$/;
const LONE_SURROGATE =
	/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const METHODS: readonly string[] = [
	"tools/call",
	"resources/read",
	"prompts/get",
];
const MAX_TOKEN_JSON_BYTES = Math.floor((APPROVAL_TOKEN_MAX_CHARS * 3) / 4);
const CONFLICT_STORE_CODES: readonly StoreErrorCode[] = [
	"CONTEXT_CONFLICT",
	"AUDIT_CONFLICT",
	"OPERATION_CONFLICT",
];

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isId(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length >= 1 &&
		value.length <= LIMITS.maxId &&
		!LONE_SURROGATE.test(value)
	);
}

function isSha256(value: unknown): value is string {
	return typeof value === "string" && SHA256_PATTERN.test(value);
}

function parseUtcMs(value: unknown): number | null {
	if (typeof value !== "string" || !UTC_PATTERN.test(value)) return null;
	const parsed = Date.parse(value);
	if (Number.isNaN(parsed) || new Date(parsed).toISOString() !== value) {
		return null;
	}
	return parsed;
}

function messageOf(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

function deepFreeze<T>(value: T): T {
	if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
		Object.freeze(value);
		for (const child of Object.values(value)) deepFreeze(child);
	}
	return value;
}

/* ------------------------------------------------------------------ */
/* Escaped exact-argument review                                       */
/* ------------------------------------------------------------------ */

/** Escapes every UTF-16 code unit outside printable ASCII as `\uXXXX`. */
function escapeToPrintable(text: string): string {
	let out = "";
	for (let index = 0; index < text.length; index += 1) {
		const unit = text.charCodeAt(index);
		out +=
			unit >= 0x20 && unit <= 0x7e
				? text.charAt(index)
				: `\\u${unit.toString(16).padStart(4, "0")}`;
	}
	return out;
}

function reviewable(canonicalText: string): string {
	const preview = escapeToPrintable(canonicalText);
	if (preview.length > LIMITS.maxPreviewChars) {
		throw new ApprovalError(
			"ARGUMENTS_NOT_REVIEWABLE",
			`escaped arguments exceed ${LIMITS.maxPreviewChars} characters`,
		);
	}
	return preview;
}

/**
 * Canonical (RFC 8785) JSON with every non-printable or non-ASCII code unit
 * escaped. The result is valid JSON that decodes to exactly the reviewed value.
 */
export function escapedArgumentPreview(value: JsonValue): string {
	let bytes: Uint8Array;
	try {
		bytes = canonicalBytes(value);
	} catch (error) {
		throw new ApprovalError(
			"ARGUMENTS_NOT_REVIEWABLE",
			"arguments cannot be canonicalized",
			{ cause: error },
		);
	}
	return reviewable(new TextDecoder().decode(bytes));
}

/* ------------------------------------------------------------------ */
/* Token encoding                                                      */
/* ------------------------------------------------------------------ */

export function encodeApprovalToken(token: ScopedApprovalToken): string {
	const json = JSON.stringify({
		claims: token.claims,
		signature: token.signature,
	});
	return base64urlEncode(new TextEncoder().encode(json));
}

function malformed(detail: string, cause?: unknown): ApprovalError {
	return new ApprovalError(
		"TOKEN_MALFORMED",
		detail,
		cause === undefined ? undefined : { cause },
	);
}

/** Strict, bounded decode. Structure and the 1..60000 ms window are enforced. */
export function decodeApprovalToken(token: string): ScopedApprovalToken {
	if (
		typeof token !== "string" ||
		token.length === 0 ||
		token.length > APPROVAL_TOKEN_MAX_CHARS ||
		!TOKEN_ALPHABET.test(token)
	) {
		throw malformed("token is not bounded unpadded base64url");
	}
	let parsed: JsonValue;
	try {
		const text = new TextDecoder("utf-8", { fatal: true }).decode(
			base64urlDecode(token),
		);
		parsed = parseBounded(text, MAX_TOKEN_JSON_BYTES);
	} catch (error) {
		throw malformed("token body is not strict UTF-8 JSON", error);
	}
	const checked = validateScopedApprovalToken(parsed);
	if (!checked.ok) throw malformed(checked.reason);
	return checked.value;
}

/* ------------------------------------------------------------------ */
/* Clock guard                                                         */
/* ------------------------------------------------------------------ */

interface ClockReading {
	utc: string;
	ms: number;
}

/**
 * Tracks the highest wall and monotonic readings seen. A reading below the
 * wall high-water mark, or a wall clock that advanced less than the monotonic
 * clock by more than the tolerance, is a rollback. A rejected reading does not
 * move the baseline, so the block holds until the process restarts.
 */
class ClockGuard {
	readonly #clock: Clock;
	#lastWallMs: number | null = null;
	#lastMonotonicMs: number | null = null;

	constructor(clock: Clock) {
		this.#clock = clock;
	}

	read(): ClockReading {
		let utc: unknown;
		let monotonic: unknown;
		try {
			utc = this.#clock.nowUtc();
			monotonic = this.#clock.monotonicMs();
		} catch (error) {
			throw new ApprovalError("CLOCK_INVALID", "clock cannot be read", {
				cause: error,
			});
		}
		const ms = parseUtcMs(utc);
		if (ms === null || typeof utc !== "string") {
			throw new ApprovalError(
				"CLOCK_INVALID",
				"wall clock is not canonical UTC",
			);
		}
		if (typeof monotonic !== "number" || !Number.isFinite(monotonic)) {
			throw new ApprovalError("CLOCK_INVALID", "monotonic clock is not finite");
		}
		if (this.#lastWallMs !== null && this.#lastMonotonicMs !== null) {
			if (monotonic < this.#lastMonotonicMs) {
				throw new ApprovalError(
					"CLOCK_INVALID",
					"monotonic clock moved backwards",
				);
			}
			if (ms < this.#lastWallMs) {
				throw new ApprovalError("CLOCK_ROLLBACK", "wall clock moved backwards");
			}
			const lag = monotonic - this.#lastMonotonicMs - (ms - this.#lastWallMs);
			if (lag > CLOCK_SKEW_TOLERANCE_MS) {
				throw new ApprovalError(
					"CLOCK_ROLLBACK",
					"wall clock lags the monotonic clock",
				);
			}
		}
		this.#lastWallMs = ms;
		this.#lastMonotonicMs = monotonic;
		return { utc, ms };
	}
}

function assertNotBeforeProvenance(
	context: AgentExecutionContext,
	nowMs: number,
): void {
	for (const record of context.provenanceChain) {
		const observed = parseUtcMs(record.observedAtUtc);
		if (observed !== null && observed > nowMs) {
			throw new ApprovalError(
				"CLOCK_ROLLBACK",
				"clock reads earlier than recorded provenance",
			);
		}
	}
}

/* ------------------------------------------------------------------ */
/* Shared invocation handling                                          */
/* ------------------------------------------------------------------ */

interface InvocationSubject {
	canonicalBytes: Uint8Array;
	canonicalText: string;
	argumentsSha256: string;
}

function invalidInvocation(detail: string, cause?: unknown): ApprovalError {
	return new ApprovalError(
		"INVALID_INVOCATION",
		detail,
		cause === undefined ? undefined : { cause },
	);
}

async function subjectOf(invocation: Invocation): Promise<InvocationSubject> {
	if (!isRecord(invocation))
		throw invalidInvocation("invocation is not an object");
	const id: unknown = invocation.requestId;
	if (!(isId(id) || (typeof id === "number" && Number.isSafeInteger(id)))) {
		throw invalidInvocation("requestId must be a string or a safe integer");
	}
	if (!isId(invocation.contextId))
		throw invalidInvocation("contextId is invalid");
	if (!isId(invocation.serverId))
		throw invalidInvocation("serverId is invalid");
	if (!isId(invocation.name)) throw invalidInvocation("name is invalid");
	if (!METHODS.includes(invocation.method)) {
		throw invalidInvocation("method is not supported");
	}
	if (!isSha256(invocation.catalogDigest)) {
		throw invalidInvocation(
			"catalogDigest must be 64 lower-case hex characters",
		);
	}
	if (
		invocation.approvalToken !== null &&
		typeof invocation.approvalToken !== "string"
	) {
		throw invalidInvocation("approvalToken must be a string or null");
	}
	let bytes: Uint8Array;
	try {
		bytes = canonicalBytes(invocation.arguments);
	} catch (error) {
		if (error instanceof CanonicalError) {
			throw invalidInvocation("arguments cannot be canonicalized", error);
		}
		throw error;
	}
	return {
		canonicalBytes: bytes,
		canonicalText: new TextDecoder().decode(bytes),
		argumentsSha256: await sha256(bytes),
	};
}

async function loadContextFor(
	repository: Pick<StateRepository, "loadContext">,
	contextId: string,
): Promise<AgentExecutionContext> {
	try {
		return await repository.loadContext(contextId);
	} catch (error) {
		throw new ApprovalError("CONTEXT_UNAVAILABLE", "context cannot be loaded", {
			cause: error,
		});
	}
}

/** Re-evaluates the signed policy. Only REQUIRE_APPROVAL may continue. */
async function requireApprovalVerdict(
	context: AgentExecutionContext,
	invocation: Invocation,
	policy: VerifiedPolicy,
	subject: InvocationSubject,
): Promise<PolicyResult> {
	let verdict: PolicyResult;
	try {
		verdict = await evaluate(context, invocation, policy);
	} catch (error) {
		throw new ApprovalError("POLICY_DENIED", "policy evaluation failed", {
			cause: error,
		});
	}
	if (verdict.decision === "ALLOW") {
		throw new ApprovalError(
			"APPROVAL_NOT_REQUIRED",
			`policy allows this action without approval (${verdict.reason})`,
		);
	}
	if (verdict.decision !== "REQUIRE_APPROVAL") {
		throw new ApprovalError("POLICY_DENIED", verdict.reason);
	}
	if (verdict.argumentsSha256 !== subject.argumentsSha256) {
		throw new ApprovalError(
			"POLICY_DENIED",
			"policy evaluated different arguments",
		);
	}
	return verdict;
}

async function assertCatalogCurrent(
	catalog: CatalogDigestSource,
	invocation: Invocation,
): Promise<void> {
	let current: string | null;
	try {
		current = await catalog.currentDigest(invocation.serverId);
	} catch (error) {
		throw new ApprovalError(
			"CATALOG_MISMATCH",
			"current catalog digest is unavailable",
			{ cause: error },
		);
	}
	if (current === null || current !== invocation.catalogDigest) {
		throw new ApprovalError(
			"CATALOG_MISMATCH",
			"catalog digest is not the current approved digest",
		);
	}
}

/* ------------------------------------------------------------------ */
/* Ledger                                                              */
/* ------------------------------------------------------------------ */

const LEDGER_SQL = {
	selectNonce: "SELECT nonce FROM approvals WHERE nonce = ?",
	insertNonce:
		"INSERT INTO approvals(nonce, context_id, arguments_sha256, claims_json, expires_at_utc, used_at_utc, operation_id) VALUES(?, ?, ?, ?, ?, NULL, NULL)",
} as const;

/** Persists unused nonce rows under the active writer lease. */
export class SqliteApprovalLedger implements ApprovalLedger {
	readonly #db: DatabaseSync;
	readonly #clock: Clock;
	readonly #lease: LeaseProvider;

	constructor(db: DatabaseSync, clock: Clock, lease: LeaseProvider) {
		this.#db = db;
		this.#clock = clock;
		this.#lease = lease;
	}

	async record(claims: ApprovalClaims): Promise<void> {
		const checked = validateApprovalClaims(claims);
		if (!checked.ok) {
			throw new ApprovalError(
				"LEDGER_FAILED",
				`claims are invalid: ${checked.reason}`,
			);
		}
		try {
			this.#insert(checked.value);
		} catch (error) {
			if (error instanceof ApprovalError) throw error;
			throw new ApprovalError("LEDGER_FAILED", "nonce row was not persisted", {
				cause: error,
			});
		}
	}

	#insert(claims: ApprovalClaims): void {
		this.#db.exec("BEGIN IMMEDIATE");
		try {
			const { ownerId, fence } = this.#lease();
			assertActiveLease(this.#db, ownerId, fence, this.#clock.nowUtc());
			if (
				this.#db.prepare(LEDGER_SQL.selectNonce).get(claims.nonce) !== undefined
			) {
				throw new ApprovalError(
					"NONCE_REUSED",
					"approval nonce already exists",
				);
			}
			this.#db
				.prepare(LEDGER_SQL.insertNonce)
				.run(
					claims.nonce,
					claims.contextId,
					claims.canonicalArgumentsSha256,
					JSON.stringify(claims),
					claims.expiresAtUtc,
				);
			this.#db.exec("COMMIT");
		} catch (error) {
			if (this.#db.isTransaction) this.#db.exec("ROLLBACK");
			throw error;
		}
	}
}

/* ------------------------------------------------------------------ */
/* Issuer                                                              */
/* ------------------------------------------------------------------ */

export interface ApprovalIssuerConfig {
	clock: Clock;
	random: RandomBytes;
	signer: ApprovalSigner;
	ledger: ApprovalLedger;
	repository: Pick<StateRepository, "loadContext">;
	policy: VerifiedPolicy;
	catalog: CatalogDigestSource;
	/** Approval window in ms, 1..60000. Defaults to APPROVAL_DEFAULT_TTL_MS. */
	ttlMs?: number;
}

export class ApprovalIssuer {
	readonly #config: ApprovalIssuerConfig;
	readonly #guard: ClockGuard;
	readonly #ttlMs: number;

	constructor(config: ApprovalIssuerConfig) {
		const ttlMs = config.ttlMs ?? APPROVAL_DEFAULT_TTL_MS;
		if (
			!Number.isSafeInteger(ttlMs) ||
			ttlMs < 1 ||
			ttlMs > LIMITS.maxApprovalTtlMs
		) {
			throw new ApprovalError(
				"INVALID_CONFIG",
				`ttlMs must be an integer in 1..${LIMITS.maxApprovalTtlMs}`,
			);
		}
		this.#config = config;
		this.#ttlMs = ttlMs;
		this.#guard = new ClockGuard(config.clock);
	}

	/** Returns a signed token whose nonce row is already persisted and unused. */
	async issueApproval(
		invocation: Invocation,
		operator: OperatorIdentity,
	): Promise<string> {
		const subject = await subjectOf(invocation);
		this.#assertReviewed(operator, subject);
		const now = this.#guard.read();
		const context = await loadContextFor(
			this.#config.repository,
			invocation.contextId,
		);
		assertNotBeforeProvenance(context, now.ms);
		await requireApprovalVerdict(
			context,
			invocation,
			this.#config.policy,
			subject,
		);
		await assertCatalogCurrent(this.#config.catalog, invocation);

		const claims: ApprovalClaims = {
			schemaVersion: 1,
			principalId: context.principalId,
			contextId: context.contextId,
			agentRunId: context.agentRunId,
			serverId: invocation.serverId,
			approvedAction: invocation.method,
			targetToolName: invocation.name,
			canonicalArgumentsSha256: subject.argumentsSha256,
			catalogDigest: invocation.catalogDigest,
			policyVersion: context.policyVersion,
			contextVersion: context.contextVersion,
			nonce: this.#drawNonce(),
			issuedAtUtc: now.utc,
			expiresAtUtc: new Date(now.ms + this.#ttlMs).toISOString(),
			keyId: this.#config.signer.keyId,
		};
		const checked = validateApprovalClaims(claims);
		if (!checked.ok) {
			throw new ApprovalError(
				"SIGNING_FAILED",
				`claims are invalid: ${checked.reason}`,
			);
		}
		const signature = await this.#sign(claims);
		await this.#persist(claims);
		return encodeApprovalToken({ claims, signature });
	}

	#assertReviewed(
		operator: OperatorIdentity,
		subject: InvocationSubject,
	): void {
		if (
			!isRecord(operator) ||
			operator.channel !== "TRUSTED_CONSOLE" ||
			operator.authenticated !== true ||
			operator.explicitConfirmation !== true ||
			!isId(operator.operatorId)
		) {
			throw new ApprovalError(
				"OPERATOR_NOT_AUTHORIZED",
				"approval needs an authenticated, explicitly confirming trusted-console operator",
			);
		}
		const preview = reviewable(subject.canonicalText);
		if (operator.reviewedEscapedArguments !== preview) {
			throw new ApprovalError(
				"REVIEW_MISMATCH",
				"reviewed preview is not the exact escaped arguments",
			);
		}
		if (operator.reviewedArgumentsSha256 !== subject.argumentsSha256) {
			throw new ApprovalError(
				"REVIEW_MISMATCH",
				"reviewed digest is not the canonical argument digest",
			);
		}
	}

	#drawNonce(): string {
		let bytes: Uint8Array;
		try {
			bytes = this.#config.random(APPROVAL_NONCE_BYTES);
		} catch (error) {
			throw new ApprovalError("ENTROPY_FAILED", "entropy source failed", {
				cause: error,
			});
		}
		if (
			!(bytes instanceof Uint8Array) ||
			bytes.length !== APPROVAL_NONCE_BYTES
		) {
			throw new ApprovalError(
				"ENTROPY_FAILED",
				`entropy source must return exactly ${APPROVAL_NONCE_BYTES} bytes`,
			);
		}
		return base64urlEncode(bytes);
	}

	async #sign(claims: ApprovalClaims) {
		try {
			return await signDomainPayload(
				DOMAINS.APPROVAL,
				{ ...claims },
				this.#config.signer.privateKey,
				this.#config.signer.keyId,
			);
		} catch (error) {
			throw new ApprovalError("SIGNING_FAILED", "approval signing failed", {
				cause: error,
			});
		}
	}

	async #persist(claims: ApprovalClaims): Promise<void> {
		try {
			await this.#config.ledger.record(claims);
		} catch (error) {
			if (error instanceof ApprovalError) throw error;
			throw new ApprovalError("LEDGER_FAILED", "nonce row was not persisted", {
				cause: error,
			});
		}
	}
}

/* ------------------------------------------------------------------ */
/* Dispatcher                                                          */
/* ------------------------------------------------------------------ */

export interface ApprovalDispatcherConfig {
	clock: Clock;
	random: RandomBytes;
	keys: KeyResolver;
	repository: ApprovalRepository;
	policy: VerifiedPolicy;
	catalog: CatalogDigestSource;
	audit: AuditPreparer;
	lease: LeaseProvider;
}

/** Context after an approved action: taint only ratchets, private reads latch. */
function nextContextFor(
	current: AgentExecutionContext,
	verdict: PolicyResult,
): AgentExecutionContext {
	const tainted =
		current.tainted || verdict.risks.includes("UNTRUSTED_CONTENT_SOURCE");
	return {
		...current,
		tainted,
		trustState: tainted ? "TAINTED_EXTERNAL" : "CLEAN",
		privateDataSeen:
			current.privateDataSeen || verdict.risks.includes("PRIVATE_DATA_ACCESS"),
		contextVersion: current.contextVersion + 1,
	};
}

function auditBindingProblem(
	prepared: PreparedAuditAppend,
	request: AuditRequest,
): string | null {
	if (!isRecord(prepared) || !isRecord(prepared.event)) {
		return "prepared audit append has no event";
	}
	const event = prepared.event;
	const expected: [string, unknown][] = [
		["operationId", request.operationId],
		["contextId", request.contextId],
		["agentRunId", request.agentRunId],
		["serverId", request.serverId],
		["method", request.method],
		["name", request.name],
		["payloadSha256", request.payloadSha256],
		["decision", request.decision],
	];
	for (const [field, value] of expected) {
		if (event[field] !== value) {
			return `prepared audit event ${field} is not bound to this invocation`;
		}
	}
	return null;
}

export class ApprovalDispatcher {
	readonly #config: ApprovalDispatcherConfig;
	readonly #guard: ClockGuard;
	readonly #tails = new Map<string, Promise<void>>();

	constructor(config: ApprovalDispatcherConfig) {
		this.#config = config;
		this.#guard = new ClockGuard(config.clock);
	}

	/**
	 * Validates the presented token and commits the intent in one repository
	 * transaction. Calls for the same context run one after another.
	 */
	async commitApprovedIntent(invocation: Invocation): Promise<ApprovedIntent> {
		const subject = await subjectOf(invocation);
		return this.#serialized(invocation.contextId, () =>
			this.#commit(invocation, subject),
		);
	}

	async #serialized<T>(key: string, work: () => Promise<T>): Promise<T> {
		const previous = this.#tails.get(key) ?? Promise.resolve();
		const result = previous.then(work);
		const tail = result.then(
			() => undefined,
			() => undefined,
		);
		this.#tails.set(key, tail);
		try {
			return await result;
		} finally {
			if (this.#tails.get(key) === tail) this.#tails.delete(key);
		}
	}

	async #commit(
		invocation: Invocation,
		subject: InvocationSubject,
	): Promise<ApprovedIntent> {
		const presented = invocation.approvalToken;
		if (presented === null) {
			throw new ApprovalError(
				"TOKEN_MISSING",
				"no approval token was presented",
			);
		}
		const first = this.#guard.read();
		const token = decodeApprovalToken(presented);
		const claims = token.claims;
		await this.#verifySignature(token);
		const issued = parseUtcMs(claims.issuedAtUtc);
		if (issued === null || issued - CLOCK_SKEW_TOLERANCE_MS > first.ms) {
			throw new ApprovalError(
				"CLOCK_ROLLBACK",
				"clock reads earlier than the approval was issued",
			);
		}
		assertUnexpired(claims, first.ms);

		const context = await loadContextFor(
			this.#config.repository,
			invocation.contextId,
		);
		assertNotBeforeProvenance(context, first.ms);
		const verdict = await requireApprovalVerdict(
			context,
			invocation,
			this.#config.policy,
			subject,
		);
		assertBindings(claims, invocation, context, subject);
		await assertCatalogCurrent(this.#config.catalog, invocation);

		const operationId = this.#mintOperationId();
		const frozenArguments: JsonValue = deepFreeze(
			JSON.parse(subject.canonicalText),
		);
		const frozen: Invocation = Object.freeze({
			...invocation,
			arguments: frozenArguments,
		});
		const request: AuditRequest = {
			operationId,
			contextId: context.contextId,
			agentRunId: context.agentRunId,
			serverId: invocation.serverId,
			method: invocation.method,
			name: invocation.name,
			payloadSha256: subject.argumentsSha256,
			decision: "ALLOW",
			reason: "scoped approval accepted; dispatch intent committed",
			occurredAtUtc: first.utc,
		};
		const audit = await this.#prepareAudit(request);

		const last = this.#guard.read();
		assertUnexpired(claims, last.ms);
		const { ownerId, fence } = this.#config.lease();
		const intent: IntentCommit = {
			operationId,
			invocation: frozen,
			expectedContextVersion: context.contextVersion,
			nextContext: nextContextFor(context, verdict),
			approvalClaims: claims,
			audit,
			leaseOwnerId: ownerId,
			leaseFence: fence,
			nowUtc: last.utc,
		};
		await this.#commitOnce(intent);
		return {
			operationId,
			intent,
			claims,
			argumentsSha256: subject.argumentsSha256,
			canonicalArguments: subject.canonicalBytes,
		};
	}

	async #verifySignature(token: ScopedApprovalToken): Promise<void> {
		let trusted: Awaited<ReturnType<KeyResolver["resolve"]>>;
		try {
			trusted = await this.#config.keys.resolve(token.claims.keyId, "approval");
		} catch (error) {
			throw new ApprovalError(
				"KEY_UNTRUSTED",
				"signing key is not a trusted approval key",
				{ cause: error },
			);
		}
		let verdict: Awaited<ReturnType<typeof verifyDomainPayload>>;
		try {
			verdict = await verifyDomainPayload(
				DOMAINS.APPROVAL,
				{ ...token.claims },
				token.signature,
				trusted.spki,
			);
		} catch (error) {
			throw new ApprovalError(
				"SIGNATURE_INVALID",
				"signature could not be verified",
				{ cause: error },
			);
		}
		if (!verdict.ok) {
			throw new ApprovalError(
				"SIGNATURE_INVALID",
				`signature rejected (${verdict.reason})`,
			);
		}
	}

	#mintOperationId(): string {
		try {
			return mintUuidV7(this.#config.clock, this.#config.random);
		} catch (error) {
			throw new ApprovalError(
				"ENTROPY_FAILED",
				"operation id cannot be minted",
				{
					cause: error,
				},
			);
		}
	}

	async #prepareAudit(request: AuditRequest): Promise<PreparedAuditAppend> {
		let prepared: PreparedAuditAppend;
		try {
			prepared = await this.#config.audit.prepare(request);
		} catch (error) {
			throw new ApprovalError("AUDIT_FAILED", "audit preparation failed", {
				cause: error,
			});
		}
		const problem = auditBindingProblem(prepared, request);
		if (problem !== null) throw new ApprovalError("AUDIT_FAILED", problem);
		return prepared;
	}

	/** The only repository write on the dispatch path. */
	async #commitOnce(intent: IntentCommit): Promise<void> {
		try {
			await this.#config.repository.commitIntent(intent);
		} catch (error) {
			if (error instanceof StoreError) {
				const conflict = CONFLICT_STORE_CODES.includes(error.code);
				throw new ApprovalError(
					conflict ? "COMMIT_CONFLICT" : "COMMIT_REJECTED",
					`repository refused the intent (${error.code}); nothing was consumed`,
					{ cause: error, storeCode: error.code },
				);
			}
			throw new ApprovalError(
				"COMMIT_FAILED",
				`repository commit failed (${messageOf(error)})`,
				{ cause: error },
			);
		}
	}
}

function assertUnexpired(claims: ApprovalClaims, nowMs: number): void {
	const expires = parseUtcMs(claims.expiresAtUtc);
	if (expires === null || expires <= nowMs) {
		throw new ApprovalError("TOKEN_EXPIRED", "approval token has expired");
	}
}

function assertBindings(
	claims: ApprovalClaims,
	invocation: Invocation,
	context: AgentExecutionContext,
	subject: InvocationSubject,
): void {
	const pairs: [string, unknown, unknown][] = [
		["contextId", claims.contextId, invocation.contextId],
		["principalId", claims.principalId, context.principalId],
		["agentRunId", claims.agentRunId, context.agentRunId],
		["serverId", claims.serverId, invocation.serverId],
		["approvedAction", claims.approvedAction, invocation.method],
		["targetToolName", claims.targetToolName, invocation.name],
		[
			"canonicalArgumentsSha256",
			claims.canonicalArgumentsSha256,
			subject.argumentsSha256,
		],
		["catalogDigest", claims.catalogDigest, invocation.catalogDigest],
		["policyVersion", claims.policyVersion, context.policyVersion],
		["contextVersion", claims.contextVersion, context.contextVersion],
	];
	for (const [field, claimed, actual] of pairs) {
		if (claimed !== actual) {
			throw new ApprovalError(
				"BINDING_MISMATCH",
				`claim ${field} does not match the invocation or context`,
			);
		}
	}
}
