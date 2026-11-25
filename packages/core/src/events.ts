/**
 * Redacted forensic `SecurityEvent` construction (SYSTEM_ARCHITECTURE §6.1 and
 * the audit/redaction rules around it, execution unit 09-01).
 *
 * A public event is redacted BEFORE it is canonicalized, chained or exported.
 * This module is the single door a draft passes through:
 *
 * 1. the draft must be a plain data object whose own keys are exactly the
 *    `SecurityEvent` keys. Any other key (raw `arguments`, resource contents,
 *    `approvalToken`, `requestState`, `baggage`, an invented authority flag) is
 *    rejected, never copied;
 * 2. `reason` must be a string. It is replaced by a fixed code when it is long,
 *    multi-line, non-printable, looks like raw error text or a file path, names
 *    a forbidden carrier, or matches a credential rule;
 * 3. `traceparent` is kept only when it is a W3C version-00 value with a
 *    non-zero trace id and span id. Anything else becomes `null`. The value is
 *    correlation data and never an authorization input;
 * 4. a synthetic event can never claim `is_real_interception: true`;
 * 5. the result must pass the closed `validateSecurityEvent` validator, and
 *    every remaining free-text field is scanned for credentials.
 *
 * Failure reasons contain only fixed text and `$.field` paths. They never echo
 * draft values or draft key names.
 *
 * Browser-safe: no `node:*` imports, no `process`, no I/O. Inputs are never
 * mutated; results are fresh objects.
 */

import {
	type SecurityEvent,
	type ValidationResult,
	validateFixture,
	validateSecurityEvent,
} from "./artifacts.js";
import { CanonicalError, canonicalBytes, sha256 } from "./canonical.js";
import { scanValue } from "./scan.js";

/** Longest `reason` kept verbatim. Longer text is treated as free-form. */
export const MAX_REASON_CHARS = 256;
/** Replaces a reason that carried, or named, a secret or forbidden carrier. */
export const REDACTED_SENSITIVE_REASON = "REDACTED_SENSITIVE";
/** Replaces a reason that looks like raw error text, a path or a stack. */
export const REDACTED_FREE_TEXT_REASON = "REDACTED_FREE_TEXT";

/** Compile-time proof that the accepted key set equals the SecurityEvent keys. */
const EVENT_KEYS: Readonly<Record<keyof SecurityEvent, true>> = {
	schemaVersion: true,
	event_id: true,
	logId: true,
	seq: true,
	contextId: true,
	agentRunId: true,
	serverId: true,
	operationId: true,
	occurredAtUtc: true,
	layer: true,
	decision: true,
	reason: true,
	method: true,
	name: true,
	payloadSha256: true,
	traceparent: true,
	scenario: true,
	source_reference: true,
	execution_mode: true,
	is_real_interception: true,
	latency_ms: true,
	verification: true,
	evidenceTier: true,
};

/** Fields a fixture decides. An envelope may not set or override them. */
const FIXTURE_OWNED_KEYS = [
	"event_id",
	"scenario",
	"source_reference",
	"execution_mode",
	"is_real_interception",
	"latency_ms",
	"verification",
	"evidenceTier",
] as const satisfies readonly (keyof SecurityEvent)[];

/** String fields (besides `reason`) that must never carry a credential. */
const CREDENTIAL_SCANNED_FIELDS = [
	"event_id",
	"logId",
	"contextId",
	"agentRunId",
	"serverId",
	"operationId",
	"method",
	"name",
	"scenario",
	"source_reference",
] as const satisfies readonly (keyof SecurityEvent)[];

type Failure = { readonly ok: false; readonly reason: string };

function fail(reason: string): Failure {
	return { ok: false, reason };
}

/* ------------------------------------------------------------------ */
/* Draft intake                                                        */
/* ------------------------------------------------------------------ */

/**
 * Copies the own data properties of a plain object into a map. Returns null for
 * non-objects, arrays, class instances, symbol keys and accessor properties, so
 * a getter is never invoked on untrusted input.
 */
function readPlainRecord(value: unknown): Map<string, unknown> | null {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		return null;
	}
	const prototype = Object.getPrototypeOf(value);
	if (prototype !== Object.prototype && prototype !== null) {
		return null;
	}
	const fields = new Map<string, unknown>();
	for (const key of Reflect.ownKeys(value)) {
		if (typeof key !== "string") {
			return null;
		}
		const descriptor = Object.getOwnPropertyDescriptor(value, key);
		if (
			descriptor === undefined ||
			descriptor.enumerable !== true ||
			!("value" in descriptor)
		) {
			return null;
		}
		fields.set(key, descriptor.value);
	}
	return fields;
}

/* ------------------------------------------------------------------ */
/* traceparent                                                         */
/* ------------------------------------------------------------------ */

const TRACEPARENT_SHAPE = /^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$/u;
const ZERO_TRACE_ID = "0".repeat(32);
const ZERO_SPAN_ID = "0".repeat(16);

/**
 * Returns `value` when it is a W3C Trace Context version-00 `traceparent` with
 * a non-zero trace id and span id, otherwise null. `tracestate` and `baggage`
 * are never accepted here. The result is correlation data only.
 */
export function sanitizeTraceparent(value: unknown): string | null {
	if (typeof value !== "string") {
		return null;
	}
	const match = TRACEPARENT_SHAPE.exec(value);
	if (match === null) {
		return null;
	}
	return match[1] === ZERO_TRACE_ID || match[2] === ZERO_SPAN_ID ? null : value;
}

/* ------------------------------------------------------------------ */
/* reason                                                              */
/* ------------------------------------------------------------------ */

const PRINTABLE_ASCII = /^[\x20-\x7e]*$/u;

/**
 * Names of values that must never reach a public event. A reason that merely
 * names one is replaced too (fail closed); reason codes avoid these words.
 */
const FORBIDDEN_CARRIER_NAMES: readonly string[] = [
	"approvaltoken",
	"requeststate",
	"baggage",
	"tracestate",
];

const SENSITIVE_PATTERNS: readonly RegExp[] = [
	/\b(?:arguments|contents?|blob|payload)\s*["']?\s*[:=]/iu,
	/\b(?:authorization|cookie|set-cookie)\s*["']?\s*[:=]/iu,
	/\b[a-z][a-z0-9+.-]*:\/\/[^\s/@]*@/iu,
];

const FREE_TEXT_PATTERNS: readonly RegExp[] = [
	/\\/u,
	/(?:^|[\s"'(=])[A-Za-z]:\//u,
	/\bfile:\/\//iu,
	/(?:^|[\s"'(=])\/(?:home|users|root|etc|var|tmp|proc|opt|mnt)\//iu,
	/\b[A-Za-z]*(?:Error|Exception)\s*:/u,
];

const OPAQUE_RUN = /[A-Za-z0-9+/=_-]{32,}/gu;

function hasOpaqueBlob(text: string): boolean {
	for (const match of text.matchAll(OPAQUE_RUN)) {
		if (/\d/u.test(match[0]) && /[A-Za-z]/u.test(match[0])) {
			return true;
		}
	}
	return false;
}

function hasCredential(text: string): boolean {
	return scanValue(text).findings.some(
		(finding) => finding.category === "CREDENTIAL",
	);
}

function isSensitive(text: string): boolean {
	const squashed = text.toLowerCase().replace(/[\s_-]/gu, "");
	return (
		FORBIDDEN_CARRIER_NAMES.some((name) => squashed.includes(name)) ||
		SENSITIVE_PATTERNS.some((pattern) => pattern.test(text)) ||
		hasOpaqueBlob(text) ||
		hasCredential(text)
	);
}

/**
 * Returns `text` when it is a short, single-line, printable-ASCII policy
 * reason that exposes nothing sensitive. Otherwise returns a fixed replacement
 * code. The output never exceeds `MAX_REASON_CHARS`.
 */
export function sanitizeReason(text: string): string {
	if (text.length > MAX_REASON_CHARS || !PRINTABLE_ASCII.test(text)) {
		return REDACTED_FREE_TEXT_REASON;
	}
	if (isSensitive(text)) {
		return REDACTED_SENSITIVE_REASON;
	}
	return FREE_TEXT_PATTERNS.some((pattern) => pattern.test(text))
		? REDACTED_FREE_TEXT_REASON
		: text;
}

/* ------------------------------------------------------------------ */
/* Event redaction                                                     */
/* ------------------------------------------------------------------ */

/**
 * Redacts and validates one event draft. Success carries a fresh,
 * schema-valid `SecurityEvent`; failure carries a fixed reason with a `$` path.
 */
export function redactSecurityEvent(
	draft: unknown,
): ValidationResult<SecurityEvent> {
	const fields = readPlainRecord(draft);
	if (fields === null) {
		return fail("$: must be a plain data object");
	}
	for (const key of fields.keys()) {
		if (!Object.hasOwn(EVENT_KEYS, key)) {
			return fail("$: contains a property outside the SecurityEvent shape");
		}
	}
	if (fields.has("schemaVersion") && fields.get("schemaVersion") !== 1) {
		return fail("$.schemaVersion: unsupported version");
	}
	const reason = fields.get("reason");
	if (typeof reason !== "string") {
		return fail("$.reason: must be a string");
	}
	const claimedReal = fields.get("is_real_interception");
	const synthetic = fields.get("execution_mode") === "SYNTHETIC_REPRODUCTION";
	if (synthetic && claimedReal !== undefined && claimedReal !== false) {
		return fail(
			"$.is_real_interception: synthetic events are never real interception",
		);
	}

	const candidate: Record<string, unknown> = {};
	for (const key of Object.keys(EVENT_KEYS)) {
		if (fields.has(key)) {
			candidate[key] = fields.get(key);
		}
	}
	candidate.schemaVersion = 1;
	candidate.reason = sanitizeReason(reason);
	candidate.traceparent = sanitizeTraceparent(fields.get("traceparent"));
	if (synthetic) {
		candidate.is_real_interception = false;
	}

	const checked = validateSecurityEvent(candidate);
	if (!checked.ok) {
		return checked;
	}
	for (const field of CREDENTIAL_SCANNED_FIELDS) {
		const value = checked.value[field];
		if (typeof value === "string" && hasCredential(value)) {
			return fail(`$.${field}: credential-like content is not allowed`);
		}
	}
	return checked;
}

/**
 * Builds a synthetic event from a validated fixture. The fixture decides
 * `event_id`, `scenario`, `source_reference`, `execution_mode`,
 * `is_real_interception` (always false), `latency_ms`, `verification` and
 * `evidenceTier`. The envelope supplies the remaining fields and may not
 * override those. The fixture's `requestSequence` and `expectedDecisions` are
 * never copied into the event.
 */
export function redactFixtureEvent(
	fixture: unknown,
	envelope: unknown,
): ValidationResult<SecurityEvent> {
	const checked = validateFixture(fixture);
	if (!checked.ok) {
		return checked;
	}
	const extras = readPlainRecord(envelope);
	if (extras === null) {
		return fail("$envelope: must be a plain data object");
	}
	for (const key of FIXTURE_OWNED_KEYS) {
		if (extras.has(key)) {
			return fail(`$envelope.${key}: is decided by the fixture`);
		}
	}
	const { value } = checked;
	return redactSecurityEvent({
		...Object.fromEntries(extras),
		event_id: value.event_id,
		scenario: value.scenario,
		source_reference: value.source_reference,
		execution_mode: "SYNTHETIC_REPRODUCTION",
		is_real_interception: false,
		latency_ms: value.latency_ms,
		verification: value.verification,
		evidenceTier: value.evidenceTier,
	});
}

/* ------------------------------------------------------------------ */
/* Canonicalization                                                    */
/* ------------------------------------------------------------------ */

function canonicalFailure(error: unknown): Failure {
	if (error instanceof CanonicalError) {
		return fail(`$: canonicalization failed (${error.code})`);
	}
	throw error;
}

/**
 * Redacts `draft`, then returns the redacted event with its RFC 8785 (JCS)
 * canonical bytes. Raw draft data is never canonicalized.
 */
export function canonicalizeSecurityEvent(
	draft: unknown,
): ValidationResult<{ event: SecurityEvent; bytes: Uint8Array }> {
	const redacted = redactSecurityEvent(draft);
	if (!redacted.ok) {
		return redacted;
	}
	try {
		return {
			ok: true,
			value: {
				event: redacted.value,
				bytes: canonicalBytes({ ...redacted.value }),
			},
		};
	} catch (error) {
		return canonicalFailure(error);
	}
}

/** SHA-256 (lower-case hex) over the canonical bytes of the redacted event. */
export async function digestSecurityEvent(
	draft: unknown,
): Promise<ValidationResult<string>> {
	const canonical = canonicalizeSecurityEvent(draft);
	if (!canonical.ok) {
		return canonical;
	}
	try {
		return { ok: true, value: await sha256(canonical.value.bytes) };
	} catch (error) {
		return canonicalFailure(error);
	}
}
