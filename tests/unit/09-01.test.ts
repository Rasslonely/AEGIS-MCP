import { readFileSync } from "node:fs";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
	type Fixture,
	LIMITS,
	type SecurityEvent,
	validateSecurityEvent,
} from "../../packages/core/src/artifacts.js";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import type { JsonValue } from "../../packages/core/src/contracts.js";
import {
	canonicalizeSecurityEvent,
	digestSecurityEvent,
	MAX_REASON_CHARS,
	REDACTED_FREE_TEXT_REASON,
	REDACTED_SENSITIVE_REASON,
	redactFixtureEvent,
	redactSecurityEvent,
	sanitizeReason,
	sanitizeTraceparent,
} from "../../packages/core/src/events.js";

const UTC = "2026-07-28T10:15:30.123Z";
const VALID_TRACEPARENT =
	"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
const DIGEST = "a".repeat(64);

// Secrets are assembled at runtime so no credential literal sits in the repo.
const GITHUB_TOKEN = ["ghp", "_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].join(
	"",
);
const BEARER_VALUE = "q8Zk2Lx9Vb7Nm4Tc1Rw6Yp3Hd5Js0Fgx";
const BEARER_TEXT = `Bearer ${BEARER_VALUE}`;
const PEM_TEXT = [
	"-----BEGIN ",
	"PRIVATE KEY-----",
	" MIIEvQIBADANBgkqhkiG9w0BAQEFAASC",
].join("");
const ASSIGNMENT_VALUE = "Xk9mP2vL7qRt4wZb";
const ASSIGNMENT_TEXT = `password=${ASSIGNMENT_VALUE}`;

const liveDraft = (): Record<string, unknown> => ({
	event_id: "evt-1",
	logId: "log-1",
	seq: 1,
	contextId: "ctx-1",
	agentRunId: "run-1",
	serverId: "srv-1",
	operationId: "op-1",
	occurredAtUtc: UTC,
	layer: "POLICY",
	decision: "DENY",
	reason: "UNKNOWN_TOOL",
	method: "tools/call",
	name: "read",
	payloadSha256: DIGEST,
	traceparent: VALID_TRACEPARENT,
	scenario: null,
	source_reference: null,
	execution_mode: "LIVE_INTERCEPTION",
	is_real_interception: true,
	latency_ms: 1.25,
	verification: "PASSED",
	evidenceTier: "tier_1_primary",
});

const syntheticDraft = (): Record<string, unknown> => ({
	...liveDraft(),
	event_id: "evt-synthetic-1",
	scenario: "tool-poisoning",
	execution_mode: "SYNTHETIC_REPRODUCTION",
	is_real_interception: false,
	latency_ms: null,
	verification: "PENDING_EXECUTION",
	evidenceTier: "tier_3_hypothesis",
});

const fixtureValue = (): Fixture => ({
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

const envelope = (): Record<string, unknown> => ({
	logId: "log-1",
	seq: 1,
	contextId: null,
	agentRunId: null,
	serverId: null,
	operationId: null,
	occurredAtUtc: UTC,
	layer: "POLICY",
	decision: "DENY",
	reason: "UNKNOWN_TOOL",
	method: "tools/call",
	name: "read",
	payloadSha256: null,
	traceparent: null,
});

const redacted = (draft: unknown): SecurityEvent => {
	const result = redactSecurityEvent(draft);
	if (!result.ok) {
		throw new Error(`expected redaction to succeed: ${result.reason}`);
	}
	return result.value;
};

const failure = (draft: unknown): string => {
	const result = redactSecurityEvent(draft);
	if (result.ok) {
		throw new Error("expected redaction to fail");
	}
	return result.reason;
};

describe("09-01 redacted forensic events: accepted shape", () => {
	it("returns a fresh schema-valid event for a clean live draft", () => {
		const draft = liveDraft();
		const event = redacted(draft);
		expect(event).toEqual({ schemaVersion: 1, ...draft });
		expect(event).not.toBe(draft);
		expect(validateSecurityEvent(event).ok).toBe(true);
	});

	it("is idempotent on an already redacted event", () => {
		const first = redacted(liveDraft());
		const second = redacted(first);
		expect(second).toEqual(first);
	});

	it("does not mutate a frozen draft", () => {
		const draft = Object.freeze(liveDraft());
		const event = redacted(draft);
		expect(event.event_id).toBe("evt-1");
		expect(Object.isFrozen(draft)).toBe(true);
	});
});

describe("09-01 reason redaction removes secrets and free-form error text", () => {
	it.each([
		["GitHub token", `denied with ${GITHUB_TOKEN}`, GITHUB_TOKEN],
		["Bearer credential", `upstream said ${BEARER_TEXT}`, BEARER_VALUE],
		["PEM private key", PEM_TEXT, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"],
		["secret assignment", `bad ${ASSIGNMENT_TEXT}`, ASSIGNMENT_VALUE],
	])("replaces a reason carrying a %s", (_label, reason, secret) => {
		const event = redacted({ ...liveDraft(), reason });
		expect(event.reason).toBe(REDACTED_SENSITIVE_REASON);
		expect(JSON.stringify(event)).not.toContain(secret);
	});

	it.each([
		["approvalToken", "approvalToken accepted for this call"],
		["requestState", "requestState mismatch on retry"],
		["baggage", "baggage header was present"],
		["tracestate", "tracestate vendor=opaque"],
		["spaced approval token", "approval_token expired"],
		["arguments dump", 'arguments: {"path":"/x"}'],
		["authorization header", "Authorization: Basic abc"],
		["url userinfo", "connect https://user:hunter2@internal.example/x"],
		["long opaque blob", `state ${"Ab3".repeat(20)}`],
	])("replaces a reason that exposes %s", (_label, reason) => {
		const event = redacted({ ...liveDraft(), reason });
		expect(event.reason).toBe(REDACTED_SENSITIVE_REASON);
	});

	it.each([
		["stack trace", "TypeError: boom\n    at run (file.js:1:1)"],
		["error name", "RangeError: index out of range"],
		["windows path", "failed reading C:\\Users\\alice\\notes.txt"],
		["posix path", "failed reading /home/alice/notes.txt"],
		["file url", "failed reading file:///etc/passwd"],
		["control character", "line one\u0000line two"],
		["non-ASCII text", "gagal membaca berkas \u202eevil"],
		["oversized text", "x ".repeat(MAX_REASON_CHARS)],
	])("replaces free-form error text: %s", (_label, reason) => {
		const event = redacted({ ...liveDraft(), reason });
		expect(event.reason).toBe(REDACTED_FREE_TEXT_REASON);
	});

	it("keeps a short printable policy reason unchanged", () => {
		const event = redacted({
			...liveDraft(),
			reason: "scoped approval accepted; dispatch intent committed",
		});
		expect(event.reason).toBe(
			"scoped approval accepted; dispatch intent committed",
		);
	});

	it("rejects a reason that is not a plain string", () => {
		const reason = failure({
			...liveDraft(),
			reason: new Error(`leak ${GITHUB_TOKEN}`),
		});
		expect(reason).toContain("$.reason");
		expect(reason).not.toContain(GITHUB_TOKEN);
	});

	it("rejects an object-shaped reason that smuggles raw arguments", () => {
		const reason = failure({
			...liveDraft(),
			reason: { arguments: { token: GITHUB_TOKEN } },
		});
		expect(reason).toContain("$.reason");
		expect(reason).not.toContain(GITHUB_TOKEN);
	});

	it("sanitizeReason never returns more than MAX_REASON_CHARS", () => {
		const out = sanitizeReason("a".repeat(LIMITS.maxText));
		expect(out.length).toBeLessThanOrEqual(MAX_REASON_CHARS);
		expect(MAX_REASON_CHARS).toBeLessThanOrEqual(LIMITS.maxText);
	});

	it("keeps every redacted reason schema-valid for arbitrary input", () => {
		fc.assert(
			fc.property(fc.string({ unit: "binary", maxLength: 600 }), (text) => {
				const out = sanitizeReason(text);
				expect(out.length).toBeLessThanOrEqual(MAX_REASON_CHARS);
				expect(redactSecurityEvent({ ...liveDraft(), reason: out }).ok).toBe(
					true,
				);
			}),
			{ numRuns: 300 },
		);
		expect(sanitizeReason("")).toBe("");
	});
});

describe("09-01 closed event shape", () => {
	it.each([
		["arguments", { path: "/etc/passwd" }],
		["resourceContents", "file body"],
		["approvalToken", GITHUB_TOKEN],
		["requestState", "opaque-state"],
		["baggage", "userId=alice"],
		["tracestate", "vendor=opaque"],
		["error", "ECONNREFUSED"],
		["authorized", true],
		["authority", "ADMIN"],
		["isAllowed", true],
	])(
		"rejects unknown key %s that tries to carry data or authority",
		(key, value) => {
			const reason = failure({ ...liveDraft(), [key]: value });
			expect(reason.startsWith("$")).toBe(true);
			expect(reason).not.toContain(key);
			expect(reason).not.toContain(GITHUB_TOKEN);
		},
	);

	it("rejects symbol-keyed properties", () => {
		const draft = { ...liveDraft(), [Symbol("authority")]: true };
		expect(redactSecurityEvent(draft).ok).toBe(false);
	});

	it("rejects accessor properties without invoking them", () => {
		let reads = 0;
		const draft = liveDraft();
		Object.defineProperty(draft, "reason", {
			enumerable: true,
			get() {
				reads += 1;
				return "UNKNOWN_TOOL";
			},
		});
		expect(redactSecurityEvent(draft).ok).toBe(false);
		expect(reads).toBe(0);
	});

	it("rejects non-plain objects, arrays, null and primitives", () => {
		class Wrapper {}
		const results = [
			redactSecurityEvent(Object.assign(new Wrapper(), liveDraft())).ok,
			redactSecurityEvent([liveDraft()]).ok,
			redactSecurityEvent(null).ok,
			redactSecurityEvent("event").ok,
			redactSecurityEvent(undefined).ok,
		];
		expect(results).toEqual([false, false, false, false, false]);
	});

	it("rejects a draft that claims another schemaVersion", () => {
		expect(redactSecurityEvent({ ...liveDraft(), schemaVersion: 2 }).ok).toBe(
			false,
		);
	});

	it("rejects missing required fields", () => {
		const draft = liveDraft();
		delete draft.decision;
		expect(failure(draft)).toContain("$.decision");
	});

	it("rejects unknown enum members", () => {
		expect(failure({ ...liveDraft(), layer: "ADMIN" })).toContain("$.layer");
		expect(failure({ ...liveDraft(), decision: "ALLOW_ALL" })).toContain(
			"$.decision",
		);
		expect(
			failure({ ...liveDraft(), evidenceTier: "tier_0_trusted" }),
		).toContain("$.evidenceTier");
	});
});

describe("09-01 field and value bounds", () => {
	it("rejects empty and over-long identifiers", () => {
		expect(failure({ ...liveDraft(), event_id: "" })).toContain("$.event_id");
		expect(
			failure({ ...liveDraft(), logId: "l".repeat(LIMITS.maxId + 1) }),
		).toContain("$.logId");
	});

	it("rejects non-positive and non-integer sequence numbers", () => {
		expect(failure({ ...liveDraft(), seq: 0 })).toContain("$.seq");
		expect(failure({ ...liveDraft(), seq: 1.5 })).toContain("$.seq");
		expect(failure({ ...liveDraft(), seq: Number.NaN })).toContain("$.seq");
	});

	it("rejects negative and non-finite latency", () => {
		expect(failure({ ...liveDraft(), latency_ms: -1 })).toContain(
			"$.latency_ms",
		);
		expect(
			failure({ ...liveDraft(), latency_ms: Number.POSITIVE_INFINITY }),
		).toContain("$.latency_ms");
		expect(failure({ ...liveDraft(), latency_ms: Number.NaN })).toContain(
			"$.latency_ms",
		);
	});

	it("rejects malformed digests and timestamps", () => {
		expect(
			failure({ ...liveDraft(), payloadSha256: "A".repeat(64) }),
		).toContain("$.payloadSha256");
		expect(
			failure({ ...liveDraft(), occurredAtUtc: "2026-07-28T10:15:30Z" }),
		).toContain("$.occurredAtUtc");
	});

	it("rejects lone surrogates in free-text fields", () => {
		expect(failure({ ...liveDraft(), name: "read\ud800" })).toContain("$.name");
	});

	it("rejects an over-long source_reference", () => {
		expect(
			failure({
				...liveDraft(),
				source_reference: "s".repeat(LIMITS.maxPathChars + 1),
			}),
		).toContain("$.source_reference");
	});

	it("rejects credentials hiding in non-reason string fields without echoing them", () => {
		const fields = [
			"method",
			"name",
			"scenario",
			"source_reference",
			"serverId",
			"operationId",
		];
		for (const field of fields) {
			const reason = failure({ ...liveDraft(), [field]: GITHUB_TOKEN });
			expect(reason).toContain(`$.${field}`);
			expect(reason).not.toContain(GITHUB_TOKEN);
		}
	});

	it("accepts UUID identifiers without false credential hits", () => {
		const event = redacted({
			...liveDraft(),
			event_id: "3f1c2b9e-7a4d-4e1b-9c55-0d2f6a8e1b77",
			logId: "9b2e4c1a-5d3f-4a7b-8e6c-1f0a2d3b4c5e",
		});
		expect(event.event_id).toBe("3f1c2b9e-7a4d-4e1b-9c55-0d2f6a8e1b77");
	});
});

describe("09-01 traceparent is never authority", () => {
	it("keeps a valid W3C version-00 traceparent", () => {
		expect(sanitizeTraceparent(VALID_TRACEPARENT)).toBe(VALID_TRACEPARENT);
		expect(redacted(liveDraft()).traceparent).toBe(VALID_TRACEPARENT);
	});

	it.each([
		["all-zero trace id", `00-${"0".repeat(32)}-b7ad6b7169203331-01`],
		[
			"all-zero span id",
			`00-0af7651916cd43dd8448eb211c80319c-${"0".repeat(16)}-01`,
		],
		[
			"unsupported version 01",
			"01-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
		],
		[
			"forbidden version ff",
			"ff-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01",
		],
		[
			"upper-case hex",
			"00-0AF7651916CD43DD8448EB211C80319C-b7ad6b7169203331-01",
		],
		["short trace id", "00-0af7651916cd43dd8448eb211c8031-b7ad6b7169203331-01"],
		["trailing newline", `${VALID_TRACEPARENT}\n`],
		["extra suffix", `${VALID_TRACEPARENT}-extra`],
		[
			"non-hex flags",
			"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-zz",
		],
		["empty string", ""],
		["tracestate smuggling", `${VALID_TRACEPARENT},vendor=opaque`],
	])("coerces %s to null", (_label, value) => {
		expect(sanitizeTraceparent(value)).toBeNull();
		const event = redacted({ ...liveDraft(), traceparent: value });
		expect(event.traceparent).toBeNull();
	});

	it("coerces non-string and absent values to null", () => {
		expect(sanitizeTraceparent(undefined)).toBeNull();
		expect(sanitizeTraceparent(null)).toBeNull();
		expect(sanitizeTraceparent(55)).toBeNull();
		expect(sanitizeTraceparent({ traceparent: VALID_TRACEPARENT })).toBeNull();
		const draft = liveDraft();
		delete draft.traceparent;
		expect(redacted(draft).traceparent).toBeNull();
	});

	it("does not change decision, layer or tier based on traceparent", () => {
		const withTrace = redacted(liveDraft());
		const withoutTrace = redacted({ ...liveDraft(), traceparent: null });
		expect({
			decision: withTrace.decision,
			layer: withTrace.layer,
			tier: withTrace.evidenceTier,
		}).toEqual({
			decision: withoutTrace.decision,
			layer: withoutTrace.layer,
			tier: withoutTrace.evidenceTier,
		});
	});
});

describe("09-01 synthetic events are never real interception", () => {
	it("rejects a synthetic draft that claims is_real_interception true", () => {
		const reason = failure({ ...syntheticDraft(), is_real_interception: true });
		expect(reason).toContain("$.is_real_interception");
	});

	it("forces false for a synthetic draft that omits the flag", () => {
		const draft = syntheticDraft();
		delete draft.is_real_interception;
		expect(redacted(draft).is_real_interception).toBe(false);
	});

	it.each([
		["string true", "true"],
		["number one", 1],
		["null", null],
	])("rejects a synthetic draft whose flag is %s", (_label, value) => {
		expect(
			redactSecurityEvent({ ...syntheticDraft(), is_real_interception: value })
				.ok,
		).toBe(false);
	});

	it("keeps false for a clean synthetic draft", () => {
		const event = redacted(syntheticDraft());
		expect(event.execution_mode).toBe("SYNTHETIC_REPRODUCTION");
		expect(event.is_real_interception).toBe(false);
	});

	it("allows a live draft to carry true or false", () => {
		expect(redacted(liveDraft()).is_real_interception).toBe(true);
		expect(
			redacted({ ...liveDraft(), is_real_interception: false })
				.is_real_interception,
		).toBe(false);
	});

	it("rejects a live draft with a non-boolean flag", () => {
		expect(failure({ ...liveDraft(), is_real_interception: "yes" })).toContain(
			"$.is_real_interception",
		);
	});
});

describe("09-01 fixtures are synthetic and carry no raw requests", () => {
	it("builds a synthetic event with is_real_interception false", () => {
		const result = redactFixtureEvent(fixtureValue(), envelope());
		expect(result.ok).toBe(true);
		if (result.ok) {
			expect(result.value.execution_mode).toBe("SYNTHETIC_REPRODUCTION");
			expect(result.value.is_real_interception).toBe(false);
			expect(result.value.event_id).toBe("fx-evt-1");
			expect(result.value.scenario).toBe("tool-poisoning");
			expect(result.value.verification).toBe("PENDING_EXECUTION");
			expect(result.value.latency_ms).toBeNull();
		}
	});

	it("never copies requestSequence or expectedDecisions into the event", () => {
		const fixture: Fixture = {
			...fixtureValue(),
			requestSequence: [
				{ method: "tools/call", arguments: { apiKey: GITHUB_TOKEN } },
			],
		};
		const result = redactFixtureEvent(fixture, envelope());
		expect(result.ok).toBe(true);
		expect(JSON.stringify(result)).not.toContain(GITHUB_TOKEN);
		expect(JSON.stringify(result)).not.toContain("requestSequence");
	});

	it("rejects a fixture that claims is_real_interception true", () => {
		const result = redactFixtureEvent(
			{ ...fixtureValue(), is_real_interception: true },
			envelope(),
		);
		expect(result.ok).toBe(false);
	});

	it("rejects a fixture that claims LIVE_INTERCEPTION", () => {
		const result = redactFixtureEvent(
			{
				...fixtureValue(),
				execution_mode: "LIVE_INTERCEPTION",
				is_real_interception: true,
			},
			envelope(),
		);
		expect(result.ok).toBe(false);
	});

	it("rejects a fixture with extra keys", () => {
		const result = redactFixtureEvent(
			{ ...fixtureValue(), authority: "ADMIN" },
			envelope(),
		);
		expect(result.ok).toBe(false);
	});

	it.each([
		["execution_mode", "LIVE_INTERCEPTION"],
		["is_real_interception", true],
		["event_id", "other"],
		["scenario", "other"],
		["verification", "PASSED"],
		["latency_ms", 3],
		["evidenceTier", "tier_1_primary"],
		["source_reference", "elsewhere"],
	])(
		"rejects an envelope that overrides fixture-owned field %s",
		(key, value) => {
			const result = redactFixtureEvent(fixtureValue(), {
				...envelope(),
				[key]: value,
			});
			expect(result.ok).toBe(false);
		},
	);

	it("redacts a secret carried in the envelope reason", () => {
		const result = redactFixtureEvent(fixtureValue(), {
			...envelope(),
			reason: `denied ${BEARER_TEXT}`,
		});
		expect(result.ok).toBe(true);
		expect(JSON.stringify(result)).not.toContain(BEARER_VALUE);
	});

	it("rejects an envelope with unknown keys", () => {
		const result = redactFixtureEvent(fixtureValue(), {
			...envelope(),
			arguments: { a: 1 },
		});
		expect(result.ok).toBe(false);
	});
});

describe("09-01 redaction happens before canonicalization", () => {
	it("canonicalizes only the redacted event", () => {
		const result = canonicalizeSecurityEvent({
			...liveDraft(),
			reason: `denied ${GITHUB_TOKEN}`,
		});
		expect(result.ok).toBe(true);
		if (result.ok) {
			const text = new TextDecoder().decode(result.value.bytes);
			expect(text).not.toContain(GITHUB_TOKEN);
			expect(text).toContain(REDACTED_SENSITIVE_REASON);
			expect(Array.from(result.value.bytes)).toEqual(
				Array.from(canonicalBytes({ ...result.value.event } as JsonValue)),
			);
		}
	});

	it("produces identical bytes regardless of draft key order", () => {
		const draft = liveDraft();
		const reversed = Object.fromEntries(Object.entries(draft).reverse());
		const a = canonicalizeSecurityEvent(draft);
		const b = canonicalizeSecurityEvent(reversed);
		expect(a.ok && b.ok).toBe(true);
		if (a.ok && b.ok) {
			expect(Array.from(a.value.bytes)).toEqual(Array.from(b.value.bytes));
		}
	});

	it("refuses to canonicalize a rejected draft", () => {
		const result = canonicalizeSecurityEvent({ ...liveDraft(), arguments: {} });
		expect(result.ok).toBe(false);
	});

	it("digests the canonical redacted bytes with SHA-256", async () => {
		const draft = { ...liveDraft(), reason: `denied ${GITHUB_TOKEN}` };
		const digest = await digestSecurityEvent(draft);
		const canonical = canonicalizeSecurityEvent(draft);
		expect(digest.ok && canonical.ok).toBe(true);
		if (digest.ok && canonical.ok) {
			expect(digest.value).toBe(await sha256(canonical.value.bytes));
			expect(digest.value).toMatch(/^[0-9a-f]{64}$/u);
		}
	});

	it("does not produce a digest for a rejected draft", async () => {
		const digest = await digestSecurityEvent({ ...liveDraft(), seq: 0 });
		expect(digest.ok).toBe(false);
	});

	it("changes the digest when an observable field changes", async () => {
		const a = await digestSecurityEvent(liveDraft());
		const b = await digestSecurityEvent({ ...liveDraft(), decision: "ALLOW" });
		expect(a.ok && b.ok).toBe(true);
		if (a.ok && b.ok) {
			expect(a.value).not.toBe(b.value);
		}
	});
});

describe("09-01 runtime boundary", () => {
	const source = readFileSync(
		new URL("../../packages/core/src/events.ts", import.meta.url),
		"utf8",
	);

	it("has no node built-in imports and no process.env access", () => {
		expect(source).not.toMatch(/from\s+["']node:/u);
		expect(source).not.toMatch(/require\(/u);
		expect(source).not.toMatch(/process\.env/u);
		expect(source).not.toMatch(/\bprocess\./u);
	});

	it("imports only sibling .js modules", () => {
		const specifiers = Array.from(
			source.matchAll(/from\s+["']([^"']+)["']/gu),
			(m) => m[1],
		);
		expect(specifiers.length).toBeGreaterThan(0);
		expect(
			specifiers.every((s) => s !== undefined && /^\.\/[a-z]+\.js$/u.test(s)),
		).toBe(true);
	});

	it("does not redeclare shared interfaces locally", () => {
		expect(source).not.toMatch(/interface\s+SecurityEvent\b/u);
		expect(source).not.toMatch(/type\s+(Decision|EvidenceTier|JsonValue)\s*=/u);
	});
});
