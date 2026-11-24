import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";
import type { PolicyProfile } from "../../packages/core/src/artifacts.js";
import { canonicalBytes } from "../../packages/core/src/canonical.js";
import {
	classify,
	OBSERVED_SOURCE_KINDS,
} from "../../packages/core/src/classify.js";
import type {
	AgentExecutionContext,
	Invocation,
	JsonValue,
} from "../../packages/core/src/contracts.js";
import {
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	importPublicKeySpki,
	signDomainPayload,
	verifyEd25519,
} from "../../packages/core/src/crypto.js";
import {
	effectiveCapabilities,
	evaluate,
	isVerifiedPolicy,
	type PolicyTrustedKey,
	type PolicyVerification,
	type VerifiedPolicy,
	verifyPolicyProfile,
} from "../../packages/core/src/policy.js";

/* ------------------------------------------------------------------ */
/* Real keys and a real signed profile: no module mocking               */
/* ------------------------------------------------------------------ */

interface TestKey {
	keyId: string;
	spki: Uint8Array;
	privateKey: CryptoKey;
	record: (role: string, status?: string) => PolicyTrustedKey;
}

async function makeKey(): Promise<TestKey> {
	const pair = await generateEd25519KeyPair();
	const spki = await exportPublicKeySpki(pair.publicKey);
	const keyId = await computeKeyId(spki);
	return {
		keyId,
		spki,
		privateKey: pair.privateKey,
		record: (role, status = "TRUSTED") => ({
			keyId,
			role,
			spkiBase64url: base64urlEncode(spki),
			status,
		}),
	};
}

type Unsigned = Omit<PolicyProfile, "signature">;

const POLICY_VERSION = "2026.03.1";
const READ_URI = "file:///workspace/docs/readme.md";
const CONFIG_URI = "file:///workspace/.mcp.json";

function unsignedProfile(keyId: string): Unsigned {
	return {
		schemaVersion: 1,
		profileId: "profile-demo",
		policyVersion: POLICY_VERSION,
		trustMode: "STRICT",
		profileCapabilities: [
			"fs.read",
			"net.send",
			"mail.send",
			"config.write",
			"host.exec",
		],
		servers: [
			{
				serverId: "alpha",
				capabilities: ["fs.read", "net.send", "host.exec", "db.admin"],
				tools: [
					{
						method: "tools/call",
						name: "read_notes",
						risks: ["PRIVATE_DATA_ACCESS"],
						requiredCapabilities: ["fs.read"],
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
						name: "echo",
						risks: [],
						requiredCapabilities: [],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "write_file",
						risks: [],
						requiredCapabilities: ["fs.read"],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "run_shell",
						risks: [],
						requiredCapabilities: ["host.exec"],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "nuke",
						risks: [],
						requiredCapabilities: [],
						hardDeny: true,
					},
					{
						method: "tools/call",
						name: "needs_mail",
						risks: [],
						requiredCapabilities: ["mail.send"],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "needs_db",
						risks: [],
						requiredCapabilities: ["db.admin"],
						hardDeny: false,
					},
					{
						method: "resources/read",
						name: READ_URI,
						risks: [],
						requiredCapabilities: ["fs.read"],
						hardDeny: false,
					},
					{
						method: "resources/read",
						name: CONFIG_URI,
						risks: [],
						requiredCapabilities: ["fs.read"],
						hardDeny: false,
					},
					{
						method: "prompts/get",
						name: "summarize",
						risks: ["PRIVATE_DATA_ACCESS", "EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: [],
						hardDeny: false,
					},
				],
				handlePointers: ["/items/0/id"],
			},
			{
				serverId: "beta",
				capabilities: ["mail.send"],
				tools: [
					{
						method: "tools/call",
						name: "mail",
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["mail.send"],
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

async function sign(unsigned: Unsigned, key: TestKey): Promise<PolicyProfile> {
	const payload: JsonValue = unsigned;
	const signature = await signDomainPayload(
		DOMAINS.POLICY,
		payload,
		key.privateKey,
		key.keyId,
	);
	return { ...unsigned, signature };
}

function serverAt(
	p: PolicyProfile,
	index: number,
): PolicyProfile["servers"][number] {
	const server = p.servers[index];
	if (server === undefined) {
		throw new Error(`fixture has no server ${index}`);
	}
	return server;
}

function toolAt(
	p: PolicyProfile,
	index: number,
): PolicyProfile["servers"][number]["tools"][number] {
	const tool = serverAt(p, 0).tools[index];
	if (tool === undefined) {
		throw new Error(`fixture has no tool ${index}`);
	}
	return tool;
}
const clone = <T>(value: T): T => structuredClone(value);

function reorder(value: JsonValue): JsonValue {
	if (Array.isArray(value)) {
		return value.map(reorder);
	}
	if (typeof value === "object" && value !== null) {
		const out: { [key: string]: JsonValue } = {};
		for (const key of Object.keys(value).reverse()) {
			out[key] = reorder(value[key] ?? null);
		}
		return out;
	}
	return value;
}

function expectDenied(
	outcome: PolicyVerification,
	codes: readonly string[],
): void {
	expect(outcome.ok).toBe(false);
	if (outcome.ok) {
		return;
	}
	expect(outcome.decision).toBe("DENY");
	expect(codes).toContain(outcome.code);
	expect(outcome.reason.startsWith(`${outcome.code}: `)).toBe(true);
	expect(outcome.reason.length).toBeLessThanOrEqual(96);
}

function accepted(outcome: PolicyVerification): VerifiedPolicy {
	expect(outcome.ok).toBe(true);
	if (!outcome.ok) {
		throw new Error(outcome.reason);
	}
	return outcome.policy;
}

let operator: TestKey;
let otherOperator: TestKey;
let receiptKey: TestKey;
let attacker: TestKey;
let signed: PolicyProfile;
let registry: PolicyTrustedKey[];
let policy: VerifiedPolicy;

beforeAll(async () => {
	operator = await makeKey();
	otherOperator = await makeKey();
	receiptKey = await makeKey();
	attacker = await makeKey();
	signed = await sign(unsignedProfile(operator.keyId), operator);
	registry = [operator.record("operator"), otherOperator.record("operator")];
	policy = accepted(await verifyPolicyProfile(signed, registry));
});

/* ------------------------------------------------------------------ */
/* verifyPolicyProfile                                                  */
/* ------------------------------------------------------------------ */

describe("verifyPolicyProfile: signed operator policy", () => {
	it("accepts an operator-signed profile and returns an immutable verified policy", () => {
		expect(isVerifiedPolicy(policy)).toBe(true);
		expect(policy.profile).toEqual(signed);
		expect(Object.isFrozen(policy)).toBe(true);
		expect(Object.isFrozen(policy.profile)).toBe(true);
		expect(Object.isFrozen(policy.profile.servers)).toBe(true);
		expect(Object.isFrozen(policy.profile.servers[0]?.tools[0])).toBe(true);
		expect(Object.isFrozen(policy.profile.signature)).toBe(true);
	});

	it("verified policy is a copy: mutating the input afterwards changes nothing", async () => {
		const input = clone(signed);
		const verified = accepted(await verifyPolicyProfile(input, registry));
		input.profileId = "attacker";
		input.servers[0]?.tools.push({
			method: "tools/call",
			name: "injected",
			risks: [],
			requiredCapabilities: [],
			hardDeny: false,
		});
		expect(verified.profile.profileId).toBe("profile-demo");
		expect(classify("alpha", "tools/call", "injected", verified).kind).toBe(
			"DENY",
		);
	});

	it("signature covers exactly UTF8('AEGIS-POLICY-v1\\n') || JCS(profile without signature)", async () => {
		const { signature, ...unsigned } = signed;
		const prefix = new TextEncoder().encode("AEGIS-POLICY-v1\n");
		const body = canonicalBytes(unsigned);
		const message = new Uint8Array(prefix.length + body.length);
		message.set(prefix, 0);
		message.set(body, prefix.length);
		const raw = Uint8Array.from(
			Buffer.from(signature.valueBase64url, "base64url"),
		);
		const key = await importPublicKeySpki(operator.spki);
		expect(await verifyEd25519(key, message, raw)).toBe(true);
		expect(DOMAINS.POLICY).toBe("AEGIS-POLICY-v1");
	});

	it("rejects a signature made under a different domain", async () => {
		const { signature: _drop, ...unsigned } = signed;
		const payload: JsonValue = unsigned;
		const signature = await signDomainPayload(
			DOMAINS.LOCK,
			payload,
			operator.privateKey,
			operator.keyId,
		);
		expectDenied(
			await verifyPolicyProfile({ ...unsigned, signature }, registry),
			["BAD_SIGNATURE"],
		);
	});

	const FIELD_EDITS: [string, (p: PolicyProfile) => void][] = [
		[
			"profileId",
			(p) => {
				p.profileId = "profile-other";
			},
		],
		[
			"policyVersion",
			(p) => {
				p.policyVersion = "2026.03.2";
			},
		],
		[
			"trustMode",
			(p) => {
				p.trustMode = "TOFU";
			},
		],
		[
			"one profile capability",
			(p) => {
				p.profileCapabilities[0] = "fs.write";
			},
		],
		[
			"an added profile capability",
			(p) => {
				p.profileCapabilities.push("x");
			},
		],
		[
			"server capability",
			(p) => {
				serverAt(p, 0).capabilities.push("fs.write");
			},
		],
		[
			"server id",
			(p) => {
				serverAt(p, 1).serverId = "gamma";
			},
		],
		[
			"handle pointer",
			(p) => {
				serverAt(p, 0).handlePointers.push("/x");
			},
		],
		[
			"tool risk",
			(p) => {
				toolAt(p, 0).risks.pop();
			},
		],
		[
			"tool required capability",
			(p) => {
				toolAt(p, 2).requiredCapabilities.push("fs.read");
			},
		],
		[
			"tool hardDeny",
			(p) => {
				toolAt(p, 5).hardDeny = false;
			},
		],
		[
			"tool name",
			(p) => {
				toolAt(p, 0).name = "read_all";
			},
		],
		[
			"allowed origin",
			(p) => {
				p.allowedOrigins[0] = "http://127.0.0.1:7778";
			},
		],
		[
			"removed tool",
			(p) => {
				serverAt(p, 0).tools.pop();
			},
		],
	];
	it.each(FIELD_EDITS)(
		"a post-signing edit of %s is denied",
		async (_n, edit) => {
			const edited = clone(signed);
			edit(edited);
			expectDenied(await verifyPolicyProfile(edited, registry), [
				"BAD_SIGNATURE",
			]);
		},
	);

	it("keyId is covered: swapping profile and signature keyId to another trusted operator still fails", async () => {
		const edited = clone(signed);
		edited.keyId = otherOperator.keyId;
		edited.signature.keyId = otherOperator.keyId;
		expectDenied(await verifyPolicyProfile(edited, registry), [
			"BAD_SIGNATURE",
		]);
	});

	it("JSON formatting-only changes verify, semantic edits do not", async () => {
		const text = JSON.stringify(
			reorder(signed as unknown as JsonValue),
			null,
			4,
		);
		const reformatted: unknown = JSON.parse(`\n  ${text}\n\n`);
		accepted(await verifyPolicyProfile(reformatted, registry));
		const semantic = JSON.parse(text.replace('"fs.read"', '"fs.reax"'));
		expectDenied(await verifyPolicyProfile(semantic, registry), [
			"BAD_SIGNATURE",
		]);
	});
});

describe("verifyPolicyProfile: denials with explicit bounded reasons", () => {
	it.each([
		[
			"no signature field",
			(p: Record<string, unknown>) => {
				delete p.signature;
			},
		],
		[
			"null signature",
			(p: Record<string, unknown>) => {
				p.signature = null;
			},
		],
		[
			"string signature",
			(p: Record<string, unknown>) => {
				p.signature = "AAAA";
			},
		],
	])("unsigned profile (%s) is DENY", async (_n, strip) => {
		const unsigned: Record<string, unknown> = clone({ ...signed });
		strip(unsigned);
		expectDenied(await verifyPolicyProfile(unsigned, registry), ["UNSIGNED"]);
	});

	it.each([null, undefined, 7, "x", []])(
		"non-object input %j is DENY",
		async (value) => {
			expectDenied(await verifyPolicyProfile(value, registry), ["UNSIGNED"]);
		},
	);

	it("flipped signature bytes are denied", async () => {
		const edited = clone(signed);
		const first = edited.signature.valueBase64url[0];
		edited.signature.valueBase64url =
			(first === "A" ? "B" : "A") + edited.signature.valueBase64url.slice(1);
		expectDenied(await verifyPolicyProfile(edited, registry), [
			"BAD_SIGNATURE",
			"MALFORMED_SIGNATURE",
		]);
	});

	it.each([
		["not base64url", "!!!"],
		["too short", "AAAA"],
		["padded", `${signed?.signature?.valueBase64url ?? "AAAA"}==`],
	])("malformed signature value (%s) is denied", async (_n, value) => {
		const edited = clone(signed);
		edited.signature.valueBase64url = value;
		expectDenied(await verifyPolicyProfile(edited, registry), [
			"SCHEMA_INVALID",
			"MALFORMED_SIGNATURE",
			"BAD_SIGNATURE",
		]);
	});

	it("a replaced signature algorithm is denied", async () => {
		const edited: Record<string, unknown> = clone({ ...signed });
		edited.signature = { ...signed.signature, algorithm: "RS256" };
		expectDenied(await verifyPolicyProfile(edited, registry), [
			"SCHEMA_INVALID",
		]);
	});

	it("a signature copied from another profile is denied", async () => {
		const other = await sign(
			{ ...unsignedProfile(operator.keyId), profileId: "profile-b" },
			operator,
		);
		const edited = { ...clone(signed), signature: other.signature };
		expectDenied(await verifyPolicyProfile(edited, registry), [
			"BAD_SIGNATURE",
		]);
	});

	it("revoked operator key is DENY", async () => {
		const revoked = [operator.record("operator", "REVOKED")];
		expectDenied(await verifyPolicyProfile(signed, revoked), ["KEY_REVOKED"]);
	});

	it.each(["receipt", "publisher", "approval", "Operator", "OPERATOR", ""])(
		"valid signature from a key registered as role %j is DENY",
		async (role) => {
			expectDenied(await verifyPolicyProfile(signed, [operator.record(role)]), [
				"WRONG_ROLE",
			]);
		},
	);

	it("a receipt-role key cannot authorize a policy it signed", async () => {
		const forged = await sign(unsignedProfile(receiptKey.keyId), receiptKey);
		const keys = [operator.record("operator"), receiptKey.record("receipt")];
		expectDenied(await verifyPolicyProfile(forged, keys), ["WRONG_ROLE"]);
	});

	it("an unpinned signer is DENY: attacker-signed profile with the real registry", async () => {
		const forged = await sign(unsignedProfile(attacker.keyId), attacker);
		expectDenied(await verifyPolicyProfile(forged, registry), ["UNKNOWN_KEY"]);
		expectDenied(await verifyPolicyProfile(signed, []), ["UNKNOWN_KEY"]);
	});

	it("a registry smuggled inside the profile is never consulted", async () => {
		const forged = await sign(unsignedProfile(attacker.keyId), attacker);
		const withKeys = {
			...forged,
			trustedKeys: [attacker.record("operator")],
		};
		expectDenied(await verifyPolicyProfile(withKeys, registry), [
			"SCHEMA_INVALID",
		]);
		const extra = { ...clone(signed), extra: true };
		expectDenied(await verifyPolicyProfile(extra, registry), [
			"SCHEMA_INVALID",
		]);
	});

	it("signature.keyId differing from profile.keyId is DENY", async () => {
		const edited = clone(signed);
		edited.signature.keyId = otherOperator.keyId;
		expectDenied(await verifyPolicyProfile(edited, registry), [
			"KEY_ID_MISMATCH",
		]);
	});

	it("keyId differing only by capitalization is DENY, not folded", async () => {
		const upperSig = clone(signed);
		upperSig.signature.keyId = operator.keyId.toUpperCase();
		expectDenied(await verifyPolicyProfile(upperSig, registry), [
			"KEY_ID_MISMATCH",
		]);

		const bothUpper = clone(signed);
		bothUpper.keyId = operator.keyId.toUpperCase();
		bothUpper.signature.keyId = operator.keyId.toUpperCase();
		expectDenied(await verifyPolicyProfile(bothUpper, registry), [
			"UNKNOWN_KEY",
			"SCHEMA_INVALID",
		]);

		const upperRegistry = [
			{ ...operator.record("operator"), keyId: operator.keyId.toUpperCase() },
		];
		expectDenied(await verifyPolicyProfile(signed, upperRegistry), [
			"UNKNOWN_KEY",
		]);
	});

	it("registry fingerprint must be sha256 of the pinned SPKI", async () => {
		const liar = {
			...operator.record("operator"),
			spkiBase64url: base64urlEncode(attacker.spki),
		};
		expectDenied(await verifyPolicyProfile(signed, [liar]), [
			"FINGERPRINT_MISMATCH",
		]);
		const junk = { ...operator.record("operator"), spkiBase64url: "AAAA" };
		expectDenied(await verifyPolicyProfile(signed, [junk]), ["INVALID_KEY"]);
	});

	it("ambiguous or malformed registries are DENY", async () => {
		expectDenied(
			await verifyPolicyProfile(signed, [
				operator.record("operator"),
				operator.record("operator"),
			]),
			["REGISTRY_INVALID"],
		);
		expectDenied(
			await verifyPolicyProfile(signed, [
				operator.record("operator", "PENDING"),
			]),
			["REGISTRY_INVALID"],
		);
		expectDenied(
			await verifyPolicyProfile(signed, [
				operator.record("operator"),
				operator.record("receipt", "REVOKED"),
			]),
			["REGISTRY_INVALID"],
		);
		const notArray: unknown = { [operator.keyId]: operator.record("operator") };
		expectDenied(
			await verifyPolicyProfile(signed, notArray as PolicyTrustedKey[]),
			["REGISTRY_INVALID"],
		);
	});

	it("duplicate server or tool mappings are DENY even when validly signed", async () => {
		const duplicateServer = unsignedProfile(operator.keyId);
		const first = duplicateServer.servers[0];
		if (first !== undefined) {
			duplicateServer.servers.push(clone(first));
		}
		expectDenied(
			await verifyPolicyProfile(
				await sign(duplicateServer, operator),
				registry,
			),
			["DUPLICATE_MAPPING"],
		);
		const duplicateTool = unsignedProfile(operator.keyId);
		const tool = duplicateTool.servers[0]?.tools[0];
		if (tool !== undefined) {
			duplicateTool.servers[0]?.tools.push({ ...clone(tool), hardDeny: true });
		}
		expectDenied(
			await verifyPolicyProfile(await sign(duplicateTool, operator), registry),
			["DUPLICATE_MAPPING"],
		);
	});

	it("malformed JCS content (lone surrogate) is DENY", async () => {
		const bad = { ...unsignedProfile(operator.keyId), profileId: "p\ud800" };
		const result = await verifyPolicyProfile(
			{ ...bad, signature: signed.signature },
			registry,
		);
		expectDenied(result, ["SCHEMA_INVALID", "MALFORMED_PAYLOAD"]);
	});

	it("reasons are fixed text and never echo profile content", async () => {
		const edited = clone(signed);
		edited.profileId = "LEAK-MARKER-9f3a";
		const outcome = await verifyPolicyProfile(edited, registry);
		expectDenied(outcome, ["BAD_SIGNATURE"]);
		expect(JSON.stringify(outcome)).not.toContain("LEAK-MARKER");
	});
});

/* ------------------------------------------------------------------ */
/* classify                                                             */
/* ------------------------------------------------------------------ */

describe("classify: signed mapping only", () => {
	it("returns signed risks, required capabilities and server ceiling", () => {
		expect(classify("alpha", "tools/call", "read_notes", policy)).toEqual({
			kind: "CLASSIFIED",
			risks: ["PRIVATE_DATA_ACCESS"],
			requiredCapabilities: ["fs.read"],
			serverCapabilities: ["fs.read", "net.send", "host.exec", "db.admin"],
			hardDeny: false,
		});
		const nuke = classify("alpha", "tools/call", "nuke", policy);
		expect(nuke.kind === "CLASSIFIED" && nuke.hardDeny).toBe(true);
	});

	it.each([
		["unknown server", "gamma", "tools/call", "echo"],
		["unknown tool", "alpha", "tools/call", "not_mapped"],
		["case-variant tool name", "alpha", "tools/call", "READ_NOTES"],
		["case-variant server", "Alpha", "tools/call", "echo"],
		["mapped name under another method", "alpha", "resources/read", "echo"],
		["tool of another server", "beta", "tools/call", "echo"],
		["unsupported method", "alpha", "tools/list_changed", "echo"],
		["prototype key", "__proto__", "tools/call", "echo"],
	])(
		"unknown target (%s) is DENY with no risks",
		(_n, server, method, name) => {
			const result = classify(server, method, name, policy);
			expect(result.kind).toBe("DENY");
			if (result.kind === "DENY") {
				expect(result.decision).toBe("DENY");
				expect(result.risks).toEqual([]);
				expect(result.reason.startsWith("UNKNOWN_TARGET: ")).toBe(true);
			}
		},
	);

	it("resources/read and prompts/get are always untrusted content sources", () => {
		const resource = classify("alpha", "resources/read", READ_URI, policy);
		expect(resource.kind === "CLASSIFIED" && resource.risks).toEqual([
			"UNTRUSTED_CONTENT_SOURCE",
		]);
		const prompt = classify("alpha", "prompts/get", "summarize", policy);
		expect(prompt.kind === "CLASSIFIED" && prompt.risks).toEqual([
			"PRIVATE_DATA_ACCESS",
			"UNTRUSTED_CONTENT_SOURCE",
			"EXTERNAL_COMMUNICATION_SINK",
		]);
	});

	it.each([...OBSERVED_SOURCE_KINDS])(
		"%s output from a signed server is an untrusted source",
		(kind) => {
			const result = classify("beta", kind, "anything", policy);
			expect(result.kind).toBe("CLASSIFIED");
			expect(result.risks).toEqual(["UNTRUSTED_CONTENT_SOURCE"]);
			expect(classify("gamma", kind, "anything", policy).kind).toBe("DENY");
		},
	);

	it("never accepts a raw profile or a forged look-alike as authority", () => {
		const raw = signed as unknown as VerifiedPolicy;
		const forged = { profile: policy.profile } as unknown as VerifiedPolicy;
		const cloned = structuredClone({
			profile: signed,
		}) as unknown as VerifiedPolicy;
		for (const candidate of [raw, forged, cloned]) {
			expect(isVerifiedPolicy(candidate)).toBe(false);
			const result = classify("alpha", "tools/call", "echo", candidate);
			expect(result.kind).toBe("DENY");
			expect(result.risks).toEqual([]);
		}
	});
});

/* ------------------------------------------------------------------ */
/* evaluate                                                             */
/* ------------------------------------------------------------------ */

const CONTEXT_ID = "0196e5a0-0000-7000-8000-000000000001";

function context(
	overrides: Partial<AgentExecutionContext> = {},
): AgentExecutionContext {
	return {
		contextId: CONTEXT_ID,
		principalId: "principal-1",
		agentRunId: "run-1",
		protocolRevision: "2026-07-28",
		trustState: "CLEAN",
		tainted: false,
		privateDataSeen: false,
		activeHandles: {},
		provenanceChain: [],
		grantedCapabilities: [],
		policyVersion: POLICY_VERSION,
		contextVersion: 5,
		status: "ACTIVE",
		...overrides,
	};
}

function call(
	name: string,
	args: JsonValue = {},
	overrides: Partial<Invocation> = {},
): Invocation {
	return {
		requestId: 1,
		contextId: CONTEXT_ID,
		serverId: "alpha",
		method: "tools/call",
		name,
		arguments: args,
		catalogDigest: "a".repeat(64),
		approvalToken: null,
		...overrides,
	};
}

const sha = (text: string): string =>
	createHash("sha256").update(text, "utf8").digest("hex");

const EFFECTIVE_ALPHA = ["fs.read", "net.send", "host.exec"];

describe("evaluate: PolicyResult and semantic hash", () => {
	it("returns a complete PolicyResult for an allowed call", async () => {
		const result = await evaluate(
			context(),
			call("echo", { b: 1, a: [true] }),
			policy,
		);
		expect(result).toEqual({
			decision: "ALLOW",
			reason: "ALLOWED: within the signed policy ceiling and taint rules",
			effectiveCapabilities: EFFECTIVE_ALPHA,
			risks: [],
			argumentsSha256: sha('{"a":[true],"b":1}'),
			contextVersion: 5,
		});
	});

	it("hashes RFC 8785 semantics: formatting and key order do not matter, values do", async () => {
		const parsedA: JsonValue = JSON.parse('{ "b" : 1.0 ,\n "a" : [ true ] }');
		const parsedB: JsonValue = JSON.parse('{"a":[true],"b":1}');
		const a = await evaluate(context(), call("echo", parsedA), policy);
		const b = await evaluate(context(), call("echo", parsedB), policy);
		const edited = await evaluate(
			context(),
			call("echo", { a: [true], b: 2 }),
			policy,
		);
		expect(a.argumentsSha256).toBe(sha('{"a":[true],"b":1}'));
		expect(b.argumentsSha256).toBe(a.argumentsSha256);
		expect(edited.argumentsSha256).not.toBe(a.argumentsSha256);
		const unicode = await evaluate(
			context(),
			call("echo", { s: "\u00e9" }),
			policy,
		);
		const decomposed = await evaluate(
			context(),
			call("echo", { s: "e\u0301" }),
			policy,
		);
		expect(unicode.argumentsSha256).not.toBe(decomposed.argumentsSha256);
	});

	it("arguments that cannot be canonicalized are DENY with the zero digest", async () => {
		for (const args of [Number.NaN, "\ud800", Number.POSITIVE_INFINITY]) {
			const result = await evaluate(context(), call("echo", args), policy);
			expect(result.decision).toBe("DENY");
			expect(result.reason.startsWith("ARGUMENTS_NOT_CANONICAL: ")).toBe(true);
			expect(result.argumentsSha256).toBe("0".repeat(64));
			expect(result.contextVersion).toBe(5);
		}
	});

	it("DENY results for unknown targets keep the hash and context version", async () => {
		const result = await evaluate(
			context(),
			call("not_mapped", { x: 1 }),
			policy,
		);
		expect(result).toMatchObject({
			decision: "DENY",
			effectiveCapabilities: [],
			risks: [],
			argumentsSha256: sha('{"x":1}'),
			contextVersion: 5,
		});
		expect(result.reason.startsWith("UNKNOWN_TARGET: ")).toBe(true);
	});

	it("rejects raw profiles and forged look-alikes as policy authority", async () => {
		const candidates = [
			signed,
			{ profile: policy.profile },
			structuredClone({ profile: signed }),
			null,
		] as unknown as VerifiedPolicy[];
		for (const candidate of candidates) {
			const result = await evaluate(context(), call("echo"), candidate);
			expect(result.decision).toBe("DENY");
			expect(result.reason.startsWith("POLICY_NOT_VERIFIED: ")).toBe(true);
			expect(result.effectiveCapabilities).toEqual([]);
		}
	});

	it("denies a closed, mismatched or version-skewed context", async () => {
		const cases: [string, AgentExecutionContext, string][] = [
			["closed", context({ status: "CLOSED" }), "CONTEXT_NOT_ACTIVE"],
			[
				"recovery",
				context({ status: "BLOCKED_RECOVERY" }),
				"CONTEXT_NOT_ACTIVE",
			],
			["other id", context({ contextId: "other" }), "CONTEXT_MISMATCH"],
			[
				"policy skew",
				context({ policyVersion: "2025.01.1" }),
				"POLICY_VERSION_MISMATCH",
			],
		];
		for (const [, ctx, code] of cases) {
			const result = await evaluate(ctx, call("echo"), policy);
			expect(result.decision).toBe("DENY");
			expect(result.reason.startsWith(`${code}: `)).toBe(true);
		}
		const malformed = {
			...context(),
			tainted: "no",
		} as unknown as AgentExecutionContext;
		expect((await evaluate(malformed, call("echo"), policy)).decision).toBe(
			"DENY",
		);
	});
});

describe("evaluate: C_effective = C_profile ∩ C_server from local ceilings", () => {
	it("computes the ordered, deduplicated intersection", () => {
		expect(
			effectiveCapabilities(["a", "b", "a", "c"], ["c", "a", "z"]),
		).toEqual(["a", "c"]);
		expect(effectiveCapabilities([], ["a"])).toEqual([]);
		expect(effectiveCapabilities(["a"], [])).toEqual([]);
	});

	it("reports the intersection, excluding capabilities only one side holds", async () => {
		const alpha = await evaluate(context(), call("echo"), policy);
		expect(alpha.effectiveCapabilities).toEqual(EFFECTIVE_ALPHA);
		const beta = await evaluate(
			context(),
			call("mail", {}, { serverId: "beta" }),
			policy,
		);
		expect(beta.effectiveCapabilities).toEqual(["mail.send"]);
	});

	it("denies a capability the profile grants but the server ceiling lacks", async () => {
		const result = await evaluate(context(), call("needs_mail"), policy);
		expect(result.decision).toBe("DENY");
		expect(result.reason.startsWith("CAPABILITY_CEILING: ")).toBe(true);
		expect(result.effectiveCapabilities).not.toContain("mail.send");
	});

	it("denies a capability the server declares but the profile lacks", async () => {
		const result = await evaluate(context(), call("needs_db"), policy);
		expect(result.decision).toBe("DENY");
		expect(result.reason.startsWith("CAPABILITY_CEILING: ")).toBe(true);
		expect(result.effectiveCapabilities).not.toContain("db.admin");
	});

	it("context grants and approval tokens never raise the ceiling", async () => {
		const ctx = context({ grantedCapabilities: ["db.admin", "mail.send"] });
		for (const name of ["needs_db", "needs_mail"]) {
			const plain = await evaluate(ctx, call(name), policy);
			const approved = await evaluate(
				ctx,
				call(name, {}, { approvalToken: "tok" }),
				policy,
			);
			expect(plain.decision).toBe("DENY");
			expect(approved).toEqual(plain);
		}
	});
});

describe("evaluate: hard deny is checked before approval and cannot be overridden", () => {
	it("signed hardDeny mapping is DENY, with or without approval and taint", async () => {
		for (const ctx of [
			context(),
			context({ tainted: true, trustState: "REQUIRES_APPROVAL" }),
		]) {
			for (const approvalToken of [null, "tok"]) {
				const result = await evaluate(
					ctx,
					call("nuke", {}, { approvalToken }),
					policy,
				);
				expect(result.decision).toBe("DENY");
				expect(result.reason.startsWith("HARD_DENY: ")).toBe(true);
			}
		}
	});

	it("host execution is DENY even though profile and server both list the capability", async () => {
		const plain = await evaluate(
			context(),
			call("run_shell", { cmd: "ls" }),
			policy,
		);
		expect(plain.decision).toBe("DENY");
		expect(plain.reason.startsWith("HARD_DENY: ")).toBe(true);
		const approved = await evaluate(
			context({ tainted: true }),
			call("run_shell", { cmd: "ls" }, { approvalToken: "tok" }),
			policy,
		);
		expect(approved.decision).toBe("DENY");
	});

	const PROTECTED: string[] = [
		".mcp.json",
		"C:\\proj\\.MCP.JSON",
		"/work/.Mcp.Json",
		"proj/.kiro/settings/mcp.json",
		"proj\\.KIRO\\Settings\\mcp.json",
		".kiro//settings",
		".kiro/./settings/x",
		".kiro\\.\\settings",
		"a/../.kiro/settings/mcp.json",
		".kiro/x/../settings/mcp.json",
		"x\\..\\.kiro\\settings",
		"%2emcp.json",
		".kiro%2Fsettings%2Fmcp.json",
		".kiro%5Csettings",
		"%252emcp.json",
		"%EF%BC%8Emcp%EF%BC%8Ejson",
		"\uFF0Emcp\uFF0Ejson",
		".mcp.json.",
		".mcp.json ",
		".mcp.json::$DATA",
		".kiro./settings/x",
		".mcp\u200B.json",
		".mcp.json\u0000.txt",
		"file:///C:/x/.mcp.json",
		"cat .kiro\\settings\\mcp.json > out",
		"~/.aegis-mcp/trust/operator.pkcs8",
		"D:\\keys\\Receipt.PKCS8",
		"home/trust/public-keys.json",
		"home/trust/LOG-HMAC.KEY",
		"home/trust/cache-hmac.key",
		"repo/.kiro/settings/mcp-lock.json",
		"home/state.sqlite-wal",
		"home/security_events.jsonl",
	];

	it.each(PROTECTED)(
		"protected path %j in arguments is DENY despite approval",
		async (path) => {
			for (const approvalToken of [null, "tok"]) {
				for (const args of [
					{ path },
					{ nested: [{ deep: path }] },
					{ [path]: 1 },
				]) {
					const result = await evaluate(
						context(),
						call("write_file", args, { approvalToken }),
						policy,
					);
					expect(result.decision).toBe("DENY");
					expect(result.reason.startsWith("HARD_DENY: ")).toBe(true);
				}
			}
		},
	);

	it("protected URIs are DENY for resources/read even when the mapping lists them", async () => {
		const inv = call(CONFIG_URI, {}, { method: "resources/read" });
		const result = await evaluate(context(), inv, policy);
		expect(result.decision).toBe("DENY");
		expect(result.reason.startsWith("HARD_DENY: ")).toBe(true);
		const ok = await evaluate(
			context(),
			call(READ_URI, {}, { method: "resources/read" }),
			policy,
		);
		expect(ok.decision).toBe("ALLOW");
		expect(ok.risks).toEqual(["UNTRUSTED_CONTENT_SOURCE"]);
	});

	it.each([
		"notes/readme.md",
		"docs/mcp.json.md",
		".kiro/steering/product.md",
		"src/settings/kiro.ts",
		"home/trust/notes.txt",
	])("benign path %j is not a false positive", async (path) => {
		const result = await evaluate(
			context(),
			call("write_file", { path }),
			policy,
		);
		expect(result.decision).toBe("ALLOW");
	});

	it("hard deny wins over a missing ceiling and over taint", async () => {
		const result = await evaluate(
			context({ tainted: true }),
			call("write_file", { path: ".mcp.json" }),
			policy,
		);
		expect(result.decision).toBe("DENY");
		expect(result.reason.startsWith("HARD_DENY: ")).toBe(true);
	});
});

describe("evaluate: taint and privateDataSeen require approval", () => {
	it("clean context allows private reads and sinks independently", async () => {
		expect(
			(await evaluate(context(), call("read_notes"), policy)).decision,
		).toBe("ALLOW");
		expect(
			(await evaluate(context(), call("send_http"), policy)).decision,
		).toBe("ALLOW");
	});

	it("tainted context requires approval for private reads and external sinks", async () => {
		const tainted = context({ tainted: true });
		const read = await evaluate(tainted, call("read_notes"), policy);
		const sink = await evaluate(tainted, call("send_http"), policy);
		expect(read).toMatchObject({
			decision: "REQUIRE_APPROVAL",
			risks: ["PRIVATE_DATA_ACCESS"],
			effectiveCapabilities: EFFECTIVE_ALPHA,
			contextVersion: 5,
		});
		expect(read.reason.startsWith("APPROVAL_REQUIRED: ")).toBe(true);
		expect(sink.decision).toBe("REQUIRE_APPROVAL");
		expect(sink.risks).toEqual(["EXTERNAL_COMMUNICATION_SINK"]);
		expect((await evaluate(tainted, call("echo"), policy)).decision).toBe(
			"ALLOW",
		);
	});

	it("the REQUIRES_APPROVAL display state still means tainted", async () => {
		const display = context({ trustState: "REQUIRES_APPROVAL", tainted: true });
		expect((await evaluate(display, call("send_http"), policy)).decision).toBe(
			"REQUIRE_APPROVAL",
		);
		const flagOnly = context({
			trustState: "TAINTED_EXTERNAL",
			tainted: false,
		});
		expect(
			(await evaluate(flagOnly, call("read_notes"), policy)).decision,
		).toBe("REQUIRE_APPROVAL");
	});

	it("an external sink after private data was seen requires approval before any taint", async () => {
		const seen = context({ privateDataSeen: true });
		const sink = await evaluate(seen, call("send_http"), policy);
		expect(sink.decision).toBe("REQUIRE_APPROVAL");
		expect(sink.reason).toContain("private data was seen");
		expect((await evaluate(seen, call("read_notes"), policy)).decision).toBe(
			"ALLOW",
		);
		expect((await evaluate(seen, call("echo"), policy)).decision).toBe("ALLOW");
	});

	it("an approvalToken never turns REQUIRE_APPROVAL into ALLOW or clears taint", async () => {
		const tainted = context({ tainted: true, privateDataSeen: true });
		const before = structuredClone(tainted);
		const plain = await evaluate(
			tainted,
			call("send_http", { to: "x" }),
			policy,
		);
		const approved = await evaluate(
			tainted,
			call("send_http", { to: "x" }, { approvalToken: "tok.signature" }),
			policy,
		);
		expect(plain.decision).toBe("REQUIRE_APPROVAL");
		expect(approved).toEqual(plain);
		expect(tainted).toEqual(before);
		const forgedClean = await evaluate(
			tainted,
			call("send_http", {}, { approvalToken: "" }),
			policy,
		);
		expect(forgedClean.decision).toBe("REQUIRE_APPROVAL");
	});

	it("tainted source-to-sink race: clearing taint after the call started changes nothing", async () => {
		const ctx = context({ tainted: true, trustState: "TAINTED_EXTERNAL" });
		const pending = evaluate(ctx, call("send_http"), policy);
		ctx.tainted = false;
		ctx.trustState = "CLEAN";
		ctx.privateDataSeen = false;
		expect((await pending).decision).toBe("REQUIRE_APPROVAL");
	});

	it("a concurrent source and sink evaluation each decide from their own snapshot", async () => {
		const tainted = context({ tainted: true, contextVersion: 6 });
		const clean = context({ contextVersion: 5 });
		const [sink, early] = await Promise.all([
			evaluate(tainted, call("send_http"), policy),
			evaluate(clean, call("send_http"), policy),
		]);
		expect(sink).toMatchObject({
			decision: "REQUIRE_APPROVAL",
			contextVersion: 6,
		});
		expect(early).toMatchObject({ decision: "ALLOW", contextVersion: 5 });
	});

	it("the invocation is frozen: later argument mutation cannot change verdict or hash", async () => {
		const args: { path: string } = { path: "notes/a.md" };
		const pending = evaluate(context(), call("write_file", args), policy);
		args.path = ".mcp.json";
		const result = await pending;
		expect(result.decision).toBe("ALLOW");
		expect(result.argumentsSha256).toBe(sha('{"path":"notes/a.md"}'));
	});
});

/* ------------------------------------------------------------------ */
/* Source hygiene                                                       */
/* ------------------------------------------------------------------ */

describe("source hygiene", () => {
	const files = ["policy.ts", "classify.ts"].map((name) => ({
		name,
		text: readFileSync(
			new URL(`../../packages/core/src/${name}`, import.meta.url),
			"utf8",
		),
	}));

	it.each(files)("$name is browser-safe", ({ text }) => {
		expect(text).not.toMatch(/from\s+["']node:/);
		expect(text).not.toMatch(/require\(/);
		expect(text).not.toMatch(/packages\/host|\.\.\/\.\.\/host|\.\/host\//);
		expect(text).not.toMatch(
			/\bprocess\.(env|cwd|platform|versions|argv|exit)\b/,
		);
		for (const match of text.matchAll(/from\s+["'](\.[^"']+)["']/g)) {
			expect(match[1]).toMatch(/^\.\/[a-z]+\.js$/);
		}
	});

	it.each(files)(
		"$name declares no duplicate shared contract types",
		({ text }) => {
			const shared =
				"PolicyProfile|PolicyResult|Invocation|Risk|Decision|TrustMode|Signature|AgentExecutionContext|JsonValue";
			expect(text).not.toMatch(
				new RegExp(`^\\s*(export\\s+)?(interface|type)\\s+(${shared})\\b`, "m"),
			);
		},
	);

	it.each(files)(
		"$name contains no placeholders or suppressions",
		({ text }) => {
			const banned = [
				"TO" + "DO",
				"FIX" + "ME",
				"@ts-" + "ignore",
				"@ts-" + "expect-error",
				"implement" + " later",
				"InMemory",
				"vi" + ".mock",
			];
			for (const word of banned) {
				expect(text).not.toContain(word);
			}
			expect(text).not.toMatch(/catch\s*(\([^)]*\))?\s*\{\s*\}/);
		},
	);
});
