/**
 * Risk classification from the operator-signed policy mapping
 * (SYSTEM_ARCHITECTURE §3.7, Phase 08-02).
 *
 * Browser-safe: no `node:*` imports and nothing imported from the host package.
 *
 * Classification reads ONLY the verified, signed `servers[].tools[]` mapping.
 * Tool annotations, server-declared permissions and catalog metadata never
 * contribute. A target absent from the mapping is `DENY`. A `VerifiedPolicy`
 * is required; a raw `PolicyProfile` is never accepted as authority, and a
 * forged look-alike object is refused at run time as well as by the type.
 */

import { RISKS, type Risk } from "./contracts.js";
import { isVerifiedPolicy, type VerifiedPolicy } from "./policy.js";

/** Methods an agent can invoke; each needs an exact signed mapping entry. */
export const INVOCATION_METHODS = [
	"tools/call",
	"resources/read",
	"prompts/get",
] as const;

/**
 * Observations of content that comes from an upstream server. They never
 * need a per-item mapping: any signed server's output is an untrusted source.
 */
export const OBSERVED_SOURCE_KINDS = [
	"tools/list",
	"resources/list",
	"resources/templates/list",
	"prompts/list",
	"metadata",
	"embedded_resource",
	"error",
] as const;

export type InvocationMethod = (typeof INVOCATION_METHODS)[number];
export type ObservedSourceKind = (typeof OBSERVED_SOURCE_KINDS)[number];

export type ClassificationDeny = {
	readonly kind: "DENY";
	readonly decision: "DENY";
	readonly reason: string;
	readonly risks: readonly Risk[];
};

export type ClassificationKnown = {
	readonly kind: "CLASSIFIED";
	readonly risks: readonly Risk[];
	readonly requiredCapabilities: readonly string[];
	/** Locally reviewed server ceiling from the signed mapping. */
	readonly serverCapabilities: readonly string[];
	readonly hardDeny: boolean;
};

export type Classification = ClassificationDeny | ClassificationKnown;

const REASON_NOT_VERIFIED =
	"POLICY_NOT_VERIFIED: classification requires a verified signed policy";
const REASON_UNKNOWN_SERVER =
	"UNKNOWN_TARGET: server is not in the signed policy";
const REASON_UNKNOWN_TOOL =
	"UNKNOWN_TARGET: method and name are not in the signed policy";
const REASON_UNKNOWN_METHOD =
	"UNKNOWN_TARGET: method is not classifiable by the signed policy";

const deny = (reason: string): ClassificationDeny => ({
	kind: "DENY",
	decision: "DENY",
	reason,
	risks: [],
});

/** Deduplicates and orders risks by the closed `RISKS` tuple. */
function orderRisks(found: Iterable<Risk>): Risk[] {
	const present = new Set<Risk>(found);
	return RISKS.filter((risk) => present.has(risk));
}

function isInvocationMethod(method: string): method is InvocationMethod {
	return (INVOCATION_METHODS as readonly string[]).includes(method);
}

function isObservedSourceKind(method: string): method is ObservedSourceKind {
	return (OBSERVED_SOURCE_KINDS as readonly string[]).includes(method);
}

/**
 * Classifies `(serverId, method, name)` against the verified signed policy.
 *
 * - Unknown server, unknown `(method, name)` pair or unsupported method:
 *   `DENY` with no risks.
 * - `resources/read` and `prompts/get` always carry
 *   `UNTRUSTED_CONTENT_SOURCE`, in addition to any signed risks.
 * - Tool list/metadata, embedded resources and errors from a signed server
 *   are `UNTRUSTED_CONTENT_SOURCE` without needing a per-item mapping.
 *
 * Matching is exact and case-sensitive. Policy construction rejects
 * duplicate server or tool entries, so a match is never ambiguous.
 */
export function classify(
	serverId: string,
	method: string,
	name: string,
	policy: VerifiedPolicy,
): Classification {
	if (!isVerifiedPolicy(policy)) {
		return deny(REASON_NOT_VERIFIED);
	}
	const server = policy.profile.servers.find(
		(entry) => entry.serverId === serverId,
	);
	if (server === undefined) {
		return deny(REASON_UNKNOWN_SERVER);
	}
	if (isObservedSourceKind(method)) {
		return {
			kind: "CLASSIFIED",
			risks: ["UNTRUSTED_CONTENT_SOURCE"],
			requiredCapabilities: [],
			serverCapabilities: [...server.capabilities],
			hardDeny: false,
		};
	}
	if (!isInvocationMethod(method)) {
		return deny(REASON_UNKNOWN_METHOD);
	}
	const tool = server.tools.find(
		(entry) => entry.method === method && entry.name === name,
	);
	if (tool === undefined) {
		return deny(REASON_UNKNOWN_TOOL);
	}
	const risks = new Set<Risk>(tool.risks);
	if (method === "resources/read" || method === "prompts/get") {
		risks.add("UNTRUSTED_CONTENT_SOURCE");
	}
	return {
		kind: "CLASSIFIED",
		risks: orderRisks(risks),
		requiredCapabilities: [...tool.requiredCapabilities],
		serverCapabilities: [...server.capabilities],
		hardDeny: tool.hardDeny,
	};
}
