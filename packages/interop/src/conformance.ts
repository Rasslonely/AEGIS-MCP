/**
 * MCP conformance vectors and host client configuration (Phase 16, unit 16-01).
 *
 * Two jobs, both pure and free of network or process side effects:
 *
 * 1. `runConformanceVectors` executes the protocol rules of the `2026-07-28`
 *    and `2025-11-25` revisions against the real core adapters (`modern.ts`,
 *    `legacy.ts`, `mrtr.ts`) and reports one result per vector.
 * 2. `generateClientConfig` and `validateClientConfig` produce and check the
 *    MCP client configuration for Kiro, Claude Desktop and Cursor. The entry
 *    launches `aegis-mcp-proxy proxy --profile <absolute reviewed file>` and
 *    nothing else. The CLI's own `parseArgv` is the authority on whether the
 *    arguments are valid.
 *
 * The generator never writes a file. It returns the document and the place the
 * host reads it, so the operator decides what to install. A config entry is
 * never auto-approved: authorization lives in the signed policy profile.
 */

import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { basename, isAbsolute } from "node:path";
import { LIMITS } from "../../core/src/artifacts.js";
import type {
	Clock,
	Revision,
	RpcRequest,
	TrustMode,
} from "../../core/src/contracts.js";
import { REVISIONS, TRUST_MODES } from "../../core/src/contracts.js";
import {
	LEGACY_REVISION,
	LegacyError,
	PROTOCOL_VERSION_HEADER,
	SESSION_HEADER,
	selectEra,
	validateLegacyProfile,
} from "../../core/src/legacy.js";
import {
	buildModernPost,
	decideModernEndpoint,
	encodeHeaderValue,
	MISSING_CLIENT_CAPABILITY_CODE,
	MODERN_ACCEPT,
	MODERN_REVISION,
	ModernError,
	PROTOCOL_VERSION_META_KEY,
	UNSUPPORTED_PROTOCOL_VERSION_CODE,
	validateModernHeaders,
} from "../../core/src/modern.js";
import {
	MRTR_LIMITS,
	MrtrCoordinator,
	MrtrError,
} from "../../core/src/mrtr.js";
import { RPC_ERROR_CODES } from "../../core/src/wire.js";
import { parseArgv } from "../../host/src/cli.js";

/* ------------------------------------------------------------------ */
/* Shared result types                                                  */
/* ------------------------------------------------------------------ */

/** Outcome of one probe. `BLOCKED_ENVIRONMENT` is never reported as a pass. */
export type ProbeStatus =
	| "PENDING_EXECUTION"
	| "PASSED"
	| "FAILED"
	| "BLOCKED_ENVIRONMENT";

export interface ConformanceVector {
	readonly id: string;
	readonly revision: Revision;
	readonly description: string;
	readonly status: Extract<ProbeStatus, "PASSED" | "FAILED">;
	/** What was observed. On failure, the reason the vector did not hold. */
	readonly detail: string;
}

/* ------------------------------------------------------------------ */
/* Conformance vectors                                                  */
/* ------------------------------------------------------------------ */

type Check = () => string;

function describeFailure(error: unknown): string {
	return error instanceof Error ? error.message : "non-error value thrown";
}

function vector(
	id: string,
	revision: Revision,
	description: string,
	check: Check,
): ConformanceVector {
	try {
		return { id, revision, description, status: "PASSED", detail: check() };
	} catch (error) {
		return {
			id,
			revision,
			description,
			status: "FAILED",
			detail: describeFailure(error),
		};
	}
}

function expectThat(condition: boolean, message: string): void {
	if (!condition) {
		throw new Error(message);
	}
}

function toolsCallRequest(name: string): RpcRequest {
	return {
		jsonrpc: "2.0",
		id: 7,
		method: "tools/call",
		params: { name, arguments: { text: "probe" } },
	};
}

function rejectedWith(action: () => unknown): ModernError {
	try {
		action();
	} catch (error) {
		if (error instanceof ModernError) {
			return error;
		}
		throw error;
	}
	throw new Error("the invalid message was accepted");
}

function withHeader(
	headers: Readonly<Record<string, string>>,
	name: string,
	value: string | null,
): Record<string, string> {
	const next: Record<string, string> = {};
	for (const [key, current] of Object.entries(headers)) {
		if (key.toLowerCase() !== name.toLowerCase()) {
			next[key] = current;
		}
	}
	if (value !== null) {
		next[name] = value;
	}
	return next;
}

function manualClock(): Clock & { advance(ms: number): void } {
	let mono = 1_000;
	return {
		nowUtc: () => new Date(Date.UTC(2026, 6, 28) + mono).toISOString(),
		monotonicMs: () => mono,
		advance: (ms: number) => {
			mono += ms;
		},
	};
}

function mrtrRoundLimit(): string {
	const clock = manualClock();
	let nextId = 1;
	const coordinator = new MrtrCoordinator({
		clock,
		mintRequestId: () => {
			nextId += 1;
			return nextId;
		},
		mintContinuationId: () => "continuation-1",
	});
	const binding = {
		contextId: "ctx-conformance",
		serverId: "srv",
		method: "tools/call",
		name: "ask_user",
		argumentsSha256: "0".repeat(64),
	};
	coordinator.start(binding, 1);
	let current: number = 1;
	for (let round = 1; round <= MRTR_LIMITS.maxRounds; round += 1) {
		const outcome = coordinator.receive("continuation-1", {
			jsonrpc: "2.0",
			id: current,
			result: { resultType: "input_required", requestState: `state-${round}` },
		});
		expectThat(outcome.kind === "input_required", "round must ask for input");
		if (outcome.kind !== "input_required") {
			throw new Error("unreachable");
		}
		if (round === 1) {
			try {
				coordinator.prepareRetry("continuation-1", binding);
				throw new Error("retry before the backoff was accepted");
			} catch (error) {
				expectThat(
					error instanceof MrtrError && error.code === "BACKOFF_ACTIVE",
					"early retry must be refused with BACKOFF_ACTIVE",
				);
			}
		}
		clock.advance(outcome.retryAfterMs);
		const retry = coordinator.prepareRetry("continuation-1", binding);
		expectThat(retry.requestId !== 1, "a retry never reuses the original id");
		current = Number(retry.requestId);
	}
	try {
		coordinator.receive("continuation-1", {
			jsonrpc: "2.0",
			id: current,
			result: { resultType: "input_required", requestState: "state-extra" },
		});
	} catch (error) {
		expectThat(
			error instanceof MrtrError && error.code === "ROUND_LIMIT",
			"the round after the limit must fail with ROUND_LIMIT",
		);
		return `round ${MRTR_LIMITS.maxRounds + 1} refused with ROUND_LIMIT`;
	}
	throw new Error("the round beyond the limit was accepted");
}

function mrtrBinding(): string {
	const clock = manualClock();
	let nextId = 1;
	const coordinator = new MrtrCoordinator({
		clock,
		mintRequestId: () => {
			nextId += 1;
			return nextId;
		},
		mintContinuationId: () => "continuation-2",
	});
	const binding = {
		contextId: "ctx-conformance",
		serverId: "srv",
		method: "tools/call",
		name: "ask_user",
		argumentsSha256: "1".repeat(64),
	};
	coordinator.start(binding, 1);
	const outcome = coordinator.receive("continuation-2", {
		jsonrpc: "2.0",
		id: 1,
		result: { resultType: "input_required", requestState: "state-1" },
	});
	expectThat(outcome.kind === "input_required", "first round must ask");
	clock.advance(MRTR_LIMITS.backoffMaxMs);
	try {
		coordinator.prepareRetry("continuation-2", {
			...binding,
			name: "send_message",
		});
	} catch (error) {
		expectThat(
			error instanceof MrtrError && error.code === "BINDING_MISMATCH",
			"a retry for another tool must fail with BINDING_MISMATCH",
		);
		return "retry bound to the original invocation";
	}
	throw new Error("a retry for a different tool was accepted");
}

/**
 * Runs every conformance vector. The list is fixed; each vector calls the same
 * core function the gateway uses, so a pass here is a statement about the
 * shipped adapters rather than about a copy.
 */
export function runConformanceVectors(): readonly ConformanceVector[] {
	const modern = MODERN_REVISION;
	const legacy = LEGACY_REVISION;
	const post = buildModernPost({ request: toolsCallRequest("echo") });
	return [
		vector(
			"revisions.pair",
			modern,
			"exactly the two reviewed revisions exist, modern first",
			() => {
				expectThat(
					REVISIONS.length === 2 &&
						REVISIONS[0] === "2026-07-28" &&
						REVISIONS[1] === "2025-11-25",
					"revision list changed",
				);
				return REVISIONS.join(", ");
			},
		),
		vector(
			"modern.headers.agree",
			modern,
			"Mcp-Method and Mcp-Name mirror the request body",
			() => {
				const check = validateModernHeaders(post.headers, post.request);
				expectThat(
					check.method === "tools/call" && check.name === "echo",
					"mirrored headers were not accepted",
				);
				return `Mcp-Method=${check.method} Mcp-Name=${check.name}`;
			},
		),
		vector(
			"modern.accept.negotiation",
			modern,
			"a modern POST accepts JSON and SSE and carries the version in _meta",
			() => {
				expectThat(post.headers.Accept === MODERN_ACCEPT, "Accept differs");
				const meta = post.request.params._meta as
					| { [key: string]: unknown }
					| undefined;
				expectThat(
					meta?.[PROTOCOL_VERSION_META_KEY] === modern,
					"_meta version missing",
				);
				return MODERN_ACCEPT;
			},
		),
		vector(
			"modern.headers.name-mismatch",
			modern,
			"a changed Mcp-Name is refused with the header mismatch code",
			() => {
				const error = rejectedWith(() =>
					validateModernHeaders(
						withHeader(
							post.headers,
							"Mcp-Name",
							encodeHeaderValue("send_message"),
						),
						post.request,
					),
				);
				expectThat(
					error.code === "HEADER_MISMATCH" &&
						error.rpcCode === RPC_ERROR_CODES.HEADER_MISMATCH,
					"wrong error for a name mismatch",
				);
				return `rejected with rpc code ${error.rpcCode}`;
			},
		),
		vector(
			"modern.headers.method-mismatch",
			modern,
			"a changed Mcp-Method is refused with the header mismatch code",
			() => {
				const error = rejectedWith(() =>
					validateModernHeaders(
						withHeader(post.headers, "Mcp-Method", "tools/list"),
						post.request,
					),
				);
				expectThat(
					error.rpcCode === RPC_ERROR_CODES.HEADER_MISMATCH,
					"wrong error for a method mismatch",
				);
				return `rejected with rpc code ${error.rpcCode}`;
			},
		),
		vector(
			"modern.headers.missing-name",
			modern,
			"a tools/call without Mcp-Name is refused",
			() => {
				const error = rejectedWith(() =>
					validateModernHeaders(
						withHeader(post.headers, "Mcp-Name", null),
						post.request,
					),
				);
				expectThat(error.code === "HEADER_MISMATCH", "missing name accepted");
				return `rejected with rpc code ${error.rpcCode}`;
			},
		),
		vector(
			"modern.endpoint.get-delete-405",
			modern,
			"only POST reaches the endpoint; GET and DELETE answer 405 with Allow: POST",
			() => {
				for (const verb of ["GET", "DELETE"]) {
					const decision = decideModernEndpoint(verb);
					expectThat(
						decision.kind === "reject" &&
							decision.status === 405 &&
							decision.headers.Allow === "POST",
						`${verb} was not rejected with 405`,
					);
				}
				expectThat(
					decideModernEndpoint("POST").kind === "accept",
					"POST was not accepted",
				);
				return "GET and DELETE answer 405, POST is accepted";
			},
		),
		vector(
			"modern.version.unsupported",
			modern,
			"a version both header and body agree on, but that is not modern, is unsupported",
			() => {
				const request: RpcRequest = {
					jsonrpc: "2.0",
					id: 8,
					method: "tools/list",
					params: { _meta: { [PROTOCOL_VERSION_META_KEY]: "2099-01-01" } },
				};
				const error = rejectedWith(() =>
					validateModernHeaders(
						{
							"MCP-Protocol-Version": "2099-01-01",
							"Mcp-Method": "tools/list",
						},
						request,
					),
				);
				expectThat(
					error.rpcCode === UNSUPPORTED_PROTOCOL_VERSION_CODE,
					"wrong code for an unsupported version",
				);
				return `rejected with rpc code ${error.rpcCode}`;
			},
		),
		vector(
			"modern.codes.constants",
			modern,
			"the error numbers match the reviewed contract",
			() => {
				expectThat(
					RPC_ERROR_CODES.HEADER_MISMATCH === -32020 &&
						MISSING_CLIENT_CAPABILITY_CODE === -32021 &&
						UNSUPPORTED_PROTOCOL_VERSION_CODE === -32022 &&
						RPC_ERROR_CODES.POLICY_DENIED === -32003,
					"error numbers drifted",
				);
				return "-32020, -32021, -32022, -32003";
			},
		),
		vector(
			"modern.mrtr.round-limit",
			modern,
			"MRTR honours the backoff and stops after the round limit",
			mrtrRoundLimit,
		),
		vector(
			"modern.mrtr.binding",
			modern,
			"an MRTR retry stays bound to the original invocation",
			mrtrBinding,
		),
		vector(
			"legacy.profile.closed",
			legacy,
			"a reviewed legacy profile validates and a hostile one is refused",
			() => {
				const profile = validateLegacyProfile({
					serverId: "docs",
					revision: legacy,
					allowDowngrade: false,
					samplingEnabled: false,
					rootsAllowlist: ["file:///workspace/docs"],
				});
				expectThat(profile.revision === legacy, "revision changed");
				for (const rootsAllowlist of [
					["file:///workspace/../etc"],
					["https://example.test/"],
				]) {
					try {
						validateLegacyProfile({ ...profile, rootsAllowlist });
					} catch (error) {
						expectThat(
							error instanceof LegacyError && error.code === "INVALID_PROFILE",
							"hostile roots must fail with INVALID_PROFILE",
						);
						continue;
					}
					throw new Error("a hostile roots list was accepted");
				}
				return "traversal and non-file roots refused";
			},
		),
		vector(
			"legacy.headers.constants",
			legacy,
			"legacy session and version header names are exact",
			() => {
				expectThat(
					SESSION_HEADER === "Mcp-Session-Id" &&
						PROTOCOL_VERSION_HEADER === "MCP-Protocol-Version" &&
						legacy === "2025-11-25",
					"legacy constants drifted",
				);
				return `${SESSION_HEADER}, ${PROTOCOL_VERSION_HEADER}`;
			},
		),
		vector(
			"legacy.era.no-silent-upgrade",
			legacy,
			"a legacy profile stays legacy and a modern profile never falls back unasked",
			() => {
				const legacyDecision = selectEra(
					{
						serverId: "docs",
						revision: legacy,
						allowDowngrade: false,
						samplingEnabled: false,
						rootsAllowlist: [],
					},
					null,
				);
				expectThat(
					legacyDecision.kind === "legacy" && !legacyDecision.downgraded,
					"legacy profile did not stay legacy",
				);
				const modernDecision = selectEra(
					{
						serverId: "docs",
						revision: modern,
						allowDowngrade: false,
						samplingEnabled: false,
						rootsAllowlist: [],
					},
					null,
				);
				expectThat(
					modernDecision.kind === "refused" &&
						modernDecision.reason === "UNAVAILABLE",
					"modern profile without discovery was not refused",
				);
				return "legacy stays legacy, modern without discovery is refused";
			},
		),
	];
}

/* ------------------------------------------------------------------ */
/* Host client configuration                                            */
/* ------------------------------------------------------------------ */

export const CLIENT_HOSTS = ["kiro", "claude-desktop", "cursor"] as const;
export type ClientHost = (typeof CLIENT_HOSTS)[number];

/** The npm `bin` name from `package.json`. */
export const PROXY_BINARY = "aegis-mcp-proxy";

const SERVER_ID_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9_-]{0,62}[A-Za-z0-9])?$/;
// Same character classes the CLI refuses: controls, invisible and bidi
// formatting, line separators, shell metacharacters and the double quote.
const UNSAFE_VALUE = /[\p{Cc}\p{Cf}\u2028\u2029;&|`$<>"]/u;
const COMMAND_NAME = /^aegis-mcp-proxy(?:\.cmd|\.exe)?$/i;
const ENTRY_PREFIX = "aegis-";
const ENV_NAMES = ["AEGIS_HOME", "AEGIS_TRUST_MODE"] as const;

const HOST_PATHS: Readonly<Record<ClientHost, string>> = {
	kiro: ".kiro/settings/mcp.json",
	"claude-desktop": "claude_desktop_config.json",
	cursor: ".cursor/mcp.json",
};

const HOST_EXTRA_KEYS: Readonly<Record<ClientHost, readonly string[]>> = {
	kiro: ["disabled", "autoApprove"],
	"claude-desktop": [],
	cursor: [],
};

export type ConfigGenerationErrorCode =
	| "INVALID_HOST"
	| "INVALID_SERVER_ID"
	| "INVALID_PROFILE_PATH"
	| "INVALID_HOME"
	| "INVALID_COMMAND"
	| "INVALID_TRUST_MODE"
	| "PROFILE_UNREADABLE"
	| "PROFILE_PIN_MISMATCH";

const GENERATION_MESSAGES: Readonly<Record<ConfigGenerationErrorCode, string>> =
	{
		INVALID_HOST: "host must be kiro, claude-desktop or cursor",
		INVALID_SERVER_ID:
			"serverId must be 1 to 64 letters, digits, underscores or hyphens",
		INVALID_PROFILE_PATH:
			"profile path must be absolute and free of traversal and shell characters",
		INVALID_HOME:
			"AEGIS_HOME must be absolute and free of traversal and shell characters",
		INVALID_COMMAND: "command must be the aegis-mcp-proxy binary",
		INVALID_TRUST_MODE: "trust mode must be STRICT, REVIEW or TOFU",
		PROFILE_UNREADABLE: "reviewed profile is missing, too large or unreadable",
		PROFILE_PIN_MISMATCH:
			"reviewed profile does not match the expected SHA-256 pin",
	};

export class ConfigGenerationError extends Error {
	readonly code: ConfigGenerationErrorCode;

	constructor(code: ConfigGenerationErrorCode, options?: ErrorOptions) {
		super(`${code}: ${GENERATION_MESSAGES[code]}`, options);
		this.name = "ConfigGenerationError";
		this.code = code;
	}
}

export interface ClientConfigInput {
	readonly host: ClientHost;
	/** Names the config entry. Never used as a path or a command operand. */
	readonly serverId: string;
	/** Absolute path of the reviewed, signed `PolicyProfile` JSON file. */
	readonly profilePath: string;
	/** Absolute `AEGIS_HOME`, outside the repository. */
	readonly aegisHome: string;
	readonly trustMode?: TrustMode;
	/** `aegis-mcp-proxy`, or an absolute path to its npm shim. */
	readonly command?: string;
	/** Refuses the config when the file on disk hashes to something else. */
	readonly expectedProfileSha256?: string;
}

export interface GeneratedClientConfig {
	readonly host: ClientHost;
	/** Where the host reads the document, relative to its config root. */
	readonly relativePath: string;
	readonly entryName: string;
	readonly profilePath: string;
	/** SHA-256 of the reviewed profile bytes at generation time. */
	readonly profileSha256: string;
	readonly document: {
		readonly mcpServers: Readonly<Record<string, ClientEntry>>;
	};
	/** `document` as pretty-printed JSON with a trailing newline. */
	readonly text: string;
}

export interface ClientEntry {
	readonly command: string;
	readonly args: readonly string[];
	readonly env: Readonly<Record<string, string>>;
	readonly disabled?: boolean;
	readonly autoApprove?: readonly string[];
}

function hasTraversal(path: string): boolean {
	return path.split(/[\\/]/).includes("..");
}

function isSafeAbsolutePath(path: unknown): path is string {
	return (
		typeof path === "string" &&
		path.length >= 1 &&
		path.length <= LIMITS.maxPathChars &&
		isAbsolute(path) &&
		!path.startsWith("-") &&
		!hasTraversal(path) &&
		!UNSAFE_VALUE.test(path)
	);
}

function isAllowedCommand(command: unknown): command is string {
	if (typeof command !== "string" || command.length === 0) {
		return false;
	}
	if (command === PROXY_BINARY) {
		return true;
	}
	if (!isAbsolute(command)) {
		return COMMAND_NAME.test(command);
	}
	return isSafeAbsolutePath(command) && COMMAND_NAME.test(basename(command));
}

function readProfileDigest(path: string): string {
	let bytes: Buffer;
	try {
		const stats = statSync(path);
		if (!stats.isFile() || stats.size > LIMITS.maxManifestBytes) {
			throw new ConfigGenerationError("PROFILE_UNREADABLE");
		}
		bytes = readFileSync(path);
	} catch (error) {
		if (error instanceof ConfigGenerationError) {
			throw error;
		}
		throw new ConfigGenerationError("PROFILE_UNREADABLE", { cause: error });
	}
	return createHash("sha256").update(bytes).digest("hex");
}

/**
 * Builds the MCP client config for one host. Every operand is validated
 * before anything is read or formatted: the entry name and the arguments are
 * data in a JSON array, never a command line, but the same characters the CLI
 * refuses are refused here so a config cannot smuggle them to a shell wrapper.
 */
export function generateClientConfig(
	input: ClientConfigInput,
): GeneratedClientConfig {
	if (!(CLIENT_HOSTS as readonly string[]).includes(input.host)) {
		throw new ConfigGenerationError("INVALID_HOST");
	}
	if (
		typeof input.serverId !== "string" ||
		!SERVER_ID_PATTERN.test(input.serverId)
	) {
		throw new ConfigGenerationError("INVALID_SERVER_ID");
	}
	if (!isSafeAbsolutePath(input.profilePath)) {
		throw new ConfigGenerationError("INVALID_PROFILE_PATH");
	}
	if (!isSafeAbsolutePath(input.aegisHome)) {
		throw new ConfigGenerationError("INVALID_HOME");
	}
	const command = input.command ?? PROXY_BINARY;
	if (!isAllowedCommand(command)) {
		throw new ConfigGenerationError("INVALID_COMMAND");
	}
	const trustMode = input.trustMode ?? "STRICT";
	if (!(TRUST_MODES as readonly string[]).includes(trustMode)) {
		throw new ConfigGenerationError("INVALID_TRUST_MODE");
	}
	const profileSha256 = readProfileDigest(input.profilePath);
	if (
		input.expectedProfileSha256 !== undefined &&
		input.expectedProfileSha256 !== profileSha256
	) {
		throw new ConfigGenerationError("PROFILE_PIN_MISMATCH");
	}
	const args = ["proxy", "--profile", input.profilePath];
	const parsed = parseArgv(args);
	if (!parsed.ok) {
		throw new ConfigGenerationError("INVALID_PROFILE_PATH");
	}
	const entry: ClientEntry = {
		command,
		args,
		env: { AEGIS_HOME: input.aegisHome, AEGIS_TRUST_MODE: trustMode },
		...(input.host === "kiro" ? { disabled: false, autoApprove: [] } : {}),
	};
	const entryName = `${ENTRY_PREFIX}${input.serverId}`;
	const document = { mcpServers: { [entryName]: entry } };
	return {
		host: input.host,
		relativePath: HOST_PATHS[input.host],
		entryName,
		profilePath: input.profilePath,
		profileSha256,
		document,
		text: `${JSON.stringify(document, null, 2)}\n`,
	};
}

export type ConfigIssueCode =
	| "NOT_JSON"
	| "MISSING_MCP_SERVERS"
	| "BAD_ENTRY_NAME"
	| "BAD_COMMAND"
	| "BAD_ARGS"
	| "MISSING_PROFILE_PIN"
	| "PROFILE_NOT_ABSOLUTE"
	| "PROFILE_PATH_MISMATCH"
	| "PROFILE_UNREADABLE"
	| "PROFILE_DIGEST_MISMATCH"
	| "BAD_ENV"
	| "UNKNOWN_FIELD"
	| "UNSAFE_AUTO_APPROVE"
	| "UNSAFE_VALUE";

export interface ConfigIssue {
	readonly code: ConfigIssueCode;
	readonly entry: string | null;
	readonly message: string;
}

export interface ExpectedPin {
	readonly profilePath?: string;
	readonly profileSha256?: string;
}

type Loose = { [key: string]: unknown };

function isLoose(value: unknown): value is Loose {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function checkEnv(
	env: unknown,
	issue: (code: ConfigIssueCode, message: string) => void,
): void {
	if (!isLoose(env)) {
		issue("BAD_ENV", "env must be an object");
		return;
	}
	for (const name of Object.keys(env)) {
		if (!(ENV_NAMES as readonly string[]).includes(name)) {
			issue("BAD_ENV", `env name ${name.slice(0, 32)} is not an AEGIS setting`);
		}
	}
	if (!isSafeAbsolutePath(env.AEGIS_HOME)) {
		issue("BAD_ENV", "AEGIS_HOME must be a safe absolute path");
	}
	if (
		typeof env.AEGIS_TRUST_MODE !== "string" ||
		!(TRUST_MODES as readonly string[]).includes(env.AEGIS_TRUST_MODE)
	) {
		issue("BAD_ENV", "AEGIS_TRUST_MODE must be STRICT, REVIEW or TOFU");
	}
}

function checkProfilePin(
	args: readonly unknown[],
	expected: ExpectedPin,
	issue: (code: ConfigIssueCode, message: string) => void,
): void {
	const strings = args.filter(
		(value): value is string => typeof value === "string",
	);
	const flag = strings.indexOf("--profile");
	if (flag < 0 || strings[flag + 1] === undefined) {
		issue("MISSING_PROFILE_PIN", "the entry does not pin a reviewed profile");
		return;
	}
	const path = strings[flag + 1] ?? "";
	if (!isAbsolute(path)) {
		issue("PROFILE_NOT_ABSOLUTE", "the pinned profile path must be absolute");
		return;
	}
	if (expected.profilePath !== undefined && expected.profilePath !== path) {
		issue("PROFILE_PATH_MISMATCH", "the entry pins a different profile file");
	}
	if (expected.profileSha256 !== undefined) {
		try {
			if (readProfileDigest(path) !== expected.profileSha256) {
				issue(
					"PROFILE_DIGEST_MISMATCH",
					"the profile file changed since the config was generated",
				);
			}
		} catch (error) {
			issue("PROFILE_UNREADABLE", describeFailure(error));
		}
	}
}

function checkEntry(
	host: ClientHost,
	name: string,
	entry: unknown,
	expected: ExpectedPin,
	issues: ConfigIssue[],
): void {
	const issue = (code: ConfigIssueCode, message: string): void => {
		issues.push({ code, entry: name, message });
	};
	if (!/^aegis-[A-Za-z0-9_-]{1,64}$/.test(name)) {
		issue("BAD_ENTRY_NAME", "entry names start with aegis- and stay plain");
	}
	if (!isLoose(entry)) {
		issue("BAD_ARGS", "entry must be an object");
		return;
	}
	const allowed = new Set(["command", "args", "env", ...HOST_EXTRA_KEYS[host]]);
	for (const key of Object.keys(entry)) {
		if (!allowed.has(key)) {
			issue(
				"UNKNOWN_FIELD",
				`field ${key.slice(0, 32)} is not used by ${host}`,
			);
		}
	}
	if (!isAllowedCommand(entry.command)) {
		issue("BAD_COMMAND", "command must be the aegis-mcp-proxy binary");
	}
	const args = entry.args;
	if (!Array.isArray(args) || !args.every((arg) => typeof arg === "string")) {
		issue("BAD_ARGS", "args must be an array of strings");
		return;
	}
	for (const arg of args as string[]) {
		if (UNSAFE_VALUE.test(arg)) {
			issue("UNSAFE_VALUE", "an argument carries a shell or control character");
		}
	}
	const parsed = parseArgv(args as string[]);
	if (!args.includes("--profile")) {
		checkProfilePin(args, expected, issue);
	} else if (!parsed.ok) {
		issue("BAD_ARGS", `the CLI refuses these arguments: ${parsed.reason}`);
	} else {
		if (parsed.command !== "proxy") {
			issue("BAD_ARGS", "the entry must run the proxy subcommand");
		}
		checkProfilePin(args, expected, issue);
	}
	checkEnv(entry.env, issue);
	if (host === "kiro") {
		const approve = entry.autoApprove;
		if (
			approve !== undefined &&
			!(Array.isArray(approve) && approve.length === 0)
		) {
			issue(
				"UNSAFE_AUTO_APPROVE",
				"authorization belongs to the signed policy, not to host auto-approval",
			);
		}
	}
}

/**
 * Checks a config document the way the host and the proxy will read it. An
 * empty result means the entry launches the real CLI with a pinned, absolute
 * profile and a closed set of environment names.
 */
export function validateClientConfig(
	host: ClientHost,
	text: string,
	expected: ExpectedPin = {},
): readonly ConfigIssue[] {
	const issues: ConfigIssue[] = [];
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch (error) {
		issues.push({
			code: "NOT_JSON",
			entry: null,
			message: describeFailure(error),
		});
		return issues;
	}
	if (!isLoose(parsed) || !isLoose(parsed.mcpServers)) {
		issues.push({
			code: "MISSING_MCP_SERVERS",
			entry: null,
			message: "the document has no mcpServers object",
		});
		return issues;
	}
	const names = Object.keys(parsed.mcpServers);
	if (names.length === 0) {
		issues.push({
			code: "MISSING_MCP_SERVERS",
			entry: null,
			message: "mcpServers has no entry",
		});
	}
	for (const name of names) {
		checkEntry(host, name, parsed.mcpServers[name], expected, issues);
	}
	return issues;
}
