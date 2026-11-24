import { describe, expect, it } from "vitest";
import type {
	Clock,
	JsonRpcId,
	JsonValue,
	RpcRequest,
} from "../../packages/core/src/contracts.js";
import {
	buildModernPost,
	type CatalogInvalidation,
	type DiscoverOutcome,
	decideModernEndpoint,
	decodeHeaderValue,
	discoverServer,
	encodeHeaderValue,
	filterForwardedHeaders,
	type HeaderInput,
	MODERN_ACCEPT,
	MODERN_REVISION,
	ModernError,
	type ModernErrorCode,
	type ModernHttpResponse,
	type ModernPost,
	ModernSubscription,
	type ModernTransport,
	mirrorToolHeaders,
	PROTOCOL_VERSION_META_KEY,
	projectToolCatalog,
	SUBSCRIPTION_MAX_MS,
	UNSUPPORTED_PROTOCOL_VERSION_CODE,
	validateModernHeaders,
} from "../../packages/core/src/modern.js";
import {
	isInputRequired,
	MRTR_LIMITS,
	type MrtrBinding,
	MrtrCoordinator,
	MrtrError,
	type MrtrErrorCode,
	mrtrBackoffMs,
} from "../../packages/core/src/mrtr.js";
import {
	RPC_ERROR_CODES,
	type RpcNotification,
	type RpcResponse,
} from "../../packages/core/src/wire.js";

const VERSION_KEY = "io.modelcontextprotocol/protocolVersion";
const SUBSCRIPTION_KEY = "io.modelcontextprotocol/subscriptionId";

function thrown(action: () => unknown): unknown {
	try {
		action();
	} catch (error) {
		return error;
	}
	throw new Error("expected the action to throw");
}

function modernError(action: () => unknown): ModernError {
	const error = thrown(action);
	if (!(error instanceof ModernError)) {
		throw new Error("expected a ModernError");
	}
	return error;
}

function modernCode(action: () => unknown): ModernErrorCode {
	return modernError(action).code;
}

function mrtrError(action: () => unknown): MrtrError {
	const error = thrown(action);
	if (!(error instanceof MrtrError)) {
		throw new Error("expected a MrtrError");
	}
	return error;
}

function mrtrCode(action: () => unknown): MrtrErrorCode {
	return mrtrError(action).code;
}

/** Case-insensitive lookup that mirrors how HTTP field names compare. */
function headerOf(headers: HeaderInput, name: string): string | undefined {
	const wanted = name.toLowerCase();
	for (const [key, value] of Object.entries(headers)) {
		if (key.toLowerCase() === wanted) {
			return value;
		}
	}
	return undefined;
}

function hasHeader(headers: HeaderInput, name: string): boolean {
	return headerOf(headers, name) !== undefined;
}

function request(
	id: JsonRpcId,
	method: string,
	params: { [key: string]: JsonValue } = {},
): RpcRequest {
	return { jsonrpc: "2.0", id, method, params };
}

function toolsCall(
	id: JsonRpcId,
	name: string,
	args: JsonValue = {},
): RpcRequest {
	return request(id, "tools/call", { name, arguments: args });
}

function post(input: Parameters<typeof buildModernPost>[0]): ModernPost {
	return buildModernPost(input);
}

/** Transport that answers from a queue and records every POST it receives. */
class ScriptedTransport implements ModernTransport {
	readonly sent: ModernPost[] = [];
	private readonly replies: ModernHttpResponse[];

	constructor(replies: ModernHttpResponse[]) {
		this.replies = [...replies];
	}

	async send(postRequest: ModernPost): Promise<ModernHttpResponse> {
		this.sent.push(postRequest);
		const reply = this.replies.shift();
		if (reply === undefined) {
			throw new Error("no scripted reply left");
		}
		return reply;
	}

	get methods(): string[] {
		return this.sent.map((entry) => entry.request.method);
	}
}

/** Controlled time source: only moves when the test advances it. */
class StepClock implements Clock {
	private elapsedMs = 0;
	private readonly baseMs = Date.parse("2026-11-24T00:00:00.000Z");

	advance(ms: number): void {
		this.elapsedMs += ms;
	}

	nowUtc(): string {
		return new Date(this.baseMs + this.elapsedMs).toISOString();
	}

	monotonicMs(): number {
		return this.elapsedMs;
	}
}

function jsonReply(status: number, body: JsonValue): ModernHttpResponse {
	return {
		status,
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify(body),
	};
}

function textReply(status: number, body: string): ModernHttpResponse {
	return { status, headers: {}, body };
}

function rpcFailure(
	id: JsonRpcId | null,
	code: number,
	message = "failure",
): JsonValue {
	return { jsonrpc: "2.0", id, error: { code, message } };
}

function discoverResult(id: JsonRpcId, supportedVersions: string[]): JsonValue {
	return {
		jsonrpc: "2.0",
		id,
		result: {
			resultType: "complete",
			supportedVersions,
			capabilities: { tools: {} },
			ttlMs: 60000,
			cacheScope: "private",
		},
	};
}

/* ------------------------------------------------------------------ */
/* Modern POST: metadata headers and body version                      */
/* ------------------------------------------------------------------ */

describe("05-02 modern POST construction", () => {
	it("sends Accept, protocol version header, Mcp-Method and Mcp-Name", () => {
		const built = post({ request: toolsCall(7, "echo", { text: "hi" }) });
		expect(built.method).toBe("POST");
		expect(headerOf(built.headers, "Accept")).toBe(
			"application/json, text/event-stream",
		);
		expect(MODERN_ACCEPT).toBe("application/json, text/event-stream");
		expect(headerOf(built.headers, "Content-Type")).toBe("application/json");
		expect(headerOf(built.headers, "MCP-Protocol-Version")).toBe("2026-07-28");
		expect(headerOf(built.headers, "Mcp-Method")).toBe("tools/call");
		expect(headerOf(built.headers, "Mcp-Name")).toBe("echo");
		expect(MODERN_REVISION).toBe("2026-07-28");
	});

	it("carries the protocol version in params._meta of the body", () => {
		const built = post({ request: toolsCall(7, "echo") });
		const body: unknown = JSON.parse(built.body);
		expect(body).toMatchObject({
			jsonrpc: "2.0",
			id: 7,
			method: "tools/call",
			params: { name: "echo", _meta: { [VERSION_KEY]: "2026-07-28" } },
		});
		expect(PROTOCOL_VERSION_META_KEY).toBe(VERSION_KEY);
		expect(built.request.params._meta).toEqual({ [VERSION_KEY]: "2026-07-28" });
	});

	it("does not mutate the caller's request and keeps extra _meta", () => {
		const original = request(1, "tools/call", {
			name: "echo",
			_meta: { "example/trace": "abc" },
		});
		const before = JSON.stringify(original);
		const built = post({
			request: original,
			clientMeta: { "io.modelcontextprotocol/clientInfo": { name: "c" } },
		});
		expect(JSON.stringify(original)).toBe(before);
		expect(built.request.params._meta).toEqual({
			"example/trace": "abc",
			"io.modelcontextprotocol/clientInfo": { name: "c" },
			[VERSION_KEY]: "2026-07-28",
		});
	});

	it("uses params.uri for resources/read and params.name for prompts/get", () => {
		const read = post({
			request: request(2, "resources/read", { uri: "file:///a/b.json" }),
		});
		expect(headerOf(read.headers, "Mcp-Name")).toBe("file:///a/b.json");
		const prompt = post({
			request: request(3, "prompts/get", { name: "greet" }),
		});
		expect(headerOf(prompt.headers, "Mcp-Name")).toBe("greet");
	});

	it("omits Mcp-Name for methods that carry neither name nor uri", () => {
		const list = post({
			request: request(4, "tools/list", { name: "stray", uri: "x://y" }),
		});
		expect(hasHeader(list.headers, "Mcp-Name")).toBe(false);
		expect(headerOf(list.headers, "Mcp-Method")).toBe("tools/list");
		const discover = post({ request: request(5, "server/discover") });
		expect(hasHeader(discover.headers, "Mcp-Name")).toBe(false);
	});

	it("rejects an applicable method without a usable name or uri", () => {
		expect(modernCode(() => post({ request: request(1, "tools/call") }))).toBe(
			"INVALID_REQUEST",
		);
		expect(
			modernCode(() =>
				post({ request: request(1, "resources/read", { uri: 5 }) }),
			),
		).toBe("INVALID_REQUEST");
		expect(
			modernCode(() =>
				post({ request: request(1, "prompts/get", { name: "" }) }),
			),
		).toBe("INVALID_REQUEST");
	});

	it("rejects caller metadata that disagrees with the modern revision", () => {
		const stale = request(1, "tools/call", {
			name: "echo",
			_meta: { [VERSION_KEY]: "2025-11-25" },
		});
		const error = modernError(() => post({ request: stale }));
		expect(error.code).toBe("HEADER_MISMATCH");
		expect(error.rpcCode).toBe(RPC_ERROR_CODES.HEADER_MISMATCH);
	});

	it("base64-encodes a non-ASCII name and validates it back", () => {
		const built = post({ request: toolsCall(1, "outil-\u00e9t\u00e9") });
		expect(headerOf(built.headers, "Mcp-Name")).toBe(
			`=?base64?${btoa("outil-\u00c3\u00a9t\u00c3\u00a9")}?=`,
		);
		const check = validateModernHeaders(built.headers, built.request);
		expect(check).toEqual({
			method: "tools/call",
			name: "outil-\u00e9t\u00e9",
		});
	});
});

/* ------------------------------------------------------------------ */
/* Header / body agreement                                             */
/* ------------------------------------------------------------------ */

function stampedCall(name = "echo"): ModernPost {
	return post({ request: toolsCall(1, name) });
}

function withHeaders(
	base: HeaderInput,
	changes: Record<string, string | null>,
): Record<string, string> {
	const next: Record<string, string> = {};
	for (const [key, value] of Object.entries(base)) {
		const replaced = Object.keys(changes).some(
			(name) => name.toLowerCase() === key.toLowerCase(),
		);
		if (!replaced) {
			next[key] = value;
		}
	}
	for (const [key, value] of Object.entries(changes)) {
		if (value !== null) {
			next[key] = value;
		}
	}
	return next;
}

describe("05-02 header and body agreement", () => {
	it("accepts any capitalization of header names", () => {
		const built = stampedCall();
		const shouty = withHeaders(built.headers, {
			"MCP-PROTOCOL-VERSION": "2026-07-28",
			"mcp-method": "tools/call",
			"mCp-NaMe": "echo",
		});
		expect(validateModernHeaders(shouty, built.request)).toEqual({
			method: "tools/call",
			name: "echo",
		});
	});

	it("compares header values case-sensitively", () => {
		const built = stampedCall();
		const method = modernError(() =>
			validateModernHeaders(
				withHeaders(built.headers, { "Mcp-Method": "Tools/Call" }),
				built.request,
			),
		);
		expect(method.code).toBe("HEADER_MISMATCH");
		expect(method.rpcCode).toBe(-32020);
		expect(
			modernCode(() =>
				validateModernHeaders(
					withHeaders(built.headers, { "Mcp-Name": "Echo" }),
					built.request,
				),
			),
		).toBe("HEADER_MISMATCH");
	});

	it("rejects a differing or missing version header", () => {
		const built = stampedCall();
		for (const version of ["2025-11-25", "2026-07-29", ""]) {
			expect(
				modernCode(() =>
					validateModernHeaders(
						withHeaders(built.headers, { "MCP-Protocol-Version": version }),
						built.request,
					),
				),
			).toBe("HEADER_MISMATCH");
		}
		expect(
			modernCode(() =>
				validateModernHeaders(
					withHeaders(built.headers, { "MCP-Protocol-Version": null }),
					built.request,
				),
			),
		).toBe("HEADER_MISMATCH");
	});

	it("rejects a body whose _meta version is absent or different", () => {
		const built = stampedCall();
		const noMeta = request(1, "tools/call", { name: "echo" });
		expect(modernCode(() => validateModernHeaders(built.headers, noMeta))).toBe(
			"HEADER_MISMATCH",
		);
		const other = request(1, "tools/call", {
			name: "echo",
			_meta: { [VERSION_KEY]: "2025-11-25" },
		});
		expect(modernCode(() => validateModernHeaders(built.headers, other))).toBe(
			"HEADER_MISMATCH",
		);
	});

	it("reports an agreed but non-modern version as unsupported", () => {
		const legacyBody = request(1, "tools/call", {
			name: "echo",
			_meta: { [VERSION_KEY]: "2025-11-25" },
		});
		const headers = {
			"MCP-Protocol-Version": "2025-11-25",
			"Mcp-Method": "tools/call",
			"Mcp-Name": "echo",
		};
		const error = modernError(() => validateModernHeaders(headers, legacyBody));
		expect(error.code).toBe("UNSUPPORTED_VERSION");
	});

	it("rejects a differing name or uri for every applicable method", () => {
		const cases: Array<[string, string, string]> = [
			["tools/call", "name", "echo"],
			["prompts/get", "name", "greet"],
			["resources/read", "uri", "file:///x"],
		];
		for (const [method, key, value] of cases) {
			const built = post({ request: request(1, method, { [key]: value }) });
			expect(validateModernHeaders(built.headers, built.request).name).toBe(
				value,
			);
			expect(
				modernCode(() =>
					validateModernHeaders(
						withHeaders(built.headers, { "Mcp-Name": `${value}x` }),
						built.request,
					),
				),
			).toBe("HEADER_MISMATCH");
			expect(
				modernCode(() =>
					validateModernHeaders(
						withHeaders(built.headers, { "Mcp-Name": null }),
						built.request,
					),
				),
			).toBe("HEADER_MISMATCH");
		}
	});

	it("rejects Mcp-Name on a method that has no name or uri", () => {
		const built = post({ request: request(1, "tools/list") });
		expect(
			modernCode(() =>
				validateModernHeaders(
					withHeaders(built.headers, { "Mcp-Name": "tools" }),
					built.request,
				),
			),
		).toBe("HEADER_MISMATCH");
	});

	it("rejects case-folded duplicate header names and injected values", () => {
		const built = stampedCall();
		const doubled = { ...built.headers, "mcp-method": "tools/call" };
		expect(
			modernCode(() => validateModernHeaders(doubled, built.request)),
		).toBe("INVALID_HEADER");
		for (const bad of [
			"echo\r\nX-Evil: 1",
			"echo\nx",
			"echo\u0000",
			"\u00e9",
		]) {
			expect(
				modernCode(() =>
					validateModernHeaders(
						withHeaders(built.headers, { "Mcp-Name": bad }),
						built.request,
					),
				),
			).toBe("INVALID_HEADER");
		}
	});
});

/* ------------------------------------------------------------------ */
/* =?base64?...?= sentinel                                             */
/* ------------------------------------------------------------------ */

describe("05-02 base64 sentinel codec", () => {
	it("matches the specification's encoding table", () => {
		const table: Array<[string, string]> = [
			["us-west1", "us-west1"],
			["Hello, \u4e16\u754c", "=?base64?SGVsbG8sIOS4lueVjA==?="],
			[" padded ", "=?base64?IHBhZGRlZCA=?="],
			["line1\nline2", "=?base64?bGluZTEKbGluZTI=?="],
			["=?base64?literal?=", "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="],
		];
		for (const [plain, encoded] of table) {
			expect(encodeHeaderValue(plain)).toBe(encoded);
			expect(decodeHeaderValue(encoded)).toBe(plain);
		}
	});

	it("round-trips awkward values including stacked sentinels", () => {
		const inner = "=?base64?SGk=?=";
		const values = [
			"",
			"a",
			"\t",
			"tab\there",
			"trail ",
			" lead",
			"\u{1f600}",
			"=?base64?x",
			"x?=",
			"=?BASE64?SGk=?=",
			inner,
			encodeHeaderValue(inner),
			encodeHeaderValue(encodeHeaderValue(inner)),
			"a\u0000b",
			"\u007f",
		];
		for (const value of values) {
			expect(decodeHeaderValue(encodeHeaderValue(value))).toBe(value);
		}
	});

	it("decodes exactly one layer of a stacked sentinel", () => {
		const stacked = `=?base64?${btoa("=?base64?SGk=?=")}?=`;
		expect(decodeHeaderValue(stacked)).toBe("=?base64?SGk=?=");
	});

	it("leaves wrong-case or partial markers as plain values", () => {
		for (const plain of [
			"=?BASE64?SGk=?=",
			"=?base64?SGk=",
			"SGk=?=",
			"=?base64?",
		]) {
			expect(decodeHeaderValue(plain)).toBe(plain);
		}
	});

	it("rejects malformed and non-canonical base64", () => {
		const bad = [
			"=?base64?@@@@?=",
			"=?base64?SGVsbG8?=",
			"=?base64?SGVsbG9=?=",
			"=?base64?SGVs bG8=?=",
			"=?base64?SGVsbG8=\n?=",
			"=?base64?SG-s?=",
			"=?base64?SG_s?=",
			"=?base64?SGVs=bG8=?=",
			"=?base64?S===?=",
			"=?base64?SGVsbG8==?=",
			"=?base64?=?=",
			"=?base64?/w==?=",
			"=?base64?gA==?=",
		];
		for (const value of bad) {
			const code = modernCode(() => decodeHeaderValue(value));
			expect(["INVALID_BASE64", "INVALID_HEADER"]).toContain(code);
		}
		expect(modernCode(() => decodeHeaderValue("=?base64?SGVsbG9=?="))).toBe(
			"INVALID_BASE64",
		);
		expect(modernCode(() => decodeHeaderValue("=?base64?/w==?="))).toBe(
			"INVALID_BASE64",
		);
	});

	it("rejects empty payloads and raw non-ASCII or control characters", () => {
		expect(modernCode(() => decodeHeaderValue("=?base64??="))).toBe(
			"INVALID_BASE64",
		);
		for (const raw of ["\u00e9", "a\u0001b", "a\r\nb", "x\u007f"]) {
			expect(modernCode(() => decodeHeaderValue(raw))).toBe("INVALID_HEADER");
		}
	});

	it("refuses to encode text with unpaired surrogates", () => {
		expect(modernCode(() => encodeHeaderValue("a\ud800b"))).toBe(
			"INVALID_HEADER",
		);
		expect(modernCode(() => encodeHeaderValue("\udc00"))).toBe(
			"INVALID_HEADER",
		);
	});
});

/* ------------------------------------------------------------------ */
/* x-mcp-header projection                                             */
/* ------------------------------------------------------------------ */

function tool(
	name: string,
	properties: { [key: string]: JsonValue },
	extra: { [key: string]: JsonValue } = {},
): JsonValue {
	return {
		name,
		description: `tool ${name}`,
		inputSchema: { type: "object", properties, ...extra },
	};
}

function annotated(type: JsonValue, header: JsonValue): JsonValue {
	return { type, "x-mcp-header": header };
}

/** Builds a schema from entries so a `then` keyword is not an object literal key. */
function schemaOf(entries: Array<[string, JsonValue]>): JsonValue {
	return Object.fromEntries(entries);
}

function projectOne(definition: JsonValue) {
	return projectToolCatalog([definition]);
}

describe("05-02 x-mcp-header projection", () => {
	it("mirrors primitive properties on static properties paths", () => {
		const projection = projectOne(
			tool("sql", {
				region: annotated("string", "Region"),
				limit: annotated("integer", "Limit"),
				dryRun: annotated("boolean", "Dry-Run"),
				query: { type: "string" },
				scope: {
					type: "object",
					properties: { tenant: annotated("string", "Tenant") },
				},
			}),
		);
		expect(projection.rejected).toEqual([]);
		expect(projection.tools).toHaveLength(1);
		const bindings = projection.bindings.get("sql") ?? [];
		expect(bindings.map((entry) => entry.headerName)).toEqual([
			"Mcp-Param-Region",
			"Mcp-Param-Limit",
			"Mcp-Param-Dry-Run",
			"Mcp-Param-Tenant",
		]);
		expect(bindings.map((entry) => entry.path)).toEqual([
			["region"],
			["limit"],
			["dryRun"],
			["scope", "tenant"],
		]);
		expect(bindings.map((entry) => entry.type)).toEqual([
			"string",
			"integer",
			"boolean",
			"string",
		]);
	});

	it("accepts a tool with no annotations and yields no bindings", () => {
		const projection = projectOne(tool("plain", { q: { type: "string" } }));
		expect(projection.tools).toHaveLength(1);
		expect(projection.bindings.get("plain")).toEqual([]);
	});

	it("treats a property named x-mcp-header and schema data as plain data", () => {
		const projection = projectOne(
			tool("odd", {
				"x-mcp-header": { type: "string" },
				mode: {
					type: "string",
					enum: ["a"],
					const: { "x-mcp-header": "Inside-Const" },
					default: { "x-mcp-header": "Inside-Default" },
				},
			}),
		);
		expect(projection.rejected).toEqual([]);
		expect(projection.bindings.get("odd")).toEqual([]);
	});

	it("rejects annotations outside a static properties chain", () => {
		const nested: JsonValue[] = [
			tool("items", {
				list: { type: "array", items: annotated("string", "A") },
			}),
			tool("anyof", {
				v: { anyOf: [annotated("string", "A"), { type: "integer" }] },
			}),
			tool("allof", { v: { allOf: [annotated("string", "A")] } }),
			tool("oneof", { v: { oneOf: [annotated("string", "A")] } }),
			tool("not", { v: { not: annotated("string", "A") } }),
			tool("cond", {
				v: schemaOf([
					["if", annotated("string", "A")],
					["then", {}],
				]),
			}),
			tool("then", {
				v: schemaOf([
					["if", {}],
					["then", annotated("string", "A")],
				]),
			}),
			tool("else", { v: { if: {}, else: annotated("string", "A") } }),
			tool("defs", {}, { $defs: { a: annotated("string", "A") } }),
			tool("addl", { v: { additionalProperties: annotated("string", "A") } }),
			tool("pattern", {
				v: { patternProperties: { x: annotated("string", "A") } },
			}),
			tool("prefix", { v: { prefixItems: [annotated("string", "A")] } }),
			tool("root", {}, { "x-mcp-header": "Root" }),
		];
		for (const definition of nested) {
			const projection = projectOne(definition);
			expect(projection.tools).toEqual([]);
			expect(projection.rejected).toHaveLength(1);
			expect(projection.rejected[0]?.code).toBe("INVALID_ANNOTATION");
		}
	});

	it("rejects unsupported property types and malformed header names", () => {
		const invalid: JsonValue[] = [
			annotated("number", "N"),
			annotated("object", "N"),
			annotated("array", "N"),
			annotated("null", "N"),
			annotated(["string", "null"], "N"),
			{ "x-mcp-header": "N" },
			annotated("string", ""),
			annotated("string", "has space"),
			annotated("string", "colon:name"),
			annotated("string", "line\nbreak"),
			annotated("string", "cr\rname"),
			annotated("string", "caf\u00e9"),
			annotated("string", "a/b"),
			annotated("string", 5),
			annotated("string", null),
			annotated("string", ["Region"]),
			annotated("string", "x".repeat(200)),
		];
		for (const property of invalid) {
			const projection = projectOne(tool("t", { p: property }));
			expect(projection.tools).toEqual([]);
			expect(projection.rejected[0]?.code).toBe("INVALID_ANNOTATION");
		}
	});

	it("rejects case-insensitively duplicate header names within a tool", () => {
		const projection = projectOne(
			tool("dup", {
				a: annotated("string", "Region"),
				b: annotated("string", "rEGION"),
			}),
		);
		expect(projection.tools).toEqual([]);
		expect(projection.rejected[0]?.code).toBe("INVALID_ANNOTATION");
	});

	it("rejects only the invalid tool and keeps valid siblings", () => {
		const projection = projectToolCatalog([
			tool("good-one", { region: annotated("string", "Region") }),
			tool("bad", { n: annotated("number", "N") }),
			tool("good-two", { flag: annotated("boolean", "Flag") }),
			"not a tool",
			{ description: "nameless", inputSchema: { type: "object" } },
		]);
		expect(projection.tools.map((entry) => entry.name)).toEqual([
			"good-one",
			"good-two",
		]);
		expect(projection.rejected.map((entry) => entry.index)).toEqual([1, 3, 4]);
		expect(projection.bindings.has("bad")).toBe(false);
		expect(projection.bindings.get("good-two")?.[0]?.headerName).toBe(
			"Mcp-Param-Flag",
		);
	});

	it("rejects a second tool that reuses an accepted name", () => {
		const projection = projectToolCatalog([
			tool("same", { a: annotated("string", "A") }),
			tool("same", { b: annotated("string", "B") }),
		]);
		expect(projection.tools).toHaveLength(1);
		expect(projection.rejected[0]?.index).toBe(1);
		expect(projection.bindings.get("same")?.[0]?.headerName).toBe(
			"Mcp-Param-A",
		);
	});

	it("never exposes input text in rejection reasons", () => {
		const secret = "SECRET-TOKEN-7f3a91";
		const projection = projectOne(
			tool(secret, { p: annotated("string", `${secret} bad`) }),
		);
		expect(JSON.stringify(projection.rejected[0]?.reason)).not.toContain(
			secret,
		);
	});
});

describe("05-02 header mirroring", () => {
	const bindings =
		projectOne(
			tool("sql", {
				region: annotated("string", "Region"),
				limit: annotated("integer", "Limit"),
				dryRun: annotated("boolean", "DryRun"),
				scope: {
					type: "object",
					properties: { tenant: annotated("string", "Tenant") },
				},
				toString: annotated("string", "Proto"),
			}),
		).bindings.get("sql") ?? [];

	it("converts primitive values and omits absent or null ones", () => {
		const mirrored = mirrorToolHeaders(bindings, {
			region: "us-west1",
			limit: -7,
			dryRun: false,
			scope: { tenant: null },
		});
		expect(mirrored).toEqual({
			"Mcp-Param-Region": "us-west1",
			"Mcp-Param-Limit": "-7",
			"Mcp-Param-DryRun": "false",
		});
		expect(mirrorToolHeaders(bindings, {})).toEqual({});
		expect(mirrorToolHeaders(bindings, null)).toEqual({});
	});

	it("reads nested static paths and ignores inherited properties", () => {
		const mirrored = mirrorToolHeaders(bindings, {
			scope: { tenant: "acme" },
		});
		expect(mirrored).toEqual({ "Mcp-Param-Tenant": "acme" });
		expect(hasHeader(mirrored, "Mcp-Param-Proto")).toBe(false);
	});

	it("base64-encodes values that are unsafe as plain header text", () => {
		const mirrored = mirrorToolHeaders(bindings, {
			region: "a\r\nX-Evil: 1",
			scope: { tenant: " padded " },
		});
		expect(mirrored["Mcp-Param-Region"]).toBe(
			`=?base64?${btoa("a\r\nX-Evil: 1")}?=`,
		);
		expect(mirrored["Mcp-Param-Tenant"]).toBe("=?base64?IHBhZGRlZCA=?=");
		for (const value of Object.values(mirrored)) {
			expect(value).not.toMatch(/[\r\n]/);
		}
	});

	it("rejects values whose type or range violates the annotation", () => {
		const bad: JsonValue[] = [
			{ region: 5 },
			{ limit: "7" },
			{ limit: 1.5 },
			{ limit: 2 ** 53 },
			{ dryRun: "true" },
			{ scope: { tenant: ["x"] } },
			{ region: { a: 1 } },
		];
		for (const args of bad) {
			expect(modernCode(() => mirrorToolHeaders(bindings, args))).toBe(
				"INVALID_REQUEST",
			);
		}
	});
});

/* ------------------------------------------------------------------ */
/* Forwarded headers and the endpoint gate                             */
/* ------------------------------------------------------------------ */

describe("05-02 forwarded headers and endpoint gate", () => {
	it("drops hop-by-hop, credential, adapter-owned and Mcp-* headers", () => {
		const kept = filterForwardedHeaders({
			Connection: "keep-alive, X-Hop",
			"Keep-Alive": "timeout=5",
			"X-Hop": "1",
			TE: "trailers",
			Upgrade: "websocket",
			"Transfer-Encoding": "chunked",
			"Proxy-Connection": "keep-alive",
			Authorization: "Bearer downstream-secret",
			"Proxy-Authorization": "Basic abc",
			Cookie: "a=b",
			Accept: "text/html",
			"Content-Type": "text/plain",
			Host: "evil.example",
			"Mcp-Method": "tools/list",
			"MCP-Protocol-Version": "2025-11-25",
			traceparent: "00-abc-def-01",
			"X-Request-Id": "r1",
		});
		expect(kept).toEqual({
			traceparent: "00-abc-def-01",
			"X-Request-Id": "r1",
		});
	});

	it("rejects ambiguous or malformed downstream headers", () => {
		expect(
			modernCode(() => filterForwardedHeaders({ "X-A": "1", "x-a": "2" })),
		).toBe("INVALID_HEADER");
		expect(
			modernCode(() => filterForwardedHeaders({ "X-A": "1\r\nX-B: 2" })),
		).toBe("INVALID_HEADER");
		expect(modernCode(() => filterForwardedHeaders({ "bad name": "1" }))).toBe(
			"INVALID_HEADER",
		);
	});

	it("never lets downstream headers reach or override the modern POST", () => {
		const built = post({
			request: toolsCall(1, "echo"),
			extraHeaders: {
				Authorization: "Bearer downstream-secret",
				Connection: "close",
				Accept: "text/html",
				"MCP-Protocol-Version": "1999-01-01",
				"X-Trace": "t-1",
			},
		});
		expect(hasHeader(built.headers, "Authorization")).toBe(false);
		expect(hasHeader(built.headers, "Connection")).toBe(false);
		expect(headerOf(built.headers, "Accept")).toBe(MODERN_ACCEPT);
		expect(headerOf(built.headers, "MCP-Protocol-Version")).toBe(
			MODERN_REVISION,
		);
		expect(headerOf(built.headers, "X-Trace")).toBe("t-1");
	});

	it("attaches mirrored parameter headers and refuses foreign ones", () => {
		const bindings =
			projectOne(
				tool("sql", { region: annotated("string", "Region") }),
			).bindings.get("sql") ?? [];
		const mirrored = mirrorToolHeaders(bindings, { region: "eu" });
		const built = post({
			request: toolsCall(1, "sql", { region: "eu" }),
			paramHeaders: mirrored,
		});
		expect(headerOf(built.headers, "Mcp-Param-Region")).toBe("eu");
		expect(
			modernCode(() =>
				post({
					request: toolsCall(1, "sql"),
					paramHeaders: { "X-Other": "1" },
				}),
			),
		).toBe("INVALID_HEADER");
		expect(
			modernCode(() =>
				post({
					request: toolsCall(1, "sql"),
					paramHeaders: { "Mcp-Param-A": "caf\u00e9" },
				}),
			),
		).toBe("INVALID_HEADER");
	});

	it("serves only POST on a modern endpoint and answers the rest with 405", () => {
		expect(decideModernEndpoint("POST")).toEqual({ kind: "accept" });
		for (const method of ["GET", "DELETE", "PUT", "OPTIONS", "HEAD", "post"]) {
			expect(decideModernEndpoint(method)).toEqual({
				kind: "reject",
				status: 405,
				headers: { Allow: "POST" },
			});
		}
	});
});

/* ------------------------------------------------------------------ */
/* server/discover and the no-downgrade rule                           */
/* ------------------------------------------------------------------ */

describe("05-02 server/discover", () => {
	it("probes with server/discover alone and never sends initialize", async () => {
		const transport = new ScriptedTransport([
			jsonReply(200, discoverResult(1, ["2026-07-28", "2025-11-25"])),
		]);
		const outcome: DiscoverOutcome = await discoverServer({
			transport,
			requestId: 1,
		});
		expect(outcome).toEqual({
			kind: "modern",
			supportedVersions: ["2026-07-28", "2025-11-25"],
			capabilities: { tools: {} },
			ttlMs: 60000,
			cacheScope: "private",
		});
		expect(transport.methods).toEqual(["server/discover"]);
		const sent = transport.sent[0];
		expect(sent).toBeDefined();
		if (sent === undefined) {
			return;
		}
		expect(headerOf(sent.headers, "Mcp-Method")).toBe("server/discover");
		expect(hasHeader(sent.headers, "Mcp-Name")).toBe(false);
		expect(headerOf(sent.headers, "MCP-Protocol-Version")).toBe("2026-07-28");
		expect(JSON.parse(sent.body)).toMatchObject({
			id: 1,
			method: "server/discover",
			params: { _meta: { [VERSION_KEY]: "2026-07-28" } },
		});
	});

	it("treats cache hints as untrusted and drops invalid ones", async () => {
		const transport = new ScriptedTransport([
			jsonReply(200, {
				jsonrpc: "2.0",
				id: 1,
				result: {
					resultType: "complete",
					supportedVersions: ["2026-07-28"],
					capabilities: {},
					ttlMs: -5,
					cacheScope: "server",
				},
			}),
		]);
		const outcome = await discoverServer({ transport, requestId: 1 });
		expect(outcome).toMatchObject({
			kind: "modern",
			ttlMs: null,
			cacheScope: null,
		});
	});

	it("refuses a server that does not list the modern version", async () => {
		const transport = new ScriptedTransport([
			jsonReply(200, discoverResult(1, ["2025-11-25"])),
		]);
		const outcome = await discoverServer({
			transport,
			requestId: 1,
			allowLegacyFallback: true,
		});
		expect(outcome).toMatchObject({
			kind: "refused",
			reason: "UNSUPPORTED_VERSION",
			supportedVersions: ["2025-11-25"],
		});
		expect(transport.sent).toHaveLength(1);
	});

	it("never falls back after a recognised failure, even when allowed", async () => {
		const cases: Array<[ModernHttpResponse, string]> = [
			[
				jsonReply(400, rpcFailure(null, RPC_ERROR_CODES.HEADER_MISMATCH)),
				"HEADER_MISMATCH",
			],
			[
				jsonReply(200, rpcFailure(1, RPC_ERROR_CODES.HEADER_MISMATCH)),
				"HEADER_MISMATCH",
			],
			[
				jsonReply(404, rpcFailure(null, RPC_ERROR_CODES.HEADER_MISMATCH)),
				"HEADER_MISMATCH",
			],
			[textReply(401, "denied"), "AUTHENTICATION"],
			[textReply(403, ""), "AUTHENTICATION"],
			[
				jsonReply(401, rpcFailure(null, RPC_ERROR_CODES.METHOD_NOT_FOUND)),
				"AUTHENTICATION",
			],
			[
				jsonReply(400, rpcFailure(null, UNSUPPORTED_PROTOCOL_VERSION_CODE)),
				"UNSUPPORTED_VERSION",
			],
			[jsonReply(400, rpcFailure(1, -32021)), "MISSING_CAPABILITY"],
		];
		for (const [reply, reason] of cases) {
			const transport = new ScriptedTransport([reply]);
			const outcome = await discoverServer({
				transport,
				requestId: 1,
				allowLegacyFallback: true,
			});
			expect(outcome).toMatchObject({ kind: "refused", reason });
			expect(transport.methods).toEqual(["server/discover"]);
		}
	});

	it("reports the versions an unsupported-version error advertises", async () => {
		const transport = new ScriptedTransport([
			jsonReply(400, {
				jsonrpc: "2.0",
				id: null,
				error: {
					code: UNSUPPORTED_PROTOCOL_VERSION_CODE,
					message: "unsupported",
					data: { supported: ["2025-11-25", "2024-11-05"], requested: "x" },
				},
			}),
		]);
		const outcome = await discoverServer({ transport, requestId: 1 });
		expect(outcome).toEqual({
			kind: "refused",
			reason: "UNSUPPORTED_VERSION",
			status: 400,
			rpcCode: UNSUPPORTED_PROTOCOL_VERSION_CODE,
			supportedVersions: ["2025-11-25", "2024-11-05"],
		});
	});

	it("allows a legacy attempt only for an unknown method and only on request", async () => {
		const unknown: ModernHttpResponse[] = [
			textReply(404, "not found"),
			textReply(405, ""),
			jsonReply(200, rpcFailure(1, RPC_ERROR_CODES.METHOD_NOT_FOUND)),
		];
		for (const reply of unknown) {
			const refusedByDefault = await discoverServer({
				transport: new ScriptedTransport([reply]),
				requestId: 1,
			});
			expect(refusedByDefault.kind).toBe("unavailable");
			const permitted = await discoverServer({
				transport: new ScriptedTransport([reply]),
				requestId: 1,
				allowLegacyFallback: true,
			});
			expect(permitted.kind).toBe("legacy_fallback");
		}
		for (const reply of [
			textReply(500, "boom"),
			textReply(429, ""),
			textReply(502, ""),
		]) {
			const outcome = await discoverServer({
				transport: new ScriptedTransport([reply]),
				requestId: 1,
				allowLegacyFallback: true,
			});
			expect(outcome).toEqual({ kind: "unavailable", status: reply.status });
		}
	});

	it("rejects replies that are not a valid discover answer", async () => {
		const bad: ModernHttpResponse[] = [
			jsonReply(200, discoverResult(2, ["2026-07-28"])),
			textReply(200, "not json"),
			textReply(200, ""),
			jsonReply(200, { jsonrpc: "2.0", id: 1, result: "text" }),
			jsonReply(200, {
				jsonrpc: "2.0",
				id: 1,
				result: {
					resultType: "input_required",
					supportedVersions: ["2026-07-28"],
					capabilities: {},
				},
			}),
			jsonReply(200, {
				jsonrpc: "2.0",
				id: 1,
				result: {
					resultType: "complete",
					supportedVersions: [],
					capabilities: {},
				},
			}),
			jsonReply(200, {
				jsonrpc: "2.0",
				id: 1,
				result: { resultType: "complete", supportedVersions: ["2026-07-28"] },
			}),
			jsonReply(200, {
				jsonrpc: "2.0",
				id: 1,
				result: {
					resultType: "complete",
					supportedVersions: Array.from(
						{ length: 17 },
						(_, index) => `v${index}`,
					),
					capabilities: {},
				},
			}),
			jsonReply(200, {
				jsonrpc: "2.0",
				id: 1,
				result: {
					resultType: "complete",
					supportedVersions: [5],
					capabilities: {},
				},
			}),
			{ status: 99, headers: {}, body: "{}" },
		];
		for (const reply of bad) {
			await expect(
				discoverServer({
					transport: new ScriptedTransport([reply]),
					requestId: 1,
				}),
			).rejects.toMatchObject({ code: "INVALID_RESPONSE" });
		}
	});

	it("lets a transport failure surface instead of hiding it", async () => {
		await expect(
			discoverServer({ transport: new ScriptedTransport([]), requestId: 1 }),
		).rejects.toThrow("no scripted reply left");
	});
});

/* ------------------------------------------------------------------ */
/* subscriptions/listen invalidation                                   */
/* ------------------------------------------------------------------ */

type SubscriptionOptions = ConstructorParameters<typeof ModernSubscription>[0];

function subscriptionHarness(
	notifications: SubscriptionOptions["notifications"] = {
		toolsListChanged: true,
		resourceSubscriptions: ["file:///a"],
	},
	maxMs?: number,
) {
	const clock = new StepClock();
	const subscription = new ModernSubscription({
		serverId: "srv-a",
		listenId: 1,
		clock,
		notifications,
		maxMs,
	});
	return { clock, subscription };
}

function streamNote(
	method: string,
	params: { [key: string]: JsonValue } = {},
	subscriptionId: JsonValue = 1,
): RpcNotification {
	return {
		jsonrpc: "2.0",
		method,
		params: { _meta: { [SUBSCRIPTION_KEY]: subscriptionId }, ...params },
	};
}

const ACK = "notifications/subscriptions/acknowledged";

function acknowledged(
	h: ReturnType<typeof subscriptionHarness>,
	honored: JsonValue = {
		toolsListChanged: true,
		resourceSubscriptions: ["file:///a"],
	},
): void {
	expect(
		h.subscription.ingest(streamNote(ACK, { notifications: honored }), "srv-a"),
	).toBeNull();
}

describe("05-02 subscription invalidation", () => {
	it("builds the listen request that names the requested filter", () => {
		const { subscription } = subscriptionHarness();
		const built = subscription.buildListenPost();
		expect(built.request.id).toBe(1);
		expect(built.request.method).toBe("subscriptions/listen");
		expect(built.request.params.notifications).toEqual({
			toolsListChanged: true,
			resourceSubscriptions: ["file:///a"],
		});
		expect(headerOf(built.headers, "Mcp-Method")).toBe("subscriptions/listen");
		expect(hasHeader(built.headers, "Mcp-Name")).toBe(false);
		expect(subscription.subscriptionId).toBe(1);
	});

	it("turns acknowledged notifications into catalog invalidations", () => {
		const h = subscriptionHarness();
		acknowledged(h);
		h.clock.advance(5);
		const tools: CatalogInvalidation | null = h.subscription.ingest(
			streamNote("notifications/tools/list_changed"),
			"srv-a",
		);
		expect(tools).toEqual({
			serverId: "srv-a",
			subscriptionId: 1,
			scope: "tools",
			uri: null,
			observedAtUtc: h.clock.nowUtc(),
		});
		const resource = h.subscription.ingest(
			streamNote("notifications/resources/updated", { uri: "file:///a" }),
			"srv-a",
		);
		expect(resource).toMatchObject({ scope: "resource", uri: "file:///a" });
		expect(h.subscription.isOpen()).toBe(true);
	});

	it("covers prompts and resources list changes when they were requested", () => {
		const h = subscriptionHarness({
			promptsListChanged: true,
			resourcesListChanged: true,
		});
		acknowledged(h, { promptsListChanged: true, resourcesListChanged: true });
		expect(
			h.subscription.ingest(
				streamNote("notifications/prompts/list_changed"),
				"srv-a",
			)?.scope,
		).toBe("prompts");
		expect(
			h.subscription.ingest(
				streamNote("notifications/resources/list_changed"),
				"srv-a",
			)?.scope,
		).toBe("resources");
	});

	it("ignores another subscription's or another server's notification", () => {
		const h = subscriptionHarness();
		acknowledged(h);
		for (const foreign of [2, "1", null]) {
			expect(
				modernCode(() =>
					h.subscription.ingest(
						streamNote("notifications/tools/list_changed", {}, foreign),
						"srv-a",
					),
				),
			).toBe("SUBSCRIPTION_MISMATCH");
		}
		const bare: RpcNotification = {
			jsonrpc: "2.0",
			method: "notifications/tools/list_changed",
			params: {},
		};
		expect(modernCode(() => h.subscription.ingest(bare, "srv-a"))).toBe(
			"SUBSCRIPTION_MISMATCH",
		);
		expect(
			modernCode(() =>
				h.subscription.ingest(
					streamNote("notifications/tools/list_changed"),
					"srv-b",
				),
			),
		).toBe("SUBSCRIPTION_MISMATCH");
		expect(h.subscription.isOpen()).toBe(true);
		expect(h.subscription.signal.aborted).toBe(false);
	});

	it("cancels the stream on a notification before the acknowledgment", () => {
		const h = subscriptionHarness();
		expect(
			modernCode(() =>
				h.subscription.ingest(
					streamNote("notifications/tools/list_changed"),
					"srv-a",
				),
			),
		).toBe("SUBSCRIPTION_VIOLATION");
		expect(h.subscription.isOpen()).toBe(false);
		expect(h.subscription.signal.aborted).toBe(true);
	});

	it("cancels the stream on anything the client did not ask for", () => {
		const unrequested: Array<[string, { [key: string]: JsonValue }]> = [
			["notifications/prompts/list_changed", {}],
			["notifications/resources/list_changed", {}],
			["notifications/resources/updated", { uri: "file:///other" }],
			["notifications/resources/updated", {}],
			["notifications/resources/updated", { uri: 5 }],
			["notifications/message", {}],
			[ACK, {}],
		];
		for (const [method, params] of unrequested) {
			const h = subscriptionHarness();
			acknowledged(h);
			expect(
				modernCode(() =>
					h.subscription.ingest(streamNote(method, params), "srv-a"),
				),
			).toBe("SUBSCRIPTION_VIOLATION");
			expect(h.subscription.signal.aborted).toBe(true);
		}
	});

	it("honours only the acknowledged subset and refuses a widened one", () => {
		const narrowed = subscriptionHarness({
			toolsListChanged: true,
			promptsListChanged: true,
		});
		acknowledged(narrowed, { toolsListChanged: true });
		expect(
			narrowed.subscription.ingest(
				streamNote("notifications/tools/list_changed"),
				"srv-a",
			)?.scope,
		).toBe("tools");
		expect(
			modernCode(() =>
				narrowed.subscription.ingest(
					streamNote("notifications/prompts/list_changed"),
					"srv-a",
				),
			),
		).toBe("SUBSCRIPTION_VIOLATION");

		const widened = subscriptionHarness({ toolsListChanged: true });
		expect(
			modernCode(() =>
				widened.subscription.ingest(
					streamNote(ACK, {
						notifications: { toolsListChanged: true, promptsListChanged: true },
					}),
					"srv-a",
				),
			),
		).toBe("SUBSCRIPTION_VIOLATION");
		expect(widened.subscription.signal.aborted).toBe(true);

		const malformed = subscriptionHarness();
		expect(
			modernCode(() =>
				malformed.subscription.ingest(
					streamNote(ACK, { notifications: { toolsListChanged: "yes" } }),
					"srv-a",
				),
			),
		).toBe("SUBSCRIPTION_VIOLATION");
	});

	it("ends gracefully when the listen request is answered", () => {
		const h = subscriptionHarness();
		acknowledged(h);
		const wrong: RpcResponse = { jsonrpc: "2.0", id: 9, result: {} };
		expect(modernCode(() => h.subscription.ingest(wrong, "srv-a"))).toBe(
			"SUBSCRIPTION_MISMATCH",
		);
		expect(h.subscription.isOpen()).toBe(true);
		const ended: RpcResponse = {
			jsonrpc: "2.0",
			id: 1,
			result: { resultType: "complete", _meta: { [SUBSCRIPTION_KEY]: 1 } },
		};
		expect(h.subscription.ingest(ended, "srv-a")).toBeNull();
		expect(h.subscription.isOpen()).toBe(false);
		expect(h.subscription.signal.aborted).toBe(true);
		expect(
			modernCode(() =>
				h.subscription.ingest(
					streamNote("notifications/tools/list_changed"),
					"srv-a",
				),
			),
		).toBe("SUBSCRIPTION_CLOSED");
	});

	it("expires after 30 minutes and cancels the stream", () => {
		const h = subscriptionHarness();
		acknowledged(h);
		h.clock.advance(SUBSCRIPTION_MAX_MS - 1);
		expect(h.subscription.isOpen()).toBe(true);
		h.clock.advance(1);
		expect(
			modernCode(() =>
				h.subscription.ingest(
					streamNote("notifications/tools/list_changed"),
					"srv-a",
				),
			),
		).toBe("SUBSCRIPTION_CLOSED");
		expect(h.subscription.signal.aborted).toBe(true);
		expect(h.subscription.isOpen()).toBe(false);
	});

	it("honours a shorter lifetime and close is idempotent", () => {
		const h = subscriptionHarness(undefined, 1000);
		h.clock.advance(999);
		expect(h.subscription.isOpen()).toBe(true);
		h.clock.advance(1);
		expect(h.subscription.isOpen()).toBe(false);
		h.subscription.close();
		h.subscription.close();
		expect(h.subscription.signal.aborted).toBe(true);
	});

	it("rejects invalid subscription options", () => {
		const clock = new StepClock();
		const base = {
			serverId: "srv-a",
			listenId: 1,
			clock,
			notifications: { toolsListChanged: true },
		};
		const invalid: SubscriptionOptions[] = [
			{ ...base, serverId: "" },
			{ ...base, listenId: 1.5 },
			{ ...base, listenId: "" },
			{ ...base, maxMs: 0 },
			{ ...base, maxMs: SUBSCRIPTION_MAX_MS + 1 },
			{ ...base, maxMs: 1.5 },
			{
				...base,
				notifications: {
					resourceSubscriptions: Array.from(
						{ length: 65 },
						(_, i) => `file:///${i}`,
					),
				},
			},
			{ ...base, notifications: { resourceSubscriptions: [""] } },
		];
		for (const options of invalid) {
			expect(modernCode(() => new ModernSubscription(options))).toBe(
				"INVALID_OPTIONS",
			);
		}
	});
});

/* ------------------------------------------------------------------ */
/* MRTR                                                                */
/* ------------------------------------------------------------------ */

const SHA = "a".repeat(64);

function binding(overrides: Partial<MrtrBinding> = {}): MrtrBinding {
	return {
		contextId: "ctx-1",
		serverId: "srv-a",
		method: "tools/call",
		name: "echo",
		argumentsSha256: SHA,
		...overrides,
	};
}

function mrtrHarness(mintRetry?: () => JsonRpcId) {
	const clock = new StepClock();
	let nextRetry = 100;
	let nextContinuation = 0;
	const coordinator = new MrtrCoordinator({
		clock,
		mintRequestId:
			mintRetry ??
			(() => {
				nextRetry += 1;
				return nextRetry;
			}),
		mintContinuationId: () => {
			nextContinuation += 1;
			return `cont-${nextContinuation}`;
		},
	});
	return { clock, coordinator };
}

type Harness = ReturnType<typeof mrtrHarness>;
type InputOutcome = Extract<
	ReturnType<MrtrCoordinator["receive"]>,
	{ kind: "input_required" }
>;

function inputRequired(
	id: JsonRpcId,
	inputs: JsonValue | null,
	state: JsonValue | null,
): RpcResponse {
	const result: { [key: string]: JsonValue } = { resultType: "input_required" };
	if (inputs !== null) {
		result.inputRequests = inputs;
	}
	if (state !== null) {
		result.requestState = state;
	}
	return { jsonrpc: "2.0", id, result };
}

function completed(id: JsonRpcId): RpcResponse {
	return {
		jsonrpc: "2.0",
		id,
		result: { resultType: "complete", content: [{ type: "text", text: "ok" }] },
	};
}

function elicit(message = "name?"): JsonValue {
	return {
		method: "elicitation/create",
		params: {
			mode: "form",
			message,
			requestedSchema: { type: "object", properties: {} },
		},
	};
}

const ANSWER: JsonValue = { action: "accept", content: { name: "x" } };

function expectInput(
	outcome: ReturnType<MrtrCoordinator["receive"]>,
): InputOutcome {
	if (outcome.kind !== "input_required") {
		throw new Error("expected input_required");
	}
	return outcome;
}

function startAndAsk(
	h: Harness,
	inputs: JsonValue | null,
	state: string | null,
	requestId: JsonRpcId = 1,
	bound: MrtrBinding = binding(),
): { id: string; outcome: InputOutcome } {
	const started = h.coordinator.start(bound, requestId);
	const outcome = expectInput(
		h.coordinator.receive(
			started.continuationId,
			inputRequired(requestId, inputs, state),
		),
	);
	return { id: started.continuationId, outcome };
}

/** Waits out the backoff, then retries with the given answers. */
function retryNow(
	h: Harness,
	id: string,
	answers: { [key: string]: JsonValue } = {},
	bound: MrtrBinding = binding(),
) {
	h.clock.advance(MRTR_LIMITS.backoffMaxMs);
	return h.coordinator.prepareRetry(id, bound, answers);
}

describe("05-02 MRTR round trip", () => {
	it("retries with a fresh id and restores the original id on the final reply", () => {
		const h = mrtrHarness();
		const { id, outcome } = startAndAsk(h, { a: elicit() }, "state-1");
		expect(outcome.mustNotCache).toBe(true);
		expect(outcome.retryAfterMs).toBe(mrtrBackoffMs(1));
		expect(outcome.inputRequests).toEqual({ a: elicit() });
		expect(outcome.continuation).toMatchObject({
			continuationId: id,
			contextId: "ctx-1",
			serverId: "srv-a",
			originalRequestId: 1,
			currentRequestId: 1,
			method: "tools/call",
			name: "echo",
			argumentsSha256: SHA,
			inputIds: ["a"],
			requestState: "state-1",
			round: 1,
			expiresAtUtc: "2026-11-24T00:02:00.000Z",
		});
		const retry = retryNow(h, id, { a: ANSWER });
		expect(retry.requestId).toBe(101);
		expect(retry.requestId).not.toBe(1);
		expect(retry.mustNotCache).toBe(true);
		expect(retry.fields).toEqual({
			inputResponses: { a: ANSWER },
			requestState: "state-1",
		});
		expect(retry.continuation).toMatchObject({
			originalRequestId: 1,
			currentRequestId: 101,
			round: 1,
		});
		const done = h.coordinator.receive(id, completed(101));
		expect(done.kind).toBe("complete");
		if (done.kind === "complete") {
			expect(done.response).toEqual(completed(1));
			expect(done.mustNotCache).toBe(true);
		}
		expect(h.coordinator.size).toBe(0);
	});

	it("supports tools/call, prompts/get and resources/read", () => {
		const methods: Array<[string, string]> = [
			["tools/call", "echo"],
			["prompts/get", "greet"],
			["resources/read", "file:///a/b.json"],
		];
		for (const [method, name] of methods) {
			const h = mrtrHarness();
			const bound = binding({ method, name });
			const { id } = startAndAsk(h, { q: elicit() }, "s", 7, bound);
			const retry = retryNow(h, id, { q: ANSWER }, bound);
			expect(retry.requestId).not.toBe(7);
			const done = h.coordinator.receive(id, completed(retry.requestId));
			expect(done.kind).toBe("complete");
		}
	});

	it("refuses methods that may not return input_required", () => {
		const h = mrtrHarness();
		for (const method of [
			"tools/list",
			"resources/list",
			"initialize",
			"server/discover",
			"",
		]) {
			expect(mrtrCode(() => h.coordinator.start(binding({ method }), 1))).toBe(
				"METHOD_NOT_SUPPORTED",
			);
		}
		expect(h.coordinator.size).toBe(0);
		expect(isInputRequired(inputRequired(1, { a: elicit() }, null))).toBe(true);
		expect(isInputRequired(completed(1))).toBe(false);
		expect(
			isInputRequired({
				jsonrpc: "2.0",
				id: 1,
				error: { code: -32603, message: "x" },
			}),
		).toBe(false);
	});

	it("completes without a retry and reports a plain reply as cacheable", () => {
		const h = mrtrHarness();
		const started = h.coordinator.start(binding(), 5);
		const done = h.coordinator.receive(started.continuationId, completed(5));
		expect(done).toMatchObject({ kind: "complete", mustNotCache: false });
		expect(h.coordinator.size).toBe(0);
	});

	it("passes an upstream error through with the original id", () => {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, { a: elicit() }, "s");
		const retry = retryNow(h, id, { a: ANSWER });
		const failure: RpcResponse = {
			jsonrpc: "2.0",
			id: retry.requestId,
			error: { code: -32603, message: "boom" },
		};
		const done = h.coordinator.receive(id, failure);
		expect(done).toMatchObject({
			kind: "complete",
			response: { id: 1, error: { code: -32603, message: "boom" } },
		});
		expect(h.coordinator.size).toBe(0);
	});

	it("continues across rounds and tracks the round number", () => {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, { a: elicit() }, "s1");
		const first = retryNow(h, id, { a: ANSWER });
		const second = expectInput(
			h.coordinator.receive(
				id,
				inputRequired(first.requestId, { b: elicit("again") }, "s2"),
			),
		);
		expect(second.continuation).toMatchObject({
			round: 2,
			inputIds: ["b"],
			requestState: "s2",
			originalRequestId: 1,
			currentRequestId: first.requestId,
		});
		expect(second.retryAfterMs).toBe(mrtrBackoffMs(2));
		const next = retryNow(h, id, { b: ANSWER });
		expect(new Set([1, first.requestId, next.requestId]).size).toBe(3);
		expect(next.fields.requestState).toBe("s2");
	});
});

describe("05-02 MRTR requestState is opaque", () => {
	it("echoes any state byte for byte", () => {
		const states = [
			"",
			" padded ",
			"\t",
			'{"a":1}',
			"=?base64?SGk=?=",
			"AEAD+/==",
			"e\u0301\u200b\u{1f600}",
			"line\r\nbreak",
			"\u0000",
			"a".repeat(1000),
		];
		for (const state of states) {
			const h = mrtrHarness();
			const { id, outcome } = startAndAsk(h, null, state);
			expect(outcome.continuation.requestState).toBe(state);
			const retry = retryNow(h, id);
			expect(retry.fields.requestState).toBe(state);
			expect("inputResponses" in retry.fields).toBe(false);
		}
	});

	it("sends no requestState when the server sent none", () => {
		const h = mrtrHarness();
		const { id, outcome } = startAndAsk(h, { a: elicit() }, null);
		expect(outcome.continuation.requestState).toBeNull();
		const retry = retryNow(h, id, { a: ANSWER });
		expect("requestState" in retry.fields).toBe(false);
	});

	it("keeps an empty state present and distinct from an absent one", () => {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, { a: elicit() }, "");
		const retry = retryNow(h, id, { a: ANSWER });
		expect(retry.fields.requestState).toBe("");
	});

	it("caps the state at 64 KiB measured in bytes", () => {
		expect(MRTR_LIMITS.maxStateBytes).toBe(65536);
		const fits = ["a".repeat(65536), "\u00e9".repeat(32768)];
		for (const state of fits) {
			const h = mrtrHarness();
			expect(startAndAsk(h, null, state).outcome.continuation.round).toBe(1);
		}
		for (const state of ["a".repeat(65537), "\u00e9".repeat(32769)]) {
			const h = mrtrHarness();
			const started = h.coordinator.start(binding(), 1);
			expect(
				mrtrCode(() =>
					h.coordinator.receive(
						started.continuationId,
						inputRequired(1, null, state),
					),
				),
			).toBe("STATE_TOO_LARGE");
			expect(
				mrtrCode(() => h.coordinator.inspect(started.continuationId)),
			).toBe("UNKNOWN_CONTINUATION");
		}
	});

	it("rejects a state that is not a string", () => {
		const h = mrtrHarness();
		const started = h.coordinator.start(binding(), 1);
		expect(
			mrtrCode(() =>
				h.coordinator.receive(
					started.continuationId,
					inputRequired(1, null, 5),
				),
			),
		).toBe("INVALID_RESULT");
	});
});

describe("05-02 MRTR inputRequests", () => {
	function receiveBad(inputs: JsonValue | null, state: string | null) {
		const h = mrtrHarness();
		const started = h.coordinator.start(binding(), 1);
		return mrtrCode(() =>
			h.coordinator.receive(
				started.continuationId,
				inputRequired(1, inputs, state),
			),
		);
	}

	it("requires a map, not an array", () => {
		expect(receiveBad([elicit()], null)).toBe("INVALID_RESULT");
		expect(receiveBad("a", "s")).toBe("INVALID_RESULT");
		expect(receiveBad(5, "s")).toBe("INVALID_RESULT");
		expect(receiveBad(null, null)).toBe("INVALID_RESULT");
		expect(receiveBad({}, null)).toBe("INVALID_RESULT");
	});

	it("accepts a state-only round and an empty map next to a state", () => {
		const h = mrtrHarness();
		expect(startAndAsk(h, null, "s").outcome.continuation.inputIds).toEqual([]);
		const g = mrtrHarness();
		expect(startAndAsk(g, {}, "s").outcome.continuation.inputIds).toEqual([]);
	});

	it("caps inputs at 8 per round", () => {
		expect(MRTR_LIMITS.maxInputsPerRound).toBe(8);
		const entries = (count: number) =>
			Object.fromEntries(
				Array.from({ length: count }, (_, index) => [`i${index}`, elicit()]),
			);
		const h = mrtrHarness();
		expect(
			startAndAsk(h, entries(8), null).outcome.continuation.inputIds,
		).toHaveLength(8);
		expect(receiveBad(entries(9), null)).toBe("TOO_MANY_INPUTS");
	});

	it("rejects malformed or unknown input requests", () => {
		expect(receiveBad({ a: "text" }, null)).toBe("INVALID_RESULT");
		expect(receiveBad({ a: [] }, null)).toBe("INVALID_RESULT");
		expect(receiveBad({ a: {} }, null)).toBe("INVALID_RESULT");
		expect(receiveBad({ a: { method: "tools/call" } }, null)).toBe(
			"INVALID_RESULT",
		);
		expect(
			receiveBad({ a: { method: "elicitation/create", params: [] } }, null),
		).toBe("INVALID_RESULT");
		expect(receiveBad({ "": elicit() }, null)).toBe("INVALID_RESULT");
	});

	it("accepts sampling and roots requests", () => {
		const h = mrtrHarness();
		const { outcome } = startAndAsk(
			h,
			{
				s: { method: "sampling/createMessage", params: { maxTokens: 10 } },
				r: { method: "roots/list" },
			},
			null,
		);
		expect(outcome.continuation.inputIds).toEqual(["s", "r"]);
	});
});

describe("05-02 MRTR exact input validation", () => {
	function asked() {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, { a: elicit(), b: elicit() }, "s");
		h.clock.advance(MRTR_LIMITS.backoffMaxMs);
		return { h, id };
	}

	it("rejects missing, unknown and extra ids and stays retriable", () => {
		const { h, id } = asked();
		const attempt = (answers: { [key: string]: JsonValue }) =>
			mrtrCode(() => h.coordinator.prepareRetry(id, binding(), answers));
		expect(attempt({ a: ANSWER })).toBe("MISSING_INPUT");
		expect(attempt({})).toBe("MISSING_INPUT");
		expect(attempt({ a: ANSWER, b: ANSWER, c: ANSWER })).toBe("UNKNOWN_INPUT");
		expect(attempt({ a: ANSWER, c: ANSWER })).toBe("UNKNOWN_INPUT");
		expect(attempt({ a: ANSWER, b: "text" })).toBe("INVALID_INPUT_RESPONSE");
		expect(attempt({ a: ANSWER, b: [] })).toBe("INVALID_INPUT_RESPONSE");
		const retry = h.coordinator.prepareRetry(id, binding(), {
			b: ANSWER,
			a: ANSWER,
		});
		expect(Object.keys(retry.fields.inputResponses ?? {}).sort()).toEqual([
			"a",
			"b",
		]);
	});

	it("rejects answers when nothing was requested", () => {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, null, "s");
		h.clock.advance(MRTR_LIMITS.backoffMaxMs);
		expect(
			mrtrCode(() => h.coordinator.prepareRetry(id, binding(), { x: ANSWER })),
		).toBe("EXTRA_INPUT");
	});

	it("binds the retry to the original invocation, context and server", () => {
		const { h, id } = asked();
		const answers = { a: ANSWER, b: ANSWER };
		const changes: Array<Partial<MrtrBinding>> = [
			{ contextId: "ctx-2" },
			{ serverId: "srv-b" },
			{ method: "prompts/get" },
			{ name: "other" },
			{ argumentsSha256: "b".repeat(64) },
		];
		for (const change of changes) {
			expect(
				mrtrCode(() =>
					h.coordinator.prepareRetry(id, binding(change), answers),
				),
			).toBe("BINDING_MISMATCH");
		}
		expect(h.coordinator.prepareRetry(id, binding(), answers).requestId).toBe(
			101,
		);
	});

	it("rejects invalid bindings and request ids at start", () => {
		const h = mrtrHarness();
		const invalid: MrtrBinding[] = [
			binding({ contextId: "" }),
			binding({ serverId: "" }),
			binding({ name: "" }),
			binding({ argumentsSha256: "A".repeat(64) }),
			binding({ argumentsSha256: "a".repeat(63) }),
			binding({ argumentsSha256: "" }),
		];
		for (const bound of invalid) {
			expect(mrtrCode(() => h.coordinator.start(bound, 1))).toBe(
				"INVALID_BINDING",
			);
		}
		expect(mrtrCode(() => h.coordinator.start(binding(), 1.5))).toBe(
			"INVALID_BINDING",
		);
		expect(mrtrCode(() => h.coordinator.start(binding(), ""))).toBe(
			"INVALID_BINDING",
		);
	});
});

describe("05-02 MRTR backoff and caps", () => {
	it("doubles the backoff per round up to a cap", () => {
		expect([1, 2, 3, 4].map((round) => mrtrBackoffMs(round))).toEqual([
			250, 500, 1000, 2000,
		]);
		expect(mrtrCode(() => mrtrBackoffMs(0))).toBe("INVALID_OPTIONS");
		expect(mrtrCode(() => mrtrBackoffMs(1.5))).toBe("INVALID_OPTIONS");
		expect(mrtrCode(() => mrtrBackoffMs(Number.NaN))).toBe("INVALID_OPTIONS");
		expect(mrtrCode(() => mrtrBackoffMs(5))).toBe("ROUND_LIMIT");
		expect(MRTR_LIMITS.backoffMaxMs).toBeGreaterThanOrEqual(mrtrBackoffMs(4));
	});

	it("refuses a retry before the backoff has elapsed", () => {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, null, "s");
		const early = mrtrError(() => h.coordinator.prepareRetry(id, binding()));
		expect(early.code).toBe("BACKOFF_ACTIVE");
		expect(early.retryAfterMs).toBe(250);
		h.clock.advance(249);
		expect(
			mrtrError(() => h.coordinator.prepareRetry(id, binding())).retryAfterMs,
		).toBe(1);
		h.clock.advance(1);
		expect(h.coordinator.prepareRetry(id, binding()).requestId).toBe(101);
	});

	it("allows four rounds and stops the fifth", () => {
		expect(MRTR_LIMITS.maxRounds).toBe(4);
		const h = mrtrHarness();
		const { id } = startAndAsk(h, null, "s1");
		let current: JsonRpcId = 1;
		for (let round = 2; round <= 4; round += 1) {
			current = retryNow(h, id).requestId;
			const next = expectInput(
				h.coordinator.receive(id, inputRequired(current, null, `s${round}`)),
			);
			expect(next.continuation.round).toBe(round);
			expect(next.retryAfterMs).toBe(mrtrBackoffMs(round));
		}
		current = retryNow(h, id).requestId;
		expect(
			mrtrCode(() =>
				h.coordinator.receive(id, inputRequired(current, null, "s5")),
			),
		).toBe("ROUND_LIMIT");
		expect(mrtrCode(() => h.coordinator.inspect(id))).toBe(
			"UNKNOWN_CONTINUATION",
		);
	});

	it("stops a server that repeats the same state and inputs", () => {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, null, "same");
		const retry = retryNow(h, id);
		expect(
			mrtrCode(() =>
				h.coordinator.receive(id, inputRequired(retry.requestId, null, "same")),
			),
		).toBe("LOOP_DETECTED");
		expect(mrtrCode(() => h.coordinator.inspect(id))).toBe(
			"UNKNOWN_CONTINUATION",
		);

		const g = mrtrHarness();
		const asked = startAndAsk(g, { a: elicit() }, "same");
		const again = retryNow(g, asked.id, { a: ANSWER });
		expect(
			mrtrCode(() =>
				g.coordinator.receive(
					asked.id,
					inputRequired(again.requestId, { a: elicit("changed") }, "same"),
				),
			),
		).toBe("LOOP_DETECTED");
	});

	it("lets a changed state or changed inputs continue", () => {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, { a: elicit() }, "s1");
		const retry = retryNow(h, id, { a: ANSWER });
		const next = expectInput(
			h.coordinator.receive(
				id,
				inputRequired(retry.requestId, { a: elicit() }, "s2"),
			),
		);
		expect(next.continuation.round).toBe(2);
	});
});

describe("05-02 MRTR ids, isolation and lifetime", () => {
	it("never reuses the original id for a retry", () => {
		const h = mrtrHarness(() => 1);
		const { id } = startAndAsk(h, null, "s");
		h.clock.advance(MRTR_LIMITS.backoffMaxMs);
		expect(mrtrCode(() => h.coordinator.prepareRetry(id, binding()))).toBe(
			"ID_REUSED",
		);
		expect(h.coordinator.inspect(id).currentRequestId).toBe(1);
	});

	it("never reuses an earlier retry id or another continuation's live id", () => {
		const h = mrtrHarness(() => 50);
		const first = startAndAsk(h, null, "s1", 1);
		const retry = retryNow(h, first.id);
		expect(retry.requestId).toBe(50);
		h.coordinator.receive(first.id, inputRequired(50, null, "s2"));
		h.clock.advance(MRTR_LIMITS.backoffMaxMs);
		expect(
			mrtrCode(() => h.coordinator.prepareRetry(first.id, binding())),
		).toBe("ID_REUSED");

		const g = mrtrHarness(() => 9);
		const a = startAndAsk(g, null, "s", 1);
		g.coordinator.start(binding({ name: "other" }), 9);
		g.clock.advance(MRTR_LIMITS.backoffMaxMs);
		expect(mrtrCode(() => g.coordinator.prepareRetry(a.id, binding()))).toBe(
			"ID_REUSED",
		);
	});

	it("rejects a request id that is already in flight", () => {
		const h = mrtrHarness();
		h.coordinator.start(binding(), 1);
		expect(mrtrCode(() => h.coordinator.start(binding(), 1))).toBe("ID_REUSED");
		expect(h.coordinator.start(binding(), "1").originalRequestId).toBe("1");
	});

	it("rejects a reply that carries a stale or unrelated id", () => {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, null, "s");
		const retry = retryNow(h, id);
		for (const stale of [1, 999, "101"]) {
			expect(mrtrCode(() => h.coordinator.receive(id, completed(stale)))).toBe(
				"RESPONSE_ID_MISMATCH",
			);
		}
		expect(h.coordinator.inspect(id).currentRequestId).toBe(retry.requestId);
		expect(h.coordinator.receive(id, completed(retry.requestId)).kind).toBe(
			"complete",
		);
	});

	it("rejects a replayed reply while waiting for input", () => {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, null, "s");
		expect(
			mrtrCode(() => h.coordinator.receive(id, inputRequired(1, null, "s"))),
		).toBe("INVALID_STATE");
		expect(mrtrCode(() => h.coordinator.receive(id, completed(1)))).toBe(
			"INVALID_STATE",
		);
		expect(h.coordinator.inspect(id).round).toBe(1);
	});

	it("allows one retry in flight per continuation", () => {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, null, "s");
		retryNow(h, id);
		expect(mrtrCode(() => h.coordinator.prepareRetry(id, binding()))).toBe(
			"CONCURRENT_RETRY",
		);
		expect(h.coordinator.inspect(id).currentRequestId).toBe(101);
	});

	it("isolates the state of concurrent continuations", () => {
		const h = mrtrHarness();
		const a = startAndAsk(h, { a: elicit() }, "state-A", 1);
		const b = startAndAsk(
			h,
			{ b: elicit() },
			"state-B",
			2,
			binding({ name: "other" }),
		);
		expect(a.id).not.toBe(b.id);
		expect(h.coordinator.size).toBe(2);
		const retryA = retryNow(h, a.id, { a: ANSWER });
		expect(retryA.fields.requestState).toBe("state-A");
		expect(h.coordinator.inspect(b.id)).toMatchObject({
			requestState: "state-B",
			currentRequestId: 2,
			inputIds: ["b"],
		});
		expect(
			mrtrCode(() =>
				h.coordinator.prepareRetry(b.id, binding(), { b: ANSWER }),
			),
		).toBe("BINDING_MISMATCH");
		const retryB = retryNow(h, b.id, { b: ANSWER }, binding({ name: "other" }));
		expect(retryB.fields.requestState).toBe("state-B");
		expect(
			mrtrCode(() => h.coordinator.receive(b.id, completed(retryA.requestId))),
		).toBe("RESPONSE_ID_MISMATCH");
		expect(h.coordinator.receive(a.id, completed(retryA.requestId)).kind).toBe(
			"complete",
		);
		expect(h.coordinator.inspect(b.id).currentRequestId).toBe(retryB.requestId);
	});

	it("rejects an unknown or cancelled continuation", () => {
		const h = mrtrHarness();
		expect(mrtrCode(() => h.coordinator.inspect("nope"))).toBe(
			"UNKNOWN_CONTINUATION",
		);
		expect(mrtrCode(() => h.coordinator.cancel("nope"))).toBe(
			"UNKNOWN_CONTINUATION",
		);
		expect(mrtrCode(() => h.coordinator.prepareRetry("nope", binding()))).toBe(
			"UNKNOWN_CONTINUATION",
		);
		expect(mrtrCode(() => h.coordinator.receive("nope", completed(1)))).toBe(
			"UNKNOWN_CONTINUATION",
		);
		const { id } = startAndAsk(h, null, "s");
		h.coordinator.cancel(id);
		expect(mrtrCode(() => h.coordinator.inspect(id))).toBe(
			"UNKNOWN_CONTINUATION",
		);
		expect(h.coordinator.start(binding(), 1).continuationId).not.toBe(id);
	});

	it("expires 120 seconds after the start", () => {
		expect(MRTR_LIMITS.ttlMs).toBe(120000);
		const h = mrtrHarness();
		const { id } = startAndAsk(h, null, "s");
		h.clock.advance(MRTR_LIMITS.ttlMs - 1);
		expect(h.coordinator.inspect(id).round).toBe(1);
		h.clock.advance(1);
		expect(mrtrCode(() => h.coordinator.inspect(id))).toBe("EXPIRED");
		expect(mrtrCode(() => h.coordinator.inspect(id))).toBe(
			"UNKNOWN_CONTINUATION",
		);
		expect(h.coordinator.size).toBe(0);
	});

	it("refuses to retry or accept a reply after expiry", () => {
		const h = mrtrHarness();
		const waiting = startAndAsk(h, null, "s");
		const flying = h.coordinator.start(binding({ name: "other" }), 2);
		h.clock.advance(MRTR_LIMITS.ttlMs);
		expect(
			mrtrCode(() => h.coordinator.prepareRetry(waiting.id, binding())),
		).toBe("EXPIRED");
		expect(
			mrtrCode(() =>
				h.coordinator.receive(flying.continuationId, completed(2)),
			),
		).toBe("EXPIRED");
	});

	it("does not renew the lifetime on later rounds", () => {
		const h = mrtrHarness();
		const { id } = startAndAsk(h, null, "s1");
		h.clock.advance(MRTR_LIMITS.ttlMs - 1000);
		const retry = h.coordinator.prepareRetry(id, binding());
		h.coordinator.receive(id, inputRequired(retry.requestId, null, "s2"));
		h.clock.advance(1000);
		expect(mrtrCode(() => h.coordinator.inspect(id))).toBe("EXPIRED");
	});

	it("bounds the number of live continuations", () => {
		const h = mrtrHarness();
		for (let index = 1; index <= MRTR_LIMITS.maxActive; index += 1) {
			h.coordinator.start(binding(), index);
		}
		expect(mrtrCode(() => h.coordinator.start(binding(), 100000))).toBe(
			"CAPACITY",
		);
		h.clock.advance(MRTR_LIMITS.ttlMs);
		expect(h.coordinator.start(binding(), 100000).round).toBe(0);
	});

	it("hands out copies so callers cannot alter stored state", () => {
		const h = mrtrHarness();
		const { id, outcome } = startAndAsk(h, { a: elicit() }, "s");
		outcome.continuation.inputIds.push("forged");
		const view = h.coordinator.inspect(id);
		view.inputIds.length = 0;
		expect(h.coordinator.inspect(id).inputIds).toEqual(["a"]);
		const retry = retryNow(h, id, { a: ANSWER });
		expect(Object.keys(retry.fields.inputResponses ?? {})).toEqual(["a"]);
	});

	it("keeps the injected clock and id mint as the only dependencies", () => {
		const h = mrtrHarness();
		const started = h.coordinator.start(binding(), 1);
		expect(started).toMatchObject({
			round: 0,
			inputIds: [],
			requestState: null,
			originalRequestId: 1,
			currentRequestId: 1,
			expiresAtUtc: "2026-11-24T00:02:00.000Z",
		});
	});
});
