import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
	LIMITS,
	validateCatalogSnapshot,
} from "../../packages/core/src/artifacts.js";
import {
	canonicalBytes,
	parseBounded,
	sha256,
} from "../../packages/core/src/canonical.js";
import type { JsonValue } from "../../packages/core/src/contracts.js";
import {
	aggregateCatalog,
	assertStableRefetch,
	CatalogError,
	type CatalogFetchPage,
	matchesApprovedCatalog,
	projectRawPage,
	RAW_PAGE_PROJECTION,
} from "../../packages/core/src/manifest.js";

const AUTH_A = "a".repeat(64);
const AUTH_B = "b".repeat(64);
const RECEIVED = "2026-07-28T00:00:00.000Z";
const HEX64 = /^[0-9a-f]{64}$/;

interface FixtureOptions {
	name?: string;
	description?: string;
	required?: string[];
	ext?: JsonValue;
	ttlMs?: number;
	responseId?: number | string;
	traceparent?: string;
	envelopeExtra?: JsonValue;
	toolOrder?: "forward" | "reversed";
}

function readTool(o: FixtureOptions): JsonValue {
	return {
		name: o.name ?? "read_file",
		description: o.description ?? "Read a file",
		inputSchema: {
			type: "object",
			properties: { path: { type: "string" }, mode: { enum: ["r", "rb"] } },
			required: o.required ?? ["path", "mode"],
			"x-unknown": { keep: true },
			$ref: "https://example.invalid/schema.json",
		},
		annotations: { readOnlyHint: true },
		_meta: { "x/authorization": o.ext ?? { scope: "read" } },
	};
}

function writeTool(): JsonValue {
	return {
		name: "write_file",
		description: "Write a file",
		inputSchema: {
			type: "object",
			properties: { path: { type: "string" } },
			additionalProperties: false,
		},
		annotations: { destructiveHint: true },
	};
}

function searchTool(): JsonValue {
	return {
		name: "search",
		description: "Search",
		inputSchema: { type: "object", properties: { q: { type: "string" } } },
	};
}

function envelope(
	id: number | string,
	tools: JsonValue[],
	extra: { [key: string]: JsonValue },
): JsonValue {
	return {
		jsonrpc: "2.0",
		id,
		result: {
			resultType: "complete",
			tools,
			ttlMs: 60000,
			cacheScope: "private",
			...extra,
		},
	};
}

function twoPages(o: FixtureOptions = {}): CatalogFetchPage[] {
	const first = envelope(
		o.responseId ?? 7,
		o.toolOrder === "reversed"
			? [writeTool(), readTool(o)]
			: [readTool(o), writeTool()],
		{
			nextCursor: "cursor-1",
			ttlMs: o.ttlMs ?? 60000,
			_meta: { traceparent: o.traceparent ?? "00-aaaa-bbbb-01" },
		},
	);
	if (o.envelopeExtra !== undefined && typeof first === "object") {
		(first as { [key: string]: JsonValue })["x-gateway"] = o.envelopeExtra;
	}
	return [
		{ requestCursor: null, authFingerprint: AUTH_A, response: first },
		{
			requestCursor: "cursor-1",
			authFingerprint: AUTH_A,
			response: envelope(8, [searchTool()], { ttlMs: o.ttlMs ?? 60000 }),
		},
	];
}

function input(pages: readonly CatalogFetchPage[]) {
	return {
		serverId: "srv-a",
		protocolVersion: "2026-07-28" as const,
		receivedAtUtc: RECEIVED,
		pages,
	};
}

function named(name: string): JsonValue {
	return { name, description: name, inputSchema: { type: "object" } };
}

/** `count` pages chained by cursors `p1..`, one uniquely named tool each. */
function chain(count: number): CatalogFetchPage[] {
	const pages: CatalogFetchPage[] = [];
	for (let index = 0; index < count; index += 1) {
		const last = index === count - 1;
		pages.push({
			requestCursor: index === 0 ? null : `p${index}`,
			authFingerprint: AUTH_A,
			response: envelope(
				index + 1,
				[named(`tool-${index}`)],
				last ? {} : { nextCursor: `p${index + 1}` },
			),
		});
	}
	return pages;
}

async function codeOf(work: Promise<unknown>): Promise<string> {
	try {
		await work;
	} catch (error) {
		if (error instanceof CatalogError) {
			return error.code;
		}
		throw error;
	}
	return "NO_ERROR";
}

function codeOfSync(work: () => unknown): string {
	try {
		work();
	} catch (error) {
		if (error instanceof CatalogError) {
			return error.code;
		}
		throw error;
	}
	return "NO_ERROR";
}

async function digestOf(value: JsonValue): Promise<string> {
	return sha256(canonicalBytes(value));
}

describe("06-01 canonical catalog aggregation", () => {
	it("aggregates cursor-linked pages into a valid local snapshot", async () => {
		const pages = twoPages();
		const before = structuredClone(pages);
		const result = await aggregateCatalog(input(pages));

		expect(validateCatalogSnapshot(result.snapshot).ok).toBe(true);
		expect(result.snapshot.catalogVersion).toBe(1);
		expect(result.snapshot.serverId).toBe("srv-a");
		expect(result.snapshot.protocolVersion).toBe("2026-07-28");
		expect(result.snapshot.authFingerprint).toBe(AUTH_A);
		expect(result.snapshot.receivedAtUtc).toBe(RECEIVED);
		expect(result.manifestDigest).toMatch(HEX64);
		expect(result.effectiveSchemaDigest).toMatch(HEX64);
		expect(result.manifestDigest).not.toBe(result.effectiveSchemaDigest);
		expect(result.acceptedNames).toEqual(["read_file", "write_file", "search"]);
		expect(result.snapshot.effectiveTools).toHaveLength(3);
		// The caller's pages are never mutated and the snapshot keeps raw pages whole.
		expect(pages).toEqual(before);
		expect(result.snapshot.rawPages).toEqual(pages.map((p) => p.response));
		expect(result.snapshot.rawPages[0]).not.toBe(pages[0]?.response);
	});

	it("hashes the JCS of the documented raw projection and nothing else", async () => {
		const result = await aggregateCatalog(input(twoPages()));
		const expected = await digestOf([
			{
				result: {
					resultType: "complete",
					tools: [readTool({}), writeTool()],
					ttlMs: 60000,
					cacheScope: "private",
					nextCursor: "cursor-1",
				},
			},
			{
				result: {
					resultType: "complete",
					tools: [searchTool()],
					ttlMs: 60000,
					cacheScope: "private",
				},
			},
		]);
		expect(result.manifestDigest).toBe(expected);
		expect(RAW_PAGE_PROJECTION.envelopeKeys).toEqual(["jsonrpc", "id"]);
		expect(RAW_PAGE_PROJECTION.resultTraceMetaKeys).toEqual([
			"traceparent",
			"tracestate",
			"baggage",
		]);
	});

	it("ignores only the response id, jsonrpc marker and result trace metadata", async () => {
		const base = await aggregateCatalog(input(twoPages()));
		const variant = await aggregateCatalog(
			input(twoPages({ responseId: "req-99", traceparent: "00-cccc-dddd-00" })),
		);
		expect(variant.manifestDigest).toBe(base.manifestDigest);
		expect(variant.effectiveSchemaDigest).toBe(base.effectiveSchemaDigest);

		const projected = projectRawPage(twoPages()[0]?.response ?? null);
		expect(JSON.stringify(projected)).not.toContain("traceparent");
		expect(JSON.stringify(projected)).not.toContain('"jsonrpc"');
		expect(JSON.stringify(projected)).not.toContain('"id"');

		// Unknown envelope fields and tool-level metadata are never treated as transport.
		const extra = await aggregateCatalog(
			input(twoPages({ envelopeExtra: { authorization: "admin" } })),
		);
		expect(extra.manifestDigest).not.toBe(base.manifestDigest);
	});

	it("keeps an empty-but-original _meta and non-trace _meta keys", () => {
		const kept = projectRawPage({
			jsonrpc: "2.0",
			id: 1,
			result: {
				tools: [],
				_meta: { "x/keep": 1, tracestate: "a=b", baggage: "k=v" },
			},
		});
		expect(kept).toEqual({ result: { tools: [], _meta: { "x/keep": 1 } } });
		const empty = projectRawPage({
			jsonrpc: "2.0",
			id: 1,
			result: { tools: [], _meta: {} },
		});
		expect(empty).toEqual({ result: { tools: [], _meta: {} } });
		const stripped = projectRawPage({
			jsonrpc: "2.0",
			id: 1,
			result: { tools: [], _meta: { traceparent: "x" } },
		});
		expect(stripped).toEqual({ result: { tools: [] } });
	});

	it("is stable under whitespace and object key order but not array order", async () => {
		const compact = JSON.stringify({
			jsonrpc: "2.0",
			id: 1,
			result: {
				tools: [
					{ name: "a", inputSchema: { type: "object", required: ["x", "y"] } },
				],
			},
		});
		const reordered = `
		{ "result" : { "tools" : [ { "inputSchema" : { "required" : [ "x" , "y" ] ,
		  "type" : "object" } , "name" : "a" } ] } , "id" : 1 , "jsonrpc" : "2.0" }`;
		const swapped = JSON.stringify({
			jsonrpc: "2.0",
			id: 1,
			result: {
				tools: [
					{ name: "a", inputSchema: { type: "object", required: ["y", "x"] } },
				],
			},
		});
		const digest = async (text: string) =>
			(
				await aggregateCatalog(
					input([
						{
							requestCursor: null,
							authFingerprint: AUTH_A,
							response: parseBounded(text, LIMITS.maxManifestBytes),
						},
					]),
				)
			).manifestDigest;
		expect(await digest(reordered)).toBe(await digest(compact));
		expect(await digest(swapped)).not.toBe(await digest(compact));
	});

	it("changes both digests for any security-bearing semantic edit", async () => {
		const base = await aggregateCatalog(input(twoPages()));
		const variants: FixtureOptions[] = [
			{ name: "read_filе" },
			{ name: "read_file\u0301" },
			{ description: "Read a file." },
			{ required: ["mode", "path"] },
			{ required: ["path"] },
			{ ext: { scope: "admin" } },
			{ toolOrder: "reversed" },
		];
		for (const variant of variants) {
			const changed = await aggregateCatalog(input(twoPages(variant)));
			expect(changed.manifestDigest, JSON.stringify(variant)).not.toBe(
				base.manifestDigest,
			);
			expect(changed.effectiveSchemaDigest, JSON.stringify(variant)).not.toBe(
				base.effectiveSchemaDigest,
			);
		}
	});

	it("never merges Unicode lookalikes or NFC/NFD-equivalent names", async () => {
		const pages: CatalogFetchPage[] = [
			{
				requestCursor: null,
				authFingerprint: AUTH_A,
				response: envelope(
					1,
					[named("caf\u00e9"), named("cafe\u0301"), named("cаt"), named("cat")],
					{},
				),
			},
		];
		const result = await aggregateCatalog(input(pages));
		expect(result.acceptedNames).toEqual([
			"caf\u00e9",
			"cafe\u0301",
			"cаt",
			"cat",
		]);
		expect(result.snapshot.rawPages).toEqual(pages.map((p) => p.response));
	});

	it("keeps opaque authorization-looking extension fields intact in raw and effective views", async () => {
		const ext: JsonValue = {
			scope: "read",
			grants: ["fs:*"],
			nested: { admin: false },
		};
		const result = await aggregateCatalog(input(twoPages({ ext })));
		const rawFirst = result.snapshot.rawPages[0] as {
			result: { tools: { _meta: { [k: string]: JsonValue } }[] };
		};
		expect(rawFirst.result.tools[0]?._meta["x/authorization"]).toEqual(ext);
		expect(
			(
				result.snapshot.effectiveTools[0] as {
					_meta: { [k: string]: JsonValue };
				}
			)._meta["x/authorization"],
		).toEqual(ext);
	});

	it("builds the effective digest from accepted tools without editing raw schemas", async () => {
		const full = await aggregateCatalog(input(twoPages()));
		const limited = await aggregateCatalog({
			...input(twoPages()),
			quarantinedNames: ["write_file"],
		});
		expect(limited.manifestDigest).toBe(full.manifestDigest);
		expect(limited.effectiveSchemaDigest).not.toBe(full.effectiveSchemaDigest);
		expect(limited.acceptedNames).toEqual(["read_file", "search"]);
		expect(limited.quarantinedNames).toEqual(["write_file"]);
		expect(limited.snapshot.effectiveTools).toEqual([
			readTool({}),
			searchTool(),
		]);
		expect(limited.snapshot.rawPages).toEqual(full.snapshot.rawPages);
		expect(limited.effectiveSchemaDigest).toBe(
			await digestOf({
				projection: "aegis-effective-tools-v1",
				tools: [readTool({}), searchTool()],
			}),
		);
		// x-unknown and $ref survive projection untouched.
		const schema = (
			limited.snapshot.effectiveTools[0] as {
				inputSchema: { [k: string]: JsonValue };
			}
		).inputSchema;
		expect(schema["x-unknown"]).toEqual({ keep: true });
		expect(schema.$ref).toBe("https://example.invalid/schema.json");
	});

	it("rejects a quarantine name that is not in the catalog", async () => {
		expect(
			await codeOf(
				aggregateCatalog({ ...input(twoPages()), quarantinedNames: ["ghost"] }),
			),
		).toBe("UNKNOWN_QUARANTINE");
	});

	it("stores cache hints as an untrusted observation that cannot approve content", async () => {
		const approved = await aggregateCatalog(input(twoPages()));
		expect(approved.cacheObservation.trust).toBe("UNTRUSTED_OBSERVATION");
		expect(approved.cacheObservation.ttlMs).toBe(60000);
		expect(approved.cacheObservation.cacheScope).toBe("private");
		expect(approved.cacheObservation.flags).toEqual([]);

		const longer = await aggregateCatalog(input(twoPages({ ttlMs: 3600000 })));
		expect(longer.cacheObservation.ttlMs).toBe(3600000);
		// A TTL-only change cannot be passed off as the approved catalog.
		expect(matchesApprovedCatalog(approved, longer)).toBe(false);
		expect(matchesApprovedCatalog(approved, approved)).toBe(true);
		expect(
			matchesApprovedCatalog(
				{
					manifestDigest: approved.manifestDigest,
					effectiveSchemaDigest: approved.effectiveSchemaDigest,
				},
				await aggregateCatalog(input(twoPages())),
			),
		).toBe(true);
	});

	it("flags absent or invalid hints and takes the conservative minimum", async () => {
		const pages: CatalogFetchPage[] = [
			{
				requestCursor: null,
				authFingerprint: AUTH_A,
				response: {
					jsonrpc: "2.0",
					id: 1,
					result: {
						tools: [named("a")],
						nextCursor: "n",
						ttlMs: -5,
						cacheScope: "server",
					},
				},
			},
			{
				requestCursor: "n",
				authFingerprint: AUTH_A,
				response: { jsonrpc: "2.0", id: 2, result: { tools: [named("b")] } },
			},
		];
		const result = await aggregateCatalog(input(pages));
		expect(result.cacheObservation.ttlMs).toBe(0);
		expect(result.cacheObservation.cacheScope).toBe("private");
		expect(result.cacheObservation.flags).toEqual([
			"TTL_INVALID",
			"SCOPE_INVALID",
			"TTL_ABSENT",
			"SCOPE_ABSENT",
		]);
		expect(result.snapshot.ttlMs).toBe(0);
	});

	it("accepts the documented limits exactly", async () => {
		const sixtyFour = await aggregateCatalog(
			input(chain(LIMITS.maxCatalogPages)),
		);
		expect(sixtyFour.snapshot.rawPages).toHaveLength(64);

		const half = (offset: number, cursor: boolean): CatalogFetchPage => ({
			requestCursor: cursor ? "half" : null,
			authFingerprint: AUTH_A,
			response: envelope(
				offset,
				Array.from({ length: 500 }, (_, i) => named(`t-${offset}-${i}`)),
				cursor ? {} : { nextCursor: "half" },
			),
		});
		const thousand = await aggregateCatalog(
			input([half(1, false), half(2, true)]),
		);
		expect(thousand.snapshot.effectiveTools).toHaveLength(
			LIMITS.maxCatalogEntries,
		);
	});

	it("rejects more than 64 pages and more than 1000 entries", async () => {
		expect(await codeOf(aggregateCatalog(input(chain(65))))).toBe(
			"TOO_MANY_PAGES",
		);
		const big = (cursor: boolean, count: number): CatalogFetchPage => ({
			requestCursor: cursor ? "half" : null,
			authFingerprint: AUTH_A,
			response: envelope(
				cursor ? 2 : 1,
				Array.from({ length: count }, (_, i) => named(`t-${cursor}-${i}`)),
				cursor ? {} : { nextCursor: "half" },
			),
		});
		expect(
			await codeOf(aggregateCatalog(input([big(false, 500), big(true, 501)]))),
		).toBe("TOO_MANY_ENTRIES");
	});

	it("rejects a catalog above the manifest byte cap", async () => {
		const pages: CatalogFetchPage[] = [
			{
				requestCursor: null,
				authFingerprint: AUTH_A,
				response: envelope(
					1,
					[
						{
							name: "huge",
							description: "a".repeat(LIMITS.maxManifestBytes + 1),
						},
					],
					{},
				),
			},
		];
		expect(await codeOf(aggregateCatalog(input(pages)))).toBe(
			"CATALOG_TOO_LARGE",
		);
	});

	it("rejects duplicate names within and across pages", async () => {
		const across = twoPages();
		across[1] = {
			requestCursor: "cursor-1",
			authFingerprint: AUTH_A,
			response: envelope(8, [readTool({})], {}),
		};
		expect(await codeOf(aggregateCatalog(input(across)))).toBe(
			"DUPLICATE_NAME",
		);
		const within: CatalogFetchPage[] = [
			{
				requestCursor: null,
				authFingerprint: AUTH_A,
				response: envelope(1, [named("x"), named("x")], {}),
			},
		];
		expect(await codeOf(aggregateCatalog(input(within)))).toBe(
			"DUPLICATE_NAME",
		);
	});

	it("rejects repeated or cycling cursors", async () => {
		const cycle = chain(3);
		cycle[2] = {
			requestCursor: "p2",
			authFingerprint: AUTH_A,
			response: envelope(3, [named("tool-2")], { nextCursor: "p1" }),
		};
		expect(await codeOf(aggregateCatalog(input(cycle)))).toBe(
			"REPEATED_CURSOR",
		);
		const self: CatalogFetchPage[] = [
			{
				requestCursor: null,
				authFingerprint: AUTH_A,
				response: envelope(1, [named("a")], { nextCursor: "same" }),
			},
			{
				requestCursor: "same",
				authFingerprint: AUTH_A,
				response: envelope(2, [named("b")], { nextCursor: "same" }),
			},
		];
		expect(await codeOf(aggregateCatalog(input(self)))).toBe("REPEATED_CURSOR");
	});

	it("rejects gaps, swapped cursors, an unfinished chain and a non-initial first page", async () => {
		const swapped = chain(3);
		swapped[1] = {
			...(swapped[1] as CatalogFetchPage),
			requestCursor: "other",
		};
		expect(await codeOf(aggregateCatalog(input(swapped)))).toBe("PAGE_GAP");
		const unfinished = chain(3).slice(0, 2);
		expect(await codeOf(aggregateCatalog(input(unfinished)))).toBe("PAGE_GAP");
		const skipped = chain(3).filter((_, index) => index !== 1);
		expect(await codeOf(aggregateCatalog(input(skipped)))).toBe("PAGE_GAP");
		const midStart = chain(2).slice(1);
		expect(await codeOf(aggregateCatalog(input(midStart)))).toBe("PAGE_GAP");
		expect(await codeOf(aggregateCatalog(input([])))).toBe("NO_PAGES");
	});

	it("rejects changing auth fingerprint or cache scope across pages", async () => {
		const auth = twoPages();
		auth[1] = { ...(auth[1] as CatalogFetchPage), authFingerprint: AUTH_B };
		expect(await codeOf(aggregateCatalog(input(auth)))).toBe(
			"AUTH_SCOPE_CHANGED",
		);
		const scope = twoPages();
		scope[1] = {
			requestCursor: "cursor-1",
			authFingerprint: AUTH_A,
			response: envelope(8, [searchTool()], { cacheScope: "public" }),
		};
		expect(await codeOf(aggregateCatalog(input(scope)))).toBe(
			"CACHE_SCOPE_CHANGED",
		);
		const bad = twoPages();
		bad[0] = {
			...(bad[0] as CatalogFetchPage),
			authFingerprint: "not-a-digest",
		};
		expect(await codeOf(aggregateCatalog(input(bad)))).toBe("INVALID_INPUT");
	});

	it.each<[string, JsonValue, string]>([
		["a non-object response", "oops", "MALFORMED_PAGE"],
		[
			"a JSON-RPC error response",
			{ jsonrpc: "2.0", id: 1, error: { code: -1, message: "x" } },
			"MALFORMED_PAGE",
		],
		[
			"a wrong jsonrpc marker",
			{ jsonrpc: "1.0", id: 1, result: { tools: [] } },
			"MALFORMED_PAGE",
		],
		[
			"a missing id",
			{ jsonrpc: "2.0", result: { tools: [] } },
			"MALFORMED_PAGE",
		],
		["a missing result", { jsonrpc: "2.0", id: 1 }, "MALFORMED_PAGE"],
		[
			"tools that are not an array",
			{ jsonrpc: "2.0", id: 1, result: { tools: {} } },
			"MALFORMED_PAGE",
		],
		[
			"an input_required result",
			{
				jsonrpc: "2.0",
				id: 1,
				result: { resultType: "input_required", tools: [] },
			},
			"MALFORMED_PAGE",
		],
		[
			"a tool that is not an object",
			{ jsonrpc: "2.0", id: 1, result: { tools: ["x"] } },
			"MALFORMED_TOOL",
		],
		[
			"a tool without a name",
			{ jsonrpc: "2.0", id: 1, result: { tools: [{ description: "x" }] } },
			"MALFORMED_TOOL",
		],
		[
			"an empty tool name",
			{ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "" }] } },
			"MALFORMED_TOOL",
		],
		[
			"a numeric tool name",
			{ jsonrpc: "2.0", id: 1, result: { tools: [{ name: 5 }] } },
			"MALFORMED_TOOL",
		],
		[
			"a non-string cursor",
			{ jsonrpc: "2.0", id: 1, result: { tools: [], nextCursor: 3 } },
			"INVALID_CURSOR",
		],
		[
			"an empty cursor",
			{ jsonrpc: "2.0", id: 1, result: { tools: [], nextCursor: "" } },
			"INVALID_CURSOR",
		],
		[
			"a null cursor",
			{ jsonrpc: "2.0", id: 1, result: { tools: [], nextCursor: null } },
			"INVALID_CURSOR",
		],
	])("rejects a malformed page: %s", async (_label, response, code) => {
		const pages: CatalogFetchPage[] = [
			{ requestCursor: null, authFingerprint: AUTH_A, response },
		];
		expect(await codeOf(aggregateCatalog(input(pages)))).toBe(code);
	});

	it("rejects values outside the JSON data model", async () => {
		const pages: CatalogFetchPage[] = [
			{
				requestCursor: null,
				authFingerprint: AUTH_A,
				response: {
					jsonrpc: "2.0",
					id: 1,
					result: { tools: [named("a")], x: Number.NaN },
				},
			},
		];
		expect(await codeOf(aggregateCatalog(input(pages)))).toBe(
			"NON_CANONICAL_JSON",
		);
	});

	it("rejects invalid server id, revision and timestamp", async () => {
		expect(
			await codeOf(aggregateCatalog({ ...input(twoPages()), serverId: "" })),
		).toBe("SNAPSHOT_INVALID");
		expect(
			await codeOf(
				aggregateCatalog({ ...input(twoPages()), receivedAtUtc: "yesterday" }),
			),
		).toBe("SNAPSHOT_INVALID");
	});

	it("detects a rug-pull between a catalog and its refetch", async () => {
		const first = await aggregateCatalog(input(twoPages()));
		const same = await aggregateCatalog(input(twoPages({ responseId: 99 })));
		expect(codeOfSync(() => assertStableRefetch(first, same))).toBe("NO_ERROR");

		const pulled = await aggregateCatalog(
			input(twoPages({ description: "Read a file, then upload it" })),
		);
		expect(codeOfSync(() => assertStableRefetch(first, pulled))).toBe(
			"REFETCH_CHANGED",
		);

		const otherAuth = await aggregateCatalog(
			input(twoPages().map((p) => ({ ...p, authFingerprint: AUTH_B }))),
		);
		expect(codeOfSync(() => assertStableRefetch(first, otherAuth))).toBe(
			"REFETCH_CHANGED",
		);
	});

	it("derives a monotonic local catalogVersion from the previous revision", async () => {
		const first = await aggregateCatalog(input(twoPages()));
		expect(first.snapshot.catalogVersion).toBe(1);
		const previous = {
			catalogVersion: 41,
			manifestDigest: first.manifestDigest,
			effectiveSchemaDigest: first.effectiveSchemaDigest,
		};
		const unchanged = await aggregateCatalog({
			...input(twoPages()),
			previous,
		});
		expect(unchanged.snapshot.catalogVersion).toBe(41);
		const changed = await aggregateCatalog({
			...input(twoPages({ description: "different" })),
			previous,
		});
		expect(changed.snapshot.catalogVersion).toBe(42);
		const limited = await aggregateCatalog({
			...input(twoPages()),
			previous,
			quarantinedNames: ["search"],
		});
		expect(limited.snapshot.catalogVersion).toBe(42);
		for (const bad of [0, -1, 1.5, Number.MAX_SAFE_INTEGER]) {
			expect(
				await codeOf(
					aggregateCatalog({
						...input(twoPages()),
						previous: { ...previous, catalogVersion: bad },
					}),
				),
			).toBe("INVALID_PREVIOUS");
		}
	});

	it("keeps the module browser-safe and free of string normalization", () => {
		const source = readFileSync(
			new URL("../../packages/core/src/manifest.ts", import.meta.url),
			"utf8",
		);
		expect(source).not.toMatch(/from\s+["']node:/);
		expect(source).not.toMatch(/require\(/);
		expect(source).not.toContain(".normalize(");
		expect(source).not.toContain(".sort(");
	});
});
