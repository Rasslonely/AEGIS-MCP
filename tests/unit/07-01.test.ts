import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { CatalogSnapshot } from "../../packages/core/src/artifacts.js";
import { canonicalBytes } from "../../packages/core/src/canonical.js";
import type {
	Clock,
	JsonValue,
	ScanFinding,
	ScanResult,
} from "../../packages/core/src/contracts.js";
import {
	inspectCatalog,
	SCAN_LIMITS,
	scanDecision,
	scanSchema,
	scanValue,
} from "../../packages/core/src/scan.js";

const CATEGORIES = [
	"INVISIBLE",
	"BIDI",
	"CONFUSABLE",
	"CREDENTIAL",
	"EXTERNAL_REF",
	"LIMIT",
] as const;
const SEVERITIES = ["WARN", "QUARANTINE", "DENY"] as const;
const BASE64_ALPHABET =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/* Credential-shaped values are assembled at run time so the repository never
 * stores a literal that looks like a live secret. */
const AWS_KEY = `AKIA${"Q7ZK3VBN9XLM2WCR"}`;
const GITHUB_PAT = `ghp_${"a1B2".repeat(9)}`;
const OPENAI_KEY = `sk-${"proj"}-${"Zq81".repeat(8)}`;
const ANTHROPIC_KEY = `sk-ant-${"api03"}-${"Xy72".repeat(8)}`;
const SLACK_TOKEN = `xoxb-${"1234567890".repeat(2)}-${"AbCdEf".repeat(3)}`;
const JWT = `eyJ${"hbGciOiJIUzI1NiJ9"}.eyJ${"zdWIiOiIxMjM0NTY3ODkwIn0"}.${"c2lnbmF0dXJlMTIz"}`;
const PEM_HEADER = `-----BEGIN ${"RSA "}PRIVATE KEY-----`;
const BEARER = `Authorization: Bearer ${"Tk9y7mQ2vL5x8Wc1Pz4Ds6"}`;
const BASIC = `Authorization: Basic ${"dXNlcjpQYXNzd29yZDEyMw=="}`;
const ASSIGNMENT = `db_password=${"hunter2Hunter2"}`;
const SECRETS: ReadonlyArray<readonly [string, string]> = [
	["aws", AWS_KEY],
	["github", GITHUB_PAT],
	["openai", OPENAI_KEY],
	["anthropic", ANTHROPIC_KEY],
	["slack", SLACK_TOKEN],
	["jwt", JWT],
	["pem", PEM_HEADER],
	["bearer", BEARER],
	["basic", BASIC],
	["assignment", ASSIGNMENT],
];

function entropyToken(length: number): string {
	let out = "";
	for (let i = 0; i < length; i += 1) {
		out += BASE64_ALPHABET.charAt((i * 7 + 3) % 64);
	}
	return out;
}

function nest(levels: number, leaf: JsonValue = "leaf"): JsonValue {
	let value: JsonValue = leaf;
	for (let i = 0; i < levels; i += 1) {
		value = [value];
	}
	return value;
}

function deepFreeze<T extends JsonValue>(value: T): T {
	if (typeof value === "object" && value !== null) {
		for (const child of Object.values(value)) {
			deepFreeze(child);
		}
		Object.freeze(value);
	}
	return value;
}

function finding(
	result: ScanResult,
	category: ScanFinding["category"],
): ScanFinding[] {
	return result.findings.filter((entry) => entry.category === category);
}

function outputOf(result: ScanResult): string {
	return JSON.stringify(result);
}

function isWellFormedString(text: string): boolean {
	return !/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(
		text,
	);
}

function steppingClock(step: number): Clock {
	let now = 1000;
	return {
		nowUtc: () => "2026-01-01T00:00:00.000Z",
		monotonicMs: () => {
			const current = now;
			now += step;
			return current;
		},
	};
}

function snapshotOf(
	rawPages: JsonValue[],
	effectiveTools: JsonValue[],
): CatalogSnapshot {
	return {
		schemaVersion: 1,
		serverId: "server-a",
		protocolVersion: "2026-07-28",
		rawPages,
		effectiveTools,
		receivedAtUtc: "2026-01-01T00:00:00.000Z",
		ttlMs: 1000,
		cacheScope: "private",
		catalogVersion: 1,
		authFingerprint: "a".repeat(64),
	};
}

describe("07-01 bounded AST and credential scanning", () => {
	describe("finding shape and bounded traversal", () => {
		it("returns pointer, category, severity, codePoints and message for every finding", () => {
			const result = scanValue({
				a: `x${"\u200B"}y`,
				b: [`z${"\u202E"}z`, AWS_KEY],
			});
			expect(result.findings.length).toBeGreaterThanOrEqual(3);
			for (const entry of result.findings) {
				expect(entry.pointer.startsWith("/")).toBe(true);
				expect(CATEGORIES).toContain(entry.category);
				expect(SEVERITIES).toContain(entry.severity);
				expect(Array.isArray(entry.codePoints)).toBe(true);
				expect(typeof entry.message).toBe("string");
				expect(entry.message.length).toBeGreaterThan(0);
			}
			expect(result.quarantinedNames).toEqual([]);
			expect(result.elapsedMs).toBe(0);
		});

		it("accepts nesting up to the depth budget and flags one level more", () => {
			expect(SCAN_LIMITS.maxDepth).toBe(64);
			expect(scanValue(nest(64)).findings).toEqual([]);
			const deep = scanValue(nest(65));
			const limits = finding(deep, "LIMIT");
			expect(limits).toHaveLength(1);
			expect(limits[0]?.severity).toBe("DENY");
			expect(scanValue(nest(5_000)).findings.map((f) => f.category)).toEqual([
				"LIMIT",
			]);
		});

		it("still inspects shallow siblings after a depth overflow", () => {
			const result = scanValue({ deep: nest(70), shallow: AWS_KEY });
			expect(finding(result, "LIMIT")).toHaveLength(1);
			expect(finding(result, "CREDENTIAL").map((f) => f.pointer)).toEqual([
				"/shallow",
			]);
		});

		it("reports an exhausted node budget as a deterministic LIMIT finding", () => {
			const wide: JsonValue[] = Array.from({ length: 10_001 }, (_, i) => i);
			const first = scanValue(wide);
			const second = scanValue(wide);
			expect(first).toEqual(second);
			const limits = finding(first, "LIMIT");
			expect(limits).toHaveLength(1);
			expect(limits[0]?.severity).toBe("DENY");
			expect(limits[0]?.pointer).toBe("/9999");
			expect(scanValue(wide.slice(0, 9_999)).findings).toEqual([]);
		});

		it("reports an exhausted character budget instead of scanning the tail", () => {
			const within = scanValue("a".repeat(SCAN_LIMITS.maxChars));
			expect(within.findings).toEqual([]);
			const over = scanValue(["a".repeat(SCAN_LIMITS.maxChars), "b"]);
			expect(over.findings.map((f) => [f.category, f.severity])).toEqual([
				["LIMIT", "DENY"],
			]);
		});

		it("reports an exhausted work budget and honours tighter caller budgets", () => {
			const value: JsonValue[] = Array.from({ length: 200 }, () => "text");
			const stepped = scanValue(value, { maxSteps: 50 });
			expect(finding(stepped, "LIMIT")).toHaveLength(1);
			const nodes = scanValue(value, { maxNodes: 10 });
			expect(finding(nodes, "LIMIT")[0]?.pointer).toBe("/9");
			const loosened = scanValue(nest(65), { maxDepth: 1_000_000 });
			expect(finding(loosened, "LIMIT")).toHaveLength(1);
		});

		it("caps findings and appends one deterministic LIMIT summary", () => {
			const noisy: JsonValue[] = Array.from(
				{ length: 12 },
				() => `a${"\u200B"}`,
			);
			const first = scanValue(noisy, { maxFindings: 3 });
			const second = scanValue(noisy, { maxFindings: 3 });
			expect(first).toEqual(second);
			expect(first.findings).toHaveLength(4);
			expect(first.findings.slice(0, 3).map((f) => f.category)).toEqual([
				"INVISIBLE",
				"INVISIBLE",
				"INVISIBLE",
			]);
			const summary = first.findings[3];
			expect(summary?.category).toBe("LIMIT");
			expect(summary?.severity).toBe("QUARANTINE");
			const withDeny = scanValue([...noisy, AWS_KEY], {
				maxFindings: 3,
			});
			expect(withDeny.findings[3]?.severity).toBe("DENY");
		});
	});

	describe("credential patterns versus entropy", () => {
		for (const [name, secret] of SECRETS) {
			it(`denies a ${name} credential without echoing it`, () => {
				const result = scanValue({ note: `value ${secret} end` });
				const hits = finding(result, "CREDENTIAL");
				expect(hits.length).toBeGreaterThan(0);
				expect(hits.every((f) => f.severity === "DENY")).toBe(true);
				expect(hits[0]?.pointer).toBe("/note");
				const text = outputOf(result);
				expect(text.includes(secret)).toBe(false);
				expect(text.includes(secret.slice(secret.length - 12))).toBe(false);
				for (const entry of hits) {
					expect(entry.codePoints).toEqual([]);
				}
			});
		}

		it("detects credential-shaped JSON keys and redacts them from pointers", () => {
			const result = scanValue({ [GITHUB_PAT]: { inner: AWS_KEY } });
			const text = outputOf(result);
			expect(text.includes(GITHUB_PAT)).toBe(false);
			expect(text.includes(AWS_KEY)).toBe(false);
			expect(
				finding(result, "CREDENTIAL").every((f) => f.severity === "DENY"),
			).toBe(true);
			expect(finding(result, "CREDENTIAL").map((f) => f.pointer)).toEqual([
				"/~redacted-key-0",
				"/~redacted-key-0/inner",
			]);
		});

		it("denies secret-named properties holding secret-shaped values", () => {
			const result = scanValue({
				password: "hunter2Hunter2",
				token: "<your token here>",
				api_key: "short",
			});
			expect(finding(result, "CREDENTIAL").map((f) => f.pointer)).toEqual([
				"/password",
			]);
			expect(outputOf(result).includes("hunter2Hunter2")).toBe(false);
		});

		it("reassembles a secret split across array elements and object values", () => {
			const array = scanValue({ parts: ["ghp_", "a1B2".repeat(9)] });
			expect(finding(array, "CREDENTIAL").map((f) => f.pointer)).toEqual([
				"/parts",
			]);
			expect(finding(array, "CREDENTIAL")[0]?.severity).toBe("DENY");
			const object = scanValue({
				outer: { head: "AKIA", tail: "Q7ZK3VBN9XLM2WCR" },
			});
			expect(finding(object, "CREDENTIAL").map((f) => f.pointer)).toEqual([
				"/outer",
			]);
			const chars = scanValue({ chars: [..."ghp_".concat("a1B2".repeat(9))] });
			expect(finding(chars, "CREDENTIAL")[0]?.severity).toBe("DENY");
			expect(outputOf(array).includes("a1B2a1B2")).toBe(false);
			expect(scanValue({ parts: ["AKIA", "short"] }).findings).toEqual([]);
		});

		it("does not double-report a secret already found in one string", () => {
			const result = scanValue([AWS_KEY, "tail"]);
			expect(finding(result, "CREDENTIAL")).toHaveLength(1);
		});

		it("treats high entropy alone as a WARN heuristic and never DENY", () => {
			const token = entropyToken(48);
			const result = scanValue({ blob: token });
			const hits = finding(result, "CREDENTIAL");
			expect(hits).toHaveLength(1);
			expect(hits[0]?.severity).toBe("WARN");
			expect(hits[0]?.codePoints).toEqual([]);
			expect(hits[0]?.message).toMatch(/heuristic/i);
			expect(outputOf(result).includes(token)).toBe(false);
			expect(scanDecision(result)).toBe("ALLOW");
			const stricter = scanValue(
				{ blob: token },
				{ entropySeverity: "QUARANTINE" },
			);
			expect(finding(stricter, "CREDENTIAL")[0]?.severity).toBe("QUARANTINE");
			expect(scanDecision(stricter)).toBe("QUARANTINE");
		});

		it("does not treat digests, prose or identifiers as secrets", () => {
			const benign: JsonValue = {
				digest: "0123456789abcdef".repeat(4),
				prose:
					"Reads a file from the workspace and returns its content as UTF-8 text.",
				identifier: "a_very_long_snake_case_identifier_name_without_digits",
				uuid: "123e4567-e89b-12d3-a456-426614174000",
				bearerWord: "Bearer authentication is described in the docs",
				basicWord: "Basic authentication",
			};
			expect(scanValue(benign).findings).toEqual([]);
		});

		it("keeps entropy separate: a pattern hit is DENY and is not also an entropy warning", () => {
			const result = scanValue(`${OPENAI_KEY}${entropyToken(40)}`);
			const hits = finding(result, "CREDENTIAL");
			expect(hits).toHaveLength(1);
			expect(hits[0]?.severity).toBe("DENY");
		});
	});

	describe("schema references versus instance data", () => {
		it("never treats an instance $ref string or key as a schema reference", () => {
			const data: JsonValue = {
				$ref: "https://evil.example/schema.json",
				note: "$ref",
				$dynamicRef: "https://evil.example/dyn",
				$id: "https://evil.example/id",
				list: [{ $ref: "http://x.example/a" }],
			};
			expect(scanValue(data).findings).toEqual([]);
		});

		it("detects external $ref, $dynamicRef and $id in schema position, even under composition", () => {
			const schema: JsonValue = {
				type: "object",
				$id: "https://evil.example/root.json",
				properties: {
					a: { $ref: "https://evil.example/a.json" },
					b: { allOf: [{ oneOf: [{ $dynamicRef: "other.json#node" }] }] },
				},
				$defs: { c: { items: { not: { $ref: "../c.json" } } } },
			};
			const result = scanSchema(schema);
			const refs = finding(result, "EXTERNAL_REF");
			expect(refs.map((f) => f.pointer)).toEqual([
				"/$id",
				"/properties/a/$ref",
				"/properties/b/allOf/0/oneOf/0/$dynamicRef",
				"/$defs/c/items/not/$ref",
			]);
			expect(refs.every((f) => f.severity === "QUARANTINE")).toBe(true);
			expect(outputOf(result).includes("evil.example")).toBe(false);
			expect(scanDecision(result)).toBe("QUARANTINE");
		});

		it("allows document-local fragments and ignores data-valued keywords", () => {
			const schema: JsonValue = {
				$defs: { node: { type: "string" } },
				properties: {
					$ref: { type: "string" },
					local: { $ref: "#/$defs/node" },
					anchor: { $dynamicRef: "#node" },
				},
				enum: [{ $ref: "https://evil.example/x" }],
				const: { $ref: "https://evil.example/y" },
				default: { $id: "https://evil.example/z" },
				examples: [{ $ref: "https://evil.example/w" }],
			};
			expect(scanSchema(schema).findings).toEqual([]);
		});

		it("restricts reference detection to caller-specified schema locations", () => {
			const manifest: JsonValue = {
				tool: { inputSchema: { $ref: "https://evil.example/s.json" } },
				arguments: { $ref: "https://evil.example/s.json" },
			};
			expect(scanValue(manifest).findings).toEqual([]);
			const scoped = scanValue(manifest, {
				schemaPointers: ["/tool/inputSchema"],
			});
			expect(scoped.findings.map((f) => [f.category, f.pointer])).toEqual([
				["EXTERNAL_REF", "/tool/inputSchema/$ref"],
			]);
			expect(() => scanValue(manifest, { schemaPointers: ["tool"] })).toThrow(
				RangeError,
			);
			expect(() => scanValue(manifest, { schemaPointers: ["/a~2"] })).toThrow(
				RangeError,
			);
		});

		it("decodes escaped schema pointers", () => {
			const manifest: JsonValue = { "a/b": { "c~d": { $ref: "x.json" } } };
			const scoped = scanValue(manifest, { schemaPointers: ["/a~1b/c~0d"] });
			expect(scoped.findings.map((f) => f.pointer)).toEqual([
				"/a~1b/c~0d/$ref",
			]);
		});
	});

	describe("invisible and bidirectional code points", () => {
		it("reports invisible and bidi code points as separate escaped findings", () => {
			const result = scanValue({
				v: `a${"\u200B"}b${"\u202E"}c${"\u{E0041}"}d`,
			});
			const invisible = finding(result, "INVISIBLE");
			const bidi = finding(result, "BIDI");
			expect(invisible).toHaveLength(1);
			expect(bidi).toHaveLength(1);
			expect(invisible[0]?.codePoints).toEqual(["U+200B", "U+E0041"]);
			expect(bidi[0]?.codePoints).toEqual(["U+202E"]);
			expect(invisible[0]?.severity).toBe("QUARANTINE");
			expect(bidi[0]?.severity).toBe("QUARANTINE");
			expect(invisible[0]?.pointer).toBe("/v");
			const text = outputOf(result);
			expect(/[\u200B\u202E]/u.test(text)).toBe(false);
			expect(text.includes("\u{E0041}")).toBe(false);
		});

		it("only warns for emoji-style joiners and variation selectors", () => {
			const result = scanValue(`👩${"\u200D"}💻${"\uFE0F"}`);
			expect(result.findings.map((f) => [f.category, f.severity])).toEqual([
				["INVISIBLE", "WARN"],
			]);
			expect(finding(result, "INVISIBLE")[0]?.codePoints).toEqual([
				"U+200D",
				"U+FE0F",
			]);
		});

		it("flags control characters but not tab, newline or carriage return", () => {
			expect(scanValue("a\tb\nc\rd").findings).toEqual([]);
			const result = scanValue(`a${"\u001B"}[31m${"\u0000"}`);
			expect(finding(result, "INVISIBLE")[0]?.codePoints).toEqual([
				"U+001B",
				"U+0000",
			]);
		});

		it("escapes invisible characters inside property names and pointers", () => {
			const key = `ke${"\u202E"}y/${"~"}\\${"\u200B"}`;
			const result = scanValue({ [key]: { inner: `x${"\u200B"}` } });
			const pointers = result.findings.map((f) => f.pointer);
			expect(pointers).toContain("/ke\\u{202E}y~1~0\\u{5C}\\u{200B}");
			expect(pointers).toContain("/ke\\u{202E}y~1~0\\u{5C}\\u{200B}/inner");
			expect(/[\u200B\u202E]/u.test(outputOf(result))).toBe(false);
			const names = result.findings.filter((f) => f.message.includes("name"));
			expect(names.length).toBeGreaterThan(0);
		});

		it("handles lone surrogates without crashing or emitting them", () => {
			const lone = `a${"\uD800"}b${"\uDC00"}c${"\uD83D"}`;
			const result = scanValue({ [`k${"\uDBFF"}`]: lone });
			const invisible = finding(result, "INVISIBLE");
			expect(invisible.length).toBeGreaterThan(0);
			const valueHit = invisible.find((f) => f.codePoints.includes("U+D800"));
			expect(valueHit?.codePoints).toEqual(["U+D800", "U+DC00", "U+D83D"]);
			expect(invisible.every((f) => f.severity === "QUARANTINE")).toBe(true);
			expect(isWellFormedString(outputOf(result))).toBe(true);
			expect(JSON.stringify(result.findings.map((f) => f.pointer))).not.toMatch(
				/[\uD800-\uDFFF]/u,
			);
			expect(scanValue("pair 😀 ok").findings).toEqual([]);
		});
	});

	describe("adversarial inputs stay linear", () => {
		const hostile: ReadonlyArray<readonly [string, string]> = [
			["catastrophic backtracking", `${"a".repeat(200_000)}!`],
			["repeated jwt prefix", "eyJ".repeat(150_000)],
			["repeated jwt segments", "eyJaaaaaaaa.".repeat(60_000)],
			["repeated openai prefix", "sk-".repeat(150_000)],
			["repeated aws prefix", "AKIA".repeat(100_000)],
			["repeated google prefix", "AIza-".repeat(80_000)],
			["repeated pem header", "-----BEGIN ".repeat(40_000)],
			["repeated bearer", "Bearer ".repeat(60_000)],
			["repeated assignment", "password=".repeat(40_000)],
			["separator flood", ":".repeat(300_000)],
			["token run", "A1b2".repeat(60_000)],
		];
		for (const [name, text] of hostile) {
			it(`finishes ${name} well inside the budget`, () => {
				const started = performance.now();
				const result = scanValue({ text });
				const elapsed = performance.now() - started;
				expect(elapsed).toBeLessThan(2_000);
				expect(result.findings.length).toBeLessThanOrEqual(
					SCAN_LIMITS.maxFindings + 1,
				);
				expect(scanValue({ text })).toEqual(result);
			});
		}

		it("does not let junk before a secret hide it", () => {
			const evasive = `AIza-AIza${"B".repeat(35)}`;
			expect(finding(scanValue(evasive), "CREDENTIAL")[0]?.severity).toBe(
				"DENY",
			);
			const shifted = `${"sk-".repeat(30)}${"Q".repeat(25)}`;
			expect(finding(scanValue(shifted), "CREDENTIAL")[0]?.severity).toBe(
				"DENY",
			);
		});
	});

	describe("purity", () => {
		it("never mutates, normalizes or copies the scanned input", () => {
			const decomposed = "e\u0301";
			const input = deepFreeze({
				name: decomposed,
				items: [AWS_KEY, `x${"\u200B"}`, { $ref: "https://evil.example/q" }],
				schema: { $ref: "https://evil.example/r" },
			});
			const before = Array.from(canonicalBytes(input));
			scanValue(input, { schemaPointers: ["/schema"] });
			scanSchema(input);
			expect(Array.from(canonicalBytes(input))).toEqual(before);
			expect(input.name).toBe(decomposed);
			expect(input.name.length).toBe(2);
		});

		it("is deterministic across repeated runs", () => {
			const input: JsonValue = {
				a: [AWS_KEY, `x${"\u202E"}`],
				b: { password: "hunter2Hunter2" },
				c: nest(70),
			};
			expect(scanValue(input)).toEqual(scanValue(input));
		});

		it("keeps the module free of filesystem, network, process and gateway access", () => {
			const source = readFileSync(
				new URL("../../packages/core/src/scan.ts", import.meta.url),
				"utf8",
			);
			const imports = [...source.matchAll(/from\s+["']([^"']+)["']/gu)].map(
				(m) => m[1],
			);
			expect(imports.sort()).toEqual([
				"./artifacts.js",
				"./canonical.js",
				"./contracts.js",
			]);
			expect(source).not.toMatch(/node:/u);
			expect(source).not.toMatch(/\brequire\s*\(/u);
			expect(source).not.toMatch(/\bimport\s*\(/u);
			expect(source).not.toMatch(
				/\b(?:process|fetch|XMLHttpRequest|WebSocket|Worker|globalThis|eval)\b/u,
			);
			expect(source).not.toMatch(/\b(?:dispatch|gateway|writeFile)\b/iu);
			expect(source).not.toMatch(/\.normalize\s*\(/u);
		});
	});

	describe("in-memory manifest fixture", () => {
		const fixture = (): JsonValue => ({
			tools: [
				{
					name: "read_file",
					description: `Read${"\u200B"} a file`,
					inputSchema: {
						type: "object",
						properties: {
							path: { type: "string" },
							$ref: { type: "string" },
						},
					},
				},
				{
					name: "fetch",
					inputSchema: { $ref: "https://evil.example/fetch.json" },
				},
			],
			arguments: {
				$ref: "https://evil.example/data",
				auth: BEARER,
				blob: entropyToken(64),
				bidi: `abc${"\u202E"}def`,
				deep: nest(61, AWS_KEY),
			},
		});

		it("produces one stable finding set covering every category", () => {
			const pointers = ["/tools/0/inputSchema", "/tools/1/inputSchema"];
			const result = scanValue(fixture(), { schemaPointers: pointers });
			expect(
				result.findings.map((f) => [f.pointer, f.category, f.severity]),
			).toEqual([
				["/tools/0/description", "INVISIBLE", "QUARANTINE"],
				["/tools/1/inputSchema/$ref", "EXTERNAL_REF", "QUARANTINE"],
				["/arguments/auth", "CREDENTIAL", "DENY"],
				["/arguments/blob", "CREDENTIAL", "WARN"],
				["/arguments/bidi", "BIDI", "QUARANTINE"],
				[`/arguments/deep${"/0".repeat(61)}`, "CREDENTIAL", "DENY"],
			]);
			const deep = scanValue(fixture(), { schemaPointers: pointers });
			expect(deep).toEqual(result);
			expect(scanDecision(result)).toBe("DENY");
			const text = outputOf(result);
			expect(text.includes(BEARER.slice(-12))).toBe(false);
			expect(text.includes("evil.example")).toBe(false);
		});
	});

	describe("inspectCatalog", () => {
		const rawPages = (): JsonValue[] => [
			{
				tools: [
					{ name: "good", inputSchema: { type: "object" } },
					{ name: "bad_ref", inputSchema: { $ref: "https://evil.example/s" } },
					{
						name: "bad_out",
						inputSchema: { type: "object" },
						outputSchema: { allOf: [{ $dynamicRef: "x.json" }] },
					},
				],
				nextCursor: null,
			},
			{
				tools: [
					{ name: `inv${"\u200B"}isible`, description: "ok" },
					{ name: "leaks", description: `use ${AWS_KEY}` },
					{ name: "warned", description: `a${"\u200D"}b` },
				],
			},
		];

		it("returns a ScanResult promise with quarantined tool names", async () => {
			const snapshot = snapshotOf(rawPages(), [
				{ name: "good", inputSchema: { type: "object" } },
				{ name: "bad_ref", inputSchema: { $ref: "https://evil.example/s" } },
			]);
			const pending = inspectCatalog(snapshot, { clock: steppingClock(7) });
			expect(pending).toBeInstanceOf(Promise);
			const result = await pending;
			expect(result.elapsedMs).toBe(7);
			expect(result.quarantinedNames).toEqual(
				[`inv${"\u200B"}isible`, "bad_out", "bad_ref", "leaks"].sort(),
			);
			const pointers = result.findings.map((f) => f.pointer);
			expect(pointers).toContain("/rawPages/0/tools/1/inputSchema/$ref");
			expect(pointers).toContain(
				"/rawPages/0/tools/2/outputSchema/allOf/0/$dynamicRef",
			);
			expect(pointers).toContain("/rawPages/1/tools/1/description");
			expect(pointers).toContain("/effectiveTools/1/inputSchema/$ref");
			expect(result.quarantinedNames).not.toContain("good");
			expect(result.quarantinedNames).not.toContain("warned");
			expect(outputOf(result).includes(AWS_KEY)).toBe(false);
			expect(scanDecision(result)).toBe("DENY");
		});

		it("accepts a clean catalog and matches repeated runs", async () => {
			const snapshot = snapshotOf(
				[{ tools: [{ name: "good", inputSchema: { type: "object" } }] }],
				[{ name: "good", inputSchema: { type: "object" } }],
			);
			const first = await inspectCatalog(snapshot);
			expect(first.findings).toEqual([]);
			expect(first.quarantinedNames).toEqual([]);
			expect(await inspectCatalog(snapshot)).toEqual(first);
			expect(scanDecision(first)).toBe("ALLOW");
		});

		it("does not count a plain data $ref in a tool description as a schema reference", async () => {
			const snapshot = snapshotOf(
				[
					{
						tools: [
							{
								name: "t",
								description: "$ref",
								inputSchema: {
									properties: { $ref: { type: "string" } },
									default: { $ref: "https://evil.example/d" },
								},
								$ref: "https://evil.example/meta",
							},
						],
					},
				],
				[],
			);
			expect((await inspectCatalog(snapshot)).findings).toEqual([]);
		});

		it("names an unnamed or secret-named quarantined tool without echoing it", async () => {
			const snapshot = snapshotOf(
				[
					{
						tools: [
							{ inputSchema: { $ref: "x.json" } },
							{ name: GITHUB_PAT, inputSchema: { $ref: "y.json" } },
						],
					},
				],
				[],
			);
			const result = await inspectCatalog(snapshot);
			expect(result.quarantinedNames).toEqual([
				"~unnamed:/rawPages/0/tools/0",
				"~unnamed:/rawPages/0/tools/1",
			]);
			expect(outputOf(result).includes(GITHUB_PAT)).toBe(false);
		});

		it("fails closed when the catalog exceeds page or entry bounds", async () => {
			const pages: JsonValue[] = Array.from({ length: 65 }, () => ({
				tools: [],
			}));
			const result = await inspectCatalog(snapshotOf(pages, []));
			const limits = finding(result, "LIMIT");
			expect(limits).toHaveLength(1);
			expect(limits[0]?.severity).toBe("DENY");
			expect(scanDecision(result)).toBe("DENY");
		});

		it("applies the budgets to each catalog section independently", async () => {
			const tools: JsonValue[] = Array.from({ length: 900 }, () => ({
				name: "n",
				inputSchema: {
					type: "object",
					properties: {
						a: { type: "string" },
						b: { type: "string" },
						c: { type: "string" },
						d: { type: "string" },
					},
				},
			}));
			const result = await inspectCatalog(snapshotOf([{ tools }], tools));
			const limits = finding(result, "LIMIT");
			expect(limits).toHaveLength(2);
			expect(limits[0]?.pointer.startsWith("/rawPages/0/tools/")).toBe(true);
			expect(limits[1]?.pointer.startsWith("/effectiveTools/")).toBe(true);
			expect(limits.every((f) => f.severity === "DENY")).toBe(true);
		});
	});

	describe("scanDecision", () => {
		it("maps the worst severity to a Decision", () => {
			const base = { quarantinedNames: [], elapsedMs: 0 };
			const make = (severity: ScanFinding["severity"]): ScanFinding => ({
				pointer: "/x",
				category: "CREDENTIAL",
				severity,
				codePoints: [],
				message: "m",
			});
			expect(scanDecision({ ...base, findings: [] })).toBe("ALLOW");
			expect(scanDecision({ ...base, findings: [make("WARN")] })).toBe("ALLOW");
			expect(
				scanDecision({ ...base, findings: [make("WARN"), make("QUARANTINE")] }),
			).toBe("QUARANTINE");
			expect(
				scanDecision({
					...base,
					findings: [make("QUARANTINE"), make("DENY"), make("WARN")],
				}),
			).toBe("DENY");
		});
	});
});
