import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { CatalogSnapshot } from "../../packages/core/src/artifacts.js";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import type {
	Clock,
	JsonValue,
	ScanFinding,
} from "../../packages/core/src/contracts.js";
import {
	CONFUSABLES_PIN,
	type ConfusablesPin,
	type ConfusablesTable,
	diffCatalog,
	diffJson,
	findSkeletonCollisions,
	inspectCatalogUnicode,
	loadConfusablesTable,
	scanUnicode,
	skeletonOf,
	UNICODE_LIMITS,
	UnicodeInspectionError,
	UTR39_NON_CLAIM,
} from "../../packages/core/src/unicode.js";

/* Independent copy of the review pin: editing either side alone fails. */
const REVIEWED_VERSION = "17.0.0";
const REVIEWED_SHA256 =
	"091c7f82fc39ef208faf8f94d29c244de99254675e09de163160c810d13ef22a";
const REVIEWED_ENTRIES = 6565;

const DATA_URL = new URL(
	"../../packages/core/data/confusables.txt",
	import.meta.url,
);
const SOURCE_URL = new URL(
	"../../packages/core/src/unicode.ts",
	import.meta.url,
);
const dataBytes = new Uint8Array(readFileSync(DATA_URL));
const dataText = new TextDecoder("utf-8", { ignoreBOM: true }).decode(
	dataBytes,
);

const CYRILLIC_A = "\u0430";
const CYRILLIC_O = "\u043e";
const ZWSP = "\u200b";
const RLO = "\u202e";

const FIXTURE_HEADER = [
	"# confusables.txt",
	"# Date: 2025-07-22, 05:49:37 GMT",
	"# \u00a9 2025 Unicode\u00ae, Inc.",
	"# Unicode and the Unicode Logo are registered trademarks of Unicode, Inc. in the U.S. and other countries.",
	"# For terms of use and license, see https://www.unicode.org/terms_of_use.html",
	"#",
	"# Unicode Security Mechanisms for UTS #39",
	"# Version: 17.0.0",
	"#",
	"# For documentation and usage, see https://www.unicode.org/reports/tr39",
	"#",
];

function fixtureText(entries: readonly string[], total?: number): string {
	const count = total ?? entries.length;
	return `${[...FIXTURE_HEADER, ...entries, "", `# total: ${count}`, ""].join("\n")}`;
}

const FIXTURE_ENTRIES = [
	"0430 ;\t0061 ;\tMA\t# ( a -> a ) CYRILLIC SMALL LETTER A -> LATIN SMALL LETTER A\t# ",
	"043E ;\t006F ;\tMA\t# ( o -> o ) CYRILLIC SMALL LETTER O -> LATIN SMALL LETTER O\t# ",
	"0343 ;\t0313 ;\tMA\t# ( x -> x ) COMBINING GREEK KORONIS -> COMBINING COMMA ABOVE\t# ",
	"0049 ;\t006C ;\tMA\t# ( I -> l ) LATIN CAPITAL LETTER I -> LATIN SMALL LETTER L\t# ",
];

async function fixturePin(text: string): Promise<ConfusablesPin> {
	return {
		version: "17.0.0",
		sha256: await sha256(new TextEncoder().encode(text)),
		entryCount: FIXTURE_ENTRIES.length,
		sourceUrl: CONFUSABLES_PIN.sourceUrl,
	};
}

async function expectRejected(
	run: Promise<unknown>,
	code: string,
): Promise<void> {
	const error = await run.then(
		() => null,
		(caught: unknown) => caught,
	);
	expect(error).toBeInstanceOf(UnicodeInspectionError);
	expect((error as UnicodeInspectionError).code).toBe(code);
}

function byCategory(
	findings: readonly ScanFinding[],
	category: ScanFinding["category"],
): ScanFinding[] {
	return findings.filter((entry) => entry.category === category);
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

let cachedTable: ConfusablesTable | null = null;
async function realTable(): Promise<ConfusablesTable> {
	cachedTable ??= await loadConfusablesTable(dataBytes);
	return cachedTable;
}

describe("07-03 pinned confusables data", () => {
	it("pins Unicode security 17.0.0 and the vendored bytes match the reviewed digest", async () => {
		expect(CONFUSABLES_PIN.version).toBe(REVIEWED_VERSION);
		expect(CONFUSABLES_PIN.sha256).toBe(REVIEWED_SHA256);
		expect(CONFUSABLES_PIN.entryCount).toBe(REVIEWED_ENTRIES);
		expect(await sha256(dataBytes)).toBe(REVIEWED_SHA256);
		expect(dataBytes.includes(0x0d)).toBe(false);
	});

	it("retains the Unicode copyright, license reference and version header", () => {
		const header = dataText.split("\n").slice(0, 12);
		expect(header[0]).toBe("# confusables.txt");
		expect(
			header.some((line) => /^# \u00a9 \d{4} Unicode\u00ae, Inc\.$/.test(line)),
		).toBe(true);
		expect(header).toContain(
			"# For terms of use and license, see https://www.unicode.org/terms_of_use.html",
		);
		expect(header).toContain("# Version: 17.0.0");
	});

	it("loads the vendored table from bytes and from text", async () => {
		const fromBytes = await loadConfusablesTable(dataBytes);
		const fromText = await loadConfusablesTable(dataText);
		expect(fromBytes.version).toBe("17.0.0");
		expect(fromBytes.sha256).toBe(REVIEWED_SHA256);
		expect(fromBytes.entryCount).toBe(REVIEWED_ENTRIES);
		expect(fromBytes.mapping.size).toBe(REVIEWED_ENTRIES);
		expect(fromText.mapping.size).toBe(REVIEWED_ENTRIES);
		expect(fromBytes.mapping.get(0x0430)).toStrictEqual([0x61]);
		expect(fromBytes.mapping.get(0x0343)).toStrictEqual([0x0313]);
		expect(fromBytes.mapping.get(0x006d)).toStrictEqual([0x72, 0x6e]);
	});

	it("rejects a changed version header", async () => {
		const changed = dataText.replace("# Version: 17.0.0", "# Version: 18.0.0");
		expect(changed).not.toBe(dataText);
		await expectRejected(loadConfusablesTable(changed), "VERSION_MISMATCH");
	});

	it("rejects a content change that keeps the version and structure", async () => {
		const changed = dataText.replace("0430 ;\t0061 ;", "0430 ;\t0062 ;");
		expect(changed).not.toBe(dataText);
		await expectRejected(loadConfusablesTable(changed), "DIGEST_MISMATCH");
		const bytes = dataBytes.slice();
		const needle = new TextEncoder().encode("05AD ;");
		let at = -1;
		for (let i = 0; i + needle.length <= bytes.length && at < 0; i += 1) {
			if (needle.every((byte, offset) => bytes[i + offset] === byte)) {
				at = i;
			}
		}
		expect(at).toBeGreaterThan(0);
		bytes[at + 9] = (bytes[at + 9] ?? 0) ^ 0x01;
		await expectRejected(loadConfusablesTable(bytes), "DIGEST_MISMATCH");
	});

	it("rejects a truncated table", async () => {
		const lines = dataText.split("\n");
		const cut = lines.slice(0, lines.length - 40).join("\n");
		await expectRejected(loadConfusablesTable(cut), "TRUNCATED");
		const hollow = fixtureText(FIXTURE_ENTRIES.slice(0, 2), 4);
		await expectRejected(
			loadConfusablesTable(hollow, await fixturePin(hollow)),
			"TRUNCATED",
		);
		await expectRejected(
			loadConfusablesTable(dataText.slice(0, 5000)),
			"TRUNCATED",
		);
	});

	it("rejects a missing license or header", async () => {
		const noLicense = dataText.replace(
			"# For terms of use and license, see https://www.unicode.org/terms_of_use.html\n",
			"",
		);
		await expectRejected(loadConfusablesTable(noLicense), "MISSING_HEADER");
		const noCopyright = dataText.replace(/^# \u00a9 .*\n/m, "");
		await expectRejected(loadConfusablesTable(noCopyright), "MISSING_HEADER");
		await expectRejected(
			loadConfusablesTable(dataText.split("\n").slice(12).join("\n")),
			"MISSING_HEADER",
		);
		await expectRejected(loadConfusablesTable(""), "MISSING_HEADER");
	});

	it("rejects malformed encodings, oversized input and malformed or duplicate entries", async () => {
		await expectRejected(
			loadConfusablesTable(new Uint8Array([0x23, 0x20, 0xff, 0xfe])),
			"INVALID_ENCODING",
		);
		await expectRejected(
			loadConfusablesTable(new Uint8Array(5 * 1024 * 1024)),
			"TOO_LARGE",
		);
		const bad = fixtureText(["0430 ; ZZZZ ; MA # broken", ...FIXTURE_ENTRIES]);
		await expectRejected(
			loadConfusablesTable(bad, await fixturePin(bad)),
			"MALFORMED_ENTRY",
		);
		const dup = fixtureText([...FIXTURE_ENTRIES, FIXTURE_ENTRIES[0] ?? ""]);
		await expectRejected(
			loadConfusablesTable(dup, { ...(await fixturePin(dup)), entryCount: 5 }),
			"MALFORMED_ENTRY",
		);
	});

	it("accepts a fixture whose header, digest and count match its own pin", async () => {
		const text = fixtureText(FIXTURE_ENTRIES);
		const table = await loadConfusablesTable(text, await fixturePin(text));
		expect(table.entryCount).toBe(4);
		expect(table.mapping.get(0x43e)).toStrictEqual([0x6f]);
		const wrongPin = { ...(await fixturePin(text)), sha256: "0".repeat(64) };
		await expectRejected(
			loadConfusablesTable(text, wrongPin),
			"DIGEST_MISMATCH",
		);
		const wrongVersion = { ...(await fixturePin(text)), version: "16.0.0" };
		await expectRejected(
			loadConfusablesTable(text, wrongVersion),
			"VERSION_MISMATCH",
		);
	});
});

describe("07-03 detection keeps invisible/bidi apart from confusables", () => {
	it("reports invisible and bidi code points without any confusable finding", async () => {
		const table = await realTable();
		const value = deepFreeze({ note: `ab${ZWSP}cd`, flip: `x${RLO}y` });
		const result = scanUnicode(value, table);
		expect(byCategory(result.findings, "CONFUSABLE")).toStrictEqual([]);
		const invisible = byCategory(result.findings, "INVISIBLE");
		const bidi = byCategory(result.findings, "BIDI");
		expect(invisible).toHaveLength(1);
		expect(bidi).toHaveLength(1);
		expect(invisible[0]?.pointer).toBe("/note");
		expect(invisible[0]?.codePoints).toStrictEqual(["U+200B"]);
		expect(invisible[0]?.severity).toBe("QUARANTINE");
		expect(bidi[0]?.pointer).toBe("/flip");
		expect(bidi[0]?.codePoints).toStrictEqual(["U+202E"]);
		expect(bidi[0]?.severity).toBe("QUARANTINE");
	});

	it("reports cross-script lookalikes as confusable without invisible or bidi findings", async () => {
		const table = await realTable();
		const value = deepFreeze({ [`t${CYRILLIC_O}ol`]: "ok" });
		const result = scanUnicode(value, table);
		expect(byCategory(result.findings, "INVISIBLE")).toStrictEqual([]);
		expect(byCategory(result.findings, "BIDI")).toStrictEqual([]);
		const confusable = byCategory(result.findings, "CONFUSABLE");
		expect(confusable).toHaveLength(1);
		expect(confusable[0]?.codePoints).toStrictEqual(["U+043E"]);
		expect(confusable[0]?.severity).toBe("QUARANTINE");
		expect(confusable[0]?.pointer).toBe("/t\\u{43E}ol");
	});

	it("flags a Latin token that carries a non-ASCII lookalike of an ASCII letter", async () => {
		const table = await realTable();
		const result = scanUnicode({ title: `pay${"\u0131"}al` }, table);
		const confusable = byCategory(result.findings, "CONFUSABLE");
		expect(confusable).toHaveLength(1);
		expect(confusable[0]?.severity).toBe("WARN");
		expect(confusable[0]?.codePoints).toStrictEqual(["U+0131"]);
	});

	it("does not flag single-script text or legitimate Japanese script mixes", async () => {
		const table = await realTable();
		const clean: JsonValue = {
			ru: "\u043f\u0440\u0438\u0432\u0435\u0442 \u0432\u0435\u0440\u0441\u0438\u044f2",
			ja: "\u65e5\u672c\u8a9e\u3072\u3089\u304c\u306a\u30ab\u30bf\u30ab\u30ca",
			en: "plain ASCII text with I and l and 0",
		};
		expect(scanUnicode(clean, table).findings).toStrictEqual([]);
	});

	it("reports both categories for one string as separate findings", async () => {
		const table = await realTable();
		const text = `pa${CYRILLIC_A}${ZWSP}ypal`;
		const findings = scanUnicode({ text }, table).findings;
		expect(findings.map((entry) => entry.category).sort()).toStrictEqual([
			"CONFUSABLE",
			"INVISIBLE",
		]);
		for (const entry of findings) {
			expect(entry.pointer).toBe("/text");
		}
	});

	it("escapes RFC 6901 tokens and shows unsafe characters as code points", async () => {
		const table = await realTable();
		const value = { "a/b~c": { [`k${ZWSP}`]: `v${ZWSP}` } };
		const findings = scanUnicode(value, table).findings;
		const pointers = findings.map((entry) => entry.pointer).sort();
		expect(pointers).toStrictEqual([
			"/a~1b~0c/k\\u{200B}",
			"/a~1b~0c/k\\u{200B}",
		]);
		const lone = scanUnicode({ "\ud800": "x" }, table).findings;
		expect(lone[0]?.pointer).toBe("/\\u{D800}");
		expect(lone[0]?.category).toBe("INVISIBLE");
	});

	it("never copies surrounding text or secret-shaped values into findings", async () => {
		const table = await realTable();
		const secret = `AKIA${"Q7ZK3VBN9XLM2WCR"}`;
		const value = {
			config: `${secret}${ZWSP}`,
			bearer: `Authorization: Bearer ${"Tk9y7mQ2vL5x8Wc1Pz4Ds6"}${CYRILLIC_A}`,
		};
		const result = scanUnicode(value, table);
		expect(result.findings.length).toBeGreaterThan(0);
		const output = JSON.stringify(result);
		expect(output).not.toContain(secret);
		expect(output).not.toContain("Tk9y7mQ2vL5x8Wc1Pz4Ds6");
		for (const entry of result.findings) {
			for (const point of entry.codePoints) {
				expect(point).toMatch(/^U\+[0-9A-F]{4,6}$/);
			}
		}
	});

	it("reports an explicit LIMIT finding when the depth budget is spent", async () => {
		const table = await realTable();
		let deep: JsonValue = `x${ZWSP}`;
		for (let level = 0; level < UNICODE_LIMITS.maxDepth + 2; level += 1) {
			deep = [deep];
		}
		const result = scanUnicode(deep, table);
		expect(byCategory(result.findings, "LIMIT")).toHaveLength(1);
		expect(byCategory(result.findings, "INVISIBLE")).toStrictEqual([]);
	});

	it("measures elapsed time through the injected clock", async () => {
		const table = await realTable();
		let now = 100;
		const clock: Clock = {
			nowUtc: () => "2026-01-01T00:00:00.000Z",
			monotonicMs: () => {
				now += 7;
				return now;
			},
		};
		expect(scanUnicode({ a: "b" }, table, { clock }).elapsedMs).toBe(7);
		expect(scanUnicode({ a: "b" }, table).elapsedMs).toBe(0);
	});
});

describe("07-03 skeleton collisions", () => {
	it("collides a cross-script lookalike name with the ASCII name without rewriting either", async () => {
		const table = await realTable();
		const ascii = "tool";
		const spoof = `t${CYRILLIC_O}${CYRILLIC_O}l`;
		expect(skeletonOf(spoof, table)).toBe(skeletonOf(ascii, table));
		const findings = findSkeletonCollisions(
			[
				{ pointer: "/tools/0/name", name: ascii },
				{ pointer: "/tools/1/name", name: spoof },
			],
			table,
		);
		expect(findings.map((entry) => entry.pointer)).toStrictEqual([
			"/tools/0/name",
			"/tools/1/name",
		]);
		for (const entry of findings) {
			expect(entry.category).toBe("CONFUSABLE");
			expect(entry.severity).toBe("QUARANTINE");
		}
		expect(findings[1]?.codePoints).toStrictEqual(["U+043E"]);
		expect(spoof).not.toBe(ascii);
		expect(spoof.length).toBe(4);
	});

	it("collides names that differ only in combining code points yet keeps them distinct", async () => {
		const table = await realTable();
		const plain = "read_file";
		const marked = "rea\u0301d_file";
		const koronis = "a\u0343b";
		const comma = "a\u0313b";
		expect(skeletonOf(koronis, table)).toBe(skeletonOf(comma, table));
		const names = [plain, marked, koronis, comma];
		const findings = findSkeletonCollisions(
			names.map((name, index) => ({ pointer: `/n/${index}`, name })),
			table,
		);
		expect(findings.map((entry) => entry.pointer)).toStrictEqual([
			"/n/0",
			"/n/1",
			"/n/2",
			"/n/3",
		]);
		expect(new Set(names).size).toBe(4);
		expect(marked).not.toBe(plain);
		expect(findings[1]?.codePoints).toStrictEqual(["U+0301"]);
	});

	it("ignores identical duplicates and unrelated names", async () => {
		const table = await realTable();
		const findings = findSkeletonCollisions(
			[
				{ pointer: "/a", name: "alpha" },
				{ pointer: "/b", name: "alpha" },
				{ pointer: "/c", name: "beta" },
			],
			table,
		);
		expect(findings).toStrictEqual([]);
	});

	it("applies the skeleton as a comparison key only and never normalizes", async () => {
		const table = await realTable();
		const nfc = "\u00e9";
		const nfd = "e\u0301";
		const value = deepFreeze({ [nfc]: 1, [nfd]: 2 });
		const before = await sha256(canonicalBytes(value));
		const result = scanUnicode(value, table);
		expect(await sha256(canonicalBytes(value))).toBe(before);
		expect(Object.keys(value)).toStrictEqual([nfc, nfd]);
		expect(nfc).not.toBe(nfd);
		expect(result.findings.every((entry) => entry.severity !== "DENY")).toBe(
			true,
		);
		const source = readFileSync(SOURCE_URL, "utf8");
		expect(source).not.toContain(".normalize(");
		expect(source).not.toMatch(/from\s+\x22node:/);
		expect(source).not.toMatch(/import\s*\(\s*\x22node:/);
	});

	it("flags colliding sibling keys inside one object", async () => {
		const table = await realTable();
		const value = deepFreeze({ [`p${CYRILLIC_A}th`]: 1, path: 2, other: 3 });
		const findings = byCategory(
			scanUnicode(value, table).findings,
			"CONFUSABLE",
		);
		const pointers = findings.map((entry) => entry.pointer);
		expect(pointers).toContain("/path");
		expect(pointers).toContain("/p\\u{430}th");
		expect(pointers).not.toContain("/other");
	});
});

function snapshotOf(names: readonly string[]): CatalogSnapshot {
	const tools = names.map((name) => ({
		name,
		description: "demo",
		inputSchema: { type: "object" },
	}));
	return {
		schemaVersion: 1,
		serverId: "srv",
		protocolVersion: "2026-07-28",
		rawPages: [{ tools }],
		effectiveTools: tools,
		receivedAtUtc: "2026-01-01T00:00:00.000Z",
		ttlMs: 1000,
		cacheScope: "public",
		catalogVersion: 1,
		authFingerprint: "fp",
	};
}

describe("07-03 catalog inspection", () => {
	it("quarantines colliding tool names by their exact raw name", async () => {
		const table = await realTable();
		const spoof = `re${CYRILLIC_A}d`;
		const snapshot = snapshotOf(["read", spoof, "write"]);
		const result = inspectCatalogUnicode(snapshot, table);
		expect(result.quarantinedNames).toStrictEqual(["read", spoof].sort());
		const pointers = byCategory(result.findings, "CONFUSABLE").map(
			(entry) => entry.pointer,
		);
		expect(pointers).toContain("/effectiveTools/0/name");
		expect(pointers).toContain("/effectiveTools/1/name");
		expect(pointers).toContain("/rawPages/0/tools/1/name");
		expect(pointers).not.toContain("/effectiveTools/2/name");
	});

	it("returns no findings for a clean catalog", async () => {
		const table = await realTable();
		const result = inspectCatalogUnicode(snapshotOf(["read", "write"]), table);
		expect(result.findings).toStrictEqual([]);
		expect(result.quarantinedNames).toStrictEqual([]);
	});
});

describe("07-03 non-destructive raw/effective diff", () => {
	it("lists additions, removals and changes in deterministic order", async () => {
		const table = await realTable();
		const raw: JsonValue = { b: 1, a: { x: "keep", y: [1, 2, 3] }, gone: true };
		const effective: JsonValue = {
			a: { y: [1, 9], x: "keep", z: null },
			b: 1,
			fresh: "new",
		};
		const entries = diffJson(raw, effective, table);
		expect(
			entries.map((entry) => `${entry.op} ${entry.pointer}`),
		).toStrictEqual([
			"change /a/y/1",
			"remove /a/y/2",
			"add /a/z",
			"add /fresh",
			"remove /gone",
		]);
		const reversed = diffJson(
			{ gone: true, a: { y: [1, 2, 3], x: "keep" }, b: 1 },
			{ fresh: "new", b: 1, a: { z: null, x: "keep", y: [1, 9] } },
			table,
		);
		expect(reversed).toStrictEqual(entries);
		expect(diffJson(raw, raw, table)).toStrictEqual([]);
	});

	it("keeps the raw and effective values by reference and leaves digests unchanged", async () => {
		const table = await realTable();
		const raw = deepFreeze({ name: `to${CYRILLIC_O}l`, note: `a${ZWSP}b` });
		const effective = deepFreeze({ name: "tool", note: `a${ZWSP}b` });
		const manifestDigest = await sha256(canonicalBytes(raw));
		const effectiveSchemaDigest = await sha256(canonicalBytes(effective));
		const diff = diffCatalog(
			{ raw, effective, digests: { manifestDigest, effectiveSchemaDigest } },
			table,
		);
		expect(diff.raw).toBe(raw);
		expect(diff.effective).toBe(effective);
		expect(diff.digests).toStrictEqual({
			manifestDigest,
			effectiveSchemaDigest,
		});
		expect(diff.nonClaim).toBe(UTR39_NON_CLAIM);
		expect(await sha256(canonicalBytes(raw))).toBe(manifestDigest);
		expect(await sha256(canonicalBytes(effective))).toBe(effectiveSchemaDigest);
		expect(diff.entries).toHaveLength(1);
		const entry = diff.entries[0];
		expect(entry?.op).toBe("change");
		if (entry?.op === "change") {
			expect(entry.before).toBe(raw.name);
			expect(entry.after).toBe("tool");
			expect(entry.before).not.toBe(entry.after);
			expect(entry.beforeText).toBe('"to\\u{43E}l"');
			expect(entry.afterText).toBe('"tool"');
			expect(entry.path).toStrictEqual(["name"]);
		}
	});

	it("escapes invisible, bidi and confusable characters in text but not in values", async () => {
		const table = await realTable();
		const hidden = `run${ZWSP}${RLO}now`;
		const entries = diffJson({}, { [`k${ZWSP}ey`]: hidden }, table);
		const entry = entries[0];
		expect(entry?.op).toBe("add");
		expect(entry?.pointer).toBe("/k\\u{200B}ey");
		if (entry?.op === "add") {
			expect(entry.after).toBe(hidden);
			expect(entry.afterText).toBe('"run\\u{200B}\\u{202E}now"');
			expect(entry.path).toStrictEqual([`k${ZWSP}ey`]);
		}
		const shown = JSON.stringify(
			entries.map((item) => [
				item.pointer,
				"afterText" in item ? item.afterText : "",
			]),
		);
		expect(shown).not.toContain(ZWSP);
		expect(shown).not.toContain(RLO);
	});

	it("escapes RFC 6901 tokens in diff pointers and keeps the exact path tokens", async () => {
		const table = await realTable();
		const entries = diffJson(
			{ "a/b": { "c~d": 1 } },
			{ "a/b": { "c~d": 2 } },
			table,
		);
		expect(entries[0]?.pointer).toBe("/a~1b/c~0d");
		expect(entries[0]?.path).toStrictEqual(["a/b", "c~d"]);
	});

	it("treats type changes as one change and reports array growth positionally", async () => {
		const table = await realTable();
		const entries = diffJson(
			{ v: [1], w: { k: 1 } },
			{ v: { k: 1 }, w: [1, 2] },
			table,
		);
		expect(
			entries.map((entry) => `${entry.op} ${entry.pointer}`),
		).toStrictEqual(["change /v", "change /w"]);
		const grown = diffJson([1], [1, 2, 3], table);
		expect(grown.map((entry) => `${entry.op} ${entry.pointer}`)).toStrictEqual([
			"add /1",
			"add /2",
		]);
	});

	it("fails closed on excessive depth, too many entries and malformed digests", async () => {
		const table = await realTable();
		let deepA: JsonValue = 1;
		let deepB: JsonValue = 2;
		for (let level = 0; level < UNICODE_LIMITS.maxDepth + 2; level += 1) {
			deepA = [deepA];
			deepB = [deepB];
		}
		expect(() => diffJson(deepA, deepB, table)).toThrow(UnicodeInspectionError);
		const wide: JsonValue[] = [];
		for (let i = 0; i < UNICODE_LIMITS.maxDiffEntries + 1; i += 1) {
			wide.push(i);
		}
		expect(() => diffJson([], wide, table)).toThrow(UnicodeInspectionError);
		expect(() =>
			diffCatalog(
				{
					raw: {},
					effective: {},
					digests: { manifestDigest: "x", effectiveSchemaDigest: "y" },
				},
				table,
			),
		).toThrow(UnicodeInspectionError);
	});
});

describe("07-03 non-claims", () => {
	it("states that the mapping does not implement UTS #39 restriction levels", async () => {
		const table = await realTable();
		expect(UTR39_NON_CLAIM).toContain("restriction levels");
		expect(UTR39_NON_CLAIM).toContain("does not implement");
		expect(table.nonClaim).toBe(UTR39_NON_CLAIM);
	});
});
