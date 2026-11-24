/**
 * Pinned Unicode confusables data and non-destructive Unicode inspection
 * (SYSTEM_ARCHITECTURE §3.5, execution unit 07-03).
 *
 * Three independent concerns live here:
 *
 * 1. `loadConfusablesTable` verifies the vendored Unicode Security Mechanisms
 *    `confusables.txt` against a pinned version and SHA-256 and fails closed on
 *    any change, truncation or missing license header.
 * 2. `scanUnicode` / `inspectCatalogUnicode` report invisible and bidi code
 *    points (`INVISIBLE`, `BIDI`) separately from UTS #39 skeleton collisions
 *    and mixed-script lookalikes (`CONFUSABLE`).
 * 3. `diffJson` / `diffCatalog` produce a deterministic JSON-pointer diff
 *    whose display text escapes unsafe characters while the raw values and the
 *    caller's digests are carried through untouched.
 *
 * Nothing here rewrites, strips or Unicode-normalizes the inspected data. The
 * skeleton is a throwaway comparison key; the source strings are never
 * replaced by it. Findings carry only escaped code points (`U+XXXX`), an RFC
 * 6901 pointer and a fixed message, never surrounding text. Diff entries do
 * carry the raw values and are operator-restricted: they must not be copied
 * into public receipts.
 *
 * The module is browser-safe: no `node:*` imports, no I/O and no timers.
 */

import { type CatalogSnapshot, LIMITS } from "./artifacts.js";
import { MAX_JSON_DEPTH, sha256 } from "./canonical.js";
import type { Clock, JsonValue, ScanFinding, ScanResult } from "./contracts.js";
import type { CatalogDigests } from "./manifest.js";

type Severity = ScanFinding["severity"];

/* ------------------------------------------------------------------ */
/* Pin, limits and errors                                              */
/* ------------------------------------------------------------------ */

export interface ConfusablesPin {
	/** Expected `# Version:` header value. */
	readonly version: string;
	/** Lowercase hex SHA-256 of the exact vendored bytes. */
	readonly sha256: string;
	/** Expected number of mapping entries (`# total:` trailer). */
	readonly entryCount: number;
	/** Where the pinned bytes were obtained. */
	readonly sourceUrl: string;
}

/**
 * Reviewed pin of the vendored `packages/core/data/confusables.txt`. Changing
 * the data file without updating this constant, in a reviewed change, makes
 * `loadConfusablesTable` reject it.
 *
 * The URL in the architecture document
 * (`/Public/security/17.0.0/confusables.txt`) answers HTTP 404 and
 * `/Public/security/latest/` already serves 18.0.0. The 17.0.0 bytes are
 * published under `/Public/17.0.0/security/`.
 */
export const CONFUSABLES_PIN: ConfusablesPin = {
	version: "17.0.0",
	sha256: "091c7f82fc39ef208faf8f94d29c244de99254675e09de163160c810d13ef22a",
	entryCount: 6565,
	sourceUrl: "https://www.unicode.org/Public/17.0.0/security/confusables.txt",
};

/** Explicit non-claim about what the confusables mapping implements. */
export const UTR39_NON_CLAIM =
	"The confusables skeleton mapping alone does not implement the full UTS #39 identifier restriction levels, whole-script checks or canonical-equivalence folding; findings are review signals only.";

export const UNICODE_LIMITS = {
	maxDepth: MAX_JSON_DEPTH,
	maxNodes: 10_000,
	maxChars: LIMITS.maxManifestBytes,
	maxFindings: 100,
	maxDiffEntries: 10_000,
	maxConfusablesBytes: 4 * 1024 * 1024,
} as const;

const ERROR_MESSAGES = {
	INVALID_ENCODING: "confusables data is not valid UTF-8",
	TOO_LARGE: "confusables data exceeds the bounded maximum size",
	MISSING_HEADER:
		"confusables data lacks the required Unicode header or license",
	VERSION_MISMATCH: "confusables data version does not match the pin",
	MALFORMED_ENTRY: "confusables data contains a malformed or duplicate entry",
	TRUNCATED: "confusables data is truncated or its entry count is wrong",
	DIGEST_MISMATCH: "confusables data SHA-256 does not match the pin",
	BAD_DIGEST: "catalog digest is not a lowercase SHA-256 hex string",
	DIFF_LIMIT: "diff exceeds the bounded depth or entry count",
} as const;

export type UnicodeErrorCode = keyof typeof ERROR_MESSAGES;

/** Fixed-message error; it never echoes input content. */
export class UnicodeInspectionError extends Error {
	readonly code: UnicodeErrorCode;

	constructor(code: UnicodeErrorCode, options?: ErrorOptions) {
		super(ERROR_MESSAGES[code], options);
		this.name = "UnicodeInspectionError";
		this.code = code;
	}
}

/* ------------------------------------------------------------------ */
/* Confusables table loader                                            */
/* ------------------------------------------------------------------ */

export interface ConfusablesTable {
	readonly version: string;
	readonly sha256: string;
	readonly entryCount: number;
	/** Source code point to its prototype sequence. */
	readonly mapping: ReadonlyMap<number, readonly number[]>;
	readonly nonClaim: typeof UTR39_NON_CLAIM;
}

const HEADER_FIRST_LINE = "# confusables.txt";
const HEADER_TITLE = "# Unicode Security Mechanisms for UTS #39";
const HEADER_LICENSE =
	"# For terms of use and license, see https://www.unicode.org/terms_of_use.html";
const HEADER_COPYRIGHT = /^# \u00a9 \d{4} Unicode\u00ae, Inc\.$/;
const HEADER_VERSION = /^# Version: (\S+)$/;
const TOTAL_LINE = /^# total: (\d+)$/;
const ENTRY_LINE =
	/^([0-9A-F]{4,6}) ;\t([0-9A-F]{4,6}(?: [0-9A-F]{4,6})*) ;\tMA\t#/;
const SHA256_HEX = /^[0-9a-f]{64}$/;

function decodeConfusables(raw: string | Uint8Array): {
	bytes: Uint8Array;
	text: string;
} {
	if (typeof raw === "string") {
		if (raw.length > UNICODE_LIMITS.maxConfusablesBytes) {
			throw new UnicodeInspectionError("TOO_LARGE");
		}
		const bytes = new TextEncoder().encode(raw);
		if (bytes.length > UNICODE_LIMITS.maxConfusablesBytes) {
			throw new UnicodeInspectionError("TOO_LARGE");
		}
		return { bytes, text: raw };
	}
	if (raw.length > UNICODE_LIMITS.maxConfusablesBytes) {
		throw new UnicodeInspectionError("TOO_LARGE");
	}
	try {
		const text = new TextDecoder("utf-8", {
			fatal: true,
			ignoreBOM: true,
		}).decode(raw);
		return { bytes: raw, text };
	} catch (error) {
		throw new UnicodeInspectionError("INVALID_ENCODING", { cause: error });
	}
}

function checkHeader(lines: readonly string[], pin: ConfusablesPin): void {
	const header: string[] = [];
	for (const line of lines) {
		if (!line.startsWith("#")) {
			break;
		}
		header.push(line);
	}
	if (
		header[0] !== HEADER_FIRST_LINE ||
		!header.includes(HEADER_TITLE) ||
		!header.includes(HEADER_LICENSE) ||
		!header.some((line) => HEADER_COPYRIGHT.test(line))
	) {
		throw new UnicodeInspectionError("MISSING_HEADER");
	}
	let version: string | null = null;
	for (const line of header) {
		const hit = HEADER_VERSION.exec(line);
		if (hit !== null) {
			version = hit[1] ?? null;
			break;
		}
	}
	if (version === null) {
		throw new UnicodeInspectionError("MISSING_HEADER");
	}
	if (version !== pin.version) {
		throw new UnicodeInspectionError("VERSION_MISMATCH");
	}
}

function parseCodePoint(hex: string): number {
	const value = Number.parseInt(hex, 16);
	if (value > 0x10ffff || (value >= 0xd800 && value <= 0xdfff)) {
		throw new UnicodeInspectionError("MALFORMED_ENTRY");
	}
	return value;
}

function parseEntries(lines: readonly string[]): {
	mapping: Map<number, readonly number[]>;
	total: number | null;
} {
	const mapping = new Map<number, readonly number[]>();
	let total: number | null = null;
	for (const line of lines) {
		if (line === "") {
			continue;
		}
		if (line.startsWith("#")) {
			const hit = TOTAL_LINE.exec(line);
			if (hit !== null) {
				if (total !== null) {
					throw new UnicodeInspectionError("MALFORMED_ENTRY");
				}
				total = Number.parseInt(hit[1] ?? "", 10);
			}
			continue;
		}
		if (total !== null) {
			throw new UnicodeInspectionError("MALFORMED_ENTRY");
		}
		const entry = ENTRY_LINE.exec(line);
		if (entry === null) {
			throw new UnicodeInspectionError("MALFORMED_ENTRY");
		}
		const source = parseCodePoint(entry[1] ?? "");
		if (mapping.has(source)) {
			throw new UnicodeInspectionError("MALFORMED_ENTRY");
		}
		mapping.set(
			source,
			(entry[2] ?? "").split(" ").map((part) => parseCodePoint(part)),
		);
	}
	return { mapping, total };
}

/**
 * Verifies and parses confusables data. Checks run in a fixed order and every
 * failure throws `UnicodeInspectionError`: encoding and size, Unicode header
 * and license, version, entry syntax, trailing entry count, then the SHA-256
 * of the exact bytes. `pin` defaults to the reviewed `CONFUSABLES_PIN`.
 */
export async function loadConfusablesTable(
	raw: string | Uint8Array,
	pin: ConfusablesPin = CONFUSABLES_PIN,
): Promise<ConfusablesTable> {
	const { bytes, text } = decodeConfusables(raw);
	const lines = text.split("\n");
	checkHeader(lines, pin);
	const { mapping, total } = parseEntries(lines);
	if (total === null || total !== mapping.size || total !== pin.entryCount) {
		throw new UnicodeInspectionError("TRUNCATED");
	}
	const digest = await sha256(bytes);
	if (!SHA256_HEX.test(pin.sha256) || digest !== pin.sha256) {
		throw new UnicodeInspectionError("DIGEST_MISMATCH");
	}
	return {
		version: pin.version,
		sha256: digest,
		entryCount: mapping.size,
		mapping,
		nonClaim: UTR39_NON_CLAIM,
	};
}

/* ------------------------------------------------------------------ */
/* Code point classification                                           */
/* ------------------------------------------------------------------ */

/** 0 = none, 1 = bidi, 2 = invisible (benign-prone), 3 = invisible (strong). */
type UnicodeClass = 0 | 1 | 2 | 3;

function classifyCodePoint(cp: number): UnicodeClass {
	if (cp < 0x20) {
		return cp === 0x09 || cp === 0x0a || cp === 0x0d ? 0 : 3;
	}
	if (cp < 0x7f) {
		return 0;
	}
	if (cp <= 0x9f) {
		return 3;
	}
	if (cp < 0x00ad) {
		return 0;
	}
	if (
		cp === 0x061c ||
		cp === 0x200e ||
		cp === 0x200f ||
		(cp >= 0x202a && cp <= 0x202e) ||
		(cp >= 0x2066 && cp <= 0x2069)
	) {
		return 1;
	}
	if (cp === 0x200c || cp === 0x200d || cp === 0xfe0e || cp === 0xfe0f) {
		return 2;
	}
	if (
		cp === 0x00ad ||
		cp === 0x034f ||
		cp === 0x115f ||
		cp === 0x1160 ||
		cp === 0x17b4 ||
		cp === 0x17b5 ||
		(cp >= 0x180b && cp <= 0x180f) ||
		cp === 0x200b ||
		(cp >= 0x2060 && cp <= 0x2065) ||
		(cp >= 0x206a && cp <= 0x206f) ||
		cp === 0x3164 ||
		(cp >= 0xd800 && cp <= 0xdfff) ||
		(cp >= 0xfe00 && cp <= 0xfe0d) ||
		cp === 0xfeff ||
		cp === 0xffa0 ||
		(cp >= 0xfff0 && cp <= 0xfffb) ||
		(cp >= 0x1bca0 && cp <= 0x1bca3) ||
		(cp >= 0x1d173 && cp <= 0x1d17a) ||
		(cp >= 0xe0000 && cp <= 0xe0fff)
	) {
		return 3;
	}
	return 0;
}

const DEFAULT_IGNORABLE = /^\p{Default_Ignorable_Code_Point}$/u;
const COMBINING_MARKS = /\p{M}/gu;
const LETTER = /^\p{L}$/u;
const PLAIN_TEXT = /^[\t\n\r\x20-\x7e]*$/;

function formatCodePoint(cp: number): string {
	return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

function isAsciiAlnum(cp: number): boolean {
	return (
		(cp >= 0x30 && cp <= 0x39) ||
		(cp >= 0x41 && cp <= 0x5a) ||
		(cp >= 0x61 && cp <= 0x7a)
	);
}

function isAsciiLetter(cp: number): boolean {
	return (cp >= 0x41 && cp <= 0x5a) || (cp >= 0x61 && cp <= 0x7a);
}

function isIgnorable(cp: number): boolean {
	return (
		classifyCodePoint(cp) !== 0 ||
		(cp > 0x7f && DEFAULT_IGNORABLE.test(String.fromCodePoint(cp)))
	);
}

const MAX_REPORTED_CODE_POINTS = 16;

function pushUnique(points: number[], cp: number): void {
	if (points.length < MAX_REPORTED_CODE_POINTS && !points.includes(cp)) {
		points.push(cp);
	}
}

/* ------------------------------------------------------------------ */
/* Invisible and bidi analysis                                         */
/* ------------------------------------------------------------------ */

export interface ControlHits {
	readonly bidi: { points: number[]; severity: Severity } | null;
	readonly invisible: { points: number[]; severity: Severity } | null;
}

/** Finds bidi and invisible/format code points. Pure; touches no table. */
export function analyzeControls(text: string): ControlHits {
	let bidi: { points: number[]; severity: Severity } | null = null;
	let invisible: { points: number[]; severity: Severity } | null = null;
	if (PLAIN_TEXT.test(text)) {
		return { bidi, invisible };
	}
	for (const ch of text) {
		const cp = ch.codePointAt(0) ?? 0;
		const kind = classifyCodePoint(cp);
		if (kind === 1) {
			bidi ??= { points: [], severity: "QUARANTINE" };
			pushUnique(bidi.points, cp);
		} else if (kind >= 2) {
			invisible ??= { points: [], severity: "WARN" };
			pushUnique(invisible.points, cp);
			if (kind === 3) {
				invisible.severity = "QUARANTINE";
			}
		}
	}
	return { bidi, invisible };
}

/* ------------------------------------------------------------------ */
/* Skeleton and mixed-script analysis                                  */
/* ------------------------------------------------------------------ */

/**
 * Comparison key from the confusables table: ignorable code points are
 * dropped and every other code point is replaced by its prototype. The input
 * is never altered and no Unicode normalization form is applied, so
 * canonically-equivalent spellings keep distinct skeletons.
 */
export function skeletonOf(text: string, table: ConfusablesTable): string {
	let out = "";
	for (const ch of text) {
		const cp = ch.codePointAt(0) ?? 0;
		if (isIgnorable(cp)) {
			continue;
		}
		const mapped = table.mapping.get(cp);
		out += mapped === undefined ? ch : String.fromCodePoint(...mapped);
	}
	return out;
}

/** Skeleton with combining marks removed: names that differ only in marks collide. */
function collisionKeyOf(text: string, table: ConfusablesTable): string {
	return skeletonOf(text, table).replace(COMBINING_MARKS, "");
}

const SCRIPT_NAMES = [
	"Latin",
	"Cyrillic",
	"Greek",
	"Armenian",
	"Hebrew",
	"Arabic",
	"Devanagari",
	"Bengali",
	"Thai",
	"Georgian",
	"Hangul",
	"Han",
	"Hiragana",
	"Katakana",
	"Bopomofo",
	"Cherokee",
	"Coptic",
	"Ethiopic",
] as const;

const SCRIPT_TESTS: ReadonlyArray<readonly [string, RegExp]> = SCRIPT_NAMES.map(
	(name) => [name, new RegExp(`^\\p{Script=${name}}$`, "u")] as const,
);

const SCRIPT_CACHE_LIMIT = 4096;
const scriptCache = new Map<number, string | null>();

/** Script of a letter, or null for digits, marks, symbols and ASCII non-letters. */
function scriptOf(cp: number): string | null {
	if (cp < 0x80) {
		return isAsciiLetter(cp) ? "Latin" : null;
	}
	const cached = scriptCache.get(cp);
	if (cached !== undefined) {
		return cached;
	}
	const ch = String.fromCodePoint(cp);
	let found: string | null = null;
	for (const [name, test] of SCRIPT_TESTS) {
		if (test.test(ch)) {
			found = name;
			break;
		}
	}
	if (found === null && LETTER.test(ch)) {
		found = "Other";
	}
	if (scriptCache.size >= SCRIPT_CACHE_LIMIT) {
		scriptCache.clear();
	}
	scriptCache.set(cp, found);
	return found;
}

function subsetOf(
	scripts: ReadonlySet<string>,
	allowed: readonly string[],
): boolean {
	for (const script of scripts) {
		if (!allowed.includes(script)) {
			return false;
		}
	}
	return true;
}

/** Script mixes that are ordinary in real text (UTS #39 CJK combinations). */
function isOrdinaryMix(scripts: ReadonlySet<string>): boolean {
	return (
		subsetOf(scripts, ["Han", "Hiragana", "Katakana"]) ||
		subsetOf(scripts, ["Han", "Bopomofo"]) ||
		subsetOf(scripts, ["Han", "Hangul"])
	);
}

export type ConfusableReason = "MIXED_SCRIPT" | "ASCII_LOOKALIKE";

export interface Lookalike {
	readonly cp: number;
	/** UTF-16 index of the code point in the analyzed text. */
	readonly index: number;
}

export interface ConfusableHit {
	readonly reason: ConfusableReason;
	readonly lookalikes: readonly Lookalike[];
}

interface TokenState {
	scripts: Set<string>;
	lookalikes: Lookalike[];
	asciiLetter: boolean;
}

function closeToken(
	token: TokenState,
	table: ConfusablesTable,
	hits: ConfusableHit[],
): void {
	if (token.lookalikes.length === 0) {
		return;
	}
	if (token.scripts.size >= 2 && !isOrdinaryMix(token.scripts)) {
		hits.push({ reason: "MIXED_SCRIPT", lookalikes: token.lookalikes });
		return;
	}
	if (token.asciiLetter) {
		const ascii = token.lookalikes.filter((entry) =>
			(table.mapping.get(entry.cp) ?? []).every((cp) => cp < 0x80),
		);
		if (ascii.length > 0) {
			hits.push({ reason: "ASCII_LOOKALIKE", lookalikes: ascii });
		}
	}
}

/**
 * Finds lookalike code points in tokens that mix scripts, or that mix ASCII
 * letters with non-ASCII code points whose prototype is ASCII. Tokens are
 * runs of non-ASCII code points and ASCII letters or digits. This is a
 * limited review heuristic, not a UTS #39 restriction-level check.
 */
export function analyzeConfusableTokens(
	text: string,
	table: ConfusablesTable,
): ConfusableHit[] {
	const hits: ConfusableHit[] = [];
	if (PLAIN_TEXT.test(text)) {
		return hits;
	}
	let token: TokenState = {
		scripts: new Set(),
		lookalikes: [],
		asciiLetter: false,
	};
	let index = 0;
	for (const ch of text) {
		const cp = ch.codePointAt(0) ?? 0;
		if (cp < 0x80 && !isAsciiAlnum(cp)) {
			closeToken(token, table, hits);
			token = { scripts: new Set(), lookalikes: [], asciiLetter: false };
		} else {
			const script = scriptOf(cp);
			if (script !== null) {
				token.scripts.add(script);
			}
			if (isAsciiLetter(cp)) {
				token.asciiLetter = true;
			}
			if (cp >= 0x80 && table.mapping.has(cp)) {
				token.lookalikes.push({ cp, index });
			}
		}
		index += ch.length;
	}
	closeToken(token, table, hits);
	return hits;
}

/* ------------------------------------------------------------------ */
/* Escaping                                                            */
/* ------------------------------------------------------------------ */

type EscapeMode = "pointer" | "json-text";

function lookalikeIndexes(text: string, table: ConfusablesTable): Set<number> {
	const indexes = new Set<number>();
	for (const hit of analyzeConfusableTokens(text, table)) {
		for (const entry of hit.lookalikes) {
			indexes.add(entry.index);
		}
	}
	return indexes;
}

/**
 * Makes text safe to display. Control, invisible, bidi and lone-surrogate
 * code points become `\u{HEX}`; so do lookalikes inside flagged tokens when a
 * table is supplied. In `pointer` mode `~` and `/` follow RFC 6901 and the
 * backslash is escaped too. `json-text` expects JSON that already escapes
 * backslashes.
 */
function escapeText(
	text: string,
	table: ConfusablesTable | null,
	mode: EscapeMode,
): string {
	const flagged = table === null ? null : lookalikeIndexes(text, table);
	let out = "";
	let index = 0;
	for (const ch of text) {
		const cp = ch.codePointAt(0) ?? 0;
		if (mode === "pointer" && cp === 0x7e) {
			out += "~0";
		} else if (mode === "pointer" && cp === 0x2f) {
			out += "~1";
		} else if (
			cp < 0x20 ||
			(mode === "pointer" && cp === 0x5c) ||
			classifyCodePoint(cp) !== 0 ||
			flagged?.has(index) === true
		) {
			out += `\\u{${cp.toString(16).toUpperCase()}}`;
		} else {
			out += ch;
		}
		index += ch.length;
	}
	return out;
}

/* ------------------------------------------------------------------ */
/* Findings and skeleton collisions                                    */
/* ------------------------------------------------------------------ */

const MESSAGES = {
	invisible: "invisible or format control code points present",
	bidi: "bidirectional control code points present",
	mixedScript:
		"token mixes scripts and contains UTS #39 confusable code points; review required",
	asciiLookalike:
		"token mixes ASCII letters with non-ASCII code points that map to ASCII in UTS #39 confusables data",
	collision:
		"name shares a UTS #39 skeleton with a different name; the names may look identical",
	limit:
		"unicode inspection budget exhausted; remaining data was not inspected",
} as const;

function makeFinding(
	pointer: string,
	category: ScanFinding["category"],
	severity: Severity,
	points: readonly number[],
	message: string,
): ScanFinding {
	return {
		pointer,
		category,
		severity,
		codePoints: points.map((cp) => formatCodePoint(cp)),
		message,
	};
}

export interface NameEntry {
	/** Already RFC 6901 escaped, display-safe pointer of the name. */
	readonly pointer: string;
	readonly name: string;
}

function nonAsciiPoints(name: string): number[] {
	const points: number[] = [];
	for (const ch of name) {
		const cp = ch.codePointAt(0) ?? 0;
		if (cp >= 0x80) {
			pushUnique(points, cp);
		}
	}
	return points;
}

/**
 * Reports every entry whose name shares a collision key with a different
 * name. The key is the table skeleton with combining marks removed, so names
 * that differ only in a combining code point also collide. Identical names are
 * not collisions. The names themselves are never altered.
 */
export function findSkeletonCollisions(
	entries: readonly NameEntry[],
	table: ConfusablesTable,
): ScanFinding[] {
	const groups = new Map<string, NameEntry[]>();
	for (const entry of entries) {
		const key = collisionKeyOf(entry.name, table);
		const group = groups.get(key);
		if (group === undefined) {
			groups.set(key, [entry]);
		} else {
			group.push(entry);
		}
	}
	const wanted = new Set<NameEntry>();
	for (const group of groups.values()) {
		const first = group[0];
		if (
			first !== undefined &&
			group.some((entry) => entry.name !== first.name)
		) {
			for (const entry of group) {
				wanted.add(entry);
			}
		}
	}
	const findings: ScanFinding[] = [];
	for (const entry of entries) {
		if (wanted.has(entry)) {
			findings.push(
				makeFinding(
					entry.pointer,
					"CONFUSABLE",
					"QUARANTINE",
					nonAsciiPoints(entry.name),
					MESSAGES.collision,
				),
			);
		}
	}
	return findings;
}

/* ------------------------------------------------------------------ */
/* Bounded walker                                                      */
/* ------------------------------------------------------------------ */

export interface UnicodeScanOptions {
	/** Supplies `elapsedMs`; without it `elapsedMs` is always 0. */
	readonly clock?: Clock;
	/** Budgets may only be tightened below `UNICODE_LIMITS`. */
	readonly maxDepth?: number;
	readonly maxNodes?: number;
	readonly maxChars?: number;
	readonly maxFindings?: number;
}

function tighten(requested: number | undefined, ceiling: number): number {
	if (requested === undefined || Number.isNaN(requested)) {
		return ceiling;
	}
	return Math.max(1, Math.min(ceiling, Math.floor(requested)));
}

class Collector {
	readonly findings: ScanFinding[] = [];
	readonly table: ConfusablesTable;
	readonly maxDepth: number;
	readonly maxNodes: number;
	readonly maxChars: number;
	readonly maxFindings: number;
	nodes = 0;
	chars = 0;
	halted = false;

	constructor(table: ConfusablesTable, options: UnicodeScanOptions) {
		this.table = table;
		this.maxDepth = tighten(options.maxDepth, UNICODE_LIMITS.maxDepth);
		this.maxNodes = tighten(options.maxNodes, UNICODE_LIMITS.maxNodes);
		this.maxChars = tighten(options.maxChars, UNICODE_LIMITS.maxChars);
		this.maxFindings = tighten(options.maxFindings, UNICODE_LIMITS.maxFindings);
	}

	add(finding: ScanFinding): void {
		if (this.halted) {
			return;
		}
		if (this.findings.length >= this.maxFindings) {
			this.halt(finding.pointer);
			return;
		}
		this.findings.push(finding);
	}

	halt(pointer: string): void {
		if (this.halted) {
			return;
		}
		this.halted = true;
		this.findings.push(
			makeFinding(pointer, "LIMIT", "QUARANTINE", [], MESSAGES.limit),
		);
	}
}

type TextRole = "key" | "value";

function inspectText(
	collector: Collector,
	text: string,
	pointer: string,
	role: TextRole,
): void {
	collector.chars += text.length;
	if (collector.chars > collector.maxChars) {
		collector.halt(pointer);
		return;
	}
	const controls = analyzeControls(text);
	if (controls.bidi !== null) {
		collector.add(
			makeFinding(
				pointer,
				"BIDI",
				controls.bidi.severity,
				controls.bidi.points,
				MESSAGES.bidi,
			),
		);
	}
	if (controls.invisible !== null) {
		collector.add(
			makeFinding(
				pointer,
				"INVISIBLE",
				controls.invisible.severity,
				controls.invisible.points,
				MESSAGES.invisible,
			),
		);
	}
	const severity: Severity = role === "key" ? "QUARANTINE" : "WARN";
	for (const reason of ["MIXED_SCRIPT", "ASCII_LOOKALIKE"] as const) {
		const points: number[] = [];
		for (const hit of analyzeConfusableTokens(text, collector.table)) {
			if (hit.reason === reason) {
				for (const entry of hit.lookalikes) {
					pushUnique(points, entry.cp);
				}
			}
		}
		if (points.length > 0) {
			const message =
				reason === "MIXED_SCRIPT"
					? MESSAGES.mixedScript
					: MESSAGES.asciiLookalike;
			collector.add(
				makeFinding(pointer, "CONFUSABLE", severity, points, message),
			);
		}
	}
}

function walk(
	collector: Collector,
	value: JsonValue,
	pointer: string,
	depth: number,
): void {
	if (collector.halted) {
		return;
	}
	collector.nodes += 1;
	if (collector.nodes > collector.maxNodes) {
		collector.halt(pointer);
		return;
	}
	if (typeof value === "string") {
		inspectText(collector, value, pointer, "value");
		return;
	}
	if (value === null || typeof value !== "object") {
		return;
	}
	if (depth >= collector.maxDepth) {
		collector.halt(pointer);
		return;
	}
	if (Array.isArray(value)) {
		for (let index = 0; index < value.length; index += 1) {
			walk(collector, value[index] ?? null, `${pointer}/${index}`, depth + 1);
		}
		return;
	}
	const keys = Object.keys(value).sort();
	const entries: NameEntry[] = [];
	for (const key of keys) {
		const child = `${pointer}/${escapeText(key, collector.table, "pointer")}`;
		inspectText(collector, key, child, "key");
		entries.push({ pointer: child, name: key });
	}
	for (const finding of findSkeletonCollisions(entries, collector.table)) {
		collector.add(finding);
	}
	for (const entry of entries) {
		walk(collector, value[entry.name] ?? null, entry.pointer, depth + 1);
	}
}

function elapsedSince(options: UnicodeScanOptions, started: number): number {
	const ended = options.clock?.monotonicMs() ?? 0;
	return Math.max(0, ended - started);
}

/**
 * Scans JSON data. INVISIBLE/BIDI findings and CONFUSABLE findings are
 * separate findings with separate categories. Property names are judged
 * strictly (`QUARANTINE`); string values only warn. Colliding sibling
 * property names are reported as `QUARANTINE`. Nothing is rewritten.
 */
export function scanUnicode(
	value: JsonValue,
	table: ConfusablesTable,
	options: UnicodeScanOptions = {},
): ScanResult {
	const started = options.clock?.monotonicMs() ?? 0;
	const collector = new Collector(table, options);
	walk(collector, value, "", 0);
	return {
		findings: collector.findings,
		quarantinedNames: [],
		elapsedMs: elapsedSince(options, started),
	};
}

/* ------------------------------------------------------------------ */
/* Catalog inspection                                                  */
/* ------------------------------------------------------------------ */

const TOOL_PREFIX =
	/^\/(?:rawPages\/\d+\/tools\/\d+|effectiveTools\/\d+)(?=\/|$)/;

function isObject(
	value: JsonValue | undefined,
): value is { [key: string]: JsonValue } {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toolList(page: JsonValue | undefined): JsonValue[] | null {
	if (isObject(page) && Array.isArray(page.tools)) {
		return page.tools;
	}
	return null;
}

function nameOf(tool: JsonValue | undefined): string | null {
	if (isObject(tool) && typeof tool.name === "string") {
		return tool.name;
	}
	return null;
}

function nameEntries(
	tools: readonly JsonValue[],
	prefix: (index: number) => string,
	into: NameEntry[],
	names: Map<string, string | null>,
): void {
	const count = Math.min(tools.length, LIMITS.maxCatalogEntries);
	for (let index = 0; index < count; index += 1) {
		const name = nameOf(tools[index]);
		names.set(prefix(index), name);
		if (name !== null) {
			into.push({ pointer: `${prefix(index)}/name`, name });
		}
	}
}

/**
 * Inspects a catalog snapshot. Tool names are compared separately inside
 * `rawPages` and inside `effectiveTools`. `quarantinedNames` lists the exact
 * raw names of tools carrying a QUARANTINE or DENY finding.
 */
export function inspectCatalogUnicode(
	snapshot: CatalogSnapshot,
	table: ConfusablesTable,
	options: UnicodeScanOptions = {},
): ScanResult {
	const started = options.clock?.monotonicMs() ?? 0;
	const collector = new Collector(table, options);
	walk(collector, snapshot.serverId, "/serverId", 0);
	walk(collector, snapshot.rawPages, "/rawPages", 0);
	walk(collector, snapshot.effectiveTools, "/effectiveTools", 0);

	const names = new Map<string, string | null>();
	const rawEntries: NameEntry[] = [];
	const effectiveEntries: NameEntry[] = [];
	const pages = Math.min(snapshot.rawPages.length, LIMITS.maxCatalogPages);
	for (let page = 0; page < pages; page += 1) {
		const tools = toolList(snapshot.rawPages[page]);
		if (tools !== null) {
			nameEntries(
				tools,
				(index) => `/rawPages/${page}/tools/${index}`,
				rawEntries,
				names,
			);
		}
	}
	nameEntries(
		snapshot.effectiveTools,
		(index) => `/effectiveTools/${index}`,
		effectiveEntries,
		names,
	);
	for (const entries of [rawEntries, effectiveEntries]) {
		for (const finding of findSkeletonCollisions(entries, table)) {
			collector.add(finding);
		}
	}

	const quarantined = new Set<string>();
	for (const finding of collector.findings) {
		if (finding.severity === "WARN") {
			continue;
		}
		const hit = TOOL_PREFIX.exec(finding.pointer);
		if (hit === null || !names.has(hit[0])) {
			continue;
		}
		const name = names.get(hit[0]) ?? null;
		quarantined.add(
			name !== null && name.length <= LIMITS.maxId
				? name
				: `~unnamed:${hit[0]}`,
		);
	}
	return {
		findings: collector.findings,
		quarantinedNames: [...quarantined].sort(),
		elapsedMs: elapsedSince(options, started),
	};
}

/* ------------------------------------------------------------------ */
/* Raw/effective diff                                                  */
/* ------------------------------------------------------------------ */

export type DiffPathToken = string | number;

export type DiffEntry =
	| {
			readonly op: "add";
			readonly pointer: string;
			readonly path: readonly DiffPathToken[];
			readonly after: JsonValue;
			readonly afterText: string;
	  }
	| {
			readonly op: "remove";
			readonly pointer: string;
			readonly path: readonly DiffPathToken[];
			readonly before: JsonValue;
			readonly beforeText: string;
	  }
	| {
			readonly op: "change";
			readonly pointer: string;
			readonly path: readonly DiffPathToken[];
			readonly before: JsonValue;
			readonly after: JsonValue;
			readonly beforeText: string;
			readonly afterText: string;
	  };

interface DiffContext {
	readonly table: ConfusablesTable | null;
	readonly entries: DiffEntry[];
}

function displayText(value: JsonValue, table: ConfusablesTable | null): string {
	let text = JSON.stringify(value);
	let suffix = "";
	if (text.length > LIMITS.maxPreviewChars) {
		let cut = LIMITS.maxPreviewChars;
		const last = text.charCodeAt(cut - 1);
		if (last >= 0xd800 && last <= 0xdbff) {
			cut -= 1;
		}
		suffix = `\u2026[truncated ${text.length - cut} chars]`;
		text = text.slice(0, cut);
	}
	return `${escapeText(text, table, "json-text")}${suffix}`;
}

function pointerOf(
	path: readonly DiffPathToken[],
	table: ConfusablesTable | null,
): string {
	let out = "";
	for (const token of path) {
		out += `/${typeof token === "number" ? String(token) : escapeText(token, table, "pointer")}`;
	}
	return out;
}

function record(ctx: DiffContext, entry: DiffEntry): void {
	if (ctx.entries.length >= UNICODE_LIMITS.maxDiffEntries) {
		throw new UnicodeInspectionError("DIFF_LIMIT");
	}
	ctx.entries.push(entry);
}

function diffInto(
	ctx: DiffContext,
	before: JsonValue,
	after: JsonValue,
	path: readonly DiffPathToken[],
	depth: number,
): void {
	if (before === after) {
		return;
	}
	if (depth > UNICODE_LIMITS.maxDepth) {
		throw new UnicodeInspectionError("DIFF_LIMIT");
	}
	if (Array.isArray(before) && Array.isArray(after)) {
		const length = Math.max(before.length, after.length);
		for (let index = 0; index < length; index += 1) {
			const next = [...path, index];
			if (index >= before.length) {
				addEntry(ctx, next, after[index] ?? null);
			} else if (index >= after.length) {
				removeEntry(ctx, next, before[index] ?? null);
			} else {
				diffInto(
					ctx,
					before[index] ?? null,
					after[index] ?? null,
					next,
					depth + 1,
				);
			}
		}
		return;
	}
	if (isObject(before) && isObject(after)) {
		const keys = new Set([...Object.keys(before), ...Object.keys(after)]);
		for (const key of [...keys].sort()) {
			const next = [...path, key];
			const inBefore = Object.hasOwn(before, key);
			const inAfter = Object.hasOwn(after, key);
			if (!inBefore) {
				addEntry(ctx, next, after[key] ?? null);
			} else if (!inAfter) {
				removeEntry(ctx, next, before[key] ?? null);
			} else {
				diffInto(ctx, before[key] ?? null, after[key] ?? null, next, depth + 1);
			}
		}
		return;
	}
	record(ctx, {
		op: "change",
		pointer: pointerOf(path, ctx.table),
		path,
		before,
		after,
		beforeText: displayText(before, ctx.table),
		afterText: displayText(after, ctx.table),
	});
}

function addEntry(
	ctx: DiffContext,
	path: readonly DiffPathToken[],
	after: JsonValue,
): void {
	record(ctx, {
		op: "add",
		pointer: pointerOf(path, ctx.table),
		path,
		after,
		afterText: displayText(after, ctx.table),
	});
}

function removeEntry(
	ctx: DiffContext,
	path: readonly DiffPathToken[],
	before: JsonValue,
): void {
	record(ctx, {
		op: "remove",
		pointer: pointerOf(path, ctx.table),
		path,
		before,
		beforeText: displayText(before, ctx.table),
	});
}

/**
 * Deterministic JSON-pointer diff. Object keys are visited in UTF-16 order,
 * arrays positionally. A type change is one `change` at that pointer. The
 * `pointer` and `*Text` fields are display-safe; `path`, `before` and
 * `after` keep the exact raw representation. Inputs are never modified.
 * Throws `UnicodeInspectionError("DIFF_LIMIT")` past the depth or entry bound.
 */
export function diffJson(
	before: JsonValue,
	after: JsonValue,
	table: ConfusablesTable | null = null,
): DiffEntry[] {
	const ctx: DiffContext = { table, entries: [] };
	diffInto(ctx, before, after, [], 0);
	return ctx.entries;
}

export interface CatalogDiffInput {
	readonly raw: JsonValue;
	readonly effective: JsonValue;
	/** Digests computed over the raw and effective views by the caller. */
	readonly digests: CatalogDigests;
}

export interface CatalogDiff {
	readonly raw: JsonValue;
	readonly effective: JsonValue;
	readonly digests: CatalogDigests;
	readonly entries: DiffEntry[];
	readonly nonClaim: typeof UTR39_NON_CLAIM;
}

/**
 * Diffs a raw view against its effective view. Both views and both original
 * digests are returned as given (same references, unchanged digest values).
 */
export function diffCatalog(
	input: CatalogDiffInput,
	table: ConfusablesTable | null = null,
): CatalogDiff {
	const { manifestDigest, effectiveSchemaDigest } = input.digests;
	if (
		!SHA256_HEX.test(manifestDigest) ||
		!SHA256_HEX.test(effectiveSchemaDigest)
	) {
		throw new UnicodeInspectionError("BAD_DIGEST");
	}
	return {
		raw: input.raw,
		effective: input.effective,
		digests: { manifestDigest, effectiveSchemaDigest },
		entries: diffJson(input.raw, input.effective, table),
		nonClaim: UTR39_NON_CLAIM,
	};
}
