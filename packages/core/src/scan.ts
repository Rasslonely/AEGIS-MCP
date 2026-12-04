/**
 * Bounded AST, credential and Unicode inspection (SYSTEM_ARCHITECTURE §3.5,
 * execution unit 07-01).
 *
 * The scanner walks `JsonValue` data and caller-designated schema-valued
 * locations and reports `ScanFinding`s. It is pure and browser-safe: no
 * runtime-specific imports, no I/O, no timers and no calls into any host
 * component. It never mutates, copies, strips or Unicode-normalizes the value
 * it inspects.
 *
 * Findings carry an RFC 6901 pointer whose unsafe characters are shown as
 * `\u{HEX}`, escaped code points, and a fixed message. Credential matches are
 * never echoed: not in the message, not in `codePoints`, and not in a pointer
 * (a property name that matches a credential pattern is replaced by
 * `~redacted-key-N`). Every traversal is bounded by depth, node count,
 * character count, work steps and a finding cap. A spent budget is reported as
 * an explicit `LIMIT` finding, never silently truncated.
 *
 * Credential detection uses hand-written matchers. Each candidate position
 * examines a bounded window, and a failed run is skipped as a whole, so the
 * cost is linear in the string length regardless of adversarial repetition.
 * High entropy alone is a `WARN`/`QUARANTINE` heuristic and never a `DENY`.
 */

import { type CatalogSnapshot, LIMITS } from "./artifacts.js";
import { MAX_JSON_DEPTH } from "./canonical.js";
import type {
	Clock,
	Decision,
	JsonValue,
	ScanFinding,
	ScanResult,
} from "./contracts.js";

type Severity = ScanFinding["severity"];
type Category = ScanFinding["category"];

/** Structural confusables lookup interface matching `ConfusablesTable`. */
export interface ConfusableMappingSource {
	readonly mapping: ReadonlyMap<number, readonly number[]>;
}

/**
 * Compact browser-safe default confusable prototype subset (Cyrillic, Greek,
 * Armenian, and Fullwidth Latin homoglyphs) used when callers do not supply the
 * full verified UTS #39 `confusables.txt` table.
 */
const BUILTIN_CONFUSABLE_PAIRS: ReadonlyArray<readonly [number, number]> = [
	// Cyrillic -> Latin
	[0x0405, 0x0053],
	[0x0406, 0x0049],
	[0x0408, 0x004a],
	[0x0410, 0x0041],
	[0x0412, 0x0042],
	[0x0415, 0x0045],
	[0x041a, 0x004b],
	[0x041c, 0x004d],
	[0x041d, 0x0048],
	[0x041e, 0x004f],
	[0x0420, 0x0050],
	[0x0421, 0x0043],
	[0x0422, 0x0054],
	[0x0425, 0x0058],
	[0x0430, 0x0061],
	[0x0435, 0x0065],
	[0x043e, 0x006f],
	[0x0440, 0x0070],
	[0x0441, 0x0063],
	[0x0443, 0x0079],
	[0x0445, 0x0078],
	[0x0455, 0x0073],
	[0x0456, 0x0069],
	[0x0458, 0x006a],
	[0x04bb, 0x0068],
	[0x04cf, 0x006c],
	[0x0501, 0x0064],
	[0x051b, 0x0071],
	[0x051d, 0x0077],
	// Greek -> Latin
	[0x0391, 0x0041],
	[0x0392, 0x0042],
	[0x0395, 0x0045],
	[0x0396, 0x005a],
	[0x0397, 0x0048],
	[0x0399, 0x0049],
	[0x039a, 0x004b],
	[0x039c, 0x004d],
	[0x039d, 0x004e],
	[0x039f, 0x004f],
	[0x03a1, 0x0050],
	[0x03a4, 0x0054],
	[0x03a7, 0x0058],
	[0x03b1, 0x0061],
	[0x03b9, 0x0069],
	[0x03ba, 0x006b],
	[0x03bd, 0x0076],
	[0x03bf, 0x006f],
	[0x03c1, 0x0070],
	// Armenian -> Latin
	[0x0570, 0x0068],
	[0x0578, 0x006e],
	[0x0581, 0x0067],
	[0x0585, 0x006f],
];

function createBuiltinConfusablesTable(): ConfusableMappingSource {
	const mapping = new Map<number, readonly number[]>();
	for (const [source, target] of BUILTIN_CONFUSABLE_PAIRS) {
		mapping.set(source, [target]);
	}
	for (let cp = 0xff01; cp <= 0xff5e; cp += 1) {
		mapping.set(cp, [cp - 0xfee0]);
	}
	return { mapping };
}

const DEFAULT_CONFUSABLES_TABLE: ConfusableMappingSource =
	createBuiltinConfusablesTable();

/** Default and maximum budgets for one scan section. */
export const SCAN_LIMITS = {
	maxDepth: MAX_JSON_DEPTH,
	maxNodes: 10_000,
	maxChars: LIMITS.maxManifestBytes,
	maxSteps: 250_000,
	maxFindings: 100,
} as const;

export interface ScanOptions {
	/** Supplies `elapsedMs`; without it `elapsedMs` is always 0. */
	readonly clock?: Clock;
	/**
	 * RFC 6901 pointers (relative to the scanned root) of schema-valued
	 * locations. `$ref`/`$dynamicRef`/`$id` are only judged inside them.
	 */
	readonly schemaPointers?: readonly string[];
	/** Severity of the high-entropy heuristic; defaults to `WARN`. */
	readonly entropySeverity?: "WARN" | "QUARANTINE";
	/** Optional full UTS #39 confusables table (defaults to built-in subset). */
	readonly confusablesTable?: ConfusableMappingSource;
	/** Budgets may only be tightened below `SCAN_LIMITS`. */
	readonly maxDepth?: number;
	readonly maxNodes?: number;
	readonly maxChars?: number;
	readonly maxSteps?: number;
	readonly maxFindings?: number;
}

/* ------------------------------------------------------------------ */
/* Budgets                                                             */
/* ------------------------------------------------------------------ */

interface Budgets {
	readonly maxDepth: number;
	readonly maxNodes: number;
	readonly maxChars: number;
	readonly maxSteps: number;
	readonly maxFindings: number;
}

function tighten(requested: number | undefined, ceiling: number): number {
	if (requested === undefined || Number.isNaN(requested)) {
		return ceiling;
	}
	return Math.max(1, Math.min(ceiling, Math.floor(requested)));
}

function resolveBudgets(options: ScanOptions): Budgets {
	return {
		maxDepth: tighten(options.maxDepth, SCAN_LIMITS.maxDepth),
		maxNodes: tighten(options.maxNodes, SCAN_LIMITS.maxNodes),
		maxChars: tighten(options.maxChars, SCAN_LIMITS.maxChars),
		maxSteps: tighten(options.maxSteps, SCAN_LIMITS.maxSteps),
		maxFindings: tighten(options.maxFindings, SCAN_LIMITS.maxFindings),
	};
}

type LimitKind = "depth" | "nodes" | "chars" | "steps" | "invalid";

interface Section {
	nodes: number;
	chars: number;
	steps: number;
	halted: boolean;
	readonly reported: Set<LimitKind>;
}

function newSection(): Section {
	return { nodes: 0, chars: 0, steps: 0, halted: false, reported: new Set() };
}

const SEVERITY_BY_RANK: readonly Severity[] = ["WARN", "QUARANTINE", "DENY"];

function rankOf(severity: Severity): number {
	return SEVERITY_BY_RANK.indexOf(severity) + 1;
}

/* ------------------------------------------------------------------ */
/* Character classes and Unicode classification                        */
/* ------------------------------------------------------------------ */

function isDigit(code: number): boolean {
	return code >= 0x30 && code <= 0x39;
}
function isUpper(code: number): boolean {
	return code >= 0x41 && code <= 0x5a;
}
function isLower(code: number): boolean {
	return code >= 0x61 && code <= 0x7a;
}
function isAlnum(code: number): boolean {
	return isDigit(code) || isUpper(code) || isLower(code);
}
function isUpperDigit(code: number): boolean {
	return isDigit(code) || isUpper(code);
}
function isAlnumUnderscore(code: number): boolean {
	return isAlnum(code) || code === 0x5f;
}
function isAlnumDash(code: number): boolean {
	return isAlnum(code) || code === 0x2d;
}
function isWordDash(code: number): boolean {
	return isAlnum(code) || code === 0x5f || code === 0x2d;
}
function isBearerChar(code: number): boolean {
	return (
		isWordDash(code) ||
		code === 0x2e ||
		code === 0x7e ||
		code === 0x2b ||
		code === 0x2f ||
		code === 0x3d
	);
}
function isBasicChar(code: number): boolean {
	return isAlnum(code) || code === 0x2b || code === 0x2f || code === 0x3d;
}
function isEntropyChar(code: number): boolean {
	return isBasicChar(code) || code === 0x5f || code === 0x2d;
}
function isSpace(code: number): boolean {
	return code === 0x20 || code === 0x09;
}
function isBlank(code: number): boolean {
	return isSpace(code) || code === 0x0a || code === 0x0d;
}
function isQuote(code: number): boolean {
	return code === 0x22 || code === 0x27 || code === 0x60;
}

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

function formatCodePoint(cp: number): string {
	return `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
}

/** Code point at `index`; a lone surrogate is returned as itself. */
function codePointAt(text: string, index: number): number {
	const unit = text.charCodeAt(index);
	if (unit >= 0xd800 && unit <= 0xdbff) {
		const next = text.charCodeAt(index + 1);
		if (next >= 0xdc00 && next <= 0xdfff) {
			return 0x10000 + ((unit - 0xd800) << 10) + (next - 0xdc00);
		}
	}
	return unit;
}

const MAX_REPORTED_CODE_POINTS = 16;

interface CodePointBag {
	readonly points: string[];
	total: number;
	severity: Severity;
}

interface UnicodeHits {
	bidi: CodePointBag | null;
	invisible: CodePointBag | null;
}

function record(
	bag: CodePointBag | null,
	cp: number,
	severity: Severity,
): CodePointBag {
	const target = bag ?? { points: [], total: 0, severity };
	target.total += 1;
	if (rankOf(severity) > rankOf(target.severity)) {
		target.severity = severity;
	}
	const label = formatCodePoint(cp);
	if (
		target.points.length < MAX_REPORTED_CODE_POINTS &&
		!target.points.includes(label)
	) {
		target.points.push(label);
	}
	return target;
}

function analyzeUnicode(text: string): UnicodeHits {
	const hits: UnicodeHits = { bidi: null, invisible: null };
	for (let index = 0; index < text.length; index += 1) {
		const unit = text.charCodeAt(index);
		if (unit >= 0x20 && unit < 0x7f) {
			continue;
		}
		const cp = codePointAt(text, index);
		if (cp > 0xffff) {
			index += 1;
		}
		const kind = classifyCodePoint(cp);
		if (kind === 1) {
			hits.bidi = record(hits.bidi, cp, "QUARANTINE");
		} else if (kind === 2) {
			hits.invisible = record(hits.invisible, cp, "WARN");
		} else if (kind === 3) {
			hits.invisible = record(hits.invisible, cp, "QUARANTINE");
		}
	}
	return hits;
}

/** RFC 6901 token escaping plus `\u{HEX}` for characters unsafe to display. */
function escapeSegment(key: string): string {
	let out = "";
	for (let index = 0; index < key.length; index += 1) {
		const cp = codePointAt(key, index);
		const width = cp > 0xffff ? 2 : 1;
		if (cp === 0x7e) {
			out += "~0";
		} else if (cp === 0x2f) {
			out += "~1";
		} else if (cp < 0x20 || cp === 0x5c || classifyCodePoint(cp) !== 0) {
			out += `\\u{${cp.toString(16).toUpperCase()}}`;
		} else {
			out += key.slice(index, index + width);
		}
		index += width - 1;
	}
	return out;
}

/* ------------------------------------------------------------------ */
/* Credential matchers                                                 */
/* ------------------------------------------------------------------ */

interface PrefixRule {
	readonly label: string;
	readonly prefixes: readonly string[];
	readonly body: (code: number) => boolean;
	readonly min: number;
	readonly max: number;
}

const OPEN = Number.POSITIVE_INFINITY;

const PREFIX_RULES: readonly PrefixRule[] = [
	{
		label: "AWS access key id",
		prefixes: ["AKIA", "ASIA", "ABIA", "ACCA"],
		body: isUpperDigit,
		min: 16,
		max: 16,
	},
	{
		label: "GitHub token",
		prefixes: ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
		body: isAlnum,
		min: 36,
		max: OPEN,
	},
	{
		label: "GitHub fine-grained token",
		prefixes: ["github_pat_"],
		body: isAlnumUnderscore,
		min: 22,
		max: OPEN,
	},
	{
		label: "OpenAI or Anthropic API key",
		prefixes: ["sk-"],
		body: isWordDash,
		min: 20,
		max: OPEN,
	},
	{
		label: "Slack token",
		prefixes: ["xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-", "xapp-"],
		body: isAlnumDash,
		min: 10,
		max: OPEN,
	},
	{
		label: "Google API key",
		prefixes: ["AIza"],
		body: isWordDash,
		min: 35,
		max: 35,
	},
	{
		label: "Stripe live key",
		prefixes: ["sk_live_", "rk_live_"],
		body: isAlnum,
		min: 16,
		max: OPEN,
	},
];

/**
 * Finds `prefix` followed by a body run of the required length. Each
 * candidate inspects at most `max + 1` (or `min`) characters. After a run that
 * ended short, every later start inside it would be shorter still, so the
 * search resumes after the run.
 */
function matchPrefixRule(text: string, rule: PrefixRule): boolean {
	const window = Number.isFinite(rule.max) ? rule.max + 1 : rule.min;
	for (const prefix of rule.prefixes) {
		let from = 0;
		for (;;) {
			const at = text.indexOf(prefix, from);
			if (at < 0) {
				break;
			}
			from = at + 1;
			if (at > 0 && isAlnum(text.charCodeAt(at - 1))) {
				continue;
			}
			const bodyStart = at + prefix.length;
			const stop = Math.min(text.length, bodyStart + window);
			let end = bodyStart;
			while (end < stop && rule.body(text.charCodeAt(end))) {
				end += 1;
			}
			const length = end - bodyStart;
			if (length >= rule.min && length <= rule.max) {
				return true;
			}
			if (length < rule.min) {
				from = Math.max(from, end);
			}
		}
	}
	return false;
}

function runEnd(
	text: string,
	start: number,
	accept: (c: number) => boolean,
	limit: number = text.length - start,
): number {
	const stop = Math.min(text.length, start + limit);
	let end = start;
	while (end < stop && accept(text.charCodeAt(end))) {
		end += 1;
	}
	return end;
}

/** Three dot-separated base64url segments; the first two start with `eyJ`. */
function matchJwt(text: string): boolean {
	let from = 0;
	for (;;) {
		const at = text.indexOf("eyJ", from);
		if (at < 0) {
			return false;
		}
		from = at + 1;
		if (at > 0 && isWordDash(text.charCodeAt(at - 1))) {
			continue;
		}
		const headerEnd = runEnd(text, at, isWordDash);
		if (headerEnd - at < 8 || text.charCodeAt(headerEnd) !== 0x2e) {
			continue;
		}
		const payload = headerEnd + 1;
		if (!text.startsWith("eyJ", payload)) {
			continue;
		}
		const payloadEnd = runEnd(text, payload, isWordDash);
		if (payloadEnd - payload >= 8 && text.charCodeAt(payloadEnd) === 0x2e) {
			return true;
		}
	}
}

const PEM_WINDOW = 48;

function matchPrivateKeyBlock(text: string): boolean {
	const marker = "-----BEGIN ";
	let from = 0;
	for (;;) {
		const at = text.indexOf(marker, from);
		if (at < 0) {
			return false;
		}
		from = at + 1;
		const start = at + marker.length;
		const head = text.slice(start, start + PEM_WINDOW);
		const keyAt = head.indexOf("PRIVATE KEY");
		if (keyAt < 0) {
			continue;
		}
		const tail = head.slice(keyAt + "PRIVATE KEY".length);
		if (!(tail.startsWith("-----") || tail.startsWith(" BLOCK-----"))) {
			continue;
		}
		let words = true;
		for (let index = 0; index < keyAt; index += 1) {
			const code = head.charCodeAt(index);
			if (!(isUpper(code) || code === 0x20)) {
				words = false;
				break;
			}
		}
		if (words) {
			return true;
		}
	}
}

function foldMatches(text: string, at: number, word: string): boolean {
	if (at + word.length > text.length) {
		return false;
	}
	for (let index = 0; index < word.length; index += 1) {
		if ((text.charCodeAt(at + index) | 0x20) !== word.charCodeAt(index)) {
			return false;
		}
	}
	return true;
}

const TOKEN_WINDOW = 256;

/** At least two uppercase letters or one digit, and enough distinct symbols. */
function looksRandom(value: string, minLength: number): boolean {
	if (value.length < minLength) {
		return false;
	}
	let uppers = 0;
	let digits = 0;
	const seen = new Set<number>();
	for (let index = 0; index < value.length; index += 1) {
		const code = value.charCodeAt(index);
		if (isUpper(code)) {
			uppers += 1;
		} else if (isDigit(code)) {
			digits += 1;
		}
		seen.add(code);
	}
	return (digits >= 1 || uppers >= 2) && seen.size >= 6;
}

/** `Bearer`/`Basic` followed by a random-looking credential token. */
function matchAuthScheme(
	text: string,
	scheme: string,
	accept: (c: number) => boolean,
	minToken: number,
): boolean {
	const first = scheme.charCodeAt(0);
	for (let at = 0; at + scheme.length < text.length; at += 1) {
		if ((text.charCodeAt(at) | 0x20) !== first) {
			continue;
		}
		if (at > 0 && isAlnum(text.charCodeAt(at - 1))) {
			continue;
		}
		if (!foldMatches(text, at, scheme)) {
			continue;
		}
		let start = at + scheme.length;
		const gapStart = start;
		while (
			start < text.length &&
			start - gapStart < 4 &&
			isSpace(text.charCodeAt(start))
		) {
			start += 1;
		}
		if (start === gapStart) {
			continue;
		}
		const end = runEnd(text, start, accept, TOKEN_WINDOW);
		if (looksRandom(text.slice(start, end), minToken)) {
			return true;
		}
	}
	return false;
}

const SECRET_WORDS: readonly string[] = [
	"password",
	"passwd",
	"passphrase",
	"secret",
	"token",
	"apikey",
	"secretkey",
	"accesskey",
	"privatekey",
];

/** True if the text before `end` ends with a secret word (`_`/`-` allowed inside). */
function endsWithSecretWord(text: string, end: number): boolean {
	for (const word of SECRET_WORDS) {
		let cursor = end - 1;
		let index = word.length - 1;
		let spare = word.length;
		while (index >= 0 && cursor >= 0) {
			const code = text.charCodeAt(cursor);
			if (
				index < word.length - 1 &&
				spare > 0 &&
				(code === 0x5f || code === 0x2d)
			) {
				cursor -= 1;
				spare -= 1;
			} else if ((code | 0x20) === word.charCodeAt(index)) {
				cursor -= 1;
				index -= 1;
			} else {
				break;
			}
		}
		if (index < 0) {
			return true;
		}
	}
	return false;
}

const PLACEHOLDER_STARTS = "<{$%*[(";

/** A single-token value that plausibly is a real secret, not a placeholder. */
function looksSecretValue(value: string): boolean {
	if (value.length < 8) {
		return false;
	}
	if (PLACEHOLDER_STARTS.includes(value.charAt(0))) {
		return false;
	}
	return looksRandom(value, 8);
}

function isValueChar(code: number): boolean {
	return (
		code > 0x20 &&
		code !== 0x7f &&
		!isQuote(code) &&
		code !== 0x2c &&
		code !== 0x3b &&
		code !== 0x26
	);
}

/** `<secret word> = <value>` or `<secret word>: <value>` inside free text. */
function matchAssignment(text: string): boolean {
	for (let at = 1; at < text.length; at += 1) {
		const separator = text.charCodeAt(at);
		if (separator !== 0x3d && separator !== 0x3a) {
			continue;
		}
		let keyEnd = at;
		let skipped = 0;
		while (keyEnd > 0 && skipped < 8 && isBlank(text.charCodeAt(keyEnd - 1))) {
			keyEnd -= 1;
			skipped += 1;
		}
		if (keyEnd > 0 && isQuote(text.charCodeAt(keyEnd - 1))) {
			keyEnd -= 1;
		}
		if (!endsWithSecretWord(text, keyEnd)) {
			continue;
		}
		let valueStart = at + 1;
		skipped = 0;
		while (
			valueStart < text.length &&
			skipped < 8 &&
			isBlank(text.charCodeAt(valueStart))
		) {
			valueStart += 1;
			skipped += 1;
		}
		if (valueStart < text.length && isQuote(text.charCodeAt(valueStart))) {
			valueStart += 1;
		}
		const valueEnd = runEnd(text, valueStart, isValueChar, TOKEN_WINDOW);
		if (looksSecretValue(text.slice(valueStart, valueEnd))) {
			return true;
		}
	}
	return false;
}

/** Labels (never matched text) of every credential rule that hits `text`. */
function credentialLabels(text: string): string[] {
	const labels: string[] = [];
	if (text.length < 12) {
		return labels;
	}
	for (const rule of PREFIX_RULES) {
		if (matchPrefixRule(text, rule)) {
			labels.push(rule.label);
		}
	}
	if (matchJwt(text)) {
		labels.push("JSON Web Token");
	}
	if (matchPrivateKeyBlock(text)) {
		labels.push("private key block");
	}
	if (matchAuthScheme(text, "bearer", isBearerChar, 16)) {
		labels.push("Bearer credential");
	}
	if (matchAuthScheme(text, "basic", isBasicChar, 12)) {
		labels.push("Basic credential");
	}
	if (matchAssignment(text)) {
		labels.push("secret assignment");
	}
	return labels;
}

function isSecretKey(key: string): boolean {
	return endsWithSecretWord(key, key.length);
}

const ENTROPY_MIN_LENGTH = 32;
const ENTROPY_WINDOW = 4096;
const ENTROPY_THRESHOLD = 4.5;

function isEntropic(text: string, from: number, to: number): boolean {
	const counts = new Uint16Array(128);
	let upper = false;
	let lower = false;
	let digit = false;
	for (let index = from; index < to; index += 1) {
		const code = text.charCodeAt(index);
		counts[code] = (counts[code] ?? 0) + 1;
		upper = upper || isUpper(code);
		lower = lower || isLower(code);
		digit = digit || isDigit(code);
	}
	if (!(upper && lower && digit)) {
		return false;
	}
	const length = to - from;
	let bits = 0;
	for (const count of counts) {
		if (count > 0) {
			const share = count / length;
			bits -= share * Math.log2(share);
		}
	}
	return bits >= ENTROPY_THRESHOLD;
}

/** True when a long mixed-case alphanumeric token has random-looking entropy. */
function hasHighEntropyToken(text: string): boolean {
	let start = -1;
	for (let index = 0; index <= text.length; index += 1) {
		if (index < text.length && isEntropyChar(text.charCodeAt(index))) {
			if (start < 0) {
				start = index;
			}
			continue;
		}
		if (start >= 0) {
			if (
				index - start >= ENTROPY_MIN_LENGTH &&
				isEntropic(text, start, Math.min(index, start + ENTROPY_WINDOW))
			) {
				return true;
			}
			start = -1;
		}
	}
	return false;
}

/* ------------------------------------------------------------------ */
/* Schema locations                                                    */
/* ------------------------------------------------------------------ */

/** How a value is interpreted: instance data, or a schema-shaped position. */
type Mode = "data" | "schema" | "schemaMap" | "schemaList";

const SCHEMA_SINGLE: ReadonlySet<string> = new Set([
	"items",
	"additionalItems",
	"additionalProperties",
	"contains",
	"not",
	"if",
	"then",
	"else",
	"propertyNames",
	"unevaluatedItems",
	"unevaluatedProperties",
	"contentSchema",
]);
const SCHEMA_LIST: ReadonlySet<string> = new Set([
	"allOf",
	"anyOf",
	"oneOf",
	"prefixItems",
	"items",
]);
const SCHEMA_MAP: ReadonlySet<string> = new Set([
	"properties",
	"patternProperties",
	"$defs",
	"definitions",
	"dependentSchemas",
	"dependencies",
]);
const REF_KEYWORDS: ReadonlySet<string> = new Set([
	"$ref",
	"$dynamicRef",
	"$recursiveRef",
]);

function schemaChildMode(keyword: string, child: JsonValue | undefined): Mode {
	if (Array.isArray(child)) {
		return SCHEMA_LIST.has(keyword) ? "schemaList" : "data";
	}
	if (typeof child === "object" && child !== null) {
		if (SCHEMA_SINGLE.has(keyword)) {
			return "schema";
		}
		if (SCHEMA_MAP.has(keyword)) {
			return "schemaMap";
		}
	}
	return "data";
}

interface Trie {
	terminal: boolean;
	readonly children: Map<string, Trie>;
}

function newTrie(): Trie {
	return { terminal: false, children: new Map() };
}

function insertPath(root: Trie, segments: readonly string[]): void {
	let node = root;
	for (const segment of segments) {
		let next = node.children.get(segment);
		if (next === undefined) {
			next = newTrie();
			node.children.set(segment, next);
		}
		node = next;
	}
	node.terminal = true;
}

function decodeToken(token: string): string {
	for (
		let index = token.indexOf("~");
		index >= 0;
		index = token.indexOf("~", index + 1)
	) {
		const next = token.charAt(index + 1);
		if (next !== "0" && next !== "1") {
			throw new RangeError("schema pointer contains an invalid escape");
		}
	}
	return token.replaceAll("~1", "/").replaceAll("~0", "~");
}

function parsePointer(pointer: string): string[] {
	if (pointer === "") {
		return [];
	}
	if (!pointer.startsWith("/")) {
		throw new RangeError("schema pointer must be an RFC 6901 JSON pointer");
	}
	return pointer.slice(1).split("/").map(decodeToken);
}

function buildTrie(pointers: readonly string[] | undefined): Trie | null {
	if (pointers === undefined || pointers.length === 0) {
		return null;
	}
	const root = newTrie();
	for (const pointer of pointers) {
		insertPath(root, parsePointer(pointer));
	}
	return root;
}

/* ------------------------------------------------------------------ */
/* Traversal                                                           */
/* ------------------------------------------------------------------ */

interface PathNode {
	readonly parent: PathNode | null;
	readonly segment: string;
}

interface Frame {
	readonly base: string;
	readonly path: PathNode | null;
	/** Number of containers enclosing this value. */
	readonly level: number;
	readonly mode: Mode;
	readonly trie: Trie | null;
}

function descend(
	frame: Frame,
	level: number,
	rawKey: string,
	segment: string,
	fallback: Mode,
): Frame {
	const trie = frame.trie?.children.get(rawKey) ?? null;
	return {
		base: frame.base,
		path: { parent: frame.path, segment },
		level,
		mode: trie?.terminal === true ? "schema" : fallback,
		trie,
	};
}

const NO_LABELS: readonly string[] = [];
const MAX_JOINED_CHARS = LIMITS.maxText;

const SCRIPT_NAMES = [
	"Latin",
	"Cyrillic",
	"Greek",
	"Armenian",
	"Hebrew",
	"Arabic",
] as const;
const SCRIPT_PATTERNS: ReadonlyArray<readonly [string, RegExp]> =
	SCRIPT_NAMES.map((name) => [name, new RegExp(`^\\p{Script=${name}}$`, "u")]);
const ANY_LETTER_RE = /^\p{L}$/u;
const COMBINING_MARKS_RE = /\p{M}/gu;

function scriptTagOf(cp: number): string | null {
	if (cp < 0x80) return isUpper(cp) || isLower(cp) ? "Latin" : null;
	const ch = String.fromCodePoint(cp);
	for (const [name, re] of SCRIPT_PATTERNS) {
		if (re.test(ch)) return name;
	}
	return ANY_LETTER_RE.test(ch) ? "Other" : null;
}

function collectConfusablePoints(
	text: string,
	mapping: ReadonlyMap<number, readonly number[]>,
): string[] {
	const points: string[] = [];
	const seen = new Set<string>();
	const pushPt = (cp: number): void => {
		const label = formatCodePoint(cp);
		if (!seen.has(label) && points.length < MAX_REPORTED_CODE_POINTS) {
			seen.add(label);
			points.push(label);
		}
	};
	const hasAsciiLetterInText = /[A-Za-z]/.test(text);
	let scripts = new Set<string>();
	let hasAscii = false;
	let lookalikes: number[] = [];

	const flushToken = (): void => {
		if (lookalikes.length > 0) {
			const mixed = scripts.size >= 2;
			const hasAsciiMapped =
				hasAscii &&
				lookalikes.some((cp) => {
					const proto = mapping.get(cp);
					return proto?.every((m) => m < 0x80) ?? false;
				});
			const standaloneEmbedded =
				hasAsciiLetterInText &&
				!hasAscii &&
				lookalikes.every((cp) => {
					const proto = mapping.get(cp);
					return (
						proto !== undefined &&
						proto.length > 0 &&
						proto.every((m) => m < 0x80)
					);
				});
			if (mixed || hasAsciiMapped || standaloneEmbedded) {
				for (const cp of lookalikes) pushPt(cp);
			}
		}
		scripts = new Set();
		hasAscii = false;
		lookalikes = [];
	};

	for (const ch of text) {
		const cp = ch.codePointAt(0) ?? 0;
		if (cp < 0x80 && !isAlnum(cp)) {
			flushToken();
			continue;
		}
		const script = scriptTagOf(cp);
		if (script !== null) scripts.add(script);
		if (isUpper(cp) || isLower(cp)) hasAscii = true;
		if (cp >= 0x80 && mapping.has(cp)) {
			lookalikes.push(cp);
		}
	}
	flushToken();
	return points;
}

function skeletonKeyOf(
	text: string,
	mapping: ReadonlyMap<number, readonly number[]>,
): string {
	let out = "";
	for (const ch of text) {
		const cp = ch.codePointAt(0) ?? 0;
		if (classifyCodePoint(cp) !== 0) continue;
		const mapped = mapping.get(cp);
		out += mapped === undefined ? ch : String.fromCodePoint(...mapped);
	}
	return out.replace(COMBINING_MARKS_RE, "");
}

class Scanner {
	readonly findings: ScanFinding[] = [];
	private readonly budgets: Budgets;
	private readonly entropySeverity: Severity;
	private readonly confusablesTable: ConfusableMappingSource;
	private section: Section = newSection();
	private suppressed = 0;
	private suppressedRank = 0;

	constructor(
		budgets: Budgets,
		entropySeverity: Severity,
		confusablesTable: ConfusableMappingSource = DEFAULT_CONFUSABLES_TABLE,
	) {
		this.budgets = budgets;
		this.entropySeverity = entropySeverity;
		this.confusablesTable = confusablesTable;
	}

	/** Records an externally detected finding (for example skeleton collisions). */
	addExternalFinding(finding: ScanFinding): void {
		this.add(
			finding.category,
			finding.severity,
			finding.pointer,
			[...finding.codePoints],
			finding.message,
		);
	}

	beginSection(): void {
		this.section = newSection();
	}

	scanRoot(
		value: JsonValue | undefined,
		base: string,
		trie: Trie | null,
	): void {
		const mode: Mode = trie?.terminal === true ? "schema" : "data";
		this.visit(value, { base, path: null, level: 0, mode, trie });
	}

	/** Records a limit that the caller detected before traversal. */
	reportLimit(pointer: string, message: string): void {
		this.add("LIMIT", "DENY", pointer, [], message);
	}

	finish(): ScanFinding[] {
		if (this.suppressed > 0) {
			const rank = Math.max(this.suppressedRank, 2);
			this.findings.push({
				pointer: "",
				category: "LIMIT",
				severity: SEVERITY_BY_RANK[rank - 1] ?? "DENY",
				codePoints: [],
				message: `finding cap of ${this.budgets.maxFindings} reached; ${this.suppressed} further findings were suppressed`,
			});
		}
		return this.findings;
	}

	private pointer(frame: Frame): string {
		const segments: string[] = [];
		for (let node = frame.path; node !== null; node = node.parent) {
			segments.push(node.segment);
		}
		segments.reverse();
		let out = frame.base;
		for (const segment of segments) {
			out += `/${segment}`;
		}
		return out;
	}

	private add(
		category: Category,
		severity: Severity,
		where: Frame | string,
		codePoints: string[],
		message: string,
	): void {
		if (this.findings.length >= this.budgets.maxFindings) {
			this.suppressed += 1;
			this.suppressedRank = Math.max(this.suppressedRank, rankOf(severity));
			return;
		}
		this.findings.push({
			pointer: typeof where === "string" ? where : this.pointer(where),
			category,
			severity,
			codePoints,
			message,
		});
	}

	private limit(kind: LimitKind, frame: Frame, message: string): void {
		const { section } = this;
		if (kind !== "depth" && kind !== "invalid") {
			section.halted = true;
		}
		if (section.reported.has(kind)) {
			return;
		}
		section.reported.add(kind);
		this.add("LIMIT", "DENY", frame, [], message);
	}

	private spend(steps: number, frame: Frame): boolean {
		const { section } = this;
		section.steps += steps;
		if (section.steps > this.budgets.maxSteps) {
			this.limit(
				"steps",
				frame,
				"work budget exhausted; remaining values were not inspected",
			);
			return false;
		}
		return true;
	}

	private enter(frame: Frame): boolean {
		const { section } = this;
		if (section.halted) {
			return false;
		}
		section.nodes += 1;
		if (section.nodes > this.budgets.maxNodes) {
			this.limit(
				"nodes",
				frame,
				"node budget exhausted; remaining values were not inspected",
			);
			return false;
		}
		return this.spend(1, frame);
	}

	private charge(length: number, frame: Frame): boolean {
		const { section } = this;
		if (section.halted) {
			return false;
		}
		section.chars += length;
		if (section.chars > this.budgets.maxChars) {
			this.limit(
				"chars",
				frame,
				"character budget exhausted; remaining values were not inspected",
			);
			return false;
		}
		return this.spend(1 + 3 * ((length + 255) >> 8), frame);
	}

	private visit(value: JsonValue | undefined, frame: Frame): readonly string[] {
		if (!this.enter(frame)) {
			return NO_LABELS;
		}
		if (typeof value === "string") {
			return this.scanString(value, frame);
		}
		if (
			value === null ||
			typeof value === "number" ||
			typeof value === "boolean"
		) {
			return NO_LABELS;
		}
		if (typeof value !== "object") {
			this.limit(
				"invalid",
				frame,
				"a value outside the JSON data model cannot be inspected",
			);
			return NO_LABELS;
		}
		const level = frame.level + 1;
		if (level > this.budgets.maxDepth) {
			this.limit(
				"depth",
				frame,
				"nesting depth budget exceeded; deeper values were not inspected",
			);
			return NO_LABELS;
		}
		if (Array.isArray(value)) {
			this.visitArray(value, frame, level);
		} else {
			this.visitObject(value, frame, level);
		}
		return NO_LABELS;
	}

	private visitArray(items: JsonValue[], frame: Frame, level: number): void {
		const fallback: Mode = frame.mode === "schemaList" ? "schema" : "data";
		const parts: string[] | null = frame.mode === "data" ? [] : null;
		const labels = new Set<string>();
		for (let index = 0; index < items.length; index += 1) {
			if (this.section.halted) {
				break;
			}
			const child = items[index];
			const key = String(index);
			const found = this.visit(
				child,
				descend(frame, level, key, key, fallback),
			);
			if (typeof child === "string") {
				parts?.push(child);
				for (const label of found) {
					labels.add(label);
				}
			}
		}
		this.scanJoined(parts, labels, frame);
	}

	private visitObject(
		members: { [key: string]: JsonValue },
		frame: Frame,
		level: number,
	): void {
		const keys = Object.keys(members);
		const parts: string[] | null = frame.mode === "data" ? [] : null;
		const labels = new Set<string>();
		for (let index = 0; index < keys.length; index += 1) {
			const key = keys[index];
			if (key === undefined || !this.charge(key.length, frame)) {
				break;
			}
			const child = members[key];
			const keyLabels = credentialLabels(key);
			const segment = this.segmentFor(key, keyLabels, index);
			let fallback: Mode = "data";
			if (frame.mode === "schema") {
				fallback = schemaChildMode(key, child);
			} else if (frame.mode === "schemaMap") {
				fallback = "schema";
			}
			const next = descend(frame, level, key, segment, fallback);
			this.reportKey(key, keyLabels, next);
			const found = this.visit(child, next);
			if (typeof child !== "string") {
				continue;
			}
			parts?.push(child);
			for (const label of found) {
				labels.add(label);
			}
			if (frame.mode === "schema") {
				this.checkSchemaString(key, child, next);
			} else if (
				frame.mode === "data" &&
				found.length === 0 &&
				isSecretKey(key) &&
				looksSecretValue(child)
			) {
				this.add(
					"CREDENTIAL",
					"DENY",
					next,
					[],
					"credential assignment: the property name marks this value as a secret; value withheld",
				);
			}
		}
		this.scanJoined(parts, labels, frame);
	}

	private segmentFor(
		key: string,
		keyLabels: readonly string[],
		index: number,
	): string {
		if (keyLabels.length > 0) {
			return `~redacted-key-${index}`;
		}
		if (key.length > LIMITS.maxId) {
			return `~long-key-${index}`;
		}
		return escapeSegment(key);
	}

	private reportKey(
		key: string,
		labels: readonly string[],
		frame: Frame,
	): void {
		for (const label of labels) {
			this.add(
				"CREDENTIAL",
				"DENY",
				frame,
				[],
				`credential pattern matched in a property name (${label}); value withheld`,
			);
		}
		this.reportUnicode(key, frame, "property name");
	}

	private checkSchemaString(key: string, value: string, frame: Frame): void {
		if (REF_KEYWORDS.has(key) && !value.startsWith("#")) {
			this.add(
				"EXTERNAL_REF",
				"QUARANTINE",
				frame,
				[],
				`external schema reference in ${key}; only document-local fragments are allowed`,
			);
		} else if (key === "$id" && value !== "" && !value.startsWith("#")) {
			this.add(
				"EXTERNAL_REF",
				"QUARANTINE",
				frame,
				[],
				"schema $id would establish an external resolution base",
			);
		}
	}

	private scanString(text: string, frame: Frame): readonly string[] {
		if (!this.charge(text.length, frame)) {
			return NO_LABELS;
		}
		this.reportUnicode(text, frame, "string value");
		const labels = credentialLabels(text);
		for (const label of labels) {
			this.add(
				"CREDENTIAL",
				"DENY",
				frame,
				[],
				`credential pattern matched (${label}); value withheld`,
			);
		}
		if (labels.length === 0 && hasHighEntropyToken(text)) {
			this.add(
				"CREDENTIAL",
				this.entropySeverity,
				frame,
				[],
				"high-entropy token; heuristic only, not a credential match",
			);
		}
		return labels;
	}

	private reportUnicode(text: string, frame: Frame, what: string): void {
		const hits = analyzeUnicode(text);
		if (hits.bidi !== null) {
			this.add(
				"BIDI",
				hits.bidi.severity,
				frame,
				hits.bidi.points,
				`${hits.bidi.total} bidirectional control code point(s) in ${what}`,
			);
		}
		if (hits.invisible !== null) {
			this.add(
				"INVISIBLE",
				hits.invisible.severity,
				frame,
				hits.invisible.points,
				`${hits.invisible.total} invisible, control or unpaired surrogate code point(s) in ${what}`,
			);
		}
		const confusablePoints = collectConfusablePoints(
			text,
			this.confusablesTable.mapping,
		);
		if (confusablePoints.length > 0) {
			this.add(
				"CONFUSABLE",
				"QUARANTINE",
				frame,
				confusablePoints,
				`UTS #39 confusable or mixed-script lookalike code point(s) in ${what}`,
			);
		}
	}

	/** Secrets split across sibling string values of one container. */
	private scanJoined(
		parts: string[] | null,
		singles: ReadonlySet<string>,
		frame: Frame,
	): void {
		if (parts === null || parts.length < 2 || this.section.halted) {
			return;
		}
		const joined = parts.join("").slice(0, MAX_JOINED_CHARS);
		if (!this.spend(1 + ((joined.length + 255) >> 8), frame)) {
			return;
		}
		for (const label of credentialLabels(joined)) {
			if (!singles.has(label)) {
				this.add(
					"CREDENTIAL",
					"DENY",
					frame,
					[],
					`credential pattern matched across adjacent values (${label}); value withheld`,
				);
			}
		}
	}
}

/* ------------------------------------------------------------------ */
/* Public entrypoints                                                  */
/* ------------------------------------------------------------------ */

function entropySeverityOf(options: ScanOptions): Severity {
	return options.entropySeverity ?? "WARN";
}

function elapsedSince(options: ScanOptions, started: number): number {
	const ended = options.clock?.monotonicMs() ?? 0;
	return Math.max(0, ended - started);
}

/**
 * Scans instance data. Locations named in `options.schemaPointers` are
 * additionally treated as schema-valued; everywhere else `$ref` is plain data.
 */
export function scanValue(
	value: JsonValue,
	options: ScanOptions = {},
): ScanResult {
	const started = options.clock?.monotonicMs() ?? 0;
	const trie = buildTrie(options.schemaPointers);
	const scanner = new Scanner(
		resolveBudgets(options),
		entropySeverityOf(options),
		options.confusablesTable ?? DEFAULT_CONFUSABLES_TABLE,
	);
	scanner.scanRoot(value, "", trie);
	return {
		findings: scanner.finish(),
		quarantinedNames: [],
		elapsedMs: elapsedSince(options, started),
	};
}

/** Scans a value whose root is itself a schema. */
export function scanSchema(
	schema: JsonValue,
	options: ScanOptions = {},
): ScanResult {
	return scanValue(schema, {
		...options,
		schemaPointers: [...(options.schemaPointers ?? []), ""],
	});
}

/** Maps the worst finding severity to the gate decision. */
export function scanDecision(result: ScanResult): Decision {
	let rank = 0;
	for (const entry of result.findings) {
		rank = Math.max(rank, rankOf(entry.severity));
	}
	if (rank >= 3) {
		return "DENY";
	}
	return rank === 2 ? "QUARANTINE" : "ALLOW";
}

const TOOL_PREFIX =
	/^\/(?:rawPages\/\d+\/tools\/\d+|effectiveTools\/\d+)(?=\/|$)/;

interface ToolEntry {
	readonly prefix: string;
	readonly name: string | null;
}

function nameOf(tool: JsonValue | undefined): string | null {
	if (typeof tool === "object" && tool !== null && !Array.isArray(tool)) {
		const name = tool.name;
		return typeof name === "string" ? name : null;
	}
	return null;
}

function registerTools(
	tools: readonly JsonValue[],
	prefix: string,
	pathOf: (index: number) => string[],
	trie: Trie,
	entries: Map<string, ToolEntry>,
): void {
	for (let index = 0; index < tools.length; index += 1) {
		const toolPrefix = `${prefix}/${index}`;
		entries.set(toolPrefix, { prefix: toolPrefix, name: nameOf(tools[index]) });
		const path = pathOf(index);
		insertPath(trie, [...path, "inputSchema"]);
		insertPath(trie, [...path, "outputSchema"]);
	}
}

function catalogTools(page: JsonValue | undefined): JsonValue[] | null {
	if (typeof page === "object" && page !== null && !Array.isArray(page)) {
		const tools = page.tools;
		return Array.isArray(tools) ? tools : null;
	}
	return null;
}

function quarantineLabel(entry: ToolEntry): string {
	const { name } = entry;
	if (
		name !== null &&
		name.length <= LIMITS.maxId &&
		credentialLabels(name).length === 0
	) {
		return name;
	}
	return `~unnamed:${entry.prefix}`;
}

function inspectCatalogNow(
	snapshot: CatalogSnapshot,
	options: ScanOptions,
): ScanResult {
	const started = options.clock?.monotonicMs() ?? 0;
	const table = options.confusablesTable ?? DEFAULT_CONFUSABLES_TABLE;
	const scanner = new Scanner(
		resolveBudgets(options),
		entropySeverityOf(options),
		table,
	);
	const entries = new Map<string, ToolEntry>();
	const rawTrie = newTrie();
	const effectiveTrie = newTrie();
	const { rawPages, effectiveTools } = snapshot;

	if (Array.isArray(rawPages)) {
		if (rawPages.length > LIMITS.maxCatalogPages) {
			scanner.reportLimit(
				"/rawPages",
				"catalog page count exceeds the bounded maximum",
			);
		}
		const pages = Math.min(rawPages.length, LIMITS.maxCatalogPages);
		for (let page = 0; page < pages; page += 1) {
			const tools = catalogTools(rawPages[page]);
			if (tools === null) {
				continue;
			}
			if (tools.length > LIMITS.maxCatalogEntries) {
				scanner.reportLimit(
					`/rawPages/${page}/tools`,
					"catalog tool count exceeds the bounded maximum",
				);
			}
			registerTools(
				tools.slice(0, LIMITS.maxCatalogEntries),
				`/rawPages/${page}/tools`,
				(index) => [String(page), "tools", String(index)],
				rawTrie,
				entries,
			);
		}
	}
	if (Array.isArray(effectiveTools)) {
		if (effectiveTools.length > LIMITS.maxCatalogEntries) {
			scanner.reportLimit(
				"/effectiveTools",
				"effective tool count exceeds the bounded maximum",
			);
		}
		registerTools(
			effectiveTools.slice(0, LIMITS.maxCatalogEntries),
			"/effectiveTools",
			(index) => [String(index)],
			effectiveTrie,
			entries,
		);
	}

	scanner.beginSection();
	scanner.scanRoot(snapshot.serverId, "/serverId", null);
	scanner.scanRoot(rawPages, "/rawPages", rawTrie);
	scanner.beginSection();
	scanner.scanRoot(effectiveTools, "/effectiveTools", effectiveTrie);

	const groups = new Map<
		string,
		Array<{ readonly pointer: string; readonly name: string }>
	>();
	for (const entry of entries.values()) {
		if (entry.name !== null && entry.prefix.startsWith("/effectiveTools/")) {
			const key = skeletonKeyOf(entry.name, table.mapping);
			const group = groups.get(key) ?? [];
			group.push({ pointer: `${entry.prefix}/name`, name: entry.name });
			groups.set(key, group);
		}
	}
	for (const group of groups.values()) {
		const first = group[0];
		if (first !== undefined && group.some((item) => item.name !== first.name)) {
			for (const item of group) {
				const nonAscii: string[] = [];
				for (const ch of item.name) {
					const cp = ch.codePointAt(0) ?? 0;
					if (cp >= 0x80) nonAscii.push(formatCodePoint(cp));
				}
				scanner.addExternalFinding({
					pointer: item.pointer,
					category: "CONFUSABLE",
					severity: "DENY",
					codePoints: nonAscii,
					message:
						"tool name shares a UTS #39 skeleton with a different tool name",
				});
			}
		}
	}

	const findings = scanner.finish();
	const names = new Set<string>();
	for (const entry of findings) {
		if (rankOf(entry.severity) < 2) {
			continue;
		}
		const hit = TOOL_PREFIX.exec(entry.pointer);
		const tool = hit === null ? undefined : entries.get(hit[0]);
		if (tool !== undefined) {
			names.add(quarantineLabel(tool));
		}
	}
	return {
		findings,
		quarantinedNames: [...names].sort(),
		elapsedMs: elapsedSince(options, started),
	};
}

/**
 * Inspects a catalog snapshot. `inputSchema` and `outputSchema` of every tool
 * (in `rawPages[*].tools` and `effectiveTools`) are the schema-valued
 * locations. `quarantinedNames` lists tools with a QUARANTINE or DENY finding.
 */
export function inspectCatalog(
	snapshot: CatalogSnapshot,
	options: ScanOptions = {},
): Promise<ScanResult> {
	return Promise.resolve(inspectCatalogNow(snapshot, options));
}
