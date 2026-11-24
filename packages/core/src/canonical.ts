/**
 * Bounded JSON parsing, RFC 8785 (JCS) canonical bytes and SHA-256 digests
 * (SYSTEM_ARCHITECTURE §2.3). Browser-safe: no Node built-in imports, only
 * `TextEncoder`, WebCrypto `crypto.subtle` and the pinned `json-canonicalize`.
 *
 * Every rejection is a `CanonicalError` carrying a stable `code`. Messages
 * never include payload content, so errors cannot leak secrets from
 * quarantined input.
 */
import { canonicalize } from "json-canonicalize";
import type { JsonValue } from "./contracts.js";

/** Maximum container nesting accepted by the parser and by `canonicalBytes`. */
export const MAX_JSON_DEPTH = 64;

const ERROR_MESSAGES = {
	INVALID_MAX_BYTES: "maxBytes must be a positive safe integer",
	INVALID_TEXT: "input must be a string",
	PAYLOAD_TOO_LARGE: "payload exceeds the byte cap",
	LONE_SURROGATE: "unpaired UTF-16 surrogate",
	SYNTAX: "malformed JSON",
	DUPLICATE_KEY: "duplicate object key",
	NON_FINITE_NUMBER: "number is not finite",
	NUMBER_UNDERFLOW: "number underflows to zero",
	UNSAFE_INTEGER: "integer is outside the safe range",
	DEPTH_EXCEEDED: "nesting depth exceeds the limit",
	FORBIDDEN_KEY: "object key is not permitted",
	INVALID_VALUE: "value is outside the JSON data model",
	CANONICALIZATION_FAILED: "canonicalization failed",
	UNSUPPORTED_CRYPTO: "WebCrypto SHA-256 is unavailable",
} as const;

export type CanonicalErrorCode = keyof typeof ERROR_MESSAGES;

export class CanonicalError extends Error {
	readonly code: CanonicalErrorCode;
	/** UTF-16 offset into the parsed text, or null when not applicable. */
	readonly offset: number | null;

	constructor(code: CanonicalErrorCode, offset: number | null = null) {
		super(
			offset === null
				? `${code}: ${ERROR_MESSAGES[code]}`
				: `${code}: ${ERROR_MESSAGES[code]} at offset ${offset}`,
		);
		this.name = "CanonicalError";
		this.code = code;
		this.offset = offset;
	}
}

/**
 * Keys that cannot be represented safely. `__proto__` is the prototype
 * pollution vector. `toJSON` makes `json-canonicalize` hand the object to
 * `JSON.stringify`, which skips JCS key sorting.
 */
function isForbiddenKey(key: string): boolean {
	return key === "__proto__" || key === "toJSON";
}

/**
 * Creates an own data property without `[[Set]]` semantics, so setters
 * inherited from `Object.prototype` are never invoked during construction.
 */
function defineDataProperty(
	target: { [key: string]: JsonValue },
	key: string,
	value: JsonValue,
): void {
	Object.defineProperty(target, key, {
		value,
		enumerable: true,
		writable: true,
		configurable: true,
	});
}

function isHighSurrogate(unit: number): boolean {
	return unit >= 0xd800 && unit <= 0xdbff;
}

function isLowSurrogate(unit: number): boolean {
	return unit >= 0xdc00 && unit <= 0xdfff;
}

/** Throws `LONE_SURROGATE` unless every surrogate in `text` is paired. */
function assertWellFormed(text: string, baseOffset: number | null): void {
	for (let index = 0; index < text.length; index += 1) {
		const unit = text.charCodeAt(index);
		if (isHighSurrogate(unit)) {
			if (!isLowSurrogate(text.charCodeAt(index + 1))) {
				throw new CanonicalError(
					"LONE_SURROGATE",
					baseOffset === null ? null : baseOffset + index,
				);
			}
			index += 1;
		} else if (isLowSurrogate(unit)) {
			throw new CanonicalError(
				"LONE_SURROGATE",
				baseOffset === null ? null : baseOffset + index,
			);
		}
	}
}

/**
 * Single pass over the raw text. Enforces the UTF-8 byte cap without
 * allocating an encoded copy and rejects lone surrogates in the raw text.
 */
function checkBytesAndSurrogates(text: string, maxBytes: number): void {
	// Every UTF-16 code unit encodes to at least one UTF-8 byte.
	if (text.length > maxBytes) {
		throw new CanonicalError("PAYLOAD_TOO_LARGE");
	}
	let bytes = 0;
	for (let index = 0; index < text.length; index += 1) {
		const unit = text.charCodeAt(index);
		if (unit < 0x80) {
			bytes += 1;
		} else if (unit < 0x800) {
			bytes += 2;
		} else if (isHighSurrogate(unit)) {
			if (!isLowSurrogate(text.charCodeAt(index + 1))) {
				throw new CanonicalError("LONE_SURROGATE", index);
			}
			bytes += 4;
			index += 1;
		} else if (isLowSurrogate(unit)) {
			throw new CanonicalError("LONE_SURROGATE", index);
		} else {
			bytes += 3;
		}
		if (bytes > maxBytes) {
			throw new CanonicalError("PAYLOAD_TOO_LARGE");
		}
	}
}

const NUMBER_PATTERN = /-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/y;
const NONZERO_DIGIT = /[1-9]/;

function checkNumber(value: number, literal: string, offset: number): void {
	if (!Number.isFinite(value)) {
		throw new CanonicalError("NON_FINITE_NUMBER", offset);
	}
	if (value === 0) {
		const mantissa = literal.split(/[eE]/, 1)[0] ?? "";
		if (NONZERO_DIGIT.test(mantissa)) {
			throw new CanonicalError("NUMBER_UNDERFLOW", offset);
		}
		return;
	}
	if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
		throw new CanonicalError("UNSAFE_INTEGER", offset);
	}
}

function hexValue(unit: number): number {
	if (unit >= 0x30 && unit <= 0x39) {
		return unit - 0x30;
	}
	if (unit >= 0x41 && unit <= 0x46) {
		return unit - 0x41 + 10;
	}
	if (unit >= 0x61 && unit <= 0x66) {
		return unit - 0x61 + 10;
	}
	return -1;
}

const SIMPLE_ESCAPES: Readonly<Record<string, string>> = {
	'"': '"',
	"\\": "\\",
	"/": "/",
	b: "\b",
	f: "\f",
	n: "\n",
	r: "\r",
	t: "\t",
};

/**
 * Recursive-descent RFC 8259 parser. Recursion is bounded by
 * `MAX_JSON_DEPTH`, and the caller has already enforced the byte cap and
 * rejected raw lone surrogates.
 */
class BoundedParser {
	private position = 0;

	constructor(private readonly text: string) {}

	parseDocument(): JsonValue {
		const value = this.parseValue(0);
		this.skipWhitespace();
		if (this.position !== this.text.length) {
			throw new CanonicalError("SYNTAX", this.position);
		}
		return value;
	}

	private skipWhitespace(): void {
		const { text } = this;
		while (this.position < text.length) {
			const unit = text.charCodeAt(this.position);
			if (unit !== 0x20 && unit !== 0x09 && unit !== 0x0a && unit !== 0x0d) {
				return;
			}
			this.position += 1;
		}
	}

	private parseValue(depth: number): JsonValue {
		this.skipWhitespace();
		const character = this.text[this.position];
		switch (character) {
			case "{":
				return this.parseObject(depth + 1);
			case "[":
				return this.parseArray(depth + 1);
			case '"':
				return this.parseString();
			case "t":
				return this.parseLiteral("true", true);
			case "f":
				return this.parseLiteral("false", false);
			case "n":
				return this.parseLiteral("null", null);
			default:
				return this.parseNumber();
		}
	}

	private parseLiteral(word: string, value: boolean | null): JsonValue {
		if (!this.text.startsWith(word, this.position)) {
			throw new CanonicalError("SYNTAX", this.position);
		}
		this.position += word.length;
		return value;
	}

	private parseNumber(): number {
		const start = this.position;
		NUMBER_PATTERN.lastIndex = start;
		const match = NUMBER_PATTERN.exec(this.text);
		if (match === null) {
			throw new CanonicalError("SYNTAX", start);
		}
		const literal = match[0];
		const value = Number(literal);
		checkNumber(value, literal, start);
		this.position = start + literal.length;
		return value;
	}

	private parseUnicodeEscape(): number {
		let code = 0;
		for (let digit = 0; digit < 4; digit += 1) {
			const nibble = hexValue(this.text.charCodeAt(this.position + digit));
			if (nibble < 0) {
				throw new CanonicalError("SYNTAX", this.position + digit);
			}
			code = code * 16 + nibble;
		}
		this.position += 4;
		return code;
	}

	private parseEscape(): string {
		const { text } = this;
		const escapeStart = this.position;
		const marker = text[escapeStart + 1];
		if (marker === undefined) {
			throw new CanonicalError("SYNTAX", escapeStart);
		}
		if (marker !== "u") {
			const simple = SIMPLE_ESCAPES[marker];
			if (simple === undefined) {
				throw new CanonicalError("SYNTAX", escapeStart);
			}
			this.position = escapeStart + 2;
			return simple;
		}
		this.position = escapeStart + 2;
		const unit = this.parseUnicodeEscape();
		if (isLowSurrogate(unit)) {
			throw new CanonicalError("LONE_SURROGATE", escapeStart);
		}
		if (!isHighSurrogate(unit)) {
			return String.fromCharCode(unit);
		}
		if (text[this.position] !== "\\" || text[this.position + 1] !== "u") {
			throw new CanonicalError("LONE_SURROGATE", escapeStart);
		}
		this.position += 2;
		const low = this.parseUnicodeEscape();
		if (!isLowSurrogate(low)) {
			throw new CanonicalError("LONE_SURROGATE", escapeStart);
		}
		return String.fromCharCode(unit, low);
	}

	private parseString(): string {
		const { text } = this;
		this.position += 1;
		let result = "";
		let chunkStart = this.position;
		for (;;) {
			if (this.position >= text.length) {
				throw new CanonicalError("SYNTAX", this.position);
			}
			const unit = text.charCodeAt(this.position);
			if (unit === 0x22) {
				result += text.slice(chunkStart, this.position);
				this.position += 1;
				return result;
			}
			if (unit < 0x20) {
				throw new CanonicalError("SYNTAX", this.position);
			}
			if (unit === 0x5c) {
				result += text.slice(chunkStart, this.position);
				result += this.parseEscape();
				chunkStart = this.position;
			} else {
				this.position += 1;
			}
		}
	}

	private parseArray(depth: number): JsonValue[] {
		if (depth > MAX_JSON_DEPTH) {
			throw new CanonicalError("DEPTH_EXCEEDED", this.position);
		}
		this.position += 1;
		const items: JsonValue[] = [];
		this.skipWhitespace();
		if (this.text[this.position] === "]") {
			this.position += 1;
			return items;
		}
		for (;;) {
			items.push(this.parseValue(depth));
			this.skipWhitespace();
			const separator = this.text[this.position];
			this.position += 1;
			if (separator === "]") {
				return items;
			}
			if (separator !== ",") {
				throw new CanonicalError("SYNTAX", this.position - 1);
			}
		}
	}

	private parseObject(depth: number): { [key: string]: JsonValue } {
		if (depth > MAX_JSON_DEPTH) {
			throw new CanonicalError("DEPTH_EXCEEDED", this.position);
		}
		this.position += 1;
		const members: { [key: string]: JsonValue } = {};
		const seen = new Set<string>();
		this.skipWhitespace();
		if (this.text[this.position] === "}") {
			this.position += 1;
			return members;
		}
		for (;;) {
			this.skipWhitespace();
			const keyOffset = this.position;
			if (this.text[this.position] !== '"') {
				throw new CanonicalError("SYNTAX", keyOffset);
			}
			const key = this.parseString();
			if (isForbiddenKey(key)) {
				throw new CanonicalError("FORBIDDEN_KEY", keyOffset);
			}
			if (seen.has(key)) {
				throw new CanonicalError("DUPLICATE_KEY", keyOffset);
			}
			seen.add(key);
			this.skipWhitespace();
			if (this.text[this.position] !== ":") {
				throw new CanonicalError("SYNTAX", this.position);
			}
			this.position += 1;
			defineDataProperty(members, key, this.parseValue(depth));
			this.skipWhitespace();
			const separator = this.text[this.position];
			this.position += 1;
			if (separator === "}") {
				return members;
			}
			if (separator !== ",") {
				throw new CanonicalError("SYNTAX", this.position - 1);
			}
		}
	}
}

/**
 * Parses `text` as strict JSON within `maxBytes` UTF-8 bytes. Rejects
 * duplicate keys at every level (including escape-equivalent ones), lone
 * surrogates, non-finite or unsafe numbers, depth above 64 and the
 * `__proto__` / `toJSON` keys. Strings are never normalized and `$ref` is
 * plain data.
 */
export function parseBounded(text: string, maxBytes: number): JsonValue {
	if (!Number.isSafeInteger(maxBytes) || maxBytes <= 0) {
		throw new CanonicalError("INVALID_MAX_BYTES");
	}
	if (typeof text !== "string") {
		throw new CanonicalError("INVALID_TEXT");
	}
	checkBytesAndSurrogates(text, maxBytes);
	return new BoundedParser(text).parseDocument();
}

function isPlainObject(value: object): boolean {
	const prototype = Object.getPrototypeOf(value);
	return prototype === Object.prototype || prototype === null;
}

/**
 * Validates `value` against the same rules as `parseBounded` and returns a
 * fresh copy. Working on a copy keeps the caller's (possibly frozen) input
 * untouched, snapshots getters-free data, and gives shared references
 * distinct identities, which `json-canonicalize` would otherwise misreport
 * as cycles.
 */
function snapshot(value: unknown, depth: number): JsonValue {
	switch (typeof value) {
		case "string":
			assertWellFormed(value, null);
			return value;
		case "boolean":
			return value;
		case "number":
			if (!Number.isFinite(value)) {
				throw new CanonicalError("NON_FINITE_NUMBER");
			}
			if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
				throw new CanonicalError("UNSAFE_INTEGER");
			}
			return value;
		case "object":
			break;
		default:
			throw new CanonicalError("INVALID_VALUE");
	}
	if (value === null) {
		return null;
	}
	const level = depth + 1;
	if (level > MAX_JSON_DEPTH) {
		throw new CanonicalError("DEPTH_EXCEEDED");
	}
	if (Array.isArray(value)) {
		const items: JsonValue[] = [];
		for (let index = 0; index < value.length; index += 1) {
			if (!(index in value)) {
				throw new CanonicalError("INVALID_VALUE");
			}
			items.push(snapshot(value[index], level));
		}
		return items;
	}
	if (!isPlainObject(value)) {
		throw new CanonicalError("INVALID_VALUE");
	}
	const members: { [key: string]: JsonValue } = {};
	for (const key of Object.keys(value)) {
		if (isForbiddenKey(key)) {
			throw new CanonicalError("FORBIDDEN_KEY");
		}
		assertWellFormed(key, null);
		const descriptor = Object.getOwnPropertyDescriptor(value, key);
		if (descriptor === undefined || !("value" in descriptor)) {
			throw new CanonicalError("INVALID_VALUE");
		}
		defineDataProperty(members, key, snapshot(descriptor.value, level));
	}
	return members;
}

/**
 * RFC 8785 canonical UTF-8 bytes of `value`. Invalid values (lone
 * surrogates, non-finite or unsafe numbers, depth above 64, values outside
 * the JSON data model) throw `CanonicalError`. The input is never mutated.
 */
export function canonicalBytes(value: JsonValue): Uint8Array {
	const checked = snapshot(value, 0);
	let text: string;
	try {
		text = canonicalize(checked);
	} catch {
		throw new CanonicalError("CANONICALIZATION_FAILED");
	}
	return new TextEncoder().encode(text);
}

/** SHA-256 over raw `bytes` as 64 lower-case hex characters. */
export async function sha256(bytes: Uint8Array): Promise<string> {
	const subtle = globalThis.crypto?.subtle;
	if (subtle === undefined) {
		throw new CanonicalError("UNSUPPORTED_CRYPTO");
	}
	const digest = await subtle.digest("SHA-256", bytes.slice());
	return Array.from(new Uint8Array(digest), (byte) =>
		byte.toString(16).padStart(2, "0"),
	).join("");
}
