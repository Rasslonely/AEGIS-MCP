import { readFileSync } from "node:fs";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
	CanonicalError,
	canonicalBytes,
	parseBounded,
	sha256,
} from "../../packages/core/src/canonical.js";
import type { JsonValue } from "../../packages/core/src/contracts.js";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function codeOf(fn: () => unknown): string {
	try {
		fn();
	} catch (error) {
		if (error instanceof CanonicalError) {
			return error.code;
		}
		throw error;
	}
	return "NO_ERROR";
}

function canonicalText(value: JsonValue): string {
	return decoder.decode(canonicalBytes(value));
}

function canonicalOf(text: string): string {
	return canonicalText(parseBounded(text, 1 << 20));
}

function parse(text: string): JsonValue {
	return parseBounded(text, 1 << 20);
}

function nestedArrays(depth: number): string {
	return "[".repeat(depth) + "]".repeat(depth);
}

function nestedObjects(depth: number): string {
	return `${'{"a":'.repeat(depth)}1${"}".repeat(depth)}`;
}

function nestedValue(depth: number): JsonValue {
	let value: JsonValue = [];
	for (let level = 1; level < depth; level += 1) {
		value = [value];
	}
	return value;
}

function deepFreeze<T>(value: T): T {
	if (typeof value === "object" && value !== null) {
		for (const child of Object.values(value)) {
			deepFreeze(child);
		}
		Object.freeze(value);
	}
	return value;
}

describe("03-01 parseBounded: valid input", () => {
	it("parses every JSON value kind with exact structure", () => {
		expect(
			parse(
				' \t\r\n{"s":"x","n":-12.5,"t":true,"f":false,"z":null,"a":[1,[2],{}],"o":{"k":"v"}}\n',
			),
		).toStrictEqual({
			s: "x",
			n: -12.5,
			t: true,
			f: false,
			z: null,
			a: [1, [2], {}],
			o: { k: "v" },
		});
		expect(parse("null")).toBeNull();
		expect(parse("true")).toBe(true);
		expect(parse('"top"')).toBe("top");
		expect(parse("[]")).toStrictEqual([]);
		expect(parse("{}")).toStrictEqual({});
	});

	it("decodes all RFC 8259 escapes and surrogate-pair escapes", () => {
		expect(parse(String.raw`"\"\\\/\b\f\n\r\t\u0041\u00e9"`)).toBe(
			'"\\/\b\f\n\r\tAé',
		);
		expect(parse(String.raw`"\ud83d\ude00"`)).toBe("\u{1F600}");
		expect(parse('"\u{1F600}"')).toBe("\u{1F600}");
	});

	it("parses numbers on the safe boundary and normalizes negative zero", () => {
		expect(parse("9007199254740991")).toBe(Number.MAX_SAFE_INTEGER);
		expect(parse("-9007199254740991")).toBe(Number.MIN_SAFE_INTEGER);
		expect(parse("1.5e3")).toBe(1500);
		expect(parse("0.1")).toBe(0.1);
		expect(Object.is(parse("-0"), -0)).toBe(true);
	});

	it("treats a literal $ref as a plain string with no resolution", () => {
		const parsed = parse('{"$ref":"#/definitions/x","other":"$ref"}');
		expect(parsed).toStrictEqual({ $ref: "#/definitions/x", other: "$ref" });
		expect(canonicalText(parsed)).toBe(
			'{"$ref":"#/definitions/x","other":"$ref"}',
		);
	});

	it("keeps constructor and prototype keys as plain own data", () => {
		const parsed = parse('{"constructor":1,"prototype":2}');
		expect(Object.getPrototypeOf(parsed)).toBe(Object.prototype);
		expect(Object.keys(parsed as object)).toStrictEqual([
			"constructor",
			"prototype",
		]);
	});

	it("allows the same key in different objects and at different levels", () => {
		expect(parse('{"x":{"x":1},"y":[{"x":1},{"x":2}]}')).toStrictEqual({
			x: { x: 1 },
			y: [{ x: 1 }, { x: 2 }],
		});
	});
});

describe("03-01 parseBounded: rejection is a structured CanonicalError", () => {
	it("rejects duplicate keys at every nesting level, including escaped forms", () => {
		const cases = [
			'{"x":1,"x":2}',
			'{"x":1,"x":1}',
			String.raw`{"a":1,"\u0061":2}`,
			'{"o":{"k":1,"k":2}}',
			'[{"k":1,"k":2}]',
			'{"a":{"b":[{"c":1,"d":2,"c":3}]}}',
		];
		for (const text of cases) {
			expect(
				codeOf(() => parse(text)),
				text,
			).toBe("DUPLICATE_KEY");
		}
	});

	it("rejects lone UTF-16 surrogates in raw text and in escapes", () => {
		const cases = [
			'["\ud800"]',
			'["\udc00"]',
			'["a\ud800b"]',
			'{"\ud800":1}',
			'["\ud83d"]',
			'["\ude00\ud83d"]',
			String.raw`["\ud800"]`,
			String.raw`["\udc00"]`,
			String.raw`["\ud800\u0041"]`,
			String.raw`["\ud800x"]`,
			String.raw`["\ud800\ud800"]`,
			String.raw`{"\ud800":1}`,
			'["\ud800\\udc00"]',
		];
		for (const text of cases) {
			expect(
				codeOf(() => parse(text)),
				text,
			).toBe("LONE_SURROGATE");
		}
	});

	it("rejects overflow, underflow and unsafe integers", () => {
		expect(codeOf(() => parse("1e400"))).toBe("NON_FINITE_NUMBER");
		expect(codeOf(() => parse("-1e400"))).toBe("NON_FINITE_NUMBER");
		expect(codeOf(() => parse("[1e999]"))).toBe("NON_FINITE_NUMBER");
		expect(codeOf(() => parse("1e-400"))).toBe("NUMBER_UNDERFLOW");
		expect(codeOf(() => parse("9007199254740992"))).toBe("UNSAFE_INTEGER");
		expect(codeOf(() => parse("-9007199254740992"))).toBe("UNSAFE_INTEGER");
		expect(codeOf(() => parse("9007199254740993"))).toBe("UNSAFE_INTEGER");
		expect(codeOf(() => parse("123456789012345678901234567890"))).toBe(
			"UNSAFE_INTEGER",
		);
		expect(codeOf(() => parse("1e30"))).toBe("UNSAFE_INTEGER");
		expect(codeOf(() => parse('{"n":[9007199254740992]}'))).toBe(
			"UNSAFE_INTEGER",
		);
	});

	it("accepts depth exactly 64 and rejects depth 65", () => {
		expect(() => parse(nestedArrays(64))).not.toThrow();
		expect(() => parse(nestedObjects(64))).not.toThrow();
		expect(codeOf(() => parse(nestedArrays(65)))).toBe("DEPTH_EXCEEDED");
		expect(codeOf(() => parse(nestedObjects(65)))).toBe("DEPTH_EXCEEDED");
		expect(codeOf(() => parse(nestedArrays(5000)))).toBe("DEPTH_EXCEEDED");
		expect(codeOf(() => parse(`${"[".repeat(100000)}`))).toBe("DEPTH_EXCEEDED");
	});

	it("accepts exactly maxBytes and rejects maxBytes + 1", () => {
		const ascii = `["${"a".repeat(30)}"]`;
		const size = encoder.encode(ascii).length;
		expect(() => parseBounded(ascii, size)).not.toThrow();
		expect(codeOf(() => parseBounded(ascii, size - 1))).toBe(
			"PAYLOAD_TOO_LARGE",
		);

		const multibyte = '["é€\u{1F600}"]';
		const multibyteSize = encoder.encode(multibyte).length;
		expect(multibyteSize).toBeGreaterThan(multibyte.length);
		expect(() => parseBounded(multibyte, multibyteSize)).not.toThrow();
		expect(codeOf(() => parseBounded(multibyte, multibyteSize - 1))).toBe(
			"PAYLOAD_TOO_LARGE",
		);
	});

	it("enforces the byte cap before looking at content", () => {
		const hostile = `[${"1,".repeat(50000)}9007199254740992]`;
		expect(codeOf(() => parseBounded(hostile, 16))).toBe("PAYLOAD_TOO_LARGE");
		expect(codeOf(() => parseBounded("[".repeat(100), 10))).toBe(
			"PAYLOAD_TOO_LARGE",
		);
	});

	it("rejects invalid maxBytes values", () => {
		for (const bad of [
			0,
			-1,
			1.5,
			Number.NaN,
			Number.POSITIVE_INFINITY,
			2 ** 53,
		]) {
			expect(
				codeOf(() => parseBounded("1", bad)),
				String(bad),
			).toBe("INVALID_MAX_BYTES");
		}
	});

	it("rejects non-string text", () => {
		for (const bad of [undefined, null, 1, {}, new Uint8Array(1)]) {
			expect(codeOf(() => parseBounded(bad as unknown as string, 100))).toBe(
				"INVALID_TEXT",
			);
		}
	});

	it("rejects prototype-pollution keys without touching Object.prototype", () => {
		const cases = [
			'{"__proto__":{"polluted":true}}',
			'{"a":{"__proto__":{"polluted":true}}}',
			'[{"__proto__":1}]',
			String.raw`{"\u005f_proto__":{"polluted":true}}`,
			'{"__proto__":null}',
		];
		for (const text of cases) {
			expect(
				codeOf(() => parse(text)),
				text,
			).toBe("FORBIDDEN_KEY");
		}
		expect(({} as Record<string, unknown>).polluted).toBeUndefined();
		expect(Object.keys(Object.prototype)).toStrictEqual([]);
	});

	it("rejects the toJSON key that would bypass canonical key ordering", () => {
		expect(codeOf(() => parse('{"toJSON":1,"b":2,"a":3}'))).toBe(
			"FORBIDDEN_KEY",
		);
		expect(codeOf(() => parse('{"x":[{"toJSON":null}]}'))).toBe(
			"FORBIDDEN_KEY",
		);
	});

	it("rejects malformed JSON as SYNTAX, never as a raw exception", () => {
		const cases = [
			"",
			"   ",
			"{",
			"[",
			"[1,]",
			'{"a":1,}',
			"01",
			"-01",
			"1.",
			".5",
			"+1",
			"1e",
			"1e+",
			"-",
			"NaN",
			"Infinity",
			"-Infinity",
			"undefined",
			"'a'",
			"[1 2]",
			"tru",
			"nul",
			'{"a"}',
			'{"a":}',
			"{a:1}",
			"1 2",
			"[]]",
			'"unterminated',
			'"bad \\x escape"',
			'"bad \\u12 escape"',
			'"raw\nnewline"',
			'"raw\ttab"',
			'"raw\u0000nul"',
			"\ufeff1",
			"\u00a01",
			"// c\n1",
			"/* c */1",
		];
		for (const text of cases) {
			expect(
				codeOf(() => parse(text)),
				JSON.stringify(text),
			).toBe("SYNTAX");
		}
	});

	it("does not leak payload content into error messages", () => {
		const secret = "sk-live-SECRET-TOKEN-123456";
		for (const text of [
			`{"k":"${secret}","k":1}`,
			`["${secret}",9007199254740992]`,
			`{"${secret}":1,"${secret}":2}`,
			`["${secret}" x]`,
			`{"__proto__":"${secret}"}`,
		]) {
			try {
				parse(text);
				expect.unreachable("must reject");
			} catch (error) {
				expect(error).toBeInstanceOf(CanonicalError);
				expect((error as CanonicalError).message).not.toContain(secret);
			}
		}
	});
});

describe("03-01 canonicalBytes: RFC 8785 JCS", () => {
	it("matches the RFC 8785 sample vectors", () => {
		expect(
			canonicalOf(
				String.raw`{"numbers":[333333333.33333329,4.50,2e-3,0.000000000000000000000000001,-0,1e-7],"string":"\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"/","literals":[null,true,false]}`,
			),
		).toBe(
			String.raw`{"literals":[null,true,false],"numbers":[333333333.3333333,4.5,0.002,1e-27,0,1e-7],"string":"€$\u000f\nA'B\"\\\\\"/"}`,
		);
	});

	it("orders properties by UTF-16 code units, not code points or locale", () => {
		const text = String.raw`{"b":1,"a":2,"10":3,"2":4,"\u00e9":5,"\ud83d\ude00":6,"\uffff":7,"Z":8,"":9}`;
		expect(canonicalOf(text)).toBe(
			'{"":9,"10":3,"2":4,"Z":8,"a":2,"b":1,"\u00e9":5,"\ud83d\ude00":6,"\uffff":7}',
		);
		expect(Object.keys(parse(text) as object)).toContain("\u{1F600}");
	});

	it("sorts nested objects and preserves array order", () => {
		expect(
			canonicalOf('{"z":[3,1,2,"b","a",{"y":1,"x":2}],"a":{"d":1,"c":2}}'),
		).toBe('{"a":{"c":2,"d":1},"z":[3,1,2,"b","a",{"x":2,"y":1}]}');
	});

	it("produces identical bytes and digests for whitespace and key-order variants", async () => {
		const compact = '{"a":1,"b":[true,null,{"c":"x","d":2}],"e":"é"}';
		const variants = [
			compact,
			' {\n\t"e" : "é" ,\r\n "b" : [ true , null , { "d" : 2 , "c" : "x" } ] ,\n "a" : 1 }\n',
			'{"b":[true,null,{"c":"x","d":2}],"a":1,"e":"\\u00e9"}',
		];
		const reference = canonicalBytes(parse(compact));
		const referenceDigest = await sha256(reference);
		for (const variant of variants) {
			const bytes = canonicalBytes(parse(variant));
			expect(Array.from(bytes)).toStrictEqual(Array.from(reference));
			expect(await sha256(bytes)).toBe(referenceDigest);
		}
	});

	it("changes bytes and digest when a string character or value changes", async () => {
		const base = canonicalBytes(parse('{"name":"read_file","n":1}'));
		const baseDigest = await sha256(base);
		for (const mutated of [
			'{"name":"read_filf","n":1}',
			'{"name":"read_file","n":2}',
			'{"name":"read_file ","n":1}',
			'{"name":"read_file","n":1,"extra":null}',
		]) {
			const bytes = canonicalBytes(parse(mutated));
			expect(await sha256(bytes)).not.toBe(baseDigest);
			expect(Array.from(bytes)).not.toStrictEqual(Array.from(base));
		}
	});

	it("does not normalize Unicode: NFC and NFD stay distinct", async () => {
		const nfc = canonicalBytes(parse('["\u00e9"]'));
		const nfd = canonicalBytes(parse('["e\u0301"]'));
		expect(Array.from(nfc)).toStrictEqual([0x5b, 0x22, 0xc3, 0xa9, 0x22, 0x5d]);
		expect(Array.from(nfd)).toStrictEqual([
			0x5b, 0x22, 0x65, 0xcc, 0x81, 0x22, 0x5d,
		]);
		expect(await sha256(nfc)).not.toBe(await sha256(nfd));
		const compat = canonicalBytes(parse('["\ufb01"]'));
		expect(Array.from(compat)).toStrictEqual([
			0x5b, 0x22, 0xef, 0xac, 0x81, 0x22, 0x5d,
		]);
	});

	it("preserves hidden and bidirectional Unicode characters", () => {
		const hidden = "a\u200bb\u202ec\u2028d\ufeffe";
		const text = canonicalText([hidden]);
		expect(text).toBe(`["${hidden}"]`);
		expect(JSON.parse(text)).toStrictEqual([hidden]);
	});

	it("emits UTF-8 bytes of the canonical text", () => {
		const value: JsonValue = { k: "\u{1F600}é€" };
		expect(Array.from(canonicalBytes(value))).toStrictEqual(
			Array.from(encoder.encode('{"k":"\u{1F600}é€"}')),
		);
		expect(canonicalBytes(value)).toBeInstanceOf(Uint8Array);
	});

	it("formats negative zero and exponents per ECMAScript", () => {
		expect(canonicalText([-0, 0, 1.0, 1e-7, 1.5e-10, 123456.789])).toBe(
			"[0,0,1,1e-7,1.5e-10,123456.789]",
		);
	});

	it("does not mutate deep-frozen input and accepts shared references", () => {
		const shared = { x: 1 };
		const input = deepFreeze({
			b: [1, { z: 1, y: 2 }],
			a: "s",
			ab: shared,
			aa: shared,
		}) as JsonValue;
		const before = JSON.stringify(input);
		expect(canonicalText(input)).toBe(
			'{"a":"s","aa":{"x":1},"ab":{"x":1},"b":[1,{"y":2,"z":1}]}',
		);
		expect(JSON.stringify(input)).toBe(before);
		expect(Object.isFrozen(input)).toBe(true);
	});

	it("does not mutate an unfrozen input", () => {
		const input = { b: 2, a: [3, 1, 2] };
		canonicalBytes(input);
		expect(Object.keys(input)).toStrictEqual(["b", "a"]);
		expect(input.a).toStrictEqual([3, 1, 2]);
	});

	it("sorts integer-like keys by UTF-16 order, not numeric order", () => {
		expect(canonicalText({ "2": 1, "10": 2, "1": 3 })).toBe(
			'{"1":3,"10":2,"2":1}',
		);
	});
});

describe("03-01 canonicalBytes: input validation", () => {
	it("rejects non-finite numbers and unsafe integers", () => {
		const cases: [unknown, string][] = [
			[Number.NaN, "NON_FINITE_NUMBER"],
			[Number.POSITIVE_INFINITY, "NON_FINITE_NUMBER"],
			[Number.NEGATIVE_INFINITY, "NON_FINITE_NUMBER"],
			[[1, { n: Number.NaN }], "NON_FINITE_NUMBER"],
			[2 ** 53, "UNSAFE_INTEGER"],
			[-(2 ** 53), "UNSAFE_INTEGER"],
			[{ n: 1e30 }, "UNSAFE_INTEGER"],
		];
		for (const [value, code] of cases) {
			expect(codeOf(() => canonicalBytes(value as JsonValue))).toBe(code);
		}
		expect(canonicalText(Number.MAX_SAFE_INTEGER)).toBe("9007199254740991");
	});

	it("rejects lone surrogates in string values and keys", () => {
		expect(codeOf(() => canonicalBytes("\ud800"))).toBe("LONE_SURROGATE");
		expect(codeOf(() => canonicalBytes(["a\udc00"]))).toBe("LONE_SURROGATE");
		expect(codeOf(() => canonicalBytes({ "\ud800": 1 }))).toBe(
			"LONE_SURROGATE",
		);
		expect(canonicalText("\u{1F600}")).toBe('"\u{1F600}"');
	});

	it("accepts depth 64 and rejects depth 65", () => {
		expect(() => canonicalBytes(nestedValue(64))).not.toThrow();
		expect(codeOf(() => canonicalBytes(nestedValue(65)))).toBe(
			"DEPTH_EXCEEDED",
		);
	});

	it("rejects cycles without overflowing the stack", () => {
		const cyclicArray: unknown[] = [];
		cyclicArray.push(cyclicArray);
		expect(codeOf(() => canonicalBytes(cyclicArray as JsonValue))).toBe(
			"DEPTH_EXCEEDED",
		);
		const cyclicObject: Record<string, unknown> = {};
		cyclicObject.self = cyclicObject;
		expect(codeOf(() => canonicalBytes(cyclicObject as JsonValue))).toBe(
			"DEPTH_EXCEEDED",
		);
	});

	it("rejects values outside the JSON data model", () => {
		class Custom {
			readonly v = 1;
		}
		const sparse: unknown[] = new Array(3);
		sparse[0] = 1;
		sparse[2] = 3;
		const withGetter = Object.defineProperty({}, "g", {
			enumerable: true,
			get: () => 1,
		});
		const cases: unknown[] = [
			undefined,
			[undefined],
			{ a: undefined },
			() => 1,
			{ f: () => 1 },
			10n,
			Symbol("s"),
			new Date(0),
			new Map(),
			new Set(),
			new Custom(),
			new Uint8Array(2),
			sparse,
			withGetter,
		];
		for (const value of cases) {
			expect(codeOf(() => canonicalBytes(value as JsonValue))).toBe(
				"INVALID_VALUE",
			);
		}
	});

	it("accepts null-prototype plain objects", () => {
		const value = Object.assign(Object.create(null), { b: 1, a: 2 });
		expect(canonicalText(value as JsonValue)).toBe('{"a":2,"b":1}');
	});

	it("rejects __proto__ and toJSON own keys", () => {
		const own = JSON.parse('{"__proto__":{"p":1}}') as JsonValue;
		expect(codeOf(() => canonicalBytes(own))).toBe("FORBIDDEN_KEY");
		expect(codeOf(() => canonicalBytes({ toJSON: 1, b: 2, a: 3 }))).toBe(
			"FORBIDDEN_KEY",
		);
	});
});

describe("03-01 sha256", () => {
	it("matches published SHA-256 vectors as 64 lowercase hex", async () => {
		expect(await sha256(new Uint8Array(0))).toBe(
			"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		);
		expect(await sha256(encoder.encode("abc"))).toBe(
			"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		);
		expect(await sha256(canonicalBytes({}))).toMatch(/^[0-9a-f]{64}$/);
	});

	it("hashes raw bytes of a view, not the whole backing buffer", async () => {
		const backing = new Uint8Array([9, 9, 0x61, 0x62, 0x63, 9]);
		const view = backing.subarray(2, 5);
		expect(await sha256(view)).toBe(
			"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		);
		expect(Array.from(backing)).toStrictEqual([9, 9, 0x61, 0x62, 0x63, 9]);
	});

	it("hashes canonical bytes, not the textual hex of anything", async () => {
		const bytes = canonicalBytes(parse('{"b":2,"a":1}'));
		expect(decoder.decode(bytes)).toBe('{"a":1,"b":2}');
		expect(await sha256(bytes)).toBe(
			await sha256(encoder.encode('{"a":1,"b":2}')),
		);
	});
});

describe("03-01 properties", () => {
	const safeValue = fc.letrec((tie) => ({
		value: fc.oneof(
			{ depthSize: "small" },
			fc.constant(null),
			fc.boolean(),
			fc.integer({ min: -1000000, max: 1000000 }),
			fc.double({ noNaN: true, noDefaultInfinity: true, min: -1e6, max: 1e6 }),
			fc.string({ unit: "grapheme" }),
			fc.array(tie("value"), { maxLength: 4 }),
			fc.dictionary(
				fc
					.string({ unit: "grapheme", maxLength: 6 })
					.filter((key) => key !== "__proto__" && key !== "toJSON"),
				tie("value"),
				{ maxKeys: 4 },
			),
		),
	})).value as fc.Arbitrary<JsonValue>;

	it("round-trips through JSON text with identical canonical bytes", () => {
		fc.assert(
			fc.property(safeValue, (value) => {
				const reparsed = parseBounded(JSON.stringify(value), 1 << 22);
				expect(Array.from(canonicalBytes(reparsed))).toStrictEqual(
					Array.from(canonicalBytes(value)),
				);
			}),
			{ numRuns: 200 },
		);
	});

	it("is idempotent: canonical text reparses to the same canonical bytes", () => {
		fc.assert(
			fc.property(safeValue, (value) => {
				const once = canonicalBytes(value);
				const twice = canonicalBytes(
					parseBounded(decoder.decode(once), 1 << 22),
				);
				expect(Array.from(twice)).toStrictEqual(Array.from(once));
			}),
			{ numRuns: 200 },
		);
	});

	it("never throws anything but CanonicalError on arbitrary text", () => {
		fc.assert(
			fc.property(fc.string({ unit: "binary", maxLength: 40 }), (text) => {
				try {
					parseBounded(text, 4096);
				} catch (error) {
					expect(error).toBeInstanceOf(CanonicalError);
				}
			}),
			{ numRuns: 500 },
		);
	});
});

describe("03-01 browser safety", () => {
	it("canonical.ts has no node: imports and only the pinned canonicalizer import", () => {
		const source = readFileSync(
			new URL("../../packages/core/src/canonical.ts", import.meta.url),
			"utf8",
		);
		expect(source).not.toMatch(/node:/);
		expect(source).not.toMatch(/\brequire\s*\(/);
		const specifiers = [
			...source.matchAll(/(?:from|import)\s*\(?\s*["']([^"']+)["']/g),
		].map((match) => match[1]);
		expect(specifiers.sort()).toStrictEqual(
			["./contracts.js", "json-canonicalize"].sort(),
		);
	});
});

describe("own-property construction (no inherited setters)", () => {
	it("never invokes an Object.prototype setter in parseBounded or canonicalBytes", () => {
		const calls: unknown[] = [];
		Object.defineProperty(Object.prototype, "aegisProbe", {
			set(value: unknown) {
				calls.push(value);
			},
			configurable: true,
		});
		try {
			const parsed = parse('{"aegisProbe":1}') as { [key: string]: JsonValue };
			expect(Object.hasOwn(parsed, "aegisProbe")).toBe(true);
			expect(parsed.aegisProbe).toBe(1);
			const input = {};
			Object.defineProperty(input, "aegisProbe", {
				value: 2,
				enumerable: true,
				writable: true,
				configurable: true,
			});
			expect(canonicalText(input as JsonValue)).toBe('{"aegisProbe":2}');
			expect(calls).toEqual([]);
		} finally {
			Reflect.deleteProperty(Object.prototype, "aegisProbe");
		}
	});
});
