import { describe, expect, it } from "vitest";
import type { Clock, JsonRpcId } from "../../packages/core/src/contracts.js";
import {
	DEFAULT_MAX_RPC_BYTES,
	expectsResponse,
	parseRpcMessage,
	RPC_ERROR_CODES,
	type RpcDirection,
	type RpcMessage,
	toRpcErrorResponse,
	WireError,
	type WireErrorCode,
} from "../../packages/core/src/wire.js";
import {
	MAX_SSE_STREAM_BYTES,
	SseError,
	type SseErrorCode,
	type SseEvent,
	SseParser,
	type SseParserOptions,
} from "../../packages/host/src/sse.js";

const ENCODER = new TextEncoder();
const SECRET = "SECRET-TOKEN-7f3a91";

function thrown(action: () => unknown): unknown {
	try {
		action();
	} catch (error) {
		return error;
	}
	throw new Error("expected the action to throw");
}

/* ------------------------------------------------------------------ */
/* JSON-RPC wire decoding                                              */
/* ------------------------------------------------------------------ */

const NO_ACTIVE: ReadonlySet<JsonRpcId> = new Set();

function parse(
	input: string | Uint8Array,
	direction: RpcDirection,
	activeIds: ReadonlySet<JsonRpcId> = NO_ACTIVE,
	maxBytes?: number,
): RpcMessage {
	return maxBytes === undefined
		? parseRpcMessage(input, { direction, activeIds })
		: parseRpcMessage(input, { direction, activeIds, maxBytes });
}

function fromClient(
	input: string | Uint8Array,
	activeIds: ReadonlySet<JsonRpcId> = NO_ACTIVE,
): RpcMessage {
	return parse(input, "client_to_server", activeIds);
}

function fromServer(
	input: string | Uint8Array,
	activeIds: ReadonlySet<JsonRpcId> = NO_ACTIVE,
): RpcMessage {
	return parse(input, "server_to_client", activeIds);
}

function wireError(action: () => unknown): WireError {
	const error = thrown(action);
	if (!(error instanceof WireError)) {
		throw new Error("expected a WireError");
	}
	return error;
}

function wireCode(action: () => unknown): WireErrorCode {
	return wireError(action).code;
}

function messageOfBytes(total: number): string {
	const prefix = '{"jsonrpc":"2.0","id":1,"method":"m","params":{"p":"';
	const suffix = '"}}';
	return `${prefix}${"a".repeat(total - prefix.length - suffix.length)}${suffix}`;
}

describe("05-01 JSON-RPC envelope", () => {
	it("accepts one request with a string id and an object params", () => {
		const parsed = fromClient(
			'{"jsonrpc":"2.0","id":"req-1","method":"tools/call","params":{"name":"echo","arguments":{"a":1}}}',
		);
		expect(parsed).toEqual({
			kind: "request",
			message: {
				jsonrpc: "2.0",
				id: "req-1",
				method: "tools/call",
				params: { name: "echo", arguments: { a: 1 } },
			},
		});
		expect(expectsResponse(parsed)).toBe(true);
	});

	it("accepts a numeric id and keeps it a number", () => {
		const parsed = fromClient(
			'{"jsonrpc":"2.0","id":7,"method":"ping","params":{}}',
		);
		expect(parsed.kind).toBe("request");
		if (parsed.kind === "request") {
			expect(parsed.message.id).toBe(7);
		}
	});

	it("treats an omitted params member as an empty object", () => {
		const parsed = fromClient('{"jsonrpc":"2.0","id":1,"method":"ping"}');
		expect(parsed).toEqual({
			kind: "request",
			message: { jsonrpc: "2.0", id: 1, method: "ping", params: {} },
		});
	});

	it("accepts UTF-8 bytes as well as strings", () => {
		const text =
			'{"jsonrpc":"2.0","id":1,"method":"m","params":{"k":"\u00e9"}}';
		expect(fromClient(ENCODER.encode(text))).toEqual(fromClient(text));
	});

	it("recognizes a notification without inventing an id or a reply", () => {
		const parsed = fromClient(
			'{"jsonrpc":"2.0","method":"notifications/initialized","params":{"x":1}}',
		);
		expect(parsed.kind).toBe("notification");
		expect(Object.hasOwn(parsed.message, "id")).toBe(false);
		expect(expectsResponse(parsed)).toBe(false);
		const bare = fromServer(
			'{"jsonrpc":"2.0","method":"notifications/progress"}',
		);
		expect(bare).toEqual({
			kind: "notification",
			message: {
				jsonrpc: "2.0",
				method: "notifications/progress",
				params: {},
			},
		});
		expect(expectsResponse(bare)).toBe(false);
	});

	it("accepts a success and an error response for an active id", () => {
		const active = new Set<JsonRpcId>([1, "two"]);
		const ok = fromServer(
			'{"jsonrpc":"2.0","id":1,"result":{"v":[1,2]}}',
			active,
		);
		expect(ok).toEqual({
			kind: "response",
			message: { jsonrpc: "2.0", id: 1, result: { v: [1, 2] } },
		});
		expect(expectsResponse(ok)).toBe(false);
		const failure = fromServer(
			'{"jsonrpc":"2.0","id":"two","error":{"code":-32602,"message":"bad","data":{"d":1}}}',
			active,
		);
		expect(failure).toEqual({
			kind: "response",
			message: {
				jsonrpc: "2.0",
				id: "two",
				error: { code: -32602, message: "bad", data: { d: 1 } },
			},
		});
	});

	it("allows any JSON value as a result, including null", () => {
		const active = new Set<JsonRpcId>([1]);
		for (const literal of ["null", "0", "false", '"s"', "[]", "{}"]) {
			const parsed = fromServer(
				`{"jsonrpc":"2.0","id":1,"result":${literal}}`,
				active,
			);
			expect(parsed.kind).toBe("response");
		}
	});

	it("rejects JSON-RPC batches, empty or not", () => {
		for (const batch of [
			"[]",
			'[{"jsonrpc":"2.0","id":1,"method":"a"}]',
			' \n[{"jsonrpc":"2.0","method":"a"},{"jsonrpc":"2.0","method":"b"}]',
		]) {
			expect(wireCode(() => fromClient(batch))).toBe("BATCH_NOT_SUPPORTED");
		}
		expect(wireCode(() => fromServer("[]"))).toBe("BATCH_NOT_SUPPORTED");
	});

	it("rejects duplicate keys, including escape-disguised and nested ones", () => {
		const cases = [
			'{"jsonrpc":"2.0","id":1,"method":"a","method":"b"}',
			'{"jsonrpc":"2.0","id":1,"method":"a","\\u006dethod":"b"}',
			'{"jsonrpc":"2.0","id":1,"id":2,"method":"a"}',
			'{"jsonrpc":"2.0","id":1,"method":"a","params":{"k":1,"k":2}}',
			'{"jsonrpc":"2.0","id":1,"method":"a","params":{"deep":[{"k":1,"\\u006b":2}]}}',
		];
		for (const text of cases) {
			expect(wireCode(() => fromClient(text))).toBe("DUPLICATE_KEY");
		}
	});

	it("rejects prototype-pollution keys", () => {
		const text =
			'{"jsonrpc":"2.0","id":1,"method":"a","params":{"__proto__":{"x":1}}}';
		expect(wireCode(() => fromClient(text))).toBe("FORBIDDEN_KEY");
	});

	it("rejects an id that is already active, per type", () => {
		const active = new Set<JsonRpcId>([7, "abc"]);
		expect(
			wireCode(() =>
				fromClient('{"jsonrpc":"2.0","id":7,"method":"a"}', active),
			),
		).toBe("DUPLICATE_ACTIVE_ID");
		expect(
			wireCode(() =>
				fromClient('{"jsonrpc":"2.0","id":"abc","method":"a"}', active),
			),
		).toBe("DUPLICATE_ACTIVE_ID");
		expect(
			fromClient('{"jsonrpc":"2.0","id":"7","method":"a"}', active).kind,
		).toBe("request");
		expect(
			fromClient('{"jsonrpc":"2.0","id":8,"method":"a"}', active).kind,
		).toBe("request");
		expect(
			fromClient('{"jsonrpc":"2.0","method":"a","params":{}}', active).kind,
		).toBe("notification");
	});

	it("rejects a response whose id is not an active request id", () => {
		const active = new Set<JsonRpcId>([1]);
		const cases = [
			'{"jsonrpc":"2.0","id":2,"result":{}}',
			'{"jsonrpc":"2.0","id":"1","result":{}}',
			'{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"x"}}',
		];
		for (const text of cases) {
			expect(wireCode(() => fromServer(text, active))).toBe(
				"RESPONSE_ID_MISMATCH",
			);
		}
		expect(
			wireCode(() => fromServer('{"jsonrpc":"2.0","id":1,"result":{}}')),
		).toBe("RESPONSE_ID_MISMATCH");
	});

	it("rejects a late response after the request was cancelled", () => {
		const active = new Set<JsonRpcId>([5]);
		const reply = '{"jsonrpc":"2.0","id":5,"result":{"late":true}}';
		expect(fromServer(reply, active).kind).toBe("response");
		active.delete(5);
		expect(wireCode(() => fromServer(reply, active))).toBe(
			"RESPONSE_ID_MISMATCH",
		);
		active.add(5);
		expect(fromServer(reply, active).kind).toBe("response");
	});

	it("rejects unsolicited server requests and client responses", () => {
		const active = new Set<JsonRpcId>([1]);
		expect(
			wireCode(() =>
				fromServer(
					'{"jsonrpc":"2.0","id":99,"method":"sampling/createMessage","params":{}}',
					active,
				),
			),
		).toBe("UNSOLICITED_MESSAGE");
		expect(
			wireCode(() =>
				fromClient('{"jsonrpc":"2.0","id":1,"result":{}}', active),
			),
		).toBe("UNSOLICITED_MESSAGE");
		expect(
			wireCode(() =>
				fromClient(
					'{"jsonrpc":"2.0","id":1,"error":{"code":-1,"message":"x"}}',
					active,
				),
			),
		).toBe("UNSOLICITED_MESSAGE");
	});

	it("rejects malformed UTF-8 and malformed JSON with parse-error codes", () => {
		const badBytes = [
			new Uint8Array([0x7b, 0xff, 0x7d]),
			new Uint8Array([0x7b, 0xc3, 0x28, 0x7d]),
			new Uint8Array([0x22, 0xe2, 0x82]),
			new Uint8Array([
				...ENCODER.encode('{"jsonrpc":"2.0","method":"\u00e9'),
				0xc3,
			]),
		];
		for (const bytes of badBytes) {
			const error = wireError(() => fromClient(bytes));
			expect(error.code).toBe("INVALID_UTF8");
			expect(error.rpcCode).toBe(RPC_ERROR_CODES.PARSE_ERROR);
		}
		const cases = [
			"",
			"{",
			"nul",
			'{"jsonrpc":"2.0","method":"a"} trailing',
			'{"jsonrpc":"2.0","method":"a",}',
			'{"jsonrpc":"2.0","method":"a\\ud800"}',
			"{'jsonrpc':'2.0'}",
			'{"jsonrpc":"2.0","id":1e999,"method":"a"}',
		];
		for (const text of cases) {
			const error = wireError(() => fromClient(text));
			expect(error.code).toBe("MALFORMED_JSON");
			expect(error.rpcCode).toBe(RPC_ERROR_CODES.PARSE_ERROR);
		}
		const bom = new Uint8Array([
			0xef,
			0xbb,
			0xbf,
			...ENCODER.encode('{"jsonrpc":"2.0","method":"a"}'),
		]);
		expect(wireCode(() => fromClient(bom))).toBe("MALFORMED_JSON");
	});

	it("rejects envelopes that are not exactly one valid message", () => {
		const cases: ReadonlyArray<readonly [string, WireErrorCode]> = [
			["1", "INVALID_ENVELOPE"],
			["null", "INVALID_ENVELOPE"],
			['"text"', "INVALID_ENVELOPE"],
			["{}", "INVALID_VERSION"],
			['{"id":1,"method":"a"}', "INVALID_VERSION"],
			['{"jsonrpc":"1.0","id":1,"method":"a"}', "INVALID_VERSION"],
			['{"jsonrpc":2,"id":1,"method":"a"}', "INVALID_VERSION"],
			['{"jsonrpc":"2.0","id":null,"method":"a"}', "INVALID_ID"],
			['{"jsonrpc":"2.0","id":true,"method":"a"}', "INVALID_ID"],
			['{"jsonrpc":"2.0","id":1.5,"method":"a"}', "INVALID_ID"],
			['{"jsonrpc":"2.0","id":"","method":"a"}', "INVALID_ID"],
			['{"jsonrpc":"2.0","id":{},"method":"a"}', "INVALID_ID"],
			[
				`{"jsonrpc":"2.0","id":"${"x".repeat(257)}","method":"a"}`,
				"INVALID_ID",
			],
			['{"jsonrpc":"2.0","id":1}', "INVALID_RESPONSE"],
			['{"jsonrpc":"2.0","method":"a","params":[]}', "INVALID_PARAMS"],
			['{"jsonrpc":"2.0","method":"a","params":null}', "INVALID_PARAMS"],
			['{"jsonrpc":"2.0","method":"a","params":"s"}', "INVALID_PARAMS"],
			['{"jsonrpc":"2.0","id":1,"method":1}', "INVALID_METHOD"],
			['{"jsonrpc":"2.0","id":1,"method":""}', "INVALID_METHOD"],
			['{"jsonrpc":"2.0","id":1,"method":null}', "INVALID_METHOD"],
			['{"jsonrpc":"2.0","id":1,"method":"a","extra":1}', "INVALID_ENVELOPE"],
			['{"jsonrpc":"2.0","method":"a","result":1}', "INVALID_ENVELOPE"],
			['{"jsonrpc":"2.0","id":1,"method":"a","error":{}}', "INVALID_ENVELOPE"],
		];
		for (const [text, code] of cases) {
			expect([text, wireCode(() => fromClient(text))]).toEqual([text, code]);
		}
	});

	it("rejects malformed responses", () => {
		const active = new Set<JsonRpcId>([1]);
		const cases: ReadonlyArray<readonly [string, WireErrorCode]> = [
			['{"jsonrpc":"2.0","id":1}', "INVALID_RESPONSE"],
			[
				'{"jsonrpc":"2.0","id":1,"result":1,"error":{"code":1,"message":"x"}}',
				"INVALID_RESPONSE",
			],
			['{"jsonrpc":"2.0","id":1,"error":"text"}', "INVALID_RESPONSE"],
			[
				'{"jsonrpc":"2.0","id":1,"error":{"code":"1","message":"x"}}',
				"INVALID_RESPONSE",
			],
			[
				'{"jsonrpc":"2.0","id":1,"error":{"code":1.5,"message":"x"}}',
				"INVALID_RESPONSE",
			],
			['{"jsonrpc":"2.0","id":1,"error":{"code":1}}', "INVALID_RESPONSE"],
			[
				'{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":2}}',
				"INVALID_RESPONSE",
			],
			[
				'{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"x","extra":1}}',
				"INVALID_RESPONSE",
			],
			['{"jsonrpc":"2.0","result":1}', "INVALID_RESPONSE"],
			['{"jsonrpc":"2.0","id":1,"result":1,"extra":2}', "INVALID_ENVELOPE"],
		];
		for (const [text, code] of cases) {
			expect([text, wireCode(() => fromServer(text, active))]).toEqual([
				text,
				code,
			]);
		}
	});

	it("enforces the 1 MiB cap on the whole message", () => {
		expect(DEFAULT_MAX_RPC_BYTES).toBe(1048576);
		expect(fromClient(messageOfBytes(1048576)).kind).toBe("request");
		const oversized = messageOfBytes(1048577);
		expect(wireCode(() => fromClient(oversized))).toBe("PAYLOAD_TOO_LARGE");
		expect(wireCode(() => fromClient(ENCODER.encode(oversized)))).toBe(
			"PAYLOAD_TOO_LARGE",
		);
		expect(fromClient(ENCODER.encode(messageOfBytes(1048576))).kind).toBe(
			"request",
		);
	});

	it("counts UTF-8 bytes, not UTF-16 code units", () => {
		const wide = `{"jsonrpc":"2.0","id":1,"method":"m","params":{"p":"${"\u00e9".repeat(600000)}"}}`;
		expect(wide.length).toBeLessThan(DEFAULT_MAX_RPC_BYTES);
		expect(wireCode(() => fromClient(wide))).toBe("PAYLOAD_TOO_LARGE");
	});

	it("honors a smaller caller-supplied cap and rejects invalid caps", () => {
		const text = '{"jsonrpc":"2.0","id":1,"method":"ping"}';
		const bytes = ENCODER.encode(text).byteLength;
		expect(parse(text, "client_to_server", NO_ACTIVE, bytes).kind).toBe(
			"request",
		);
		expect(
			wireCode(() => parse(text, "client_to_server", NO_ACTIVE, bytes - 1)),
		).toBe("PAYLOAD_TOO_LARGE");
		for (const bad of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY]) {
			expect(
				wireCode(() => parse(text, "client_to_server", NO_ACTIVE, bad)),
			).toBe("INVALID_OPTIONS");
		}
	});

	it("rejects nesting beyond the depth limit", () => {
		const nested = `{"jsonrpc":"2.0","id":1,"method":"a","params":{"n":${"[".repeat(70)}${"]".repeat(70)}}}`;
		expect(wireCode(() => fromClient(nested))).toBe("DEPTH_EXCEEDED");
	});

	it("rejects inputs that are neither string nor bytes", () => {
		const hostile: unknown = 42;
		expect(
			wireCode(() =>
				parseRpcMessage(hostile as string, {
					direction: "client_to_server",
					activeIds: NO_ACTIVE,
				}),
			),
		).toBe("INVALID_INPUT");
		const badDirection: unknown = "sideways";
		expect(
			wireCode(() =>
				parseRpcMessage("{}", {
					direction: badDirection as RpcDirection,
					activeIds: NO_ACTIVE,
				}),
			),
		).toBe("INVALID_OPTIONS");
	});

	it("never leaks payload content in errors", () => {
		const payloads = [
			`{"jsonrpc":"2.0","id":1,"method":"a","params":{"${SECRET}":1,"${SECRET}":2}}`,
			`{"jsonrpc":"2.0","id":1,"method":"${SECRET}","params":[]}`,
			`{"jsonrpc":"2.0","id":"${SECRET}","method":1}`,
			`{"jsonrpc":"2.0","id":1,"method":"a","${SECRET}":1}`,
			`[{"jsonrpc":"2.0","method":"${SECRET}"}]`,
			`{"jsonrpc":"2.0","method":"${SECRET}",}`,
			`{"jsonrpc":"1.0","id":1,"method":"${SECRET}"}`,
			`{"jsonrpc":"2.0","id":"${SECRET}","result":1}`,
		];
		for (const payload of payloads) {
			for (const direction of [
				"client_to_server",
				"server_to_client",
			] as const) {
				const error = thrown(() => parse(payload, direction));
				expect(error).toBeInstanceOf(WireError);
				if (error instanceof WireError) {
					expect(error.message).not.toContain(SECRET);
					expect(JSON.stringify(toRpcErrorResponse(error, null))).not.toContain(
						SECRET,
					);
				}
			}
		}
		const bytes = new Uint8Array([...ENCODER.encode(SECRET), 0xff]);
		const error = wireError(() => fromClient(bytes));
		expect(error.message).not.toContain(SECRET);
	});

	it("builds error replies with the standard JSON-RPC codes", () => {
		expect(RPC_ERROR_CODES.PARSE_ERROR).toBe(-32700);
		expect(RPC_ERROR_CODES.INVALID_REQUEST).toBe(-32600);
		expect(RPC_ERROR_CODES.METHOD_NOT_FOUND).toBe(-32601);
		expect(RPC_ERROR_CODES.INVALID_PARAMS).toBe(-32602);
		expect(RPC_ERROR_CODES.HEADER_MISMATCH).toBe(-32020);
		expect(RPC_ERROR_CODES.POLICY_DENIED).toBe(-32003);
		const error = wireError(() =>
			fromClient('{"jsonrpc":"2.0","id":1,"method":"a","params":[]}'),
		);
		expect(error.rpcCode).toBe(-32602);
		const reply = toRpcErrorResponse(error, 1);
		expect(reply.jsonrpc).toBe("2.0");
		expect(reply.id).toBe(1);
		expect(reply.error.code).toBe(-32602);
		expect(typeof reply.error.message).toBe("string");
		expect(toRpcErrorResponse(error, null).id).toBeNull();
	});
});

/* ------------------------------------------------------------------ */
/* Incremental SSE decoding                                            */
/* ------------------------------------------------------------------ */

/** Controlled monotonic time source: only moves when the test advances it. */
class StepClock implements Clock {
	private elapsedMs = 0;

	advance(ms: number): void {
		this.elapsedMs += ms;
	}

	nowUtc(): string {
		return "2026-01-01T00:00:00.000Z";
	}

	monotonicMs(): number {
		return this.elapsedMs;
	}
}

function newParser(
	overrides: Partial<Omit<SseParserOptions, "clock">> = {},
	clock: Clock = new StepClock(),
): SseParser {
	return new SseParser({ clock, timeoutMs: 60_000, ...overrides });
}

interface Outcome {
	readonly pushed: SseEvent[];
	readonly final: SseEvent[];
	readonly truncated: boolean;
	readonly retryMs: number | null;
}

function run(chunks: readonly Uint8Array[]): Outcome {
	const parser = newParser();
	const pushed: SseEvent[] = [];
	for (const chunk of chunks) {
		pushed.push(...parser.push(chunk));
	}
	const end = parser.finish();
	return {
		pushed,
		final: end.events,
		truncated: end.truncated,
		retryMs: parser.retryMs,
	};
}

function sseCode(action: () => unknown): SseErrorCode {
	const error = thrown(action);
	if (!(error instanceof SseError)) {
		throw new Error("expected an SseError");
	}
	return error.code;
}

function bytesOf(text: string): Uint8Array {
	return ENCODER.encode(text);
}

function fixtureText(newline: string): string {
	return [
		": keep-alive",
		"",
		"event: progress",
		'data: {"n":1}',
		"",
		"id: 42",
		"data: line1",
		"data: \u65e5\u672c\u8a9e \u00e9 \ud83d\ude00",
		"data:",
		"",
		"data: tail",
	].join(newline);
}

const EXPECTED_PUSHED: readonly SseEvent[] = [
	{ event: "progress", data: '{"n":1}', id: "" },
	{
		event: "message",
		data: "line1\n\u65e5\u672c\u8a9e \u00e9 \ud83d\ude00\n",
		id: "42",
	},
];
const EXPECTED_FINAL: readonly SseEvent[] = [
	{ event: "message", data: "tail", id: "42" },
];

function assertExpected(outcome: Outcome): void {
	expect(outcome.pushed).toEqual(EXPECTED_PUSHED);
	expect(outcome.final).toEqual(EXPECTED_FINAL);
	expect(outcome.truncated).toBe(true);
}

describe("05-01 SSE incremental decoding", () => {
	for (const [label, newline] of [
		["CRLF", "\r\n"],
		["LF", "\n"],
		["CR", "\r"],
	] as const) {
		const bytes = bytesOf(fixtureText(newline));

		it(`parses ${label} fixtures identically at every single split`, () => {
			assertExpected(run([bytes]));
			for (let cut = 0; cut <= bytes.length; cut += 1) {
				assertExpected(run([bytes.slice(0, cut), bytes.slice(cut)]));
			}
		});

		it(`parses ${label} fixtures identically at every pair of splits`, () => {
			for (let first = 0; first <= bytes.length; first += 1) {
				for (let second = first; second <= bytes.length; second += 1) {
					assertExpected(
						run([
							bytes.slice(0, first),
							bytes.slice(first, second),
							bytes.slice(second),
						]),
					);
				}
			}
		});

		it(`parses ${label} fixtures delivered one byte at a time`, () => {
			assertExpected(run(Array.from(bytes, (byte) => new Uint8Array([byte]))));
		});
	}

	it("keeps an incomplete event until its blank line arrives", () => {
		const parser = newParser();
		expect(parser.push(bytesOf("event: note\ndata: par"))).toEqual([]);
		expect(parser.push(bytesOf("tial\n"))).toEqual([]);
		expect(parser.push(bytesOf("data: more\n"))).toEqual([]);
		expect(parser.push(bytesOf("\n"))).toEqual([
			{ event: "note", data: "partial\nmore", id: "" },
		]);
		const end = parser.finish();
		expect(end).toEqual({ events: [], truncated: false });
	});

	it("handles CR and LF delivered in separate chunks", () => {
		const parser = newParser();
		expect(parser.push(bytesOf("data: a\r"))).toEqual([]);
		expect(parser.push(bytesOf("\ndata: b\r\n\r"))).toEqual([
			{ event: "message", data: "a\nb", id: "" },
		]);
		expect(parser.push(bytesOf("\n"))).toEqual([]);
		expect(parser.push(bytesOf("data: c\n\n"))).toEqual([
			{ event: "message", data: "c", id: "" },
		]);
		expect(parser.finish().truncated).toBe(false);
	});

	it("treats a lone CR followed by data as two separate line breaks", () => {
		const parser = newParser();
		expect(parser.push(bytesOf("data: a\r\rdata: b\n\n"))).toEqual([
			{ event: "message", data: "a", id: "" },
			{ event: "message", data: "b", id: "" },
		]);
	});

	it("ignores keep-alive comments anywhere", () => {
		const parser = newParser();
		const events = parser.push(
			bytesOf(": ping\n\n: another\ndata: x\n: mid-event\n\n:\n\n"),
		);
		expect(events).toEqual([{ event: "message", data: "x", id: "" }]);
		expect(parser.finish()).toEqual({ events: [], truncated: false });
	});

	it("resolves repeated fields by the SSE rules", () => {
		const parser = newParser();
		const events = parser.push(
			bytesOf(
				"event: first\nevent: second\ndata: x\ndata: y\nid: 1\nid: 2\nretry: 100\nretry: 250\n\n",
			),
		);
		expect(events).toEqual([{ event: "second", data: "x\ny", id: "2" }]);
		expect(parser.retryMs).toBe(250);
	});

	it("carries the last event id forward and resets the event type", () => {
		const parser = newParser();
		const events = parser.push(
			bytesOf("id: 9\nevent: custom\ndata: a\n\ndata: b\n\n"),
		);
		expect(events).toEqual([
			{ event: "custom", data: "a", id: "9" },
			{ event: "message", data: "b", id: "9" },
		]);
	});

	it("strips exactly one leading space from a field value", () => {
		const parser = newParser();
		const events = parser.push(bytesOf("data:  two\ndata:none\ndata\n\n"));
		expect(events).toEqual([
			{ event: "message", data: " two\nnone\n", id: "" },
		]);
	});

	it("dispatches an empty data line but not a block without data", () => {
		const parser = newParser();
		expect(parser.push(bytesOf("data:\n\n"))).toEqual([
			{ event: "message", data: "", id: "" },
		]);
		expect(parser.push(bytesOf("event: orphan\n\n"))).toEqual([]);
		expect(parser.push(bytesOf("data: next\n\n"))).toEqual([
			{ event: "message", data: "next", id: "" },
		]);
	});

	it("ignores unknown fields, invalid retry values and ids with NUL", () => {
		const parser = newParser();
		const events = parser.push(
			bytesOf("foo: bar\nretry: 12x\nretry:\nid: a\u0000b\ndata: z\n\n"),
		);
		expect(events).toEqual([{ event: "message", data: "z", id: "" }]);
		expect(parser.retryMs).toBeNull();
	});

	it("drops a leading byte order mark, even when split across chunks", () => {
		const whole = new Uint8Array([
			0xef,
			0xbb,
			0xbf,
			...bytesOf("data: bom\n\n"),
		]);
		for (let cut = 0; cut <= 3; cut += 1) {
			const parser = newParser();
			const events = [
				...parser.push(whole.slice(0, cut)),
				...parser.push(whole.slice(cut)),
			];
			expect(events).toEqual([{ event: "message", data: "bom", id: "" }]);
		}
	});

	it("finalizes a last event that has no trailing newline and flags it", () => {
		const parser = newParser();
		expect(parser.push(bytesOf("data: last"))).toEqual([]);
		expect(parser.finish()).toEqual({
			events: [{ event: "message", data: "last", id: "" }],
			truncated: true,
		});
	});

	it("does not flag a stream that ends on a blank line", () => {
		const parser = newParser();
		expect(parser.push(bytesOf("data: done\r\n\r\n"))).toEqual([
			{ event: "message", data: "done", id: "" },
		]);
		expect(parser.finish()).toEqual({ events: [], truncated: false });
	});

	it("does not release an unterminated trailing comment as an event", () => {
		const parser = newParser();
		expect(parser.push(bytesOf(": keep-alive"))).toEqual([]);
		expect(parser.finish()).toEqual({ events: [], truncated: false });
	});

	it("rejects invalid UTF-8 and stays failed afterwards", () => {
		const parser = newParser();
		expect(sseCode(() => parser.push(new Uint8Array([0x64, 0xff])))).toBe(
			"INVALID_UTF8",
		);
		expect(sseCode(() => parser.push(bytesOf("data: x\n\n")))).toBe(
			"INVALID_UTF8",
		);
		expect(sseCode(() => parser.finish())).toBe("INVALID_UTF8");
	});

	it("rejects a multibyte sequence that is cut off at end of stream", () => {
		const emoji = bytesOf("data: \ud83d\ude00\n\n");
		const parser = newParser();
		expect(parser.push(emoji.slice(0, 8))).toEqual([]);
		expect(sseCode(() => parser.finish())).toBe("INVALID_UTF8");
	});

	it("rejects use after finish and non-byte chunks", () => {
		const parser = newParser();
		parser.finish();
		expect(sseCode(() => parser.push(bytesOf("data: x\n\n")))).toBe("CLOSED");
		expect(sseCode(() => parser.finish())).toBe("CLOSED");
		const other = newParser();
		const hostile: unknown = "data: x\n\n";
		expect(sseCode(() => other.push(hostile as Uint8Array))).toBe(
			"INVALID_CHUNK",
		);
	});

	it("caps the cumulative stream at 1 MiB across many small chunks", () => {
		expect(MAX_SSE_STREAM_BYTES).toBe(1048576);
		const parser = newParser();
		const filler = new Uint8Array(1024).fill(0x61);
		filler[0] = 0x3a;
		for (let index = 0; index < 1024; index += 1) {
			expect(parser.push(filler)).toEqual([]);
		}
		expect(sseCode(() => parser.push(new Uint8Array([0x61])))).toBe(
			"STREAM_TOO_LARGE",
		);
		expect(sseCode(() => parser.finish())).toBe("STREAM_TOO_LARGE");
	});

	it("caps one event that grows over many chunks, not each chunk", () => {
		const parser = newParser({ maxBytes: 64 });
		expect(parser.push(bytesOf("data: "))).toEqual([]);
		let pushedBytes = 6;
		const failure = thrown(() => {
			for (; pushedBytes <= 200; pushedBytes += 1) {
				parser.push(new Uint8Array([0x78]));
			}
		});
		expect(failure).toBeInstanceOf(SseError);
		expect(pushedBytes).toBe(64);
	});

	it("allows a stream of exactly the cap", () => {
		const parser = newParser({ maxBytes: 12 });
		expect(parser.push(bytesOf("data: ab"))).toEqual([]);
		expect(parser.push(bytesOf("\n\n"))).toEqual([
			{ event: "message", data: "ab", id: "" },
		]);
		expect(parser.push(bytesOf(":x"))).toEqual([]);
		expect(sseCode(() => parser.push(new Uint8Array([0x0a])))).toBe(
			"STREAM_TOO_LARGE",
		);
	});

	it("enforces one deadline over the whole stream, not per chunk", () => {
		const clock = new StepClock();
		const parser = newParser({ timeoutMs: 1000 }, clock);
		clock.advance(400);
		expect(parser.push(bytesOf("data: a\n"))).toEqual([]);
		clock.advance(400);
		expect(parser.push(bytesOf("data: b\n"))).toEqual([]);
		clock.advance(400);
		expect(sseCode(() => parser.push(bytesOf("\n")))).toBe("DEADLINE_EXCEEDED");
		expect(sseCode(() => parser.finish())).toBe("DEADLINE_EXCEEDED");
	});

	it("allows an elapsed time equal to the timeout and fails one tick later", () => {
		const clock = new StepClock();
		const parser = newParser({ timeoutMs: 500 }, clock);
		clock.advance(500);
		parser.checkDeadline();
		expect(parser.push(bytesOf("data: ok\n\n"))).toEqual([
			{ event: "message", data: "ok", id: "" },
		]);
		clock.advance(1);
		expect(sseCode(() => parser.checkDeadline())).toBe("DEADLINE_EXCEEDED");
	});

	it("applies the deadline at end of stream", () => {
		const clock = new StepClock();
		const parser = newParser({ timeoutMs: 100 }, clock);
		expect(parser.push(bytesOf("data: x"))).toEqual([]);
		clock.advance(101);
		expect(sseCode(() => parser.finish())).toBe("DEADLINE_EXCEEDED");
	});

	it("measures the deadline from construction", () => {
		const clock = new StepClock();
		clock.advance(10_000);
		const parser = newParser({ timeoutMs: 100 }, clock);
		parser.checkDeadline();
		clock.advance(100);
		parser.checkDeadline();
		clock.advance(1);
		expect(sseCode(() => parser.checkDeadline())).toBe("DEADLINE_EXCEEDED");
	});

	it("rejects invalid options", () => {
		const clock = new StepClock();
		for (const timeoutMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
			expect(sseCode(() => new SseParser({ clock, timeoutMs }))).toBe(
				"INVALID_OPTIONS",
			);
		}
		for (const maxBytes of [0, -5, 2.5, Number.NaN]) {
			expect(
				sseCode(() => new SseParser({ clock, timeoutMs: 10, maxBytes })),
			).toBe("INVALID_OPTIONS");
		}
		const hostile: unknown = {};
		expect(
			sseCode(() => new SseParser({ clock: hostile as Clock, timeoutMs: 10 })),
		).toBe("INVALID_OPTIONS");
	});

	it("never leaks stream content in errors", () => {
		const parser = newParser();
		const error = thrown(() =>
			parser.push(new Uint8Array([...bytesOf(`data: ${SECRET}`), 0xff])),
		);
		expect(error).toBeInstanceOf(SseError);
		if (error instanceof SseError) {
			expect(error.message).not.toContain(SECRET);
		}
		const hostile: unknown = SECRET;
		const other = thrown(() => newParser().push(hostile as Uint8Array));
		expect(other).toBeInstanceOf(SseError);
		if (other instanceof SseError) {
			expect(other.message).not.toContain(SECRET);
		}
	});

	it("decodes a JSON-RPC message carried in an SSE data field", () => {
		const parser = newParser();
		const events = parser.push(
			bytesOf(
				'event: message\r\ndata: {"jsonrpc":"2.0","id":3,\r\ndata: "result":{"ok":true}}\r\n\r\n',
			),
		);
		expect(events).toHaveLength(1);
		const data = events[0]?.data ?? "";
		const parsed = parseRpcMessage(data, {
			direction: "server_to_client",
			activeIds: new Set<JsonRpcId>([3]),
		});
		expect(parsed).toEqual({
			kind: "response",
			message: { jsonrpc: "2.0", id: 3, result: { ok: true } },
		});
	});
});
