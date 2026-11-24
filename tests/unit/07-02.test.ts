import { readFileSync } from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { LIMITS } from "../../packages/core/src/artifacts.js";
import type { JsonValue } from "../../packages/core/src/contracts.js";
import {
	createSchemaClient,
	createSchemaEngine,
	handleSchemaWorkerMessage,
	inspectSchema,
	SCHEMA_LIMITS,
	type SchemaRequest,
	type SchemaRunnerResult,
	type SchemaVerdict,
	type SchemaWorkerInbound,
	type SchemaWorkerRunner,
	validateStructuredContent,
	validateToolArguments,
} from "../../packages/core/src/schema.js";
import {
	createNodeSchemaWorker,
	createSchemaWorkerSupervisor,
	type SchemaTimers,
	type SchemaWorkerEvent,
	type SchemaWorkerHandle,
	type SchemaWorkerListener,
} from "../../packages/host/src/schema-worker.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const CORE_SCHEMA = resolve(HERE, "../../packages/core/src/schema.ts");
const HOST_WORKER = resolve(HERE, "../../packages/host/src/schema-worker.ts");

const REMOTE = "https://example.com/remote.json";
// JSON Schema keyword name held in a constant so the then-property lint rule does not misread schema data as a thenable.
const KEYWORD_THEN = "then";
const ENGINE = createSchemaEngine();
const ALLOW_VERDICT: SchemaVerdict = {
	decision: "ALLOW",
	reasonCode: "OK",
	reason: "ok",
};

function validateWith(schema: JsonValue, instance: JsonValue): SchemaVerdict {
	return ENGINE.evaluate({
		op: "validate",
		requestId: "t-1",
		schema,
		instance,
	});
}

function compileWith(schema: JsonValue): SchemaVerdict {
	return ENGINE.evaluate({ op: "compile", requestId: "t-2", schema });
}

function deepFreeze<T>(value: T): T {
	if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
		Object.freeze(value);
		for (const child of Object.values(value)) {
			deepFreeze(child);
		}
	}
	return value;
}

function schemaAtDepth(levels: number): JsonValue {
	return levels <= 1 ? { type: "string" } : { not: schemaAtDepth(levels - 1) };
}

function expectBoundedReason(verdict: SchemaVerdict): void {
	expect(verdict.reason.length).toBeGreaterThan(0);
	expect(verdict.reason.length).toBeLessThanOrEqual(
		SCHEMA_LIMITS.maxReasonChars,
	);
	expect(verdict.reason).toMatch(/^[\x20-\x7e]*$/);
}

async function waitFor(
	predicate: () => boolean,
	timeoutMs: number,
): Promise<void> {
	const started = Date.now();
	while (!predicate()) {
		if (Date.now() - started > timeoutMs) {
			throw new Error("waitFor timed out");
		}
		await new Promise<void>((done) => setTimeout(done, 10));
	}
}

/* ------------------------------------------------------------------ */
/* Scripted collaborators (real objects, no mocking library)           */
/* ------------------------------------------------------------------ */

class ManualTimers implements SchemaTimers {
	readonly armed: number[] = [];
	private nextId = 1;
	private readonly live = new Map<
		number,
		{ readonly callback: () => void; readonly delayMs: number }
	>();

	setTimer(callback: () => void, delayMs: number): number {
		const id = this.nextId;
		this.nextId += 1;
		this.armed.push(delayMs);
		this.live.set(id, { callback, delayMs });
		return id;
	}

	clearTimer(id: number): void {
		this.live.delete(id);
	}

	pending(): number[] {
		return [...this.live.values()].map((timer) => timer.delayMs);
	}

	fire(delayMs: number): boolean {
		for (const [id, timer] of this.live) {
			if (timer.delayMs === delayMs) {
				this.live.delete(id);
				timer.callback();
				return true;
			}
		}
		return false;
	}
}

class ScriptedWorker implements SchemaWorkerHandle {
	readonly posted: SchemaWorkerInbound[] = [];
	terminateCalls = 0;
	terminateIgnored = false;
	postFailure: Error | null = null;
	private listener: SchemaWorkerListener | null = null;

	postMessage(message: SchemaWorkerInbound): void {
		if (this.postFailure !== null) {
			throw this.postFailure;
		}
		this.posted.push(message);
	}

	terminate(): Promise<number> {
		this.terminateCalls += 1;
		if (this.terminateIgnored) {
			return new Promise<number>(() => undefined);
		}
		return Promise.resolve(0);
	}

	listen(listener: SchemaWorkerListener): void {
		this.listener = listener;
	}

	emit(data: unknown): void {
		this.listener?.message(data);
	}

	ready(): void {
		this.emit({ type: "ready" });
	}

	respond(requestId: string, verdict: SchemaVerdict = ALLOW_VERDICT): void {
		this.emit({ type: "response", response: { requestId, verdict } });
	}

	exit(code: number): void {
		this.listener?.exit(code);
	}

	crash(error: Error): void {
		this.listener?.error(error);
	}
}

/** Runs the real shared engine in-process behind the worker handle contract. */
class LoopbackWorker implements SchemaWorkerHandle {
	terminateCalls = 0;
	private listener: SchemaWorkerListener | null = null;
	private readonly engine = createSchemaEngine();

	postMessage(message: SchemaWorkerInbound): void {
		const outbound = handleSchemaWorkerMessage(this.engine, message);
		queueMicrotask(() => this.listener?.message(outbound));
	}

	terminate(): Promise<number> {
		this.terminateCalls += 1;
		return Promise.resolve(0);
	}

	listen(listener: SchemaWorkerListener): void {
		this.listener = listener;
		queueMicrotask(() => listener.message({ type: "ready" }));
	}
}

class ScriptedRunner implements SchemaWorkerRunner {
	readonly requests: SchemaRequest[] = [];
	private readonly reply: (
		request: SchemaRequest,
	) => SchemaRunnerResult | Promise<SchemaRunnerResult>;

	constructor(
		reply: (
			request: SchemaRequest,
		) => SchemaRunnerResult | Promise<SchemaRunnerResult>,
	) {
		this.reply = reply;
	}

	run(request: SchemaRequest): Promise<SchemaRunnerResult> {
		this.requests.push(request);
		return Promise.resolve(this.reply(request));
	}
}

function allowingRunner(): ScriptedRunner {
	return new ScriptedRunner((request) => ({
		status: "response",
		response: { requestId: request.requestId, verdict: ALLOW_VERDICT },
	}));
}

const VALIDATE_REQUEST: SchemaRequest = {
	op: "validate",
	requestId: "req-1",
	schema: { type: "string" },
	instance: "x",
};

function supervisorHarness(
	overrides: {
		workDeadlineMs?: number;
		startupDeadlineMs?: number;
		maxPending?: number;
		createWorker?: () => ScriptedWorker;
	} = {},
) {
	const timers = new ManualTimers();
	const workers: ScriptedWorker[] = [];
	const events: SchemaWorkerEvent[] = [];
	const supervisor = createSchemaWorkerSupervisor({
		createWorker:
			overrides.createWorker ??
			(() => {
				const worker = new ScriptedWorker();
				workers.push(worker);
				return worker;
			}),
		timers,
		observe: (event) => events.push(event),
		...(overrides.workDeadlineMs === undefined
			? {}
			: { workDeadlineMs: overrides.workDeadlineMs }),
		...(overrides.startupDeadlineMs === undefined
			? {}
			: { startupDeadlineMs: overrides.startupDeadlineMs }),
		...(overrides.maxPending === undefined
			? {}
			: { maxPending: overrides.maxPending }),
	});
	return { timers, workers, events, supervisor };
}

function firstWorker(workers: ScriptedWorker[]): ScriptedWorker {
	const worker = workers[0];
	if (worker === undefined) {
		throw new Error("no worker was spawned");
	}
	return worker;
}

/* ------------------------------------------------------------------ */
/* Engine: Draft 2020-12 semantics                                     */
/* ------------------------------------------------------------------ */

describe("07-02 engine: Draft 2020-12 validation", () => {
	const ACCEPT_REJECT: ReadonlyArray<
		readonly [string, JsonValue, JsonValue, JsonValue]
	> = [
		[
			"$defs with local pointer $ref",
			{
				$defs: { pos: { type: "integer", minimum: 1 } },
				type: "object",
				properties: { n: { $ref: "#/$defs/pos" } },
				required: ["n"],
			},
			{ n: 3 },
			{ n: 0 },
		],
		[
			"allOf",
			{ allOf: [{ type: "object" }, { required: ["a"] }] },
			{ a: 1 },
			{ b: 1 },
		],
		["anyOf", { anyOf: [{ type: "string" }, { type: "number" }] }, 5, true],
		[
			"oneOf",
			{
				oneOf: [
					{ type: "number", multipleOf: 2 },
					{ type: "number", multipleOf: 3 },
				],
			},
			4,
			6,
		],
		[
			"if/then/else",
			{
				if: { properties: { kind: { const: "a" } }, required: ["kind"] },
				[KEYWORD_THEN]: { required: ["x"] },
				else: { required: ["y"] },
			},
			{ kind: "a", x: 1 },
			{ kind: "b", x: 1 },
		],
		[
			"unevaluatedProperties through allOf",
			{
				allOf: [{ properties: { a: { type: "number" } } }],
				unevaluatedProperties: false,
			},
			{ a: 1 },
			{ a: 1, extra: 2 },
		],
		[
			"local $anchor fragment",
			{
				$defs: { name: { $anchor: "nameShape", type: "string", minLength: 2 } },
				properties: { who: { $ref: "#nameShape" } },
			},
			{ who: "ab" },
			{ who: "a" },
		],
		[
			"recursive $ref to the document root consuming instance depth",
			{
				type: "object",
				properties: { next: { $ref: "#" }, id: { type: "integer" } },
			},
			{ id: 1, next: { id: 2, next: { id: 3 } } },
			{ id: 1, next: { id: 2, next: { id: "3" } } },
		],
		[
			"local $dynamicRef with $dynamicAnchor",
			{
				$dynamicAnchor: "node",
				type: "object",
				properties: { child: { $dynamicRef: "#node" } },
				required: ["leaf"],
			},
			{ leaf: true, child: { leaf: true } },
			{ leaf: true, child: {} },
		],
		[
			"structuredContent array",
			{ type: "array", items: { type: "number" } },
			[1, 2.5],
			[1, "2"],
		],
		[
			"structuredContent string",
			{ type: "string", maxLength: 3 },
			"abc",
			"abcd",
		],
		["structuredContent null", { type: "null" }, null, 0],
		["structuredContent number", { type: "number", minimum: 0 }, 0, -1],
	];

	it.each(ACCEPT_REJECT)("validates %s", (_name, schema, good, bad) => {
		const accepted = validateWith(schema, good);
		expect(accepted).toMatchObject({ decision: "ALLOW", reasonCode: "OK" });
		const rejected = validateWith(schema, bad);
		expect(rejected.decision).toBe("DENY");
		expect(rejected.reasonCode).toBe("INSTANCE_REJECTED");
		expectBoundedReason(rejected);
	});

	it("handles boolean schemas", () => {
		expect(validateWith(true, { a: 1 }).decision).toBe("ALLOW");
		expect(validateWith(false, { a: 1 }).decision).toBe("DENY");
	});

	it("accepts the Draft 2020-12 $schema and rejects an invalid schema as QUARANTINE", () => {
		expect(
			compileWith({
				$schema: "https://json-schema.org/draft/2020-12/schema",
				type: "object",
			}).decision,
		).toBe("ALLOW");
		for (const schema of [
			{ type: 5 },
			{ type: "nonsense" },
			{ properties: 5 },
			{ allOf: "x" },
			{ items: [{ type: "string" }] },
			{ minimum: Number.NaN },
		] satisfies JsonValue[]) {
			const verdict = compileWith(schema);
			expect(verdict.decision).toBe("QUARANTINE");
			expect(["SCHEMA_INVALID", "SCHEMA_NOT_JSON"]).toContain(
				verdict.reasonCode,
			);
			expectBoundedReason(verdict);
		}
	});

	it("keeps coercion, defaults and removeAdditional off and never mutates schema or input", () => {
		expect(validateWith({ type: "integer" }, "5").decision).toBe("DENY");
		expect(validateWith({ type: "string" }, 5).decision).toBe("DENY");
		expect(validateWith({ type: "boolean" }, "true").decision).toBe("DENY");
		expect(validateWith({ type: "array" }, { 0: "a" }).decision).toBe("DENY");

		const schema: JsonValue = {
			type: "object",
			properties: { a: { type: "string", default: "filled" } },
			additionalProperties: false,
		};
		const defaulted: JsonValue = {};
		expect(validateWith(schema, defaulted).decision).toBe("ALLOW");
		expect(defaulted).toEqual({});

		const extra: JsonValue = { a: "x", b: 1 };
		expect(validateWith(schema, extra).decision).toBe("DENY");
		expect(extra).toEqual({ a: "x", b: 1 });

		const frozenSchema = deepFreeze({
			$defs: { s: { type: "string", default: "d" } },
			type: "object",
			properties: { a: { $ref: "#/$defs/s" } },
			required: ["a"],
		} satisfies JsonValue);
		const frozenInstance = deepFreeze({ a: "v", list: [1, { z: null }] });
		const before = JSON.stringify([frozenSchema, frozenInstance]);
		expect(validateWith(frozenSchema, frozenInstance).decision).toBe("ALLOW");
		expect(validateWith(frozenSchema, deepFreeze({ list: [] })).decision).toBe(
			"DENY",
		);
		expect(JSON.stringify([frozenSchema, frozenInstance])).toBe(before);
	});

	it("treats an instance string or key named $ref as data", () => {
		expect(validateWith({ type: "string" }, "$ref").decision).toBe("ALLOW");
		expect(
			validateWith({ type: "object" }, { $ref: "https://evil.example/x" })
				.decision,
		).toBe("ALLOW");
		expect(
			validateWith({ type: "array", items: { type: "string" } }, [
				"#/$defs/nope",
				"$dynamicRef",
			]).decision,
		).toBe("ALLOW");
	});

	it("does not treat data-valued keywords or property names as references", () => {
		const hostile = { $ref: "https://evil.example/s.json" };
		for (const schema of [
			{ const: hostile },
			{ enum: [hostile] },
			{ default: hostile },
			{ examples: [hostile] },
			{ "x-annotation": hostile },
			{ properties: { $ref: { type: "string" } } },
			{ properties: { $id: { type: "string" } } },
			{ required: ["$ref", "$id"] },
		] satisfies JsonValue[]) {
			expect(compileWith(schema)).toMatchObject({ decision: "ALLOW" });
		}
		expect(validateWith({ const: hostile }, hostile).decision).toBe("ALLOW");
		expect(
			validateWith({ properties: { $ref: { type: "string" } } }, { $ref: "x" })
				.decision,
		).toBe("ALLOW");
	});

	it("does not pollute prototypes when the instance carries __proto__", () => {
		const instance = JSON.parse('{"__proto__":{"polluted":true},"a":1}');
		expect(validateWith({ type: "object" }, instance).decision).toBe("ALLOW");
		expect(Reflect.get(Object.prototype, "polluted")).toBeUndefined();
	});

	it("only tightens budgets", () => {
		const tight = createSchemaEngine({ limits: { maxSchemaDepth: 4 } });
		expect(
			tight.evaluate({
				op: "compile",
				requestId: "a",
				schema: schemaAtDepth(4),
			}).decision,
		).toBe("ALLOW");
		expect(
			tight.evaluate({
				op: "compile",
				requestId: "a",
				schema: schemaAtDepth(5),
			}).reasonCode,
		).toBe("SCHEMA_TOO_DEEP");
		expect(() =>
			createSchemaEngine({ limits: { maxSchemaDepth: 99 } }),
		).toThrow(RangeError);
		expect(() => createSchemaEngine({ limits: { maxSchemaNodes: 0 } })).toThrow(
			RangeError,
		);
		expect(() =>
			createSchemaEngine({
				limits: { maxSchemaBytes: LIMITS.maxManifestBytes + 1 },
			}),
		).toThrow(RangeError);
	});
});

/* ------------------------------------------------------------------ */
/* Engine: quarantine of unsafe or unsupported schemas                 */
/* ------------------------------------------------------------------ */

describe("07-02 engine: schema quarantine", () => {
	const NESTED_REMOTE: ReadonlyArray<readonly [string, JsonValue]> = [
		["root", { $ref: REMOTE }],
		["relative file", { $ref: "other.json#/definitions/x" }],
		["file URL", { $ref: "file:///etc/passwd" }],
		["urn", { $ref: "urn:example:schema" }],
		["allOf", { allOf: [{ $ref: REMOTE }] }],
		["anyOf", { anyOf: [{ type: "string" }, { $ref: REMOTE }] }],
		["oneOf", { oneOf: [{ $ref: REMOTE }, { type: "null" }] }],
		["not", { not: { $ref: REMOTE } }],
		["if", { if: { $ref: REMOTE } }],
		["then", { [KEYWORD_THEN]: { $ref: REMOTE } }],
		["else", { else: { $ref: REMOTE } }],
		["properties", { properties: { a: { $ref: REMOTE } } }],
		["patternProperties", { patternProperties: { "^a": { $ref: REMOTE } } }],
		["additionalProperties", { additionalProperties: { $ref: REMOTE } }],
		["items", { items: { $ref: REMOTE } }],
		["prefixItems", { prefixItems: [{ type: "string" }, { $ref: REMOTE }] }],
		["contains", { contains: { $ref: REMOTE } }],
		["unevaluatedProperties", { unevaluatedProperties: { $ref: REMOTE } }],
		["unevaluatedItems", { unevaluatedItems: { $ref: REMOTE } }],
		["propertyNames", { propertyNames: { $ref: REMOTE } }],
		["dependentSchemas", { dependentSchemas: { a: { $ref: REMOTE } } }],
		["unreferenced $defs", { $defs: { never: { $ref: REMOTE } } }],
		["definitions", { definitions: { never: { $ref: REMOTE } } }],
		["contentSchema", { contentSchema: { $ref: REMOTE } }],
		[
			"deep composition",
			{
				allOf: [
					{
						properties: {
							a: { items: { anyOf: [{ not: { $ref: REMOTE } }] } },
						},
					},
				],
			},
		],
		["$dynamicRef inside allOf", { allOf: [{ $dynamicRef: REMOTE }] }],
		[
			"$dynamicRef relative",
			{ properties: { a: { $dynamicRef: "meta.json#x" } } },
		],
	];

	it.each(NESTED_REMOTE)(
		"quarantines external reference: %s",
		(_name, schema) => {
			for (const verdict of [
				compileWith(schema),
				validateWith(schema, { a: [] }),
			]) {
				expect(verdict.decision).toBe("QUARANTINE");
				expect(verdict.reasonCode).toBe("EXTERNAL_REF");
				expectBoundedReason(verdict);
			}
		},
	);

	const UNSUPPORTED: ReadonlyArray<readonly [string, JsonValue, string]> = [
		["unresolved anchor", { $ref: "#nowhere" }, "UNRESOLVED_REF"],
		["unresolved pointer", { $ref: "#/$defs/missing" }, "UNRESOLVED_REF"],
		[
			"pointer to a non-schema location",
			{ properties: { a: { type: "string" } }, $ref: "#/properties" },
			"UNRESOLVED_REF",
		],
		[
			"pointer with bad escape",
			{ $defs: { a: true }, $ref: "#/$defs/a~2" },
			"UNRESOLVED_REF",
		],
		[
			"pointer with bad percent escape",
			{ $defs: { a: true }, $ref: "#/$defs/%zz" },
			"UNRESOLVED_REF",
		],
		["unresolved $dynamicRef", { $dynamicRef: "#absent" }, "UNRESOLVED_REF"],
		[
			"duplicate anchor",
			{ $defs: { a: { $anchor: "dup" }, b: { $anchor: "dup" } }, $ref: "#dup" },
			"SCHEMA_INVALID",
		],
		[
			"external $id base at the root",
			{
				$id: "https://example.com/base.json",
				$defs: { a: true },
				$ref: "#/$defs/a",
			},
			"EXTERNAL_ID",
		],
		[
			"external $id base nested",
			{
				properties: {
					a: { $id: "https://example.com/a.json", type: "string" },
				},
			},
			"EXTERNAL_ID",
		],
		[
			"relative $id",
			{ $defs: { a: { $id: "sub/", type: "string" } } },
			"EXTERNAL_ID",
		],
		[
			"draft-07 dialect",
			{ $schema: "http://json-schema.org/draft-07/schema#", type: "object" },
			"UNSUPPORTED_DIALECT",
		],
		[
			"draft 2019-09 dialect",
			{ $schema: "https://json-schema.org/draft/2019-09/schema" },
			"UNSUPPORTED_DIALECT",
		],
		["non-string dialect", { $schema: 7 }, "UNSUPPORTED_DIALECT"],
		[
			"nested dialect switch",
			{ properties: { a: { $schema: "https://example.com/dialect" } } },
			"UNSUPPORTED_DIALECT",
		],
		["$recursiveRef", { $recursiveRef: "#" }, "UNSUPPORTED_DIALECT"],
		[
			"unknown critical vocabulary",
			{ $vocabulary: { "https://example.com/vocab/custom": true } },
			"UNKNOWN_VOCABULARY",
		],
		[
			"unknown critical vocabulary beside known ones",
			{
				$vocabulary: {
					"https://json-schema.org/draft/2020-12/vocab/core": true,
					"https://example.com/vocab/custom": true,
				},
			},
			"UNKNOWN_VOCABULARY",
		],
		[
			"local ref cycle through $defs",
			{
				$defs: { a: { $ref: "#/$defs/b" }, b: { $ref: "#/$defs/a" } },
				$ref: "#/$defs/a",
			},
			"REF_CYCLE",
		],
		["self referencing root", { $ref: "#" }, "REF_CYCLE"],
		[
			"cycle through composition",
			{
				$defs: { a: { allOf: [{ not: { $ref: "#/$defs/a" } }] } },
				$ref: "#/$defs/a",
			},
			"REF_CYCLE",
		],
		[
			"anchor cycle",
			{ $defs: { a: { $anchor: "x", anyOf: [{ $ref: "#x" }] } }, $ref: "#x" },
			"REF_CYCLE",
		],
	];

	it.each(UNSUPPORTED)("quarantines %s", (_name, schema, code) => {
		for (const verdict of [compileWith(schema), validateWith(schema, {})]) {
			expect(verdict.decision).toBe("QUARANTINE");
			expect(verdict.reasonCode).toBe(code);
			expectBoundedReason(verdict);
		}
	});

	it("accepts known vocabularies, a false custom vocabulary and local dynamic anchors", () => {
		expect(
			compileWith({
				$vocabulary: {
					"https://json-schema.org/draft/2020-12/vocab/core": true,
					"https://json-schema.org/draft/2020-12/vocab/validation": true,
					"https://example.com/vocab/optional": false,
				},
				type: "object",
			}).decision,
		).toBe("ALLOW");
	});

	it("bounds reference expansion even without a cycle", () => {
		const defs: { [key: string]: JsonValue } = { d0: { type: "string" } };
		for (let i = 1; i <= 20; i += 1) {
			defs[`d${i}`] = {
				allOf: [{ $ref: `#/$defs/d${i - 1}` }, { $ref: `#/$defs/d${i - 1}` }],
			};
		}
		const bomb: JsonValue = { $defs: defs, $ref: "#/$defs/d20" };
		const verdict = compileWith(bomb);
		expect(verdict.decision).toBe("QUARANTINE");
		expect(verdict.reasonCode).toBe("REF_EXPANSION");

		const modest: { [key: string]: JsonValue } = { d0: { type: "string" } };
		for (let i = 1; i <= 8; i += 1) {
			modest[`d${i}`] = {
				allOf: [{ $ref: `#/$defs/d${i - 1}` }, { $ref: `#/$defs/d${i - 1}` }],
			};
		}
		expect(compileWith({ $defs: modest, $ref: "#/$defs/d8" }).decision).toBe(
			"ALLOW",
		);
	});

	it("enforces the nesting depth budget at exactly 16 levels", () => {
		expect(compileWith(schemaAtDepth(16)).decision).toBe("ALLOW");
		const tooDeep = compileWith(schemaAtDepth(17));
		expect(tooDeep.decision).toBe("QUARANTINE");
		expect(tooDeep.reasonCode).toBe("SCHEMA_TOO_DEEP");
		const absurd = compileWith(schemaAtDepth(400));
		expect(absurd.reasonCode).toBe("SCHEMA_TOO_DEEP");
		expect(SCHEMA_LIMITS.maxSchemaDepth).toBe(16);
	});

	it("enforces the 10,000 node budget at the boundary", () => {
		expect(SCHEMA_LIMITS.maxSchemaNodes).toBe(10_000);
		const withItems = (count: number): JsonValue => ({
			enum: Array.from({ length: count }, (_, index) => index),
		});
		expect(compileWith(withItems(9_998)).decision).toBe("ALLOW");
		const over = compileWith(withItems(9_999));
		expect(over.decision).toBe("QUARANTINE");
		expect(over.reasonCode).toBe("SCHEMA_TOO_MANY_NODES");
	});

	it("enforces the byte cap in UTF-8 bytes", () => {
		expect(SCHEMA_LIMITS.maxSchemaBytes).toBe(LIMITS.maxManifestBytes);
		const overhead = JSON.stringify({ description: "" }).length;
		const exact: JsonValue = {
			description: "x".repeat(LIMITS.maxManifestBytes - overhead),
		};
		expect(new TextEncoder().encode(JSON.stringify(exact)).byteLength).toBe(
			LIMITS.maxManifestBytes,
		);
		expect(compileWith(exact).decision).toBe("ALLOW");
		const over = compileWith({
			description: "x".repeat(LIMITS.maxManifestBytes - overhead + 1),
		});
		expect(over.reasonCode).toBe("SCHEMA_TOO_LARGE");
		const multibyte = compileWith({ description: "\u00e9".repeat(600_000) });
		expect(multibyte.reasonCode).toBe("SCHEMA_TOO_LARGE");
	});

	it("quarantines schemas that are not JSON", () => {
		const cyclic: { [key: string]: JsonValue } = {};
		cyclic.self = cyclic;
		expect(compileWith(cyclic).decision).toBe("QUARANTINE");
		expect(compileWith({ minimum: Number.POSITIVE_INFINITY }).reasonCode).toBe(
			"SCHEMA_NOT_JSON",
		);
	});

	it("rejects oversized or non-JSON instances before running the validator", () => {
		const big = validateWith(
			{ type: "string" },
			"y".repeat(LIMITS.maxManifestBytes + 1),
		);
		expect(big).toMatchObject({
			decision: "DENY",
			reasonCode: "INSTANCE_TOO_LARGE",
		});
		let deep: JsonValue = 1;
		for (let i = 0; i < 100; i += 1) {
			deep = [deep];
		}
		expect(validateWith(true, deep).reasonCode).toBe("INSTANCE_TOO_LARGE");
		expect(validateWith(true, Number.NaN).reasonCode).toBe("INSTANCE_NOT_JSON");
	});

	it("exposes the pure schema inspection used by the browser branch", () => {
		expect(inspectSchema({ type: "string" }).decision).toBe("ALLOW");
		expect(inspectSchema({ $ref: REMOTE }).reasonCode).toBe("EXTERNAL_REF");
	});
});

/* ------------------------------------------------------------------ */
/* Core client over an injected runner contract                        */
/* ------------------------------------------------------------------ */

describe("07-02 core client and runner contract", () => {
	it("sends correlated requests and returns the verified verdict", async () => {
		const runner = allowingRunner();
		const client = createSchemaClient(runner);
		const first = await client.validate({ type: "string" }, "x");
		const second = await client.compile({ type: "number" });
		expect(first).toMatchObject({ decision: "ALLOW", reasonCode: "OK" });
		expect(second.decision).toBe("ALLOW");
		expect(runner.requests.map((request) => request.op)).toEqual([
			"validate",
			"compile",
		]);
		const ids = runner.requests.map((request) => request.requestId);
		expect(new Set(ids).size).toBe(2);
		for (const id of ids) {
			expect(id.length).toBeGreaterThan(0);
			expect(id.length).toBeLessThanOrEqual(64);
		}
	});

	it("denies a response with the wrong, stale or missing request ID", async () => {
		let previous = "";
		const runner = new ScriptedRunner((request) => {
			const answer: SchemaRunnerResult = {
				status: "response",
				response: { requestId: previous || "other", verdict: ALLOW_VERDICT },
			};
			previous = request.requestId;
			return answer;
		});
		const client = createSchemaClient(runner);
		const wrong = await client.validate({ type: "string" }, "x");
		const stale = await client.validate({ type: "string" }, "x");
		expect(wrong).toMatchObject({
			decision: "DENY",
			reasonCode: "MALFORMED_RESPONSE",
		});
		expect(stale).toMatchObject({
			decision: "DENY",
			reasonCode: "MALFORMED_RESPONSE",
		});

		const missing = await createSchemaClient(
			new ScriptedRunner(() => ({
				status: "response",
				response: { verdict: ALLOW_VERDICT },
			})),
		).validate({ type: "string" }, "x");
		expect(missing.reasonCode).toBe("MALFORMED_RESPONSE");
	});

	it("denies malformed or self-contradicting responses", async () => {
		const bodies: unknown[] = [
			null,
			"ALLOW",
			42,
			[],
			{},
			(request: SchemaRequest) => ({ requestId: request.requestId }),
			(request: SchemaRequest) => ({
				requestId: request.requestId,
				verdict: { decision: "MAYBE", reasonCode: "OK", reason: "x" },
			}),
			(request: SchemaRequest) => ({
				requestId: request.requestId,
				verdict: { decision: "ALLOW", reasonCode: "NOPE", reason: "x" },
			}),
			(request: SchemaRequest) => ({
				requestId: request.requestId,
				verdict: {
					decision: "ALLOW",
					reasonCode: "INSTANCE_REJECTED",
					reason: "x",
				},
			}),
			(request: SchemaRequest) => ({
				requestId: request.requestId,
				verdict: { decision: "DENY", reasonCode: "OK", reason: "x" },
			}),
			(request: SchemaRequest) => ({
				requestId: request.requestId,
				verdict: { decision: "ALLOW", reasonCode: "OK", reason: 7 },
			}),
		];
		for (const body of bodies) {
			const runner = new ScriptedRunner((request) => ({
				status: "response",
				response: typeof body === "function" ? body(request) : body,
			}));
			const verdict = await createSchemaClient(runner).validate(
				{ type: "string" },
				"x",
			);
			expect(verdict).toMatchObject({
				decision: "DENY",
				reasonCode: "MALFORMED_RESPONSE",
			});
			expectBoundedReason(verdict);
		}
	});

	it("bounds and sanitizes runner supplied reasons", async () => {
		const runner = new ScriptedRunner((request) => ({
			status: "response",
			response: {
				requestId: request.requestId,
				verdict: {
					decision: "DENY",
					reasonCode: "INSTANCE_REJECTED",
					reason: `\u202e${"\u0000secret ".repeat(500)}`,
				},
			},
		}));
		const verdict = await createSchemaClient(runner).validate(
			{ type: "string" },
			"x",
		);
		expect(verdict.decision).toBe("DENY");
		expectBoundedReason(verdict);
		expect(verdict.reason).not.toContain("\u202e");
	});

	it("turns every runner failure code, throw and rejection into DENY", async () => {
		for (const code of [
			"STARTUP_TIMEOUT",
			"WORK_TIMEOUT",
			"WORKER_EXIT",
			"WORKER_ERROR",
			"MALFORMED_RESPONSE",
			"QUEUE_FULL",
			"DISPOSED",
		] as const) {
			const verdict = await createSchemaClient(
				new ScriptedRunner(() => ({ status: "failure", code })),
			).validate({ type: "string" }, "x");
			expect(verdict).toMatchObject({ decision: "DENY", reasonCode: code });
			expectBoundedReason(verdict);
		}
		const throwing = new ScriptedRunner(() => {
			throw new Error("boom");
		});
		expect(
			(await createSchemaClient(throwing).validate({ type: "string" }, "x"))
				.reasonCode,
		).toBe("WORKER_ERROR");
		const rejecting = new ScriptedRunner(() =>
			Promise.reject(new Error("nope")),
		);
		expect(
			(await createSchemaClient(rejecting).compile({ type: "string" }))
				.decision,
		).toBe("DENY");
		const unknown = new ScriptedRunner(() => JSON.parse(`{"status":"bogus"}`));
		expect(
			(await createSchemaClient(unknown).validate({ type: "string" }, "x"))
				.reasonCode,
		).toBe("MALFORMED_RESPONSE");
	});

	it("enforces schema and instance budgets before any worker is involved", async () => {
		const runner = allowingRunner();
		const client = createSchemaClient(runner);
		const remote = await client.validate({ allOf: [{ $ref: REMOTE }] }, {});
		expect(remote).toMatchObject({
			decision: "QUARANTINE",
			reasonCode: "EXTERNAL_REF",
		});
		const deep = await client.compile(schemaAtDepth(17));
		expect(deep.reasonCode).toBe("SCHEMA_TOO_DEEP");
		const huge = await client.validate(
			{ type: "string" },
			"z".repeat(LIMITS.maxManifestBytes + 1),
		);
		expect(huge.reasonCode).toBe("INSTANCE_TOO_LARGE");
		expect(runner.requests).toHaveLength(0);
	});

	it("validates tool arguments and structuredContent of any JSON type", async () => {
		const client = createSchemaClient(
			new ScriptedRunner((request) => ({
				status: "response",
				response: {
					requestId: request.requestId,
					verdict: ENGINE.evaluate(request),
				},
			})),
		);
		const inputSchema: JsonValue = {
			type: "object",
			properties: { path: { type: "string" } },
			required: ["path"],
			additionalProperties: false,
		};
		expect(
			(await validateToolArguments(client, inputSchema, { path: "/a" }))
				.decision,
		).toBe("ALLOW");
		const badArgs = await validateToolArguments(client, inputSchema, {
			path: 1,
		});
		expect(badArgs.decision).toBe("DENY");
		expect(badArgs.reason.startsWith("arguments:")).toBe(true);
		expectBoundedReason(badArgs);

		const outputSchema: JsonValue = {
			type: "array",
			items: { type: "integer" },
		};
		expect(
			(await validateStructuredContent(client, outputSchema, [1, 2])).decision,
		).toBe("ALLOW");
		const badOut = await validateStructuredContent(client, outputSchema, [
			1,
			"2",
		]);
		expect(badOut.decision).toBe("DENY");
		expect(badOut.reason.startsWith("structuredContent:")).toBe(true);
		const missing = await validateStructuredContent(
			client,
			outputSchema,
			undefined,
		);
		expect(missing.decision).toBe("DENY");
		expect(
			(await validateStructuredContent(client, { type: "string" }, "text"))
				.decision,
		).toBe("ALLOW");
	});

	it("shares one worker message contract between host and browser branches", () => {
		const engine = createSchemaEngine();
		const request: SchemaRequest = {
			op: "validate",
			requestId: "shared-1",
			schema: { type: "integer" },
			instance: 4,
		};
		expect(
			handleSchemaWorkerMessage(engine, { type: "request", request }),
		).toEqual({
			type: "response",
			response: {
				requestId: "shared-1",
				verdict: {
					decision: "ALLOW",
					reasonCode: "OK",
					reason: expect.any(String),
				},
			},
		});
		for (const garbage of [
			null,
			"x",
			{},
			{ type: "request" },
			{
				type: "request",
				request: { op: "eval", requestId: "g", schema: true },
			},
			{
				type: "request",
				request: { op: "validate", requestId: "", schema: true, instance: 1 },
			},
			{
				type: "request",
				request: { op: "validate", requestId: "g2", schema: true },
			},
		]) {
			const outbound = handleSchemaWorkerMessage(engine, garbage);
			expect(outbound.type).toBe("response");
			if (outbound.type === "response") {
				expect(outbound.response.verdict).toMatchObject({
					decision: "DENY",
					reasonCode: "BAD_REQUEST",
				});
			}
		}
		const host = readFileSync(HOST_WORKER, "utf8");
		expect(host).toContain("handleSchemaWorkerMessage");
		expect(host).toContain("createSchemaEngine");
	});
});

/* ------------------------------------------------------------------ */
/* Static boundaries                                                   */
/* ------------------------------------------------------------------ */

function importsOf(source: string): string[] {
	return [
		...source.matchAll(/(?:from|import)\s*\(?\s*\x22([^\x22]+)\x22/g),
	].map((match) => match[1] ?? "");
}

describe("07-02 static boundaries", () => {
	const coreSource = readFileSync(CORE_SCHEMA, "utf8");

	it("keeps schema.ts on the injected runner contract only", () => {
		expect(importsOf(coreSource).sort()).toEqual(
			["./artifacts.js", "./contracts.js", "ajv/dist/2020.js"].sort(),
		);
		for (const forbidden of [
			/node:/,
			/worker_threads/,
			/apps\/crucible/,
			/packages\/host/,
			/schema-worker/,
			/compileAsync/,
			/loadSchema/,
			/\bprocess\./,
			/\bfs\b/,
			/InMemory/,
			/\bTODO\b|\bFIXME\b/,
			/@ts-ignore|@ts-expect-error/,
			/\beval\s*\(/,
			/\bfetch\s*\(/,
		]) {
			expect(coreSource).not.toMatch(forbidden);
		}
		expect(coreSource).toContain("Ajv2020");
		expect(coreSource).toMatch(/coerceTypes:\s*false/);
		expect(coreSource).toMatch(/useDefaults:\s*false/);
		expect(coreSource).toMatch(/removeAdditional:\s*false/);
	});

	it("has no transitive import of Node modules, host code, apps or key material", () => {
		const seen = new Set<string>();
		const external = new Set<string>();
		const visit = (file: string): void => {
			if (seen.has(file)) {
				return;
			}
			seen.add(file);
			for (const specifier of importsOf(readFileSync(file, "utf8"))) {
				if (specifier.startsWith(".")) {
					visit(resolve(dirname(file), specifier.replace(/\.js$/, ".ts")));
				} else {
					external.add(specifier);
				}
			}
		};
		visit(CORE_SCHEMA);
		for (const file of seen) {
			expect(dirname(file)).toBe(resolve(HERE, "../../packages/core/src"));
			expect(basename(file)).not.toMatch(/crypto|keys|keychain|store/);
		}
		for (const specifier of external) {
			expect(["ajv/dist/2020.js", "json-canonicalize"]).toContain(specifier);
		}
	});

	it("keeps the host worker free of filesystem, process spawning and dynamic code", () => {
		const host = readFileSync(HOST_WORKER, "utf8");
		const specifiers = importsOf(host);
		expect(specifiers).toContain("node:worker_threads");
		for (const specifier of specifiers) {
			expect(specifier).toMatch(
				/^(node:worker_threads|\.\.\/\.\.\/core\/src\/(schema|contracts)\.js)$/,
			);
		}
		for (const forbidden of [
			/node:fs/,
			/node:child_process/,
			/node:net/,
			/node:http/,
			/\beval\s*\(/,
			/new Function/,
			/InMemory/,
			/\bTODO\b|\bFIXME\b/,
			/@ts-ignore|@ts-expect-error/,
			/apps\/crucible/,
		]) {
			expect(host).not.toMatch(forbidden);
		}
		expect(host).toContain("terminate");
	});
});

/* ------------------------------------------------------------------ */
/* Host supervisor with scripted worker and manual timers              */
/* ------------------------------------------------------------------ */

describe("07-02 host supervisor (injected worker factory and timers)", () => {
	it("arms the 5 s startup deadline, then the 100 ms work deadline only after ready", async () => {
		const { timers, workers, supervisor, events } = supervisorHarness();
		const pending = supervisor.run(VALIDATE_REQUEST);
		const worker = firstWorker(workers);
		expect(timers.pending()).toEqual([5000]);
		expect(worker.posted).toHaveLength(0);

		worker.ready();
		expect(timers.pending()).toEqual([100]);
		expect(worker.posted).toEqual([
			{ type: "request", request: VALIDATE_REQUEST },
		]);

		worker.respond("req-1");
		const result = await pending;
		expect(result).toEqual({
			status: "response",
			response: { requestId: "req-1", verdict: ALLOW_VERDICT },
		});
		expect(timers.pending()).toEqual([]);
		expect(worker.terminateCalls).toBe(0);
		expect(events.map((event) => event.kind)).toEqual(["spawned", "ready"]);
	});

	it("really terminates the worker when the work deadline passes", async () => {
		const { timers, workers, supervisor, events } = supervisorHarness();
		const pending = supervisor.run(VALIDATE_REQUEST);
		const worker = firstWorker(workers);
		worker.ready();
		expect(timers.fire(100)).toBe(true);
		expect(worker.terminateCalls).toBe(1);
		expect(await pending).toEqual({ status: "failure", code: "WORK_TIMEOUT" });
		await Promise.resolve();
		expect(events.some((event) => event.kind === "terminated")).toBe(true);
	});

	it("terminates a worker that never becomes ready within the startup deadline", async () => {
		const { timers, workers, supervisor } = supervisorHarness();
		const pending = supervisor.run(VALIDATE_REQUEST);
		const worker = firstWorker(workers);
		expect(timers.fire(5000)).toBe(true);
		expect(worker.terminateCalls).toBe(1);
		expect(worker.posted).toHaveLength(0);
		expect(await pending).toEqual({
			status: "failure",
			code: "STARTUP_TIMEOUT",
		});
		worker.ready();
		expect(worker.posted).toHaveLength(0);
	});

	it("keeps both deadlines inside their allowed ranges", async () => {
		const configured = supervisorHarness({ workDeadlineMs: 10 });
		const pending = configured.supervisor.run(VALIDATE_REQUEST);
		firstWorker(configured.workers).ready();
		expect(configured.timers.pending()).toEqual([10]);
		configured.timers.fire(10);
		expect((await pending).status).toBe("failure");

		for (const workDeadlineMs of [9, 101, 0, -1, 50.5, Number.NaN]) {
			expect(() => supervisorHarness({ workDeadlineMs })).toThrow(RangeError);
		}
		for (const startupDeadlineMs of [0, 5001, -5, 1.5]) {
			expect(() => supervisorHarness({ startupDeadlineMs })).toThrow(
				RangeError,
			);
		}
		expect(() =>
			supervisorHarness({ workDeadlineMs: 100, startupDeadlineMs: 5000 }),
		).not.toThrow();
	});

	it("returns DENY on timeout even when the runtime ignores terminate", async () => {
		const { timers, workers, supervisor } = supervisorHarness();
		const first = supervisor.run(VALIDATE_REQUEST);
		const stubborn = firstWorker(workers);
		stubborn.terminateIgnored = true;
		stubborn.ready();
		timers.fire(100);
		expect(await first).toEqual({ status: "failure", code: "WORK_TIMEOUT" });
		expect(stubborn.terminateCalls).toBe(1);
		stubborn.respond("req-1");

		const second = supervisor.run({ ...VALIDATE_REQUEST, requestId: "req-2" });
		expect(workers).toHaveLength(2);
		const replacement = workers[1];
		replacement?.ready();
		replacement?.respond("req-2");
		expect((await second).status).toBe("response");
		expect(stubborn.posted).toHaveLength(1);
	});

	it("resolves a valid result that arrives before the deadline and ignores one that arrives after", async () => {
		const early = supervisorHarness();
		const first = early.supervisor.run(VALIDATE_REQUEST);
		const worker = firstWorker(early.workers);
		worker.ready();
		worker.respond("req-1");
		expect(early.timers.fire(100)).toBe(false);
		expect((await first).status).toBe("response");
		expect(worker.terminateCalls).toBe(0);

		const late = supervisorHarness();
		const second = late.supervisor.run(VALIDATE_REQUEST);
		const slow = firstWorker(late.workers);
		slow.ready();
		late.timers.fire(100);
		slow.respond("req-1");
		expect(await second).toEqual({ status: "failure", code: "WORK_TIMEOUT" });
		expect(slow.terminateCalls).toBe(1);
	});

	it("kills the worker on a mismatched, stale or malformed response", async () => {
		const attempts: unknown[] = [
			{
				type: "response",
				response: { requestId: "req-0", verdict: ALLOW_VERDICT },
			},
			{ type: "response", response: { requestId: "", verdict: ALLOW_VERDICT } },
			{ type: "response", response: { verdict: ALLOW_VERDICT } },
			{ type: "response", response: null },
			{ type: "response" },
			{ type: "nope" },
			{ type: "ready" },
			"garbage",
			null,
			7,
		];
		for (const attempt of attempts) {
			const { workers, supervisor } = supervisorHarness();
			const pending = supervisor.run(VALIDATE_REQUEST);
			const worker = firstWorker(workers);
			worker.ready();
			worker.emit(attempt);
			expect(await pending).toEqual({
				status: "failure",
				code: "MALFORMED_RESPONSE",
			});
			expect(worker.terminateCalls).toBe(1);
		}
	});

	it("rejects a response sent before ready", async () => {
		const { workers, supervisor } = supervisorHarness();
		const pending = supervisor.run(VALIDATE_REQUEST);
		const worker = firstWorker(workers);
		worker.respond("req-1");
		expect(await pending).toEqual({
			status: "failure",
			code: "MALFORMED_RESPONSE",
		});
		expect(worker.terminateCalls).toBe(1);
	});

	it("fails closed on premature exit, worker error, post failure and spawn failure", async () => {
		const exitBefore = supervisorHarness();
		const a = exitBefore.supervisor.run(VALIDATE_REQUEST);
		firstWorker(exitBefore.workers).exit(1);
		expect(await a).toEqual({ status: "failure", code: "WORKER_EXIT" });
		expect(exitBefore.timers.pending()).toEqual([]);

		const exitDuring = supervisorHarness();
		const b = exitDuring.supervisor.run(VALIDATE_REQUEST);
		const workerB = firstWorker(exitDuring.workers);
		workerB.ready();
		workerB.exit(0);
		expect(await b).toEqual({ status: "failure", code: "WORKER_EXIT" });
		expect(exitDuring.timers.pending()).toEqual([]);

		const crashed = supervisorHarness();
		const c = crashed.supervisor.run(VALIDATE_REQUEST);
		const workerC = firstWorker(crashed.workers);
		workerC.ready();
		workerC.crash(new Error("out of memory"));
		expect(await c).toEqual({ status: "failure", code: "WORKER_ERROR" });
		expect(workerC.terminateCalls).toBe(1);

		const unpostable = supervisorHarness();
		const d = unpostable.supervisor.run(VALIDATE_REQUEST);
		const workerD = firstWorker(unpostable.workers);
		workerD.postFailure = new Error("DataCloneError");
		workerD.ready();
		expect(await d).toEqual({ status: "failure", code: "WORKER_ERROR" });
		expect(unpostable.timers.pending()).toEqual([]);

		const unspawnable = supervisorHarness({
			createWorker: () => {
				throw new Error("no threads");
			},
		});
		expect(await unspawnable.supervisor.run(VALIDATE_REQUEST)).toEqual({
			status: "failure",
			code: "WORKER_ERROR",
		});
	});

	it("reuses a healthy worker and respawns after a kill or an idle exit", async () => {
		const { timers, workers, supervisor } = supervisorHarness();
		const first = supervisor.run(VALIDATE_REQUEST);
		const worker = firstWorker(workers);
		worker.ready();
		worker.respond("req-1");
		await first;

		const second = supervisor.run({ ...VALIDATE_REQUEST, requestId: "req-2" });
		expect(workers).toHaveLength(1);
		expect(timers.pending()).toEqual([100]);
		expect(worker.posted).toHaveLength(2);
		timers.fire(100);
		expect((await second).status).toBe("failure");

		const third = supervisor.run({ ...VALIDATE_REQUEST, requestId: "req-3" });
		expect(workers).toHaveLength(2);
		const next = workers[1];
		next?.ready();
		next?.respond("req-3");
		await third;
		next?.exit(0);

		const fourth = supervisor.run({ ...VALIDATE_REQUEST, requestId: "req-4" });
		expect(workers).toHaveLength(3);
		const last = workers[2];
		last?.ready();
		last?.emit({ type: "ready" });
		expect(await fourth).toEqual({
			status: "failure",
			code: "MALFORMED_RESPONSE",
		});
	});

	it("serializes requests and bounds the queue", async () => {
		const { workers, supervisor } = supervisorHarness({ maxPending: 1 });
		const one = supervisor.run({ ...VALIDATE_REQUEST, requestId: "q-1" });
		const two = supervisor.run({ ...VALIDATE_REQUEST, requestId: "q-2" });
		const three = await supervisor.run({
			...VALIDATE_REQUEST,
			requestId: "q-3",
		});
		expect(three).toEqual({ status: "failure", code: "QUEUE_FULL" });

		const worker = firstWorker(workers);
		worker.ready();
		expect(worker.posted).toHaveLength(1);
		worker.respond("q-1");
		expect((await one).status).toBe("response");
		expect(worker.posted).toHaveLength(2);
		worker.respond("q-2");
		expect((await two).status).toBe("response");
	});

	it("disposes by terminating the worker and failing queued and future work", async () => {
		const { workers, supervisor } = supervisorHarness();
		const running = supervisor.run({ ...VALIDATE_REQUEST, requestId: "d-1" });
		const queued = supervisor.run({ ...VALIDATE_REQUEST, requestId: "d-2" });
		const worker = firstWorker(workers);
		worker.ready();
		supervisor.dispose();
		expect(worker.terminateCalls).toBe(1);
		expect(await running).toEqual({ status: "failure", code: "DISPOSED" });
		expect(await queued).toEqual({ status: "failure", code: "DISPOSED" });
		expect(await supervisor.run(VALIDATE_REQUEST)).toEqual({
			status: "failure",
			code: "DISPOSED",
		});
	});

	it("turns a hung worker into a bounded DENY through the core client", async () => {
		const { timers, workers, supervisor } = supervisorHarness();
		const client = createSchemaClient(supervisor);
		const pending = client.validate(
			{ type: "string", pattern: "^(a+)+$" },
			"aaaa",
		);
		const worker = firstWorker(workers);
		worker.ready();
		timers.fire(100);
		const verdict = await pending;
		expect(verdict).toMatchObject({
			decision: "DENY",
			reasonCode: "WORK_TIMEOUT",
		});
		expectBoundedReason(verdict);
		expect(worker.terminateCalls).toBe(1);
	});

	it("runs the shared engine end to end behind the handle contract", async () => {
		const loopbacks: LoopbackWorker[] = [];
		const timers = new ManualTimers();
		const supervisor = createSchemaWorkerSupervisor({
			createWorker: () => {
				const worker = new LoopbackWorker();
				loopbacks.push(worker);
				return worker;
			},
			timers,
		});
		const client = createSchemaClient(supervisor);
		const schema: JsonValue = {
			type: "object",
			properties: { n: { type: "integer" } },
			required: ["n"],
		};
		expect((await client.validate(schema, { n: 1 })).decision).toBe("ALLOW");
		expect((await client.validate(schema, { n: "1" })).decision).toBe("DENY");
		expect((await client.compile(schema)).decision).toBe("ALLOW");
		expect(loopbacks).toHaveLength(1);
		expect(timers.pending()).toEqual([]);
	});
});

/* ------------------------------------------------------------------ */
/* Real worker_threads (no gateway, no mocks)                          */
/* ------------------------------------------------------------------ */

function dataModule(source: string): URL {
	return new URL(`data:text/javascript,${encodeURIComponent(source)}`);
}

const BUSY_WORKER = dataModule(`
import { parentPort } from "node:worker_threads";
parentPort.postMessage({ type: "ready" });
parentPort.on("message", () => {
	for (;;) {}
});
`);

const ENV_WORKER = dataModule(`
import { parentPort } from "node:worker_threads";
parentPort.postMessage({ type: "ready" });
parentPort.on("message", (message) => {
	parentPort.postMessage({
		type: "response",
		response: {
			requestId: message.request.requestId,
			verdict: {
				decision: "ALLOW",
				reasonCode: "OK",
				reason: "env keys " + Object.keys(process.env).length,
			},
		},
	});
});
`);

const RESOLVE_HOOK = `
export async function resolve(specifier, context, next) {
	if (specifier.startsWith(".") && specifier.endsWith(".js")) {
		try {
			return await next(specifier.slice(0, -3) + ".ts", context);
		} catch (error) {
			if (error.code !== "ERR_MODULE_NOT_FOUND") {
				throw error;
			}
		}
	}
	return next(specifier, context);
}
`;
const REGISTER_HOOK = `import { register } from "node:module"; register(${JSON.stringify(
	`data:text/javascript,${encodeURIComponent(RESOLVE_HOOK)}`,
)}, import.meta.url);`;
const TS_EXEC_ARGV = [
	"--import",
	`data:text/javascript,${encodeURIComponent(REGISTER_HOOK)}`,
];

describe("07-02 real worker_threads", () => {
	it("terminates a non-cooperative thread for both compile and validate", async () => {
		const events: SchemaWorkerEvent[] = [];
		const supervisor = createSchemaWorkerSupervisor({
			createWorker: () => createNodeSchemaWorker({ entry: BUSY_WORKER }),
			observe: (event) => events.push(event),
		});
		const client = createSchemaClient(supervisor);
		const started = Date.now();
		const compiled = await client.compile({ type: "string" });
		const validated = await client.validate({ type: "string" }, "x");
		const elapsed = Date.now() - started;
		expect(compiled).toMatchObject({
			decision: "DENY",
			reasonCode: "WORK_TIMEOUT",
		});
		expect(validated).toMatchObject({
			decision: "DENY",
			reasonCode: "WORK_TIMEOUT",
		});
		expect(elapsed).toBeLessThan(5000);
		await waitFor(
			() => events.filter((event) => event.kind === "terminated").length === 2,
			10_000,
		);
		expect(
			events.filter((event) => event.kind === "terminate_failed"),
		).toHaveLength(0);
		supervisor.dispose();
	}, 30_000);

	it("gives the worker an empty environment", async () => {
		const supervisor = createSchemaWorkerSupervisor({
			createWorker: () => createNodeSchemaWorker({ entry: ENV_WORKER }),
		});
		const result = await supervisor.run(VALIDATE_REQUEST);
		expect(result.status).toBe("response");
		const verdict = await createSchemaClient(supervisor).validate(
			{ type: "string" },
			"x",
		);
		expect(verdict.reason).toBe("env keys 0");
		supervisor.dispose();
	}, 30_000);

	it("runs the real Ajv engine in a thread and kills catastrophic regex work", async () => {
		const events: SchemaWorkerEvent[] = [];
		const supervisor = createSchemaWorkerSupervisor({
			createWorker: () => createNodeSchemaWorker({ execArgv: TS_EXEC_ARGV }),
			observe: (event) => events.push(event),
		});
		const client = createSchemaClient(supervisor);
		const schema: JsonValue = {
			type: "object",
			properties: { name: { type: "string", minLength: 1 } },
			required: ["name"],
		};
		expect(await client.validate(schema, { name: "ok" })).toMatchObject({
			decision: "ALLOW",
		});
		expect(await client.validate(schema, { name: "" })).toMatchObject({
			decision: "DENY",
			reasonCode: "INSTANCE_REJECTED",
		});

		const hostile: JsonValue = { type: "string", pattern: "^(a+)+$" };
		const started = Date.now();
		const verdict = await client.validate(hostile, `${"a".repeat(48)}!`);
		expect(Date.now() - started).toBeLessThan(2000);
		expect(verdict).toMatchObject({
			decision: "DENY",
			reasonCode: "WORK_TIMEOUT",
		});
		await waitFor(
			() => events.some((event) => event.kind === "terminated"),
			10_000,
		);

		expect(await client.validate(schema, { name: "again" })).toMatchObject({
			decision: "ALLOW",
		});
		expect(events.filter((event) => event.kind === "spawned")).toHaveLength(2);
		supervisor.dispose();
	}, 60_000);
});
