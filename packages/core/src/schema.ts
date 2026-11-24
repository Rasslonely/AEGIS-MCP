/**
 * Killable JSON Schema validation (SYSTEM_ARCHITECTURE Â§3.5, execution unit
 * 07-02).
 *
 * This module is the one engine shared by every runtime. It is browser-safe:
 * it imports only Ajv's 2020-12 build and two sibling core modules, performs
 * no I/O, owns no timers and never touches a worker API. Compilation and
 * validation can block (a pathological `pattern` runs for minutes), so
 * production code never calls the engine on a request path directly. It runs
 * behind an injected `SchemaWorkerRunner`, and the runner's supervisor owns
 * the deadline and terminates the worker thread. The Node supervisor lives in
 * the host package. The browser supervisor is wired by the crucible unit and
 * runs the same `handleSchemaWorkerMessage` entry point.
 *
 * Engine rules:
 * - Draft 2020-12 only. A `$schema` other than the 2020-12 URI, a 2019-09
 *   recursive keyword, or a required `$vocabulary` entry the engine does not
 *   implement quarantines the schema with an explicit reason.
 * - Schema-valued locations and instance data are walked separately. The
 *   walker follows only keywords that hold subschemas. `const`, `enum`,
 *   `default`, `examples`, property names and unknown keywords are data, and
 *   so is every instance value. A string `$ref` in an instance is never a
 *   reference.
 * - Only document-local references are allowed: `#`, `#/pointer` and
 *   `#anchor`, for both `$ref` and `$dynamicRef`, at any depth, including
 *   inside unreferenced definitions. Anything else is `EXTERNAL_REF`, and
 *   nothing is ever retrieved. `$id` is rejected because it would establish a
 *   resolution base. An unresolved pointer or anchor is quarantined.
 * - A reference cycle that never moves to a child instance location cannot
 *   terminate and is rejected. Reference expansion is counted by a bounded
 *   walk, so a diamond-shaped definition set cannot multiply work.
 * - Budgets are enforced before compilation: UTF-8 bytes, JSON nodes, JSON
 *   depth and schema nesting depth. Budgets can only be tightened.
 * - Coercion, defaults, additional-property removal and format assertion are
 *   off, so neither the schema nor the instance is ever modified.
 *
 * Verdicts: `ALLOW` valid, `DENY` instance rejected or worker failure,
 * `QUARANTINE` schema unsafe, unsupported or invalid. Every reason is ASCII
 * and bounded.
 */

import { Ajv2020, type ValidateFunction } from "ajv/dist/2020.js";
import { LIMITS } from "./artifacts.js";
import type { Decision, JsonValue } from "./contracts.js";

/* ------------------------------------------------------------------ */
/* Constants and shared contract types                                 */
/* ------------------------------------------------------------------ */

export const SCHEMA_DIALECT = "https://json-schema.org/draft/2020-12/schema";

/** A worker must report ready within this window or it is terminated. */
export const SCHEMA_STARTUP_DEADLINE_MS = 5000;
/** Compile or validate deadline, counted from the moment work is posted. */
export const SCHEMA_WORK_DEADLINE_MS = 100;
export const SCHEMA_MIN_WORK_DEADLINE_MS = 10;

export const SCHEMA_LIMITS = {
	maxSchemaDepth: 16,
	maxSchemaNodes: 10_000,
	maxSchemaBytes: LIMITS.maxManifestBytes,
	maxRefExpansion: 100_000,
	maxInstanceBytes: LIMITS.maxManifestBytes,
	maxInstanceNodes: 524_288,
	maxJsonDepth: LIMITS.maxJsonDepth,
	maxReasonChars: 200,
	maxCachedSchemas: 32,
	maxRequestIdChars: 64,
} as const;

export interface SchemaBudgets {
	maxSchemaDepth: number;
	maxSchemaNodes: number;
	maxSchemaBytes: number;
	maxRefExpansion: number;
	maxInstanceBytes: number;
	maxInstanceNodes: number;
}

export const SCHEMA_RUNNER_FAILURES = [
	"STARTUP_TIMEOUT",
	"WORK_TIMEOUT",
	"WORKER_EXIT",
	"WORKER_ERROR",
	"MALFORMED_RESPONSE",
	"QUEUE_FULL",
	"DISPOSED",
] as const;
export type SchemaRunnerFailureCode = (typeof SCHEMA_RUNNER_FAILURES)[number];

export const SCHEMA_REASON_CODES = [
	"OK",
	"SCHEMA_NOT_JSON",
	"SCHEMA_TOO_LARGE",
	"SCHEMA_TOO_MANY_NODES",
	"SCHEMA_TOO_DEEP",
	"SCHEMA_INVALID",
	"UNSUPPORTED_DIALECT",
	"UNKNOWN_VOCABULARY",
	"EXTERNAL_ID",
	"EXTERNAL_REF",
	"UNRESOLVED_REF",
	"REF_CYCLE",
	"REF_EXPANSION",
	"INSTANCE_NOT_JSON",
	"INSTANCE_TOO_LARGE",
	"INSTANCE_REJECTED",
	"BAD_REQUEST",
	"ENGINE_ERROR",
	...SCHEMA_RUNNER_FAILURES,
] as const;
export type SchemaReasonCode = (typeof SCHEMA_REASON_CODES)[number];

export type SchemaDecision = Extract<Decision, "ALLOW" | "DENY" | "QUARANTINE">;

export interface SchemaVerdict {
	readonly decision: SchemaDecision;
	readonly reasonCode: SchemaReasonCode;
	/** ASCII only, at most `SCHEMA_LIMITS.maxReasonChars` characters. */
	readonly reason: string;
}

export type SchemaRequest =
	| {
			readonly op: "compile";
			readonly requestId: string;
			readonly schema: JsonValue;
	  }
	| {
			readonly op: "validate";
			readonly requestId: string;
			readonly schema: JsonValue;
			readonly instance: JsonValue;
	  };

export interface SchemaWorkerResponse {
	readonly requestId: string;
	readonly verdict: SchemaVerdict;
}

/** Messages a supervisor sends to a schema worker. */
export interface SchemaWorkerInbound {
	readonly type: "request";
	readonly request: SchemaRequest;
}

/** Messages a schema worker sends to its supervisor. */
export type SchemaWorkerOutbound =
	| { readonly type: "ready" }
	| { readonly type: "response"; readonly response: SchemaWorkerResponse };

export type SchemaRunnerResult =
	| { readonly status: "response"; readonly response: unknown }
	| { readonly status: "failure"; readonly code: SchemaRunnerFailureCode };

/**
 * The injected execution contract. An implementation owns the worker, the
 * deadlines and termination. It resolves with the raw, untrusted response
 * (the client verifies it) or with a failure code. It must not resolve a
 * response after it has resolved a failure for the same request.
 */
export interface SchemaWorkerRunner {
	run(request: SchemaRequest): Promise<SchemaRunnerResult>;
}

/* ------------------------------------------------------------------ */
/* Bounded verdict text                                                */
/* ------------------------------------------------------------------ */

const REASON_TEXT: Readonly<Record<SchemaReasonCode, string>> = {
	OK: "accepted",
	SCHEMA_NOT_JSON: "schema is not a JSON value",
	SCHEMA_TOO_LARGE: "schema exceeds the byte budget",
	SCHEMA_TOO_MANY_NODES: "schema exceeds the node budget",
	SCHEMA_TOO_DEEP: "schema exceeds the depth budget",
	SCHEMA_INVALID: "schema is invalid for Draft 2020-12",
	UNSUPPORTED_DIALECT: "unsupported schema dialect or keyword",
	UNKNOWN_VOCABULARY: "unknown critical vocabulary",
	EXTERNAL_ID: "schema id would set a resolution base",
	EXTERNAL_REF: "external reference is not allowed",
	UNRESOLVED_REF: "local reference does not resolve",
	REF_CYCLE: "reference cycle never reaches instance data",
	REF_EXPANSION: "reference expansion exceeds the budget",
	INSTANCE_NOT_JSON: "instance is not a JSON value",
	INSTANCE_TOO_LARGE: "instance exceeds the size budget",
	INSTANCE_REJECTED: "instance does not satisfy the schema",
	BAD_REQUEST: "malformed schema request",
	ENGINE_ERROR: "schema engine failed",
	STARTUP_TIMEOUT: "schema worker did not become ready in time",
	WORK_TIMEOUT: "schema work exceeded its deadline and was terminated",
	WORKER_EXIT: "schema worker exited before answering",
	WORKER_ERROR: "schema worker failed",
	MALFORMED_RESPONSE: "schema worker response was malformed",
	QUEUE_FULL: "schema work queue is full",
	DISPOSED: "schema worker is shut down",
};

/** Escapes everything outside printable ASCII and caps the length. */
export function boundReason(
	text: string,
	maxChars: number = SCHEMA_LIMITS.maxReasonChars,
): string {
	let out = "";
	let truncated = text.length > maxChars * 2;
	for (const char of text.slice(0, maxChars * 2)) {
		const code = char.codePointAt(0) ?? 0;
		const piece =
			code >= 0x20 && code <= 0x7e
				? char
				: `\\u{${code.toString(16).toUpperCase()}}`;
		if (out.length + piece.length > maxChars) {
			truncated = true;
			break;
		}
		out += piece;
	}
	return truncated ? `${out.slice(0, Math.max(0, maxChars - 3))}...` : out;
}

function verdictOf(
	decision: SchemaDecision,
	reasonCode: SchemaReasonCode,
	detail?: string,
): SchemaVerdict {
	const base = REASON_TEXT[reasonCode];
	return {
		decision,
		reasonCode,
		reason: boundReason(detail === undefined ? base : `${base}: ${detail}`),
	};
}

/* ------------------------------------------------------------------ */
/* Budgets                                                             */
/* ------------------------------------------------------------------ */

function resolveBudgets(requested: Partial<SchemaBudgets> = {}): SchemaBudgets {
	const pick = (name: keyof SchemaBudgets): number => {
		const cap = SCHEMA_LIMITS[name];
		const value = requested[name] ?? cap;
		if (!Number.isSafeInteger(value) || value < 1 || value > cap) {
			throw new RangeError(`${name} must be an integer in 1..${cap}`);
		}
		return value;
	};
	return {
		maxSchemaDepth: pick("maxSchemaDepth"),
		maxSchemaNodes: pick("maxSchemaNodes"),
		maxSchemaBytes: pick("maxSchemaBytes"),
		maxRefExpansion: pick("maxRefExpansion"),
		maxInstanceBytes: pick("maxInstanceBytes"),
		maxInstanceNodes: pick("maxInstanceNodes"),
	};
}

/* ------------------------------------------------------------------ */
/* JSON measurement                                                    */
/* ------------------------------------------------------------------ */

type JsonObject = { [key: string]: JsonValue };

type Measure =
	| { readonly ok: true }
	| {
			readonly ok: false;
			readonly failure:
				| "NOT_JSON"
				| "TOO_DEEP"
				| "TOO_MANY_NODES"
				| "TOO_LARGE";
	  };

function isJsonObject(value: unknown): value is JsonObject {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		return false;
	}
	const proto = Object.getPrototypeOf(value);
	return proto === Object.prototype || proto === null;
}

/**
 * Iterative walk that proves `root` is plain JSON and inside the budgets
 * without recursion, so hostile nesting or cycles cannot exhaust the stack.
 * String and key lengths are summed so an oversized value is refused before
 * it is serialized.
 */
function measureJson(
	root: unknown,
	maxDepth: number,
	maxNodes: number,
	maxChars: number,
): Measure {
	const values: unknown[] = [root];
	const depths: number[] = [1];
	let nodes = 1;
	let chars = 0;
	while (values.length > 0) {
		const value = values.pop();
		const depth = depths.pop() ?? 1;
		if (value === null || typeof value === "boolean") {
			continue;
		}
		if (typeof value === "number") {
			if (!Number.isFinite(value)) {
				return { ok: false, failure: "NOT_JSON" };
			}
			continue;
		}
		if (typeof value === "string") {
			chars += value.length;
			if (chars > maxChars) {
				return { ok: false, failure: "TOO_LARGE" };
			}
			continue;
		}
		if (Array.isArray(value)) {
			if (depth > maxDepth) {
				return { ok: false, failure: "TOO_DEEP" };
			}
			nodes += value.length;
			if (nodes > maxNodes) {
				return { ok: false, failure: "TOO_MANY_NODES" };
			}
			for (let index = 0; index < value.length; index += 1) {
				values.push(value[index]);
				depths.push(depth + 1);
			}
			continue;
		}
		if (isJsonObject(value)) {
			if (depth > maxDepth) {
				return { ok: false, failure: "TOO_DEEP" };
			}
			const keys = Object.keys(value);
			nodes += keys.length;
			if (nodes > maxNodes) {
				return { ok: false, failure: "TOO_MANY_NODES" };
			}
			for (const key of keys) {
				chars += key.length;
				values.push(value[key]);
				depths.push(depth + 1);
			}
			if (chars > maxChars) {
				return { ok: false, failure: "TOO_LARGE" };
			}
			continue;
		}
		return { ok: false, failure: "NOT_JSON" };
	}
	return { ok: true };
}

/** True when `value` is plain JSON of a size any engine path could accept. */
function isJsonValue(value: unknown): value is JsonValue {
	return measureJson(
		value,
		SCHEMA_LIMITS.maxJsonDepth,
		SCHEMA_LIMITS.maxInstanceNodes,
		SCHEMA_LIMITS.maxInstanceBytes,
	).ok;
}

function utf8Bytes(text: string): number {
	return new TextEncoder().encode(text).byteLength;
}

/* ------------------------------------------------------------------ */
/* Schema structure inspection                                         */
/* ------------------------------------------------------------------ */

type EdgeKind = "inPlace" | "applied" | "definition";
type SlotShape = "single" | "array" | "map";

interface Slot {
	readonly shape: SlotShape;
	readonly edge: EdgeKind;
}

/**
 * Keywords whose value holds subschemas. `inPlace` keywords apply the
 * subschema to the same instance location, `applied` keywords move to a child
 * location, `definition` keywords only store schemas for references.
 */
const SLOTS: ReadonlyMap<string, Slot> = new Map<string, Slot>([
	["not", { shape: "single", edge: "inPlace" }],
	["if", { shape: "single", edge: "inPlace" }],
	["then", { shape: "single", edge: "inPlace" }],
	["else", { shape: "single", edge: "inPlace" }],
	["allOf", { shape: "array", edge: "inPlace" }],
	["anyOf", { shape: "array", edge: "inPlace" }],
	["oneOf", { shape: "array", edge: "inPlace" }],
	["dependentSchemas", { shape: "map", edge: "inPlace" }],
	["additionalProperties", { shape: "single", edge: "applied" }],
	["items", { shape: "single", edge: "applied" }],
	["contains", { shape: "single", edge: "applied" }],
	["unevaluatedItems", { shape: "single", edge: "applied" }],
	["unevaluatedProperties", { shape: "single", edge: "applied" }],
	["propertyNames", { shape: "single", edge: "applied" }],
	["contentSchema", { shape: "single", edge: "applied" }],
	["prefixItems", { shape: "array", edge: "applied" }],
	["properties", { shape: "map", edge: "applied" }],
	["patternProperties", { shape: "map", edge: "applied" }],
	["$defs", { shape: "map", edge: "definition" }],
	["definitions", { shape: "map", edge: "definition" }],
]);

const KNOWN_VOCABULARIES: ReadonlySet<string> = new Set([
	"https://json-schema.org/draft/2020-12/vocab/core",
	"https://json-schema.org/draft/2020-12/vocab/applicator",
	"https://json-schema.org/draft/2020-12/vocab/unevaluated",
	"https://json-schema.org/draft/2020-12/vocab/validation",
	"https://json-schema.org/draft/2020-12/vocab/meta-data",
	"https://json-schema.org/draft/2020-12/vocab/format-annotation",
	"https://json-schema.org/draft/2020-12/vocab/content",
]);

const ANCHOR_NAME = /^[A-Za-z_][-A-Za-z0-9._]*$/;

interface Rejection {
	readonly code: SchemaReasonCode;
	readonly detail?: string;
}

interface SchemaNode {
	readonly parent: number;
	readonly keyword: string;
	readonly key: string | null;
	readonly children: Map<string, number>;
	readonly inPlace: number[];
	readonly applied: number[];
}

interface PendingRef {
	readonly from: number;
	readonly target: string;
}

interface WalkItem {
	readonly value: unknown;
	readonly parent: number;
	readonly keyword: string;
	readonly key: string | null;
	readonly edge: EdgeKind | "root";
	readonly depth: number;
}

function slotKey(keyword: string, key: string | null): string {
	return key === null ? keyword : `${keyword}/${key}`;
}

function escapePointerSegment(segment: string): string {
	return segment.replaceAll("~", "~0").replaceAll("/", "~1");
}

/** RFC 6901 style location of a schema node, built on demand for reasons. */
function locationOf(nodes: readonly SchemaNode[], index: number): string {
	const parts: string[] = [];
	let cursor = index;
	while (cursor > 0 && parts.length < 64) {
		const node = nodes[cursor];
		if (node === undefined) {
			break;
		}
		if (node.key !== null) {
			parts.push(escapePointerSegment(node.key));
		}
		parts.push(escapePointerSegment(node.keyword));
		cursor = node.parent;
	}
	return `#${parts.length === 0 ? "" : "/"}${parts.reverse().join("/")}`;
}

function describeRef(
	nodes: readonly SchemaNode[],
	from: number,
	target: string,
): string {
	return `${target.slice(0, 60)} at ${locationOf(nodes, from)}`;
}

function resolveSegments(
	nodes: readonly SchemaNode[],
	segments: readonly string[],
): number | null {
	let current = 0;
	let position = 0;
	while (position < segments.length) {
		const keyword = segments[position] ?? "";
		const slot = SLOTS.get(keyword);
		if (slot === undefined) {
			return null;
		}
		let lookup = keyword;
		if (slot.shape === "single") {
			position += 1;
		} else {
			const key = segments[position + 1];
			if (key === undefined) {
				return null;
			}
			lookup = slotKey(keyword, key);
			position += 2;
		}
		const next = nodes[current]?.children.get(lookup);
		if (next === undefined) {
			return null;
		}
		current = next;
	}
	return current;
}

function resolveLocalRef(
	nodes: readonly SchemaNode[],
	anchors: ReadonlyMap<string, number>,
	reference: string,
): number | null {
	const fragment = reference.slice(1);
	if (fragment === "") {
		return 0;
	}
	let decoded: string;
	try {
		decoded = decodeURIComponent(fragment);
	} catch {
		return null;
	}
	if (!decoded.startsWith("/")) {
		return anchors.get(decoded) ?? null;
	}
	const raw = decoded.slice(1).split("/");
	const segments: string[] = [];
	for (const segment of raw) {
		if (/~(?![01])/.test(segment)) {
			return null;
		}
		segments.push(segment.replaceAll("~1", "/").replaceAll("~0", "~"));
	}
	return resolveSegments(nodes, segments);
}

function findInPlaceCycle(nodes: readonly SchemaNode[]): boolean {
	const state = new Uint8Array(nodes.length);
	for (let start = 0; start < nodes.length; start += 1) {
		if (state[start] !== 0) {
			continue;
		}
		const frameNode = [start];
		const frameEdge = [0];
		state[start] = 1;
		while (frameNode.length > 0) {
			const top = frameNode.length - 1;
			const current = frameNode[top] ?? 0;
			const cursor = frameEdge[top] ?? 0;
			const edges = nodes[current]?.inPlace ?? [];
			if (cursor >= edges.length) {
				state[current] = 2;
				frameNode.pop();
				frameEdge.pop();
				continue;
			}
			frameEdge[top] = cursor + 1;
			const target = edges[cursor] ?? 0;
			if (state[target] === 1) {
				return true;
			}
			if (state[target] === 0) {
				state[target] = 1;
				frameNode.push(target);
				frameEdge.push(0);
			}
		}
	}
	return false;
}

/** Counts reachable schema visits with references inlined, up to `budget`. */
function expansionExceeds(
	nodes: readonly SchemaNode[],
	budget: number,
): boolean {
	const onPath = new Uint8Array(nodes.length);
	const frameNode = [0];
	const frameEdge = [0];
	onPath[0] = 1;
	let visits = 1;
	while (frameNode.length > 0) {
		const top = frameNode.length - 1;
		const current = frameNode[top] ?? 0;
		const cursor = frameEdge[top] ?? 0;
		const node = nodes[current];
		const inPlaceCount = node?.inPlace.length ?? 0;
		const total = inPlaceCount + (node?.applied.length ?? 0);
		if (cursor >= total) {
			onPath[current] = 0;
			frameNode.pop();
			frameEdge.pop();
			continue;
		}
		frameEdge[top] = cursor + 1;
		const target =
			(cursor < inPlaceCount
				? node?.inPlace[cursor]
				: node?.applied[cursor - inPlaceCount]) ?? 0;
		visits += 1;
		if (visits > budget) {
			return true;
		}
		if (onPath[target] === 1) {
			continue;
		}
		onPath[target] = 1;
		frameNode.push(target);
		frameEdge.push(0);
	}
	return false;
}

function reject(code: SchemaReasonCode, detail?: string): Rejection {
	return detail === undefined ? { code } : { code, detail };
}

function inspectStructure(
	schema: unknown,
	budgets: SchemaBudgets,
): Rejection | null {
	const nodes: SchemaNode[] = [];
	const anchors = new Map<string, number>();
	const pending: PendingRef[] = [];
	const stack: WalkItem[] = [
		{
			value: schema,
			parent: -1,
			keyword: "",
			key: null,
			edge: "root",
			depth: 1,
		},
	];
	while (stack.length > 0) {
		const item = stack.pop();
		if (item === undefined) {
			break;
		}
		const index = nodes.length;
		if (item.depth > budgets.maxSchemaDepth) {
			return reject(
				"SCHEMA_TOO_DEEP",
				`more than ${budgets.maxSchemaDepth} levels`,
			);
		}
		nodes.push({
			parent: item.parent,
			keyword: item.keyword,
			key: item.key,
			children: new Map<string, number>(),
			inPlace: [],
			applied: [],
		});
		if (item.edge !== "root") {
			const parent = nodes[item.parent];
			parent?.children.set(slotKey(item.keyword, item.key), index);
			if (item.edge === "inPlace") {
				parent?.inPlace.push(index);
			} else if (item.edge === "applied") {
				parent?.applied.push(index);
			}
		}
		const value = item.value;
		if (typeof value === "boolean") {
			continue;
		}
		if (!isJsonObject(value)) {
			return reject(
				"SCHEMA_INVALID",
				`not an object or boolean at ${locationOf(nodes, index)}`,
			);
		}
		for (const [name, member] of Object.entries(value)) {
			switch (name) {
				case "$schema":
					if (member !== SCHEMA_DIALECT) {
						return reject(
							"UNSUPPORTED_DIALECT",
							"$schema is not Draft 2020-12",
						);
					}
					break;
				case "$id":
					return reject("EXTERNAL_ID", locationOf(nodes, index));
				case "$recursiveRef":
				case "$recursiveAnchor":
					return reject("UNSUPPORTED_DIALECT", `${name} is a 2019-09 keyword`);
				case "$vocabulary": {
					if (!isJsonObject(member)) {
						return reject("SCHEMA_INVALID", "$vocabulary is not an object");
					}
					for (const [uri, required] of Object.entries(member)) {
						if (typeof required !== "boolean") {
							return reject(
								"SCHEMA_INVALID",
								"$vocabulary flag is not boolean",
							);
						}
						if (required && !KNOWN_VOCABULARIES.has(uri)) {
							return reject("UNKNOWN_VOCABULARY", uri.slice(0, 80));
						}
					}
					break;
				}
				case "$anchor":
				case "$dynamicAnchor": {
					if (typeof member !== "string" || !ANCHOR_NAME.test(member)) {
						return reject(
							"SCHEMA_INVALID",
							`${name} is not a valid name at ${locationOf(nodes, index)}`,
						);
					}
					if (anchors.has(member)) {
						return reject("SCHEMA_INVALID", `duplicate anchor ${member}`);
					}
					anchors.set(member, index);
					break;
				}
				case "$ref":
				case "$dynamicRef": {
					if (typeof member !== "string") {
						return reject(
							"SCHEMA_INVALID",
							`${name} is not a string at ${locationOf(nodes, index)}`,
						);
					}
					if (!member.startsWith("#")) {
						return reject("EXTERNAL_REF", describeRef(nodes, index, member));
					}
					pending.push({ from: index, target: member });
					break;
				}
				default: {
					const slot = SLOTS.get(name);
					if (slot === undefined) {
						break;
					}
					const children: Array<readonly [string | null, unknown]> = [];
					if (slot.shape === "single") {
						children.push([null, member]);
					} else if (slot.shape === "array" && Array.isArray(member)) {
						member.forEach((child, position) => {
							children.push([String(position), child]);
						});
					} else if (slot.shape === "map" && isJsonObject(member)) {
						for (const [childKey, child] of Object.entries(member)) {
							children.push([childKey, child]);
						}
					} else {
						return reject(
							"SCHEMA_INVALID",
							`${name} has the wrong shape at ${locationOf(nodes, index)}`,
						);
					}
					for (const [childKey, child] of children) {
						stack.push({
							value: child,
							parent: index,
							keyword: name,
							key: childKey,
							edge: slot.edge,
							depth: item.depth + 1,
						});
					}
				}
			}
		}
	}

	for (const ref of pending) {
		const target = resolveLocalRef(nodes, anchors, ref.target);
		if (target === null) {
			return reject("UNRESOLVED_REF", describeRef(nodes, ref.from, ref.target));
		}
		nodes[ref.from]?.inPlace.push(target);
	}
	if (findInPlaceCycle(nodes)) {
		return reject("REF_CYCLE");
	}
	if (expansionExceeds(nodes, budgets.maxRefExpansion)) {
		return reject(
			"REF_EXPANSION",
			`more than ${budgets.maxRefExpansion} visits`,
		);
	}
	return null;
}

interface SchemaInspection {
	readonly rejection: SchemaVerdict | null;
	readonly text: string;
}

function inspectSchemaText(
	schema: unknown,
	budgets: SchemaBudgets,
): SchemaInspection {
	const quarantine = (code: SchemaReasonCode, detail?: string) => ({
		rejection: verdictOf("QUARANTINE", code, detail),
		text: "",
	});
	const measured = measureJson(
		schema,
		SCHEMA_LIMITS.maxJsonDepth,
		budgets.maxSchemaNodes,
		budgets.maxSchemaBytes,
	);
	if (!measured.ok) {
		switch (measured.failure) {
			case "NOT_JSON":
				return quarantine("SCHEMA_NOT_JSON");
			case "TOO_DEEP":
				return quarantine("SCHEMA_TOO_DEEP");
			case "TOO_MANY_NODES":
				return quarantine("SCHEMA_TOO_MANY_NODES");
			default:
				return quarantine("SCHEMA_TOO_LARGE");
		}
	}
	const text = JSON.stringify(schema);
	if (utf8Bytes(text) > budgets.maxSchemaBytes) {
		return quarantine("SCHEMA_TOO_LARGE");
	}
	const rejection = inspectStructure(schema, budgets);
	if (rejection !== null) {
		return quarantine(rejection.code, rejection.detail);
	}
	return { rejection: null, text };
}

function inspectInstance(
	instance: unknown,
	budgets: SchemaBudgets,
): SchemaVerdict | null {
	const measured = measureJson(
		instance,
		SCHEMA_LIMITS.maxJsonDepth,
		budgets.maxInstanceNodes,
		budgets.maxInstanceBytes,
	);
	if (!measured.ok) {
		return verdictOf(
			"DENY",
			measured.failure === "NOT_JSON"
				? "INSTANCE_NOT_JSON"
				: "INSTANCE_TOO_LARGE",
		);
	}
	if (utf8Bytes(JSON.stringify(instance)) > budgets.maxInstanceBytes) {
		return verdictOf("DENY", "INSTANCE_TOO_LARGE");
	}
	return null;
}

/**
 * Pure structural check used before any worker is involved and again inside
 * the worker. `ALLOW` means the schema is inside every static budget and uses
 * only supported, document-local constructs. It does not compile the schema.
 */
export function inspectSchema(
	schema: JsonValue,
	limits?: Partial<SchemaBudgets>,
): SchemaVerdict {
	const inspection = inspectSchemaText(schema, resolveBudgets(limits));
	return inspection.rejection ?? verdictOf("ALLOW", "OK");
}

/* ------------------------------------------------------------------ */
/* Engine (runs inside a killable worker)                              */
/* ------------------------------------------------------------------ */

export interface SchemaEngineOptions {
	readonly limits?: Partial<SchemaBudgets>;
}

export interface SchemaEngine {
	/** Never throws. Blocking work here is bounded only by the worker kill. */
	evaluate(request: SchemaRequest): SchemaVerdict;
	/** Loads and compiles Ajv's meta-schema so the first request is fast. */
	warmUp(): void;
}

function describeError(error: unknown): string {
	return error instanceof Error ? error.message.slice(0, 120) : "unknown error";
}

export function createSchemaEngine(
	options: SchemaEngineOptions = {},
): SchemaEngine {
	const budgets = resolveBudgets(options.limits);
	const ajv = new Ajv2020({
		strict: false,
		allErrors: false,
		coerceTypes: false,
		useDefaults: false,
		removeAdditional: false,
		validateFormats: false,
		validateSchema: true,
		inlineRefs: false,
		ownProperties: true,
		addUsedSchema: true,
		$data: false,
		logger: false,
	});
	const cache = new Map<string, ValidateFunction>();

	const compileCached = (
		schema: boolean | JsonObject,
		text: string,
	): ValidateFunction => {
		const hit = cache.get(text);
		if (hit !== undefined) {
			cache.delete(text);
			cache.set(text, hit);
			return hit;
		}
		let compiled: ValidateFunction;
		try {
			compiled = ajv.compile(schema);
		} finally {
			// Boolean roots cannot be removed by key; drop the anonymous root slot instead.
			if (typeof schema !== "boolean") {
				ajv.removeSchema(schema);
			}
			ajv.removeSchema("");
		}
		cache.set(text, compiled);
		if (cache.size > SCHEMA_LIMITS.maxCachedSchemas) {
			const oldest = cache.keys().next();
			if (!oldest.done) {
				cache.delete(oldest.value);
			}
		}
		return compiled;
	};

	const run = (request: SchemaRequest): SchemaVerdict => {
		const inspection = inspectSchemaText(request.schema, budgets);
		if (inspection.rejection !== null) {
			return inspection.rejection;
		}
		const schema = request.schema;
		if (typeof schema !== "boolean" && !isJsonObject(schema)) {
			return verdictOf("QUARANTINE", "SCHEMA_INVALID", "root is not a schema");
		}
		let validator: ValidateFunction;
		try {
			validator = compileCached(schema, inspection.text);
		} catch (error) {
			return verdictOf("QUARANTINE", "SCHEMA_INVALID", describeError(error));
		}
		if (request.op === "compile") {
			return verdictOf("ALLOW", "OK");
		}
		const instanceProblem = inspectInstance(request.instance, budgets);
		if (instanceProblem !== null) {
			return instanceProblem;
		}
		if (validator(request.instance)) {
			return verdictOf("ALLOW", "OK");
		}
		const first = validator.errors?.[0];
		return verdictOf(
			"DENY",
			"INSTANCE_REJECTED",
			first === undefined
				? undefined
				: `${first.keyword} at ${first.instancePath === "" ? "/" : first.instancePath}`,
		);
	};

	return {
		evaluate(request: SchemaRequest): SchemaVerdict {
			try {
				return run(request);
			} catch (error) {
				return verdictOf("DENY", "ENGINE_ERROR", describeError(error));
			}
		},
		warmUp(): void {
			run({
				op: "validate",
				requestId: "warm-up",
				schema: { type: "object", properties: { a: { type: "string" } } },
				instance: { a: "warm" },
			});
		},
	};
}

/* ------------------------------------------------------------------ */
/* Worker message contract (host worker and browser worker branch)     */
/* ------------------------------------------------------------------ */

function isRequestId(value: unknown): value is string {
	return (
		typeof value === "string" &&
		value.length > 0 &&
		value.length <= SCHEMA_LIMITS.maxRequestIdChars
	);
}

/** Returns the request carried by an inbound message, or null if malformed. */
export function parseSchemaWorkerInbound(
	message: unknown,
): SchemaRequest | null {
	if (!isJsonObject(message) || message.type !== "request") {
		return null;
	}
	const request = message.request;
	if (!isJsonObject(request)) {
		return null;
	}
	const requestId = request.requestId;
	const schema = request.schema;
	if (!isRequestId(requestId) || !isJsonValue(schema)) {
		return null;
	}
	if (request.op === "compile") {
		return { op: "compile", requestId, schema };
	}
	const instance = request.instance;
	if (request.op === "validate" && isJsonValue(instance)) {
		return { op: "validate", requestId, schema, instance };
	}
	return null;
}

/**
 * The single worker entry point. The host worker calls it from its message
 * handler, and the browser schema worker branch calls it the same way. A
 * message that cannot be parsed is answered with a DENY carrying an empty
 * request ID so the supervisor treats it as a protocol violation.
 */
export function handleSchemaWorkerMessage(
	engine: SchemaEngine,
	message: unknown,
): SchemaWorkerOutbound {
	const request = parseSchemaWorkerInbound(message);
	if (request === null) {
		return {
			type: "response",
			response: {
				requestId: "",
				verdict: verdictOf("DENY", "BAD_REQUEST"),
			},
		};
	}
	return {
		type: "response",
		response: {
			requestId: request.requestId,
			verdict: engine.evaluate(request),
		},
	};
}

/* ------------------------------------------------------------------ */
/* Client (runs outside the worker)                                    */
/* ------------------------------------------------------------------ */

export interface SchemaClientOptions {
	readonly limits?: Partial<SchemaBudgets>;
	/** Defaults to a counter; IDs must be 1..64 characters. */
	readonly nextRequestId?: () => string;
}

export interface SchemaClient {
	compile(schema: JsonValue): Promise<SchemaVerdict>;
	validate(schema: JsonValue, instance: JsonValue): Promise<SchemaVerdict>;
}

const FAILURE_CODES: ReadonlySet<string> = new Set(SCHEMA_RUNNER_FAILURES);
const REASON_CODES: ReadonlySet<string> = new Set(SCHEMA_REASON_CODES);
const DECISIONS: ReadonlySet<string> = new Set(["ALLOW", "DENY", "QUARANTINE"]);

function isSchemaDecision(value: unknown): value is SchemaDecision {
	return typeof value === "string" && DECISIONS.has(value);
}

function isReasonCode(value: unknown): value is SchemaReasonCode {
	return typeof value === "string" && REASON_CODES.has(value);
}

function isFailureCode(value: unknown): value is SchemaRunnerFailureCode {
	return typeof value === "string" && FAILURE_CODES.has(value);
}

/** Accepts only a response for `requestId` whose verdict is self-consistent. */
function readVerdict(raw: unknown, requestId: string): SchemaVerdict | null {
	if (!isJsonObject(raw) || raw.requestId !== requestId) {
		return null;
	}
	const verdict = raw.verdict;
	if (!isJsonObject(verdict)) {
		return null;
	}
	const { decision, reasonCode, reason } = verdict;
	if (
		!isSchemaDecision(decision) ||
		!isReasonCode(reasonCode) ||
		typeof reason !== "string" ||
		(decision === "ALLOW") !== (reasonCode === "OK")
	) {
		return null;
	}
	const bounded = boundReason(reason);
	return {
		decision,
		reasonCode,
		reason: bounded === "" ? REASON_TEXT[reasonCode] : bounded,
	};
}

export function createSchemaClient(
	runner: SchemaWorkerRunner,
	options: SchemaClientOptions = {},
): SchemaClient {
	const budgets = resolveBudgets(options.limits);
	let counter = 0;
	const nextId =
		options.nextRequestId ??
		((): string => {
			counter += 1;
			return `schema-${counter}`;
		});

	const dispatch = async (request: SchemaRequest): Promise<SchemaVerdict> => {
		if (!isRequestId(request.requestId)) {
			return verdictOf("DENY", "BAD_REQUEST", "invalid request id");
		}
		let result: SchemaRunnerResult;
		try {
			result = await runner.run(request);
		} catch (error) {
			return verdictOf("DENY", "WORKER_ERROR", describeError(error));
		}
		if (result.status === "failure" && isFailureCode(result.code)) {
			return verdictOf("DENY", result.code);
		}
		if (result.status === "response") {
			const verdict = readVerdict(result.response, request.requestId);
			if (verdict !== null) {
				return verdict;
			}
		}
		return verdictOf("DENY", "MALFORMED_RESPONSE");
	};

	return {
		async compile(schema: JsonValue): Promise<SchemaVerdict> {
			const inspection = inspectSchemaText(schema, budgets);
			if (inspection.rejection !== null) {
				return inspection.rejection;
			}
			return dispatch({ op: "compile", requestId: nextId(), schema });
		},
		async validate(
			schema: JsonValue,
			instance: JsonValue,
		): Promise<SchemaVerdict> {
			const inspection = inspectSchemaText(schema, budgets);
			if (inspection.rejection !== null) {
				return inspection.rejection;
			}
			const instanceProblem = inspectInstance(instance, budgets);
			if (instanceProblem !== null) {
				return instanceProblem;
			}
			return dispatch({
				op: "validate",
				requestId: nextId(),
				schema,
				instance,
			});
		},
	};
}

function labelled(label: string, verdict: SchemaVerdict): SchemaVerdict {
	return {
		decision: verdict.decision,
		reasonCode: verdict.reasonCode,
		reason: boundReason(`${label}: ${verdict.reason}`),
	};
}

/** Validates tool-call arguments against the tool's `inputSchema`. */
export async function validateToolArguments(
	client: SchemaClient,
	inputSchema: JsonValue,
	args: JsonValue,
): Promise<SchemaVerdict> {
	return labelled("arguments", await client.validate(inputSchema, args));
}

/**
 * Validates `structuredContent` (any JSON value) against a tool's
 * `outputSchema` before the response is released. Missing content is denied.
 */
export async function validateStructuredContent(
	client: SchemaClient,
	outputSchema: JsonValue,
	structuredContent: JsonValue | undefined,
): Promise<SchemaVerdict> {
	if (structuredContent === undefined) {
		return labelled(
			"structuredContent",
			verdictOf("DENY", "INSTANCE_NOT_JSON", "missing"),
		);
	}
	return labelled(
		"structuredContent",
		await client.validate(outputSchema, structuredContent),
	);
}
