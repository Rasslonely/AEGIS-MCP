import { readFileSync } from "node:fs";
import { builtinModules } from "node:module";
import { posix } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { describe, expect, it } from "vitest";
import {
	BRIDGE_DEFAULT_DEADLINE_MS,
	type BridgeOutcome,
	CONTROLLER_WORKER_URL,
	createBrowserWorker,
	createWorkerBridge,
	SCHEMA_WORKER_URL,
	type TimerApi,
	type WorkerHandle,
} from "../../apps/crucible/src/bridge.js";
import {
	BUNDLED_FIXTURES_TEXT,
	bootWorker,
	type Controller,
	createController,
	createSchemaSupervisor,
	PROTOCOL_VIOLATION_ID,
	selectWorkerBranch,
	startSchemaBranch,
	type WorkerScope,
} from "../../apps/crucible/src/worker.js";
import {
	type Checkpoint,
	LIMITS,
	type PublicReceipt,
	type SecurityEvent,
	validateCatalogSnapshot,
	validateVerificationReport,
	validateWorkerResponse,
} from "../../packages/core/src/artifacts.js";
import { canonicalBytes } from "../../packages/core/src/canonical.js";
import type { JsonValue } from "../../packages/core/src/contracts.js";
import {
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	sha256Bytes,
	signDomainPayload,
} from "../../packages/core/src/crypto.js";
import {
	createSchemaClient,
	createSchemaEngine,
	handleSchemaWorkerMessage,
	SCHEMA_STARTUP_DEADLINE_MS,
	SCHEMA_WORK_DEADLINE_MS,
	type SchemaRequest,
	type SchemaWorkerRunner,
} from "../../packages/core/src/schema.js";
import { verifyReceipt } from "../../packages/core/src/verifier.js";

/* ------------------------------------------------------------------ */
/* Portable file access. Only the static source is read here; the      */
/* built bundles belong to E2E 12-03 and are never claimed below.      */
/* ------------------------------------------------------------------ */

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const ENTRY_FILES = [
	"apps/crucible/src/worker.ts",
	"apps/crucible/src/bridge.ts",
] as const;
const SCENARIOS_FILE = "packages/malicious-mcp-fixture/scenarios.json";

function readRepoFile(relative: string): string {
	return readFileSync(`${ROOT}${relative}`, "utf8");
}

/* ------------------------------------------------------------------ */
/* Static transitive import graph                                      */
/* ------------------------------------------------------------------ */

const BUILTIN_NAMES: ReadonlySet<string> = new Set(
	builtinModules.flatMap((name) => [name, `node:${name}`]),
);
const ALLOWED_BARE_IMPORTS: ReadonlySet<string> = new Set([
	"ajv/dist/2020.js",
	"json-canonicalize",
]);
const FORBIDDEN_PATH_FRAGMENTS = [
	"packages/host/",
	"packages/bench/",
	"packages/malicious-mcp-fixture/src/",
	"apps/console/",
	"tests/",
] as const;

interface GraphReport {
	readonly files: ReadonlySet<string>;
	readonly bareImports: ReadonlySet<string>;
	readonly assetImports: ReadonlySet<string>;
	readonly typeReferences: ReadonlySet<string>;
}

function importsOf(file: string): {
	specifiers: string[];
	typeReferences: string[];
} {
	const info = ts.preProcessFile(readRepoFile(file), true, true);
	return {
		specifiers: info.importedFiles.map((entry) => entry.fileName),
		typeReferences: info.typeReferenceDirectives.map((entry) => entry.fileName),
	};
}

function walkGraph(entries: readonly string[]): GraphReport {
	const files = new Set<string>();
	const bareImports = new Set<string>();
	const assetImports = new Set<string>();
	const typeReferences = new Set<string>();
	const pending = [...entries];
	for (let file = pending.pop(); file !== undefined; file = pending.pop()) {
		if (files.has(file)) {
			continue;
		}
		files.add(file);
		const found = importsOf(file);
		for (const reference of found.typeReferences) {
			typeReferences.add(reference);
		}
		for (const specifier of found.specifiers) {
			if (!specifier.startsWith(".")) {
				bareImports.add(specifier);
				continue;
			}
			const [path = "", query] = specifier.split("?");
			const target = posix.join(posix.dirname(file), path);
			if (query !== undefined) {
				assetImports.add(target);
			} else {
				pending.push(target.replace(/\.js$/, ".ts"));
			}
		}
	}
	return { files, bareImports, assetImports, typeReferences };
}

interface SourceNames {
	readonly identifiers: ReadonlySet<string>;
	readonly strings: readonly string[];
	readonly declaredTypes: readonly string[];
	readonly exportedTypes: readonly string[];
}

/** Comment-free view of a source file: identifiers, literals and type names. */
function namesOf(file: string): SourceNames {
	const source = ts.createSourceFile(
		file,
		readRepoFile(file),
		ts.ScriptTarget.ES2023,
		true,
	);
	const identifiers = new Set<string>();
	const strings: string[] = [];
	const declaredTypes: string[] = [];
	const exportedTypes: string[] = [];
	const visit = (node: ts.Node): void => {
		if (ts.isIdentifier(node)) {
			identifiers.add(node.text);
		} else if (
			ts.isStringLiteral(node) ||
			ts.isNoSubstitutionTemplateLiteral(node)
		) {
			strings.push(node.text);
		} else if (
			ts.isInterfaceDeclaration(node) ||
			ts.isTypeAliasDeclaration(node)
		) {
			declaredTypes.push(node.name.text);
			const exported = ts
				.getModifiers(node)
				?.some((modifier) => modifier.kind === ts.SyntaxKind.ExportKeyword);
			if (exported === true) {
				exportedTypes.push(node.name.text);
			}
		}
		ts.forEachChild(node, visit);
	};
	visit(source);
	return { identifiers, strings, declaredTypes, exportedTypes };
}

const GRAPH = walkGraph(ENTRY_FILES);

/* ------------------------------------------------------------------ */
/* Typed structural worker doubles (no module mocking, no spies)       */
/* ------------------------------------------------------------------ */

class ManualTimers implements TimerApi {
	private nextId = 1;
	private now = 0;
	private readonly timers = new Map<
		number,
		{ at: number; callback: () => void }
	>();

	setTimer(callback: () => void, delayMs: number): number {
		const id = this.nextId;
		this.nextId += 1;
		this.timers.set(id, { at: this.now + delayMs, callback });
		return id;
	}

	clearTimer(id: number): void {
		this.timers.delete(id);
	}

	get active(): number {
		return this.timers.size;
	}

	advance(ms: number): void {
		this.now += ms;
		const due = [...this.timers.entries()]
			.filter(([, timer]) => timer.at <= this.now)
			.sort((left, right) => left[1].at - right[1].at);
		for (const [id, timer] of due) {
			if (this.timers.delete(id)) {
				timer.callback();
			}
		}
	}
}

/**
 * A worker endpoint driven by the test. `emit` delivers a message to the
 * registered listener even after `terminate()`, which models a message that
 * was already queued when the worker was killed.
 */
class ScriptedWorker implements WorkerHandle {
	readonly sent: unknown[] = [];
	terminated = false;
	private messageListener: ((data: unknown) => void) | null = null;
	private faultListener: ((reason: string) => void) | null = null;

	constructor(
		readonly url: string,
		private readonly onPost: (
			message: unknown,
			self: ScriptedWorker,
		) => void = () => {},
	) {}

	postMessage(message: unknown): void {
		if (this.terminated) {
			throw new Error("message posted to a terminated worker");
		}
		this.sent.push(message);
		this.onPost(message, this);
	}

	terminate(): void {
		this.terminated = true;
	}

	onMessage(listener: (data: unknown) => void): void {
		this.messageListener = listener;
	}

	onFault(listener: (reason: string) => void): void {
		this.faultListener = listener;
	}

	emit(data: unknown): void {
		this.messageListener?.(data);
	}

	fault(reason: string): void {
		this.faultListener?.(reason);
	}
}

/** Runs the real controller behind the worker handle contract. */
class ControllerLoopback extends ScriptedWorker {
	constructor(url: string, controller: Controller) {
		super(url, (message, self) => {
			void controller.handle(message).then((response) => self.emit(response));
		});
	}
}

/** Runs the real schema engine behind the worker handle contract. */
class EngineLoopback extends ScriptedWorker {
	constructor(url: string) {
		const engine = createSchemaEngine();
		super(url, (message, self) => {
			queueMicrotask(() =>
				self.emit(handleSchemaWorkerMessage(engine, message)),
			);
		});
		queueMicrotask(() => this.emit({ type: "ready" }));
	}
}

class ScopeLoopback implements WorkerScope {
	readonly posted: unknown[] = [];
	private listener: ((event: { readonly data: unknown }) => void) | null = null;
	private waiting: ((message: unknown) => void) | null = null;

	postMessage(message: unknown): void {
		this.posted.push(message);
		this.waiting?.(message);
		this.waiting = null;
	}

	addEventListener(
		_type: "message",
		listener: (event: { readonly data: unknown }) => void,
	): void {
		this.listener = listener;
	}

	deliver(data: unknown): void {
		this.listener?.({ data });
	}

	nextPost(): Promise<unknown> {
		const queued = this.posted.at(-1);
		if (queued !== undefined && this.posted.length > this.consumed) {
			this.consumed = this.posted.length;
			return Promise.resolve(queued);
		}
		return new Promise((resolve) => {
			this.waiting = (message) => {
				this.consumed = this.posted.length;
				resolve(message);
			};
		});
	}

	private consumed = 0;

	get hasListener(): boolean {
		return this.listener !== null;
	}
}

/** A runner that answers with the real engine in-process. */
function engineRunner(): SchemaWorkerRunner {
	const engine = createSchemaEngine();
	return {
		run: (request: SchemaRequest) => {
			const outbound = handleSchemaWorkerMessage(engine, {
				type: "request",
				request,
			});
			return Promise.resolve({
				status: "response",
				response: outbound.type === "response" ? outbound.response : null,
			});
		},
	};
}

/** A runner whose worker always dies before answering. */
const timingOutRunner: SchemaWorkerRunner = {
	run: () => Promise.resolve({ status: "failure", code: "WORK_TIMEOUT" }),
};

/* ------------------------------------------------------------------ */
/* Data builders                                                       */
/* ------------------------------------------------------------------ */

type Result =
	| { readonly ok: true; readonly data: JsonValue }
	| { readonly ok: false; readonly reason: string };

type JsonRecord = { [key: string]: JsonValue };

function failureOf(result: Result): string {
	if (result.ok) {
		throw new Error("expected a failure result");
	}
	return result.reason;
}

function recordOf(result: Result): JsonRecord {
	if (!result.ok) {
		throw new Error(`expected success, got ${result.reason}`);
	}
	const value = result.data;
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw new Error("expected an object payload");
	}
	return value;
}

function member(record: JsonRecord, key: string): JsonValue {
	const value = record[key];
	if (value === undefined) {
		throw new Error(`missing member ${key}`);
	}
	return value;
}

function memberRecord(record: JsonRecord, key: string): JsonRecord {
	const value = member(record, key);
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw new Error(`member ${key} is not an object`);
	}
	return value;
}

function memberArray(record: JsonRecord, key: string): JsonValue[] {
	const value = member(record, key);
	if (!Array.isArray(value)) {
		throw new Error(`member ${key} is not an array`);
	}
	return value;
}

function requestIdOf(message: unknown): string {
	if (
		typeof message === "object" &&
		message !== null &&
		"requestId" in message &&
		typeof message.requestId === "string"
	) {
		return message.requestId;
	}
	throw new Error("message has no request id");
}

function tool(name: string, schema: JsonValue): JsonValue {
	return {
		name,
		description: "Reads a synthetic page.",
		inputSchema: schema,
	};
}

const OBJECT_SCHEMA: JsonValue = {
	type: "object",
	properties: { url: { type: "string" } },
	required: ["url"],
};

function catalog(
	tools: JsonValue[] = [tool("read_page", OBJECT_SCHEMA)],
): JsonRecord {
	return {
		schemaVersion: 1,
		serverId: "docs",
		protocolVersion: "2026-07-28",
		rawPages: [{ tools }],
		effectiveTools: tools,
		receivedAtUtc: "2026-11-25T09:00:00.000Z",
		ttlMs: 60000,
		cacheScope: "private",
		catalogVersion: 1,
		authFingerprint: "a".repeat(64),
	};
}

const MANIFEST_TEXT = JSON.stringify(catalog());

function inspectRequest(manifestText: string, requestId = "req-1"): unknown {
	return { requestId, type: "INSPECT", manifestText };
}

function controllerWith(
	overrides: { fixturesText?: string; schemaRunner?: SchemaWorkerRunner } = {},
): Controller {
	return createController({
		fixturesText: overrides.fixturesText ?? BUNDLED_FIXTURES_TEXT,
		schemaRunner: overrides.schemaRunner ?? engineRunner(),
	});
}

function spkiRequest(
	receiptText: string,
	pinnedSpkiBase64url: string,
	requestId = "req-v",
): unknown {
	return { requestId, type: "VERIFY", receiptText, pinnedSpkiBase64url };
}

interface Signer {
	readonly keyId: string;
	readonly spki: string;
	readonly privateKey: CryptoKey;
}

async function newSigner(): Promise<Signer> {
	const pair = await generateEd25519KeyPair();
	const spkiBytes = await exportPublicKeySpki(pair.publicKey);
	return {
		keyId: await computeKeyId(spkiBytes),
		spki: base64urlEncode(spkiBytes),
		privateKey: pair.privateKey,
	};
}

function event(seq: number): SecurityEvent {
	return {
		schemaVersion: 1,
		event_id: `EVT-${seq}`,
		logId: "log-main",
		seq,
		contextId: null,
		agentRunId: null,
		serverId: "docs",
		operationId: null,
		occurredAtUtc: "2026-11-25T09:00:00.000Z",
		layer: "POLICY",
		decision: "DENY",
		reason: "SYNTHETIC_DENY",
		method: "tools/call",
		name: "read_page",
		payloadSha256: "b".repeat(64),
		traceparent: null,
		scenario: "catalog-rug-pull",
		source_reference: null,
		execution_mode: "SYNTHETIC_REPRODUCTION",
		is_real_interception: false,
		latency_ms: null,
		verification: "PENDING_EXECUTION",
		evidenceTier: "tier_3_hypothesis",
	};
}

function hex(bytes: Uint8Array): string {
	return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
		"",
	);
}

async function signedReceipt(
	signer: Signer,
	count = 2,
): Promise<PublicReceipt> {
	const events: SecurityEvent[] = [];
	let link: Uint8Array = new Uint8Array(32);
	for (let seq = 1; seq <= count; seq += 1) {
		const next = event(seq);
		events.push(next);
		const body = canonicalBytes({ ...next });
		const input = new Uint8Array(link.length + body.length);
		input.set(link, 0);
		input.set(body, link.length);
		link = await sha256Bytes(input);
	}
	const checkpoint: Checkpoint = {
		schemaVersion: 1,
		receiptId: "receipt-1",
		logId: "log-main",
		firstSeq: 1,
		lastSeq: count,
		eventCount: count,
		genesisDigest: "0".repeat(64),
		headDigest: hex(link),
		createdAtUtc: "2026-11-25T09:00:01.000Z",
		keyId: signer.keyId,
	};
	const signature = await signDomainPayload(
		DOMAINS.RECEIPT,
		{ ...checkpoint },
		signer.privateKey,
		signer.keyId,
	);
	return { schemaVersion: 1, checkpoint, events, signature };
}

/* ------------------------------------------------------------------ */
/* 1. Static graph: browser-only, no host authority, no secrets        */
/* ------------------------------------------------------------------ */

describe("12-01 static import graph (source only, no built bundle)", () => {
	it("starts from both target files and reaches the shared core modules", () => {
		for (const entry of ENTRY_FILES) {
			expect(GRAPH.files.has(entry)).toBe(true);
		}
		for (const shared of [
			"packages/core/src/canonical.ts",
			"packages/core/src/artifacts.ts",
			"packages/core/src/verifier.ts",
			"packages/core/src/schema.ts",
			"packages/core/src/scan.ts",
		]) {
			expect(GRAPH.files.has(shared)).toBe(true);
		}
	});

	it("contains no node:* or Node built-in import anywhere in the transitive graph", () => {
		const offenders = [...GRAPH.bareImports].filter(
			(specifier) =>
				specifier.startsWith("node:") ||
				BUILTIN_NAMES.has(specifier) ||
				BUILTIN_NAMES.has(specifier.split("/")[0] ?? ""),
		);
		expect(offenders).toEqual([]);
	});

	it("allows only the two pinned runtime packages as bare imports", () => {
		const unexpected = [...GRAPH.bareImports].filter(
			(specifier) => !ALLOWED_BARE_IMPORTS.has(specifier),
		);
		expect(unexpected).toEqual([]);
	});

	it("reaches no host, bench, fixture-server, console or test module", () => {
		const offenders = [...GRAPH.files].filter((file) =>
			FORBIDDEN_PATH_FRAGMENTS.some((fragment) => file.includes(fragment)),
		);
		expect(offenders).toEqual([]);
	});

	it("bundles the fixture data file only as inert raw text, never its server", () => {
		expect([...GRAPH.assetImports]).toEqual([SCENARIOS_FILE]);
		expect(
			GRAPH.files.has("packages/malicious-mcp-fixture/src/server.ts"),
		).toBe(false);
	});

	it("keeps the only non-package type reference to the Vite client typings", () => {
		expect([...GRAPH.typeReferences]).toEqual(["vite/client"]);
	});

	it("never touches secret, storage, network, eval or HTML-sink APIs", () => {
		const forbidden = new Set([
			"hmacSha256",
			"importPrivateKeyPkcs8",
			"exportPrivateKeyPkcs8",
			"generateEd25519KeyPair",
			"signEd25519",
			"signDomainPayload",
			"localStorage",
			"sessionStorage",
			"indexedDB",
			"caches",
			"cookieStore",
			"document",
			"fetch",
			"XMLHttpRequest",
			"WebSocket",
			"EventSource",
			"importScripts",
			"createObjectURL",
			"eval",
			"Function",
			"innerHTML",
			"outerHTML",
			"insertAdjacentHTML",
			"process",
			"Buffer",
			"require",
		]);
		for (const entry of ENTRY_FILES) {
			const found = [...namesOf(entry).identifiers].filter((name) =>
				forbidden.has(name),
			);
			expect(found, entry).toEqual([]);
		}
	});

	it("never builds a worker from a blob, data, remote or secret string literal", () => {
		for (const entry of ENTRY_FILES) {
			const bad = namesOf(entry).strings.filter(
				(text) =>
					/^(blob|data|http|https|ws|wss|file):/i.test(text) ||
					text.includes("-----BEGIN") ||
					/\.pkcs8$|hmac\.key$|AEGIS_HOME/i.test(text),
			);
			expect(bad, entry).toEqual([]);
		}
	});

	it("reuses shared contracts instead of redeclaring them", () => {
		const shared = new Set([
			...namesOf("packages/core/src/contracts.ts").exportedTypes,
			...namesOf("packages/core/src/artifacts.ts").exportedTypes,
			...namesOf("packages/core/src/schema.ts").exportedTypes,
		]);
		for (const entry of ENTRY_FILES) {
			const clashes = namesOf(entry).declaredTypes.filter((name) =>
				shared.has(name),
			);
			expect(clashes, entry).toEqual([]);
		}
		expect(GRAPH.files.has("packages/core/src/contracts.ts")).toBe(true);
	});

	it("contains no placeholder markers, skipped tests or suppression comments", () => {
		const sources = [...ENTRY_FILES, "tests/unit/12-01.test.ts"].map(
			readRepoFile,
		);
		const selfName = "tests/unit/12-01.test.ts";
		for (const [index, text] of sources.entries()) {
			const label = [...ENTRY_FILES, selfName][index];
			expect(text, label).not.toMatch(/\bTODO\b|\bFIXME\b|implement\s+later/i);
			expect(text, label).not.toMatch(/@ts-(ignore|expect-error|nocheck)/);
		}
	});
});

/* ------------------------------------------------------------------ */
/* 2. Build-owned branch selection                                     */
/* ------------------------------------------------------------------ */

describe("12-01 worker branch selection", () => {
	it("accepts exactly the two build-owned branch names", () => {
		expect(selectWorkerBranch("controller")).toBe("controller");
		expect(selectWorkerBranch("schema")).toBe("schema");
	});

	it("does nothing when the build set no branch (library import)", () => {
		expect(selectWorkerBranch(undefined)).toBeNull();
	});

	it.each([
		null,
		"",
		"Controller",
		"schema ",
		"main",
		0,
		{ branch: "schema" },
		["controller"],
	])("fails closed on an unknown branch value %j", (value) => {
		expect(() => selectWorkerBranch(value)).toThrow(/branch/i);
	});

	it("reads the build global once and consults no other source", () => {
		const names = namesOf("apps/crucible/src/worker.ts");
		expect(names.identifiers.has("__AEGIS_WORKER_BRANCH__")).toBe(true);
		for (const other of ["location", "URLSearchParams", "name", "origin"]) {
			expect(names.identifiers.has(other), other).toBe(false);
		}
		const source = readRepoFile("apps/crucible/src/worker.ts");
		expect(
			source.match(/__AEGIS_WORKER_BRANCH__/g)?.length ?? 0,
		).toBeLessThanOrEqual(3);
	});

	it("does not boot a branch when no selection exists in this process", () => {
		expect(
			(globalThis as { __AEGIS_WORKER_BRANCH__?: unknown })
				.__AEGIS_WORKER_BRANCH__,
		).toBeUndefined();
	});

	it("boots the schema branch: announces ready and answers via the shared handler", async () => {
		const scope = new ScopeLoopback();
		bootWorker(scope, "schema", {});
		expect(scope.hasListener).toBe(true);
		expect(scope.posted[0]).toEqual({ type: "ready" });
		scope.deliver({
			type: "request",
			request: {
				op: "validate",
				requestId: "s-1",
				schema: { type: "string" },
				instance: "hello",
			},
		});
		const reply = await scope.nextPost();
		expect(reply).toMatchObject({
			type: "response",
			response: { requestId: "s-1", verdict: { decision: "ALLOW" } },
		});
		scope.deliver({ type: "request", request: { op: "nonsense" } });
		const denied = await scope.nextPost();
		expect(denied).toMatchObject({
			type: "response",
			response: { requestId: "", verdict: { decision: "DENY" } },
		});
	});

	it("exposes the schema branch starter for direct use", () => {
		const scope = new ScopeLoopback();
		startSchemaBranch(scope);
		expect(scope.posted[0]).toEqual({ type: "ready" });
	});
});

/* ------------------------------------------------------------------ */
/* 3. Duplicate keys: parseBounded runs before artifact validation     */
/* ------------------------------------------------------------------ */

describe("12-01 duplicate JSON keys", () => {
	it("proves the duplicate-key manifest is otherwise a valid catalog under last-wins parsing", () => {
		const text = MANIFEST_TEXT.replace(
			'"serverId":"docs"',
			'"serverId":"evil","serverId":"docs"',
		);
		expect(text).not.toBe(MANIFEST_TEXT);
		expect(validateCatalogSnapshot(JSON.parse(text)).ok).toBe(true);
	});

	it("rejects a duplicate key in manifestText before artifact validation", async () => {
		const text = MANIFEST_TEXT.replace(
			'"serverId":"docs"',
			'"serverId":"evil","serverId":"docs"',
		);
		const response = await controllerWith().handle(inspectRequest(text));
		expect(response.ok).toBe(false);
		expect(failureOf(response)).toContain("MANIFEST_REJECTED");
		expect(failureOf(response)).toContain("DUPLICATE_KEY");
		expect(failureOf(response)).not.toContain("evil");
	});

	it("rejects repeated and escape-equivalent duplicates nested in manifestText", async () => {
		const repeated = Array.from({ length: 500 }, () => '"a":1').join(",");
		const nested = MANIFEST_TEXT.replace(
			'"rawPages":[{',
			`"rawPages":[{${repeated},`,
		);
		const escaped = MANIFEST_TEXT.replace(
			'"rawPages":[{',
			'"rawPages":[{"b":1,"\\u0062":2,',
		);
		for (const text of [nested, escaped]) {
			const response = await controllerWith().handle(inspectRequest(text));
			expect(failureOf(response)).toContain("DUPLICATE_KEY");
		}
	});

	it("rejects a duplicate key in receiptText before the verifier or JCS ever runs", async () => {
		const signer = await newSigner();
		const receipt = await signedReceipt(signer);
		const clean = JSON.stringify(receipt);
		const duplicated = clean.replace(
			`"keyId":"${signer.keyId}"`,
			`"keyId":"${"f".repeat(64)}","keyId":"${signer.keyId}"`,
		);
		expect(duplicated).not.toBe(clean);

		// Premise: a last-wins parse would have verified this receipt.
		const lax = await verifyReceipt(JSON.parse(duplicated), {
			[signer.keyId]: signer.spki,
		});
		expect(lax.status).toBe("SIGNATURE_AND_CHAIN_VALID");

		const controller = controllerWith();
		const rejected = await controller.handle(
			spkiRequest(duplicated, signer.spki),
		);
		expect(failureOf(rejected)).toContain("RECEIPT_REJECTED");
		expect(failureOf(rejected)).toContain("DUPLICATE_KEY");

		const accepted = await controller.handle(spkiRequest(clean, signer.spki));
		const report = memberRecord(recordOf(accepted), "report");
		expect(report.status).toBe("SIGNATURE_AND_CHAIN_VALID");
	});

	it.each([
		["lone surrogate escape", '{"a":"\\ud800"}', "LONE_SURROGATE"],
		["prototype key", '{"__proto__":{}}', "FORBIDDEN_KEY"],
		["toJSON key", '{"toJSON":1}', "FORBIDDEN_KEY"],
		["unsafe integer", '{"a":9007199254740993}', "UNSAFE_INTEGER"],
		["depth bomb", `${"[".repeat(200)}${"]".repeat(200)}`, "DEPTH_EXCEEDED"],
		["trailing garbage", '{"a":1} x', "SYNTAX"],
	])("rejects %s in both raw texts", async (_label, text, code) => {
		const signer = await newSigner();
		const controller = controllerWith();
		const manifest = await controller.handle(inspectRequest(text));
		expect(failureOf(manifest)).toContain(code);
		const receipt = await controller.handle(spkiRequest(text, signer.spki));
		expect(failureOf(receipt)).toContain(code);
	});
});

/* ------------------------------------------------------------------ */
/* 4. Strict request union, schema and byte limits                     */
/* ------------------------------------------------------------------ */

describe("12-01 controller request union", () => {
	it("answers a valid INSPECT with correlated, schema-valid data", async () => {
		const response = await controllerWith().handle(
			inspectRequest(MANIFEST_TEXT, "req-77"),
		);
		expect(validateWorkerResponse(response).ok).toBe(true);
		expect(response.requestId).toBe("req-77");
		const data = recordOf(response);
		expect(data.serverId).toBe("docs");
		expect(data.toolCount).toBe(1);
		expect(data.decision).toBe("ALLOW");
		expect(data.sequence).toBe(1);
		expect(memberArray(data, "schemaChecks")).toHaveLength(1);
	});

	it.each([
		["unknown top-level field", { requestId: "r", type: "RESET", extra: 1 }],
		[
			"unknown field on INSPECT",
			{ requestId: "r", type: "INSPECT", manifestText: "{}", trust: "full" },
		],
		[
			"embedded trust key on VERIFY",
			{
				requestId: "r",
				type: "VERIFY",
				receiptText: "{}",
				pinnedSpkiBase64url: "AAAA",
				embeddedSpki: "AAAA",
			},
		],
		["unknown type", { requestId: "r", type: "EXECUTE" }],
		["lowercase type", { requestId: "r", type: "reset" }],
		["missing type", { requestId: "r" }],
		["empty request id", { requestId: "", type: "RESET" }],
		["numeric request id", { requestId: 7, type: "RESET" }],
		["oversize request id", { requestId: "x".repeat(257), type: "RESET" }],
		[
			"fixture seed above uint32",
			{
				requestId: "r",
				type: "RUN_FIXTURE",
				fixtureId: "FIXTURE-0001",
				seed: 2 ** 32,
			},
		],
		[
			"fractional fixture seed",
			{
				requestId: "r",
				type: "RUN_FIXTURE",
				fixtureId: "FIXTURE-0001",
				seed: 1.5,
			},
		],
		[
			"non-base64url pinned key",
			{
				requestId: "r",
				type: "VERIFY",
				receiptText: "{}",
				pinnedSpkiBase64url: "a b+/",
			},
		],
		["array body", [{ requestId: "r", type: "RESET" }]],
		["string body", "RESET"],
		["null body", null],
	])("rejects %s", async (_label, message) => {
		const response = await controllerWith().handle(message);
		expect(response.ok).toBe(false);
		expect(failureOf(response)).toContain("REQUEST_REJECTED");
		expect(validateWorkerResponse(response).ok).toBe(true);
	});

	it("answers an uncorrelatable request under the reserved protocol-violation id", async () => {
		for (const message of [
			null,
			"x",
			[],
			{ type: "RESET" },
			{ requestId: 5 },
		]) {
			const response = await controllerWith().handle(message);
			expect(response.requestId).toBe(PROTOCOL_VIOLATION_ID);
			expect(response.ok).toBe(false);
		}
	});

	it("rejects manifest text above the 1 MiB cap and receipt text above 8 MiB", async () => {
		const controller = controllerWith();
		const bigManifest = await controller.handle(
			inspectRequest("x".repeat(LIMITS.maxManifestBytes + 1)),
		);
		expect(failureOf(bigManifest)).toContain("REQUEST_REJECTED");
		const bigReceipt = await controller.handle(
			spkiRequest("x".repeat(LIMITS.maxReceiptBytes + 1), "AAAA"),
		);
		expect(failureOf(bigReceipt)).toContain("REQUEST_REJECTED");
	});

	it("rejects a multi-byte manifest whose UTF-8 size exceeds the cap", async () => {
		const wide = "\u20ac".repeat(Math.floor(LIMITS.maxManifestBytes / 3) + 1);
		const response = await controllerWith().handle(inspectRequest(wide));
		expect(failureOf(response)).toContain("REQUEST_REJECTED");
	});

	it("rejects an unknown nested field of the catalog artifact", async () => {
		const withExtra = JSON.stringify({ ...catalog(), trustedPublisher: true });
		const response = await controllerWith().handle(inspectRequest(withExtra));
		expect(failureOf(response)).toContain("MANIFEST_INVALID");
	});

	it("rejects catalog text that is valid JSON but not a catalog", async () => {
		for (const text of ["[]", "null", "42", '"x"', "{}"]) {
			const response = await controllerWith().handle(inspectRequest(text));
			expect(failureOf(response)).toContain("MANIFEST_INVALID");
		}
	});

	it("quarantines a tool with an invisible character in its name", async () => {
		const hostile = tool("read\u200bpage", OBJECT_SCHEMA);
		const text = JSON.stringify(catalog([hostile]));
		const data = recordOf(await controllerWith().handle(inspectRequest(text)));
		expect(data.decision).not.toBe("ALLOW");
		expect(memberArray(data, "quarantinedNames")).toHaveLength(1);
		expect(JSON.stringify(data)).not.toContain("\u200b");
	});

	it("never sends an external-reference schema to the schema worker", async () => {
		const seen: SchemaRequest[] = [];
		const recording: SchemaWorkerRunner = {
			run: (request) => {
				seen.push(request);
				return engineRunner().run(request);
			},
		};
		const external: JsonValue = { $ref: "https://evil.example/schema.json" };
		const text = JSON.stringify(catalog([tool("fetcher", external)]));
		const data = recordOf(
			await controllerWith({ schemaRunner: recording }).handle(
				inspectRequest(text),
			),
		);
		expect(seen).toHaveLength(0);
		expect(data.decision).toBe("QUARANTINE");
		const check = memberArray(data, "schemaChecks")[0];
		expect(check).toMatchObject({
			decision: "QUARANTINE",
			reasonCode: "EXTERNAL_REF",
		});
	});

	it("fails closed when the schema worker is killed mid-inspection", async () => {
		const text = JSON.stringify(
			catalog([tool("a", OBJECT_SCHEMA), tool("b", OBJECT_SCHEMA)]),
		);
		const data = recordOf(
			await controllerWith({ schemaRunner: timingOutRunner }).handle(
				inspectRequest(text),
			),
		);
		expect(data.decision).toBe("DENY");
		expect(data.schemaWorker).toBe("ABORTED:WORK_TIMEOUT");
		expect(data.uncheckedSchemas).toBe(1);
	});

	it("numbers volatile state and RESET clears only that state", async () => {
		const controller = controllerWith();
		const first = recordOf(
			await controller.handle(inspectRequest(MANIFEST_TEXT, "a")),
		);
		const second = recordOf(
			await controller.handle({
				requestId: "b",
				type: "RUN_FIXTURE",
				fixtureId: "FIXTURE-0001",
				seed: 7,
			}),
		);
		expect(first.sequence).toBe(1);
		expect(second.sequence).toBe(2);
		const reset = recordOf(
			await controller.handle({ requestId: "c", type: "RESET" }),
		);
		expect(reset).toEqual({ reset: true, sequence: 0 });
		const after = recordOf(
			await controller.handle(inspectRequest(MANIFEST_TEXT, "d")),
		);
		expect(after.sequence).toBe(1);
		const fixtures = recordOf(
			await controller.handle({
				requestId: "e",
				type: "RUN_FIXTURE",
				fixtureId: "FIXTURE-0002",
				seed: 7,
			}),
		);
		expect(fixtures.fixtureId).toBe("FIXTURE-0002");
	});
});

/* ------------------------------------------------------------------ */
/* 5. Pinned trust key arrives through its own channel                 */
/* ------------------------------------------------------------------ */

describe("12-01 receipt verification trust", () => {
	it("verifies a receipt only against the separately pinned SPKI", async () => {
		const signer = await newSigner();
		const text = JSON.stringify(await signedReceipt(signer, 3));
		const response = await controllerWith().handle(
			spkiRequest(text, signer.spki),
		);
		const report = memberRecord(recordOf(response), "report");
		expect(validateVerificationReport(report).ok).toBe(true);
		expect(report).toMatchObject({
			status: "SIGNATURE_AND_CHAIN_VALID",
			verifiedEvents: 3,
			keyId: signer.keyId,
			freshness: "NOT_EXTERNALLY_ANCHORED",
		});
	});

	it("reports UNTRUSTED_KEY when a different SPKI is pinned", async () => {
		const signer = await newSigner();
		const other = await newSigner();
		const text = JSON.stringify(await signedReceipt(signer));
		const report = memberRecord(
			recordOf(await controllerWith().handle(spkiRequest(text, other.spki))),
			"report",
		);
		expect(report.status).toBe("UNTRUSTED_KEY");
		expect(report.keyId).toBeNull();
	});

	it("never accepts a key embedded in the receipt in place of the pinned key", async () => {
		const attacker = await newSigner();
		const honest = await newSigner();
		const receipt = await signedReceipt(attacker);
		const embeddedCheckpoint = JSON.stringify({
			...receipt,
			checkpoint: { ...receipt.checkpoint, publicKeySpki: attacker.spki },
		});
		const embeddedTop = JSON.stringify({
			...receipt,
			publicKeySpki: attacker.spki,
		});
		for (const text of [embeddedCheckpoint, embeddedTop]) {
			const report = memberRecord(
				recordOf(await controllerWith().handle(spkiRequest(text, honest.spki))),
				"report",
			);
			expect(report.status).toBe("INVALID");
		}
		const plain = memberRecord(
			recordOf(
				await controllerWith().handle(
					spkiRequest(JSON.stringify(receipt), honest.spki),
				),
			),
			"report",
		);
		expect(plain.status).toBe("UNTRUSTED_KEY");
	});

	it("treats a pinned value that is not an Ed25519 SPKI as untrusted", async () => {
		const signer = await newSigner();
		const text = JSON.stringify(await signedReceipt(signer));
		for (const pinned of ["AAAA", "QQ", base64urlEncode(new Uint8Array(44))]) {
			const response = await controllerWith().handle(spkiRequest(text, pinned));
			const report = memberRecord(recordOf(response), "report");
			expect(report.status).toBe("UNTRUSTED_KEY");
		}
	});

	it("detects a tampered event under the correct pinned key", async () => {
		const signer = await newSigner();
		const receipt = await signedReceipt(signer);
		const tampered = JSON.stringify({
			...receipt,
			events: receipt.events.map((entry, index) =>
				index === 0 ? { ...entry, decision: "ALLOW" } : entry,
			),
		});
		const report = memberRecord(
			recordOf(
				await controllerWith().handle(spkiRequest(tampered, signer.spki)),
			),
			"report",
		);
		expect(report.status).toBe("INVALID");
	});

	it("never claims freshness or global completeness in any report", async () => {
		const signer = await newSigner();
		const text = JSON.stringify(await signedReceipt(signer));
		const report = memberRecord(
			recordOf(await controllerWith().handle(spkiRequest(text, signer.spki))),
			"report",
		);
		expect(report.freshness).toBe("NOT_EXTERNALLY_ANCHORED");
		expect(String(report.reason)).toMatch(
			/recency, completeness and signer honesty are not established/,
		);
	});
});

/* ------------------------------------------------------------------ */
/* 6. Synthetic fixtures never claim real interception                 */
/* ------------------------------------------------------------------ */

describe("12-01 synthetic fixtures", () => {
	it("bundles exactly the committed scenario file as inert text", () => {
		expect(BUNDLED_FIXTURES_TEXT).toBe(readRepoFile(SCENARIOS_FILE));
	});

	it("replays every bundled fixture as SYNTHETIC_REPRODUCTION, never real interception", async () => {
		const scenarios: unknown = JSON.parse(BUNDLED_FIXTURES_TEXT);
		if (!Array.isArray(scenarios)) {
			throw new Error("scenarios must be an array");
		}
		expect(scenarios).toHaveLength(8);
		const controller = controllerWith();
		for (const [index, scenario] of scenarios.entries()) {
			const id = `FIXTURE-${String(index + 1).padStart(4, "0")}`;
			const data = recordOf(
				await controller.handle({
					requestId: `f-${index}`,
					type: "RUN_FIXTURE",
					fixtureId: id,
					seed: 1201,
				}),
			);
			expect(data.fixtureId).toBe(id);
			expect(data.execution_mode).toBe("SYNTHETIC_REPRODUCTION");
			expect(data.is_real_interception).toBe(false);
			expect(data.seed).toBe(1201);
			expect(memberArray(data, "steps")).toHaveLength(
				scenario.requestSequence.length,
			);
			expect(String(data.disclaimer)).toMatch(/synthetic/i);
		}
	});

	it("is deterministic for the same fixture and seed", async () => {
		const run = async (): Promise<JsonValue> => {
			const data = recordOf(
				await controllerWith().handle({
					requestId: "d",
					type: "RUN_FIXTURE",
					fixtureId: "FIXTURE-0003",
					seed: 99,
				}),
			);
			return data.steps ?? null;
		};
		expect(await run()).toEqual(await run());
	});

	it("rejects an unknown fixture id without echoing it", async () => {
		const response = await controllerWith().handle({
			requestId: "u",
			type: "RUN_FIXTURE",
			fixtureId: "FIXTURE-9999",
			seed: 1,
		});
		expect(failureOf(response)).toContain("FIXTURE_UNKNOWN");
		expect(failureOf(response)).not.toContain("9999");
	});

	it("refuses to run when the bundled text claims real interception", async () => {
		const scenarios: unknown = JSON.parse(BUNDLED_FIXTURES_TEXT);
		if (!Array.isArray(scenarios)) {
			throw new Error("scenarios must be an array");
		}
		const forged = JSON.stringify(
			scenarios.map((entry, index) =>
				index === 0 ? { ...entry, is_real_interception: true } : entry,
			),
		);
		const response = await controllerWith({ fixturesText: forged }).handle({
			requestId: "x",
			type: "RUN_FIXTURE",
			fixtureId: "FIXTURE-0002",
			seed: 1,
		});
		expect(failureOf(response)).toContain("FIXTURES_INVALID");
	});

	it("refuses to run when the bundled text has a duplicate key or duplicate id", async () => {
		const duplicateKey = BUNDLED_FIXTURES_TEXT.replace(
			'"schemaVersion": 1,',
			'"schemaVersion": 1, "schemaVersion": 1,',
		);
		const scenarios: unknown = JSON.parse(BUNDLED_FIXTURES_TEXT);
		if (!Array.isArray(scenarios)) {
			throw new Error("scenarios must be an array");
		}
		const duplicateId = JSON.stringify([scenarios[0], scenarios[0]]);
		for (const fixturesText of [duplicateKey, duplicateId]) {
			const response = await controllerWith({ fixturesText }).handle({
				requestId: "x",
				type: "RUN_FIXTURE",
				fixtureId: "FIXTURE-0001",
				seed: 1,
			});
			expect(failureOf(response)).toContain("FIXTURES_INVALID");
		}
	});
});

/* ------------------------------------------------------------------ */
/* 7. Bridge: bounded forwarding, correlation, cancellation            */
/* ------------------------------------------------------------------ */

interface BridgeRig {
	readonly timers: ManualTimers;
	readonly workers: ScriptedWorker[];
	readonly urls: string[];
	readonly bridge: ReturnType<typeof createWorkerBridge>;
}

function scriptedRig(deadlineMs?: number): BridgeRig {
	const timers = new ManualTimers();
	const workers: ScriptedWorker[] = [];
	const urls: string[] = [];
	const bridge = createWorkerBridge({
		timers,
		...(deadlineMs === undefined ? {} : { deadlineMs }),
		createWorker: (url) => {
			urls.push(url);
			const worker = new ScriptedWorker(url);
			workers.push(worker);
			return worker;
		},
	});
	return { timers, workers, urls, bridge };
}

function okResponse(
	requestId: string,
	data: JsonValue = { done: true },
): unknown {
	return { requestId, ok: true, data };
}

function firstWorker(rig: BridgeRig): ScriptedWorker {
	const worker = rig.workers[0];
	if (worker === undefined) {
		throw new Error("no worker was spawned");
	}
	return worker;
}

function sentId(worker: ScriptedWorker, index = 0): string {
	return requestIdOf(worker.sent[index]);
}

describe("12-01 bridge", () => {
	it("launches the controller only from the stable asset URL, never blob or data", async () => {
		expect(CONTROLLER_WORKER_URL).toBe("/assets/aegis-worker.js");
		expect(SCHEMA_WORKER_URL).toBe("/assets/schema-worker.js");
		const rig = scriptedRig();
		const pending = rig.bridge.inspect(MANIFEST_TEXT);
		expect(rig.urls).toEqual([CONTROLLER_WORKER_URL]);
		const worker = firstWorker(rig);
		worker.emit(okResponse(sentId(worker)));
		expect((await pending).ok).toBe(true);
	});

	it.each([
		"blob:https://example.test/1234",
		"data:text/javascript,postMessage(1)",
		"javascript:alert(1)",
		"https://evil.example/assets/aegis-worker.js",
		"//evil.example/assets/aegis-worker.js",
		"/assets/other.js",
		"/assets/aegis-worker.js?x=1",
		"/assets/../aegis-worker.js",
		"assets/aegis-worker.js",
		"",
	])("refuses to construct a browser worker from %j", (url) => {
		expect(() => createBrowserWorker(url)).toThrow(/worker url/i);
	});

	it("forwards a bounded raw string and never a parsed object", async () => {
		const rig = scriptedRig();
		const pending = rig.bridge.inspect(MANIFEST_TEXT);
		const worker = firstWorker(rig);
		expect(worker.sent[0]).toEqual({
			requestId: sentId(worker),
			type: "INSPECT",
			manifestText: MANIFEST_TEXT,
		});
		worker.emit(okResponse(sentId(worker)));
		await pending;
	});

	it("rejects oversized, unknown-field and malformed requests before any worker exists", async () => {
		const rig = scriptedRig();
		const outcomes: BridgeOutcome[] = [
			await rig.bridge.inspect("x".repeat(LIMITS.maxManifestBytes + 1)),
			await rig.bridge.verify("x".repeat(LIMITS.maxReceiptBytes + 1), "AAAA"),
			await rig.bridge.verify("{}", "not base64url!"),
			await rig.bridge.runFixture("FIXTURE-0001", -1),
			await rig.bridge.request(JSON.parse('{"type":"RESET","extra":1}')),
			await rig.bridge.request(JSON.parse('{"type":"EXECUTE"}')),
			await rig.bridge.request(
				JSON.parse('{"type":"INSPECT","manifestText":"{}","requestId":"mine"}'),
			),
		];
		for (const outcome of outcomes) {
			expect(failureOf(outcome)).toContain("REQUEST_REJECTED");
		}
		expect(rig.workers).toHaveLength(0);
		expect(rig.timers.active).toBe(0);
	});

	it("assigns a fresh request id to every call", async () => {
		const rig = scriptedRig();
		const a = rig.bridge.inspect(MANIFEST_TEXT);
		const b = rig.bridge.inspect(MANIFEST_TEXT);
		const worker = firstWorker(rig);
		expect(new Set(worker.sent.map(requestIdOf)).size).toBe(2);
		worker.emit(okResponse(sentId(worker, 1), { n: 2 }));
		worker.emit(okResponse(sentId(worker, 0), { n: 1 }));
		expect(await a).toEqual({ ok: true, data: { n: 1 } });
		expect(await b).toEqual({ ok: true, data: { n: 2 } });
	});

	it("terminates the worker on timeout and drops the late response", async () => {
		const rig = scriptedRig();
		const pending = rig.bridge.inspect(MANIFEST_TEXT);
		const worker = firstWorker(rig);
		const id = sentId(worker);
		rig.timers.advance(BRIDGE_DEFAULT_DEADLINE_MS);
		const outcome = await pending;
		expect(failureOf(outcome)).toContain("TIMEOUT");
		expect(worker.terminated).toBe(true);
		worker.emit(okResponse(id, { late: true }));
		expect(rig.bridge.droppedMessages).toBe(1);
		expect(failureOf(outcome)).toContain("TIMEOUT");
	});

	it("keeps a response that wins the race against the deadline", async () => {
		const rig = scriptedRig(1000);
		const pending = rig.bridge.inspect(MANIFEST_TEXT);
		const worker = firstWorker(rig);
		worker.emit(okResponse(sentId(worker), { won: true }));
		rig.timers.advance(5000);
		expect(await pending).toEqual({ ok: true, data: { won: true } });
		expect(worker.terminated).toBe(false);
		expect(rig.timers.active).toBe(0);
	});

	it("drops a response that arrives after RESET and clears pending work", async () => {
		const rig = scriptedRig();
		const pending = rig.bridge.inspect(MANIFEST_TEXT);
		const worker = firstWorker(rig);
		const id = sentId(worker);
		const reset = await rig.bridge.reset();
		expect(reset.ok).toBe(true);
		expect(failureOf(await pending)).toContain("RESET");
		expect(worker.terminated).toBe(true);
		worker.emit(okResponse(id, { stale: true }));
		expect(rig.bridge.droppedMessages).toBe(1);
		expect(rig.timers.active).toBe(0);
	});

	it("starts a fresh controller after RESET and after a timeout", async () => {
		const rig = scriptedRig();
		const first = rig.bridge.inspect(MANIFEST_TEXT);
		await rig.bridge.reset();
		await first;
		const second = rig.bridge.inspect(MANIFEST_TEXT);
		expect(rig.workers).toHaveLength(2);
		const worker = rig.workers[1];
		if (worker === undefined) {
			throw new Error("second worker missing");
		}
		rig.timers.advance(BRIDGE_DEFAULT_DEADLINE_MS);
		expect(failureOf(await second)).toContain("TIMEOUT");
		const third = rig.bridge.inspect(MANIFEST_TEXT);
		expect(rig.workers).toHaveLength(3);
		const latest = rig.workers[2];
		if (latest === undefined) {
			throw new Error("third worker missing");
		}
		latest.emit(okResponse(sentId(latest)));
		expect((await third).ok).toBe(true);
		expect(rig.urls.every((url) => url === CONTROLLER_WORKER_URL)).toBe(true);
	});

	it("routes a RESET request through the same cancel-and-discard path", async () => {
		const rig = scriptedRig();
		const pending = rig.bridge.inspect(MANIFEST_TEXT);
		const outcome = await rig.bridge.request({ type: "RESET" });
		expect(outcome).toEqual({ ok: true, data: { reset: true, sequence: 0 } });
		expect(failureOf(await pending)).toContain("RESET");
	});

	it("drops responses for unknown or already-answered ids without disturbing pending work", async () => {
		const rig = scriptedRig();
		const pending = rig.bridge.inspect(MANIFEST_TEXT);
		const worker = firstWorker(rig);
		const id = sentId(worker);
		worker.emit(okResponse("req-unknown"));
		worker.emit(okResponse(PROTOCOL_VIOLATION_ID));
		expect(rig.bridge.droppedMessages).toBe(2);
		worker.emit(okResponse(id, { once: true }));
		worker.emit(okResponse(id, { twice: true }));
		expect(await pending).toEqual({ ok: true, data: { once: true } });
		expect(rig.bridge.droppedMessages).toBe(3);
	});

	it("fails closed and terminates on a malformed response", async () => {
		const rig = scriptedRig();
		const pending = rig.bridge.inspect(MANIFEST_TEXT);
		const worker = firstWorker(rig);
		worker.emit({ requestId: sentId(worker), ok: "yes", data: 1 });
		expect(failureOf(await pending)).toContain("MALFORMED_RESPONSE");
		expect(worker.terminated).toBe(true);
	});

	it.each([
		[
			"a response with an extra field",
			(id: string) => ({ ...(okResponse(id) as object), extra: 1 }),
		],
		["a non-object message", () => "done"],
		["a null message", () => null],
	])("treats %s as a protocol violation", async (_label, build) => {
		const rig = scriptedRig();
		const pending = rig.bridge.inspect(MANIFEST_TEXT);
		const worker = firstWorker(rig);
		worker.emit(build(sentId(worker)));
		expect(failureOf(await pending)).toContain("MALFORMED_RESPONSE");
		expect(worker.terminated).toBe(true);
	});

	it("fails every pending request when the worker faults, then recovers", async () => {
		const rig = scriptedRig();
		const a = rig.bridge.inspect(MANIFEST_TEXT);
		const b = rig.bridge.inspect(MANIFEST_TEXT);
		const worker = firstWorker(rig);
		worker.fault("WORKER_ERROR");
		expect(failureOf(await a)).toContain("WORKER_FAULT");
		expect(failureOf(await b)).toContain("WORKER_FAULT");
		expect(worker.terminated).toBe(true);
		const c = rig.bridge.inspect(MANIFEST_TEXT);
		expect(rig.workers).toHaveLength(2);
		const next = rig.workers[1];
		if (next === undefined) {
			throw new Error("replacement worker missing");
		}
		next.emit(okResponse(sentId(next)));
		expect((await c).ok).toBe(true);
	});

	it("cancels the other pending requests when one request times out", async () => {
		const rig = scriptedRig();
		const a = rig.bridge.inspect(MANIFEST_TEXT);
		rig.timers.advance(10);
		const b = rig.bridge.inspect(MANIFEST_TEXT);
		rig.timers.advance(BRIDGE_DEFAULT_DEADLINE_MS - 10);
		expect(failureOf(await a)).toContain("TIMEOUT");
		expect(failureOf(await b)).toContain("CANCELLED");
		expect(rig.timers.active).toBe(0);
	});

	it("fails the request when the worker cannot be constructed", async () => {
		const bridge = createWorkerBridge({
			timers: new ManualTimers(),
			createWorker: () => {
				throw new Error("worker constructor blocked");
			},
		});
		const outcome = await bridge.inspect(MANIFEST_TEXT);
		expect(failureOf(outcome)).toContain("WORKER_START_FAILED");
		expect(failureOf(outcome)).not.toContain("blocked");
	});

	it("fails the request when posting to the worker throws", async () => {
		const timers = new ManualTimers();
		const throwing = new ScriptedWorker(CONTROLLER_WORKER_URL, () => {
			throw new Error("clone failed");
		});
		const bridge = createWorkerBridge({ timers, createWorker: () => throwing });
		const outcome = await bridge.inspect(MANIFEST_TEXT);
		expect(failureOf(outcome)).toContain("WORKER_FAULT");
		expect(throwing.terminated).toBe(true);
		expect(timers.active).toBe(0);
	});

	it("rejects everything after dispose and terminates the worker", async () => {
		const rig = scriptedRig();
		const pending = rig.bridge.inspect(MANIFEST_TEXT);
		const worker = firstWorker(rig);
		rig.bridge.dispose();
		expect(failureOf(await pending)).toContain("DISPOSED");
		expect(worker.terminated).toBe(true);
		expect(failureOf(await rig.bridge.inspect(MANIFEST_TEXT))).toContain(
			"DISPOSED",
		);
		expect(rig.workers).toHaveLength(1);
	});

	it("rejects deadline settings outside the supported range", () => {
		for (const deadlineMs of [0, -1, 1.5, 120_001, Number.NaN]) {
			expect(() => createWorkerBridge({ deadlineMs })).toThrow(RangeError);
		}
	});
});

/* ------------------------------------------------------------------ */
/* 8. Bridge and controller together over worker doubles               */
/* ------------------------------------------------------------------ */

describe("12-01 bridge with the real controller behind a worker double", () => {
	function connected(): {
		bridge: ReturnType<typeof createWorkerBridge>;
		urls: string[];
	} {
		const urls: string[] = [];
		const controller = controllerWith();
		const bridge = createWorkerBridge({
			timers: new ManualTimers(),
			createWorker: (url) => {
				urls.push(url);
				return new ControllerLoopback(url, controller);
			},
		});
		return { bridge, urls };
	}

	it("inspects a catalog end to end", async () => {
		const { bridge } = connected();
		const data = recordOf(await bridge.inspect(MANIFEST_TEXT));
		expect(data.decision).toBe("ALLOW");
		expect(data.toolCount).toBe(1);
	});

	it("verifies a receipt with a pinned key supplied separately", async () => {
		const { bridge } = connected();
		const signer = await newSigner();
		const text = JSON.stringify(await signedReceipt(signer));
		const good = memberRecord(
			recordOf(await bridge.verify(text, signer.spki)),
			"report",
		);
		expect(good.status).toBe("SIGNATURE_AND_CHAIN_VALID");
		const other = await newSigner();
		const bad = memberRecord(
			recordOf(await bridge.verify(text, other.spki)),
			"report",
		);
		expect(bad.status).toBe("UNTRUSTED_KEY");
	});

	it("surfaces a duplicate-key rejection from the controller", async () => {
		const { bridge } = connected();
		const text = MANIFEST_TEXT.replace(
			'"serverId":"docs"',
			'"serverId":"a","serverId":"docs"',
		);
		expect(failureOf(await bridge.inspect(text))).toContain("DUPLICATE_KEY");
	});

	it("runs a fixture and keeps the synthetic labels", async () => {
		const { bridge } = connected();
		const data = recordOf(await bridge.runFixture("FIXTURE-0004", 5));
		expect(data.is_real_interception).toBe(false);
		expect(data.execution_mode).toBe("SYNTHETIC_REPRODUCTION");
	});
});

/* ------------------------------------------------------------------ */
/* 9. Controller boot launches the schema worker from its own URL      */
/* ------------------------------------------------------------------ */

describe("12-01 controller branch", () => {
	it("answers over the scope and spawns the schema worker only from /assets/schema-worker.js", async () => {
		const scope = new ScopeLoopback();
		const urls: string[] = [];
		bootWorker(scope, "controller", {
			timers: new ManualTimers(),
			createWorker: (url) => {
				urls.push(url);
				return new EngineLoopback(url);
			},
		});
		expect(scope.hasListener).toBe(true);
		expect(urls).toEqual([]);
		scope.deliver(inspectRequest(MANIFEST_TEXT, "boot-1"));
		const reply = await scope.nextPost();
		expect(reply).toMatchObject({ requestId: "boot-1", ok: true });
		expect(urls).toEqual([SCHEMA_WORKER_URL]);
	});

	it("answers a hostile message with a protocol-violation response instead of throwing", async () => {
		const scope = new ScopeLoopback();
		bootWorker(scope, "controller", {
			timers: new ManualTimers(),
			createWorker: (url) => new EngineLoopback(url),
		});
		scope.deliver({ nonsense: true });
		const reply = await scope.nextPost();
		expect(reply).toMatchObject({
			requestId: PROTOCOL_VIOLATION_ID,
			ok: false,
		});
	});
});

/* ------------------------------------------------------------------ */
/* 10. Schema worker supervisor: deadlines, termination, stale IDs     */
/* ------------------------------------------------------------------ */

function validateRequest(requestId: string): SchemaRequest {
	return {
		op: "validate",
		requestId,
		schema: { type: "string" },
		instance: "ok",
	};
}

interface SupervisorRig {
	readonly timers: ManualTimers;
	readonly workers: ScriptedWorker[];
	readonly supervisor: ReturnType<typeof createSchemaSupervisor>;
}

function supervisorRig(maxPending?: number): SupervisorRig {
	const timers = new ManualTimers();
	const workers: ScriptedWorker[] = [];
	const supervisor = createSchemaSupervisor({
		timers,
		...(maxPending === undefined ? {} : { maxPending }),
		createWorker: () => {
			const worker = new ScriptedWorker(SCHEMA_WORKER_URL);
			workers.push(worker);
			return worker;
		},
	});
	return { timers, workers, supervisor };
}

function schemaWorker(rig: SupervisorRig, index = 0): ScriptedWorker {
	const worker = rig.workers[index];
	if (worker === undefined) {
		throw new Error("schema worker not spawned");
	}
	return worker;
}

describe("12-01 schema worker supervisor", () => {
	it("terminates a worker that never reports ready", async () => {
		const rig = supervisorRig();
		const pending = rig.supervisor.run(validateRequest("s-1"));
		rig.timers.advance(SCHEMA_STARTUP_DEADLINE_MS);
		expect(await pending).toEqual({
			status: "failure",
			code: "STARTUP_TIMEOUT",
		});
		expect(schemaWorker(rig).terminated).toBe(true);
	});

	it("starts the work deadline only after ready and terminates a stuck worker", async () => {
		const rig = supervisorRig();
		const pending = rig.supervisor.run(validateRequest("s-1"));
		const worker = schemaWorker(rig);
		rig.timers.advance(SCHEMA_WORK_DEADLINE_MS * 10);
		expect(worker.terminated).toBe(false);
		worker.emit({ type: "ready" });
		expect(worker.sent).toEqual([
			{ type: "request", request: validateRequest("s-1") },
		]);
		rig.timers.advance(SCHEMA_WORK_DEADLINE_MS);
		expect(await pending).toEqual({ status: "failure", code: "WORK_TIMEOUT" });
		expect(worker.terminated).toBe(true);
	});

	it("drops a response that arrives after the worker was terminated", async () => {
		const rig = supervisorRig();
		const first = rig.supervisor.run(validateRequest("s-1"));
		const worker = schemaWorker(rig);
		worker.emit({ type: "ready" });
		rig.timers.advance(SCHEMA_WORK_DEADLINE_MS);
		await first;
		const second = rig.supervisor.run(validateRequest("s-2"));
		const replacement = schemaWorker(rig, 1);
		replacement.emit({ type: "ready" });
		worker.emit({
			type: "response",
			response: {
				requestId: "s-2",
				verdict: { decision: "ALLOW", reasonCode: "OK", reason: "forged" },
			},
		});
		replacement.emit({
			type: "response",
			response: {
				requestId: "s-2",
				verdict: {
					decision: "DENY",
					reasonCode: "INSTANCE_REJECTED",
					reason: "real",
				},
			},
		});
		const result = await second;
		expect(result).toMatchObject({
			status: "response",
			response: { verdict: { reason: "real" } },
		});
	});

	it("fails and kills a worker that answers for a different request id", async () => {
		const rig = supervisorRig();
		const pending = rig.supervisor.run(validateRequest("s-1"));
		const worker = schemaWorker(rig);
		worker.emit({ type: "ready" });
		worker.emit({
			type: "response",
			response: { requestId: "other", verdict: { decision: "ALLOW" } },
		});
		expect(await pending).toEqual({
			status: "failure",
			code: "MALFORMED_RESPONSE",
		});
		expect(worker.terminated).toBe(true);
	});

	it("fails and kills a worker that sends an unexpected message before ready", async () => {
		const rig = supervisorRig();
		const pending = rig.supervisor.run(validateRequest("s-1"));
		const worker = schemaWorker(rig);
		worker.emit({ type: "response", response: { requestId: "s-1" } });
		expect(await pending).toEqual({
			status: "failure",
			code: "MALFORMED_RESPONSE",
		});
		expect(worker.terminated).toBe(true);
	});

	it("maps a worker fault to WORKER_ERROR", async () => {
		const rig = supervisorRig();
		const pending = rig.supervisor.run(validateRequest("s-1"));
		const worker = schemaWorker(rig);
		worker.emit({ type: "ready" });
		worker.fault("WORKER_ERROR");
		expect(await pending).toEqual({ status: "failure", code: "WORKER_ERROR" });
		expect(worker.terminated).toBe(true);
	});

	it("bounds the queue and runs requests one at a time", async () => {
		const rig = supervisorRig(1);
		const first = rig.supervisor.run(validateRequest("s-1"));
		const second = rig.supervisor.run(validateRequest("s-2"));
		const third = await rig.supervisor.run(validateRequest("s-3"));
		expect(third).toEqual({ status: "failure", code: "QUEUE_FULL" });
		const worker = schemaWorker(rig);
		worker.emit({ type: "ready" });
		expect(worker.sent).toHaveLength(1);
		worker.emit({
			type: "response",
			response: {
				requestId: "s-1",
				verdict: { decision: "ALLOW", reasonCode: "OK", reason: "accepted" },
			},
		});
		expect((await first).status).toBe("response");
		expect(worker.sent).toHaveLength(2);
		worker.emit({
			type: "response",
			response: {
				requestId: "s-2",
				verdict: { decision: "ALLOW", reasonCode: "OK", reason: "accepted" },
			},
		});
		expect((await second).status).toBe("response");
		expect(rig.workers).toHaveLength(1);
	});

	it("fails queued and future work after dispose", async () => {
		const rig = supervisorRig();
		const running = rig.supervisor.run(validateRequest("s-1"));
		const queued = rig.supervisor.run(validateRequest("s-2"));
		rig.supervisor.dispose();
		expect(await running).toEqual({ status: "failure", code: "DISPOSED" });
		expect(await queued).toEqual({ status: "failure", code: "DISPOSED" });
		expect(await rig.supervisor.run(validateRequest("s-3"))).toEqual({
			status: "failure",
			code: "DISPOSED",
		});
		expect(schemaWorker(rig).terminated).toBe(true);
	});

	it("fails when the worker cannot be constructed", async () => {
		const supervisor = createSchemaSupervisor({
			timers: new ManualTimers(),
			createWorker: () => {
				throw new Error("blocked");
			},
		});
		expect(await supervisor.run(validateRequest("s-1"))).toEqual({
			status: "failure",
			code: "WORKER_ERROR",
		});
	});

	it("rejects out-of-range deadlines and queue sizes", () => {
		const createWorker = () => new ScriptedWorker(SCHEMA_WORKER_URL);
		for (const options of [
			{ startupDeadlineMs: 0 },
			{ startupDeadlineMs: SCHEMA_STARTUP_DEADLINE_MS + 1 },
			{ workDeadlineMs: 9 },
			{ workDeadlineMs: SCHEMA_WORK_DEADLINE_MS + 1 },
			{ maxPending: 0 },
		]) {
			expect(() =>
				createSchemaSupervisor({ createWorker, ...options }),
			).toThrow(RangeError);
		}
	});

	it("round-trips through the real engine behind the worker handle contract", async () => {
		const supervisor = createSchemaSupervisor({
			timers: new ManualTimers(),
			createWorker: () => new EngineLoopback(SCHEMA_WORKER_URL),
		});
		const client = createSchemaClient(supervisor);
		const schema: JsonValue = {
			type: "object",
			properties: { n: { type: "integer", minimum: 1 } },
			required: ["n"],
		};
		const allowed = await client.validate(schema, { n: 2 });
		expect(allowed.decision).toBe("ALLOW");
		const denied = await client.validate(schema, { n: 0 });
		expect(denied.decision).toBe("DENY");
		expect(denied.reasonCode).toBe("INSTANCE_REJECTED");
	});
});
