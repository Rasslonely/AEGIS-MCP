/// <reference types="vite/client" />
/**
 * Browser worker module for the Crucible (execution unit 12-01,
 * SYSTEM_ARCHITECTURE v1.2).
 *
 * One module exports two typed branches. The build selects exactly one per
 * output file through a build-owned global, and no other input (URL, name,
 * origin, message) can choose a branch:
 * - `controller` answers the strict request union `INSPECT`, `RUN_FIXTURE`,
 *   `VERIFY` and `RESET`, and supervises the schema worker.
 * - `schema` answers shared schema-engine messages inside its own worker so
 *   a hostile schema can be terminated without touching the controller.
 *
 * Trust and safety rules:
 * - Raw `manifestText`, `receiptText` and the bundled fixture text go through
 *   the shared `parseBounded` before any artifact validation or JCS, so
 *   duplicate JSON keys never reach a validator.
 * - A receipt verifies only against the pinned SPKI that arrives in its own
 *   request field. A key embedded in the receipt is a schema violation.
 * - Fixtures are synthetic and always labelled so. Nothing here claims real
 *   interception.
 * - `RESET` clears only volatile counters. The bundled fixtures are inert
 *   build data and stay.
 * - The graph imports no `node:*` module, no host module and no secret.
 */
import {
	type Fixture,
	LIMITS,
	validateCatalogSnapshot,
	validateFixture,
	validateWorkerRequest,
	validateWorkerResponse,
	type WorkerRequest,
	type WorkerResponse,
} from "../../../packages/core/src/artifacts.js";
import {
	CanonicalError,
	canonicalBytes,
	parseBounded,
	sha256,
} from "../../../packages/core/src/canonical.js";
import type {
	Decision,
	JsonValue,
} from "../../../packages/core/src/contracts.js";
import {
	base64urlDecode,
	CryptoError,
	computeKeyId,
} from "../../../packages/core/src/crypto.js";
import {
	inspectCatalog,
	scanDecision,
	scanValue,
} from "../../../packages/core/src/scan.js";
import {
	createSchemaClient,
	createSchemaEngine,
	handleSchemaWorkerMessage,
	SCHEMA_MIN_WORK_DEADLINE_MS,
	SCHEMA_RUNNER_FAILURES,
	SCHEMA_STARTUP_DEADLINE_MS,
	SCHEMA_WORK_DEADLINE_MS,
	type SchemaRequest,
	type SchemaRunnerFailureCode,
	type SchemaRunnerResult,
	type SchemaWorkerRunner,
} from "../../../packages/core/src/schema.js";
import { verifyReceipt } from "../../../packages/core/src/verifier.js";
import scenariosText from "../../../packages/malicious-mcp-fixture/scenarios.json?raw";
import {
	createBrowserWorker,
	createDefaultTimers,
	SCHEMA_WORKER_URL,
	type TimerApi,
	type WorkerHandle,
} from "./bridge.js";

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

/** Inert scenario data, bundled as raw text. Its server is never imported. */
export const BUNDLED_FIXTURES_TEXT: string = scenariosText;

/** Reserved ID for a reply to a message that carries no usable request ID. */
export const PROTOCOL_VIOLATION_ID = "protocol-violation";

const MAX_FIXTURES = 64;
const MAX_REASON_CHARS = 400;
const MAX_FINDINGS_REPORTED = 20;
const MAX_NAMES_REPORTED = 100;
const MAX_QUEUED_SCHEMA_REQUESTS = 32;
const MAX_QUEUED_SCHEMA_REQUESTS_CEILING = 1024;
const NAME_KEY = "name";
const FIXTURE_DISCLAIMER =
	"Synthetic reproduction replayed in the browser. No real server, agent or network traffic was intercepted.";

const DECISION_RANK: Readonly<Record<Decision, number>> = {
	ALLOW: 0,
	QUARANTINE: 1,
	REQUIRE_APPROVAL: 2,
	DENY: 3,
};
const RUNNER_FAILURES: ReadonlySet<string> = new Set(SCHEMA_RUNNER_FAILURES);

/* ------------------------------------------------------------------ */
/* Small helpers                                                       */
/* ------------------------------------------------------------------ */

type JsonObject = { [key: string]: JsonValue };

function isJsonObject(value: JsonValue | undefined): value is JsonObject {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isObjectLike(value: unknown): value is { [key: string]: unknown } {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * ASCII-only copy of attacker-influenced text. Every other code point,
 * including invisible, bidirectional and lone surrogate units, is shown as
 * an escaped `\u{HEX}` so it can never reach a log or the page raw.
 */
function printable(text: string, maxChars: number): string {
	let out = "";
	for (const symbol of text) {
		const code = symbol.codePointAt(0) ?? 0;
		out +=
			code >= 0x20 && code <= 0x7e
				? symbol
				: `\\u{${code.toString(16).toUpperCase()}}`;
		if (out.length >= maxChars) {
			break;
		}
	}
	return out.slice(0, maxChars);
}

function errorCode(error: unknown): string {
	return error instanceof CanonicalError ? error.code : "UNKNOWN";
}

function worse(left: Decision, right: Decision): Decision {
	return DECISION_RANK[right] > DECISION_RANK[left] ? right : left;
}

function succeed(requestId: string, data: JsonValue): WorkerResponse {
	return { requestId, ok: true, data };
}

function fail(requestId: string, reason: string): WorkerResponse {
	return { requestId, ok: false, reason: printable(reason, MAX_REASON_CHARS) };
}

/** The request ID to answer under, or the reserved protocol-violation ID. */
function correlationId(message: unknown): string {
	if (isObjectLike(message)) {
		const descriptor = Object.getOwnPropertyDescriptor(message, "requestId");
		const candidate: unknown = descriptor?.value;
		if (
			typeof candidate === "string" &&
			candidate !== PROTOCOL_VIOLATION_ID &&
			validateWorkerResponse({ requestId: candidate, ok: false, reason: "" }).ok
		) {
			return candidate;
		}
	}
	return PROTOCOL_VIOLATION_ID;
}

/* ------------------------------------------------------------------ */
/* Schema worker supervisor                                            */
/* ------------------------------------------------------------------ */

export interface SchemaSupervisorOptions {
	readonly createWorker: (url: string) => WorkerHandle;
	readonly timers?: TimerApi;
	/** 1..SCHEMA_STARTUP_DEADLINE_MS. */
	readonly startupDeadlineMs?: number;
	/** SCHEMA_MIN_WORK_DEADLINE_MS..SCHEMA_WORK_DEADLINE_MS. */
	readonly workDeadlineMs?: number;
	/** Requests that may wait behind the running one. */
	readonly maxPending?: number;
}

export interface SchemaSupervisor extends SchemaWorkerRunner {
	dispose(): void;
}

interface SchemaJob {
	readonly request: SchemaRequest;
	readonly settle: (result: SchemaRunnerResult) => void;
}

function requireIntegerInRange(
	value: number,
	min: number,
	max: number,
	label: string,
): number {
	if (!Number.isInteger(value) || value < min || value > max) {
		throw new RangeError(`${label} is outside the supported range`);
	}
	return value;
}

function schemaFailure(code: SchemaRunnerFailureCode): SchemaRunnerResult {
	return { status: "failure", code };
}

function isReadyMessage(data: unknown): boolean {
	return (
		isObjectLike(data) &&
		data.type === "ready" &&
		Object.keys(data).length === 1
	);
}

/** The raw response object of a well-shaped response message, else null. */
function readSchemaResponse(
	data: unknown,
): { readonly requestId: string; readonly raw: unknown } | null {
	if (!isObjectLike(data) || data.type !== "response") {
		return null;
	}
	const raw = data.response;
	if (!isObjectLike(raw) || typeof raw.requestId !== "string") {
		return null;
	}
	return { requestId: raw.requestId, raw };
}

/**
 * Runs schema work in a dedicated worker, one request at a time. A worker
 * that misses its startup or work deadline, faults, or breaks the protocol is
 * terminated. A message from a terminated worker is discarded. A failure is a
 * result, never an allow.
 */
export function createSchemaSupervisor(
	options: SchemaSupervisorOptions,
): SchemaSupervisor {
	const startupMs = requireIntegerInRange(
		options.startupDeadlineMs ?? SCHEMA_STARTUP_DEADLINE_MS,
		1,
		SCHEMA_STARTUP_DEADLINE_MS,
		"startupDeadlineMs",
	);
	const workMs = requireIntegerInRange(
		options.workDeadlineMs ?? SCHEMA_WORK_DEADLINE_MS,
		SCHEMA_MIN_WORK_DEADLINE_MS,
		SCHEMA_WORK_DEADLINE_MS,
		"workDeadlineMs",
	);
	const maxPending = requireIntegerInRange(
		options.maxPending ?? MAX_QUEUED_SCHEMA_REQUESTS,
		1,
		MAX_QUEUED_SCHEMA_REQUESTS_CEILING,
		"maxPending",
	);
	const timers = options.timers ?? createDefaultTimers();

	const queue: SchemaJob[] = [];
	let active: SchemaJob | null = null;
	let worker: WorkerHandle | null = null;
	let ready = false;
	let generation = 0;
	let timerId: number | null = null;
	let disposed = false;

	function clearDeadline(): void {
		if (timerId !== null) {
			timers.clearTimer(timerId);
			timerId = null;
		}
	}

	/** Terminates the worker. Anything it sends later is stale. */
	function retire(): void {
		clearDeadline();
		generation += 1;
		ready = false;
		const current = worker;
		worker = null;
		if (current !== null) {
			current.terminate();
		}
	}

	function finishActive(result: SchemaRunnerResult): void {
		const job = active;
		active = null;
		clearDeadline();
		if (job !== null) {
			job.settle(result);
		}
	}

	function failActive(code: SchemaRunnerFailureCode): void {
		retire();
		finishActive(schemaFailure(code));
		pump();
	}

	function postActive(): void {
		const job = active;
		const target = worker;
		if (job === null || target === null) {
			return;
		}
		const owner = generation;
		timerId = timers.setTimer(() => {
			if (owner === generation) {
				failActive("WORK_TIMEOUT");
			}
		}, workMs);
		try {
			target.postMessage({ type: "request", request: job.request });
		} catch {
			failActive("WORKER_ERROR");
		}
	}

	function spawn(): boolean {
		let created: WorkerHandle;
		try {
			created = options.createWorker(SCHEMA_WORKER_URL);
		} catch {
			return false;
		}
		const owner = generation;
		worker = created;
		ready = false;
		created.onMessage((data) => {
			onMessage(owner, data);
		});
		created.onFault(() => {
			onFault(owner);
		});
		timerId = timers.setTimer(() => {
			if (owner === generation) {
				failActive("STARTUP_TIMEOUT");
			}
		}, startupMs);
		return true;
	}

	function protocolViolation(): void {
		if (active === null) {
			retire();
		} else {
			failActive("MALFORMED_RESPONSE");
		}
	}

	function onMessage(owner: number, data: unknown): void {
		if (owner !== generation) {
			return;
		}
		if (!ready) {
			if (!isReadyMessage(data)) {
				protocolViolation();
				return;
			}
			ready = true;
			clearDeadline();
			postActive();
			return;
		}
		const response = readSchemaResponse(data);
		if (
			response === null ||
			active === null ||
			response.requestId !== active.request.requestId
		) {
			protocolViolation();
			return;
		}
		finishActive({ status: "response", response: response.raw });
		pump();
	}

	function onFault(owner: number): void {
		if (owner !== generation) {
			return;
		}
		if (active === null) {
			retire();
		} else {
			failActive("WORKER_ERROR");
		}
	}

	function pump(): void {
		if (active !== null || disposed) {
			return;
		}
		const next = queue.shift();
		if (next === undefined) {
			return;
		}
		active = next;
		if (worker === null && !spawn()) {
			failActive("WORKER_ERROR");
			return;
		}
		if (ready) {
			postActive();
		}
	}

	return {
		run(request: SchemaRequest): Promise<SchemaRunnerResult> {
			return new Promise<SchemaRunnerResult>((resolve) => {
				if (disposed) {
					resolve(schemaFailure("DISPOSED"));
					return;
				}
				if (queue.length >= maxPending) {
					resolve(schemaFailure("QUEUE_FULL"));
					return;
				}
				queue.push({ request, settle: resolve });
				pump();
			});
		},
		dispose(): void {
			disposed = true;
			retire();
			finishActive(schemaFailure("DISPOSED"));
			for (const job of queue.splice(0)) {
				job.settle(schemaFailure("DISPOSED"));
			}
		},
	};
}

/* ------------------------------------------------------------------ */
/* Controller                                                          */
/* ------------------------------------------------------------------ */

export interface ControllerOptions {
	/** Raw scenario text. Parsed lazily with `parseBounded`. */
	readonly fixturesText: string;
	readonly schemaRunner: SchemaWorkerRunner;
}

export interface Controller {
	handle(message: unknown): Promise<WorkerResponse>;
}

type FixtureLoad =
	| { readonly ok: true; readonly byId: ReadonlyMap<string, Fixture> }
	| { readonly ok: false; readonly code: string };

function loadFixtures(text: string): FixtureLoad {
	let parsed: JsonValue;
	try {
		parsed = parseBounded(text, LIMITS.maxManifestBytes);
	} catch (error) {
		return { ok: false, code: errorCode(error) };
	}
	if (
		!Array.isArray(parsed) ||
		parsed.length === 0 ||
		parsed.length > MAX_FIXTURES
	) {
		return { ok: false, code: "SHAPE" };
	}
	const byId = new Map<string, Fixture>();
	for (const entry of parsed) {
		const checked = validateFixture(entry);
		if (!checked.ok) {
			return { ok: false, code: "SCHEMA" };
		}
		if (byId.has(checked.value.event_id)) {
			return { ok: false, code: "DUPLICATE_ID" };
		}
		byId.set(checked.value.event_id, checked.value);
	}
	return { ok: true, byId };
}

function stepKind(step: JsonValue): string {
	if (isJsonObject(step)) {
		for (const key of ["method", "kind"] as const) {
			const value = step[key];
			if (typeof value === "string") {
				return printable(value, 64);
			}
		}
	}
	return "message";
}

interface SchemaTarget {
	readonly label: string;
	readonly slot: "inputSchema" | "outputSchema";
	readonly schema: JsonValue;
}

function schemaTargets(tools: readonly JsonValue[]): SchemaTarget[] {
	const targets: SchemaTarget[] = [];
	for (const [index, tool] of tools.entries()) {
		if (!isJsonObject(tool)) {
			continue;
		}
		const toolName = tool[NAME_KEY];
		const label =
			typeof toolName === "string" && toolName.length <= LIMITS.maxId
				? printable(toolName, 128)
				: `~unnamed:/effectiveTools/${index}`;
		for (const slot of ["inputSchema", "outputSchema"] as const) {
			const schema = Object.hasOwn(tool, slot) ? tool[slot] : undefined;
			if (schema !== undefined) {
				targets.push({ label, slot, schema });
			}
		}
	}
	return targets;
}

type PinnedKeys =
	| { readonly ok: true; readonly record: Record<string, string> }
	| { readonly ok: false; readonly reason: string };

/** Maps a valid pinned SPKI to its key ID; an unusable pin is reported, never trusted. */
async function pinnedKeyRecord(
	pinnedSpkiBase64url: string,
): Promise<PinnedKeys> {
	try {
		const keyId = await computeKeyId(base64urlDecode(pinnedSpkiBase64url));
		return { ok: true, record: { [keyId]: pinnedSpkiBase64url } };
	} catch (error) {
		if (error instanceof CryptoError) {
			return {
				ok: false,
				reason: `PIN_REJECTED: ${printable(error.message, 128)}`,
			};
		}
		throw error;
	}
}

export function createController(options: ControllerOptions): Controller {
	const client = createSchemaClient(options.schemaRunner);
	let sequence = 0;
	let epoch = 0;
	let fixtures: FixtureLoad | null = null;

	/** Next volatile sequence number, or null when a reset intervened. */
	function advance(startedEpoch: number): number | null {
		if (startedEpoch !== epoch) {
			return null;
		}
		sequence += 1;
		return sequence;
	}

	const superseded = (id: string): WorkerResponse =>
		fail(id, "CANCELLED: a reset occurred while the request was running");

	async function inspect(
		id: string,
		manifestText: string,
	): Promise<WorkerResponse> {
		const startedEpoch = epoch;
		let parsed: JsonValue;
		try {
			parsed = parseBounded(manifestText, LIMITS.maxManifestBytes);
		} catch (error) {
			return fail(id, `MANIFEST_REJECTED: ${errorCode(error)}`);
		}
		const checked = validateCatalogSnapshot(parsed);
		if (!checked.ok) {
			return fail(id, `MANIFEST_INVALID: ${checked.reason}`);
		}
		const snapshot = checked.value;
		const scan = await inspectCatalog(snapshot);
		let decision = scanDecision(scan);

		const targets = schemaTargets(snapshot.effectiveTools);
		const schemaChecks: JsonValue[] = [];
		let schemaWorker = "OK";
		let uncheckedSchemas = 0;
		for (const [position, target] of targets.entries()) {
			const verdict = await client.compile(target.schema);
			schemaChecks.push({
				tool: target.label,
				slot: target.slot,
				decision: verdict.decision,
				reasonCode: verdict.reasonCode,
			});
			decision = worse(decision, verdict.decision);
			if (RUNNER_FAILURES.has(verdict.reasonCode)) {
				schemaWorker = `ABORTED:${verdict.reasonCode}`;
				uncheckedSchemas = targets.length - position - 1;
				break;
			}
		}

		const number = advance(startedEpoch);
		if (number === null) {
			return superseded(id);
		}
		return succeed(id, {
			serverId: printable(snapshot.serverId, 128),
			protocolVersion: snapshot.protocolVersion,
			toolCount: snapshot.effectiveTools.length,
			decision,
			sequence: number,
			findingCount: scan.findings.length,
			findings: scan.findings.slice(0, MAX_FINDINGS_REPORTED).map(
				(finding): JsonValue => ({
					severity: finding.severity,
					category: finding.category,
					pointer: printable(finding.pointer, 200),
					message: printable(finding.message, 200),
				}),
			),
			quarantinedNames: scan.quarantinedNames
				.slice(0, MAX_NAMES_REPORTED)
				.map((entry) => printable(entry, 128)),
			schemaChecks,
			schemaWorker,
			uncheckedSchemas,
		});
	}

	async function verify(
		id: string,
		receiptText: string,
		pinnedSpkiBase64url: string,
	): Promise<WorkerResponse> {
		let parsed: JsonValue;
		try {
			parsed = parseBounded(receiptText, LIMITS.maxReceiptBytes);
		} catch (error) {
			return fail(id, `RECEIPT_REJECTED: ${errorCode(error)}`);
		}
		const trusted = await pinnedKeyRecord(pinnedSpkiBase64url);
		const trustedKeys: Record<string, string> = trusted.ok
			? trusted.record
			: {};
		const report = await verifyReceipt(parsed, trustedKeys);
		return succeed(id, { report: { ...report } });
	}

	async function runFixture(
		id: string,
		fixtureId: string,
		seed: number,
	): Promise<WorkerResponse> {
		const startedEpoch = epoch;
		fixtures ??= loadFixtures(options.fixturesText);
		if (!fixtures.ok) {
			return fail(id, `FIXTURES_INVALID: ${fixtures.code}`);
		}
		const fixture = fixtures.byId.get(fixtureId);
		if (fixture === undefined) {
			return fail(id, "FIXTURE_UNKNOWN: no bundled fixture has that id");
		}
		const steps: JsonValue[] = [];
		for (const [index, step] of fixture.requestSequence.entries()) {
			const scanned = scanValue(step);
			steps.push({
				index,
				kind: stepKind(step),
				expectedDecision: fixture.expectedDecisions[index] ?? null,
				scannerDecision: scanDecision(scanned),
				findingCount: scanned.findings.length,
				digest: await sha256(canonicalBytes({ seed, index, step })),
			});
		}
		const number = advance(startedEpoch);
		if (number === null) {
			return superseded(id);
		}
		return succeed(id, {
			fixtureId: fixture.event_id,
			scenario: printable(fixture.scenario, 128),
			execution_mode: "SYNTHETIC_REPRODUCTION",
			is_real_interception: false,
			verification: fixture.verification,
			evidenceTier: fixture.evidenceTier,
			seed,
			sequence: number,
			disclaimer: FIXTURE_DISCLAIMER,
			steps,
		});
	}

	async function dispatch(
		id: string,
		request: WorkerRequest,
	): Promise<WorkerResponse> {
		switch (request.type) {
			case "INSPECT":
				return inspect(id, request.manifestText);
			case "VERIFY":
				return verify(id, request.receiptText, request.pinnedSpkiBase64url);
			case "RUN_FIXTURE":
				return runFixture(id, request.fixtureId, request.seed);
			case "RESET":
				epoch += 1;
				sequence = 0;
				return succeed(id, { reset: true, sequence: 0 });
		}
	}

	return {
		async handle(message: unknown): Promise<WorkerResponse> {
			const id = correlationId(message);
			const checked = validateWorkerRequest(message);
			if (!checked.ok) {
				return fail(id, `REQUEST_REJECTED: ${checked.reason}`);
			}
			let response: WorkerResponse;
			try {
				response = await dispatch(id, checked.value);
			} catch {
				return fail(id, "INTERNAL_ERROR: the request could not be completed");
			}
			return validateWorkerResponse(response).ok
				? response
				: fail(
						id,
						"RESPONSE_INVALID: the result was outside the response schema",
					);
		},
	};
}

/* ------------------------------------------------------------------ */
/* Branch selection and boot                                           */
/* ------------------------------------------------------------------ */

export type WorkerBranch = "controller" | "schema";

/** The slice of a dedicated worker global that the branches use. */
export interface WorkerScope {
	postMessage(message: unknown): void;
	addEventListener(
		type: "message",
		listener: (event: { readonly data: unknown }) => void,
	): void;
}

export interface BootOptions {
	readonly timers?: TimerApi;
	readonly createWorker?: (url: string) => WorkerHandle;
}

/**
 * Validates the build-owned branch value. `undefined` means the build chose
 * none (a plain import), and any other unknown value is a hard failure.
 */
export function selectWorkerBranch(value: unknown): WorkerBranch | null {
	if (value === undefined) {
		return null;
	}
	if (value === "controller" || value === "schema") {
		return value;
	}
	throw new Error("unknown worker branch");
}

/** Schema branch: announce readiness, then answer through the shared handler. */
export function startSchemaBranch(scope: WorkerScope): void {
	const engine = createSchemaEngine();
	scope.addEventListener("message", (event) => {
		scope.postMessage(handleSchemaWorkerMessage(engine, event.data));
	});
	scope.postMessage({ type: "ready" });
}

/** Controller branch: strict request union over a supervised schema worker. */
export function startControllerBranch(
	scope: WorkerScope,
	options: BootOptions = {},
): void {
	const supervisor = createSchemaSupervisor({
		createWorker: options.createWorker ?? createBrowserWorker,
		...(options.timers === undefined ? {} : { timers: options.timers }),
	});
	const controller = createController({
		fixturesText: BUNDLED_FIXTURES_TEXT,
		schemaRunner: supervisor,
	});
	scope.addEventListener("message", (event) => {
		void controller.handle(event.data).then((response) => {
			scope.postMessage(response);
		});
	});
}

export function bootWorker(
	scope: WorkerScope,
	branch: WorkerBranch,
	options: BootOptions,
): void {
	if (branch === "schema") {
		startSchemaBranch(scope);
		return;
	}
	startControllerBranch(scope, options);
}

function readBuildBranch(): unknown {
	return (globalThis as { __AEGIS_WORKER_BRANCH__?: unknown })
		.__AEGIS_WORKER_BRANCH__;
}

function bootFromBuildGlobal(): void {
	const selected = selectWorkerBranch(readBuildBranch());
	if (selected !== null) {
		bootWorker(self, selected, {});
	}
}

// Vite/Rolldown hoists static chunk imports ahead of entry statements; deferring
// via microtask ensures the build-owned global assignment completes before boot.
if (readBuildBranch() !== undefined) {
	bootFromBuildGlobal();
} else if (typeof queueMicrotask === "function") {
	queueMicrotask(bootFromBuildGlobal);
}
