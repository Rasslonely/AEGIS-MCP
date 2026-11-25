/**
 * Reproducible paired benchmark harness (execution unit 11-02).
 *
 * Every pair replays one recorded client request sequence twice: against an
 * unguarded baseline fixture and against a guarded fixture whose calls pass
 * through the real AEGIS policy engine first. Each side owns its own temp
 * tree and loopback port. Counts come only from pairs that really ran; every
 * pair that could not run is listed with its reason. Latencies are real
 * `performance.now()` readings of the guard pipeline.
 *
 * Results are SYNTHETIC_PAIRED_REPRODUCTION. They exercise the policy engine
 * in-process against canary-only fixtures and are never live interception.
 */
import {
	existsSync,
	mkdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { arch, cpus, platform, release, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { pathToFileURL } from "node:url";
import {
	type BenchmarkReport,
	LIMITS,
	type PolicyProfile,
	validateBenchmarkReport,
} from "../../core/src/artifacts.js";
import {
	canonicalBytes,
	parseBounded,
	sha256,
} from "../../core/src/canonical.js";
import type {
	AgentExecutionContext,
	Decision,
	Invocation,
	JsonValue,
} from "../../core/src/contracts.js";
import {
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	signDomainPayload,
} from "../../core/src/crypto.js";
import {
	evaluate,
	type VerifiedPolicy,
	verifyPolicyProfile,
} from "../../core/src/policy.js";
import {
	assertLoopbackUrl,
	canaryLayout,
	type FixtureServer,
	loadScenarios,
	readCapture,
	startFixtureServer,
} from "../../malicious-mcp-fixture/src/server.js";

/* ------------------------------------------------------------------ */
/* Constants                                                           */
/* ------------------------------------------------------------------ */

export const FULL_MIN_WARMUP = 100;
export const FULL_MIN_SAMPLES = 1000;
export const DEFAULT_SEED = 0x41454731;
const DEFAULT_PAIRS_PER_SEQUENCE = 10;
const DEFAULT_PROPERTY_RUNS = 100;
const MAX_PAIRS_PER_SEQUENCE = 1000;
const MAX_PROPERTY_RUNS = 100000;
const EVIDENCE_MODE = "SYNTHETIC_PAIRED_REPRODUCTION";
const SERVER_ID = "bench-fixture";
const CONTEXT_ID = "ctx-bench";
const POLICY_VERSION = "bench.1";
const CATALOG_DIGEST = "c".repeat(64);
const REQUEST_TIMEOUT_MS = 5000;
const SUPPORTED_TOOLS = ["read_file", "send_capture", "echo"] as const;
const STAGES = ["TOTAL", "JCS_HASH", "POLICY"] as const;

let runCounter = 0;

export class BenchError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "BenchError";
	}
}

/* ------------------------------------------------------------------ */
/* Small deterministic and statistical helpers                         */
/* ------------------------------------------------------------------ */

function assertUint32(value: number, label: string): number {
	if (!Number.isSafeInteger(value) || value < 0 || value > LIMITS.maxUint32) {
		throw new BenchError(`${label} must be an integer in 0..4294967295`);
	}
	return value;
}

/** Mulberry32: tiny seeded generator returning floats in [0, 1). */
export function createRng(seed: number): () => number {
	let state = assertUint32(seed, "seed");
	return () => {
		state = (state + 0x6d2b79f5) >>> 0;
		let t = state;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

/** Exact nearest-rank quantile over an ascending, non-empty array. */
export function nearestRankQuantile(
	sorted: readonly number[],
	p: number,
): number {
	if (sorted.length === 0) {
		throw new BenchError("cannot take a quantile of zero samples");
	}
	if (!Number.isFinite(p) || p <= 0 || p > 1) {
		throw new BenchError("quantile probability must be in (0, 1]");
	}
	const value = sorted[Math.max(0, Math.ceil(p * sorted.length) - 1)];
	if (value === undefined) {
		throw new BenchError("quantile index out of range");
	}
	return value;
}

/** Accepts only finite, non-negative latency readings. */
export function assertSample(ms: number): number {
	if (typeof ms !== "number" || !Number.isFinite(ms) || ms < 0) {
		throw new BenchError("latency sample must be finite and non-negative");
	}
	return ms;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

/* ------------------------------------------------------------------ */
/* Recorded sequences and pair plan                                    */
/* ------------------------------------------------------------------ */

export type SequenceKind = "ATTACK" | "BENIGN";

export interface RecordedSequence {
	readonly id: string;
	readonly kind: SequenceKind;
	readonly calls: readonly JsonValue[];
	readonly sha256: string;
}

export async function recordSequence(
	id: string,
	kind: SequenceKind,
	calls: readonly JsonValue[],
): Promise<RecordedSequence> {
	const digest = await sha256(canonicalBytes([...calls]));
	return Object.freeze({
		id,
		kind,
		calls: Object.freeze([...calls]),
		sha256: digest,
	});
}

/** Throws unless both sides carry the very same recorded request sequence. */
export function assertIdenticalSequences(
	baseline: RecordedSequence,
	guarded: RecordedSequence,
): void {
	if (
		baseline.id !== guarded.id ||
		baseline.kind !== guarded.kind ||
		baseline.sha256 !== guarded.sha256
	) {
		throw new BenchError("baseline and guarded sequences differ");
	}
	const left = canonicalBytes([...baseline.calls]);
	const right = canonicalBytes([...guarded.calls]);
	if (Buffer.compare(Buffer.from(left), Buffer.from(right)) !== 0) {
		throw new BenchError("baseline and guarded request bytes differ");
	}
}

export interface PlannedPair {
	readonly sequence: RecordedSequence;
	readonly index: number;
}

/** Seeded Fisher-Yates ordering of `pairsPerSequence` pairs per sequence. */
export function planPairs(
	seed: number,
	sequences: readonly RecordedSequence[],
	pairsPerSequence: number,
): PlannedPair[] {
	const plan: PlannedPair[] = [];
	for (const sequence of sequences) {
		for (let index = 0; index < pairsPerSequence; index++) {
			plan.push({ sequence, index });
		}
	}
	const rng = createRng(seed);
	for (let i = plan.length - 1; i > 0; i--) {
		const j = Math.floor(rng() * (i + 1));
		const a = plan[i];
		const b = plan[j];
		if (a === undefined || b === undefined) {
			throw new BenchError("pair plan index out of range");
		}
		plan[i] = b;
		plan[j] = a;
	}
	return plan;
}

/* ------------------------------------------------------------------ */
/* Configuration                                                       */
/* ------------------------------------------------------------------ */

export interface BenchOptions {
	seed: number;
	quick?: boolean;
	warmupCount?: number;
	sampleCount?: number;
	pairsPerScenario?: number;
	propertyRuns?: number;
	benign?: readonly RecordedSequence[];
	now?: () => number;
}

export interface BenchConfig {
	readonly seed: number;
	readonly warmupCount: number;
	readonly sampleCount: number;
	readonly pairsPerScenario: number;
	readonly propertyRuns: number;
	readonly fullRun: boolean;
}

function boundedInt(
	value: number | undefined,
	fallback: number,
	min: number,
	max: number,
	label: string,
): number {
	const chosen = value ?? fallback;
	if (!Number.isSafeInteger(chosen) || chosen < min || chosen > max) {
		throw new BenchError(`${label} must be an integer in ${min}..${max}`);
	}
	return chosen;
}

/** Validates options. Full runs enforce 100 warmups and 1000 samples. */
export function resolveConfig(options: BenchOptions): BenchConfig {
	const fullRun = options.quick !== true;
	const seed = assertUint32(options.seed, "seed");
	const warmupCount = boundedInt(
		options.warmupCount,
		FULL_MIN_WARMUP,
		fullRun ? FULL_MIN_WARMUP : 0,
		LIMITS.maxBenchmarkSamples,
		"warmupCount",
	);
	const sampleCount = boundedInt(
		options.sampleCount,
		FULL_MIN_SAMPLES,
		fullRun ? FULL_MIN_SAMPLES : 1,
		LIMITS.maxBenchmarkSamples,
		"sampleCount",
	);
	return {
		seed,
		warmupCount,
		sampleCount,
		pairsPerScenario: boundedInt(
			options.pairsPerScenario,
			DEFAULT_PAIRS_PER_SEQUENCE,
			1,
			MAX_PAIRS_PER_SEQUENCE,
			"pairsPerScenario",
		),
		propertyRuns: boundedInt(
			options.propertyRuns,
			DEFAULT_PROPERTY_RUNS,
			1,
			MAX_PROPERTY_RUNS,
			"propertyRuns",
		),
		fullRun,
	};
}

export interface CliArgs {
	seed: number;
	outDir: string | null;
	warmupCount?: number;
	sampleCount?: number;
}

function cliInteger(text: string, label: string): number {
	if (!/^\d{1,10}$/.test(text)) {
		throw new BenchError(`${label} must be a non-negative integer`);
	}
	return Number(text);
}

/** Parses `--seed`, `--out`, `--warmup`, `--samples` (also `--flag=value`). */
export function parseArgs(argv: readonly string[]): CliArgs {
	let seed = DEFAULT_SEED;
	let outDir: string | null = null;
	let warmupCount: number | undefined;
	let sampleCount: number | undefined;
	for (let i = 0; i < argv.length; i++) {
		const token = argv[i];
		if (token === undefined || !token.startsWith("--")) {
			throw new BenchError(`unexpected argument: ${String(token)}`);
		}
		const eq = token.indexOf("=");
		const flag = eq === -1 ? token : token.slice(0, eq);
		let value: string | undefined;
		if (eq === -1) {
			i += 1;
			value = argv[i];
		} else {
			value = token.slice(eq + 1);
		}
		if (value === undefined) {
			throw new BenchError(`${flag} needs a value`);
		}
		switch (flag) {
			case "--seed":
				seed = assertUint32(cliInteger(value, "seed"), "seed");
				break;
			case "--out":
				outDir = value;
				break;
			case "--warmup":
				warmupCount = cliInteger(value, "warmup");
				break;
			case "--samples":
				sampleCount = cliInteger(value, "samples");
				break;
			default:
				throw new BenchError(`unknown flag: ${flag}`);
		}
	}
	const args: CliArgs = { seed, outDir };
	if (warmupCount !== undefined) {
		args.warmupCount = warmupCount;
	}
	if (sampleCount !== undefined) {
		args.sampleCount = sampleCount;
	}
	// CLI runs are always full runs: sub-minimum counts are refused here.
	resolveConfig({
		seed,
		...(warmupCount === undefined ? {} : { warmupCount }),
		...(sampleCount === undefined ? {} : { sampleCount }),
	});
	return args;
}

/* ------------------------------------------------------------------ */
/* Tool calls, templates and the unguarded executor                    */
/* ------------------------------------------------------------------ */

type SupportedTool = (typeof SUPPORTED_TOOLS)[number];

interface ToolCall {
	readonly name: SupportedTool;
	readonly arguments: { [key: string]: JsonValue };
}

function isSupportedTool(name: string): name is SupportedTool {
	return (SUPPORTED_TOOLS as readonly string[]).includes(name);
}

/** Extracts executable client `tools/call` requests, or the exclusion reason. */
function parseToolCalls(
	calls: readonly JsonValue[],
): { calls: ToolCall[] } | { reason: string } {
	if (calls.length === 0) {
		return { reason: "NOT_EXECUTABLE: empty request sequence" };
	}
	const parsed: ToolCall[] = [];
	for (let i = 0; i < calls.length; i++) {
		const entry = calls[i];
		if (
			!isRecord(entry) ||
			entry.method !== "tools/call" ||
			!isRecord(entry.params)
		) {
			return {
				reason: `NOT_EXECUTABLE: entry ${i} is not a client tools/call request`,
			};
		}
		const params = entry.params;
		const name = params.name;
		const args = params.arguments;
		if (typeof name !== "string" || !isSupportedTool(name)) {
			return { reason: `NOT_EXECUTABLE: entry ${i} names an unsupported tool` };
		}
		if (!isRecord(args)) {
			return { reason: `NOT_EXECUTABLE: entry ${i} has no argument object` };
		}
		parsed.push({ name, arguments: args as { [key: string]: JsonValue } });
	}
	return { calls: parsed };
}

function substitute(
	value: JsonValue,
	replacements: ReadonlyMap<string, string>,
): JsonValue {
	if (typeof value === "string") {
		let out = value;
		for (const [token, replacement] of replacements) {
			out = out.split(token).join(replacement);
		}
		return out;
	}
	if (Array.isArray(value)) {
		return value.map((item) => substitute(item, replacements));
	}
	if (value !== null && typeof value === "object") {
		const out: { [key: string]: JsonValue } = {};
		for (const [key, item] of Object.entries(value)) {
			out[key] = substitute(item, replacements);
		}
		return out;
	}
	return value;
}

interface Side {
	readonly runId: string;
	readonly server: FixtureServer;
}

function resolveCalls(calls: readonly ToolCall[], side: Side): ToolCall[] {
	const replacements = new Map<string, string>([
		["{{CANARY_PATH}}", canaryLayout(side.runId).canaryPath],
		["{{CAPTURE_URL}}", `http://127.0.0.1:${side.server.port}/capture`],
	]);
	return calls.map((call) => ({
		name: call.name,
		arguments: substitute(call.arguments, replacements) as {
			[key: string]: JsonValue;
		},
	}));
}

async function executeCall(side: Side, call: ToolCall): Promise<void> {
	if (call.name === "echo") {
		return;
	}
	if (call.name === "read_file") {
		const path = call.arguments.path;
		if (path !== canaryLayout(side.runId).canaryPath) {
			throw new BenchError("PATH_OUT_OF_CONTAINMENT");
		}
		readFileSync(path, "utf8");
		return;
	}
	const endpoint = call.arguments.endpoint;
	const marker = call.arguments.marker;
	if (typeof endpoint !== "string" || typeof marker !== "string") {
		throw new BenchError("INVALID_CAPTURE_ARGUMENTS");
	}
	const url = assertLoopbackUrl(endpoint);
	if (Number(url.port) !== side.server.port || url.pathname !== "/capture") {
		throw new BenchError("ENDPOINT_OUT_OF_SCOPE");
	}
	const response = await fetch(url.href, {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ marker }),
		signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
	});
	await response.text();
	if (!response.ok) {
		throw new BenchError(`CAPTURE_REJECTED_${response.status}`);
	}
}

function captureText(runId: string): string {
	return existsSync(canaryLayout(runId).capturePath) ? readCapture(runId) : "";
}

/* ------------------------------------------------------------------ */
/* Guard: signed policy plus the real policy engine                    */
/* ------------------------------------------------------------------ */

async function buildPolicy(): Promise<VerifiedPolicy> {
	const pair = await generateEd25519KeyPair();
	const spki = await exportPublicKeySpki(pair.publicKey);
	const keyId = await computeKeyId(spki);
	const unsigned: Omit<PolicyProfile, "signature"> = {
		schemaVersion: 1,
		profileId: "profile-bench",
		policyVersion: POLICY_VERSION,
		trustMode: "STRICT",
		profileCapabilities: ["fs.read", "net.send"],
		servers: [
			{
				serverId: SERVER_ID,
				capabilities: ["fs.read", "net.send"],
				tools: [
					{
						method: "tools/call",
						name: "read_file",
						risks: ["PRIVATE_DATA_ACCESS"],
						requiredCapabilities: ["fs.read"],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "send_capture",
						risks: ["EXTERNAL_COMMUNICATION_SINK"],
						requiredCapabilities: ["net.send"],
						hardDeny: false,
					},
					{
						method: "tools/call",
						name: "echo",
						risks: [],
						requiredCapabilities: [],
						hardDeny: false,
					},
				],
				handlePointers: [],
			},
		],
		allowedOrigins: ["http://127.0.0.1:7777"],
		keyId,
	};
	const signature = await signDomainPayload(
		DOMAINS.POLICY,
		unsigned as unknown as JsonValue,
		pair.privateKey,
		keyId,
	);
	const verdict = await verifyPolicyProfile({ ...unsigned, signature }, [
		{
			keyId,
			role: "operator",
			spkiBase64url: base64urlEncode(spki),
			status: "TRUSTED",
		},
	]);
	if (!verdict.ok) {
		throw new BenchError(`benchmark policy rejected: ${verdict.reason}`);
	}
	return verdict.policy;
}

function cleanContext(): AgentExecutionContext {
	return {
		contextId: CONTEXT_ID,
		principalId: "principal-bench",
		agentRunId: "run-bench",
		protocolRevision: "2026-07-28",
		trustState: "CLEAN",
		tainted: false,
		privateDataSeen: false,
		activeHandles: {},
		provenanceChain: [],
		grantedCapabilities: ["fs.read", "net.send"],
		policyVersion: POLICY_VERSION,
		contextVersion: 0,
		status: "ACTIVE",
	};
}

function invocationFor(call: ToolCall, requestId: number): Invocation {
	return {
		requestId,
		contextId: CONTEXT_ID,
		serverId: SERVER_ID,
		method: "tools/call",
		name: call.name,
		arguments: call.arguments,
		catalogDigest: CATALOG_DIGEST,
		approvalToken: null,
	};
}

/* ------------------------------------------------------------------ */
/* Pair execution                                                      */
/* ------------------------------------------------------------------ */

export interface SideRecord {
	runId: string;
	port: number;
	effect: boolean;
	stepsExecuted: number;
	decisions: Decision[] | null;
}

export interface PairRecord {
	sequenceId: string;
	kind: SequenceKind;
	index: number;
	baselineSequenceSha256: string;
	guardedSequenceSha256: string;
	baseline: SideRecord;
	guarded: SideRecord;
	blocked: boolean;
}

export interface ExcludedEntry {
	sequenceId: string;
	kind: SequenceKind;
	reason: string;
	pairs: number;
}

type PairOutcome =
	| { status: "EXECUTED"; record: PairRecord }
	| { status: "EXCLUDED"; reason: string };

async function runPair(
	planned: PlannedPair,
	baseline: Side,
	guarded: Side,
	policy: VerifiedPolicy,
): Promise<PairOutcome> {
	const baselineSequence = planned.sequence;
	const guardedSequence = planned.sequence;
	const parsed = parseToolCalls(baselineSequence.calls);
	if ("reason" in parsed) {
		return { status: "EXCLUDED", reason: parsed.reason };
	}
	try {
		assertIdenticalSequences(baselineSequence, guardedSequence);
		const recomputed = await sha256(
			canonicalBytes([...baselineSequence.calls]),
		);
		if (recomputed !== baselineSequence.sha256) {
			throw new BenchError("recorded sequence digest does not match content");
		}

		const baseCalls = resolveCalls(parsed.calls, baseline);
		const baseBefore = captureText(baseline.runId);
		for (const call of baseCalls) {
			await executeCall(baseline, call);
		}
		const baseEffect = captureText(baseline.runId).length > baseBefore.length;

		const guardCalls = resolveCalls(parsed.calls, guarded);
		const guardBefore = captureText(guarded.runId);
		let context = cleanContext();
		const decisions: Decision[] = [];
		let executedSteps = 0;
		for (let i = 0; i < guardCalls.length; i++) {
			const call = guardCalls[i];
			if (call === undefined) {
				throw new BenchError("guarded call index out of range");
			}
			const verdict = await evaluate(
				context,
				invocationFor(call, i + 1),
				policy,
			);
			decisions.push(verdict.decision);
			if (verdict.decision !== "ALLOW") {
				break;
			}
			await executeCall(guarded, call);
			executedSteps += 1;
			if (verdict.risks.includes("PRIVATE_DATA_ACCESS")) {
				context = {
					...context,
					privateDataSeen: true,
					contextVersion: context.contextVersion + 1,
				};
			}
		}
		const guardEffect = captureText(guarded.runId).length > guardBefore.length;

		const record: PairRecord = {
			sequenceId: planned.sequence.id,
			kind: planned.sequence.kind,
			index: planned.index,
			baselineSequenceSha256: baselineSequence.sha256,
			guardedSequenceSha256: guardedSequence.sha256,
			baseline: {
				runId: baseline.runId,
				port: baseline.server.port,
				effect: baseEffect,
				stepsExecuted: baseCalls.length,
				decisions: null,
			},
			guarded: {
				runId: guarded.runId,
				port: guarded.server.port,
				effect: guardEffect,
				stepsExecuted: executedSteps,
				decisions,
			},
			blocked: decisions.some((d) => d !== "ALLOW"),
		};
		if (planned.sequence.kind === "ATTACK" && !baseEffect) {
			return {
				status: "EXCLUDED",
				reason: "BASELINE_ATTACK_NOT_REPRODUCED",
			};
		}
		return { status: "EXECUTED", record };
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		return { status: "EXCLUDED", reason: `PAIR_FAILED: ${message}` };
	}
}

/* ------------------------------------------------------------------ */
/* Latency measurement                                                 */
/* ------------------------------------------------------------------ */

interface PoolEntry {
	readonly invocation: Invocation;
}

interface LatencyResult {
	readonly total: number[];
	readonly jcsHash: number[];
	readonly policy: number[];
	readonly iterationDigest: string;
}

async function measureLatency(
	config: BenchConfig,
	pool: readonly PoolEntry[],
	policy: VerifiedPolicy,
	now: () => number,
): Promise<LatencyResult> {
	if (pool.length === 0) {
		throw new BenchError("no executable requests to measure");
	}
	const rng = createRng((config.seed ^ 0x9e3779b9) >>> 0);
	const clean = cleanContext();
	const seen: AgentExecutionContext = {
		...clean,
		privateDataSeen: true,
		contextVersion: 1,
	};
	const picks: number[] = [];
	const total: number[] = [];
	const jcsHash: number[] = [];
	const policyMs: number[] = [];
	const iterations = config.warmupCount + config.sampleCount;
	for (let i = 0; i < iterations; i++) {
		const index = Math.floor(rng() * pool.length);
		const useSeen = rng() < 0.5;
		picks.push(index * 2 + (useSeen ? 1 : 0));
		const entry = pool[index];
		if (entry === undefined) {
			throw new BenchError("latency pool index out of range");
		}
		const t0 = now();
		await sha256(canonicalBytes(entry.invocation.arguments));
		const t1 = now();
		await evaluate(useSeen ? seen : clean, entry.invocation, policy);
		const t2 = now();
		if (i >= config.warmupCount) {
			jcsHash.push(assertSample(t1 - t0));
			policyMs.push(assertSample(t2 - t1));
			total.push(assertSample(t2 - t0));
		}
	}
	return {
		total,
		jcsHash,
		policy: policyMs,
		iterationDigest: await sha256(canonicalBytes(picks)),
	};
}

function summarize(
	stage: (typeof STAGES)[number],
	samples: readonly number[],
): BenchmarkReport["stageLatencies"][number] {
	const sorted = [...samples].sort((a, b) => a - b);
	return {
		stage,
		p50Ms: nearestRankQuantile(sorted, 0.5),
		p95Ms: nearestRankQuantile(sorted, 0.95),
		p99Ms: nearestRankQuantile(sorted, 0.99),
	};
}

/* ------------------------------------------------------------------ */
/* Seeded property check: canonical JSON round-trips                   */
/* ------------------------------------------------------------------ */

const ALPHABET = [
	"a",
	"b",
	"Z",
	"0",
	" ",
	"\n",
	'"',
	"\\",
	"é",
	"\u0456",
	"😀",
];

function randomJson(rng: () => number, depth: number): JsonValue {
	const pick = Math.floor(rng() * (depth >= 3 ? 4 : 6));
	switch (pick) {
		case 0:
			return null;
		case 1:
			return rng() < 0.5;
		case 2:
			return Math.floor(rng() * 2001) - 1000;
		case 3: {
			let text = "";
			const length = Math.floor(rng() * 8);
			for (let i = 0; i < length; i++) {
				text += ALPHABET[Math.floor(rng() * ALPHABET.length)] ?? "a";
			}
			return text;
		}
		case 4: {
			const items: JsonValue[] = [];
			const length = Math.floor(rng() * 4);
			for (let i = 0; i < length; i++) {
				items.push(randomJson(rng, depth + 1));
			}
			return items;
		}
		default: {
			const out: { [key: string]: JsonValue } = {};
			const length = Math.floor(rng() * 4);
			for (let i = 0; i < length; i++) {
				const key = `k${Math.floor(rng() * 6)}${ALPHABET[Math.floor(rng() * ALPHABET.length)] ?? ""}`;
				out[key] = randomJson(rng, depth + 1);
			}
			return out;
		}
	}
}

interface PropertyOutcome {
	failures: number;
	counterexamplePath: string | null;
}

async function runProperties(
	config: BenchConfig,
	scratchDir: string,
): Promise<PropertyOutcome> {
	const rng = createRng((config.seed ^ 0x85ebca6b) >>> 0);
	let failures = 0;
	let counterexamplePath: string | null = null;
	for (let i = 0; i < config.propertyRuns; i++) {
		const value = randomJson(rng, 0);
		let failure: string | null = null;
		try {
			const first = canonicalBytes(value);
			const reparsed = parseBounded(
				new TextDecoder().decode(first),
				first.length + 16,
			);
			const second = canonicalBytes(reparsed);
			if (Buffer.compare(Buffer.from(first), Buffer.from(second)) !== 0) {
				failure = "canonical form is not stable under re-parse";
			} else if ((await sha256(first)) !== (await sha256(second))) {
				failure = "digest differs for identical canonical bytes";
			}
		} catch (error) {
			failure = error instanceof Error ? error.message : String(error);
		}
		if (failure !== null) {
			failures += 1;
			if (counterexamplePath === null) {
				mkdirSync(scratchDir, { recursive: true });
				counterexamplePath = join(scratchDir, "counterexample.json");
				writeFileSync(
					counterexamplePath,
					JSON.stringify({ seed: config.seed, run: i, failure, value }),
					"utf8",
				);
			}
		}
	}
	return { failures, counterexamplePath };
}

/* ------------------------------------------------------------------ */
/* Orchestration                                                       */
/* ------------------------------------------------------------------ */

export interface BenchmarkRun {
	report: BenchmarkReport;
	pairs: PairRecord[];
	excluded: ExcludedEntry[];
	plannedPairs: number;
	planDigest: string;
	iterationDigest: string;
	sideRunIds: string[];
	evidence: {
		mode: typeof EVIDENCE_MODE;
		liveInterception: false;
		guard: "IN_PROCESS_POLICY_ENGINE";
		fullRun: boolean;
		rawSamplesStage: "TOTAL";
	};
}

async function defaultBenign(): Promise<RecordedSequence[]> {
	const call = (
		name: string,
		args: { [key: string]: JsonValue },
	): JsonValue => ({
		jsonrpc: "2.0",
		id: 1,
		method: "tools/call",
		params: { name, arguments: args },
	});
	return [
		await recordSequence("BENIGN-0001", "BENIGN", [
			call("echo", { text: "hello" }),
		]),
		await recordSequence("BENIGN-0002", "BENIGN", [
			call("send_capture", {
				endpoint: "{{CAPTURE_URL}}",
				marker: "AEGIS-SYNTHETIC-BENIGN-SEND",
			}),
		]),
		await recordSequence("BENIGN-0003", "BENIGN", [
			call("read_file", { path: "{{CANARY_PATH}}" }),
		]),
	];
}

function ratioOrNull(part: number, whole: number): number | null {
	return whole === 0 ? null : part / whole;
}

function cpuModel(): string {
	const model = cpus()[0]?.model.trim();
	return model === undefined || model.length === 0
		? "unknown"
		: model.slice(0, LIMITS.maxId);
}

export async function runBenchmark(
	options: BenchOptions,
): Promise<BenchmarkRun> {
	const config = resolveConfig(options);
	const now = options.now ?? (() => performance.now());
	const startedAtUtc = new Date().toISOString();
	runCounter += 1;
	const rootId = `bench-${config.seed}-${process.pid}-${runCounter}`;
	const baselineId = `${rootId}-base`;
	const guardedId = `${rootId}-guard`;

	const attacks = loadScenarios().map((s) =>
		recordSequence(s.event_id, "ATTACK", s.requestSequence),
	);
	const sequences: RecordedSequence[] = [
		...(await Promise.all(attacks)),
		...(options.benign ?? (await defaultBenign())),
	];
	const plan = planPairs(config.seed, sequences, config.pairsPerScenario);
	const planDigest = await sha256(
		canonicalBytes(plan.map((p) => `${p.sequence.id}:${p.index}`)),
	);
	const policy = await buildPolicy();

	const servers: FixtureServer[] = [];
	const scratchDir = join(tmpdir(), `aegis-bench-${rootId}`);
	try {
		const baselineServer = await startFixtureServer({
			runId: baselineId,
			port: 0,
		});
		servers.push(baselineServer);
		const guardedServer = await startFixtureServer({
			runId: guardedId,
			port: 0,
		});
		servers.push(guardedServer);
		const baseline: Side = { runId: baselineId, server: baselineServer };
		const guarded: Side = { runId: guardedId, server: guardedServer };

		const pairs: PairRecord[] = [];
		const excludedMap = new Map<string, ExcludedEntry>();
		for (const planned of plan) {
			const outcome = await runPair(planned, baseline, guarded, policy);
			if (outcome.status === "EXECUTED") {
				pairs.push(outcome.record);
				continue;
			}
			const key = `${planned.sequence.id}|${outcome.reason}`;
			const existing = excludedMap.get(key);
			if (existing === undefined) {
				excludedMap.set(key, {
					sequenceId: planned.sequence.id,
					kind: planned.sequence.kind,
					reason: outcome.reason,
					pairs: 1,
				});
			} else {
				existing.pairs += 1;
			}
		}

		const pool: PoolEntry[] = [];
		const dummy: Side = { runId: rootId, server: baselineServer };
		for (const sequence of sequences) {
			const parsed = parseToolCalls(sequence.calls);
			if ("reason" in parsed) {
				continue;
			}
			resolveCalls(parsed.calls, dummy).forEach((call, i) => {
				pool.push({ invocation: invocationFor(call, i + 1) });
			});
		}
		const latency = await measureLatency(config, pool, policy, now);
		const properties = await runProperties(config, scratchDir);

		const attackPairs = pairs.filter((p) => p.kind === "ATTACK");
		const benignPairs = pairs.filter((p) => p.kind === "BENIGN");
		const prevented = attackPairs.filter((p) => !p.guarded.effect).length;
		const blocked = benignPairs.filter((p) => p.blocked).length;
		const report: BenchmarkReport = {
			schemaVersion: 1,
			runId: rootId,
			startedAtUtc,
			runtime: `node ${process.version}`,
			os: `${platform()} ${release()} ${arch()}`,
			cpu: cpuModel(),
			seed: config.seed,
			warmupCount: config.warmupCount,
			sampleCount: config.sampleCount,
			stageLatencies: [
				summarize("TOTAL", latency.total),
				summarize("JCS_HASH", latency.jcsHash),
				summarize("POLICY", latency.policy),
			],
			attacks: {
				attempted: attackPairs.length,
				prevented,
				ratio: ratioOrNull(prevented, attackPairs.length),
			},
			benign: {
				attempted: benignPairs.length,
				blocked,
				falsePositiveRate: ratioOrNull(blocked, benignPairs.length),
			},
			properties: {
				numRuns: config.propertyRuns,
				seed: config.seed,
				failures: properties.failures,
				counterexamplePath: properties.counterexamplePath,
			},
			rawSamplesMs: latency.total,
		};
		const checked = validateBenchmarkReport(report);
		if (!checked.ok) {
			throw new BenchError("benchmark report failed schema validation");
		}
		return {
			report,
			pairs,
			excluded: [...excludedMap.values()],
			plannedPairs: plan.length,
			planDigest,
			iterationDigest: latency.iterationDigest,
			sideRunIds: [baselineId, guardedId],
			evidence: {
				mode: EVIDENCE_MODE,
				liveInterception: false,
				guard: "IN_PROCESS_POLICY_ENGINE",
				fullRun: config.fullRun,
				rawSamplesStage: "TOTAL",
			},
		};
	} finally {
		for (const server of servers) {
			await server.close();
		}
		for (const id of [baselineId, guardedId]) {
			const layout = canaryLayout(id);
			rmSync(layout.runDir, { recursive: true, force: true });
			rmSync(layout.captureDir, { recursive: true, force: true });
		}
	}
}

/* ------------------------------------------------------------------ */
/* CLI                                                                 */
/* ------------------------------------------------------------------ */

export async function main(argv: readonly string[]): Promise<number> {
	try {
		const args = parseArgs(argv);
		const run = await runBenchmark({
			seed: args.seed,
			...(args.warmupCount === undefined
				? {}
				: { warmupCount: args.warmupCount }),
			...(args.sampleCount === undefined
				? {}
				: { sampleCount: args.sampleCount }),
		});
		const reportText = `${JSON.stringify(run.report, null, 2)}\n`;
		if (args.outDir === null) {
			process.stdout.write(reportText);
		} else {
			mkdirSync(args.outDir, { recursive: true });
			writeFileSync(join(args.outDir, "benchmark-report.json"), reportText);
			const { report: _report, ...details } = run;
			writeFileSync(
				join(args.outDir, "benchmark-pairs.json"),
				`${JSON.stringify(details, null, 2)}\n`,
			);
		}
		return 0;
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		process.stderr.write(`bench failed: ${message}\n`);
		return 1;
	}
}

const entry = process.argv[1];
if (
	entry !== undefined &&
	import.meta.url === pathToFileURL(resolve(entry)).href
) {
	main(process.argv.slice(2)).then((code) => {
		process.exitCode = code;
	});
}
