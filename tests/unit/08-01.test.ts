import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
	bindHandle,
	CONTEXT_LIMITS,
	type ContextAuditEvent,
	type ContextDeps,
	type ContextEventSink,
	type ContextFailure,
	type ContextInit,
	type ContextOutcome,
	type ContextRepository,
	type ContextSuccess,
	createContext,
	type ExternalExposure,
	exposeExternal,
	grantCapabilities,
	handleKey,
	markPrivateDataSeen,
	mintUuidV7,
	type ProvenanceOrigin,
	type RandomBytes,
	requireApproval,
	resolveHandle,
	resumeContext,
	revokeCapabilities,
	settleApproval,
	uuidV7TimestampMs,
} from "../../packages/core/src/context.js";
import type {
	AgentExecutionContext,
	Clock,
} from "../../packages/core/src/contracts.js";

const START = "2026-03-01T12:00:00.000Z";
const START_MS = Date.parse(START);
const MINUTE = 60_000;
const UUID_V7 =
	/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SOURCE_URL = new URL(
	"../../packages/core/src/context.ts",
	import.meta.url,
);

/* ------------------------------------------------------------------ */
/* Injected collaborators: real implementations, no module mocking      */
/* ------------------------------------------------------------------ */

interface TestClock extends Clock {
	set(ms: number): void;
	advance(ms: number): void;
}

function makeClock(startMs: number): TestClock {
	let wall = startMs;
	let mono = 1000;
	return {
		nowUtc: () => new Date(wall).toISOString(),
		monotonicMs: () => mono,
		set(ms) {
			wall = ms;
		},
		advance(ms) {
			wall += ms;
			mono += ms;
		},
	};
}

function makeRandom(): RandomBytes {
	let state = 7;
	return (length) => {
		const out = new Uint8Array(length);
		for (let i = 0; i < length; i += 1) {
			state = (Math.imul(state, 1103515245) + 12345) >>> 0;
			out[i] = state >>> 24;
		}
		return out;
	};
}

class CodedError extends Error {
	readonly code: string;
	constructor(code: string, message: string) {
		super(message);
		this.code = code;
	}
}

interface SaveRecord {
	expectedVersion: number;
	next: AgentExecutionContext;
}

interface RepositoryControl {
	repository: ContextRepository;
	contexts: Map<string, AgentExecutionContext>;
	saves: SaveRecord[];
	created: AgentExecutionContext[];
	conflicts: number;
	alwaysConflict: boolean;
	armLoadBarrier(parties: number): void;
}

function makeRepository(): RepositoryControl {
	const contexts = new Map<string, AgentExecutionContext>();
	const saves: SaveRecord[] = [];
	const created: AgentExecutionContext[] = [];
	let barrier: {
		remaining: number;
		release: () => void;
		open: Promise<void>;
	} | null = null;
	const control: RepositoryControl = {
		contexts,
		saves,
		created,
		conflicts: 0,
		alwaysConflict: false,
		armLoadBarrier(parties) {
			let release: () => void = () => undefined;
			const open = new Promise<void>((resolve) => {
				release = resolve;
			});
			barrier = { remaining: parties, release, open };
		},
		repository: {
			async createContext(context) {
				if (contexts.has(context.contextId)) {
					throw new CodedError("CONTEXT_CONFLICT", "context already exists");
				}
				contexts.set(context.contextId, structuredClone(context));
				created.push(structuredClone(context));
			},
			async loadContext(contextId) {
				const gate = barrier;
				if (gate !== null) {
					gate.remaining -= 1;
					if (gate.remaining === 0) {
						barrier = null;
						gate.release();
					}
					await gate.open;
				}
				const found = contexts.get(contextId);
				if (found === undefined) {
					throw new CodedError("CONTEXT_NOT_FOUND", "context does not exist");
				}
				return structuredClone(found);
			},
			async saveContext(next, expectedVersion) {
				const current = contexts.get(next.contextId);
				if (current === undefined) {
					throw new CodedError("CONTEXT_NOT_FOUND", "context does not exist");
				}
				if (
					control.alwaysConflict ||
					current.contextVersion !== expectedVersion ||
					next.contextVersion !== expectedVersion + 1
				) {
					control.conflicts += 1;
					throw new CodedError("CONTEXT_CONFLICT", "context version is stale");
				}
				if (
					(next.tainted && next.trustState === "CLEAN") ||
					(!next.tainted && next.trustState === "TAINTED_EXTERNAL")
				) {
					throw new CodedError("CONTEXT_INVALID", "trust state mismatch");
				}
				if (
					next.principalId !== current.principalId ||
					next.agentRunId !== current.agentRunId ||
					(current.tainted && !next.tainted) ||
					(current.privateDataSeen && !next.privateDataSeen)
				) {
					throw new CodedError("CONTEXT_TRANSITION", "illegal transition");
				}
				saves.push({ expectedVersion, next: structuredClone(next) });
				contexts.set(next.contextId, structuredClone(next));
			},
			async commitIntent() {},
			async completeOperation() {},
			async consumeApproval() {
				return false;
			},
			async appendEvent() {},
		},
	};
	return control;
}

interface SinkRecord {
	event: ContextAuditEvent;
	savesSeen: number;
}

interface SinkControl {
	sink: ContextEventSink;
	records: SinkRecord[];
	failKinds: Set<string>;
	kinds(): string[];
}

function makeSink(repo: RepositoryControl): SinkControl {
	const records: SinkRecord[] = [];
	const failKinds = new Set<string>();
	return {
		records,
		failKinds,
		kinds: () => records.map((r) => r.event.kind),
		sink: {
			async record(event) {
				if (failKinds.has(event.kind)) {
					throw new Error("sink offline");
				}
				records.push({ event, savesSeen: repo.saves.length });
			},
		},
	};
}

interface Harness {
	clock: TestClock;
	repo: RepositoryControl;
	sinkControl: SinkControl;
	deps: ContextDeps;
}

function harness(): Harness {
	const clock = makeClock(START_MS);
	const repo = makeRepository();
	const sinkControl = makeSink(repo);
	return {
		clock,
		repo,
		sinkControl,
		deps: {
			clock,
			random: makeRandom(),
			repository: repo.repository,
			sink: sinkControl.sink,
		},
	};
}

const INIT: ContextInit = {
	principalId: "principal-1",
	protocolRevision: "2026-07-28",
	policyVersion: "policy-1",
	grantedCapabilities: ["fs.read"],
	origin: "TRUSTED_LOCAL",
};

function success<T>(outcome: ContextOutcome<T>): ContextSuccess<T> {
	if (!outcome.ok) {
		throw new Error(`expected success, got ${outcome.code}: ${outcome.reason}`);
	}
	return outcome;
}

function failure<T>(outcome: ContextOutcome<T>): ContextFailure {
	if (outcome.ok) {
		throw new Error("expected failure, got success");
	}
	return outcome;
}

async function start(
	h: Harness,
	init: Partial<ContextInit> = {},
): Promise<AgentExecutionContext> {
	return success(await createContext(h.deps, { ...INIT, ...init })).context;
}

function stored(h: Harness, contextId: string): AgentExecutionContext {
	const found = h.repo.contexts.get(contextId);
	if (found === undefined) {
		throw new Error("context missing from repository");
	}
	return found;
}

function exposure(
	n: number,
	origin: ProvenanceOrigin = "EXTERNAL",
): ExternalExposure {
	return {
		sourceServerId: "server-a",
		mcpMethod: "tools/call",
		mcpName: "fetch",
		traceparent: null,
		bytes: new TextEncoder().encode(`payload-${n}`),
		origin,
	};
}

function digestOf(n: number): string {
	return createHash("sha256").update(`payload-${n}`).digest("hex");
}

function handleRequest(n: number, serverId = "server-a") {
	return {
		serverId,
		pointer: `/handles/${n}`,
		valueSha256: createHash("sha256").update(`value-${n}`).digest("hex"),
	};
}

async function expose(
	h: Harness,
	contextId: string,
	n: number,
	origin: ProvenanceOrigin = "EXTERNAL",
) {
	return exposeExternal(h.deps, contextId, exposure(n, origin), () => n);
}

/* ------------------------------------------------------------------ */
/* Host-minted UUIDv7 identifiers                                       */
/* ------------------------------------------------------------------ */

describe("08-01 UUIDv7 minting", () => {
	it("lays out RFC 9562 version 7 with the injected clock and randomness", () => {
		const clock = makeClock(START_MS);
		const id = mintUuidV7(clock, (length) => new Uint8Array(length));
		const hexMs = START_MS.toString(16).padStart(12, "0");
		expect(id).toBe(
			`${hexMs.slice(0, 8)}-${hexMs.slice(8)}-7000-8000-000000000000`,
		);
		expect(uuidV7TimestampMs(id)).toBe(START_MS);
	});

	it("sets version and variant bits over all-ones randomness", () => {
		const id = mintUuidV7(makeClock(START_MS), (length) =>
			new Uint8Array(length).fill(0xff),
		);
		expect(id).toMatch(UUID_V7);
		expect(id.slice(14, 15)).toBe("7");
		expect(id.slice(19, 20)).toBe("b");
		expect(id.endsWith("ffffffffffff")).toBe(true);
	});

	it("produces distinct valid ids from real secure randomness", () => {
		const clock = makeClock(START_MS);
		const secure: RandomBytes = (length) =>
			globalThis.crypto.getRandomValues(new Uint8Array(length));
		const ids = new Set(
			Array.from({ length: 64 }, () => mintUuidV7(clock, secure)),
		);
		expect(ids.size).toBe(64);
		for (const id of ids) {
			expect(id).toMatch(UUID_V7);
		}
	});

	it("rejects a short entropy source and an unrepresentable clock", () => {
		expect(() =>
			mintUuidV7(makeClock(START_MS), () => new Uint8Array(3)),
		).toThrow(RangeError);
		const broken: Clock = { nowUtc: () => "not-a-time", monotonicMs: () => 0 };
		expect(() => mintUuidV7(broken, makeRandom())).toThrow(RangeError);
		const preEpoch = makeClock(-1);
		expect(() => mintUuidV7(preEpoch, makeRandom())).toThrow(RangeError);
	});

	it("extracts timestamps only from version 7 identifiers", () => {
		expect(
			uuidV7TimestampMs("123e4567-e89b-12d3-a456-426614174000"),
		).toBeNull();
		expect(uuidV7TimestampMs("not-a-uuid")).toBeNull();
		expect(uuidV7TimestampMs("")).toBeNull();
	});
});

/* ------------------------------------------------------------------ */
/* Context schema and creation                                          */
/* ------------------------------------------------------------------ */

describe("08-01 context creation", () => {
	it("persists the full schema with host-minted ids and version 1", async () => {
		const h = harness();
		const context = await start(h);
		expect(Object.keys(context).sort()).toEqual(
			[
				"activeHandles",
				"agentRunId",
				"contextId",
				"contextVersion",
				"grantedCapabilities",
				"policyVersion",
				"principalId",
				"privateDataSeen",
				"protocolRevision",
				"provenanceChain",
				"status",
				"tainted",
				"trustState",
			].sort(),
		);
		expect(context.contextId).toMatch(UUID_V7);
		expect(context.agentRunId).toMatch(UUID_V7);
		expect(context.contextId).not.toBe(context.agentRunId);
		expect(uuidV7TimestampMs(context.contextId)).toBe(START_MS);
		expect(context).toMatchObject({
			principalId: "principal-1",
			protocolRevision: "2026-07-28",
			policyVersion: "policy-1",
			grantedCapabilities: ["fs.read"],
			activeHandles: {},
			provenanceChain: [],
			privateDataSeen: false,
			contextVersion: 1,
			status: "ACTIVE",
		});
		expect(h.repo.created).toEqual([context]);
		expect(h.sinkControl.kinds()).toEqual(["CONTEXT_CREATED"]);
	});

	it("ignores any client-chosen identifiers", async () => {
		const h = harness();
		const hostile = {
			...INIT,
			contextId: "client-chosen-context",
			agentRunId: "client-chosen-run",
		} as ContextInit;
		const context = success(await createContext(h.deps, hostile)).context;
		expect(context.contextId).toMatch(UUID_V7);
		expect(context.agentRunId).toMatch(UUID_V7);
	});

	it("starts tainted for unknown provenance and clean only for trusted-local", async () => {
		const trusted = await start(harness(), { origin: "TRUSTED_LOCAL" });
		expect(trusted).toMatchObject({ tainted: false, trustState: "CLEAN" });
		for (const origin of ["UNKNOWN", "EXTERNAL"] as const) {
			const context = await start(harness(), { origin });
			expect(context).toMatchObject({
				tainted: true,
				trustState: "TAINTED_EXTERNAL",
			});
		}
		const garbage = await start(harness(), {
			origin: undefined as unknown as ProvenanceOrigin,
		});
		expect(garbage.tainted).toBe(true);
		const wrongCase = await start(harness(), {
			origin: "trusted_local" as unknown as ProvenanceOrigin,
		});
		expect(wrongCase.tainted).toBe(true);
	});

	it("validates every field before anything is persisted", async () => {
		const h = harness();
		const bad: Partial<ContextInit>[] = [
			{ principalId: "" },
			{ principalId: "p".repeat(257) },
			{ principalId: "\ud800" },
			{ policyVersion: "" },
			{ protocolRevision: "1999-01-01" as ContextInit["protocolRevision"] },
			{ grantedCapabilities: [""] },
			{ grantedCapabilities: ["a", "a"] },
			{
				grantedCapabilities: Array.from({ length: 257 }, (_, i) => `cap-${i}`),
			},
		];
		for (const override of bad) {
			const outcome = await createContext(h.deps, { ...INIT, ...override });
			expect(failure(outcome).code).toBe("INVALID_INPUT");
		}
		expect(h.repo.created).toHaveLength(0);
		expect(h.sinkControl.records).toHaveLength(0);
	});

	it("rejects a degenerate entropy source that repeats an identifier", async () => {
		const h = harness();
		const constant: RandomBytes = (length) => new Uint8Array(length).fill(9);
		const deps: ContextDeps = { ...h.deps, random: constant };
		const outcome = await createContext(deps, INIT);
		expect(failure(outcome).code).toBe("CONTEXT_INVALID");
		expect(h.repo.created).toHaveLength(0);
	});
});

/* ------------------------------------------------------------------ */
/* Taint before exposure, monotonic taint                               */
/* ------------------------------------------------------------------ */

describe("08-01 external exposure", () => {
	it("persists taint before the callback receives any bytes", async () => {
		const h = harness();
		const context = await start(h);
		const observed: AgentExecutionContext[] = [];
		const delivered: string[] = [];
		const outcome = await exposeExternal(
			h.deps,
			context.contextId,
			exposure(1),
			(bytes) => {
				observed.push(structuredClone(stored(h, context.contextId)));
				delivered.push(new TextDecoder().decode(bytes));
				return "released";
			},
		);
		expect(success(outcome).value).toBe("released");
		expect(delivered).toEqual(["payload-1"]);
		expect(observed).toHaveLength(1);
		expect(observed[0]).toMatchObject({
			tainted: true,
			trustState: "TAINTED_EXTERNAL",
			contextVersion: 2,
		});
		expect(observed[0]?.provenanceChain).toHaveLength(1);
		expect(h.sinkControl.kinds()).toEqual([
			"CONTEXT_CREATED",
			"TAINT_RAISED",
			"EXTERNAL_EXPOSURE",
		]);
	});

	it("records host-computed provenance for the exact bytes", async () => {
		const h = harness();
		const context = await start(h);
		h.clock.advance(5 * MINUTE);
		const next = success(await expose(h, context.contextId, 7)).context;
		expect(next.provenanceChain).toEqual([
			{
				sourceServerId: "server-a",
				mcpMethod: "tools/call",
				mcpName: "fetch",
				traceparent: null,
				payloadSha256: digestOf(7),
				observedAtUtc: new Date(START_MS + 5 * MINUTE).toISOString(),
			},
		]);
	});

	it("never calls back when taint cannot be persisted", async () => {
		const h = harness();
		const context = await start(h);
		h.repo.alwaysConflict = true;
		let calls = 0;
		const outcome = await exposeExternal(
			h.deps,
			context.contextId,
			exposure(1),
			() => {
				calls += 1;
			},
		);
		expect(failure(outcome).code).toBe("CONTEXT_CONFLICT");
		expect(calls).toBe(0);
		expect(stored(h, context.contextId).tainted).toBe(false);
	});

	it("keeps trusted-local exposure clean while still recording it", async () => {
		const h = harness();
		const context = await start(h);
		const next = success(
			await expose(h, context.contextId, 1, "TRUSTED_LOCAL"),
		).context;
		expect(next).toMatchObject({ tainted: false, trustState: "CLEAN" });
		expect(next.provenanceChain).toHaveLength(1);
		expect(next.contextVersion).toBe(2);
	});

	it("treats unknown or malformed origins as external", async () => {
		const h = harness();
		const context = await start(h);
		const hostile = {
			...exposure(1),
			origin: "LOCAL-ISH" as unknown as ProvenanceOrigin,
		};
		const outcome = await exposeExternal(
			h.deps,
			context.contextId,
			hostile,
			() => "x",
		);
		expect(success(outcome).context.tainted).toBe(true);
	});

	it("rejects malformed exposures before persisting", async () => {
		const h = harness();
		const context = await start(h);
		const bad: ExternalExposure[] = [
			{ ...exposure(1), sourceServerId: "" },
			{ ...exposure(1), mcpMethod: "m".repeat(257) },
			{ ...exposure(1), mcpName: "" },
			{ ...exposure(1), traceparent: "00-bad" },
			{ ...exposure(1), bytes: "text" as unknown as Uint8Array },
		];
		for (const candidate of bad) {
			let calls = 0;
			const outcome = await exposeExternal(
				h.deps,
				context.contextId,
				candidate,
				() => {
					calls += 1;
				},
			);
			expect(failure(outcome).code).toBe("INVALID_INPUT");
			expect(calls).toBe(0);
		}
		expect(h.repo.saves).toHaveLength(0);
	});

	it("accepts a well-formed traceparent and optional tool name", async () => {
		const h = harness();
		const context = await start(h);
		const traceparent =
			"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01";
		const outcome = await exposeExternal(
			h.deps,
			context.contextId,
			{ ...exposure(2), mcpName: null, traceparent },
			() => 1,
		);
		expect(success(outcome).context.provenanceChain[0]).toMatchObject({
			mcpName: null,
			traceparent,
		});
	});

	it("serialises two simultaneous exposures through version retries", async () => {
		const h = harness();
		const context = await start(h);
		h.repo.armLoadBarrier(2);
		let delivered = 0;
		const release = () => {
			delivered += 1;
		};
		const [a, b] = await Promise.all([
			exposeExternal(h.deps, context.contextId, exposure(1), release),
			exposeExternal(h.deps, context.contextId, exposure(2), release),
		]);
		success(a);
		success(b);
		expect(delivered).toBe(2);
		expect(h.repo.conflicts).toBe(1);
		const final = stored(h, context.contextId);
		expect(final.contextVersion).toBe(3);
		expect(final.tainted).toBe(true);
		expect(final.provenanceChain.map((r) => r.payloadSha256).sort()).toEqual(
			[digestOf(1), digestOf(2)].sort(),
		);
		const kinds = h.sinkControl.kinds();
		expect(kinds.filter((k) => k === "TAINT_RAISED")).toHaveLength(1);
		expect(kinds.filter((k) => k === "EXTERNAL_EXPOSURE")).toHaveLength(2);
	});

	it("gives up after bounded retries on a persistent conflict", async () => {
		const h = harness();
		const context = await start(h);
		h.repo.alwaysConflict = true;
		const outcome = await expose(h, context.contextId, 1);
		expect(failure(outcome).code).toBe("CONTEXT_CONFLICT");
		expect(h.repo.conflicts).toBe(CONTEXT_LIMITS.maxSaveAttempts);
	});

	it("withholds bytes when the post-commit audit sink fails, keeping taint", async () => {
		const h = harness();
		const context = await start(h);
		h.sinkControl.failKinds.add("EXTERNAL_EXPOSURE");
		let calls = 0;
		const outcome = await exposeExternal(
			h.deps,
			context.contextId,
			exposure(1),
			() => {
				calls += 1;
			},
		);
		const failed = failure(outcome);
		expect(failed.code).toBe("AUDIT_SINK_FAILED");
		expect(failed.context?.tainted).toBe(true);
		expect(calls).toBe(0);
		expect(stored(h, context.contextId).tainted).toBe(true);
	});

	it("propagates a callback error after the taint is already durable", async () => {
		const h = harness();
		const context = await start(h);
		await expect(
			exposeExternal(h.deps, context.contextId, exposure(1), () => {
				throw new Error("consumer failed");
			}),
		).rejects.toThrow("consumer failed");
		expect(stored(h, context.contextId).tainted).toBe(true);
	});
});

describe("08-01 monotonic taint", () => {
	it("approval never clears taint or private-data flags", async () => {
		const h = harness();
		const context = await start(h);
		await expose(h, context.contextId, 1);
		success(await markPrivateDataSeen(h.deps, context.contextId));
		const required = success(await requireApproval(h.deps, context.contextId));
		expect(required.context.trustState).toBe("REQUIRES_APPROVAL");
		expect(required.context.tainted).toBe(true);
		const settled = success(await settleApproval(h.deps, context.contextId));
		expect(settled.context).toMatchObject({
			tainted: true,
			privateDataSeen: true,
			trustState: "TAINTED_EXTERNAL",
		});
		const again = success(
			await expose(h, context.contextId, 2, "TRUSTED_LOCAL"),
		);
		expect(again.context).toMatchObject({
			tainted: true,
			trustState: "TAINTED_EXTERNAL",
		});
	});

	it("keeps REQUIRES_APPROVAL when new external data arrives mid-approval", async () => {
		const h = harness();
		const context = await start(h);
		success(await requireApproval(h.deps, context.contextId));
		const next = success(await expose(h, context.contextId, 1)).context;
		expect(next).toMatchObject({
			tainted: true,
			trustState: "REQUIRES_APPROVAL",
		});
	});

	it("returns a clean context to CLEAN after approval", async () => {
		const h = harness();
		const context = await start(h);
		success(await requireApproval(h.deps, context.contextId));
		const settled = success(await settleApproval(h.deps, context.contextId));
		expect(settled.context).toMatchObject({
			tainted: false,
			trustState: "CLEAN",
		});
	});

	it("treats settling without a pending approval as unchanged", async () => {
		const h = harness();
		const context = await start(h);
		const outcome = success(await settleApproval(h.deps, context.contextId));
		expect(outcome.context.contextVersion).toBe(1);
		expect(h.repo.saves).toHaveLength(0);
	});

	it("marks private data seen once and never resets it", async () => {
		const h = harness();
		const context = await start(h);
		const first = success(await markPrivateDataSeen(h.deps, context.contextId));
		expect(first.context).toMatchObject({
			privateDataSeen: true,
			contextVersion: 2,
		});
		const second = success(
			await markPrivateDataSeen(h.deps, context.contextId),
		);
		expect(second.context.contextVersion).toBe(2);
		expect(
			h.sinkControl.kinds().filter((k) => k === "PRIVATE_DATA_SEEN"),
		).toHaveLength(1);
	});
});

/* ------------------------------------------------------------------ */
/* Provenance bound with audit references                               */
/* ------------------------------------------------------------------ */

describe("08-01 provenance bound", () => {
	it("holds at 128 inline records and rolls the oldest into audit references", async () => {
		const h = harness();
		const context = await start(h);
		for (let n = 1; n <= 130; n += 1) {
			success(await expose(h, context.contextId, n));
		}
		const final = stored(h, context.contextId);
		expect(final.provenanceChain).toHaveLength(128);
		expect(final.provenanceChain[0]?.payloadSha256).toBe(digestOf(3));
		expect(final.provenanceChain[127]?.payloadSha256).toBe(digestOf(130));
		expect(final.tainted).toBe(true);
		expect(final.trustState).toBe("TAINTED_EXTERNAL");
		const rolled = h.sinkControl.records.filter(
			(r) => r.event.kind === "PROVENANCE_ROLLED",
		);
		expect(rolled).toHaveLength(2);
		expect(
			rolled.flatMap((r) => r.event.provenance.map((p) => p.payloadSha256)),
		).toEqual([digestOf(1), digestOf(2)]);
		expect(CONTEXT_LIMITS.maxInlineProvenance).toBe(128);
	});

	it("writes the audit reference before the evicting save commits", async () => {
		const h = harness();
		const context = await start(h);
		for (let n = 1; n <= 129; n += 1) {
			success(await expose(h, context.contextId, n));
		}
		const rolled = h.sinkControl.records.filter(
			(r) => r.event.kind === "PROVENANCE_ROLLED",
		);
		expect(rolled).toHaveLength(1);
		expect(rolled[0]?.savesSeen).toBe(128);
		expect(rolled[0]?.event.contextVersion).toBe(130);
		expect(h.repo.saves).toHaveLength(129);
	});

	it("refuses to evict when the audit reference cannot be written", async () => {
		const h = harness();
		const context = await start(h);
		for (let n = 1; n <= 128; n += 1) {
			success(await expose(h, context.contextId, n));
		}
		h.sinkControl.failKinds.add("PROVENANCE_ROLLED");
		let calls = 0;
		const outcome = await exposeExternal(
			h.deps,
			context.contextId,
			exposure(129),
			() => {
				calls += 1;
			},
		);
		expect(failure(outcome).code).toBe("AUDIT_SINK_FAILED");
		expect(calls).toBe(0);
		expect(h.repo.saves).toHaveLength(128);
		expect(stored(h, context.contextId).provenanceChain[0]?.payloadSha256).toBe(
			digestOf(1),
		);
	});
});

/* ------------------------------------------------------------------ */
/* Handles                                                              */
/* ------------------------------------------------------------------ */

describe("08-01 handles", () => {
	it("binds with a 30 minute expiry and a server-qualified key", async () => {
		const h = harness();
		const context = await start(h);
		const request = handleRequest(1);
		const next = success(
			await bindHandle(h.deps, context.contextId, request),
		).context;
		const key = handleKey(request.serverId, request.pointer);
		expect(Object.keys(next.activeHandles)).toEqual([key]);
		expect(next.activeHandles[key]).toEqual({
			serverId: "server-a",
			valueSha256: request.valueSha256,
			expiresAtUtc: new Date(START_MS + 30 * MINUTE).toISOString(),
		});
		expect(CONTEXT_LIMITS.handleTtlMs).toBe(1_800_000);
		expect(next.contextVersion).toBe(2);
		expect(handleKey("a#b", "/x")).not.toBe(handleKey("a", "#b/x"));
	});

	it("rejects malformed handle requests", async () => {
		const h = harness();
		const context = await start(h);
		const bad = [
			{ ...handleRequest(1), serverId: "" },
			{ ...handleRequest(1), pointer: "no-slash" },
			{ ...handleRequest(1), pointer: "" },
			{ ...handleRequest(1), valueSha256: "ABC" },
			{ ...handleRequest(1), pointer: `/${"p".repeat(1100)}` },
		];
		for (const request of bad) {
			const outcome = await bindHandle(h.deps, context.contextId, request);
			expect(failure(outcome).code).toBe("INVALID_INPUT");
		}
		expect(h.repo.saves).toHaveLength(0);
	});

	it("caps active handles at 128 and still allows rebinding an existing key", async () => {
		const h = harness();
		const context = await start(h);
		for (let n = 0; n < 128; n += 1) {
			success(await bindHandle(h.deps, context.contextId, handleRequest(n)));
		}
		const over = await bindHandle(
			h.deps,
			context.contextId,
			handleRequest(128),
		);
		expect(failure(over).code).toBe("HANDLE_LIMIT");
		expect(
			Object.keys(stored(h, context.contextId).activeHandles),
		).toHaveLength(128);
		const rebound = await bindHandle(
			h.deps,
			context.contextId,
			handleRequest(5),
		);
		expect(success(rebound).context.contextVersion).toBe(130);
	});

	it("prunes expired handles to make room and audits the expiry", async () => {
		const h = harness();
		const context = await start(h);
		for (let n = 0; n < 128; n += 1) {
			success(await bindHandle(h.deps, context.contextId, handleRequest(n)));
		}
		h.clock.advance(30 * MINUTE);
		const next = success(
			await bindHandle(h.deps, context.contextId, handleRequest(500)),
		).context;
		expect(Object.keys(next.activeHandles)).toEqual([
			handleKey("server-a", "/handles/500"),
		]);
		expect(h.sinkControl.kinds()).toContain("HANDLES_EXPIRED");
	});

	it("resolves a live handle without mutating state", async () => {
		const h = harness();
		const context = await start(h);
		const request = handleRequest(1);
		success(await bindHandle(h.deps, context.contextId, request));
		const resolved = success(
			await resolveHandle(h.deps, context.contextId, request),
		);
		expect(resolved.value.serverId).toBe("server-a");
		expect(resolved.context.contextVersion).toBe(2);
		expect(h.repo.saves).toHaveLength(1);
	});

	it("expires a handle exactly at 30 minutes and persists the removal", async () => {
		const h = harness();
		const context = await start(h);
		const request = handleRequest(1);
		success(await bindHandle(h.deps, context.contextId, request));
		h.clock.advance(30 * MINUTE - 1);
		success(await resolveHandle(h.deps, context.contextId, request));
		h.clock.advance(1);
		const expired = await resolveHandle(h.deps, context.contextId, request);
		const failed = failure(expired);
		expect(failed.code).toBe("HANDLE_EXPIRED");
		expect(failed.context?.activeHandles).toEqual({});
		expect(stored(h, context.contextId).activeHandles).toEqual({});
		expect(stored(h, context.contextId).contextVersion).toBe(3);
		const replay = await resolveHandle(h.deps, context.contextId, request);
		expect(failure(replay).code).toBe("HANDLE_NOT_FOUND");
	});

	it("rejects replay of a handle value on another server", async () => {
		const h = harness();
		const context = await start(h);
		const request = handleRequest(1, "server-a");
		success(await bindHandle(h.deps, context.contextId, request));
		const stolen = { ...request, serverId: "server-b" };
		const outcome = await resolveHandle(h.deps, context.contextId, stolen);
		expect(failure(outcome).code).toBe("HANDLE_SERVER_MISMATCH");
		const otherPointer = { ...stolen, pointer: "/elsewhere" };
		expect(
			failure(await resolveHandle(h.deps, context.contextId, otherPointer))
				.code,
		).toBe("HANDLE_SERVER_MISMATCH");
	});

	it("rejects a different value for a live handle key", async () => {
		const h = harness();
		const context = await start(h);
		const request = handleRequest(1);
		success(await bindHandle(h.deps, context.contextId, request));
		const forged = { ...request, valueSha256: "0".repeat(64) };
		const outcome = await resolveHandle(h.deps, context.contextId, forged);
		expect(failure(outcome).code).toBe("HANDLE_VALUE_MISMATCH");
	});

	it("reports an unknown handle as not found", async () => {
		const h = harness();
		const context = await start(h);
		const outcome = await resolveHandle(
			h.deps,
			context.contextId,
			handleRequest(9),
		);
		expect(failure(outcome).code).toBe("HANDLE_NOT_FOUND");
	});
});

/* ------------------------------------------------------------------ */
/* Authorization mutations and optimistic versions                      */
/* ------------------------------------------------------------------ */

describe("08-01 context versions", () => {
	it("raises the version by exactly one per authorization mutation", async () => {
		const h = harness();
		const context = await start(h);
		const id = context.contextId;
		const steps: Array<() => Promise<ContextOutcome<unknown>>> = [
			() => grantCapabilities(h.deps, id, ["net.fetch"]),
			() => revokeCapabilities(h.deps, id, ["fs.read"]),
			() => markPrivateDataSeen(h.deps, id),
			() => requireApproval(h.deps, id),
			() => settleApproval(h.deps, id),
			() => bindHandle(h.deps, id, handleRequest(1)),
			() => expose(h, id, 1),
		];
		let expected = 1;
		for (const step of steps) {
			const outcome = success(await step());
			expected += 1;
			expect(outcome.context.contextVersion).toBe(expected);
			expect(stored(h, id).contextVersion).toBe(expected);
		}
		expect(h.repo.saves.map((s) => s.expectedVersion)).toEqual([
			1, 2, 3, 4, 5, 6, 7,
		]);
		expect(stored(h, id).grantedCapabilities).toEqual(["net.fetch"]);
	});

	it("leaves the version alone when a mutation changes nothing", async () => {
		const h = harness();
		const context = await start(h);
		const id = context.contextId;
		expect(
			success(await grantCapabilities(h.deps, id, ["fs.read"])).context
				.contextVersion,
		).toBe(1);
		expect(
			success(await revokeCapabilities(h.deps, id, ["absent"])).context
				.contextVersion,
		).toBe(1);
		expect(h.repo.saves).toHaveLength(0);
	});

	it("validates capability lists before persisting", async () => {
		const h = harness();
		const context = await start(h);
		const id = context.contextId;
		const tooMany = Array.from({ length: 256 }, (_, i) => `cap-${i}`);
		expect(failure(await grantCapabilities(h.deps, id, [""])).code).toBe(
			"INVALID_INPUT",
		);
		expect(failure(await grantCapabilities(h.deps, id, tooMany)).code).toBe(
			"INVALID_INPUT",
		);
		expect(
			failure(await revokeCapabilities(h.deps, id, ["x".repeat(257)])).code,
		).toBe("INVALID_INPUT");
		expect(h.repo.saves).toHaveLength(0);
	});

	it("rejects a stale compare-and-save without changing stored state", async () => {
		const h = harness();
		const context = await start(h);
		h.repo.alwaysConflict = true;
		const before = structuredClone(stored(h, context.contextId));
		const outcome = await grantCapabilities(h.deps, context.contextId, [
			"net.fetch",
		]);
		expect(failure(outcome).code).toBe("CONTEXT_CONFLICT");
		expect(stored(h, context.contextId)).toEqual(before);
	});

	it("recovers from one lost race by re-reading and re-applying", async () => {
		const h = harness();
		const context = await start(h);
		h.repo.armLoadBarrier(2);
		const [a, b] = await Promise.all([
			grantCapabilities(h.deps, context.contextId, ["cap-a"]),
			grantCapabilities(h.deps, context.contextId, ["cap-b"]),
		]);
		success(a);
		success(b);
		const final = stored(h, context.contextId);
		expect(final.contextVersion).toBe(3);
		expect([...final.grantedCapabilities].sort()).toEqual([
			"cap-a",
			"cap-b",
			"fs.read",
		]);
	});

	it("reports an unknown context without writing", async () => {
		const h = harness();
		const missing = mintUuidV7(h.clock, makeRandom());
		const outcome = await resumeContext(h.deps, missing);
		expect(failure(outcome).code).toBe("CONTEXT_NOT_FOUND");
		expect(h.repo.saves).toHaveLength(0);
	});

	it("rejects a stored context whose id is not a host-minted UUIDv7", async () => {
		const h = harness();
		const context = await start(h);
		const legacy: AgentExecutionContext = {
			...context,
			contextId: "legacy-context",
		};
		h.repo.contexts.set(legacy.contextId, legacy);
		const outcome = await expose(h, "legacy-context", 1);
		expect(failure(outcome).code).toBe("CONTEXT_INVALID");
		expect(h.repo.saves).toHaveLength(0);
	});

	it("rejects a persisted context that violates the trust invariants", async () => {
		const h = harness();
		const context = await start(h);
		h.repo.contexts.set(context.contextId, {
			...context,
			tainted: true,
			trustState: "CLEAN",
		});
		const outcome = await grantCapabilities(h.deps, context.contextId, ["x"]);
		expect(failure(outcome).code).toBe("CONTEXT_INVALID");
		expect(h.repo.saves).toHaveLength(0);
	});

	it("rethrows repository faults that carry no context error code", async () => {
		const h = harness();
		const context = await start(h);
		const broken: ContextRepository = {
			...h.repo.repository,
			async loadContext() {
				throw new Error("disk on fire");
			},
		};
		await expect(
			resumeContext({ ...h.deps, repository: broken }, context.contextId),
		).rejects.toThrow("disk on fire");
	});
});

/* ------------------------------------------------------------------ */
/* Context TTL                                                          */
/* ------------------------------------------------------------------ */

describe("08-01 context TTL", () => {
	it("stays active until one millisecond before the hour", async () => {
		const h = harness();
		const context = await start(h);
		h.clock.advance(CONTEXT_LIMITS.contextTtlMs - 1);
		const outcome = success(await resumeContext(h.deps, context.contextId));
		expect(outcome.context.status).toBe("ACTIVE");
		expect(CONTEXT_LIMITS.contextTtlMs).toBe(3_600_000);
	});

	it("closes at one hour and never recreates a clean context", async () => {
		const h = harness();
		const context = await start(h, { origin: "EXTERNAL" });
		h.clock.advance(60 * MINUTE);
		let calls = 0;
		const outcome = await exposeExternal(
			h.deps,
			context.contextId,
			exposure(1),
			() => {
				calls += 1;
			},
		);
		const failed = failure(outcome);
		expect(failed.code).toBe("CONTEXT_EXPIRED");
		expect(calls).toBe(0);
		const closed = stored(h, context.contextId);
		expect(closed.status).toBe("CLOSED");
		expect(closed.contextVersion).toBe(2);
		expect(closed.tainted).toBe(true);
		expect(h.sinkControl.kinds()).toContain("CONTEXT_CLOSED");
		expect(h.repo.contexts.size).toBe(1);
		expect(h.repo.created).toHaveLength(1);
	});

	it("keeps a closed context closed on every later transition", async () => {
		const h = harness();
		const context = await start(h);
		h.clock.advance(61 * MINUTE);
		failure(await resumeContext(h.deps, context.contextId));
		const savesAfterClose = h.repo.saves.length;
		h.clock.set(START_MS);
		const attempts: Array<Promise<ContextOutcome<unknown>>> = [
			resumeContext(h.deps, context.contextId),
			expose(h, context.contextId, 1, "TRUSTED_LOCAL"),
			grantCapabilities(h.deps, context.contextId, ["x"]),
			bindHandle(h.deps, context.contextId, handleRequest(1)),
			markPrivateDataSeen(h.deps, context.contextId),
			requireApproval(h.deps, context.contextId),
		];
		for (const outcome of await Promise.all(attempts)) {
			expect(failure(outcome).code).toBe("CONTEXT_CLOSED");
		}
		expect(h.repo.saves).toHaveLength(savesAfterClose);
		expect(stored(h, context.contextId)).toMatchObject({
			status: "CLOSED",
			tainted: false,
			trustState: "CLEAN",
		});
		expect(h.repo.created).toHaveLength(1);
	});
});

/* ------------------------------------------------------------------ */
/* Clock rollback                                                       */
/* ------------------------------------------------------------------ */

describe("08-01 clock rollback", () => {
	it("blocks a context observed before its own minting time", async () => {
		const h = harness();
		const context = await start(h, { origin: "EXTERNAL" });
		h.clock.set(START_MS - 1000);
		const outcome = await resumeContext(h.deps, context.contextId);
		expect(failure(outcome).code).toBe("BLOCKED_RECOVERY");
		const blocked = stored(h, context.contextId);
		expect(blocked.status).toBe("BLOCKED_RECOVERY");
		expect(blocked.contextVersion).toBe(2);
		expect(blocked.tainted).toBe(true);
		expect(h.sinkControl.kinds()).toContain("RECOVERY_BLOCKED");
		h.clock.set(START_MS + 5 * MINUTE);
		let calls = 0;
		const later = await exposeExternal(
			h.deps,
			context.contextId,
			exposure(1),
			() => {
				calls += 1;
			},
		);
		expect(failure(later).code).toBe("BLOCKED_RECOVERY");
		expect(calls).toBe(0);
		expect(h.repo.saves).toHaveLength(1);
	});

	it("blocks when recorded provenance lies in the future", async () => {
		const h = harness();
		const context = await start(h);
		h.clock.advance(10 * MINUTE);
		success(await expose(h, context.contextId, 1));
		h.clock.set(START_MS + 5 * MINUTE);
		let calls = 0;
		const outcome = await exposeExternal(
			h.deps,
			context.contextId,
			exposure(2),
			() => {
				calls += 1;
			},
		);
		expect(failure(outcome).code).toBe("BLOCKED_RECOVERY");
		expect(calls).toBe(0);
		expect(stored(h, context.contextId)).toMatchObject({
			status: "BLOCKED_RECOVERY",
			tainted: true,
		});
	});

	it("blocks when a handle was issued in the future", async () => {
		const h = harness();
		const context = await start(h);
		h.clock.advance(10 * MINUTE);
		const request = handleRequest(1);
		success(await bindHandle(h.deps, context.contextId, request));
		h.clock.set(START_MS + 5 * MINUTE);
		const outcome = await resolveHandle(h.deps, context.contextId, request);
		expect(failure(outcome).code).toBe("BLOCKED_RECOVERY");
		expect(stored(h, context.contextId).status).toBe("BLOCKED_RECOVERY");
	});

	it("fails closed without persisting when the clock cannot be read", async () => {
		const h = harness();
		const context = await start(h);
		const broken: Clock = { nowUtc: () => "garbage", monotonicMs: () => 0 };
		const outcome = await resumeContext(
			{ ...h.deps, clock: broken },
			context.contextId,
		);
		expect(failure(outcome).code).toBe("CLOCK_INVALID");
		expect(h.repo.saves).toHaveLength(0);
	});

	it("reports a conflict when the recovery lock itself loses a race", async () => {
		const h = harness();
		const context = await start(h);
		h.clock.set(START_MS - 1000);
		h.repo.alwaysConflict = true;
		const outcome = await resumeContext(h.deps, context.contextId);
		expect(failure(outcome).code).toBe("CONTEXT_CONFLICT");
		expect(stored(h, context.contextId).status).toBe("ACTIVE");
	});
});

/* ------------------------------------------------------------------ */
/* Audit sink behaviour                                                 */
/* ------------------------------------------------------------------ */

describe("08-01 audit sink", () => {
	it("stamps events with identity, version and time", async () => {
		const h = harness();
		const context = await start(h);
		h.clock.advance(MINUTE);
		success(await grantCapabilities(h.deps, context.contextId, ["net.fetch"]));
		const last = h.sinkControl.records.at(-1)?.event;
		expect(last).toMatchObject({
			kind: "CAPABILITIES_CHANGED",
			contextId: context.contextId,
			agentRunId: context.agentRunId,
			contextVersion: 2,
			occurredAtUtc: new Date(START_MS + MINUTE).toISOString(),
		});
		expect(last?.provenance).toEqual([]);
	});

	it("reports a failed creation event after the context is stored", async () => {
		const h = harness();
		h.sinkControl.failKinds.add("CONTEXT_CREATED");
		const outcome = await createContext(h.deps, INIT);
		const failed = failure(outcome);
		expect(failed.code).toBe("AUDIT_SINK_FAILED");
		expect(failed.context?.contextVersion).toBe(1);
		expect(h.repo.created).toHaveLength(1);
	});
});

/* ------------------------------------------------------------------ */
/* Source hygiene                                                       */
/* ------------------------------------------------------------------ */

describe("08-01 module hygiene", () => {
	const source = readFileSync(SOURCE_URL, "utf8");

	it("stays browser-safe and gateway-free", () => {
		expect(source).not.toMatch(/from\s+["']node:/);
		expect(source).not.toMatch(/\bprocess\b/);
		expect(source).not.toMatch(/\bBuffer\b/);
		expect(source).not.toMatch(/gateway/i);
		expect(source).not.toMatch(/require\(/);
	});

	it("imports shared types instead of redeclaring them", () => {
		expect(source).toMatch(/from\s+"\.\/contracts\.js"/);
		expect(source).not.toMatch(
			/interface\s+(AgentExecutionContext|ProvenanceRecord|HandleBinding|StateRepository|Clock)\b/,
		);
		expect(source).not.toMatch(/type\s+(Revision|TrustState)\s*=/);
	});

	it("contains no placeholders, suppressions or in-memory stores", () => {
		expect(source).not.toMatch(/TODO|FIXME|implement later/i);
		expect(source).not.toMatch(/@ts-(ignore|expect-error|nocheck)/);
		expect(source).not.toMatch(/InMemory/);
		expect(source).not.toMatch(/catch\s*(\([^)]*\))?\s*\{\s*\}/);
	});
});
