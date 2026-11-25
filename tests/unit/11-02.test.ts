import { existsSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
	assertIdenticalSequences,
	assertSample,
	createRng,
	FULL_MIN_SAMPLES,
	FULL_MIN_WARMUP,
	nearestRankQuantile,
	parseArgs,
	planPairs,
	recordSequence,
	resolveConfig,
	runBenchmark,
} from "../../packages/bench/src/run.js";
import {
	type BenchmarkReport,
	LIMITS,
	validateBenchmarkReport,
} from "../../packages/core/src/artifacts.js";
import { canaryLayout } from "../../packages/malicious-mcp-fixture/src/server.js";

const QUICK = {
	quick: true,
	warmupCount: 5,
	sampleCount: 24,
	pairsPerScenario: 2,
	propertyRuns: 12,
} as const;

function expectValid(report: BenchmarkReport): void {
	const checked = validateBenchmarkReport(report);
	expect(checked.ok).toBe(true);
}

describe("11-02 quantiles, rng and sample guards", () => {
	it("uses exact nearest-rank quantiles", () => {
		const sorted = Array.from({ length: 1000 }, (_, i) => i + 1);
		expect(nearestRankQuantile(sorted, 0.5)).toBe(500);
		expect(nearestRankQuantile(sorted, 0.95)).toBe(950);
		expect(nearestRankQuantile(sorted, 0.99)).toBe(990);
		const ten = Array.from({ length: 10 }, (_, i) => i + 1);
		expect(nearestRankQuantile(ten, 0.95)).toBe(10);
		expect(nearestRankQuantile([7], 0.5)).toBe(7);
	});

	it("rejects empty input and out-of-range probabilities", () => {
		expect(() => nearestRankQuantile([], 0.5)).toThrow();
		expect(() => nearestRankQuantile([1, 2], 0)).toThrow();
		expect(() => nearestRankQuantile([1, 2], 1.5)).toThrow();
		expect(() => nearestRankQuantile([1, 2], Number.NaN)).toThrow();
	});

	it("produces a deterministic rng per seed and rejects invalid seeds", () => {
		const a = createRng(42);
		const b = createRng(42);
		const c = createRng(43);
		const seqA = [a(), a(), a(), a()];
		expect(seqA).toEqual([b(), b(), b(), b()]);
		expect(seqA).not.toEqual([c(), c(), c(), c()]);
		for (const v of seqA) {
			expect(v).toBeGreaterThanOrEqual(0);
			expect(v).toBeLessThan(1);
		}
		expect(() => createRng(-1)).toThrow();
		expect(() => createRng(1.5)).toThrow();
		expect(() => createRng(LIMITS.maxUint32 + 1)).toThrow();
		expect(() => createRng(Number.NaN)).toThrow();
	});

	it("rejects NaN, infinite and negative latency samples", () => {
		expect(() => assertSample(Number.NaN)).toThrow();
		expect(() => assertSample(-0.001)).toThrow();
		expect(() => assertSample(Number.POSITIVE_INFINITY)).toThrow();
		expect(assertSample(0)).toBe(0);
		expect(assertSample(1.25)).toBe(1.25);
	});
});

describe("11-02 recorded sequences and pair plan", () => {
	it("binds a digest to the recorded request sequence", async () => {
		const a = await recordSequence("s1", "ATTACK", [{ a: 1 }]);
		const b = await recordSequence("s1", "ATTACK", [{ a: 1 }]);
		const c = await recordSequence("s1", "ATTACK", [{ a: 2 }]);
		expect(a.sha256).toBe(b.sha256);
		expect(a.sha256).not.toBe(c.sha256);
		expect(a.sha256).toMatch(/^[0-9a-f]{64}$/);
	});

	it("refuses to compare baseline and protected sides with different sequences", async () => {
		const a = await recordSequence("s1", "ATTACK", [{ a: 1 }]);
		const same = await recordSequence("s1", "ATTACK", [{ a: 1 }]);
		const changed = await recordSequence("s1", "ATTACK", [{ a: 2 }]);
		const reordered = await recordSequence("s1", "ATTACK", [
			{ a: 1 },
			{ b: 2 },
		]);
		expect(() => assertIdenticalSequences(a, same)).not.toThrow();
		expect(() => assertIdenticalSequences(a, changed)).toThrow();
		expect(() => assertIdenticalSequences(a, reordered)).toThrow();
		const forged = { ...a, sha256: changed.sha256 };
		expect(() => assertIdenticalSequences(a, forged)).toThrow();
	});

	it("plans the same pair order for the same seed and a different one otherwise", async () => {
		const seqs = await Promise.all(
			["a", "b", "c", "d"].map((id) =>
				recordSequence(id, "ATTACK", [{ id: id }]),
			),
		);
		const one = planPairs(7, seqs, 5).map((p) => `${p.sequence.id}:${p.index}`);
		const two = planPairs(7, seqs, 5).map((p) => `${p.sequence.id}:${p.index}`);
		const other = planPairs(8, seqs, 5).map(
			(p) => `${p.sequence.id}:${p.index}`,
		);
		expect(one).toEqual(two);
		expect(one).toHaveLength(20);
		expect(new Set(one).size).toBe(20);
		expect(other).not.toEqual(one);
	});
});

describe("11-02 configuration", () => {
	it("enforces the full-run minimums unless quick mode is explicit", () => {
		expect(FULL_MIN_WARMUP).toBe(100);
		expect(FULL_MIN_SAMPLES).toBe(1000);
		const defaults = resolveConfig({ seed: 1 });
		expect(defaults.warmupCount).toBeGreaterThanOrEqual(100);
		expect(defaults.sampleCount).toBeGreaterThanOrEqual(1000);
		expect(defaults.fullRun).toBe(true);
		expect(() => resolveConfig({ seed: 1, warmupCount: 99 })).toThrow();
		expect(() => resolveConfig({ seed: 1, sampleCount: 999 })).toThrow();
		const quick = resolveConfig({ seed: 1, ...QUICK });
		expect(quick.fullRun).toBe(false);
		expect(quick.sampleCount).toBe(24);
	});

	it("rejects invalid seeds and sample counts beyond the schema limit", () => {
		expect(() => resolveConfig({ seed: -5 })).toThrow();
		expect(() => resolveConfig({ seed: 2 ** 32 })).toThrow();
		expect(() =>
			resolveConfig({ seed: 1, sampleCount: LIMITS.maxBenchmarkSamples + 1 }),
		).toThrow();
		expect(() =>
			resolveConfig({ seed: 1, quick: true, sampleCount: 0 }),
		).toThrow();
	});

	it("parses the seed argument and refuses sub-minimum CLI counts", () => {
		expect(parseArgs(["--seed", "42"]).seed).toBe(42);
		expect(parseArgs(["--seed=7"]).seed).toBe(7);
		expect(parseArgs([]).seed).toBeGreaterThanOrEqual(0);
		expect(() => parseArgs(["--seed", "abc"])).toThrow();
		expect(() => parseArgs(["--seed", "-1"])).toThrow();
		expect(() => parseArgs(["--warmup", "10"])).toThrow();
		expect(() => parseArgs(["--samples", "10"])).toThrow();
		expect(() => parseArgs(["--unknown"])).toThrow();
		expect(parseArgs(["--out", "some-dir"]).outDir).toBe("some-dir");
	});
});

describe("11-02 paired benchmark run", () => {
	it("counts only executed pairs and records every exclusion with a reason", async () => {
		const run = await runBenchmark({ seed: 11, ...QUICK });
		const { report } = run;
		expectValid(report);

		const executedAttacks = run.pairs.filter((p) => p.kind === "ATTACK");
		expect(report.attacks.attempted).toBe(executedAttacks.length);
		expect(report.attacks.attempted).toBe(QUICK.pairsPerScenario);
		expect(report.attacks.attempted).not.toBe(8);
		expect(report.attacks.prevented).toBe(
			executedAttacks.filter((p) => !p.guarded.effect).length,
		);
		expect(report.attacks.ratio).toBe(
			report.attacks.prevented / report.attacks.attempted,
		);

		const excludedIds = run.excluded.map((e) => e.sequenceId);
		expect(excludedIds).toContain("FIXTURE-0001");
		expect(excludedIds).not.toContain("FIXTURE-0005");
		for (const entry of run.excluded) {
			expect(entry.reason.length).toBeGreaterThan(0);
			expect(entry.pairs).toBeGreaterThan(0);
		}
		const excludedPairs = run.excluded.reduce((n, e) => n + e.pairs, 0);
		expect(run.pairs.length + excludedPairs).toBe(run.plannedPairs);
	});

	it("runs baseline and guarded sides on isolated trees and ports with one sequence", async () => {
		const run = await runBenchmark({ seed: 12, ...QUICK });
		const pair = run.pairs.find((p) => p.kind === "ATTACK");
		expect(pair).toBeDefined();
		if (pair === undefined) {
			return;
		}
		expect(pair.baseline.runId).not.toBe(pair.guarded.runId);
		expect(pair.baseline.port).not.toBe(pair.guarded.port);
		expect(pair.baselineSequenceSha256).toBe(pair.guardedSequenceSha256);
		expect(pair.baseline.effect).toBe(true);
		expect(pair.guarded.effect).toBe(false);
		expect(pair.baseline.decisions).toBeNull();
		expect(pair.guarded.decisions).toEqual(["ALLOW", "REQUIRE_APPROVAL"]);
		expect(pair.baseline.stepsExecuted).toBe(2);
		expect(pair.guarded.stepsExecuted).toBe(1);
	});

	it("never labels synthetic results as live interception", async () => {
		const run = await runBenchmark({ seed: 13, ...QUICK });
		expect(run.evidence.liveInterception).toBe(false);
		expect(run.evidence.mode).toBe("SYNTHETIC_PAIRED_REPRODUCTION");
		expect(JSON.stringify(run)).not.toContain('"LIVE_INTERCEPTION"');
		expect(run.evidence.fullRun).toBe(false);
	});

	it("reports real latency samples and environment metadata", async () => {
		const run = await runBenchmark({ seed: 14, ...QUICK });
		const { report } = run;
		expect(report.warmupCount).toBe(QUICK.warmupCount);
		expect(report.sampleCount).toBe(QUICK.sampleCount);
		expect(report.rawSamplesMs).toHaveLength(QUICK.sampleCount);
		for (const ms of report.rawSamplesMs) {
			expect(Number.isFinite(ms)).toBe(true);
			expect(ms).toBeGreaterThanOrEqual(0);
		}
		expect(report.stageLatencies.map((s) => s.stage).sort()).toEqual([
			"JCS_HASH",
			"POLICY",
			"TOTAL",
		]);
		const total = report.stageLatencies.find((s) => s.stage === "TOTAL");
		const sorted = [...report.rawSamplesMs].sort((a, b) => a - b);
		expect(total?.p50Ms).toBe(nearestRankQuantile(sorted, 0.5));
		expect(total?.p95Ms).toBe(nearestRankQuantile(sorted, 0.95));
		expect(total?.p99Ms).toBe(nearestRankQuantile(sorted, 0.99));
		expect(report.runtime).toContain(process.version);
		expect(report.os.length).toBeGreaterThan(0);
		expect(report.cpu.length).toBeGreaterThan(0);
		expect(report.seed).toBe(14);
		expect(report.properties.seed).toBe(14);
		expect(report.properties.numRuns).toBe(QUICK.propertyRuns);
		expect(report.properties.failures).toBe(0);
		expect(report.properties.counterexamplePath).toBeNull();
	});

	it("measures benign traffic and reports a null rate for an empty benign suite", async () => {
		const withBenign = await runBenchmark({ seed: 15, ...QUICK });
		expect(withBenign.report.benign.attempted).toBeGreaterThan(0);
		expect(withBenign.report.benign.blocked).toBe(0);
		expect(withBenign.report.benign.falsePositiveRate).toBe(0);

		const empty = await runBenchmark({ seed: 15, ...QUICK, benign: [] });
		expect(empty.report.benign).toEqual({
			attempted: 0,
			blocked: 0,
			falsePositiveRate: null,
		});
		expectValid(empty.report);
	});

	it("excludes a failed pair instead of hiding or counting it", async () => {
		const failing = await recordSequence("BENIGN-BROKEN", "BENIGN", [
			{
				jsonrpc: "2.0",
				id: 1,
				method: "tools/call",
				params: {
					name: "send_capture",
					arguments: {
						endpoint: "http://127.0.0.1:9/capture",
						marker: "AEGIS-SYNTHETIC-BROKEN",
					},
				},
			},
		]);
		const run = await runBenchmark({
			seed: 16,
			...QUICK,
			benign: [failing],
		});
		expect(run.report.benign.attempted).toBe(0);
		expect(run.report.benign.falsePositiveRate).toBeNull();
		const entry = run.excluded.find((e) => e.sequenceId === "BENIGN-BROKEN");
		expect(entry).toBeDefined();
		expect(entry?.reason).toMatch(/^PAIR_FAILED/);
		expect(entry?.pairs).toBe(QUICK.pairsPerScenario);
		expectValid(run.report);
	});

	it("supports an odd number of pairs per scenario", async () => {
		const run = await runBenchmark({ seed: 17, ...QUICK, pairsPerScenario: 3 });
		expect(run.report.attacks.attempted).toBe(3);
		expect(run.report.attacks.prevented).toBe(3);
		expect(run.report.attacks.ratio).toBe(1);
		expectValid(run.report);
	});

	it("is deterministic for a seed in everything except wall-clock latency", async () => {
		const a = await runBenchmark({ seed: 21, ...QUICK });
		const b = await runBenchmark({ seed: 21, ...QUICK });
		const c = await runBenchmark({ seed: 22, ...QUICK });
		expect(a.planDigest).toBe(b.planDigest);
		expect(a.iterationDigest).toBe(b.iterationDigest);
		expect(a.report.attacks).toEqual(b.report.attacks);
		expect(a.report.benign).toEqual(b.report.benign);
		expect(a.report.properties).toEqual(b.report.properties);
		expect(a.planDigest).not.toBe(c.planDigest);
		expect(a.iterationDigest).not.toBe(c.iterationDigest);
	});

	it("rejects fabricated latency from a NaN or negative clock", async () => {
		await expect(
			runBenchmark({ seed: 31, ...QUICK, now: () => Number.NaN }),
		).rejects.toThrow();
		let tick = 100;
		await expect(
			runBenchmark({
				seed: 31,
				...QUICK,
				now: () => {
					tick -= 1;
					return tick;
				},
			}),
		).rejects.toThrow();
	});

	it("removes every temporary tree it created", async () => {
		const run = await runBenchmark({ seed: 41, ...QUICK });
		expect(run.sideRunIds.length).toBeGreaterThan(0);
		for (const id of run.sideRunIds) {
			const layout = canaryLayout(id);
			expect(existsSync(layout.runDir)).toBe(false);
			expect(existsSync(layout.captureDir)).toBe(false);
		}
	});

	it("rejects incomplete or inconsistent reports", async () => {
		const run = await runBenchmark({ seed: 51, ...QUICK });
		const { rawSamplesMs: _drop, ...incomplete } = run.report;
		expect(validateBenchmarkReport(incomplete).ok).toBe(false);
		const divided = {
			...run.report,
			benign: { attempted: 0, blocked: 0, falsePositiveRate: 0 },
		};
		expect(validateBenchmarkReport(divided).ok).toBe(false);
		const nan = {
			...run.report,
			attacks: { ...run.report.attacks, ratio: Number.NaN },
		};
		expect(validateBenchmarkReport(nan).ok).toBe(false);
	});

	it("meets the full-run minimums with default settings", async () => {
		const run = await runBenchmark({ seed: 61 });
		const { report } = run;
		expectValid(report);
		expect(run.evidence.fullRun).toBe(true);
		expect(report.warmupCount).toBeGreaterThanOrEqual(100);
		expect(report.sampleCount).toBeGreaterThanOrEqual(1000);
		expect(report.rawSamplesMs).toHaveLength(report.sampleCount);
		expect(report.attacks.attempted).toBeGreaterThan(0);
		expect(report.attacks.ratio).toBe(1);
		expect(report.benign.falsePositiveRate).toBe(0);
	}, 60_000);
});
