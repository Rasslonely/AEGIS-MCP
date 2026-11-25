import { existsSync, readFileSync } from "node:fs";
import fc from "fast-check";
import { describe, expect, it } from "vitest";
import { validatePolicyProfile } from "../../packages/core/src/artifacts.js";
import { DOMAINS } from "../../packages/core/src/crypto.js";
import { verifyPolicyProfile } from "../../packages/core/src/policy.js";
import {
	EXIT,
	HOOK_CONFIG_TIMEOUT_SECONDS,
	HOOK_GATE_COMMAND,
	HOOK_GATE_DEADLINE_MS,
	HOOK_REASON_MAX_CHARS,
	HOOK_STDIN_MAX_BYTES,
	parseArgv,
	SUBCOMMANDS,
} from "../../packages/host/src/cli.js";

/* ------------------------------------------------------------------ */
/* Portable file access (no Kiro IDE or CLI is needed anywhere here)   */
/* ------------------------------------------------------------------ */

const ROOT = new URL("../../", import.meta.url);

function read(relative: string): string {
	return readFileSync(new URL(relative, ROOT), "utf8").replace(/\r\n/g, "\n");
}

function onDisk(relative: string): boolean {
	return existsSync(new URL(relative, ROOT));
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

const FC = { numRuns: 100, seed: 1103 } as const;

/* ------------------------------------------------------------------ */
/* Requirements: EARS statements and traceability                       */
/* ------------------------------------------------------------------ */

const REQUIREMENT_IDS: readonly string[] = [
	"REQ-BOOT-01",
	"REQ-PRT-02",
	"REQ-LOCK-03",
	"REQ-SCH-04",
	"REQ-GOV-05",
	"REQ-AUD-06",
];

const EARS_SHAPES: Readonly<Record<string, RegExp>> = {
	"REQ-BOOT-01": /^If .+, then the .+ shall .+\.$/,
	"REQ-PRT-02": /^If .+, then the .+ shall .+\.$/,
	"REQ-LOCK-03": /^When .+, the .+ shall .+\.$/,
	"REQ-SCH-04": /^The .+ shall .+\.$/,
	"REQ-GOV-05": /^While .+, when .+, the .+ shall .+\.$/,
	"REQ-AUD-06": /^The .+ shall .+\.$/,
};

const TRACE_PATH = /^tests\/unit\/\d{2}-\d{2}\.test\.ts$/;
const COMPONENT_PATH = /^packages\/[a-z-]+\/src\/[a-z-]+\.ts$/;

function sectionsOf(text: string): { id: string; body: string }[] {
	return text
		.split(/^### (?=REQ-)/m)
		.slice(1)
		.map((part) => {
			const [head = "", ...rest] = part.split("\n");
			return { id: head.trim().split(/\s/)[0] ?? "", body: rest.join("\n") };
		});
}

function bulletOf(body: string, name: string): string | null {
	return new RegExp(`^- ${name}: (.+)$`, "m").exec(body)?.[1]?.trim() ?? null;
}

function listOf(raw: string | null): string[] {
	return raw === null ? [] : raw.split(",").map((item) => item.trim());
}

function requirementViolations(
	text: string,
	exists: (relative: string) => boolean,
): string[] {
	const out: string[] = [];
	const sections = sectionsOf(text);
	const counts = new Map<string, number>();
	for (const section of sections) {
		counts.set(section.id, (counts.get(section.id) ?? 0) + 1);
	}
	for (const id of REQUIREMENT_IDS) {
		const count = counts.get(id) ?? 0;
		if (count === 0) out.push(`MISSING:${id}`);
		if (count > 1) out.push(`DUPLICATE:${id}`);
	}
	for (const id of counts.keys()) {
		if (!REQUIREMENT_IDS.includes(id)) out.push(`UNEXPECTED:${id}`);
	}
	for (const { id, body } of sections) {
		const shape = EARS_SHAPES[id];
		const statement = bulletOf(body, "EARS");
		if (shape === undefined) continue;
		if (statement === null || !shape.test(statement)) {
			out.push(`BAD_EARS:${id}`);
		}
		const traces = listOf(bulletOf(body, "Traces"));
		if (traces.length < 2) out.push(`FEW_TRACES:${id}`);
		for (const trace of traces) {
			if (!TRACE_PATH.test(trace)) out.push(`BAD_TRACE_PATH:${id}:${trace}`);
			else if (!exists(trace)) out.push(`TRACE_FILE_MISSING:${id}:${trace}`);
		}
		const components = listOf(bulletOf(body, "Components"));
		if (components.length === 0) out.push(`NO_COMPONENTS:${id}`);
		for (const component of components) {
			if (!COMPONENT_PATH.test(component)) {
				out.push(`BAD_COMPONENT_PATH:${id}:${component}`);
			} else if (!exists(component)) {
				out.push(`COMPONENT_FILE_MISSING:${id}:${component}`);
			}
		}
	}
	return out;
}

/* ------------------------------------------------------------------ */
/* Native Kiro verification evidence                                    */
/* ------------------------------------------------------------------ */

const NATIVE_HEADING = "## Native Kiro Hook Verification Status";
const NATIVE_STATUSES: readonly string[] = [
	"PASSED",
	"BLOCKED_ENVIRONMENT",
	"UNVERIFIED",
];

function nativeSection(text: string): string | null {
	const start = text.indexOf(NATIVE_HEADING);
	if (start < 0) return null;
	const rest = text.slice(start + NATIVE_HEADING.length);
	const next = rest.search(/^## /m);
	return next < 0 ? rest : rest.slice(0, next);
}

function nativeStatusOf(text: string): string | null {
	const section = nativeSection(text);
	return section === null ? null : bulletOf(section, "Status");
}

function nativeViolations(text: string): string[] {
	const section = nativeSection(text);
	if (section === null) return ["NO_NATIVE_SECTION"];
	const status = bulletOf(section, "Status");
	const observed = bulletOf(section, "Observed hook blocking");
	if (status === null || !NATIVE_STATUSES.includes(status)) {
		return ["UNKNOWN_STATUS"];
	}
	const out: string[] = [];
	if (status === "PASSED") {
		const version = bulletOf(section, "Kiro version observed") ?? "";
		const docs = bulletOf(section, "Documentation consulted") ?? "";
		const at = bulletOf(section, "Observed at") ?? "";
		if (!/^(?:kiro-cli |Kiro IDE )?\d+\.\d+\.\d+/.test(version)) {
			out.push("PASSED_WITHOUT_VERSION");
		}
		if (!/^https:\/\/\S+/.test(docs)) out.push("PASSED_WITHOUT_DOCS");
		if (
			!/exit 2/.test(observed ?? "") ||
			!/tool_name=\S+/.test(observed ?? "")
		) {
			out.push("PASSED_WITHOUT_OBSERVED_BLOCK");
		}
		if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z$/.test(at)) {
			out.push("PASSED_WITHOUT_TIMESTAMP");
		}
		return out;
	}
	if (observed !== "NONE") out.push("UNVERIFIED_WITH_OBSERVATION_CLAIM");
	if (bulletOf(section, "Blocker") === null) out.push("NO_BLOCKER");
	return out;
}

/* ------------------------------------------------------------------ */
/* Steering: invariants bound to the signed compiled PolicyProfile      */
/* ------------------------------------------------------------------ */

const MARKDOWN_DISCLAIMER = "Markdown is not executable authorization.";
const STEERING_TOKENS: readonly string[] = [
	"PolicyProfile",
	"validatePolicyProfile",
	"verifyPolicyProfile",
	DOMAINS.POLICY,
	"Ed25519",
];

function resolvesIn(value: unknown, path: string): boolean {
	let current: unknown = value;
	for (const segment of path.split(".")) {
		const isArray = segment.endsWith("[]");
		const key = isArray ? segment.slice(0, -2) : segment;
		if (!isRecord(current) || !(key in current)) return false;
		current = current[key];
		if (isArray) {
			if (!Array.isArray(current) || current.length === 0) return false;
			current = current[0];
		}
	}
	return true;
}

function steeringExample(text: string): string | null {
	return /```json\n([\s\S]*?)\n```/.exec(text)?.[1] ?? null;
}

function steeringViolations(
	text: string,
	exists: (relative: string) => boolean,
): string[] {
	const out: string[] = [];
	if (!text.includes(MARKDOWN_DISCLAIMER)) out.push("NO_MARKDOWN_DISCLAIMER");
	for (const sentence of text.split(/[.\n]/)) {
		if (
			/markdown/i.test(sentence) &&
			/\b(?:is|acts as|serves as|becomes|counts as)\b.*\b(?:runtime policy|policy authority|authorization)\b/i.test(
				sentence,
			) &&
			!/\b(?:not|never|no)\b/i.test(sentence)
		) {
			out.push("MARKDOWN_AS_POLICY");
		}
	}
	for (const token of STEERING_TOKENS) {
		if (!text.includes(token)) out.push(`MISSING_TOKEN:${token}`);
	}
	const raw = steeringExample(text);
	let example: unknown = null;
	if (raw === null) {
		out.push("NO_SIGNED_STRUCTURE");
	} else {
		try {
			example = JSON.parse(raw);
		} catch (error) {
			out.push(
				error instanceof SyntaxError ? "BAD_STRUCTURE_JSON" : "UNREADABLE",
			);
		}
		if (example !== null && !validatePolicyProfile(example).ok) {
			out.push("SCHEMA_INVALID");
		}
	}
	const rows = text.split("\n").filter((line) => line.startsWith("| INV-"));
	if (rows.length < 6) out.push("FEW_INVARIANTS");
	for (const row of rows) {
		const cells = row.split("|").map((cell) => cell.trim());
		const id = cells[1] ?? "";
		const fields = [...(cells[3] ?? "").matchAll(/`([^`]+)`/g)].map(
			(match) => match[1] ?? "",
		);
		const tests = [...(cells[4] ?? "").matchAll(/`([^`]+)`/g)].map(
			(match) => match[1] ?? "",
		);
		if (fields.length === 0) out.push(`NO_POLICY_FIELD:${id}`);
		for (const field of fields) {
			if (example === null || !resolvesIn(example, field)) {
				out.push(`FIELD_NOT_IN_POLICY_PROFILE:${id}:${field}`);
			}
		}
		if (tests.length === 0) out.push(`NO_TEST:${id}`);
		for (const test of tests) {
			if (!TRACE_PATH.test(test) || !exists(test)) {
				out.push(`TEST_FILE_MISSING:${id}:${test}`);
			}
		}
	}
	return out;
}

/* ------------------------------------------------------------------ */
/* Hook configuration                                                   */
/* ------------------------------------------------------------------ */

const KNOWN_TRIGGERS: readonly string[] = [
	"PreToolUse",
	"PermissionRequest",
	"PostToolUse",
	"UserPromptSubmit",
	"Stop",
	"SubagentStop",
	"SessionStart",
	"SessionEnd",
	"PreCompact",
	"PostCompact",
	"PostFileCreate",
	"PostFileSave",
	"PostFileDelete",
	"PreTaskExec",
	"PostTaskExec",
];
const OTHER_HOOK_TIMEOUT_SECONDS = 60;
const SAVE_WRITES = /--write|--fix|--apply|--unsafe|>|\btee\b|\bsed\b|\brm\b/;
const GENERATED_PROBES: readonly string[] = [
	"dist/packages/host/src/cli.ts",
	"node_modules/x/index.ts",
	"packages/exports/report.ts",
	"exports/a.ts",
	"artifacts/b.ts",
	".kiro-runner/c.ts",
	"tests/artifacts/d.ts",
	".aegis-mcp/e.ts",
	"C:\\work\\dist\\packages\\x.ts",
	"logs/run.log",
	"aegis-receipt.json",
	"security_events.jsonl",
];
const SOURCE_PROBES: readonly string[] = [
	"packages/host/src/cli.ts",
	"tests/unit/11-03.test.ts",
	"apps/console/src/main.tsx",
	"C:\\work\\packages\\core\\src\\policy.ts",
];

function saveMatcherViolations(matcher: unknown): string[] {
	if (typeof matcher !== "string" || matcher.length === 0) {
		return ["SAVE_UNBOUNDED"];
	}
	let pattern: RegExp;
	try {
		pattern = new RegExp(matcher);
	} catch (error) {
		return [error instanceof SyntaxError ? "SAVE_MATCHER_REGEX" : "UNREADABLE"];
	}
	const out: string[] = [];
	for (const probe of GENERATED_PROBES) {
		if (pattern.test(probe)) out.push(`SAVE_LOOPS_ON:${probe}`);
	}
	for (const probe of SOURCE_PROBES) {
		if (!pattern.test(probe)) out.push(`SAVE_MISSES_SOURCE:${probe}`);
	}
	return out;
}

function hookConfigViolations(text: string): string[] {
	let doc: unknown;
	try {
		doc = JSON.parse(text);
	} catch (error) {
		return [error instanceof SyntaxError ? "MALFORMED_JSON" : "UNREADABLE"];
	}
	if (!isRecord(doc)) return ["ROOT_NOT_OBJECT"];
	const out: string[] = [];
	if (doc.version !== "v1") out.push("BAD_VERSION");
	const hooks = doc.hooks;
	if (!Array.isArray(hooks) || hooks.length === 0) {
		return [...out, "NO_HOOKS_ARRAY"];
	}
	let gates = 0;
	let saves = 0;
	for (const [index, hook] of hooks.entries()) {
		const at = `hooks[${index}]`;
		if (!isRecord(hook)) {
			out.push(`${at}:NOT_OBJECT`);
			continue;
		}
		const trigger = hook.trigger;
		if (typeof hook.name !== "string" || hook.name.length === 0) {
			out.push(`${at}:NO_NAME`);
		}
		if (typeof trigger !== "string" || !/^[A-Z][A-Za-z]+$/.test(trigger)) {
			out.push(`${at}:TRIGGER_NOT_PASCAL_CASE`);
			continue;
		}
		if (!KNOWN_TRIGGERS.includes(trigger)) {
			out.push(`${at}:UNKNOWN_TRIGGER:${trigger}`);
			continue;
		}
		if (hook.enabled === false) out.push(`${at}:DISABLED`);
		const action = hook.action;
		const command =
			isRecord(action) && action.type === "command" ? action.command : null;
		if (typeof command !== "string" || command.length === 0) {
			out.push(`${at}:NOT_COMMAND_ACTION`);
			continue;
		}
		const limit =
			trigger === "PreToolUse"
				? HOOK_CONFIG_TIMEOUT_SECONDS
				: OTHER_HOOK_TIMEOUT_SECONDS;
		const timeout = hook.timeout;
		if (
			typeof timeout !== "number" ||
			!Number.isFinite(timeout) ||
			timeout <= 0 ||
			timeout > limit
		) {
			out.push(`${at}:TIMEOUT_UNBOUNDED`);
		}
		if (command.includes("hook-gate") && trigger !== "PreToolUse") {
			out.push(`${at}:GATE_WRONG_TRIGGER`);
		}
		if (trigger === "PreToolUse") {
			gates += 1;
			if (command !== HOOK_GATE_COMMAND) out.push(`${at}:GATE_COMMAND_ALTERED`);
			if (hook.matcher !== "@mcp") out.push(`${at}:GATE_MATCHER`);
		}
		if (trigger === "PostFileSave") {
			saves += 1;
			out.push(...saveMatcherViolations(hook.matcher).map((v) => `${at}:${v}`));
			if (SAVE_WRITES.test(command)) out.push(`${at}:SAVE_COMMAND_WRITES`);
		}
	}
	if (gates !== 1) out.push("GATE_COUNT");
	if (saves !== 1) out.push("SAVE_COUNT");
	return out;
}

function mutatedHooks(
	mutate: (hooks: Record<string, unknown>[]) => void,
): string {
	const doc: unknown = JSON.parse(read(".kiro/hooks/aegis.json"));
	if (!isRecord(doc) || !Array.isArray(doc.hooks)) {
		throw new Error("golden hook config is not a v1 hooks document");
	}
	const hooks = doc.hooks.filter(isRecord);
	mutate(hooks);
	return JSON.stringify({ ...doc, hooks }, null, "\t");
}

function hookFor(
	hooks: Record<string, unknown>[],
	trigger: string,
): Record<string, unknown> {
	const found = hooks.find((hook) => hook.trigger === trigger);
	if (found === undefined) throw new Error(`golden config has no ${trigger}`);
	return found;
}

/* ------------------------------------------------------------------ */
/* 1. 10-03 contract pins                                               */
/* ------------------------------------------------------------------ */

describe("11-03 hook-gate contract from 10-03 cli.ts", () => {
	it("pins the exact exported constants and exit codes", () => {
		expect(HOOK_GATE_COMMAND).toBe(
			"aegis-mcp-proxy hook-gate --profile <reviewed-file>",
		);
		expect(HOOK_GATE_DEADLINE_MS).toBe(5000);
		expect(HOOK_CONFIG_TIMEOUT_SECONDS).toBe(10);
		expect(HOOK_STDIN_MAX_BYTES).toBe(1_048_576);
		expect(HOOK_REASON_MAX_CHARS).toBe(256);
		expect(EXIT).toEqual({
			OK: 0,
			OPERATIONAL: 1,
			DENIED: 2,
			UNSUPPORTED_CRYPTO: 3,
			USAGE: 64,
		});
		expect(HOOK_GATE_DEADLINE_MS).toBeLessThan(
			HOOK_CONFIG_TIMEOUT_SECONDS * 1000,
		);
	});

	it("keeps cli.ts source consistent with the contract this unit consumes", () => {
		const source = read("packages/host/src/cli.ts");
		expect(source).toContain(
			'export const HOOK_GATE_COMMAND =\n\t"aegis-mcp-proxy hook-gate --profile <reviewed-file>";',
		);
		expect(source).toContain("export const HOOK_GATE_DEADLINE_MS = 5000;");
		expect(source).toContain("export const HOOK_CONFIG_TIMEOUT_SECONDS = 10;");
		expect(source).toContain('["hook-gate", ["profile"]]');
		expect(SUBCOMMANDS).toContain("hook-gate");
		expect(source).not.toContain("requirements.md");
		expect(source).not.toContain("security-invariants");
	});

	it("parses the golden command only once the placeholder is replaced", () => {
		const [binary, ...argv] = HOOK_GATE_COMMAND.split(" ");
		expect(binary).toBe("aegis-mcp-proxy");
		expect(parseArgv(argv).ok).toBe(false);
		const substituted = argv.map((token) =>
			token === "<reviewed-file>" ? "reviewed-profile.json" : token,
		);
		expect(parseArgv(substituted)).toEqual({
			ok: true,
			command: "hook-gate",
			options: { profile: "reviewed-profile.json" },
		});
	});

	it("rejects altered argv shapes", () => {
		const altered = [
			["hook-gate"],
			["hook-gate", "--profile"],
			["hook-gate", "--profile=reviewed-profile.json"],
			["hook-gate", "--profile", "a.json", "--profile", "b.json"],
			["hook-gate", "--profile", "a.json", "--extra", "x"],
			["hook-gate", "--profile", "a.json;rm"],
			["proxy", "--profile", "a.json", "--extra", "x"],
			["hook_gate", "--profile", "a.json"],
		];
		for (const argv of altered) {
			expect(parseArgv(argv).ok).toBe(false);
		}
	});
});

/* ------------------------------------------------------------------ */
/* 2. EARS requirements and traceability                                */
/* ------------------------------------------------------------------ */

describe("11-03 EARS requirements and traceability", () => {
	const text = read(".kiro/specs/requirements.md");

	it("lists REQ-BOOT-01 to REQ-AUD-06 exactly once, in order", () => {
		expect(sectionsOf(text).map((section) => section.id)).toEqual(
			REQUIREMENT_IDS,
		);
		expect(requirementViolations(text, onDisk)).toEqual([]);
	});

	it("traces every requirement to dedicated tests that exist and assert", () => {
		for (const { id, body } of sectionsOf(text)) {
			const traces = listOf(bulletOf(body, "Traces"));
			expect(traces.length).toBeGreaterThanOrEqual(2);
			for (const trace of traces) {
				expect(onDisk(trace)).toBe(true);
				expect(read(trace)).toContain("expect(");
			}
			expect(id).toMatch(/^REQ-[A-Z]+-\d{2}$/);
		}
	});

	it("keeps the file tracked by git rather than ignored", () => {
		const ignore = read(".gitignore");
		expect(ignore).not.toMatch(/^\/?\.kiro\/?$/m);
		expect(ignore).not.toMatch(/^\/?\.kiro\/specs/m);
		expect(ignore).not.toMatch(/^\/?\.kiro\/steering/m);
		expect(ignore).not.toMatch(/^\/?\.kiro\/hooks/m);
	});

	it("flags any dropped requirement id", () => {
		fc.assert(
			fc.property(fc.constantFrom(...REQUIREMENT_IDS), (dropped) => {
				const kept = text
					.split(/^### (?=REQ-)/m)
					.filter((part, index) => index === 0 || !part.startsWith(dropped))
					.join("### ");
				expect(requirementViolations(kept, onDisk)).toContain(
					`MISSING:${dropped}`,
				);
			}),
			FC,
		);
	});

	it("flags any duplicated requirement id", () => {
		fc.assert(
			fc.property(fc.constantFrom(...REQUIREMENT_IDS), (doubled) => {
				const section = sectionsOf(text).find((item) => item.id === doubled);
				expect(section).toBeDefined();
				const extra = `\n### ${doubled} copy\n${section?.body ?? ""}`;
				expect(requirementViolations(text + extra, onDisk)).toContain(
					`DUPLICATE:${doubled}`,
				);
			}),
			FC,
		);
	});

	it("flags unknown ids, missing trace files and wrong EARS shapes", () => {
		expect(
			requirementViolations(
				`${text}\n### REQ-XYZ-99 extra\n- EARS: x\n`,
				onDisk,
			),
		).toContain("UNEXPECTED:REQ-XYZ-99");
		expect(requirementViolations(text, () => false)).toContain(
			"TRACE_FILE_MISSING:REQ-BOOT-01:tests/unit/04-01.test.ts",
		);
		const wrongShape = text.replace(/^- EARS: If /m, "- EARS: Whenever ");
		expect(requirementViolations(wrongShape, onDisk)).toContain(
			"BAD_EARS:REQ-BOOT-01",
		);
		const escaped = text.replace(
			"tests/unit/04-01.test.ts",
			"tests/unit/../../etc/passwd",
		);
		expect(requirementViolations(escaped, onDisk)).toContain(
			"BAD_TRACE_PATH:REQ-BOOT-01:tests/unit/../../etc/passwd",
		);
	});
});

/* ------------------------------------------------------------------ */
/* 3. Steering: signed compiled policy, never Markdown                  */
/* ------------------------------------------------------------------ */

describe("11-03 security invariants bind to the signed compiled policy", () => {
	const text = read(".kiro/steering/security-invariants.md");

	it("is clean and names the exact signing domain", () => {
		expect(DOMAINS.POLICY).toBe("AEGIS-POLICY-v1");
		expect(steeringViolations(text, onDisk)).toEqual([]);
	});

	it("carries a schema-conforming PolicyProfile that nothing trusts", async () => {
		const raw = steeringExample(text);
		expect(raw).not.toBeNull();
		const example: unknown = JSON.parse(raw ?? "null");
		expect(validatePolicyProfile(example).ok).toBe(true);
		const verdict = await verifyPolicyProfile(example, []);
		expect(verdict.ok).toBe(false);
		if (!verdict.ok) expect(verdict.decision).toBe("DENY");
	});

	it("never accepts this Markdown as a policy profile", async () => {
		expect(validatePolicyProfile(text).ok).toBe(false);
		const verdict = await verifyPolicyProfile(text, []);
		expect(verdict.ok).toBe(false);
		if (!verdict.ok) expect(verdict.code).toBe("UNSIGNED");
		const wrapped = await verifyPolicyProfile({ markdown: text }, []);
		expect(wrapped.ok).toBe(false);
	});

	it("rejects steering that drops the disclaimer or treats Markdown as policy", () => {
		const noDisclaimer = text.replace(MARKDOWN_DISCLAIMER, "");
		expect(steeringViolations(noDisclaimer, onDisk)).toContain(
			"NO_MARKDOWN_DISCLAIMER",
		);
		const asPolicy = `${text}\nThis Markdown file is the runtime policy.\n`;
		expect(steeringViolations(asPolicy, onDisk)).toContain(
			"MARKDOWN_AS_POLICY",
		);
		const noStructure = text.replace(/```json\n[\s\S]*?\n```/, "");
		expect(steeringViolations(noStructure, onDisk)).toContain(
			"NO_SIGNED_STRUCTURE",
		);
		const badField = text.replace("`allowedOrigins`", "`freeFormRules`");
		expect(steeringViolations(badField, onDisk)).toContain(
			"FIELD_NOT_IN_POLICY_PROFILE:INV-06:freeFormRules",
		);
		const badTest = text.replace(
			"tests/unit/08-02.test.ts",
			"tests/unit/99-99.test.ts",
		);
		expect(steeringViolations(badTest, onDisk).join(" ")).toContain(
			"TEST_FILE_MISSING",
		);
	});

	it("rejects arbitrary prose as a steering file", () => {
		fc.assert(
			fc.property(fc.string(), (prose) => {
				const found = steeringViolations(prose, onDisk);
				expect(found).toContain("NO_MARKDOWN_DISCLAIMER");
				expect(found).toContain("NO_SIGNED_STRUCTURE");
			}),
			FC,
		);
	});
});

/* ------------------------------------------------------------------ */
/* 4. Hook configuration golden                                         */
/* ------------------------------------------------------------------ */

describe("11-03 Kiro hook configuration golden", () => {
	const text = read(".kiro/hooks/aegis.json");

	it("is a clean v1 hooks document", () => {
		expect(hookConfigViolations(text)).toEqual([]);
		const doc: unknown = JSON.parse(text);
		expect(isRecord(doc) && doc.version).toBe("v1");
		expect(isRecord(doc) && Array.isArray(doc.hooks)).toBe(true);
	});

	it("wires the exact 10-03 command with a bounded timeout under PreToolUse", () => {
		const doc: unknown = JSON.parse(text);
		const hooks = isRecord(doc) && Array.isArray(doc.hooks) ? doc.hooks : [];
		const gates = hooks.filter(
			(hook) => isRecord(hook) && hook.trigger === "PreToolUse",
		);
		expect(gates).toHaveLength(1);
		const gate = gates[0];
		expect(isRecord(gate) && gate.action).toEqual({
			type: "command",
			command: HOOK_GATE_COMMAND,
		});
		expect(isRecord(gate) && gate.timeout).toBeLessThanOrEqual(
			HOOK_CONFIG_TIMEOUT_SECONDS,
		);
		expect(isRecord(gate) && gate.matcher).toBe("@mcp");
	});

	it("keeps PostFileSave finite for generated logs, exports and artifacts", () => {
		const doc: unknown = JSON.parse(text);
		const hooks = isRecord(doc) && Array.isArray(doc.hooks) ? doc.hooks : [];
		const saves = hooks.filter(
			(hook) => isRecord(hook) && hook.trigger === "PostFileSave",
		);
		expect(saves).toHaveLength(1);
		const matcher = new RegExp(String(isRecord(saves[0]) && saves[0].matcher));
		for (const probe of GENERATED_PROBES)
			expect(matcher.test(probe)).toBe(false);
		for (const probe of SOURCE_PROBES) expect(matcher.test(probe)).toBe(true);
	});

	it("rejects a different Kiro schema version", () => {
		for (const version of ["v2", "1", 1, "", null]) {
			const doc: unknown = JSON.parse(text);
			const changed = JSON.stringify({
				...(isRecord(doc) ? doc : {}),
				version,
			});
			expect(hookConfigViolations(changed)).toContain("BAD_VERSION");
		}
	});

	it("rejects malformed JSON at every truncation point", () => {
		fc.assert(
			fc.property(fc.integer({ min: 0, max: text.length - 2 }), (cut) => {
				expect(hookConfigViolations(text.slice(0, cut))).toEqual([
					"MALFORMED_JSON",
				]);
			}),
			FC,
		);
	});

	it("rejects unknown and non-PascalCase triggers", () => {
		for (const trigger of [
			"pre_tool_use",
			"preToolUse",
			"PRE",
			"BeforeTool",
			"",
		]) {
			const changed = mutatedHooks((hooks) => {
				hookFor(hooks, "PostFileSave").trigger = trigger;
			});
			const found = hookConfigViolations(changed).join(" ");
			expect(found).toMatch(/TRIGGER_NOT_PASCAL_CASE|UNKNOWN_TRIGGER/);
		}
		fc.assert(
			fc.property(
				fc
					.stringMatching(/^[A-Z][a-z]{2,12}$/)
					.filter((name) => !KNOWN_TRIGGERS.includes(name)),
				(trigger) => {
					const changed = mutatedHooks((hooks) => {
						hookFor(hooks, "PostFileSave").trigger = trigger;
					});
					expect(hookConfigViolations(changed).join(" ")).toContain(
						`UNKNOWN_TRIGGER:${trigger}`,
					);
				},
			),
			FC,
		);
	});

	it("rejects any altered gate command", () => {
		fc.assert(
			fc.property(
				fc.string().filter((command) => command !== HOOK_GATE_COMMAND),
				(command) => {
					const changed = mutatedHooks((hooks) => {
						hookFor(hooks, "PreToolUse").action = { type: "command", command };
					});
					const found = hookConfigViolations(changed);
					expect(
						found.some((v) =>
							/GATE_COMMAND_ALTERED|NOT_COMMAND_ACTION/.test(v),
						),
					).toBe(true);
				},
			),
			FC,
		);
		const variants = [
			"aegis-mcp-proxy hook-gate --profile=<reviewed-file>",
			"aegis-mcp-proxy hook-gate --profile <reviewed-file> --extra",
			"npx aegis-mcp-proxy hook-gate --profile <reviewed-file>",
			"aegis-mcp-proxy proxy --profile <reviewed-file>",
			`${HOOK_GATE_COMMAND}; true`,
			`${HOOK_GATE_COMMAND} || true`,
		];
		for (const command of variants) {
			const changed = mutatedHooks((hooks) => {
				hookFor(hooks, "PreToolUse").action = { type: "command", command };
			});
			expect(hookConfigViolations(changed).join(" ")).toContain(
				"GATE_COMMAND_ALTERED",
			);
		}
	});

	it("bounds every timeout and rejects zero, negative and oversized values", () => {
		fc.assert(
			fc.property(
				fc.integer({ min: HOOK_CONFIG_TIMEOUT_SECONDS + 1, max: 100_000 }),
				(timeout) => {
					const changed = mutatedHooks((hooks) => {
						hookFor(hooks, "PreToolUse").timeout = timeout;
					});
					expect(hookConfigViolations(changed).join(" ")).toContain(
						"TIMEOUT_UNBOUNDED",
					);
				},
			),
			FC,
		);
		for (const timeout of [0, -1, Number.NaN, "10", null]) {
			const changed = mutatedHooks((hooks) => {
				hookFor(hooks, "PreToolUse").timeout = timeout;
			});
			expect(hookConfigViolations(changed).join(" ")).toContain(
				"TIMEOUT_UNBOUNDED",
			);
		}
		for (
			let timeout = 1;
			timeout <= HOOK_CONFIG_TIMEOUT_SECONDS;
			timeout += 1
		) {
			const changed = mutatedHooks((hooks) => {
				hookFor(hooks, "PreToolUse").timeout = timeout;
			});
			expect(hookConfigViolations(changed)).toEqual([]);
		}
	});

	it("rejects an unbounded or self-triggering PostFileSave hook", () => {
		const unbounded = mutatedHooks((hooks) => {
			Reflect.deleteProperty(hookFor(hooks, "PostFileSave"), "matcher");
		});
		expect(hookConfigViolations(unbounded).join(" ")).toContain(
			"SAVE_UNBOUNDED",
		);
		const everything = mutatedHooks((hooks) => {
			hookFor(hooks, "PostFileSave").matcher = ".*";
		});
		expect(hookConfigViolations(everything).join(" ")).toContain(
			"SAVE_LOOPS_ON:",
		);
		const writer = mutatedHooks((hooks) => {
			hookFor(hooks, "PostFileSave").action = {
				type: "command",
				command: "npx biome check --write .",
			};
		});
		expect(hookConfigViolations(writer).join(" ")).toContain(
			"SAVE_COMMAND_WRITES",
		);
		const logsOnly = mutatedHooks((hooks) => {
			hookFor(hooks, "PostFileSave").matcher = "\\.log$";
		});
		expect(hookConfigViolations(logsOnly).join(" ")).toContain(
			"SAVE_MISSES_SOURCE:",
		);
		const brokenRegex = mutatedHooks((hooks) => {
			hookFor(hooks, "PostFileSave").matcher = "(";
		});
		expect(hookConfigViolations(brokenRegex).join(" ")).toContain(
			"SAVE_MATCHER_REGEX",
		);
	});

	it("rejects a gate that is disabled, mis-scoped or on the wrong trigger", () => {
		const disabled = mutatedHooks((hooks) => {
			hookFor(hooks, "PreToolUse").enabled = false;
		});
		expect(hookConfigViolations(disabled).join(" ")).toContain("DISABLED");
		const everyTool = mutatedHooks((hooks) => {
			hookFor(hooks, "PreToolUse").matcher = "*";
		});
		expect(hookConfigViolations(everyTool).join(" ")).toContain("GATE_MATCHER");
		const moved = mutatedHooks((hooks) => {
			hookFor(hooks, "PreToolUse").trigger = "PostToolUse";
		});
		expect(hookConfigViolations(moved).join(" ")).toContain(
			"GATE_WRONG_TRIGGER",
		);
		const duplicated = mutatedHooks((hooks) => {
			hooks.push({ ...hookFor(hooks, "PreToolUse"), name: "second-gate" });
		});
		expect(hookConfigViolations(duplicated)).toContain("GATE_COUNT");
		const prompt = mutatedHooks((hooks) => {
			hookFor(hooks, "PreToolUse").action = { type: "agent", prompt: "allow" };
		});
		expect(hookConfigViolations(prompt).join(" ")).toContain(
			"NOT_COMMAND_ACTION",
		);
	});
});

/* ------------------------------------------------------------------ */
/* 5. Honest native Kiro verification                                   */
/* ------------------------------------------------------------------ */

describe("11-03 native Kiro verification evidence rule", () => {
	const text = read(".kiro/specs/requirements.md");
	const passed = (overrides: Record<string, string>): string => {
		const fields: Record<string, string> = {
			Status: "PASSED",
			"Kiro version observed": "kiro-cli 3.5.0",
			"Documentation consulted": "https://kiro.dev/docs/hooks/",
			"Observed hook blocking":
				"exit 2 on tool_name=mcp_docs_fetch_page, stderr aegis-gate deny UNMAPPED_TOOL",
			"Observed at": "2026-11-25T10:00:00Z",
			...overrides,
		};
		const lines = Object.entries(fields).map(
			([name, value]) => `- ${name}: ${value}`,
		);
		return `${NATIVE_HEADING}\n${lines.join("\n")}\n`;
	};

	it("records the committed status as unverified, never a fake PASSED", () => {
		expect(nativeViolations(text)).toEqual([]);
		expect(nativeStatusOf(text)).toBe("BLOCKED_ENVIRONMENT");
		expect(nativeSection(text)).toContain("Observed hook blocking: NONE");
		expect(text).not.toMatch(/^- Status: PASSED/m);
	});

	it("documents what evidence would promote the status", () => {
		const section = nativeSection(text) ?? "";
		expect(section).toContain("Kiro version observed");
		expect(section).toContain("Documentation consulted");
		expect(section).toContain("exit 2");
		expect(section).toContain("tool_name=");
		expect(section).toContain("https://kiro.dev/docs/hooks/");
	});

	it("accepts PASSED only with a version, docs link, observed block and time", () => {
		expect(nativeViolations(passed({}))).toEqual([]);
		expect(
			nativeViolations(passed({ "Kiro version observed": "unknown" })),
		).toEqual(["PASSED_WITHOUT_VERSION"]);
		expect(
			nativeViolations(passed({ "Documentation consulted": "see docs" })),
		).toEqual(["PASSED_WITHOUT_DOCS"]);
		expect(
			nativeViolations(passed({ "Observed hook blocking": "NONE" })),
		).toEqual(["PASSED_WITHOUT_OBSERVED_BLOCK"]);
		expect(nativeViolations(passed({ "Observed at": "yesterday" }))).toEqual([
			"PASSED_WITHOUT_TIMESTAMP",
		]);
	});

	it("treats a missing IDE or CLI as unverified, not as a pass", () => {
		const blocked = `${NATIVE_HEADING}\n- Status: BLOCKED_ENVIRONMENT\n- Observed hook blocking: NONE\n- Blocker: no Kiro session\n`;
		expect(nativeViolations(blocked)).toEqual([]);
		const claimedWithoutBlocker = blocked.replace(
			"- Blocker: no Kiro session\n",
			"",
		);
		expect(nativeViolations(claimedWithoutBlocker)).toEqual(["NO_BLOCKER"]);
		const claimedObservation = blocked.replace("NONE", "exit 2 happened");
		expect(nativeViolations(claimedObservation)).toEqual([
			"UNVERIFIED_WITH_OBSERVATION_CLAIM",
		]);
		for (const status of ["VERIFIED", "OK", "passed", "SKIPPED", ""]) {
			const forged = blocked.replace("BLOCKED_ENVIRONMENT", status);
			expect(nativeViolations(forged)).toEqual(["UNKNOWN_STATUS"]);
		}
		expect(nativeViolations("no section at all")).toEqual([
			"NO_NATIVE_SECTION",
		]);
	});

	it("does not need Kiro to run and contains no skip or only markers", () => {
		const self = read("tests/unit/11-03.test.ts");
		const markers = ["sk", "on", "to"].map((head, index) =>
			head.concat(["ip", "ly", "do"][index] ?? ""),
		);
		const banned = new RegExp(
			`\\b(?:it|test|describe)\\.(?:${markers.join("|")})\\w*`,
		);
		expect(self).not.toMatch(banned);
		const mocks = ["vi", "jest"].map((lib) => `${lib}.mock`);
		const suppressions = ["ignore", "expect-error"].map(
			(kind) => `@ts-${kind}`,
		);
		for (const word of mocks) expect(self.includes(word)).toBe(false);
		for (const tag of suppressions) expect(self.includes(tag)).toBe(false);
		expect(self).not.toMatch(/process\.env\.(?:KIRO|TERM_PROGRAM)/);
	});
});
