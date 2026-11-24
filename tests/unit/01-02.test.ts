import { spawnSync } from "node:child_process";
import {
	mkdirSync,
	mkdtempSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, matchesGlob, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import config from "../../vitest.config.js";

interface BiomeConfig {
	$schema?: string;
	root?: boolean;
	files?: { includes?: string[]; ignore?: unknown };
	formatter?: { enabled?: boolean; includes?: string[] };
	linter?: { enabled?: boolean; includes?: string[] };
	assist?: { enabled?: boolean };
	overrides?: unknown[];
}

const root = resolve(import.meta.dirname, "..", "..");
const biomeBin = resolve(
	root,
	"node_modules",
	"@biomejs",
	"biome",
	"bin",
	"biome",
);

function readText(file: string): string {
	return readFileSync(resolve(root, file), "utf8");
}

function parseBiome(text: string): BiomeConfig {
	return JSON.parse(text) as BiomeConfig;
}

function runBiome(args: string[], cwd: string, input?: string) {
	return spawnSync(process.execPath, [biomeBin, ...args], {
		cwd,
		encoding: "utf8",
		...(input === undefined ? {} : { input }),
	});
}

function gitCheckIgnore(path: string): boolean {
	const result = spawnSync(
		"git",
		["check-ignore", "--no-index", "--quiet", "--", path],
		{ cwd: root, encoding: "utf8" },
	);
	if (result.status === 0) return true;
	if (result.status === 1) return false;
	throw new Error(`git check-ignore failed for ${path}: ${result.stderr}`);
}

const include = config.test?.include ?? [];
const exclude = config.test?.exclude ?? [];

function collected(path: string): boolean {
	const included = include.some((glob) => matchesGlob(path, glob));
	const excluded = exclude.some((glob) => matchesGlob(path, glob));
	return included && !excluded;
}

describe("01-02 vitest.config.ts", () => {
	it("restricts include strictly to tests/unit/**/*.test.ts", () => {
		expect(include).toEqual(["tests/unit/**/*.test.ts"]);
	});

	it("collects unit tests including this file", () => {
		expect(collected("tests/unit/01-01.test.ts")).toBe(true);
		expect(collected("tests/unit/01-02.test.ts")).toBe(true);
		expect(collected("tests/unit/nested/dir/x.test.ts")).toBe(true);
	});

	it("does not collect e2e tests", () => {
		expect(collected("tests/e2e/12-03.test.ts")).toBe(false);
		expect(collected("tests/e2e/16-03.test.ts")).toBe(false);
		expect(collected("tests/e2e/anything.test.ts")).toBe(false);
	});

	it("explicitly excludes tests/e2e", () => {
		expect(exclude).toContain("tests/e2e/**");
	});

	it("does not enable global skips, only-mode, or hidden failure suppression", () => {
		const test = config.test ?? {};
		expect(test.passWithNoTests ?? false).toBe(false);
		expect(test.allowOnly ?? false).toBe(false);
		expect(test.bail ?? 0).toBe(0);
		expect(test.setupFiles ?? []).toEqual([]);
		expect(test.globalSetup ?? []).toEqual([]);
		expect(test.dangerouslyIgnoreUnhandledErrors ?? false).toBe(false);
	});

	it("contains no skip, only, or suppression directives in source", () => {
		const source = readText("vitest.config.ts");
		for (const forbidden of [
			/\.skip\b/,
			/\.only\b/,
			/@ts-ignore/,
			/@ts-expect-error/,
			/@ts-nocheck/,
			/passWithNoTests\s*:\s*true/,
			/dangerouslyIgnoreUnhandledErrors\s*:\s*true/,
			/TODO|FIXME/,
		]) {
			expect(source, String(forbidden)).not.toMatch(forbidden);
		}
	});
});

describe("01-02 .gitignore", () => {
	const lines = readText(".gitignore")
		.split(/\r?\n/)
		.map((line) => line.trim())
		.filter((line) => line !== "" && !line.startsWith("#"));

	it("ignores .env* and re-includes .env.example after it", () => {
		const ignoreAt = lines.indexOf(".env*");
		const keepAt = lines.indexOf("!.env.example");
		expect(ignoreAt).toBeGreaterThanOrEqual(0);
		expect(keepAt).toBeGreaterThan(ignoreAt);
	});

	it("ignores local env files but keeps .env.example tracked", () => {
		expect(gitCheckIgnore(".env")).toBe(true);
		expect(gitCheckIgnore(".env.local")).toBe(true);
		expect(gitCheckIgnore(".env.production")).toBe(true);
		expect(gitCheckIgnore(".env.example")).toBe(false);
	});

	it("never ignores .kiro/specs, .kiro hooks/steering, or tests", () => {
		expect(gitCheckIgnore(".kiro/specs/requirements.md")).toBe(false);
		expect(gitCheckIgnore(".kiro/specs/design.md")).toBe(false);
		expect(gitCheckIgnore(".kiro/steering/product.md")).toBe(false);
		expect(gitCheckIgnore(".kiro/hooks/aegis.json")).toBe(false);
		expect(gitCheckIgnore("tests/unit/01-02.test.ts")).toBe(false);
		expect(gitCheckIgnore("tests/e2e/12-03.test.ts")).toBe(false);
	});

	it("ignores dependency and build output", () => {
		expect(gitCheckIgnore("node_modules/ajv/package.json")).toBe(true);
		expect(gitCheckIgnore("dist/packages/host/src/cli.js")).toBe(true);
	});

	it("ignores SQLite databases with WAL and SHM sidecars", () => {
		for (const path of [
			"aegis.db",
			"aegis.sqlite",
			"aegis.sqlite3",
			"aegis.db-wal",
			"aegis.db-shm",
			"data/audit.sqlite-wal",
			"data/audit.sqlite-shm",
			"data/audit.sqlite3-wal",
			"data/audit.sqlite3-shm",
		]) {
			expect(gitCheckIgnore(path), path).toBe(true);
		}
	});

	it("ignores logs, local secrets, and the kiro-runner scratch directory", () => {
		for (const path of [
			"npm-debug.log",
			"logs/run.log",
			"signing.key",
			"certs/server.pem",
			".kiro-runner/credits.jsonl",
			".kiro-runner/brief_01-02.xml",
		]) {
			expect(gitCheckIgnore(path), path).toBe(true);
		}
	});

	it("does not ignore source, config, or planning files", () => {
		for (const path of [
			"package.json",
			"package-lock.json",
			"tsconfig.json",
			"biome.json",
			"vitest.config.ts",
			"packages/core/src/index.ts",
			"packages/core/data/confusables.txt",
			"packages/host/src/schema.sql",
			".planning/EXECUTION_CONTRACT.md",
		]) {
			expect(gitCheckIgnore(path), path).toBe(false);
		}
	});
});

describe("01-02 biome.json", () => {
	const text = readText("biome.json");

	it("parses as JSON", () => {
		const parsed = parseBiome(text);
		expect(typeof parsed).toBe("object");
	});

	it("rejects syntactically broken configuration", () => {
		expect(() => parseBiome(text.replace(/\}\s*$/, ""))).toThrow();
		expect(() => parseBiome(`${text.trimEnd()},,`)).toThrow();
	});

	it("is a valid Biome 2.6.4 configuration according to the real CLI", () => {
		const result = runBiome(["check", "biome.json"], root);
		expect(result.stderr + result.stdout).not.toMatch(/deserial|unknown key/i);
		expect(result.status, result.stdout + result.stderr).toBe(0);
	});

	it("targets the installed Biome schema version", () => {
		const parsed = parseBiome(text);
		expect(parsed.$schema).toContain("2.6.4");
	});

	it("keeps formatter, linter, and assist enabled", () => {
		const parsed = parseBiome(text);
		expect(parsed.formatter?.enabled).not.toBe(false);
		expect(parsed.linter?.enabled).not.toBe(false);
		expect(parsed.assist?.enabled).not.toBe(false);
	});

	it("uses Biome v2 files.includes and not the removed v1 files.ignore", () => {
		const parsed = parseBiome(text);
		expect(parsed.files?.ignore).toBeUndefined();
		expect(Array.isArray(parsed.files?.includes)).toBe(true);
	});

	it("only negates generated or local-state paths in files.includes", () => {
		const includes = parseBiome(text).files?.includes ?? [];
		const allowedNegations = new Set([
			"!dist",
			"!node_modules",
			"!.kiro-runner",
			"!package-lock.json",
		]);
		for (const entry of includes) {
			if (entry.startsWith("!")) {
				expect(allowedNegations.has(entry), entry).toBe(true);
			}
		}
		for (const mustSkip of ["!dist", "!node_modules", "!.kiro-runner"]) {
			expect(includes, mustSkip).toContain(mustSkip);
		}
	});

	it("does not ignore TypeScript sources or tests via formatter or linter includes", () => {
		const parsed = parseBiome(text);
		for (const section of [parsed.formatter, parsed.linter]) {
			for (const entry of section?.includes ?? []) {
				expect(entry.startsWith("!"), entry).toBe(false);
			}
		}
		expect(parsed.overrides ?? []).toEqual([]);
	});

	it("does not contain broad suppression markers", () => {
		expect(text).not.toMatch(/biome-ignore/);
		expect(text).not.toMatch(/"off"/);
	});

	it("really formats a TypeScript source path (not ignored) and skips dist output", () => {
		const messy = "const   a  =  1\n";
		const source = runBiome(
			["format", "--stdin-file-path=packages/core/src/x.ts"],
			root,
			messy,
		);
		expect(source.status, source.stderr).toBe(0);
		expect(source.stdout).toBe("const a = 1;\n");

		const test = runBiome(
			["format", "--stdin-file-path=tests/unit/x.test.ts"],
			root,
			messy,
		);
		expect(test.stdout).toBe("const a = 1;\n");
	});

	it("really lints TypeScript sources with the recommended rules", () => {
		const dir = mkdtempSync(join(tmpdir(), "aegis-biome-"));
		try {
			writeFileSync(join(dir, "biome.json"), text);
			mkdirSync(join(dir, "packages", "core", "src"), { recursive: true });
			writeFileSync(
				join(dir, "packages", "core", "src", "bad.ts"),
				"var unused = 1;\ndebugger;\n",
			);
			const result = runBiome(["lint", "packages"], dir);
			expect(result.status, result.stdout).not.toBe(0);
			expect(result.stdout + result.stderr).toMatch(/noVar|noDebugger/);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});

	it("rejects a broken biome.json through the real CLI", () => {
		const dir = mkdtempSync(join(tmpdir(), "aegis-biome-bad-"));
		try {
			writeFileSync(join(dir, "biome.json"), `${text.trimEnd()},,`);
			const result = runBiome(["check", "biome.json"], dir);
			expect(result.status).not.toBe(0);
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});
