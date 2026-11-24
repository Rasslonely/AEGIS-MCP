import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

interface PackageJson {
	name?: string;
	type?: string;
	packageManager?: string;
	workspaces?: unknown;
	bin?: Record<string, string>;
	files?: string[];
	scripts?: Record<string, string>;
	dependencies?: Record<string, string>;
	devDependencies?: Record<string, string>;
}

interface LockPackage {
	version?: string;
	dependencies?: Record<string, string>;
	devDependencies?: Record<string, string>;
}

interface Lockfile {
	lockfileVersion?: number;
	packages?: Record<string, LockPackage>;
}

interface TsConfig {
	include?: string[];
	compilerOptions?: Record<string, unknown>;
}

const root = resolve(import.meta.dirname, "..", "..");

function readJson<T>(file: string): T {
	return JSON.parse(readFileSync(resolve(root, file), "utf8")) as T;
}

const pkg = readJson<PackageJson>("package.json");
const lock = readJson<Lockfile>("package-lock.json");
const tsconfig = readJson<TsConfig>("tsconfig.json");
const scripts = pkg.scripts ?? {};
const compilerOptions = tsconfig.compilerOptions ?? {};

const runtimeDependencies: Record<string, string> = {
	ajv: "8.20.0",
	"json-canonicalize": "3.0.1",
};

const devDependencies: Record<string, string> = {
	typescript: "5.9.3",
	vitest: "5.1.0",
	vite: "8.3.5",
	"fast-check": "4.10.2",
	"@types/node": "24.19.2",
	"@biomejs/biome": "2.6.4",
	"@playwright/test": "1.64.1",
};

function script(name: string): string {
	const value = scripts[name];
	expect(value, `script ${name} must exist`).toBeTypeOf("string");
	return value as string;
}

describe("01-01 package manifest", () => {
	it("is a single ESM npm package pinned to npm 11.13.0", () => {
		expect(pkg.type).toBe("module");
		expect(pkg.packageManager).toBe("npm@11.13.0");
		expect(pkg.workspaces).toBeUndefined();
	});

	it("pins exactly the nine direct dependencies without range prefixes", () => {
		expect(pkg.dependencies).toEqual(runtimeDependencies);
		expect(pkg.devDependencies).toEqual(devDependencies);
		const all = { ...pkg.dependencies, ...pkg.devDependencies };
		expect(Object.keys(all)).toHaveLength(9);
		for (const [name, version] of Object.entries(all)) {
			expect(version, name).toMatch(/^\d+\.\d+\.\d+$/);
			expect(version, name).not.toMatch(/[\^~]/);
		}
	});

	it("excludes jsdom and any MCP SDK", () => {
		const names = [
			...Object.keys(pkg.dependencies ?? {}),
			...Object.keys(pkg.devDependencies ?? {}),
			...Object.keys(lock.packages ?? {}),
		];
		expect(names.filter((n) => n.includes("jsdom"))).toEqual([]);
		expect(names.filter((n) => n.includes("@modelcontextprotocol"))).toEqual(
			[],
		);
	});

	it("declares the CLI bin and a files allowlist that excludes tests", () => {
		expect(pkg.bin).toEqual({
			"aegis-mcp-proxy": "dist/packages/host/src/cli.js",
		});
		expect(pkg.files).toContain("dist");
		expect(pkg.files).toContain("!dist/tests");
		expect(pkg.files?.some((f) => f.startsWith("tests"))).toBe(false);
	});
});

describe("01-01 package-lock.json", () => {
	it("is lockfileVersion 3", () => {
		expect(lock.lockfileVersion).toBe(3);
	});

	it("is in sync with package.json", () => {
		const rootEntry = lock.packages?.[""];
		expect(rootEntry?.dependencies).toEqual(runtimeDependencies);
		expect(rootEntry?.devDependencies).toEqual(devDependencies);
		const all = { ...runtimeDependencies, ...devDependencies };
		for (const [name, version] of Object.entries(all)) {
			expect(lock.packages?.[`node_modules/${name}`]?.version, name).toBe(
				version,
			);
		}
	});
});

describe("01-01 tsconfig.json", () => {
	it("enables the required strict NodeNext configuration", () => {
		expect(compilerOptions.rootDir).toBe(".");
		expect(compilerOptions.target).toBe("ES2023");
		expect(compilerOptions.module).toBe("NodeNext");
		expect(compilerOptions.moduleResolution).toBe("NodeNext");
		expect(compilerOptions.strict).toBe(true);
		expect(compilerOptions.noEmit).toBe(true);
		expect(compilerOptions.noUncheckedIndexedAccess).toBe(true);
		expect(compilerOptions.exactOptionalPropertyTypes).toBe(true);
		expect(compilerOptions.useUnknownInCatchVariables).toBe(true);
	});

	it("does not enable declaration output", () => {
		expect(compilerOptions.declaration ?? false).toBe(false);
		expect(compilerOptions.declarationMap ?? false).toBe(false);
	});
});

describe("01-01 package scripts", () => {
	it("defines the simple runner scripts", () => {
		expect(script("test")).toBe("vitest run");
		expect(script("typecheck")).toBe("tsc --noEmit");
		expect(script("lint")).toBe("biome check .");
		expect(script("test:e2e")).toBe("playwright test tests/e2e/12-03.test.ts");
		expect(script("test:e2e:prod")).toBe(
			"playwright test tests/e2e/16-03.test.ts",
		);
		expect(script("bench")).toBe("node dist/packages/bench/src/run.js");
	});

	it("build:host compiles with tsc and copies exactly the two assets", () => {
		const host = script("build:host");
		expect(host).toContain("tsc --outDir dist --noEmit false");
		expect(host).toContain("packages/host/src/schema.sql");
		expect(host).toContain("packages/core/data/confusables.txt");
		expect(host).toContain("copyFileSync");
		expect(host.match(/copyFileSync\(/g)).toHaveLength(2);
	});

	it("build:web uses the Vite JS API with build-owned stable worker entries", () => {
		const web = script("build:web");
		expect(web).toContain("from'vite'");
		expect(web).toContain("apps/crucible");
		expect(web).toContain("../../dist/crucible");
		expect(web).toContain("apps/crucible/src/worker.ts");
		expect(web).toContain("aegis-worker");
		expect(web).toContain("schema-worker");
		expect(web).toContain("assets/[name].js");
		expect(web).toContain("virtual:aegis-entry-controller");
		expect(web).toContain("virtual:aegis-entry-schema");
		expect(web).toContain("__AEGIS_WORKER_BRANCH__");
	});

	it("build:web branch selection is not driven by runtime input", () => {
		const web = script("build:web");
		for (const forbidden of [
			"location",
			"URLSearchParams",
			"process.env",
			"import.meta.env",
		]) {
			expect(web, forbidden).not.toContain(forbidden);
		}
	});

	it("build:console runs Vite with the console root and outDir", () => {
		const consoleBuild = script("build:console");
		expect(consoleBuild).toContain("vite build apps/console");
		expect(consoleBuild).toContain("--outDir ../../dist/console");
	});

	it("composes build and build:all sequentially", () => {
		expect(script("build")).toBe("npm run build:host && npm run build:web");
		expect(script("build:all")).toBe(
			"npm run build:host && npm run build:web && npm run build:console",
		);
	});
});
