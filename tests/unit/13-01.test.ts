import {
	mkdirSync,
	mkdtempSync,
	readFileSync,
	realpathSync,
	rmSync,
	symlinkSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, sep } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import {
	type OciLaunchSpec,
	RUNTIME_KINDS,
} from "../../packages/core/src/contracts.js";
import {
	DOMAINS,
	importPrivateKeyPkcs8,
	signDomainPayload,
} from "../../packages/core/src/crypto.js";
import { createNodeInstallInspector } from "../../packages/host/src/bootstrap.js";
import { KeyTrustStore } from "../../packages/host/src/keys.js";
import {
	type InstallInspector,
	LaunchError,
	type LaunchErrorCode,
} from "../../packages/host/src/launch-profile.js";
import {
	buildOciLaunchArgs,
	OciPinError,
	type OciPinErrorCode,
	parseOciImageDigest,
	validateOciEntrypointArgs,
	validateOciImageRef,
} from "../../packages/host/src/oci-pin.js";
import {
	assertValidatedRuntimeLaunch,
	isValidatedRuntimeLaunch,
	type NativeRuntimeInput,
	type OciRuntimeInput,
	type PythonRuntimeInput,
	ValidatedRuntimeLaunch,
	validateNativeLaunch,
	validateOciRuntimeLaunch,
	validatePythonLaunch,
	validateRuntimeLaunch,
} from "../../packages/host/src/runtimes.js";

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

const IS_WINDOWS = process.platform === "win32";
const PYTHON_NAME = IS_WINDOWS ? "python.exe" : "python";
const NATIVE_NAME = IS_WINDOWS ? "tool.exe" : "tool";
const DOCKER_NAME = IS_WINDOWS ? "docker.exe" : "docker";
const NODE_NAME = IS_WINDOWS ? "node.exe" : "node";
const DIGEST = "c".repeat(64);

/* ------------------------------------------------------------------ */
/* Fixture: real files in a temp tree, real inspector                  */
/* ------------------------------------------------------------------ */

const created: string[] = [];

function tempDir(): string {
	const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "aegis-13-01-")));
	created.push(dir);
	return dir;
}

afterAll(() => {
	for (const dir of created.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

async function fileDigest(path: string): Promise<string> {
	return sha256(new Uint8Array(readFileSync(path)));
}

async function errorOf(operation: Promise<unknown>): Promise<unknown> {
	try {
		await operation;
	} catch (error) {
		return error;
	}
	throw new Error("expected the operation to reject");
}

async function expectLaunchError(
	operation: Promise<unknown>,
	code: LaunchErrorCode,
): Promise<void> {
	const error = await errorOf(operation);
	expect(error).toBeInstanceOf(LaunchError);
	expect(error).toMatchObject({ code });
}

function expectOciError(operation: () => unknown, code: OciPinErrorCode): void {
	let caught: unknown;
	try {
		operation();
	} catch (error) {
		caught = error;
	}
	expect(caught).toBeInstanceOf(OciPinError);
	expect(caught).toMatchObject({ code });
}

function inspectorWith(overrides: Partial<InstallInspector>): InstallInspector {
	return { ...createNodeInstallInspector(), ...overrides };
}

function writableAt(target: string): Partial<InstallInspector> {
	const key = (path: string) => path.toLowerCase();
	return {
		untrustedWritersOf: (path) =>
			key(path) === key(target) ? ["BUILTIN\\Users"] : [],
		untrustedWritersInTree: (root) =>
			key(target).startsWith(key(root)) ? ["BUILTIN\\Users"] : [],
	};
}

/** Returns different bytes for `target` from the second read onwards. */
function shiftingInspector(target: string): InstallInspector {
	const real = createNodeInstallInspector();
	let reads = 0;
	return {
		...real,
		readFile: (path, maxBytes) => {
			const bytes = real.readFile(path, maxBytes);
			if (path !== target) {
				return bytes;
			}
			reads += 1;
			return reads > 1 ? Uint8Array.from([...bytes, 1]) : bytes;
		},
	};
}

function nativeBytes(tag: string): Uint8Array {
	const header = IS_WINDOWS
		? [0x4d, 0x5a]
		: process.platform === "darwin"
			? [0xcf, 0xfa, 0xed, 0xfe]
			: [0x7f, 0x45, 0x4c, 0x46];
	return Uint8Array.from([...header, ...Buffer.from(tag)]);
}

/* ------------------------------------------------------------------ */
/* Python layout                                                       */
/* ------------------------------------------------------------------ */

interface PythonLayout {
	base: string;
	installRoot: string;
	cwd: string;
	venvRoot: string;
	binDir: string;
	python: string;
	script: string;
	lock: string;
	outsideDir: string;
}

function buildPythonLayout(lockName = "requirements.txt"): PythonLayout {
	const base = tempDir();
	const installRoot = join(base, "install");
	const cwd = join(installRoot, "server");
	const venvRoot = join(base, "venv");
	const binDir = join(venvRoot, IS_WINDOWS ? "Scripts" : "bin");
	const outsideDir = join(base, "outside");
	mkdirSync(cwd, { recursive: true });
	mkdirSync(binDir, { recursive: true });
	mkdirSync(outsideDir);
	const layout: PythonLayout = {
		base,
		installRoot,
		cwd,
		venvRoot,
		binDir,
		python: join(binDir, PYTHON_NAME),
		script: join(cwd, "server.py"),
		lock: join(cwd, lockName),
		outsideDir,
	};
	writeFileSync(layout.python, "pretend python runtime bytes\n");
	writeFileSync(layout.script, "print('reviewed')\n");
	writeFileSync(layout.lock, "mcp==1.0.0\n");
	writeFileSync(join(outsideDir, PYTHON_NAME), "outside python bytes\n");
	writeFileSync(join(outsideDir, "evil.py"), "print('outside')\n");
	return layout;
}

async function pythonInput(
	layout: PythonLayout,
	overrides: Partial<PythonRuntimeInput> = {},
): Promise<PythonRuntimeInput> {
	const input: PythonRuntimeInput = {
		runtimeKind: "python",
		installRoot: layout.installRoot,
		venvRoot: layout.venvRoot,
		executable: layout.python,
		executableSha256: await fileDigest(layout.python),
		argv: ["-I", "-u", layout.script, "--port=8080"],
		cwd: layout.cwd,
		envAllowlist: ["SystemRoot"],
		entrypointSha256: await fileDigest(layout.script),
		lockfilePath: layout.lock,
		lockfileSha256: await fileDigest(layout.lock),
	};
	return { ...input, ...overrides };
}

/* ------------------------------------------------------------------ */
/* Native and OCI layouts                                              */
/* ------------------------------------------------------------------ */

interface NativeLayout {
	base: string;
	operatorRoot: string;
	executable: string;
	cwd: string;
	outsideDir: string;
}

function buildNativeLayout(): NativeLayout {
	const base = tempDir();
	const operatorRoot = join(base, "operator");
	const cwd = join(base, "work");
	const outsideDir = join(base, "outside");
	mkdirSync(operatorRoot);
	mkdirSync(cwd);
	mkdirSync(outsideDir);
	const executable = join(operatorRoot, NATIVE_NAME);
	writeFileSync(executable, nativeBytes("reviewed"));
	writeFileSync(join(outsideDir, NATIVE_NAME), nativeBytes("outside"));
	return { base, operatorRoot, executable, cwd, outsideDir };
}

async function nativeInput(
	layout: NativeLayout,
	overrides: Partial<NativeRuntimeInput> = {},
): Promise<NativeRuntimeInput> {
	const argv = ["--stdio", "--level=2"];
	const input: NativeRuntimeInput = {
		runtimeKind: "native",
		operatorRoot: layout.operatorRoot,
		executable: layout.executable,
		executableSha256: await fileDigest(layout.executable),
		argv,
		expectedArgv: argv,
		cwd: layout.cwd,
		envAllowlist: ["SystemRoot"],
	};
	return { ...input, ...overrides };
}

interface OciLayout {
	base: string;
	runtimeDir: string;
	executable: string;
	cwd: string;
}

function buildOciLayout(): OciLayout {
	const base = tempDir();
	const runtimeDir = join(base, "runtime");
	const cwd = join(base, "work");
	mkdirSync(runtimeDir);
	mkdirSync(cwd);
	const executable = join(runtimeDir, DOCKER_NAME);
	writeFileSync(executable, nativeBytes("container runtime"));
	return { base, runtimeDir, executable, cwd };
}

function ociSpec(overrides: Partial<OciLaunchSpec> = {}): OciLaunchSpec {
	return {
		schemaVersion: 1,
		imageRef: `registry.example/aegis/server@sha256:${DIGEST}`,
		imageDigestSha256: DIGEST,
		readOnlyRootfs: true,
		dropCapabilities: "ALL",
		networkMode: "none",
		entrypointArgs: ["--stdio"],
		...overrides,
	};
}

async function ociInput(
	layout: OciLayout,
	overrides: Partial<OciRuntimeInput> = {},
): Promise<OciRuntimeInput> {
	const input: OciRuntimeInput = {
		runtimeKind: "oci",
		executable: layout.executable,
		executableSha256: await fileDigest(layout.executable),
		ociSpec: ociSpec(),
		cwd: layout.cwd,
		envAllowlist: ["SystemRoot"],
	};
	return { ...input, ...overrides };
}

/* ------------------------------------------------------------------ */
/* Python grammar and dependency-closure pinning                       */
/* ------------------------------------------------------------------ */

describe("13-01 python runtime grammar", () => {
	it("issues a branded launch for a pinned venv interpreter, script and lockfile", async () => {
		const layout = buildPythonLayout();
		const input = await pythonInput(layout);
		const launch = await validatePythonLaunch(input);
		expect(launch).toBeInstanceOf(ValidatedRuntimeLaunch);
		expect(isValidatedRuntimeLaunch(launch)).toBe(true);
		expect(launch.runtimeKind).toBe("python");
		expect(launch.executable).toBe(layout.python);
		expect(launch.executableSha256).toBe(input.executableSha256);
		expect(launch.argv).toEqual(input.argv);
		expect(launch.cwd).toBe(layout.cwd);
		expect(launch.shell).toBe(false);
		expect(launch.envAllowlist).toEqual(["SystemRoot"]);
		expect(launch.lockfilePath).toBe(layout.lock);
		expect(launch.lockfileSha256).toBe(input.lockfileSha256);
		expect(launch.ociSpec).toBeUndefined();
		expect(Object.isFrozen(launch)).toBe(true);
		expect(Object.isFrozen(launch.argv)).toBe(true);
		expect(Object.isFrozen(launch.envAllowlist)).toBe(true);
		expect(Reflect.set(launch, "shell", true)).toBe(false);
	});

	it("accepts uv.lock and pyproject.toml as dependency locks", async () => {
		for (const name of ["uv.lock", "pyproject.toml"]) {
			const layout = buildPythonLayout(name);
			const launch = await validatePythonLaunch(await pythonInput(layout));
			expect(launch.lockfilePath).toBe(layout.lock);
		}
	});

	it("accepts a reviewed non-downloader module without an entrypoint file", async () => {
		const layout = buildPythonLayout();
		const { entrypointSha256: _unused, ...rest } = await pythonInput(layout);
		const launch = await validatePythonLaunch({
			...rest,
			argv: ["-I", "-m", "aegis_server.app", "--stdio"],
		});
		expect(launch.argv).toEqual(["-I", "-m", "aegis_server.app", "--stdio"]);
	});

	it.each([
		["-c"],
		["-Ic"],
		["-uc"],
		["-Bc"],
		["-Ec"],
		["--command"],
		["-Im"],
		["-X"],
		["-W"],
		["-i"],
		["-"],
	])("rejects the inline-code or unsafe interpreter flag %s", async (flag) => {
		const layout = buildPythonLayout();
		const input = await pythonInput(layout, {
			argv: [flag, "import os; os.system('id')"],
		});
		await expectLaunchError(validatePythonLaunch(input), "ARGV_NOT_ALLOWED");
	});

	it.each([
		["pip"],
		["uv"],
		["ensurepip"],
		["pip._internal"],
		["pipx"],
		["venv"],
		["runpy"],
		["code"],
	])("rejects -m %s", async (moduleName) => {
		const layout = buildPythonLayout();
		const { entrypointSha256: _unused, ...rest } = await pythonInput(layout);
		await expectLaunchError(
			validatePythonLaunch({
				...rest,
				argv: ["-m", moduleName, "install", "evil"],
			}),
			"ARGV_NOT_ALLOWED",
		);
	});

	it("rejects a bare interpreter that would open a REPL and malformed module names", async () => {
		const layout = buildPythonLayout();
		for (const argv of [
			[],
			["-I"],
			["-m"],
			["-m", "bad module"],
			["-m", "-c"],
		]) {
			await expectLaunchError(
				validatePythonLaunch(await pythonInput(layout, { argv })),
				"ARGV_NOT_ALLOWED",
			);
		}
	});

	it.each([["uvx"], ["pip"], ["pip3"], ["npx"], ["pipx"]])(
		"rejects the downloader token %s anywhere in argv",
		async (token) => {
			const layout = buildPythonLayout();
			const input = await pythonInput(layout, {
				argv: ["-I", layout.script, token, "install"],
			});
			await expectLaunchError(validatePythonLaunch(input), "ARGV_NOT_ALLOWED");
		},
	);

	it("rejects single-dash and denied long options after the entrypoint", async () => {
		const layout = buildPythonLayout();
		for (const arg of [
			"-c",
			"-x",
			"--command=1",
			"--eval",
			"a b",
			"a;b",
			"$(x)",
		]) {
			const input = await pythonInput(layout, {
				argv: ["-I", layout.script, arg],
			});
			await expectLaunchError(validatePythonLaunch(input), "ARGV_NOT_ALLOWED");
		}
	});

	it.each([
		["PYTHONPATH"],
		["PYTHONSTARTUP"],
		["PYTHONHOME"],
		["PYTHONUSERBASE"],
		["pythonpath"],
		["LD_PRELOAD"],
		["PIP_INDEX_URL"],
		["UV_INDEX_URL"],
	])("rejects %s in envAllowlist", async (name) => {
		const layout = buildPythonLayout();
		const input = await pythonInput(layout, { envAllowlist: ["PATH", name] });
		await expectLaunchError(
			validatePythonLaunch(input),
			"ENV_NAME_NOT_ALLOWED",
		);
	});

	it("rejects duplicate or malformed environment names", async () => {
		const layout = buildPythonLayout();
		for (const envAllowlist of [["A", "a"], ["1BAD"], ["A=B"], [""]]) {
			await expectLaunchError(
				validatePythonLaunch(await pythonInput(layout, { envAllowlist })),
				"SHAPE_INVALID",
			);
		}
	});

	it("rejects batch launchers and non-python interpreters", async () => {
		const layout = buildPythonLayout();
		for (const name of ["python.cmd", "python.bat", "PYTHON.CMD"]) {
			const path = join(layout.binDir, name);
			writeFileSync(path, "@echo off\n");
			const input = await pythonInput(layout, {
				executable: path,
				executableSha256: await fileDigest(path),
			});
			await expectLaunchError(
				validatePythonLaunch(input),
				"BATCH_LAUNCH_UNSUPPORTED",
			);
		}
		const batchScript = join(layout.cwd, "run.bat");
		writeFileSync(batchScript, "@echo off\n");
		await expectLaunchError(
			validatePythonLaunch(
				await pythonInput(layout, { argv: ["-I", batchScript] }),
			),
			"BATCH_LAUNCH_UNSUPPORTED",
		);
		for (const name of ["uvx", "pip", "npx", "node", "bash"]) {
			const path = join(layout.binDir, IS_WINDOWS ? `${name}.exe` : name);
			writeFileSync(path, "downloader\n");
			const input = await pythonInput(layout, {
				executable: path,
				executableSha256: await fileDigest(path),
			});
			await expectLaunchError(
				validatePythonLaunch(input),
				"EXECUTABLE_NOT_ALLOWED",
			);
		}
	});

	it("requires a canonical script path with a .py extension", async () => {
		const layout = buildPythonLayout();
		await expectLaunchError(
			validatePythonLaunch(
				await pythonInput(layout, { argv: ["-I", "server.py"] }),
			),
			"PATH_INVALID",
		);
		const text = join(layout.cwd, "server.txt");
		writeFileSync(text, "x\n");
		await expectLaunchError(
			validatePythonLaunch(await pythonInput(layout, { argv: ["-I", text] })),
			"ENTRYPOINT_NOT_ALLOWED",
		);
	});

	it("fails closed when the lockfile is missing, unrecognised or not a file", async () => {
		const layout = buildPythonLayout();
		const input = await pythonInput(layout);
		const other = join(layout.cwd, "poetry.lock");
		writeFileSync(other, "x\n");
		const unrecognised = await pythonInput(layout, {
			lockfilePath: other,
			lockfileSha256: await fileDigest(other),
		});
		rmSync(layout.lock);
		await expectLaunchError(validatePythonLaunch(input), "LOCK_MISSING");
		await expectLaunchError(validatePythonLaunch(unrecognised), "LOCK_MISSING");
		mkdirSync(layout.lock);
		await expectLaunchError(validatePythonLaunch(input), "PATH_KIND_INVALID");
	});

	it.each([["requirements.txt"], ["uv.lock"], ["pyproject.toml"]])(
		"rejects a %s whose SHA-256 differs from the reviewed digest",
		async (name) => {
			const layout = buildPythonLayout(name);
			const input = await pythonInput(layout);
			writeFileSync(layout.lock, "mcp==9.9.9\nevil==1.0\n");
			await expectLaunchError(
				validatePythonLaunch(input),
				"LOCK_DIGEST_MISMATCH",
			);
		},
	);

	it("rejects an interpreter or script whose digest changed after review", async () => {
		const layout = buildPythonLayout();
		const input = await pythonInput(layout);
		writeFileSync(layout.python, "swapped interpreter\n");
		await expectLaunchError(
			validatePythonLaunch(input),
			"EXECUTABLE_DIGEST_MISMATCH",
		);
		const fresh = buildPythonLayout();
		const reviewed = await pythonInput(fresh);
		writeFileSync(fresh.script, "print('tampered')\n");
		await expectLaunchError(
			validatePythonLaunch(reviewed),
			"ENTRYPOINT_DIGEST_MISMATCH",
		);
	});

	it("requires an entrypoint digest whenever a script file is launched", async () => {
		const layout = buildPythonLayout();
		const { entrypointSha256: _unused, ...rest } = await pythonInput(layout);
		await expectLaunchError(
			validatePythonLaunch(rest),
			"ENTRYPOINT_DIGEST_MISMATCH",
		);
	});

	it("detects a file that changes between the first and second digest pass", async () => {
		const layout = buildPythonLayout();
		const input = await pythonInput(layout);
		for (const target of [layout.python, layout.script, layout.lock]) {
			await expectLaunchError(
				validatePythonLaunch(input, { inspector: shiftingInspector(target) }),
				"CHANGED_DURING_VALIDATION",
			);
		}
	});

	it("rejects an interpreter outside the venv and a script outside the install root", async () => {
		const layout = buildPythonLayout();
		const outside = join(layout.outsideDir, PYTHON_NAME);
		await expectLaunchError(
			validatePythonLaunch(
				await pythonInput(layout, {
					executable: outside,
					executableSha256: await fileDigest(outside),
				}),
			),
			"PATH_OUTSIDE_ROOT",
		);
		const evil = join(layout.outsideDir, "evil.py");
		await expectLaunchError(
			validatePythonLaunch(
				await pythonInput(layout, {
					argv: ["-I", evil],
					entrypointSha256: await fileDigest(evil),
				}),
			),
			"PATH_OUTSIDE_ROOT",
		);
		await expectLaunchError(
			validatePythonLaunch(
				await pythonInput(layout, { cwd: layout.outsideDir }),
			),
			"PATH_OUTSIDE_ROOT",
		);
	});

	it("rejects a symlink or junction that escapes the venv", async () => {
		const layout = buildPythonLayout();
		const linkedBin = join(layout.venvRoot, "linked");
		symlinkSync(layout.outsideDir, linkedBin, "junction");
		const escaped = join(linkedBin, PYTHON_NAME);
		await expectLaunchError(
			validatePythonLaunch(
				await pythonInput(layout, {
					executable: escaped,
					executableSha256: await fileDigest(escaped),
				}),
			),
			"PATH_NOT_REAL",
		);
		const linkedSrc = join(layout.cwd, "linked");
		symlinkSync(layout.outsideDir, linkedSrc, "junction");
		const script = join(linkedSrc, "evil.py");
		await expectLaunchError(
			validatePythonLaunch(
				await pythonInput(layout, {
					argv: ["-I", script],
					entrypointSha256: await fileDigest(script),
				}),
			),
			"PATH_NOT_REAL",
		);
	});

	it("rejects non-canonical and non-real roots", async () => {
		const layout = buildPythonLayout();
		await expectLaunchError(
			validatePythonLaunch(
				await pythonInput(layout, {
					venvRoot: `${layout.venvRoot}${IS_WINDOWS ? "\\" : "/"}..`,
				}),
			),
			"INSTALL_ROOT_INVALID",
		);
		await expectLaunchError(
			validatePythonLaunch(
				await pythonInput(layout, {
					installRoot: join(layout.base, "missing"),
				}),
			),
			"INSTALL_ROOT_INVALID",
		);
	});

	it.each([
		["executable", (l: PythonLayout) => l.python],
		["venv", (l: PythonLayout) => l.venvRoot],
		["lockfile", (l: PythonLayout) => l.lock],
		["cwd", (l: PythonLayout) => l.cwd],
		["entrypoint", (l: PythonLayout) => l.script],
	])("rejects an untrusted writer on the %s", async (_name, pick) => {
		const layout = buildPythonLayout();
		const input = await pythonInput(layout);
		await expectLaunchError(
			validatePythonLaunch(input, {
				inspector: inspectorWith(writableAt(pick(layout))),
			}),
			"UNTRUSTED_WRITABLE",
		);
	});

	it("rejects an argv that differs from the exact reviewed argv", async () => {
		const layout = buildPythonLayout();
		const input = await pythonInput(layout, {
			expectedArgv: ["-I", layout.script, "--port=9090"],
		});
		await expectLaunchError(validatePythonLaunch(input), "ARGV_MISMATCH");
	});
});

/* ------------------------------------------------------------------ */
/* OCI digest pinning                                                  */
/* ------------------------------------------------------------------ */

describe("13-01 OCI digest pinning", () => {
	it("builds the exact hardened argv for networkMode none", () => {
		const args = buildOciLaunchArgs(ociSpec());
		expect(args).toEqual([
			"run",
			"--rm",
			"-i",
			"--read-only",
			"--cap-drop=ALL",
			"--network=none",
			"--",
			`registry.example/aegis/server@sha256:${DIGEST}`,
			"--stdio",
		]);
		expect(Object.isFrozen(args)).toBe(true);
	});

	it("builds an explicit reviewed network flag for egress_reviewed", () => {
		const spec = ociSpec({ networkMode: "egress_reviewed" });
		expect(buildOciLaunchArgs(spec)).toContain("--network=bridge");
		expect(buildOciLaunchArgs(spec)).not.toContain("--network=none");
		expect(
			buildOciLaunchArgs(spec, { egressNetwork: "aegis-egress" }),
		).toContain("--network=aegis-egress");
		for (const args of [
			buildOciLaunchArgs(spec),
			buildOciLaunchArgs(ociSpec()),
		]) {
			expect(args.slice(0, 5)).toEqual([
				"run",
				"--rm",
				"-i",
				"--read-only",
				"--cap-drop=ALL",
			]);
			expect(args[6]).toBe("--");
		}
	});

	it("rejects unsafe or contradictory network selections", () => {
		const egress = ociSpec({ networkMode: "egress_reviewed" });
		for (const egressNetwork of [
			"host",
			"HOST",
			"none",
			"container",
			"a b",
			"--x",
			"",
			"net:1",
		]) {
			expectOciError(
				() => buildOciLaunchArgs(egress, { egressNetwork }),
				"NETWORK_INVALID",
			);
		}
		expectOciError(
			() => buildOciLaunchArgs(ociSpec(), { egressNetwork: "aegis-egress" }),
			"NETWORK_INVALID",
		);
	});

	it("extracts the digest only from a well-formed immutable reference", () => {
		expect(
			parseOciImageDigest(
				`registry.example:5000/aegis/server@sha256:${DIGEST}`,
			),
		).toBe(DIGEST);
		expect(parseOciImageDigest(`server@sha256:${DIGEST}`)).toBe(DIGEST);
	});

	it.each([
		["server:latest"],
		["registry.example/aegis/server:1.0"],
		["registry.example/aegis/server"],
		[`registry.example/aegis/server@sha512:${DIGEST}`],
	])("rejects the mutable reference %s", (imageRef) => {
		expectOciError(
			() => parseOciImageDigest(imageRef),
			"IMAGE_NOT_DIGEST_PINNED",
		);
		expectOciError(
			() => validateOciImageRef(imageRef, DIGEST),
			"IMAGE_NOT_DIGEST_PINNED",
		);
	});

	it.each([
		["short digest", "registry.example/aegis/server@sha256:abc123"],
		["63 hex characters", `server@sha256:${"a".repeat(63)}`],
		["65 hex characters", `server@sha256:${"a".repeat(65)}`],
		["uppercase hex", `server@sha256:${"A".repeat(64)}`],
		["non-hex digits", `server@sha256:${"g".repeat(64)}`],
		["trailing newline", `server@sha256:${DIGEST}\n`],
		["tag with digest marker", `server:latest@sha256:${DIGEST}`],
		["uppercase repository", `Server@sha256:${DIGEST}`],
		["empty repository", `@sha256:${DIGEST}`],
		["double marker", `server@sha256:${DIGEST}@sha256:${DIGEST}`],
		["whitespace", `ser ver@sha256:${DIGEST}`],
		["flag shaped", `--privileged@sha256:${DIGEST}`],
		["empty string", ""],
	])("rejects a malformed reference (%s)", (_label, imageRef) => {
		expectOciError(() => parseOciImageDigest(imageRef), "IMAGE_REF_INVALID");
	});

	it("rejects a digest that differs from imageDigestSha256", () => {
		expectOciError(
			() => validateOciImageRef(`server@sha256:${"d".repeat(64)}`, DIGEST),
			"IMAGE_DIGEST_MISMATCH",
		);
	});

	it("fails closed on specs that validateOciLaunchSpec refuses", () => {
		const invalid: unknown[] = [
			ociSpec({ imageRef: "registry.example/aegis/server:latest" }),
			ociSpec({ imageRef: "registry.example/aegis/server@sha256:abc" }),
			ociSpec({
				imageRef: `registry.example/aegis/server@sha256:${"d".repeat(64)}`,
			}),
			{ ...ociSpec(), readOnlyRootfs: false },
			{ ...ociSpec(), dropCapabilities: "NET_ADMIN" },
			{ ...ociSpec(), networkMode: "host" },
			{ ...ociSpec(), extra: "field" },
			{ ...ociSpec(), schemaVersion: 2 },
			null,
			"image",
		];
		for (const spec of invalid) {
			expectOciError(() => buildOciLaunchArgs(spec), "SPEC_INVALID");
		}
	});

	it.each([
		[["--privileged"]],
		[["--pid=host"]],
		[["--pid", "host"]],
		[["--network=host"]],
		[["--net=host"]],
		[["--ipc=host"]],
		[["--uts=host"]],
		[["--userns=host"]],
		[["--cap-add=SYS_ADMIN"]],
		[["--cap-add", "SYS_ADMIN"]],
		[["--security-opt=seccomp=unconfined"]],
		[["--device=/dev/sda"]],
		[["-v", "/var/run/docker.sock:/var/run/docker.sock"]],
		[["-v/var/run/docker.sock:/var/run/docker.sock"]],
		[["--volume=/:/host"]],
		[["--mount=type=bind,source=/,target=/host"]],
		[["--volumes-from=other"]],
		[["--entrypoint=/bin/sh"]],
		[["--read-only=false"]],
		[["--config=/var/run/docker.sock"]],
		[["--config=//./pipe/docker_engine"]],
		[["//./pipe/docker_engine"]],
		[["--stdio;rm"]],
		[["a&&b"]],
		[["a|b"]],
		[["$(id)"]],
		[["`id`"]],
		[["a\nb"]],
		[["a\u0000b"]],
		[["a\u0007b"]],
		[["a b"]],
		[[""]],
	])("rejects the dangerous entrypoint args %j", (args) => {
		expectOciError(
			() => validateOciEntrypointArgs(args),
			"ENTRYPOINT_ARG_DENIED",
		);
		expectOciError(
			() => buildOciLaunchArgs(ociSpec({ entrypointArgs: [...args] })),
			"ENTRYPOINT_ARG_DENIED",
		);
	});

	it("accepts plain reviewed entrypoint args and bounds their count", () => {
		expect(() =>
			validateOciEntrypointArgs(["--stdio", "--config=/etc/app.json", "serve"]),
		).not.toThrow();
		expectOciError(
			() => validateOciEntrypointArgs(Array.from({ length: 129 }, () => "a")),
			"ENTRYPOINT_ARG_DENIED",
		);
		expectOciError(
			() => validateOciEntrypointArgs("--stdio" as unknown as string[]),
			"ENTRYPOINT_ARG_DENIED",
		);
	});

	it("issues a branded launch whose argv is the immutable container command", async () => {
		const layout = buildOciLayout();
		const input = await ociInput(layout, {
			ociSpec: ociSpec({ networkMode: "egress_reviewed" }),
			egressNetwork: "aegis-egress",
		});
		const launch = await validateOciRuntimeLaunch(input);
		expect(isValidatedRuntimeLaunch(launch)).toBe(true);
		expect(launch.runtimeKind).toBe("oci");
		expect(launch.shell).toBe(false);
		expect(launch.executable).toBe(layout.executable);
		expect(launch.argv).toEqual(
			buildOciLaunchArgs(ociSpec({ networkMode: "egress_reviewed" }), {
				egressNetwork: "aegis-egress",
			}),
		);
		expect(launch.argv).toContain("--read-only");
		expect(launch.argv).toContain("--cap-drop=ALL");
		expect(launch.ociSpec?.imageDigestSha256).toBe(DIGEST);
		expect(launch.ociSpec?.networkMode).toBe("egress_reviewed");
		expect(Object.isFrozen(launch.ociSpec)).toBe(true);
		expect(Object.isFrozen(launch.ociSpec?.entrypointArgs)).toBe(true);
		expect(launch.lockfilePath).toBeUndefined();
	});

	it("never launches a mutable or privileged container spec", async () => {
		const layout = buildOciLayout();
		const bad: unknown[] = [
			ociSpec({ imageRef: "registry.example/aegis/server:latest" }),
			ociSpec({ entrypointArgs: ["--privileged"] }),
			ociSpec({ entrypointArgs: ["--pid=host"] }),
			ociSpec({
				entrypointArgs: ["-v", "/var/run/docker.sock:/var/run/docker.sock"],
			}),
			ociSpec({ entrypointArgs: ["--cap-add=SYS_ADMIN"] }),
			{ ...ociSpec(), readOnlyRootfs: false },
			{ ...ociSpec(), dropCapabilities: "NONE" },
		];
		for (const spec of bad) {
			const error = await errorOf(
				validateOciRuntimeLaunch(await ociInput(layout, { ociSpec: spec })),
			);
			expect(error).toBeInstanceOf(OciPinError);
		}
	});

	it("pins the container runtime executable", async () => {
		const layout = buildOciLayout();
		const input = await ociInput(layout);
		writeFileSync(layout.executable, nativeBytes("swapped runtime"));
		await expectLaunchError(
			validateOciRuntimeLaunch(input),
			"EXECUTABLE_DIGEST_MISMATCH",
		);
		const fresh = buildOciLayout();
		await expectLaunchError(
			validateOciRuntimeLaunch(await ociInput(fresh), {
				inspector: shiftingInspector(fresh.executable),
			}),
			"CHANGED_DURING_VALIDATION",
		);
		await expectLaunchError(
			validateOciRuntimeLaunch(await ociInput(fresh), {
				inspector: inspectorWith(writableAt(fresh.executable)),
			}),
			"UNTRUSTED_WRITABLE",
		);
	});

	it("accepts docker and podman and rejects batch wrappers and other binaries", async () => {
		const layout = buildOciLayout();
		const podman = join(
			layout.runtimeDir,
			IS_WINDOWS ? "podman.exe" : "podman",
		);
		writeFileSync(podman, nativeBytes("podman"));
		const launch = await validateOciRuntimeLaunch(
			await ociInput(layout, {
				executable: podman,
				executableSha256: await fileDigest(podman),
			}),
		);
		expect(launch.executable).toBe(podman);
		for (const name of ["docker.cmd", "docker.bat", "podman.CMD"]) {
			const path = join(layout.runtimeDir, name);
			writeFileSync(path, "@echo off\n");
			await expectLaunchError(
				validateOciRuntimeLaunch(
					await ociInput(layout, {
						executable: path,
						executableSha256: await fileDigest(path),
					}),
				),
				"BATCH_LAUNCH_UNSUPPORTED",
			);
		}
		for (const name of ["sh", "docker-compose", "nerdctl"]) {
			const path = join(layout.runtimeDir, IS_WINDOWS ? `${name}.exe` : name);
			writeFileSync(path, nativeBytes(name));
			await expectLaunchError(
				validateOciRuntimeLaunch(
					await ociInput(layout, {
						executable: path,
						executableSha256: await fileDigest(path),
					}),
				),
				"EXECUTABLE_NOT_ALLOWED",
			);
		}
	});

	it.each([
		["DOCKER_HOST"],
		["DOCKER_CONFIG"],
		["CONTAINER_HOST"],
		["CONTAINERS_CONF"],
		["PODMAN_HOST"],
		["REGISTRY_AUTH_FILE"],
		["LD_PRELOAD"],
		["PYTHONPATH"],
	])("rejects %s in the container runtime environment", async (name) => {
		const layout = buildOciLayout();
		await expectLaunchError(
			validateOciRuntimeLaunch(
				await ociInput(layout, { envAllowlist: [name] }),
			),
			"ENV_NAME_NOT_ALLOWED",
		);
	});
});

/* ------------------------------------------------------------------ */
/* Native binaries                                                     */
/* ------------------------------------------------------------------ */

describe("13-01 native runtime grammar", () => {
	it("issues a branded launch for a pinned binary with the exact reviewed argv", async () => {
		const layout = buildNativeLayout();
		const input = await nativeInput(layout);
		const launch = await validateNativeLaunch(input);
		expect(isValidatedRuntimeLaunch(launch)).toBe(true);
		expect(launch.runtimeKind).toBe("native");
		expect(launch.executable).toBe(layout.executable);
		expect(launch.executableSha256).toBe(input.executableSha256);
		expect(launch.argv).toEqual(["--stdio", "--level=2"]);
		expect(launch.cwd).toBe(layout.cwd);
		expect(launch.shell).toBe(false);
		expect(launch.lockfilePath).toBeUndefined();
		expect(launch.lockfileSha256).toBeUndefined();
		expect(Object.isFrozen(launch)).toBe(true);
	});

	it("rejects a binary outside the operator-owned root", async () => {
		const layout = buildNativeLayout();
		const outside = join(layout.outsideDir, NATIVE_NAME);
		await expectLaunchError(
			validateNativeLaunch(
				await nativeInput(layout, {
					executable: outside,
					executableSha256: await fileDigest(outside),
				}),
			),
			"PATH_OUTSIDE_ROOT",
		);
	});

	it("rejects shells, interpreters and downloaders even when pinned and signed off", async () => {
		const layout = buildNativeLayout();
		for (const name of [
			"sh",
			"bash",
			"python3",
			"node",
			"npx",
			"uvx",
			"powershell",
			"cmd",
		]) {
			const path = join(layout.operatorRoot, IS_WINDOWS ? `${name}.exe` : name);
			writeFileSync(path, nativeBytes(name));
			await expectLaunchError(
				validateNativeLaunch(
					await nativeInput(layout, {
						executable: path,
						executableSha256: await fileDigest(path),
					}),
				),
				"EXECUTABLE_NOT_ALLOWED",
			);
		}
	});

	it("rejects a binary reached through a symlink or junction", async () => {
		const layout = buildNativeLayout();
		const link = join(layout.operatorRoot, "linked");
		symlinkSync(layout.outsideDir, link, "junction");
		const linked = join(link, NATIVE_NAME);
		await expectLaunchError(
			validateNativeLaunch(
				await nativeInput(layout, {
					executable: linked,
					executableSha256: await fileDigest(linked),
				}),
			),
			"PATH_NOT_REAL",
		);
	});

	it("rejects a binary whose SHA-256 changed after review", async () => {
		const layout = buildNativeLayout();
		const input = await nativeInput(layout);
		writeFileSync(layout.executable, nativeBytes("patched after review"));
		await expectLaunchError(
			validateNativeLaunch(input),
			"EXECUTABLE_DIGEST_MISMATCH",
		);
	});

	it("detects a binary that changes between the two digest passes", async () => {
		const layout = buildNativeLayout();
		await expectLaunchError(
			validateNativeLaunch(await nativeInput(layout), {
				inspector: shiftingInspector(layout.executable),
			}),
			"CHANGED_DURING_VALIDATION",
		);
	});

	it("rejects batch launchers and scripts that are not native binaries", async () => {
		const layout = buildNativeLayout();
		for (const name of ["tool.cmd", "tool.bat", "TOOL.CMD"]) {
			const path = join(layout.operatorRoot, name);
			writeFileSync(path, nativeBytes("batch"));
			await expectLaunchError(
				validateNativeLaunch(
					await nativeInput(layout, {
						executable: path,
						executableSha256: await fileDigest(path),
					}),
				),
				"BATCH_LAUNCH_UNSUPPORTED",
			);
		}
		const script = join(
			layout.operatorRoot,
			NATIVE_NAME.replace("tool", "script"),
		);
		writeFileSync(script, "#!/bin/sh\necho hi\n");
		await expectLaunchError(
			validateNativeLaunch(
				await nativeInput(layout, {
					executable: script,
					executableSha256: await fileDigest(script),
				}),
			),
			"EXECUTABLE_NOT_ALLOWED",
		);
		const noExtension = join(layout.operatorRoot, "plain");
		writeFileSync(noExtension, nativeBytes("plain"));
		if (IS_WINDOWS) {
			await expectLaunchError(
				validateNativeLaunch(
					await nativeInput(layout, {
						executable: noExtension,
						executableSha256: await fileDigest(noExtension),
					}),
				),
				"EXECUTABLE_NOT_ALLOWED",
			);
		}
	});

	it("requires the argv to equal the exact reviewed argv", async () => {
		const layout = buildNativeLayout();
		await expectLaunchError(
			validateNativeLaunch(
				await nativeInput(layout, {
					argv: ["--stdio", "--level=3"],
					expectedArgv: ["--stdio", "--level=2"],
				}),
			),
			"ARGV_MISMATCH",
		);
		await expectLaunchError(
			validateNativeLaunch(
				await nativeInput(layout, {
					argv: ["--stdio"],
					expectedArgv: ["--stdio", "--level=2"],
				}),
			),
			"ARGV_MISMATCH",
		);
	});

	it.each([
		["a;b"],
		["a&&b"],
		["a|b"],
		["$(id)"],
		["`id`"],
		["a b"],
		["a>b"],
		["a\u0000b"],
		["a\nb"],
		[""],
		["npx"],
		["uvx"],
		["pip"],
		["C:\\tools\\npx.exe"],
	])("rejects the unsafe argument %j even when reviewed", async (arg) => {
		const layout = buildNativeLayout();
		await expectLaunchError(
			validateNativeLaunch(
				await nativeInput(layout, { argv: [arg], expectedArgv: [arg] }),
			),
			arg.includes("\u0000") || arg.includes("\n")
				? "SHAPE_INVALID"
				: "ARGV_NOT_ALLOWED",
		);
	});

	it("rejects an untrusted writer on the binary, its directory or the root", async () => {
		const layout = buildNativeLayout();
		for (const target of [layout.executable, layout.operatorRoot]) {
			await expectLaunchError(
				validateNativeLaunch(await nativeInput(layout), {
					inspector: inspectorWith(writableAt(target)),
				}),
				"UNTRUSTED_WRITABLE",
			);
		}
	});

	it("rejects forbidden environment names", async () => {
		const layout = buildNativeLayout();
		for (const name of [
			"LD_PRELOAD",
			"DYLD_INSERT_LIBRARIES",
			"NODE_OPTIONS",
			"BASH_ENV",
		]) {
			await expectLaunchError(
				validateNativeLaunch(
					await nativeInput(layout, { envAllowlist: [name] }),
				),
				"ENV_NAME_NOT_ALLOWED",
			);
		}
	});
});

/* ------------------------------------------------------------------ */
/* Dispatch, node delegation and the brand                             */
/* ------------------------------------------------------------------ */

describe("13-01 runtime dispatch and ValidatedRuntimeLaunch brand", () => {
	it("covers every runtime kind", () => {
		expect([...RUNTIME_KINDS]).toEqual(["node", "python", "oci", "native"]);
	});

	it("dispatches python, oci and native inputs to their own validators", async () => {
		const python = await validateRuntimeLaunch(
			await pythonInput(buildPythonLayout()),
		);
		const oci = await validateRuntimeLaunch(await ociInput(buildOciLayout()));
		const native = await validateRuntimeLaunch(
			await nativeInput(buildNativeLayout()),
		);
		expect([python.runtimeKind, oci.runtimeKind, native.runtimeKind]).toEqual([
			"python",
			"oci",
			"native",
		]);
	});

	it("rejects an unknown runtime kind and malformed inputs", async () => {
		const layout = buildNativeLayout();
		const input = await nativeInput(layout);
		for (const forged of [
			{ ...input, runtimeKind: "shell" },
			{ ...input, runtimeKind: "wasm" },
			{ ...input, runtimeKind: undefined },
			null,
			"native",
			42,
		]) {
			await expectLaunchError(
				validateRuntimeLaunch(forged as unknown as NativeRuntimeInput),
				"SHAPE_INVALID",
			);
		}
		for (const bad of [
			{ ...input, executableSha256: "ABC" },
			{ ...input, executableSha256: input.executableSha256.toUpperCase() },
			{ ...input, executable: 7 },
			{ ...input, argv: "--stdio" },
			{ ...input, envAllowlist: "PATH" },
			{ ...input, cwd: "" },
			{ ...input, executable: `${layout.executable}\u0000x` },
		]) {
			await expectLaunchError(
				validateRuntimeLaunch(bad as unknown as NativeRuntimeInput),
				"SHAPE_INVALID",
			);
		}
	});

	it("rejects relative and non-canonical paths before touching the file system", async () => {
		const layout = buildNativeLayout();
		const input = await nativeInput(layout);
		for (const executable of [
			NATIVE_NAME,
			`${layout.operatorRoot}${sep}..${sep}operator${sep}${NATIVE_NAME}`,
			`${layout.executable}${sep}`,
		]) {
			await expectLaunchError(
				validateNativeLaunch({ ...input, executable }),
				"PATH_INVALID",
			);
		}
	});

	it("rejects forged brands and accepts only issued instances", async () => {
		const real = await validateNativeLaunch(
			await nativeInput(buildNativeLayout()),
		);
		const fields = {
			runtimeKind: real.runtimeKind,
			executable: real.executable,
			executableSha256: real.executableSha256,
			argv: [...real.argv],
			cwd: real.cwd,
			shell: false,
			envAllowlist: [...real.envAllowlist],
		};
		const forgeries: unknown[] = [
			fields,
			{ ...real },
			JSON.parse(JSON.stringify(real)),
			structuredClone(fields),
			Object.assign({}, real),
			Object.create(ValidatedRuntimeLaunch.prototype),
			Object.create(real),
			Object.setPrototypeOf({ ...fields }, ValidatedRuntimeLaunch.prototype),
			null,
			undefined,
			"launch",
			42,
		];
		for (const forged of forgeries) {
			expect(isValidatedRuntimeLaunch(forged)).toBe(false);
			expect(() => assertValidatedRuntimeLaunch(forged)).toThrow(LaunchError);
			expect(() => assertValidatedRuntimeLaunch(forged)).toThrow(
				/NOT_VALIDATED/,
			);
		}
		expect(() => assertValidatedRuntimeLaunch(real)).not.toThrow();
		expect(
			() =>
				new ValidatedRuntimeLaunch(Symbol("aegis.runtime.issue"), {
					...fields,
					runtimeKind: "native",
				}),
		).toThrow(LaunchError);
	});

	it("keeps error messages free of paths and digests", async () => {
		const layout = buildNativeLayout();
		const input = await nativeInput(layout);
		writeFileSync(layout.executable, nativeBytes("changed"));
		const error = await errorOf(validateNativeLaunch(input));
		expect(error).toBeInstanceOf(LaunchError);
		const message = (error as LaunchError).message;
		expect(message).not.toContain(layout.base);
		expect(message).not.toContain(input.executableSha256);
	});
});

/* ------------------------------------------------------------------ */
/* Node delegation to the signed launch profile                        */
/* ------------------------------------------------------------------ */

describe("13-01 node delegation", () => {
	let store: KeyTrustStore;
	let home: string;
	let operatorKeyId: string;
	let operatorKey: CryptoKey;

	beforeAll(async () => {
		home = join(tempDir(), "aegis-home");
		store = KeyTrustStore.open({ aegisHome: home });
		await store.init();
		const record = (await store.load()).find(
			(entry) => entry.role === "operator",
		);
		if (record === undefined) {
			throw new Error("missing operator key");
		}
		operatorKeyId = record.keyId;
		operatorKey = await importPrivateKeyPkcs8(
			new Uint8Array(readFileSync(join(home, "trust", "operator.pkcs8"))),
		);
	});

	async function signedNodeEnvelope() {
		const base = tempDir();
		const installRoot = join(base, "install");
		const cwd = join(installRoot, "server");
		const runtimeDir = join(base, "runtime");
		mkdirSync(cwd, { recursive: true });
		mkdirSync(runtimeDir);
		const executable = join(runtimeDir, NODE_NAME);
		const entrypoint = join(cwd, "server.js");
		const lock = join(cwd, "package-lock.json");
		writeFileSync(executable, "pretend node runtime bytes\n");
		writeFileSync(entrypoint, "process.stdout.write('reviewed');\n");
		writeFileSync(lock, '{"lockfileVersion":3}\n');
		const unsigned = {
			serverId: "fixture-server",
			executableRealPath: executable,
			executableSha256: await fileDigest(executable),
			entrypointRealPath: entrypoint,
			entrypointSha256: await fileDigest(entrypoint),
			argv: [entrypoint],
			cwdRealPath: cwd,
			dependencyLockSha256: await fileDigest(lock),
			environmentNames: ["SystemRoot"],
		};
		const profile = {
			...unsigned,
			approvedProfileSha256: await sha256(canonicalBytes(unsigned)),
		};
		const signature = await signDomainPayload(
			DOMAINS.LAUNCH,
			{ profile, keyId: operatorKeyId },
			operatorKey,
			operatorKeyId,
		);
		return {
			installRoot,
			executable,
			entrypoint,
			envelope: { profile, keyId: operatorKeyId, signature },
		};
	}

	it("wraps a validated node launch in the same brand", async () => {
		const signed = await signedNodeEnvelope();
		const launch = await validateRuntimeLaunch({
			runtimeKind: "node",
			envelope: signed.envelope,
			options: {
				trustStore: store,
				installRoot: signed.installRoot,
				inspector: createNodeInstallInspector(),
			},
		});
		expect(isValidatedRuntimeLaunch(launch)).toBe(true);
		expect(launch.runtimeKind).toBe("node");
		expect(launch.executable).toBe(signed.executable);
		expect(launch.argv).toEqual([signed.entrypoint]);
		expect(launch.shell).toBe(false);
		expect(launch.envAllowlist).toEqual(["SystemRoot"]);
		expect(launch.approvedProfileSha256).toBe(
			signed.envelope.profile.approvedProfileSha256,
		);
		expect(launch.lockfileSha256).toBe(
			signed.envelope.profile.dependencyLockSha256,
		);
	});

	it("keeps rejecting unsigned or malformed node envelopes", async () => {
		const signed = await signedNodeEnvelope();
		const options = {
			trustStore: store,
			installRoot: signed.installRoot,
			inspector: createNodeInstallInspector(),
		};
		await expectLaunchError(
			validateRuntimeLaunch({
				runtimeKind: "node",
				envelope: { profile: signed.envelope.profile },
				options,
			}),
			"SHAPE_INVALID",
		);
		const tampered = structuredClone(signed.envelope);
		tampered.profile.argv = [signed.entrypoint, "--extra"];
		await expectLaunchError(
			validateRuntimeLaunch({
				runtimeKind: "node",
				envelope: tampered,
				options,
			}),
			"SIGNATURE_INVALID",
		);
	});
});
