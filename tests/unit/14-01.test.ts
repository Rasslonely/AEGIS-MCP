import { type ChildProcess, spawn } from "node:child_process";
import { describe, expect, it } from "vitest";
import {
	assertHonestSandboxStatus,
	type BinaryFacts,
	buildJobBridgeScript,
	type ContainmentPlan,
	createSystemProbe,
	type JobObjectCapability,
	OS_SANDBOX_MODES,
	OsSandboxError,
	planContainment,
	quoteWindowsArgument,
	resolveOsSandboxMode,
	type SandboxProbe,
} from "../../packages/host/src/os-sandbox.js";
import {
	createProcessTreeTracker,
	isProcessAlive,
	ProcessTreeError,
	terminateProcessTree,
} from "../../packages/host/src/process-tree.js";

/* ------------------------------------------------------------------ */
/* Fixed probes: plain data describing a host, no mocking              */
/* ------------------------------------------------------------------ */

const ROOT_BINARY = (realPath: string): BinaryFacts => ({
	realPath,
	ownerUid: 0,
	mode: 0o755,
	ancestorsUntrusted: false,
});

function linuxProbe(overrides: {
	files?: Record<string, BinaryFacts>;
	pathHit?: string;
}): SandboxProbe {
	const files = overrides.files ?? {};
	return {
		platform: "linux",
		inspectBinary: (path) => files[path],
		findOnPath: () => overrides.pathHit,
		windowsJobObject: () => ({
			systemRoot: undefined,
			powershellPath: undefined,
			killOnCloseVerified: false,
			detail: "not windows",
		}),
	};
}

const TRUSTED_LINUX = {
	"/usr/bin/bwrap": ROOT_BINARY("/usr/bin/bwrap"),
	"/usr/bin/prlimit": ROOT_BINARY("/usr/bin/prlimit"),
};

function windowsProbe(capability: JobObjectCapability): SandboxProbe {
	return {
		platform: "win32",
		inspectBinary: () => undefined,
		findOnPath: () => undefined,
		windowsJobObject: () => capability,
	};
}

const VERIFIED_WINDOWS: JobObjectCapability = {
	systemRoot: "C:\\Windows",
	powershellPath:
		"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
	killOnCloseVerified: true,
	detail: "Job Object created",
};

function errorCode(fn: () => unknown): string {
	try {
		fn();
	} catch (error) {
		if (error instanceof OsSandboxError) return error.code;
		throw error;
	}
	return "NO_ERROR";
}

const TARGET = "/opt/server/run";

/* ------------------------------------------------------------------ */
/* Mode parsing                                                        */
/* ------------------------------------------------------------------ */

describe("14-01 sandbox mode", () => {
	it("defaults to AUTO and accepts every documented mode", () => {
		expect(resolveOsSandboxMode({})).toBe("AUTO");
		expect(resolveOsSandboxMode({ AEGIS_OS_SANDBOX_MODE: "" })).toBe("AUTO");
		for (const mode of OS_SANDBOX_MODES) {
			expect(resolveOsSandboxMode({ AEGIS_OS_SANDBOX_MODE: mode })).toBe(mode);
		}
	});

	it("rejects an unknown mode instead of falling back", () => {
		expect(() =>
			resolveOsSandboxMode({ AEGIS_OS_SANDBOX_MODE: "auto" }),
		).toThrow(OsSandboxError);
	});
});

/* ------------------------------------------------------------------ */
/* Linux bwrap + prlimit                                               */
/* ------------------------------------------------------------------ */

describe("14-01 linux containment", () => {
	it("builds the bwrap argv with read-only root, no network, and die-with-parent", () => {
		const plan = planContainment({
			mode: "REQUIRED",
			executable: TARGET,
			argv: ["--flag", "a b"],
			probe: linuxProbe({ files: TRUSTED_LINUX }),
		});
		expect(plan.status).toBe("OS_CONTAINED");
		expect(plan.mechanism).toBe("linux-bwrap");
		expect(plan.executable).toBe("/usr/bin/bwrap");
		expect(plan.shell).toBe(false);
		expect(plan.argv).toEqual([
			"--die-with-parent",
			"--new-session",
			"--ro-bind",
			"/",
			"/",
			"--dev",
			"/dev",
			"--proc",
			"/proc",
			"--unshare-net",
			"--",
			TARGET,
			"--flag",
			"a b",
		]);
	});

	it("keeps the network only when allowNetwork is true and binds listed roots", () => {
		const plan = planContainment({
			mode: "AUTO",
			executable: TARGET,
			argv: [],
			limits: {
				allowNetwork: true,
				readOnlyRoots: ["/srv/data"],
				writableRoots: ["/srv/work"],
			},
			probe: linuxProbe({ files: TRUSTED_LINUX }),
		});
		expect(plan.argv).not.toContain("--unshare-net");
		const joined = plan.argv.join(" ");
		expect(joined).toContain("--ro-bind /srv/data /srv/data");
		expect(joined).toContain("--bind /srv/work /srv/work");
	});

	it("wraps the target in prlimit when limits are requested", () => {
		const plan = planContainment({
			mode: "REQUIRED",
			executable: TARGET,
			argv: ["x"],
			limits: { maxMemoryBytes: 536870912, maxProcesses: 64 },
			probe: linuxProbe({ files: TRUSTED_LINUX }),
		});
		const tail = plan.argv.slice(plan.argv.indexOf("--") + 1);
		expect(tail).toEqual([
			"/usr/bin/prlimit",
			"--as=536870912",
			"--nproc=64",
			"--",
			TARGET,
			"x",
		]);
		expect(plan.shell).toBe(false);
	});

	it("fails closed under REQUIRED when bwrap is missing", () => {
		expect(
			errorCode(() =>
				planContainment({
					mode: "REQUIRED",
					executable: TARGET,
					argv: [],
					probe: linuxProbe({}),
				}),
			),
		).toBe("SANDBOX_REQUIRED_UNAVAILABLE");
	});

	it("fails closed under REQUIRED when limits need a prlimit that is missing", () => {
		expect(
			errorCode(() =>
				planContainment({
					mode: "REQUIRED",
					executable: TARGET,
					argv: [],
					limits: { maxProcesses: 8 },
					probe: linuxProbe({
						files: { "/usr/bin/bwrap": ROOT_BINARY("/usr/bin/bwrap") },
					}),
				}),
			),
		).toBe("SANDBOX_REQUIRED_UNAVAILABLE");
	});

	it("reports HOST_UNCONTAINED under AUTO when bwrap is missing", () => {
		const plan = planContainment({
			mode: "AUTO",
			executable: TARGET,
			argv: ["a"],
			probe: linuxProbe({}),
		});
		expect(plan.status).toBe("HOST_UNCONTAINED");
		expect(plan.mechanism).toBe("none");
		expect(plan.executable).toBe(TARGET);
		expect(plan.argv).toEqual(["a"]);
		expect(plan.shell).toBe(false);
	});

	it("DISABLED never contains, even with a trusted bwrap", () => {
		const plan = planContainment({
			mode: "DISABLED",
			executable: TARGET,
			argv: [],
			probe: linuxProbe({ files: TRUSTED_LINUX }),
		});
		expect(plan.status).toBe("HOST_UNCONTAINED");
		expect(plan.mechanism).toBe("none");
	});

	it("rejects a spoofed bwrap that exists only on the user PATH", () => {
		for (const spoof of ["/tmp/bwrap", "/home/user/.local/bin/bwrap"]) {
			const probe = linuxProbe({ pathHit: spoof });
			expect(
				errorCode(() =>
					planContainment({
						mode: "REQUIRED",
						executable: TARGET,
						argv: [],
						probe,
					}),
				),
			).toBe("UNTRUSTED_SANDBOX_BINARY");
			const auto = planContainment({
				mode: "AUTO",
				executable: TARGET,
				argv: [],
				probe,
			});
			expect(auto.status).toBe("HOST_UNCONTAINED");
			expect(auto.reason).toContain(spoof);
		}
	});

	it("rejects a system-path bwrap that is a symlink into /tmp", () => {
		const probe = linuxProbe({
			files: { "/usr/bin/bwrap": ROOT_BINARY("/tmp/evil/bwrap") },
		});
		expect(
			errorCode(() =>
				planContainment({
					mode: "REQUIRED",
					executable: TARGET,
					argv: [],
					probe,
				}),
			),
		).toBe("UNTRUSTED_SANDBOX_BINARY");
	});

	it("rejects bwrap that is not root-owned, is group-writable, or sits in a writable directory", () => {
		const bad: BinaryFacts[] = [
			{ ...ROOT_BINARY("/usr/bin/bwrap"), ownerUid: 1000 },
			{ ...ROOT_BINARY("/usr/bin/bwrap"), mode: 0o775 },
			{ ...ROOT_BINARY("/usr/bin/bwrap"), ancestorsUntrusted: true },
		];
		for (const facts of bad) {
			expect(
				errorCode(() =>
					planContainment({
						mode: "REQUIRED",
						executable: TARGET,
						argv: [],
						probe: linuxProbe({ files: { "/usr/bin/bwrap": facts } }),
					}),
				),
			).toBe("UNTRUSTED_SANDBOX_BINARY");
		}
	});

	it("rejects an untrusted prlimit", () => {
		expect(
			errorCode(() =>
				planContainment({
					mode: "REQUIRED",
					executable: TARGET,
					argv: [],
					limits: { maxMemoryBytes: 1048576 },
					probe: linuxProbe({
						files: {
							"/usr/bin/bwrap": ROOT_BINARY("/usr/bin/bwrap"),
							"/usr/bin/prlimit": {
								...ROOT_BINARY("/usr/bin/prlimit"),
								ownerUid: 1000,
							},
						},
					}),
				}),
			),
		).toBe("UNTRUSTED_SANDBOX_BINARY");
	});

	it("validates the spec and the limits", () => {
		const probe = linuxProbe({ files: TRUSTED_LINUX });
		const base = { mode: "AUTO", executable: TARGET, argv: [], probe } as const;
		expect(
			errorCode(() => planContainment({ ...base, executable: "relative/run" })),
		).toBe("INVALID_SANDBOX_SPEC");
		expect(errorCode(() => planContainment({ ...base, executable: "" }))).toBe(
			"INVALID_SANDBOX_SPEC",
		);
		expect(errorCode(() => planContainment({ ...base, argv: ["a\0b"] }))).toBe(
			"INVALID_SANDBOX_SPEC",
		);
		expect(
			errorCode(() =>
				planContainment({ ...base, limits: { writableRoots: ["/"] } }),
			),
		).toBe("INVALID_SANDBOX_SPEC");
		expect(
			errorCode(() =>
				planContainment({ ...base, limits: { writableRoots: ["/a/../b"] } }),
			),
		).toBe("INVALID_SANDBOX_SPEC");
		expect(
			errorCode(() =>
				planContainment({ ...base, limits: { maxMemoryBytes: -1 } }),
			),
		).toBe("INVALID_LIMITS");
		expect(
			errorCode(() =>
				planContainment({ ...base, limits: { maxProcesses: 1.5 } }),
			),
		).toBe("INVALID_LIMITS");
	});
});

/* ------------------------------------------------------------------ */
/* Windows Job Object bridge and other platforms                       */
/* ------------------------------------------------------------------ */

describe("14-01 windows and other platforms", () => {
	const WIN_TARGET = "C:\\tools\\server.exe";

	it("reports OS_CONTAINED through the System32 PowerShell when the job is verified", () => {
		const plan = planContainment({
			mode: "REQUIRED",
			executable: WIN_TARGET,
			argv: ["--x", "a b"],
			limits: { maxMemoryBytes: 1048576, maxProcesses: 4 },
			probe: windowsProbe(VERIFIED_WINDOWS),
		});
		expect(plan.status).toBe("OS_CONTAINED");
		expect(plan.mechanism).toBe("windows-job-object");
		expect(plan.executable).toBe(VERIFIED_WINDOWS.powershellPath);
		expect(plan.shell).toBe(false);
		expect(plan.jobHandle).toEqual({
			kind: "powershell-bridge",
			killOnJobClose: true,
			maxMemoryBytes: 1048576,
			maxProcesses: 4,
		});
		expect(plan.argv.slice(0, 4)).toEqual([
			"-NoLogo",
			"-NoProfile",
			"-NonInteractive",
			"-EncodedCommand",
		]);
	});

	it("never puts the target command line in plain text on the PowerShell argv", () => {
		const script = Buffer.from(
			buildJobBridgeScript(WIN_TARGET, ['x"; calc #'], {}),
			"base64",
		).toString("utf16le");
		expect(script).toContain("AssignSelf");
		expect(script).not.toContain("calc");
	});

	it("quotes arguments with the CreateProcess rules", () => {
		expect(quoteWindowsArgument("plain")).toBe("plain");
		expect(quoteWindowsArgument("")).toBe('""');
		expect(quoteWindowsArgument("a b")).toBe('"a b"');
		expect(quoteWindowsArgument('say "hi"')).toBe('"say \\"hi\\""');
		expect(quoteWindowsArgument("dir with space\\")).toBe(
			'"dir with space\\\\"',
		);
	});

	it("fails closed under REQUIRED and reports HOST_UNCONTAINED under AUTO when the job is not verified", () => {
		const probe = windowsProbe({
			...VERIFIED_WINDOWS,
			killOnCloseVerified: false,
			detail: "denied",
		});
		expect(
			errorCode(() =>
				planContainment({
					mode: "REQUIRED",
					executable: WIN_TARGET,
					argv: [],
					probe,
				}),
			),
		).toBe("SANDBOX_REQUIRED_UNAVAILABLE");
		const auto = planContainment({
			mode: "AUTO",
			executable: WIN_TARGET,
			argv: [],
			probe,
		});
		expect(auto.status).toBe("HOST_UNCONTAINED");
		expect(auto.mechanism).toBe("none");
		expect(auto.executable).toBe(WIN_TARGET);
	});

	it("fails closed when PowerShell is missing", () => {
		const probe = windowsProbe({
			systemRoot: "C:\\Windows",
			powershellPath: undefined,
			killOnCloseVerified: false,
			detail: "missing",
		});
		expect(
			errorCode(() =>
				planContainment({
					mode: "REQUIRED",
					executable: WIN_TARGET,
					argv: [],
					probe,
				}),
			),
		).toBe("SANDBOX_REQUIRED_UNAVAILABLE");
	});

	it("rejects a PowerShell outside System32", () => {
		const probe = windowsProbe({
			...VERIFIED_WINDOWS,
			powershellPath: "C:\\Users\\bob\\bin\\powershell.exe",
		});
		expect(
			errorCode(() =>
				planContainment({
					mode: "REQUIRED",
					executable: WIN_TARGET,
					argv: [],
					probe,
				}),
			),
		).toBe("UNTRUSTED_SANDBOX_BINARY");
	});

	it("does not claim containment for filesystem roots or explicit network denial it cannot enforce", () => {
		for (const limits of [
			{ writableRoots: ["/srv/work"] },
			{ allowNetwork: false },
		]) {
			const probe = windowsProbe(VERIFIED_WINDOWS);
			expect(
				errorCode(() =>
					planContainment({
						mode: "REQUIRED",
						executable: WIN_TARGET,
						argv: [],
						limits,
						probe,
					}),
				),
			).toBe("SANDBOX_REQUIRED_UNAVAILABLE");
			expect(
				planContainment({
					mode: "AUTO",
					executable: WIN_TARGET,
					argv: [],
					limits,
					probe,
				}).status,
			).toBe("HOST_UNCONTAINED");
		}
	});

	it("has no containment on other platforms", () => {
		const probe: SandboxProbe = {
			...linuxProbe({ files: TRUSTED_LINUX }),
			platform: "darwin",
		};
		expect(
			errorCode(() =>
				planContainment({
					mode: "REQUIRED",
					executable: TARGET,
					argv: [],
					probe,
				}),
			),
		).toBe("SANDBOX_REQUIRED_UNAVAILABLE");
		expect(
			planContainment({ mode: "AUTO", executable: TARGET, argv: [], probe })
				.status,
		).toBe("HOST_UNCONTAINED");
	});

	it.runIf(process.platform === "win32")(
		"runs a real target inside the Job Object bridge when available, or honestly reports HOST_UNCONTAINED and fails closed under REQUIRED",
		async () => {
			const probe = createSystemProbe();
			const capability = probe.windowsJobObject();
			if (!capability.killOnCloseVerified) {
				// Honest fallback when host policy/AMSI stalls or blocks dynamic Win32 P/Invoke
				expect(
					errorCode(() =>
						planContainment({
							mode: "REQUIRED",
							executable: process.execPath,
							argv: ["-e", "process.exit(0)"],
							probe,
						}),
					),
				).toBe("SANDBOX_REQUIRED_UNAVAILABLE");
				const autoPlan = planContainment({
					mode: "AUTO",
					executable: process.execPath,
					argv: ["-e", "process.exit(0)"],
					probe,
				});
				expect(autoPlan.status).toBe("HOST_UNCONTAINED");
				expect(autoPlan.mechanism).toBe("none");
				return;
			}

			const exitPlan = planContainment({
				mode: "REQUIRED",
				executable: process.execPath,
				argv: ["-e", "process.stdout.write('bridge-ok'); process.exit(7)"],
				limits: { maxMemoryBytes: 4 * 1024 ** 3 },
				probe,
			});
			expect(exitPlan.status).toBe("OS_CONTAINED");
			const exited = await runToExit(exitPlan);
			expect(exited.stdout).toBe("bridge-ok");
			expect(exited.code).toBe(7);

			const sleepPlan = planContainment({
				mode: "REQUIRED",
				executable: process.execPath,
				argv: [
					"-e",
					"process.stdout.write(process.pid + '\\n'); setInterval(() => {}, 1000)",
				],
				probe,
			});
			const bridge = spawn(sleepPlan.executable, [...sleepPlan.argv], {
				shell: false,
				windowsHide: true,
				stdio: ["ignore", "pipe", "ignore"],
			});
			const bridgePid = bridge.pid;
			let targetPid = 0;
			try {
				targetPid = await readPid(bridge);
				expect(isProcessAlive(targetPid)).toBe(true);
				await terminateProcessTree(bridgePid ?? 0, {
					graceMs: 100,
					hardDeadlineMs: 8000,
					descendants: [targetPid],
				});
				expect(isProcessAlive(targetPid)).toBe(false);
			} finally {
				await killIfAlive(bridgePid);
				await killIfAlive(targetPid > 0 ? targetPid : undefined);
			}
		},
		30_000,
	);
});

describe("14-01 honest status", () => {
	it("rejects forged and inconsistent claims", () => {
		expect(() =>
			assertHonestSandboxStatus({ status: "OS_CONTAINED", mechanism: "none" }),
		).toThrow(OsSandboxError);
		expect(
			errorCode(() =>
				assertHonestSandboxStatus({
					status: "OS_CONTAINED",
					mechanism: "none",
				}),
			),
		).toBe("FALSE_CONTAINMENT_CLAIM");
		expect(
			errorCode(() =>
				assertHonestSandboxStatus({
					status: "HOST_UNCONTAINED",
					mechanism: "linux-bwrap",
				}),
			),
		).toBe("FALSE_CONTAINMENT_CLAIM");
		const forged = {
			status: "SAFE",
			mechanism: "none",
		} as unknown as ContainmentPlan;
		expect(errorCode(() => assertHonestSandboxStatus(forged))).toBe(
			"FALSE_CONTAINMENT_CLAIM",
		);
	});

	it("accepts consistent claims", () => {
		expect(() =>
			assertHonestSandboxStatus({
				status: "OS_CONTAINED",
				mechanism: "linux-bwrap",
			}),
		).not.toThrow();
		expect(() =>
			assertHonestSandboxStatus({
				status: "HOST_UNCONTAINED",
				mechanism: "none",
			}),
		).not.toThrow();
	});
});

/* ------------------------------------------------------------------ */
/* Real process trees                                                  */
/* ------------------------------------------------------------------ */

const SLEEPER = "process.on('SIGTERM',()=>{});setInterval(()=>{},1000)";
const PARENT_SCRIPT = [
	"const {spawn}=require('node:child_process');",
	"process.on('SIGTERM',()=>{});",
	`const g=spawn(process.execPath,['-e',${JSON.stringify(SLEEPER)}],{stdio:'ignore',windowsHide:true});`,
	"process.stdout.write(String(g.pid)+'\\n');",
	"setInterval(()=>{},1000);",
].join("");

function spawnTree(): ChildProcess {
	return spawn(process.execPath, ["-e", PARENT_SCRIPT], {
		shell: false,
		windowsHide: true,
		detached: process.platform !== "win32",
		stdio: ["ignore", "pipe", "ignore"],
	});
}

function readPid(child: ChildProcess): Promise<number> {
	return new Promise((resolve, reject) => {
		let buffer = "";
		child.stdout?.setEncoding("utf8");
		child.stdout?.on("data", (chunk: string) => {
			buffer += chunk;
			const match = /^(\d+)\r?\n/.exec(buffer);
			if (match?.[1] !== undefined) resolve(Number(match[1]));
		});
		child.once("error", reject);
		child.once("exit", () =>
			reject(new Error("child exited before reporting a pid")),
		);
	});
}

function runToExit(
	plan: ContainmentPlan,
): Promise<{ stdout: string; code: number | null }> {
	return new Promise((resolve, reject) => {
		const child = spawn(plan.executable, [...plan.argv], {
			shell: false,
			windowsHide: true,
			stdio: ["ignore", "pipe", "ignore"],
		});
		let stdout = "";
		child.stdout?.setEncoding("utf8");
		child.stdout?.on("data", (chunk: string) => {
			stdout += chunk;
		});
		child.once("error", reject);
		child.once("close", (code) => resolve({ stdout, code }));
	});
}

async function killIfAlive(pid: number | undefined): Promise<void> {
	if (pid === undefined || !isProcessAlive(pid)) return;
	await terminateProcessTree(pid, { graceMs: 50, hardDeadlineMs: 8000 });
}

describe("14-01 process tree termination", () => {
	it("kills a SIGTERM-ignoring child and its grandchild", async () => {
		const child = spawnTree();
		const childPid = child.pid;
		expect(childPid).toBeDefined();
		let grandchildPid = 0;
		try {
			grandchildPid = await readPid(child);
			expect(isProcessAlive(childPid ?? 0)).toBe(true);
			expect(isProcessAlive(grandchildPid)).toBe(true);

			const report = await terminateProcessTree(childPid ?? 0, {
				graceMs: 250,
				hardDeadlineMs: 5000,
				descendants: [grandchildPid],
			});

			expect(isProcessAlive(childPid ?? 0)).toBe(false);
			expect(isProcessAlive(grandchildPid)).toBe(false);
			expect(report.alreadyDead).toBe(false);
			expect(report.checkedPids).toEqual([childPid, grandchildPid]);
		} finally {
			await killIfAlive(childPid);
			await killIfAlive(grandchildPid > 0 ? grandchildPid : undefined);
		}
	}, 30_000);

	it("tracker terminates every registered tree and leaves none tracked", async () => {
		const first = spawnTree();
		const second = spawnTree();
		const pids: number[] = [];
		const tracker = createProcessTreeTracker({
			graceMs: 250,
			hardDeadlineMs: 5000,
		});
		try {
			const grandchildren = [await readPid(first), await readPid(second)];
			for (const [index, child] of [first, second].entries()) {
				const pid = child.pid ?? 0;
				pids.push(pid);
				tracker.register(pid, { descendants: [grandchildren[index] ?? 0] });
			}
			pids.push(...grandchildren);
			expect(tracker.trackedPids()).toHaveLength(2);

			const reports = await tracker.terminateAll();

			expect(reports).toHaveLength(2);
			expect(tracker.trackedPids()).toHaveLength(0);
			for (const pid of pids) expect(isProcessAlive(pid)).toBe(false);
		} finally {
			for (const pid of pids) await killIfAlive(pid);
			await killIfAlive(first.pid);
			await killIfAlive(second.pid);
		}
	}, 30_000);

	it("returns alreadyDead for a process that has exited", async () => {
		const child = spawn(process.execPath, ["-e", "0"], {
			shell: false,
			windowsHide: true,
		});
		const pid = child.pid ?? 0;
		await new Promise((resolve) => child.once("close", resolve));
		const report = await terminateProcessTree(pid, {
			graceMs: 10,
			hardDeadlineMs: 50,
		});
		expect(report.alreadyDead).toBe(true);
		expect(report.phases).toEqual([]);
	});

	it("raises TERMINATION_TIMEOUT when the terminator cannot kill a stubborn PID", async () => {
		const stubborn = spawn(process.execPath, ["-e", SLEEPER], {
			shell: false,
			windowsHide: true,
			detached: process.platform !== "win32",
			stdio: "ignore",
		});
		const pid = stubborn.pid ?? 0;
		const calls: string[] = [];
		try {
			const outcome = await terminateProcessTree(pid, {
				graceMs: 40,
				hardDeadlineMs: 150,
				terminator: {
					requestExit: async () => {
						calls.push("graceful");
						return false;
					},
					forceKill: async () => {
						calls.push("forced");
						return false;
					},
				},
			}).then(
				() => undefined,
				(error: unknown) => error,
			);
			expect(outcome).toBeInstanceOf(ProcessTreeError);
			expect((outcome as ProcessTreeError).code).toBe("TERMINATION_TIMEOUT");
			expect((outcome as ProcessTreeError).message).toContain(String(pid));
			expect(calls).toEqual(["graceful", "forced"]);
			expect(isProcessAlive(pid)).toBe(true);
		} finally {
			await killIfAlive(pid);
		}
		expect(isProcessAlive(pid)).toBe(false);
	}, 30_000);

	it("rejects invalid PIDs and refuses to signal itself", async () => {
		for (const bad of [0, -1, 1.5, Number.NaN, 2 ** 31]) {
			expect(() => isProcessAlive(bad)).toThrow(ProcessTreeError);
			await expect(terminateProcessTree(bad)).rejects.toMatchObject({
				code: "INVALID_PID",
			});
		}
		await expect(terminateProcessTree(process.pid)).rejects.toMatchObject({
			code: "INVALID_PID",
		});
	});
});
