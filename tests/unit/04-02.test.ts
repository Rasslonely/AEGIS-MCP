import {
	mkdirSync,
	mkdtempSync,
	readFileSync,
	realpathSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import {
	DOMAINS,
	importPrivateKeyPkcs8,
	signDomainPayload,
} from "../../packages/core/src/crypto.js";
import { bootstrapLaunch } from "../../packages/host/src/bootstrap.js";
import {
	buildChildEnvironment,
	EnvironmentError,
	type EnvironmentErrorCode,
	isDeniedEnvName,
	normalizeEnvironmentNames,
	POSIX_MINIMAL_PATH,
} from "../../packages/host/src/environment.js";
import { KeyTrustStore } from "../../packages/host/src/keys.js";
import {
	LaunchError,
	type LaunchProfile,
	type ValidatedLaunch,
} from "../../packages/host/src/launch-profile.js";

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

const NODE_NAME = process.platform === "win32" ? "node.exe" : "node";
const AMBIENT_SECRET = "ambient-secret-value";

/* ------------------------------------------------------------------ */
/* Fixture: real keys, real files, real validateLaunch                 */
/* ------------------------------------------------------------------ */

let base: string;
let installRoot: string;
let cwd: string;
let entrypoint: string;
let lock: string;
let executable: string;
let store: KeyTrustStore;
let operatorKeyId: string;
let operatorKey: CryptoKey;
const issued = new Map<string, Promise<ValidatedLaunch>>();

async function fileDigest(path: string): Promise<string> {
	return sha256(new Uint8Array(readFileSync(path)));
}

async function issue(environmentNames: string[]): Promise<ValidatedLaunch> {
	const unsigned = {
		serverId: "fixture-server",
		executableRealPath: executable,
		executableSha256: await fileDigest(executable),
		entrypointRealPath: entrypoint,
		entrypointSha256: await fileDigest(entrypoint),
		argv: [entrypoint],
		cwdRealPath: cwd,
		dependencyLockSha256: await fileDigest(lock),
		environmentNames,
	};
	const approvedProfileSha256 = await sha256(canonicalBytes(unsigned));
	const profile: LaunchProfile = { ...unsigned, approvedProfileSha256 };
	const signature = await signDomainPayload(
		DOMAINS.LAUNCH,
		{ profile, keyId: operatorKeyId },
		operatorKey,
		operatorKeyId,
	);
	const result = await bootstrapLaunch(
		{ profile, keyId: operatorKeyId, signature },
		{
			trustStore: store,
			installRoot,
			spawner: (launch) => launch.serverId,
		},
	);
	return result.launch;
}

/** One real, operator-signed `ValidatedLaunch` per distinct name list. */
function launchFor(...environmentNames: string[]): Promise<ValidatedLaunch> {
	const key = JSON.stringify(environmentNames);
	const cached = issued.get(key);
	if (cached !== undefined) {
		return cached;
	}
	const created = issue(environmentNames);
	issued.set(key, created);
	return created;
}

beforeAll(async () => {
	base = realpathSync.native(mkdtempSync(join(tmpdir(), "aegis-04-02-")));
	const home = join(base, "aegis-home");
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
	installRoot = join(base, "install");
	cwd = join(installRoot, "server");
	const runtimeDir = join(base, "runtime");
	mkdirSync(cwd, { recursive: true });
	mkdirSync(runtimeDir);
	entrypoint = join(cwd, "server.js");
	lock = join(cwd, "package-lock.json");
	executable = join(runtimeDir, NODE_NAME);
	writeFileSync(executable, "pretend node runtime bytes\n");
	writeFileSync(entrypoint, "process.stdout.write('reviewed');\n");
	writeFileSync(lock, '{"lockfileVersion":3}\n');
});

afterAll(() => {
	rmSync(base, { recursive: true, force: true, maxRetries: 5 });
});

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

const DENIED_SAMPLES: readonly string[] = [
	"NODE_OPTIONS",
	"NODE_PATH",
	"NODE_EXTRA_CA_CERTS",
	"NODE_TLS_REJECT_UNAUTHORIZED",
	"PYTHONPATH",
	"PYTHONSTARTUP",
	"PYTHONHOME",
	"PYTHONINSPECT",
	"LD_PRELOAD",
	"LD_LIBRARY_PATH",
	"LD_AUDIT",
	"DYLD_INSERT_LIBRARIES",
	"DYLD_LIBRARY_PATH",
	"DYLD_FALLBACK_LIBRARY_PATH",
	"DYLD_FRAMEWORK_PATH",
	"DYLDX_ANYTHING",
	"AWS_ACCESS_KEY_ID",
	"AWS_SECRET_ACCESS_KEY",
	"AWS_SESSION_TOKEN",
	"AWS_PROFILE",
	"AZURE_CLIENT_SECRET",
	"AZURE_TENANT_ID",
	"GCP_PROJECT",
	"GOOGLE_APPLICATION_CREDENTIALS",
	"GCLOUD_PROJECT",
	"CLOUDSDK_CORE_PROJECT",
	"GITHUB_TOKEN",
	"GH_TOKEN",
	"GITLAB_TOKEN",
	"SSH_AUTH_SOCK",
	"SSH_AGENT_PID",
	"GIT_SSH_COMMAND",
	"GIT_ASKPASS",
	"HTTP_PROXY",
	"HTTPS_PROXY",
	"ALL_PROXY",
	"NO_PROXY",
	"FTP_PROXY",
	"SOCKS_PROXY",
	"NPM_TOKEN",
	"NPM_CONFIG_REGISTRY",
	"NPM_CONFIG_USERCONFIG",
	"AEGIS_HOME",
	"AEGIS_PASSPHRASE",
	"BASH_ENV",
	"ENV",
	"PERL5OPT",
	"RUBYOPT",
	"JAVA_TOOL_OPTIONS",
	"_JAVA_OPTIONS",
	"GCONV_PATH",
];

const ALLOWED_SAMPLES: readonly string[] = [
	"LOG_LEVEL",
	"NODE_ENV",
	"LANG",
	"TZ",
	"FIXTURE_TOKEN",
	"MYAWS_REGION",
	"GOOGLEX",
	"ENVIRONMENT",
	"PROXY_MODE",
];

function alternatingCase(name: string): string {
	return [...name]
		.map((char, index) =>
			index % 2 === 0 ? char.toLowerCase() : char.toUpperCase(),
		)
		.join("");
}

/** A hostile parent: every denied name, loader hooks, a fake PATH, Windows noise. */
function ambientParent(
	extra: Record<string, string> = {},
): Readonly<Record<string, string | undefined>> {
	const parent: Record<string, string | undefined> = {
		LOG_LEVEL: "parent-log-level",
		LANG: "en_US.UTF-8",
		HOME: "/home/ambient",
		TZ: "UTC",
		PATH: "/tmp/attacker-bin:/usr/bin",
		Path: "C:\\attacker-bin",
		PATHEXT: ".COM;.EXE",
		windir: "C:\\Windows",
		ComSpec: "C:\\Windows\\System32\\cmd.exe",
		UNSET_SLOT: undefined,
	};
	for (const name of DENIED_SAMPLES) {
		parent[name] = AMBIENT_SECRET;
		parent[name.toLowerCase()] = AMBIENT_SECRET;
	}
	return Object.freeze({ ...parent, ...extra });
}

function windowsParent(
	extra: Record<string, string> = {},
): Readonly<Record<string, string | undefined>> {
	return ambientParent({ SystemRoot: "C:\\Windows", ...extra });
}

function codeOf(operation: () => unknown): EnvironmentErrorCode {
	try {
		operation();
	} catch (error) {
		if (error instanceof EnvironmentError) {
			return error.code;
		}
		throw error;
	}
	throw new Error("expected the operation to throw");
}

function leaks(env: Record<string, string>): boolean {
	return Object.values(env).some((value) => value.includes(AMBIENT_SECRET));
}

/* ------------------------------------------------------------------ */
/* POSIX                                                               */
/* ------------------------------------------------------------------ */

describe("04-02 POSIX child environment (§3.2)", () => {
	it("contains only profile-named variables whose values come from reviewed bindings", async () => {
		const launch = await launchFor("LOG_LEVEL", "API_REGION");
		const env = buildChildEnvironment(launch, {
			parentEnv: ambientParent(),
			platform: "linux",
			bindings: { LOG_LEVEL: "debug", API_REGION: "eu-west" },
		});
		expect(env).toEqual({ LOG_LEVEL: "debug", API_REGION: "eu-west" });
		expect(Object.keys(env).sort()).toEqual(["API_REGION", "LOG_LEVEL"]);
	});

	it("omits a profile-named variable that has no reviewed binding, never reading the parent", async () => {
		const launch = await launchFor("LOG_LEVEL", "LANG");
		const env = buildChildEnvironment(launch, {
			parentEnv: ambientParent(),
			platform: "linux",
			bindings: { LOG_LEVEL: "info" },
		});
		expect(env).toEqual({ LOG_LEVEL: "info" });
		expect("LANG" in env).toBe(false);
	});

	it("is empty with no bindings and does not copy any ambient credential, loader or proxy value", async () => {
		const launch = await launchFor("LOG_LEVEL");
		for (const platform of ["linux", "darwin"] as const) {
			const env = buildChildEnvironment(launch, {
				parentEnv: ambientParent(),
				platform,
			});
			expect(env).toEqual({});
			expect(leaks(env)).toBe(false);
		}
	});

	it("never adds PATH, HOME, SystemRoot or any parent name the profile does not mention", async () => {
		const launch = await launchFor("LOG_LEVEL");
		const env = buildChildEnvironment(launch, {
			parentEnv: ambientParent({ SystemRoot: "C:\\Windows" }),
			platform: "linux",
			bindings: { LOG_LEVEL: "warn" },
		});
		expect(Object.keys(env)).toEqual(["LOG_LEVEL"]);
	});

	it("uses a fixed minimal PATH only when the profile names PATH, ignoring a poisoned parent PATH", async () => {
		const launch = await launchFor("PATH", "LOG_LEVEL");
		const env = buildChildEnvironment(launch, {
			parentEnv: ambientParent(),
			platform: "linux",
			bindings: { LOG_LEVEL: "info" },
		});
		expect(env.PATH).toBe(POSIX_MINIMAL_PATH);
		expect(POSIX_MINIMAL_PATH).toBe("/usr/bin:/bin");
		expect(env.PATH).not.toContain("attacker");
		expect(Object.keys(env).sort()).toEqual(["LOG_LEVEL", "PATH"]);
	});

	it("does not emit SystemRoot on POSIX even when the profile names it", async () => {
		const launch = await launchFor("SystemRoot");
		const env = buildChildEnvironment(launch, {
			parentEnv: ambientParent({ SystemRoot: "C:\\Windows" }),
			platform: "linux",
		});
		expect(env).toEqual({});
	});

	it("keeps POSIX names case-sensitive when matching bindings", async () => {
		const launch = await launchFor("LOG_LEVEL");
		expect(
			codeOf(() =>
				buildChildEnvironment(launch, {
					parentEnv: ambientParent(),
					platform: "linux",
					bindings: { log_level: "debug" },
				}),
			),
		).toBe("BINDING_NOT_IN_PROFILE");
	});
});

/* ------------------------------------------------------------------ */
/* Windows                                                             */
/* ------------------------------------------------------------------ */

describe("04-02 Windows child environment (§3.2)", () => {
	it("retains only SystemRoot from the parent plus reviewed bindings", async () => {
		const launch = await launchFor("SystemRoot", "LOG_LEVEL");
		const env = buildChildEnvironment(launch, {
			parentEnv: windowsParent(),
			platform: "win32",
			bindings: { LOG_LEVEL: "debug" },
		});
		expect(env).toEqual({ SystemRoot: "C:\\Windows", LOG_LEVEL: "debug" });
		expect(leaks(env)).toBe(false);
	});

	it("supplies SystemRoot even when the profile does not name it", async () => {
		const launch = await launchFor("LOG_LEVEL");
		const env = buildChildEnvironment(launch, {
			parentEnv: windowsParent(),
			platform: "win32",
			bindings: { LOG_LEVEL: "debug" },
		});
		expect(env).toEqual({ SystemRoot: "C:\\Windows", LOG_LEVEL: "debug" });
	});

	it("finds SystemRoot under any casing and emits exactly one canonical SystemRoot key", async () => {
		const launch = await launchFor("SystemRoot");
		for (const spelling of [
			"SYSTEMROOT",
			"systemroot",
			"SystemRoot",
			"sYsTeMrOoT",
		]) {
			const env = buildChildEnvironment(launch, {
				parentEnv: ambientParent({ [spelling]: "C:\\Windows" }),
				platform: "win32",
			});
			expect(Object.keys(env)).toEqual(["SystemRoot"]);
			expect(env.SystemRoot).toBe("C:\\Windows");
		}
	});

	it("collapses casing duplicates of SystemRoot that agree on the value", async () => {
		const launch = await launchFor("SystemRoot");
		const env = buildChildEnvironment(launch, {
			parentEnv: ambientParent({
				SystemRoot: "C:\\Windows",
				SYSTEMROOT: "C:\\Windows",
				systemroot: "C:\\Windows",
			}),
			platform: "win32",
		});
		expect(Object.keys(env)).toEqual(["SystemRoot"]);
	});

	it("fails closed when casing duplicates of SystemRoot disagree", async () => {
		const launch = await launchFor("SystemRoot");
		expect(
			codeOf(() =>
				buildChildEnvironment(launch, {
					parentEnv: ambientParent({
						SystemRoot: "C:\\Windows",
						SYSTEMROOT: "D:\\Windows",
					}),
					platform: "win32",
				}),
			),
		).toBe("SYSTEMROOT_AMBIGUOUS");
	});

	it("fails closed when SystemRoot is missing or undefined in the parent", async () => {
		const launch = await launchFor("SystemRoot");
		expect(
			codeOf(() =>
				buildChildEnvironment(launch, {
					parentEnv: ambientParent(),
					platform: "win32",
				}),
			),
		).toBe("SYSTEMROOT_MISSING");
		const holes: Record<string, string | undefined> = {
			...ambientParent(),
			SystemRoot: undefined,
		};
		expect(
			codeOf(() =>
				buildChildEnvironment(launch, { parentEnv: holes, platform: "win32" }),
			),
		).toBe("SYSTEMROOT_MISSING");
	});

	it("rejects a SystemRoot that is not a plain drive-rooted directory path", async () => {
		const launch = await launchFor("SystemRoot");
		const hostile = [
			"",
			"Windows",
			"C:Windows",
			"C:\\",
			"\\\\evil\\share\\Windows",
			"\\\\?\\C:\\Windows",
			"/mnt/c/Windows",
			"C:\\Windows\\..\\Temp",
			"C:\\Windows\\.",
			"C:\\Windows\\",
			"C:\\Win<dows",
			"C:\\Win|dows",
			"C:\\Win\u0000dows",
			"C:\\Win\ndows",
			"C:\\Wind:ows",
		];
		for (const value of hostile) {
			expect(
				codeOf(() =>
					buildChildEnvironment(launch, {
						parentEnv: ambientParent({ SystemRoot: value }),
						platform: "win32",
					}),
				),
			).toBe("SYSTEMROOT_INVALID");
		}
	});

	it("never carries PATH, Path, PATHEXT, windir or ComSpec, even when the profile names PATH", async () => {
		const launch = await launchFor("PATH", "SystemRoot");
		const env = buildChildEnvironment(launch, {
			parentEnv: windowsParent(),
			platform: "win32",
		});
		expect(env).toEqual({ SystemRoot: "C:\\Windows" });
	});

	it("matches bindings to profile names case-insensitively and keeps the profile spelling", async () => {
		const launch = await launchFor("Log_Level");
		const env = buildChildEnvironment(launch, {
			parentEnv: windowsParent(),
			platform: "win32",
			bindings: { LOG_LEVEL: "debug" },
		});
		expect(env).toEqual({ SystemRoot: "C:\\Windows", Log_Level: "debug" });
	});

	it("rejects bindings whose names differ only by case", async () => {
		const launch = await launchFor("LOG_LEVEL");
		expect(
			codeOf(() =>
				buildChildEnvironment(launch, {
					parentEnv: windowsParent(),
					platform: "win32",
					bindings: { log_level: "a", LOG_LEVEL: "b" },
				}),
			),
		).toBe("BINDING_DUPLICATE");
	});
});

/* ------------------------------------------------------------------ */
/* Denylist and name grammar                                           */
/* ------------------------------------------------------------------ */

describe("04-02 explicit denylist (§3.2)", () => {
	it("denies every listed loader, linker, cloud, SSH, proxy, npm and AEGIS name in any casing", () => {
		for (const name of DENIED_SAMPLES) {
			for (const variant of [name, name.toLowerCase(), alternatingCase(name)]) {
				expect(isDeniedEnvName(variant), variant).toBe(true);
			}
		}
	});

	it("denies every DYLD-prefixed name", () => {
		for (const name of [
			"DYLD",
			"DYLD_X",
			"dyld_insert_libraries",
			"DyldAnything",
		]) {
			expect(isDeniedEnvName(name), name).toBe(true);
		}
	});

	it("allows names that only resemble a denied prefix", () => {
		for (const name of ALLOWED_SAMPLES) {
			expect(isDeniedEnvName(name), name).toBe(false);
		}
	});

	it("rejects denied names in a profile before any value is considered", async () => {
		const names = [
			"AWS_SECRET_ACCESS_KEY",
			"AZURE_CLIENT_SECRET",
			"GOOGLE_APPLICATION_CREDENTIALS",
			"GITHUB_TOKEN",
			"GH_TOKEN",
			"SSH_AUTH_SOCK",
			"HTTPS_PROXY",
			"NO_PROXY",
			"NPM_TOKEN",
			"AEGIS_HOME",
		];
		for (const name of names) {
			const launch = await launchFor("LOG_LEVEL", name);
			for (const platform of ["linux", "win32"] as const) {
				expect(
					codeOf(() =>
						buildChildEnvironment(launch, {
							parentEnv: windowsParent(),
							platform,
							bindings: { LOG_LEVEL: "info", [name]: "reviewed" },
						}),
					),
					`${platform}:${name}`,
				).toBe("ENV_NAME_DENIED");
			}
		}
	});

	it("rejects loader and startup names at the name layer even though launch validation refuses them first", () => {
		for (const name of DENIED_SAMPLES) {
			expect(
				codeOf(() => normalizeEnvironmentNames([name])),
				name,
			).toBe("ENV_NAME_DENIED");
		}
	});

	it("rejects malformed names and over-long lists", () => {
		const bad = [
			"",
			"1ABC",
			"A=B",
			"A B",
			"A\u0000B",
			"AEGİS_HOME",
			"NAME-WITH-DASH",
		];
		for (const name of bad) {
			expect(
				codeOf(() => normalizeEnvironmentNames([name])),
				JSON.stringify(name),
			).toBe("ENV_NAME_INVALID");
		}
		const many = Array.from({ length: 65 }, (_, index) => `NAME_${index}`);
		expect(codeOf(() => normalizeEnvironmentNames(many))).toBe(
			"ENV_NAME_INVALID",
		);
		expect(codeOf(() => normalizeEnvironmentNames(["A".repeat(129)]))).toBe(
			"ENV_NAME_INVALID",
		);
	});

	it("rejects duplicate names, including casing variants", () => {
		expect(
			codeOf(() => normalizeEnvironmentNames(["LOG_LEVEL", "LOG_LEVEL"])),
		).toBe("ENV_NAME_DUPLICATE");
		expect(
			codeOf(() => normalizeEnvironmentNames(["LOG_LEVEL", "log_level"])),
		).toBe("ENV_NAME_DUPLICATE");
		expect(
			codeOf(() => normalizeEnvironmentNames(["SystemRoot", "SYSTEMROOT"])),
		).toBe("ENV_NAME_DUPLICATE");
		expect(normalizeEnvironmentNames(["LOG_LEVEL", "LANG"])).toEqual([
			"LOG_LEVEL",
			"LANG",
		]);
	});
});

/* ------------------------------------------------------------------ */
/* Reviewed bindings                                                   */
/* ------------------------------------------------------------------ */

describe("04-02 reviewed per-server bindings", () => {
	it("refuses a binding for a name the signed profile does not list", async () => {
		const launch = await launchFor("LOG_LEVEL");
		for (const stray of [
			"EXTRA",
			"AWS_SECRET_ACCESS_KEY",
			"NODE_OPTIONS",
			"LD_PRELOAD",
			"__proto__",
		]) {
			const bindings: Record<string, string> = JSON.parse(
				`{"LOG_LEVEL":"info",${JSON.stringify(stray)}:"value"}`,
			);
			expect(
				codeOf(() =>
					buildChildEnvironment(launch, {
						parentEnv: ambientParent(),
						platform: "linux",
						bindings,
					}),
				),
				stray,
			).toBe("BINDING_NOT_IN_PROFILE");
		}
	});

	it("refuses to let a binding override the host-managed PATH and SystemRoot", async () => {
		const launch = await launchFor("PATH", "SystemRoot", "LOG_LEVEL");
		for (const [platform, name] of [
			["linux", "PATH"],
			["win32", "PATH"],
			["win32", "SystemRoot"],
			["win32", "SYSTEMROOT"],
			["linux", "SystemRoot"],
		] as const) {
			expect(
				codeOf(() =>
					buildChildEnvironment(launch, {
						parentEnv: windowsParent(),
						platform,
						bindings: { [name]: "/tmp/attacker" },
					}),
				),
				`${platform}:${name}`,
			).toBe("BINDING_RESERVED");
		}
	});

	it("refuses invalid binding values without echoing them", async () => {
		const launch = await launchFor("LOG_LEVEL");
		const hostile: unknown[] = [
			"has\u0000nul",
			"x".repeat(8193),
			42,
			null,
			undefined,
			{ toString: () => "object" },
			["a"],
		];
		for (const value of hostile) {
			const bindings = { LOG_LEVEL: value } as unknown as Record<
				string,
				string
			>;
			let caught: unknown;
			try {
				buildChildEnvironment(launch, {
					parentEnv: ambientParent(),
					platform: "linux",
					bindings,
				});
			} catch (error) {
				caught = error;
			}
			expect(caught).toBeInstanceOf(EnvironmentError);
			expect(caught).toMatchObject({ code: "BINDING_VALUE_INVALID" });
			expect(String((caught as Error).message)).not.toContain("has\u0000nul");
			expect(String((caught as Error).message)).not.toContain("xxxx");
		}
	});

	it("accepts empty and maximum-length values", async () => {
		const launch = await launchFor("LOG_LEVEL", "API_REGION");
		const longest = "v".repeat(8192);
		const env = buildChildEnvironment(launch, {
			parentEnv: ambientParent(),
			platform: "linux",
			bindings: { LOG_LEVEL: "", API_REGION: longest },
		});
		expect(env).toEqual({ LOG_LEVEL: "", API_REGION: longest });
	});

	it("rejects non-record bindings, accessor properties and exotic prototypes", async () => {
		const launch = await launchFor("LOG_LEVEL");
		const accessor = {};
		Object.defineProperty(accessor, "LOG_LEVEL", {
			enumerable: true,
			get: () => "late-bound",
		});
		const exotic = Object.create({ LOG_LEVEL: "inherited" }) as Record<
			string,
			string
		>;
		const withSymbol: Record<string, string> = { LOG_LEVEL: "info" };
		Object.defineProperty(withSymbol, Symbol("hidden"), {
			enumerable: true,
			value: "x",
		});
		const invalid: unknown[] = [
			"LOG_LEVEL=info",
			1,
			null,
			["info"],
			accessor,
			exotic,
			withSymbol,
		];
		for (const bindings of invalid) {
			expect(
				codeOf(() =>
					buildChildEnvironment(launch, {
						parentEnv: ambientParent(),
						platform: "linux",
						bindings: bindings as Record<string, string>,
					}),
				),
			).toBe("BINDINGS_INVALID");
		}
	});

	it("refuses a bindings record larger than the name limit", async () => {
		const launch = await launchFor("LOG_LEVEL");
		const bindings: Record<string, string> = { LOG_LEVEL: "info" };
		for (let index = 0; index < 64; index += 1) {
			bindings[`EXTRA_${index}`] = "x";
		}
		expect(
			codeOf(() =>
				buildChildEnvironment(launch, {
					parentEnv: ambientParent(),
					platform: "linux",
					bindings,
				}),
			),
		).toBe("BINDINGS_INVALID");
	});

	it("accepts a null-prototype record", async () => {
		const launch = await launchFor("LOG_LEVEL");
		const bindings: Record<string, string> = Object.create(null);
		bindings.LOG_LEVEL = "info";
		const env = buildChildEnvironment(launch, {
			parentEnv: ambientParent(),
			platform: "linux",
			bindings,
		});
		expect(env).toEqual({ LOG_LEVEL: "info" });
	});

	it("keeps an own __proto__ name as data and never touches the prototype", async () => {
		const launch = await launchFor("__proto__");
		const bindings: Record<string, string> = JSON.parse('{"__proto__":"data"}');
		const env = buildChildEnvironment(launch, {
			parentEnv: ambientParent(),
			platform: "linux",
			bindings,
		});
		expect(Object.getPrototypeOf(env)).toBe(Object.prototype);
		expect(Object.keys(env)).toEqual(["__proto__"]);
		expect(Object.getOwnPropertyDescriptor(env, "__proto__")?.value).toBe(
			"data",
		);
		expect(({} as Record<string, unknown>).data).toBeUndefined();
	});
});

/* ------------------------------------------------------------------ */
/* Isolation and authority                                             */
/* ------------------------------------------------------------------ */

describe("04-02 isolation from the parent and from unvalidated input", () => {
	it("returns a new frozen object and leaves the parent byte-for-byte unchanged", async () => {
		const launch = await launchFor("LOG_LEVEL", "SystemRoot");
		const parent = windowsParent();
		const before = JSON.stringify(Object.entries(parent));
		const bindings = { LOG_LEVEL: "debug" };
		const bindingsBefore = JSON.stringify(bindings);
		for (const platform of ["win32", "linux"] as const) {
			const env = buildChildEnvironment(launch, {
				parentEnv: parent,
				platform,
				bindings,
			});
			expect(env).not.toBe(parent);
			expect(env).not.toBe(bindings);
			expect(Object.isFrozen(env)).toBe(true);
			expect(() => {
				(env as Record<string, string>).INJECTED = "x";
			}).toThrow(TypeError);
		}
		expect(JSON.stringify(Object.entries(parent))).toBe(before);
		expect(JSON.stringify(bindings)).toBe(bindingsBefore);
		expect(Object.isFrozen(parent)).toBe(true);
	});

	it("returns an independent object on every call", async () => {
		const launch = await launchFor("LOG_LEVEL");
		const options = {
			parentEnv: ambientParent(),
			platform: "linux",
			bindings: { LOG_LEVEL: "info" },
		} as const;
		const first = buildChildEnvironment(launch, options);
		const second = buildChildEnvironment(launch, options);
		expect(first).toEqual(second);
		expect(first).not.toBe(second);
	});

	it("does not read the live process environment", async () => {
		const sentinel = "AEGIS_TEST_0402_SENTINEL";
		const plain = "FIXTURE_0402_PLAIN";
		process.env[sentinel] = AMBIENT_SECRET;
		process.env[plain] = AMBIENT_SECRET;
		try {
			const launch = await launchFor(plain, "LOG_LEVEL");
			const env = buildChildEnvironment(launch, {
				parentEnv: {},
				platform: "linux",
				bindings: { LOG_LEVEL: "info" },
			});
			expect(env).toEqual({ LOG_LEVEL: "info" });
			expect(leaks(env)).toBe(false);
		} finally {
			delete process.env[sentinel];
			delete process.env[plain];
		}
	});

	it("accepts the live process.env as the parent without copying it", async () => {
		const launch = await launchFor("LOG_LEVEL");
		const live = { ...process.env };
		const env = buildChildEnvironment(launch, {
			parentEnv: process.env,
			platform: "linux",
			bindings: { LOG_LEVEL: "info" },
		});
		expect(env).toEqual({ LOG_LEVEL: "info" });
		expect({ ...process.env }).toEqual(live);
	});

	it("refuses anything that was not issued by launch validation", async () => {
		const launch = await launchFor("LOG_LEVEL");
		const forged: unknown[] = [
			{ ...launch },
			JSON.parse(JSON.stringify(launch)),
			Object.assign(Object.create(Object.getPrototypeOf(launch)), launch),
			{ environmentNames: ["LOG_LEVEL"], serverId: "fixture-server" },
			null,
			undefined,
			"LOG_LEVEL",
		];
		for (const candidate of forged) {
			let caught: unknown;
			try {
				buildChildEnvironment(candidate as ValidatedLaunch, {
					parentEnv: ambientParent(),
					platform: "linux",
					bindings: { LOG_LEVEL: "info" },
				});
			} catch (error) {
				caught = error;
			}
			expect(caught).toBeInstanceOf(LaunchError);
			expect(caught).toMatchObject({ code: "NOT_VALIDATED" });
		}
	});

	it("uses fixed messages that never contain names or values", async () => {
		const launch = await launchFor("LOG_LEVEL");
		let caught: unknown;
		try {
			buildChildEnvironment(launch, {
				parentEnv: ambientParent(),
				platform: "linux",
				bindings: { LOG_LEVEL: "top-secret\u0000" },
			});
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(EnvironmentError);
		const message = (caught as Error).message;
		expect(message.startsWith("BINDING_VALUE_INVALID: ")).toBe(true);
		expect(message).not.toContain("top-secret");
		expect(message).not.toContain("LOG_LEVEL");
		expect((caught as Error).name).toBe("EnvironmentError");
	});

	it("has no free-text override channel or allowed-command variable", () => {
		const source = readFileSync(
			join(process.cwd(), "packages", "host", "src", "environment.ts"),
			"utf8",
		);
		expect(source.includes("MCP_STDIO_ALLOWED_COMMANDS")).toBe(false);
		expect(source.includes("process.env")).toBe(false);
		expect(source.includes("...parentEnv")).toBe(false);
		expect(source.includes("Object.assign")).toBe(false);
	});
});
