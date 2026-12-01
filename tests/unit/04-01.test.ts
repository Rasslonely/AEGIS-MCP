import { execFileSync } from "node:child_process";
import {
	chmodSync,
	mkdirSync,
	mkdtempSync,
	readFileSync,
	realpathSync,
	rmSync,
	symlinkSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, sep } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import {
	base64urlEncode,
	computeKeyId,
	DOMAINS,
	exportPublicKeySpki,
	generateEd25519KeyPair,
	importPrivateKeyPkcs8,
	type SignatureDomain,
	signDomainPayload,
	verifyDomainPayload,
} from "../../packages/core/src/crypto.js";
import {
	type BootstrapOptions,
	bootstrapLaunch,
	createNodeInstallInspector,
	findUntrustedAclWriters,
	isPosixWriteUntrusted,
	type LaunchSpawner,
} from "../../packages/host/src/bootstrap.js";
import { KeyTrustStore } from "../../packages/host/src/keys.js";
import {
	assertApprovedArgv,
	assertValidatedLaunch,
	computeApprovedProfileSha256,
	HASH_TO_EXEC_NOTICE,
	type InstallInspector,
	isValidatedLaunch,
	LAUNCH_PROFILE_FIELDS,
	LaunchError,
	type LaunchErrorCode,
	type LaunchProfile,
	parseLaunchEnvelope,
	parseLaunchEnvelopeText,
	type SignedLaunchEnvelope,
	ValidatedLaunch,
	validateLaunch,
} from "../../packages/host/src/launch-profile.js";

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

const IS_WINDOWS = process.platform === "win32";
const NODE_NAME = IS_WINDOWS ? "node.exe" : "node";
const ICACLS = "C:\\Windows\\System32\\icacls.exe";

/* ------------------------------------------------------------------ */
/* Fixture: real keys, real files, injected spawner                    */
/* ------------------------------------------------------------------ */

const created: string[] = [];

function tempDir(): string {
	const dir = realpathSync.native(mkdtempSync(join(tmpdir(), "aegis-04-01-")));
	created.push(dir);
	return dir;
}

interface Layout {
	base: string;
	installRoot: string;
	cwd: string;
	entrypoint: string;
	lock: string;
	nestedFile: string;
	nestedDir: string;
	executable: string;
	runtimeDir: string;
	outsideDir: string;
	outsideEntrypoint: string;
	lookalikeRoot: string;
	lookalikeEntrypoint: string;
}

function buildLayout(): Layout {
	const base = tempDir();
	const installRoot = join(base, "install");
	const cwd = join(installRoot, "server");
	const nestedDir = join(cwd, "node_modules");
	const nestedFile = join(nestedDir, "dep", "index.js");
	const runtimeDir = join(base, "runtime");
	const outsideDir = join(base, "outside");
	const lookalikeRoot = join(base, "install2");
	mkdirSync(dirname(nestedFile), { recursive: true });
	mkdirSync(runtimeDir);
	mkdirSync(outsideDir);
	mkdirSync(join(lookalikeRoot, "server"), { recursive: true });
	const layout: Layout = {
		base,
		installRoot,
		cwd,
		entrypoint: join(cwd, "server.js"),
		lock: join(cwd, "package-lock.json"),
		nestedFile,
		nestedDir,
		executable: join(runtimeDir, NODE_NAME),
		runtimeDir,
		outsideDir,
		outsideEntrypoint: join(outsideDir, "server.js"),
		lookalikeRoot,
		lookalikeEntrypoint: join(lookalikeRoot, "server", "server.js"),
	};
	writeFileSync(layout.executable, "pretend node runtime bytes\n");
	writeFileSync(layout.entrypoint, "process.stdout.write('reviewed');\n");
	writeFileSync(layout.lock, '{"lockfileVersion":3}\n');
	writeFileSync(nestedFile, "module.exports = 1;\n");
	writeFileSync(layout.outsideEntrypoint, "process.stdout.write('outside');\n");
	writeFileSync(layout.lookalikeEntrypoint, "process.stdout.write('fake');\n");
	return layout;
}

async function fileDigest(path: string): Promise<string> {
	return sha256(new Uint8Array(readFileSync(path)));
}

type ProfileOverrides = Partial<LaunchProfile>;

async function makeProfile(
	layout: Layout,
	overrides: ProfileOverrides = {},
): Promise<LaunchProfile> {
	const entrypointRealPath = overrides.entrypointRealPath ?? layout.entrypoint;
	const unsigned = {
		serverId: overrides.serverId ?? "fixture-server",
		executableRealPath: overrides.executableRealPath ?? layout.executable,
		executableSha256:
			overrides.executableSha256 ?? (await fileDigest(layout.executable)),
		entrypointRealPath,
		entrypointSha256:
			overrides.entrypointSha256 ?? (await fileDigest(entrypointRealPath)),
		argv: overrides.argv ?? [entrypointRealPath],
		cwdRealPath: overrides.cwdRealPath ?? layout.cwd,
		dependencyLockSha256:
			overrides.dependencyLockSha256 ?? (await fileDigest(layout.lock)),
		environmentNames: overrides.environmentNames ?? ["SystemRoot"],
	};
	// Independent restatement of the Â§3.4 rule: digest of the unsigned profile.
	const approvedProfileSha256 =
		overrides.approvedProfileSha256 ?? (await sha256(canonicalBytes(unsigned)));
	return { ...unsigned, approvedProfileSha256 };
}

interface Signer {
	keyId: string;
	key: CryptoKey;
}

let home: string;
let store: KeyTrustStore;
let operator: Signer;
let receipt: Signer;
let publisher: Signer;

async function signerFromFile(role: "operator" | "receipt"): Promise<Signer> {
	const record = (await store.load()).find((entry) => entry.role === role);
	if (record === undefined) {
		throw new Error(`missing ${role} key`);
	}
	const pkcs8 = new Uint8Array(
		readFileSync(join(home, "trust", `${role}.pkcs8`)),
	);
	return { keyId: record.keyId, key: await importPrivateKeyPkcs8(pkcs8) };
}

async function freshSigner(): Promise<Signer & { spkiBase64url: string }> {
	const pair = await generateEd25519KeyPair();
	const spki = await exportPublicKeySpki(pair.publicKey);
	return {
		keyId: await computeKeyId(spki),
		key: pair.privateKey,
		spkiBase64url: base64urlEncode(spki),
	};
}

beforeAll(async () => {
	home = join(tempDir(), "aegis-home");
	store = KeyTrustStore.open({ aegisHome: home });
	await store.init();
	operator = await signerFromFile("operator");
	receipt = await signerFromFile("receipt");
	const pub = await freshSigner();
	await store.pinKey({ role: "publisher", spkiBase64url: pub.spkiBase64url });
	publisher = { keyId: pub.keyId, key: pub.key };
});

afterAll(() => {
	for (const dir of created.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

async function sign(
	profile: LaunchProfile,
	signer: Signer = operator,
	domain: SignatureDomain = DOMAINS.LAUNCH,
	keyId: string = signer.keyId,
): Promise<SignedLaunchEnvelope> {
	const signature = await signDomainPayload(
		domain,
		{ profile, keyId },
		signer.key,
		signer.keyId,
	);
	return { profile, keyId, signature };
}

type Draft = {
	profile: Record<string, unknown>;
	keyId: unknown;
	signature: Record<string, unknown>;
} & Record<string, unknown>;

function tamper(
	envelope: SignedLaunchEnvelope,
	mutate: (draft: Draft) => void,
): unknown {
	const draft = structuredClone(envelope) as unknown as Draft;
	mutate(draft);
	return draft;
}

function flipHex(digest: string): string {
	return (digest.startsWith("0") ? "1" : "0") + digest.slice(1);
}

function recorder() {
	const launches: ValidatedLaunch[] = [];
	const spawner: LaunchSpawner<string> = (launch) => {
		launches.push(launch);
		return "child-handle";
	};
	return { launches, spawner };
}

function optionsFor(
	layout: Layout,
	spawner: LaunchSpawner<string>,
	extra: Partial<BootstrapOptions<string>> = {},
): BootstrapOptions<string> {
	return {
		trustStore: store,
		installRoot: layout.installRoot,
		spawner,
		...extra,
	};
}

async function errorOf(operation: Promise<unknown>): Promise<unknown> {
	try {
		await operation;
	} catch (error) {
		return error;
	}
	throw new Error("expected the operation to reject");
}

/** Asserts a stable LaunchError code and that nothing was spawned. */
async function expectRejectedBeforeSpawn(
	layout: Layout,
	input: unknown,
	code: LaunchErrorCode,
	extra: Partial<BootstrapOptions<string>> = {},
): Promise<LaunchError> {
	const { launches, spawner } = recorder();
	const error = await errorOf(
		bootstrapLaunch(input, optionsFor(layout, spawner, extra)),
	);
	expect(error).toBeInstanceOf(LaunchError);
	expect(error).toMatchObject({ code });
	expect(launches).toHaveLength(0);
	return error as LaunchError;
}

async function signedFor(
	layout: Layout,
	overrides: ProfileOverrides = {},
): Promise<SignedLaunchEnvelope> {
	return sign(await makeProfile(layout, overrides));
}

function pathKey(path: string): string {
	return process.platform === "linux" ? path : path.toLowerCase();
}

function samePath(a: string, b: string): boolean {
	return pathKey(a) === pathKey(b);
}

function insidePath(child: string, parent: string): boolean {
	return pathKey(child).startsWith(pathKey(parent + sep));
}

/** Inspector whose answers differ from the real disk only where overridden. */
function inspectorWith(overrides: Partial<InstallInspector>): InstallInspector {
	return { ...createNodeInstallInspector(), ...overrides };
}

function writableAt(targets: readonly string[]): Partial<InstallInspector> {
	return {
		untrustedWritersOf: (path) =>
			targets.some((target) => samePath(target, path))
				? ["BUILTIN\\Users"]
				: [],
		untrustedWritersInTree: (root) =>
			targets.some(
				(target) => samePath(target, root) || insidePath(target, root),
			)
				? ["BUILTIN\\Users"]
				: [],
	};
}

/* ------------------------------------------------------------------ */
/* Profile shape and the approvedProfileSha256 rule                    */
/* ------------------------------------------------------------------ */

describe("04-01 launch profile contract (Â§3.2, Â§3.4)", () => {
	it("defines exactly the ten Â§3.2 fields", async () => {
		const layout = buildLayout();
		const profile = await makeProfile(layout);
		const expected = [
			"serverId",
			"executableRealPath",
			"executableSha256",
			"entrypointRealPath",
			"entrypointSha256",
			"argv",
			"cwdRealPath",
			"dependencyLockSha256",
			"environmentNames",
			"approvedProfileSha256",
		];
		expect([...LAUNCH_PROFILE_FIELDS]).toEqual(expected);
		expect(Object.keys(profile).sort()).toEqual([...expected].sort());
	});

	it("computes approvedProfileSha256 over the unsigned profile without that field", async () => {
		const layout = buildLayout();
		const profile = await makeProfile(layout);
		const { approvedProfileSha256, ...unsigned } = profile;
		const expected = await sha256(canonicalBytes(unsigned));
		expect(approvedProfileSha256).toBe(expected);
		await expect(computeApprovedProfileSha256(profile)).resolves.toBe(expected);
		// The stored digest never feeds its own computation.
		await expect(
			computeApprovedProfileSha256({
				...profile,
				approvedProfileSha256: "f".repeat(64),
			}),
		).resolves.toBe(expected);
		await expect(computeApprovedProfileSha256(unsigned)).resolves.toBe(
			expected,
		);
		// Hashing the full object would be the self-referential, wrong rule.
		expect(await sha256(canonicalBytes(profile))).not.toBe(expected);
	});

	it("changes the digest when any non-digest field changes and ignores key order", async () => {
		const layout = buildLayout();
		const profile = await makeProfile(layout);
		const base = await computeApprovedProfileSha256(profile);
		const variants: LaunchProfile[] = [
			{ ...profile, serverId: "other" },
			{ ...profile, executableRealPath: `${profile.executableRealPath}x` },
			{ ...profile, executableSha256: flipHex(profile.executableSha256) },
			{ ...profile, entrypointRealPath: `${profile.entrypointRealPath}x` },
			{ ...profile, entrypointSha256: flipHex(profile.entrypointSha256) },
			{ ...profile, argv: [...profile.argv, "--seed=1"] },
			{ ...profile, cwdRealPath: `${profile.cwdRealPath}x` },
			{
				...profile,
				dependencyLockSha256: flipHex(profile.dependencyLockSha256),
			},
			{ ...profile, environmentNames: [...profile.environmentNames, "LANG"] },
		];
		for (const variant of variants) {
			expect(await computeApprovedProfileSha256(variant)).not.toBe(base);
		}
		const reordered: LaunchProfile = {
			approvedProfileSha256: profile.approvedProfileSha256,
			environmentNames: profile.environmentNames,
			dependencyLockSha256: profile.dependencyLockSha256,
			cwdRealPath: profile.cwdRealPath,
			argv: profile.argv,
			entrypointSha256: profile.entrypointSha256,
			entrypointRealPath: profile.entrypointRealPath,
			executableSha256: profile.executableSha256,
			executableRealPath: profile.executableRealPath,
			serverId: profile.serverId,
		};
		expect(await computeApprovedProfileSha256(reordered)).toBe(base);
	});

	it("signs the envelope under AEGIS-LAUNCH-v1 over JCS {profile,keyId}", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		expect(Object.keys(envelope).sort()).toEqual([
			"keyId",
			"profile",
			"signature",
		]);
		const trusted = await store.resolve(operator.keyId, "operator");
		const payload = { profile: envelope.profile, keyId: envelope.keyId };
		await expect(
			verifyDomainPayload(
				DOMAINS.LAUNCH,
				payload,
				envelope.signature,
				trusted.spki,
			),
		).resolves.toEqual({ ok: true });
		await expect(
			verifyDomainPayload(
				DOMAINS.LOCK,
				payload,
				envelope.signature,
				trusted.spki,
			),
		).resolves.toMatchObject({ ok: false });
	});

	it("parses text strictly: duplicate keys, forbidden keys and extra fields fail", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		const text = JSON.stringify(envelope);
		expect(parseLaunchEnvelopeText(text)).toEqual(envelope);
		const duplicated = text.replace(
			'"serverId":',
			'"serverId":"x","serverId":',
		);
		expect(() => parseLaunchEnvelopeText(duplicated)).toThrow(LaunchError);
		expect(() =>
			parseLaunchEnvelopeText(
				text.replace('"keyId":', '"__proto__":1,"keyId":'),
			),
		).toThrow(LaunchError);
		expect(() => parseLaunchEnvelopeText("not json")).toThrow(LaunchError);
		expect(() => parseLaunchEnvelopeText(" ".repeat(70_000) + text)).toThrow(
			LaunchError,
		);
	});

	it("rejects malformed shapes before anything else", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		const bad: Array<[string, unknown]> = [
			["null", null],
			["array", []],
			["bare profile", envelope.profile],
			[
				"extra envelope field",
				tamper(envelope, (d) => {
					d.extra = 1;
				}),
			],
			[
				"extra profile field",
				tamper(envelope, (d) => {
					d.profile.shell = true;
				}),
			],
			[
				"extra signature field",
				tamper(envelope, (d) => {
					d.signature.note = "x";
				}),
			],
			[
				"missing profile field",
				tamper(envelope, (d) => {
					delete d.profile.cwdRealPath;
				}),
			],
			[
				"missing signature",
				tamper(envelope, (d) => {
					delete (d as Record<string, unknown>).signature;
				}),
			],
			[
				"numeric serverId",
				tamper(envelope, (d) => {
					d.profile.serverId = 7;
				}),
			],
			[
				"empty serverId",
				tamper(envelope, (d) => {
					d.profile.serverId = "";
				}),
			],
			[
				"uppercase digest",
				tamper(envelope, (d) => {
					d.profile.executableSha256 = String(
						d.profile.executableSha256,
					).toUpperCase();
				}),
			],
			[
				"short digest",
				tamper(envelope, (d) => {
					d.profile.entrypointSha256 = "abc";
				}),
			],
			[
				"argv not array",
				tamper(envelope, (d) => {
					d.profile.argv = "x";
				}),
			],
			[
				"argv holds number",
				tamper(envelope, (d) => {
					d.profile.argv = [1];
				}),
			],
			[
				"argv too long",
				tamper(envelope, (d) => {
					d.profile.argv = Array.from({ length: 129 }, () => "a");
				}),
			],
			[
				"duplicate environment name",
				tamper(envelope, (d) => {
					d.profile.environmentNames = ["LANG", "LANG"];
				}),
			],
			[
				"env name with equals",
				tamper(envelope, (d) => {
					d.profile.environmentNames = ["A=b"];
				}),
			],
			[
				"numeric keyId",
				tamper(envelope, (d) => {
					d.keyId = 1;
				}),
			],
			[
				"short keyId",
				tamper(envelope, (d) => {
					d.keyId = "abc";
				}),
			],
			[
				"NUL in path",
				tamper(envelope, (d) => {
					d.profile.cwdRealPath = `${layout.cwd}\u0000x`;
				}),
			],
		];
		for (const [label, input] of bad) {
			const error = await errorOf(
				Promise.resolve().then(() => parseLaunchEnvelope(input)),
			);
			expect(error, label).toBeInstanceOf(LaunchError);
			expect(error, label).toMatchObject({ code: "SHAPE_INVALID" });
			await expectRejectedBeforeSpawn(layout, input, "SHAPE_INVALID");
		}
	});

	it("names the hash-to-exec race instead of claiming it is closed", () => {
		expect(HASH_TO_EXEC_NOTICE).toMatch(/hash-to-exec/i);
		expect(HASH_TO_EXEC_NOTICE).toMatch(/immutable/i);
		expect(HASH_TO_EXEC_NOTICE).toMatch(/not (closed|solved)/i);
		expect(HASH_TO_EXEC_NOTICE).not.toMatch(/sandbox(ed)? (is|are) /i);
	});
});

/* ------------------------------------------------------------------ */
/* Operator signature                                                  */
/* ------------------------------------------------------------------ */

describe("04-01 operator signature verification", () => {
	it("accepts a valid operator envelope and spawns exactly once, after validation", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		const events: string[] = [];
		const inspector = inspectorWith({
			readFile: (path, max) => {
				events.push(`read:${path}`);
				return createNodeInstallInspector().readFile(path, max);
			},
			untrustedWritersInTree: (root) => {
				events.push(`tree:${root}`);
				return createNodeInstallInspector().untrustedWritersInTree(root);
			},
		});
		const launches: ValidatedLaunch[] = [];
		const result = await bootstrapLaunch(envelope, {
			trustStore: store,
			installRoot: layout.installRoot,
			inspector,
			spawner: (launch) => {
				events.push("spawn");
				launches.push(launch);
				return "child-handle";
			},
		});
		expect(result.process).toBe("child-handle");
		expect(launches).toEqual([result.launch]);
		expect(events.at(-1)).toBe("spawn");
		expect(events.filter((event) => event === "spawn")).toHaveLength(1);
		expect(events.some((event) => event.startsWith("read:"))).toBe(true);
		expect(events.some((event) => event.startsWith("tree:"))).toBe(true);
	});

	it("rejects every single-field tamper after signing", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		const tampers: Array<[string, (draft: Draft) => void]> = [
			[
				"serverId",
				(d) => {
					d.profile.serverId = "other-server";
				},
			],
			[
				"executableRealPath",
				(d) => {
					d.profile.executableRealPath = `${layout.executable}x`;
				},
			],
			[
				"executableSha256",
				(d) => {
					d.profile.executableSha256 = flipHex(
						envelope.profile.executableSha256,
					);
				},
			],
			[
				"entrypointRealPath",
				(d) => {
					d.profile.entrypointRealPath = layout.outsideEntrypoint;
				},
			],
			[
				"entrypointSha256",
				(d) => {
					d.profile.entrypointSha256 = flipHex(
						envelope.profile.entrypointSha256,
					);
				},
			],
			[
				"argv",
				(d) => {
					d.profile.argv = [layout.entrypoint, "--seed=1"];
				},
			],
			[
				"cwdRealPath",
				(d) => {
					d.profile.cwdRealPath = layout.outsideDir;
				},
			],
			[
				"dependencyLockSha256",
				(d) => {
					d.profile.dependencyLockSha256 = flipHex(
						envelope.profile.dependencyLockSha256,
					);
				},
			],
			[
				"environmentNames",
				(d) => {
					d.profile.environmentNames = ["SystemRoot", "LANG"];
				},
			],
			[
				"approvedProfileSha256",
				(d) => {
					d.profile.approvedProfileSha256 = flipHex(
						envelope.profile.approvedProfileSha256,
					);
				},
			],
		];
		for (const [label, mutate] of tampers) {
			const error = await expectRejectedBeforeSpawn(
				layout,
				tamper(envelope, mutate),
				"SIGNATURE_INVALID",
			);
			expect(error.message, label).toContain("SIGNATURE_INVALID");
		}
	});

	it("rejects keyId, signature value, signature keyId and algorithm tampering", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		const flipped = flipHex(operator.keyId);
		await expectRejectedBeforeSpawn(
			layout,
			tamper(envelope, (d) => {
				d.keyId = flipped;
			}),
			"SIGNER_UNTRUSTED",
		);
		await expectRejectedBeforeSpawn(
			layout,
			tamper(envelope, (d) => {
				d.keyId = receipt.keyId;
			}),
			"SIGNER_UNTRUSTED",
		);
		await expectRejectedBeforeSpawn(
			layout,
			tamper(envelope, (d) => {
				d.signature.keyId = receipt.keyId;
			}),
			"SIGNATURE_KEY_MISMATCH",
		);
		const value = envelope.signature.valueBase64url;
		const swapped = `${value.startsWith("A") ? "B" : "A"}${value.slice(1)}`;
		await expectRejectedBeforeSpawn(
			layout,
			tamper(envelope, (d) => {
				d.signature.valueBase64url = swapped;
			}),
			"SIGNATURE_INVALID",
		);
		await expectRejectedBeforeSpawn(
			layout,
			tamper(envelope, (d) => {
				d.signature.valueBase64url = "AAAA";
			}),
			"SHAPE_INVALID",
		);
		await expectRejectedBeforeSpawn(
			layout,
			tamper(envelope, (d) => {
				d.signature.algorithm = "RS256";
			}),
			"SHAPE_INVALID",
		);
	});

	it("rejects signatures from the wrong role, wrong domain, unknown or revoked keys", async () => {
		const layout = buildLayout();
		const profile = await makeProfile(layout);
		await expectRejectedBeforeSpawn(
			layout,
			await sign(profile, receipt),
			"SIGNER_UNTRUSTED",
		);
		await expectRejectedBeforeSpawn(
			layout,
			await sign(profile, publisher),
			"SIGNER_UNTRUSTED",
		);
		for (const domain of [
			DOMAINS.LOCK,
			DOMAINS.POLICY,
			DOMAINS.APPROVAL,
			DOMAINS.RECEIPT,
			DOMAINS.PUBLISHER,
		] as const) {
			await expectRejectedBeforeSpawn(
				layout,
				await sign(profile, operator, domain),
				"SIGNATURE_INVALID",
			);
		}
		const unknown = await freshSigner();
		await expectRejectedBeforeSpawn(
			layout,
			await sign(profile, unknown),
			"SIGNER_UNTRUSTED",
		);
		const soon = await freshSigner();
		await store.pinKey({ role: "operator", spkiBase64url: soon.spkiBase64url });
		const envelope = await sign(profile, soon);
		const accepted = await bootstrapLaunch(envelope, {
			trustStore: store,
			installRoot: layout.installRoot,
			spawner: () => "ok",
		});
		expect(accepted.process).toBe("ok");
		await store.revokeKey(soon.keyId);
		await expectRejectedBeforeSpawn(layout, envelope, "SIGNER_UNTRUSTED");
	});

	it("rejects a valid signature over a wrong approvedProfileSha256, including a self-referential one", async () => {
		const layout = buildLayout();
		const good = await makeProfile(layout);
		await expectRejectedBeforeSpawn(
			layout,
			await sign({
				...good,
				approvedProfileSha256: flipHex(good.approvedProfileSha256),
			}),
			"PROFILE_DIGEST_MISMATCH",
		);
		const selfReferential = await sha256(canonicalBytes(good));
		await expectRejectedBeforeSpawn(
			layout,
			await sign({ ...good, approvedProfileSha256: selfReferential }),
			"PROFILE_DIGEST_MISMATCH",
		);
	});

	it("reports verification as unavailable when the key registry cannot be trusted", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		const brokenStore = {
			resolve: () => Promise.reject(new Error("registry unreadable")),
		};
		await expectRejectedBeforeSpawn(
			layout,
			envelope,
			"VERIFICATION_UNAVAILABLE",
			{
				trustStore: brokenStore,
			},
		);
	});
});

/* ------------------------------------------------------------------ */
/* Digests                                                             */
/* ------------------------------------------------------------------ */

describe("04-01 pinned digests", () => {
	it("rejects wrong executable, entrypoint and dependency lock digests", async () => {
		const layout = buildLayout();
		const good = await makeProfile(layout);
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, {
				executableSha256: flipHex(good.executableSha256),
			}),
			"EXECUTABLE_DIGEST_MISMATCH",
		);
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, {
				entrypointSha256: flipHex(good.entrypointSha256),
			}),
			"ENTRYPOINT_DIGEST_MISMATCH",
		);
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, {
				dependencyLockSha256: flipHex(good.dependencyLockSha256),
			}),
			"LOCK_DIGEST_MISMATCH",
		);
	});

	it("detects files edited after review", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		writeFileSync(layout.entrypoint, "process.stdout.write('edited');\n");
		await expectRejectedBeforeSpawn(
			layout,
			envelope,
			"ENTRYPOINT_DIGEST_MISMATCH",
		);
		const second = buildLayout();
		const lockEnvelope = await signedFor(second);
		writeFileSync(second.lock, '{"lockfileVersion":3,"packages":{}}\n');
		await expectRejectedBeforeSpawn(
			second,
			lockEnvelope,
			"LOCK_DIGEST_MISMATCH",
		);
		const third = buildLayout();
		const exeEnvelope = await signedFor(third);
		writeFileSync(third.executable, "swapped runtime\n");
		await expectRejectedBeforeSpawn(
			third,
			exeEnvelope,
			"EXECUTABLE_DIGEST_MISMATCH",
		);
	});

	it("rejects a missing dependency lock", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		rmSync(layout.lock);
		await expectRejectedBeforeSpawn(layout, envelope, "LOCK_MISSING");
	});

	it("rejects a file that changes between realpath and hash", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		const real = createNodeInstallInspector();
		const inspector = inspectorWith({
			readFile: (path, max) => {
				const bytes = real.readFile(path, max);
				if (samePath(path, layout.entrypoint)) {
					writeFileSync(path, "process.stdout.write('swapped after read');\n");
				}
				return bytes;
			},
		});
		await expectRejectedBeforeSpawn(
			layout,
			envelope,
			"CHANGED_DURING_VALIDATION",
			{ inspector },
		);
	});

	it("rejects a path whose realpath changes after the content was read", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		const real = createNodeInstallInspector();
		let read = false;
		const inspector = inspectorWith({
			readFile: (path, max) => {
				if (samePath(path, layout.entrypoint)) {
					read = true;
				}
				return real.readFile(path, max);
			},
			realpath: (path) =>
				read && samePath(path, layout.entrypoint)
					? layout.outsideEntrypoint
					: real.realpath(path),
		});
		await expectRejectedBeforeSpawn(
			layout,
			envelope,
			"CHANGED_DURING_VALIDATION",
			{ inspector },
		);
	});
});

/* ------------------------------------------------------------------ */
/* Containment, symlink and reparse escapes                            */
/* ------------------------------------------------------------------ */

describe("04-01 install root containment", () => {
	it("rejects entrypoint and cwd outside the install root", async () => {
		const layout = buildLayout();
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, {
				entrypointRealPath: layout.outsideEntrypoint,
				argv: [layout.outsideEntrypoint],
			}),
			"PATH_OUTSIDE_ROOT",
		);
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, { cwdRealPath: layout.outsideDir }),
			"PATH_OUTSIDE_ROOT",
		);
	});

	it("rejects a prefix look-alike root such as install2 for install", async () => {
		const layout = buildLayout();
		expect(layout.lookalikeEntrypoint.startsWith(layout.installRoot)).toBe(
			true,
		);
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, {
				entrypointRealPath: layout.lookalikeEntrypoint,
				argv: [layout.lookalikeEntrypoint],
				cwdRealPath: join(layout.lookalikeRoot, "server"),
			}),
			"PATH_OUTSIDE_ROOT",
		);
	});

	it("rejects an entrypoint that is not inside the profile cwd", async () => {
		const layout = buildLayout();
		const sibling = join(layout.installRoot, "sibling");
		mkdirSync(sibling);
		const stray = join(sibling, "server.js");
		writeFileSync(stray, "process.stdout.write('stray');\n");
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, { entrypointRealPath: stray, argv: [stray] }),
			"PATH_OUTSIDE_ROOT",
		);
	});

	it("rejects non-canonical paths", async () => {
		const layout = buildLayout();
		const cases: Array<[string, ProfileOverrides]> = [
			["relative cwd", { cwdRealPath: "server" }],
			[
				"dot-dot segment",
				{ cwdRealPath: `${layout.cwd}${sep}node_modules${sep}..` },
			],
			["trailing separator", { cwdRealPath: `${layout.cwd}${sep}` }],
			[
				"dot-dot entrypoint",
				{
					entrypointRealPath: `${layout.cwd}${sep}node_modules${sep}..${sep}server.js`,
					argv: [`${layout.cwd}${sep}node_modules${sep}..${sep}server.js`],
				},
			],
			["relative executable", { executableRealPath: NODE_NAME }],
		];
		for (const [label, overrides] of cases) {
			const error = await expectRejectedBeforeSpawn(
				layout,
				await signedFor(layout, overrides),
				"PATH_INVALID",
			);
			expect(error.message, label).toContain("PATH_INVALID");
		}
	});

	it("rejects a missing file and wrong file kinds", async () => {
		const layout = buildLayout();
		const missing = join(layout.cwd, "missing.js");
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, {
				entrypointRealPath: missing,
				entrypointSha256: "a".repeat(64),
				argv: [missing],
			}),
			"PATH_NOT_REAL",
		);
		const asDir = join(layout.cwd, "dir.js");
		mkdirSync(asDir);
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, {
				entrypointRealPath: asDir,
				entrypointSha256: "a".repeat(64),
				argv: [asDir],
			}),
			"PATH_KIND_INVALID",
		);
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, { cwdRealPath: layout.entrypoint }),
			"PATH_KIND_INVALID",
		);
	});

	it("rejects an install root that is not canonical or is not a directory", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		await expectRejectedBeforeSpawn(layout, envelope, "INSTALL_ROOT_INVALID", {
			installRoot: "relative-root",
		});
		await expectRejectedBeforeSpawn(layout, envelope, "INSTALL_ROOT_INVALID", {
			installRoot: layout.entrypoint,
		});
		await expectRejectedBeforeSpawn(layout, envelope, "INSTALL_ROOT_INVALID", {
			installRoot: join(layout.base, "does-not-exist"),
		});
	});

	it("rejects symlink or junction escapes in the declared path and inside the tree", async () => {
		const layout = buildLayout();
		const link = join(layout.installRoot, "link");
		symlinkSync(layout.outsideDir, link, "junction");
		const viaLink = join(link, "server.js");
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, {
				entrypointRealPath: viaLink,
				argv: [viaLink],
				cwdRealPath: link,
			}),
			"PATH_NOT_REAL",
		);
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, {
				entrypointRealPath: layout.outsideEntrypoint,
				argv: [layout.outsideEntrypoint],
				cwdRealPath: layout.outsideDir,
			}),
			"PATH_OUTSIDE_ROOT",
		);

		const planted = buildLayout();
		const envelope = await signedFor(planted);
		symlinkSync(planted.outsideDir, join(planted.cwd, "escape"), "junction");
		await expectRejectedBeforeSpawn(planted, envelope, "SYMLINK_IN_TREE");
	});

	it("rejects a symlinked executable path", async () => {
		const layout = buildLayout();
		const aliasDir = join(layout.base, "runtime-alias");
		symlinkSync(layout.runtimeDir, aliasDir, "junction");
		const viaAlias = join(aliasDir, NODE_NAME);
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, { executableRealPath: viaAlias }),
			"PATH_NOT_REAL",
		);
	});
});

/* ------------------------------------------------------------------ */
/* Ownership and writability policy                                    */
/* ------------------------------------------------------------------ */

describe("04-01 writable-by-untrusted policy", () => {
	it("rejects each untrusted-writable location in the executable and package tree", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		const targets: Array<[string, string]> = [
			["executable", layout.executable],
			["executable directory", layout.runtimeDir],
			["install root", layout.installRoot],
			["cwd directory", layout.cwd],
			["entrypoint", layout.entrypoint],
			["dependency lock", layout.lock],
			["tree directory", layout.nestedDir],
			["tree file", layout.nestedFile],
		];
		for (const [label, target] of targets) {
			const error = await expectRejectedBeforeSpawn(
				layout,
				envelope,
				"UNTRUSTED_WRITABLE",
				{ inspector: inspectorWith(writableAt([target])) },
			);
			expect(error.message, label).toContain("UNTRUSTED_WRITABLE");
		}
	});

	it("treats POSIX group/other write and foreign owners as untrusted", () => {
		const trusted = [1000, 0];
		expect(isPosixWriteUntrusted({ mode: 0o100755, uid: 1000 }, trusted)).toBe(
			false,
		);
		expect(isPosixWriteUntrusted({ mode: 0o100700, uid: 0 }, trusted)).toBe(
			false,
		);
		expect(isPosixWriteUntrusted({ mode: 0o100775, uid: 1000 }, trusted)).toBe(
			true,
		);
		expect(isPosixWriteUntrusted({ mode: 0o100757, uid: 1000 }, trusted)).toBe(
			true,
		);
		expect(isPosixWriteUntrusted({ mode: 0o40777, uid: 1000 }, trusted)).toBe(
			true,
		);
		expect(isPosixWriteUntrusted({ mode: 0o100755, uid: 2000 }, trusted)).toBe(
			true,
		);
	});

	it("parses icacls output and flags only non-trusted principals holding write rights", () => {
		const dir = "C:\\srv\\my app";
		const file = `${dir}\\run.js`;
		const output = [
			`${dir} NT AUTHORITY\\SYSTEM:(I)(OI)(CI)(F)`,
			`${" ".repeat(dir.length + 1)}BUILTIN\\Administrators:(I)(OI)(CI)(F)`,
			`${" ".repeat(dir.length + 1)}HOST\\operator:(I)(OI)(CI)(F)`,
			`${" ".repeat(dir.length + 1)}BUILTIN\\Users:(I)(OI)(CI)(RX)`,
			`${" ".repeat(dir.length + 1)}NT AUTHORITY\\Authenticated Users:(I)(OI)(CI)(IO)(M)`,
			"",
			`${file} NT AUTHORITY\\SYSTEM:(I)(F)`,
			`${" ".repeat(file.length + 1)}HOST\\operator:(I)(F)`,
			`${" ".repeat(file.length + 1)}Everyone:(I)(DENY)(W)`,
			"",
			"Successfully processed 2 files; Failed processing 0 files",
			"",
		].join("\r\n");
		const trusted = ["host\\operator"];
		expect(findUntrustedAclWriters(output, [dir, file], trusted)).toEqual([]);

		const writable = output.replace(
			"BUILTIN\\Users:(I)(OI)(CI)(RX)",
			"BUILTIN\\Users:(I)(OI)(CI)(M)",
		);
		expect(findUntrustedAclWriters(writable, [dir, file], trusted)).toEqual([
			"BUILTIN\\Users",
		]);
		const everyone = output.replace(
			"Everyone:(I)(DENY)(W)",
			"Everyone:(I)(WD,AD)",
		);
		expect(findUntrustedAclWriters(everyone, [dir, file], trusted)).toEqual([
			"Everyone",
		]);
	});

	it("fails closed when icacls output is incomplete or unparseable", () => {
		const dir = "C:\\srv\\app";
		const good = `${dir} NT AUTHORITY\\SYSTEM:(F)\r\n\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`;
		expect(findUntrustedAclWriters(good, [dir], [])).toEqual([]);
		const failures: string[] = [
			"",
			"garbage output",
			good.replace("Failed processing 0", "Failed processing 1"),
			`C:\\elsewhere NT AUTHORITY\\SYSTEM:(F)\r\n\r\nSuccessfully processed 1 files; Failed processing 0 files\r\n`,
		];
		for (const output of failures) {
			expect(() => findUntrustedAclWriters(output, [dir], [])).toThrow(
				LaunchError,
			);
		}
		expect(() => findUntrustedAclWriters(good, [dir, `${dir}\\x`], [])).toThrow(
			LaunchError,
		);
	});

	it("reports a fresh owner-only tree as safe and a world-writable file as unsafe on this OS", () => {
		const layout = buildLayout();
		const inspector = createNodeInstallInspector();
		expect(inspector.untrustedWritersInTree(layout.cwd)).toEqual([]);
		expect(inspector.untrustedWritersOf(layout.entrypoint)).toEqual([]);
		expect(inspector.untrustedWritersOf(layout.cwd)).toEqual([]);
		if (IS_WINDOWS) {
			execFileSync(ICACLS, [layout.nestedFile, "/grant", "*S-1-1-0:(W)"], {
				windowsHide: true,
				stdio: "ignore",
			});
		} else {
			chmodSync(layout.nestedFile, 0o666);
		}
		expect(
			inspector.untrustedWritersOf(layout.nestedFile).length,
		).toBeGreaterThan(0);
		expect(inspector.untrustedWritersInTree(layout.cwd).length).toBeGreaterThan(
			0,
		);
		expect(inspector.untrustedWritersOf(layout.entrypoint)).toEqual([]);
	});
});

/* ------------------------------------------------------------------ */
/* Executable and argv grammar                                         */
/* ------------------------------------------------------------------ */

describe("04-01 executable and argv grammar", () => {
	it("allows only the pinned node runtime", async () => {
		const layout = buildLayout();
		const names = [
			"npx",
			"npm",
			"python",
			"python3",
			"deno",
			"docker",
			"uvx",
			"sh",
			"bash",
			"cmd.exe",
			"powershell.exe",
			"node-extra",
			"nodejs",
		];
		for (const name of names) {
			const path = join(layout.runtimeDir, name);
			writeFileSync(path, `pretend ${name}\n`);
			await expectRejectedBeforeSpawn(
				layout,
				await signedFor(layout, { executableRealPath: path }),
				"EXECUTABLE_NOT_ALLOWED",
			);
		}
	});

	it("rejects Windows batch launchers rather than falling back to a shell", async () => {
		const layout = buildLayout();
		for (const name of ["node.cmd", "node.bat", "NODE.CMD", "run.bat"]) {
			const path = join(layout.runtimeDir, name);
			writeFileSync(path, "@echo off\r\n");
			await expectRejectedBeforeSpawn(
				layout,
				await signedFor(layout, { executableRealPath: path }),
				"BATCH_LAUNCH_UNSUPPORTED",
			);
		}
		const script = join(layout.cwd, "start.cmd");
		writeFileSync(script, "@echo off\r\n");
		await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, {
				entrypointRealPath: script,
				argv: [script],
			}),
			"BATCH_LAUNCH_UNSUPPORTED",
		);
	});

	it("allows only .js, .mjs and .cjs entrypoints", async () => {
		const layout = buildLayout();
		for (const name of [
			"start.py",
			"start.sh",
			"start",
			"start.ps1",
			"start.json",
		]) {
			const path = join(layout.cwd, name);
			writeFileSync(path, "content\n");
			await expectRejectedBeforeSpawn(
				layout,
				await signedFor(layout, { entrypointRealPath: path, argv: [path] }),
				"ENTRYPOINT_NOT_ALLOWED",
			);
		}
		for (const name of ["a.mjs", "b.cjs"]) {
			const path = join(layout.cwd, name);
			writeFileSync(path, "export {};\n");
			const { launches, spawner } = recorder();
			await bootstrapLaunch(
				await signedFor(layout, { entrypointRealPath: path, argv: [path] }),
				optionsFor(layout, spawner),
			);
			expect(launches).toHaveLength(1);
		}
	});

	it("rejects node eval, loader, import, inspector, package-manager and shell argv", async () => {
		const entry = "/pinned/server.js";
		const rejected: string[][] = [
			[],
			["-e", "1"],
			["--eval=1", entry],
			["--eval", "1"],
			["-pe", "1"],
			["-ep", "1"],
			["-p", "1"],
			["--print", "1"],
			["-r", "x", entry],
			["--require", "x", entry],
			["--import=x", entry],
			["--import", "x", entry],
			["--loader", "x", entry],
			["--experimental-loader=x", entry],
			["--inspect", entry],
			["--inspect-brk=0.0.0.0:9229", entry],
			["--inspect-port=1", entry],
			["--input-type=module", entry],
			["npm", "run", "start"],
			["npx", "x"],
			["yarn", "start"],
			["pnpm", "dlx", "x"],
			["-"],
			["node", "-"],
			["cmd", "/c", "dir"],
			["sh", "-c", "x"],
			["powershell", "-Command", "x"],
			["server.js"],
			[`${entry}x`],
			[entry.toUpperCase()],
			[entry, "-e", "1"],
			[entry, "-pe"],
			[entry, "-x"],
			[entry, "-"],
			[entry, "--"],
			[entry, "--eval=1"],
			[entry, "--import=x"],
			[entry, "--require", "x"],
			[entry, "--inspect"],
			[entry, "--inspect-brk"],
			[entry, "--experimental-vm-modules"],
			[entry, ""],
			[entry, "a b"],
			[entry, "a;b"],
			[entry, "$(whoami)"],
			[entry, "a\nb"],
			[entry, "x".repeat(257)],
			[entry, ...Array.from({ length: 128 }, () => "a")],
		];
		for (const argv of rejected) {
			const error = (() => {
				try {
					assertApprovedArgv(argv, entry);
				} catch (caught) {
					return caught;
				}
				return undefined;
			})();
			expect(error, JSON.stringify(argv)).toBeInstanceOf(LaunchError);
			expect(error, JSON.stringify(argv)).toMatchObject({
				code: "ARGV_NOT_ALLOWED",
			});
		}
		for (const argv of [
			[entry],
			[entry, "--stdio"],
			[entry, "--seed=42", "fixture"],
			[entry, "--data-dir=C:\\data\\x"],
		]) {
			expect(() => assertApprovedArgv(argv, entry)).not.toThrow();
		}
	});

	it("rejects a signed profile whose argv carries an eval or loader flag", async () => {
		const layout = buildLayout();
		const entry = layout.entrypoint;
		const cases: string[][] = [
			["-e", "process.exit(1)"],
			["--eval=1"],
			["-pe", "1"],
			["--import=file:///x.mjs", entry],
			["--inspect=0.0.0.0", entry],
			["npm", "start"],
			["-"],
			[entry, "--eval=1"],
		];
		for (const argv of cases) {
			await expectRejectedBeforeSpawn(
				layout,
				await signedFor(layout, { argv }),
				"ARGV_NOT_ALLOWED",
			);
		}
	});

	it("requires the exact reviewed argv when a caller requests one", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout, {
			argv: [layout.entrypoint, "--seed=42"],
		});
		const variants: string[][] = [
			[layout.entrypoint],
			[layout.entrypoint, "--seed=43"],
			[layout.entrypoint, "--seed=42", "--extra"],
			["--seed=42", layout.entrypoint],
		];
		for (const expectedArgv of variants) {
			await expectRejectedBeforeSpawn(layout, envelope, "ARGV_MISMATCH", {
				expectedArgv,
			});
		}
		const { launches, spawner } = recorder();
		await bootstrapLaunch(
			envelope,
			optionsFor(layout, spawner, {
				expectedArgv: [layout.entrypoint, "--seed=42"],
			}),
		);
		expect(launches).toHaveLength(1);
	});

	it("rejects environment names that alter code loading", async () => {
		const layout = buildLayout();
		for (const name of [
			"NODE_OPTIONS",
			"node_options",
			"NODE_PATH",
			"LD_PRELOAD",
			"LD_LIBRARY_PATH",
			"DYLD_INSERT_LIBRARIES",
			"PYTHONPATH",
			"PYTHONSTARTUP",
			"NPM_CONFIG_REGISTRY",
			"npm_config_prefix",
		]) {
			await expectRejectedBeforeSpawn(
				layout,
				await signedFor(layout, { environmentNames: ["SystemRoot", name] }),
				"ENV_NAME_NOT_ALLOWED",
			);
		}
	});
});

/* ------------------------------------------------------------------ */
/* ValidatedLaunch brand and bootstrap authority                       */
/* ------------------------------------------------------------------ */

describe("04-01 ValidatedLaunch and bootstrap", () => {
	it("issues a frozen branded value carrying the reviewed spawn contract", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout, {
			argv: [layout.entrypoint, "--stdio"],
			environmentNames: ["SystemRoot", "LANG"],
		});
		const launch = await validateLaunch(envelope, {
			trustStore: store,
			installRoot: layout.installRoot,
			inspector: createNodeInstallInspector(),
		});
		expect(launch).toBeInstanceOf(ValidatedLaunch);
		expect(isValidatedLaunch(launch)).toBe(true);
		expect(() => assertValidatedLaunch(launch)).not.toThrow();
		expect(launch.serverId).toBe("fixture-server");
		expect(launch.executable).toBe(layout.executable);
		expect(launch.argv).toEqual([layout.entrypoint, "--stdio"]);
		expect(launch.cwd).toBe(layout.cwd);
		expect(launch.environmentNames).toEqual(["SystemRoot", "LANG"]);
		expect(launch.approvedProfileSha256).toBe(
			envelope.profile.approvedProfileSha256,
		);
		expect(launch.signerKeyId).toBe(operator.keyId);
		expect(launch.shell).toBe(false);
		expect(launch.windowsHide).toBe(true);
		expect(Object.isFrozen(launch)).toBe(true);
		expect(Object.isFrozen(launch.argv)).toBe(true);
		expect(Object.isFrozen(launch.environmentNames)).toBe(true);
		expect(() => {
			(launch as unknown as { executable: string }).executable = "evil";
		}).toThrow(TypeError);
		expect(() => {
			(launch.argv as string[]).push("--eval=1");
		}).toThrow(TypeError);
		// Later edits to the caller's envelope never reach the issued value.
		envelope.profile.argv.push("--eval=1");
		expect(launch.argv).toEqual([layout.entrypoint, "--stdio"]);
	});

	it("is not constructible from parsed JSON, structural copies or the prototype", async () => {
		const layout = buildLayout();
		const launch = await validateLaunch(await signedFor(layout), {
			trustStore: store,
			installRoot: layout.installRoot,
			inspector: createNodeInstallInspector(),
		});
		const forged: unknown[] = [
			JSON.parse(JSON.stringify(launch)),
			{ ...launch },
			Object.create(ValidatedLaunch.prototype),
			Object.assign(Object.create(ValidatedLaunch.prototype), launch),
			structuredClone({ ...launch }),
			null,
			undefined,
			"launch",
		];
		for (const candidate of forged) {
			expect(isValidatedLaunch(candidate)).toBe(false);
			expect(() => assertValidatedLaunch(candidate)).toThrow(LaunchError);
		}
		expect(
			() => new (ValidatedLaunch as unknown as new () => unknown)(),
		).toThrow();
	});

	it("never accepts a cast profile, JSON text or a bare profile as authority", async () => {
		const layout = buildLayout();
		const profile = await makeProfile(layout);
		const { launches, spawner } = recorder();
		for (const input of [
			profile,
			JSON.stringify(await sign(profile)),
			{ profile, keyId: operator.keyId },
			{ profile, keyId: operator.keyId, signature: null },
		] as unknown[]) {
			const error = await errorOf(
				bootstrapLaunch(input, optionsFor(layout, spawner)),
			);
			expect(error).toBeInstanceOf(LaunchError);
			expect(error).toMatchObject({ code: "SHAPE_INVALID" });
		}
		expect(launches).toHaveLength(0);
	});

	it("does not call the spawner for any rejected input in the adversarial matrix", async () => {
		const layout = buildLayout();
		const good = await makeProfile(layout);
		const matrix: Array<[string, unknown, LaunchErrorCode]> = [
			[
				"tampered signature",
				tamper(await sign(good), (d) => {
					d.profile.serverId = "x";
				}),
				"SIGNATURE_INVALID",
			],
			[
				"eval argv",
				await signedFor(layout, { argv: ["-e", "1"] }),
				"ARGV_NOT_ALLOWED",
			],
			[
				"loader alias",
				await signedFor(layout, { argv: ["--experimental-loader=x"] }),
				"ARGV_NOT_ALLOWED",
			],
			[
				"wrong digest",
				await signedFor(layout, {
					entrypointSha256: flipHex(good.entrypointSha256),
				}),
				"ENTRYPOINT_DIGEST_MISMATCH",
			],
			[
				"outside root",
				await signedFor(layout, { cwdRealPath: layout.outsideDir }),
				"PATH_OUTSIDE_ROOT",
			],
		];
		const { launches, spawner } = recorder();
		for (const [label, input, code] of matrix) {
			const error = await errorOf(
				bootstrapLaunch(input, optionsFor(layout, spawner)),
			);
			expect(error, label).toMatchObject({ code });
		}
		expect(launches).toHaveLength(0);
	});

	it("propagates a spawner failure after validation without retrying", async () => {
		const layout = buildLayout();
		const envelope = await signedFor(layout);
		let calls = 0;
		const error = await errorOf(
			bootstrapLaunch(envelope, {
				trustStore: store,
				installRoot: layout.installRoot,
				spawner: () => {
					calls += 1;
					throw new Error("spawn refused");
				},
			}),
		);
		expect(error).toMatchObject({ message: "spawn refused" });
		expect(calls).toBe(1);
	});

	it("keeps error messages free of path and profile content", async () => {
		const layout = buildLayout();
		const secret = join(layout.cwd, "very-secret-name.js");
		writeFileSync(secret, "x\n");
		const error = await expectRejectedBeforeSpawn(
			layout,
			await signedFor(layout, {
				entrypointRealPath: secret,
				entrypointSha256: "b".repeat(64),
				argv: [secret],
			}),
			"ENTRYPOINT_DIGEST_MISMATCH",
		);
		expect(error.message).not.toContain("very-secret-name");
		expect(error.message).not.toContain(layout.base);
	});
});
