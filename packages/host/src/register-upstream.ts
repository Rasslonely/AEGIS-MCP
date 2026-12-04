#!/usr/bin/env node
/**
 * Signed STDIO upstream registration CLI & API (`AEGIS_HOME/upstreams/<serverId>.launch.json`).
 *
 * Computes SHA-256 digests of the pinned Node runtime, server entrypoint script,
 * and `package-lock.json`, signs the canonical `LaunchProfile` under `DOMAINS.LAUNCH`
 * with the pinned `operator` Ed25519 key, verifies the full envelope with
 * `validateLaunch` (including symlink and OS ACL checks), and writes the signed
 * launch envelope owner-only inside `AEGIS_HOME/upstreams`.
 */

import {
	existsSync,
	mkdirSync,
	readFileSync,
	realpathSync,
	renameSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { sha256 } from "../../core/src/canonical.js";
import { DOMAINS, signDomainPayload } from "../../core/src/crypto.js";
import { createNodeInstallInspector } from "./bootstrap.js";
import { EXIT, resolveAegisHome } from "./cli.js";
import { createOsPermissionProvider, KeyTrustStore } from "./keys.js";
import {
	computeApprovedProfileSha256,
	LaunchError,
	type LaunchProfile,
	type SignedLaunchEnvelope,
	type UnsignedLaunchProfile,
	validateLaunch,
} from "./launch-profile.js";
import { loadRolePrivateKey } from "./sealed-keys.js";

const LOCK_FILE_NAME = "package-lock.json";
const SERVER_ID_PATTERN = /^[a-z0-9][a-z0-9._-]{0,63}$/u;

export interface RegisterUpstreamOptions {
	readonly aegisHome: string;
	readonly serverId: string;
	readonly entrypoint: string;
	readonly cwd: string;
	readonly executable?: string;
	readonly lockfile?: string;
	readonly args?: readonly string[];
	readonly environmentNames?: readonly string[];
	readonly force?: boolean;
	readonly env?: Readonly<Record<string, string | undefined>>;
}

export interface RegisteredUpstream {
	readonly launchFilePath: string;
	readonly keyId: string;
	readonly approvedProfileSha256: string;
	readonly envelope: SignedLaunchEnvelope;
}

/**
 * Signs and validates a pinned STDIO upstream server launch envelope, writing it
 * atomically to `AEGIS_HOME/upstreams/<serverId>.launch.json`.
 */
export async function registerUpstream(
	options: RegisterUpstreamOptions,
): Promise<RegisteredUpstream> {
	if (!SERVER_ID_PATTERN.test(options.serverId)) {
		throw new Error(
			"INVALID_SERVER_ID: serverId must match /^[a-z0-9][a-z0-9._-]{0,63}$/",
		);
	}
	const permissions = createOsPermissionProvider();
	const trustStore = KeyTrustStore.open({
		aegisHome: options.aegisHome,
		permissions,
	});
	const executableRealPath = realpathSync.native(
		resolve(options.executable ?? process.execPath),
	);
	const cwdRealPath = realpathSync.native(resolve(options.cwd));
	const entrypointRealPath = realpathSync.native(resolve(options.entrypoint));
	const lockfilePath = realpathSync.native(
		resolve(options.lockfile ?? join(cwdRealPath, LOCK_FILE_NAME)),
	);

	const [executableSha256, entrypointSha256, dependencyLockSha256] =
		await Promise.all([
			sha256(readFileSync(executableRealPath)),
			sha256(readFileSync(entrypointRealPath)),
			sha256(readFileSync(lockfilePath)),
		]);

	const unsigned: UnsignedLaunchProfile = {
		serverId: options.serverId,
		executableRealPath,
		executableSha256,
		entrypointRealPath,
		entrypointSha256,
		argv: [entrypointRealPath, ...(options.args ?? [])],
		cwdRealPath,
		dependencyLockSha256,
		environmentNames: [...(options.environmentNames ?? [])],
	};
	const approvedProfileSha256 = await computeApprovedProfileSha256(unsigned);
	const profile: LaunchProfile = {
		...unsigned,
		approvedProfileSha256,
	};

	const operatorKey = await loadRolePrivateKey(
		storeHome(trustStore),
		"operator",
		{
			...(options.env === undefined ? {} : { env: options.env }),
			permissions,
		},
	);
	const signature = await signDomainPayload(
		DOMAINS.LAUNCH,
		{ profile, keyId: operatorKey.keyId },
		operatorKey.privateKey,
		operatorKey.keyId,
	);
	const envelope: SignedLaunchEnvelope = {
		profile,
		keyId: operatorKey.keyId,
		signature,
	};

	await validateLaunch(envelope, {
		trustStore,
		installRoot: cwdRealPath,
		inspector: createNodeInstallInspector(),
	});

	const upstreamsDir = join(trustStore.home, "upstreams");
	mkdirSync(upstreamsDir, { recursive: true, mode: 0o700 });
	permissions.enforceOwnerOnly(upstreamsDir, "directory");
	const launchFilePath = join(upstreamsDir, `${options.serverId}.launch.json`);
	if (!options.force && existsSync(launchFilePath)) {
		throw new Error(
			`ALREADY_EXISTS: ${launchFilePath} already exists (pass --force to replace)`,
		);
	}
	const tempPath = `${launchFilePath}.tmp.${process.pid}`;
	try {
		writeFileSync(tempPath, `${JSON.stringify(envelope, null, 2)}\n`, {
			mode: 0o600,
		});
		permissions.enforceOwnerOnly(tempPath, "file");
		renameSync(tempPath, launchFilePath);
	} catch (error) {
		rmSync(tempPath, { force: true });
		throw error;
	}

	return {
		launchFilePath,
		keyId: operatorKey.keyId,
		approvedProfileSha256,
		envelope,
	};
}

function storeHome(store: KeyTrustStore): string {
	return store.home;
}

function parseCliArgs(argv: readonly string[]): RegisterUpstreamOptions | null {
	let serverId: string | undefined;
	let entrypoint: string | undefined;
	let cwd: string | undefined;
	let executable: string | undefined;
	let lockfile: string | undefined;
	const args: string[] = [];
	const environmentNames: string[] = [];
	let force = false;

	for (let i = 0; i < argv.length; i += 1) {
		const flag = argv[i];
		if (flag === "--force") {
			force = true;
			continue;
		}
		const next = argv[i + 1];
		if (next === undefined || next.startsWith("--")) {
			return null;
		}
		i += 1;
		switch (flag) {
			case "--server-id":
				serverId = next;
				break;
			case "--entrypoint":
				entrypoint = next;
				break;
			case "--cwd":
				cwd = next;
				break;
			case "--executable":
				executable = next;
				break;
			case "--lockfile":
				lockfile = next;
				break;
			case "--arg":
				args.push(next);
				break;
			case "--env":
				environmentNames.push(next);
				break;
			default:
				return null;
		}
	}
	if (serverId === undefined || entrypoint === undefined || cwd === undefined) {
		return null;
	}
	const aegisHome = resolveAegisHome(process.env, homedir());
	return {
		aegisHome,
		serverId,
		entrypoint,
		cwd,
		...(executable === undefined ? {} : { executable }),
		...(lockfile === undefined ? {} : { lockfile }),
		args,
		environmentNames,
		force,
		env: process.env,
	};
}

if (
	process.argv[1] !== undefined &&
	import.meta.url === pathToFileURL(process.argv[1]).href
) {
	const parsed = parseCliArgs(process.argv.slice(2));
	if (parsed === null) {
		process.stderr.write(
			"usage: node register-upstream.js --server-id <id> --entrypoint <script.js> --cwd <owner-only-dir> [--executable <node>] [--lockfile <package-lock.json>] [--arg <val>]... [--env <NAME>]... [--force]\n",
		);
		process.exitCode = EXIT.USAGE;
	} else {
		registerUpstream(parsed)
			.then((res) => {
				process.stdout.write(
					`registered upstream ${res.envelope.profile.serverId}\nlaunch file: ${res.launchFilePath}\noperator keyId: ${res.keyId}\nprofile sha256: ${res.approvedProfileSha256}\n`,
				);
				process.exitCode = EXIT.OK;
			})
			.catch((error: unknown) => {
				if (
					error instanceof LaunchError &&
					error.code === "UNTRUSTED_WRITABLE"
				) {
					process.stderr.write(
						"error: UNTRUSTED_WRITABLE — upstream cwd and Node runtime must NOT be writable by BUILTIN\\Users or other untrusted principals.\n",
					);
					if (process.platform === "win32") {
						process.stderr.write(
							'Windows hint: place upstream scripts in an owner-only folder via: icacls "<dir>" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"\n',
						);
					}
				} else {
					process.stderr.write(
						`error: ${error instanceof Error ? error.message : String(error)}\n`,
					);
				}
				process.exitCode = EXIT.DENIED;
			});
	}
}
