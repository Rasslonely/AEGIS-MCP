/**
 * Secure process bootstrap (SYSTEM_ARCHITECTURE §3.2, §3.4).
 *
 * `bootstrapLaunch` is the only path from a signed launch envelope to a
 * spawn. It validates first (`validateLaunch`), receives a branded
 * `ValidatedLaunch`, and only then hands that value to the injected
 * `spawner`. The spawner never sees parsed JSON or a cast object, and it is
 * not called at all when validation fails. A spawner failure is reported as
 * is and is never retried.
 *
 * The process layer that implements `LaunchSpawner` later must call
 * `spawn(launch.executable, launch.argv, { shell: false, cwd: launch.cwd, env,
 * windowsHide: true })`, with `env` built only from `launch.environmentNames`.
 * Nothing here joins argv into a command line or involves a shell.
 *
 * This module also holds the real-disk `InstallInspector`:
 * - POSIX: write access is untrusted when group or other can write, or when
 *   the owner is neither the current user nor root. Extended ACLs on
 *   platforms that have them are not read [not verified here].
 * - Windows: `icacls` output is parsed, and a principal other than SYSTEM,
 *   Administrators, TrustedInstaller or the current user that holds a write
 *   or delete right is untrusted. Output that is incomplete, unparseable or
 *   that does not cover every inspected path is refused. icacls output is
 *   decoded as latin1, so paths with non-ASCII characters cannot be matched
 *   and are refused rather than guessed. File ownership is not read on
 *   Windows; WRITE_OWNER and WRITE_DAC rights are treated as write access.
 * - Other platforms refuse (`PERMISSION_UNVERIFIED`).
 *
 * Residual risk: see `HASH_TO_EXEC_NOTICE`. Hashes are checked before spawn
 * and re-checked once, which narrows but does not close the race. The install
 * is assumed immutable and writable only by trusted principals.
 */
import { execFileSync } from "node:child_process";
import {
	closeSync,
	constants,
	fstatSync,
	lstatSync,
	openSync,
	readdirSync,
	readSync,
	realpathSync,
} from "node:fs";
import { join } from "node:path";
import {
	assertValidatedLaunch,
	type EntryKind,
	type InstallInspector,
	LaunchError,
	type ValidatedLaunch,
	type ValidateLaunchOptions,
	validateLaunch,
} from "./launch-profile.js";

/* ------------------------------------------------------------------ */
/* Bootstrap                                                           */
/* ------------------------------------------------------------------ */

/** Starts a process from a validated launch. Called at most once per bootstrap. */
export type LaunchSpawner<P> = (launch: ValidatedLaunch) => P;

export interface BootstrapOptions<P>
	extends Omit<ValidateLaunchOptions, "inspector"> {
	spawner: LaunchSpawner<P>;
	/** Defaults to the real-disk inspector. */
	inspector?: InstallInspector;
}

export interface BootstrapResult<P> {
	readonly launch: ValidatedLaunch;
	readonly process: P;
}

/**
 * Validates `input` as a signed launch envelope and, only on success, calls
 * the spawner with the validated launch. Rejects with `LaunchError` before
 * any spawn for every invalid input, including bare profiles and JSON text.
 */
export async function bootstrapLaunch<P>(
	input: unknown,
	options: BootstrapOptions<P>,
): Promise<BootstrapResult<P>> {
	const validation: ValidateLaunchOptions = {
		trustStore: options.trustStore,
		installRoot: options.installRoot,
		inspector: options.inspector ?? createNodeInstallInspector(),
		...(options.expectedArgv === undefined
			? {}
			: { expectedArgv: options.expectedArgv }),
	};
	const launch = await validateLaunch(input, validation);
	assertValidatedLaunch(launch);
	const child = options.spawner(launch);
	return Object.freeze({ launch, process: child });
}

/* ------------------------------------------------------------------ */
/* POSIX write policy                                                  */
/* ------------------------------------------------------------------ */

/**
 * True when the entry can be changed by someone outside `trustedUids`: group
 * or other write permission, or an owner that is not trusted.
 */
export function isPosixWriteUntrusted(
	stat: { mode: number; uid: number },
	trustedUids: readonly number[],
): boolean {
	return (stat.mode & 0o022) !== 0 || !trustedUids.includes(stat.uid);
}

/* ------------------------------------------------------------------ */
/* Windows ACL policy                                                  */
/* ------------------------------------------------------------------ */

const BUILTIN_TRUSTED_PRINCIPALS: readonly string[] = [
	"nt authority\\system",
	"builtin\\administrators",
	"nt service\\trustedinstaller",
	"s-1-5-18",
	"s-1-5-32-544",
	"s-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
];
const ACL_FLAG_TOKENS: ReadonlySet<string> = new Set([
	"I",
	"OI",
	"CI",
	"IO",
	"NP",
	"DENY",
]);
const ACL_WRITE_TOKENS: ReadonlySet<string> = new Set([
	"F",
	"M",
	"W",
	"D",
	"DE",
	"DC",
	"WD",
	"AD",
	"WDAC",
	"WO",
	"GA",
	"GW",
	"MA",
]);
const ACL_READ_TOKENS: ReadonlySet<string> = new Set([
	"R",
	"RX",
	"RC",
	"RD",
	"REA",
	"RA",
	"WA",
	"WEA",
	"X",
	"S",
	"AS",
	"GR",
	"GE",
]);
const ACE_PATTERN = /^(.+?):((?:\([^()]*\))+)$/;

function aclUnverified(): LaunchError {
	return new LaunchError("PERMISSION_UNVERIFIED");
}

/**
 * Reads one ACE (`Principal:(flags)(rights)`) and reports the principal when
 * it holds a write-class right that applies to the object itself. Deny
 * entries and inherit-only entries are skipped. Unknown tokens refuse.
 */
function writerOfAce(ace: string): string | undefined {
	const match = ACE_PATTERN.exec(ace.trim());
	const principal = match?.[1]?.trim();
	const groups = match?.[2];
	if (
		principal === undefined ||
		principal.length === 0 ||
		groups === undefined
	) {
		throw aclUnverified();
	}
	const tokens: string[] = [];
	for (const group of groups.matchAll(/\(([^()]*)\)/g)) {
		for (const token of (group[1] ?? "").split(",")) {
			tokens.push(token.trim().toUpperCase());
		}
	}
	const rights = tokens.filter((token) => !ACL_FLAG_TOKENS.has(token));
	if (rights.length === 0) {
		throw aclUnverified();
	}
	let writes = false;
	for (const right of rights) {
		if (ACL_WRITE_TOKENS.has(right)) {
			writes = true;
		} else if (!ACL_READ_TOKENS.has(right)) {
			throw aclUnverified();
		}
	}
	if (tokens.includes("DENY") || tokens.includes("IO") || !writes) {
		return undefined;
	}
	return principal;
}

/**
 * Parses `icacls <path...>` output and returns the principals that are not
 * trusted yet hold write-class rights on any listed target, in order of first
 * appearance. Throws `PERMISSION_UNVERIFIED` unless every target has a block,
 * every line is understood, there is no unexpected path, and the closing
 * summary reports zero failures. `trustedPrincipals` is added to the built-in
 * SYSTEM, Administrators and TrustedInstaller set (case-insensitive).
 */
export function findUntrustedAclWriters(
	output: string,
	targets: readonly string[],
	trustedPrincipals: readonly string[],
): string[] {
	if (targets.length === 0) {
		throw aclUnverified();
	}
	const trusted = new Set(
		[...BUILTIN_TRUSTED_PRINCIPALS, ...trustedPrincipals].map((name) =>
			name.toLowerCase(),
		),
	);
	const headers = targets
		.map((target) => ({ target, prefix: `${target.toLowerCase()} ` }))
		.sort((a, b) => b.prefix.length - a.prefix.length);
	const seen = new Set<string>();
	const writers: string[] = [];
	const unmatched: string[] = [];
	let inBlock = false;
	const record = (ace: string): void => {
		const writer = writerOfAce(ace);
		if (
			writer !== undefined &&
			!trusted.has(writer.toLowerCase()) &&
			!writers.includes(writer)
		) {
			writers.push(writer);
		}
	};
	for (const line of output.split(/\r?\n/)) {
		if (line.trim().length === 0) {
			inBlock = false;
			continue;
		}
		if (/^\s/.test(line)) {
			if (!inBlock) {
				throw aclUnverified();
			}
			record(line);
			continue;
		}
		const lower = line.toLowerCase();
		const header = headers.find((entry) => lower.startsWith(entry.prefix));
		if (header === undefined) {
			inBlock = false;
			unmatched.push(line);
			continue;
		}
		seen.add(header.target);
		inBlock = true;
		record(line.slice(header.prefix.length));
	}
	if (targets.some((target) => !seen.has(target)) || unmatched.length !== 1) {
		throw aclUnverified();
	}
	const counts = (unmatched[0] ?? "").match(/\d+/g);
	if (counts === null || counts.length !== 2 || counts[1] !== "0") {
		throw aclUnverified();
	}
	if (
		output
			.split(/\r?\n/)
			.filter((line) => line.trim().length > 0)
			.at(-1) !== unmatched[0]
	) {
		throw aclUnverified();
	}
	return writers;
}

const WINDOWS_SYSTEM32 = "C:\\Windows\\System32";
const ICACLS = `${WINDOWS_SYSTEM32}\\icacls.exe`;
const WHOAMI = `${WINDOWS_SYSTEM32}\\whoami.exe`;

function runWindowsTool(executable: string, args: readonly string[]): string {
	try {
		return execFileSync(executable, [...args], {
			encoding: "latin1",
			windowsHide: true,
			timeout: 300_000,
			maxBuffer: 256 * 1024 * 1024,
			stdio: ["ignore", "pipe", "pipe"],
		});
	} catch (cause) {
		throw new LaunchError("PERMISSION_UNVERIFIED", { cause });
	}
}

let cachedIdentity: readonly string[] | undefined;

/** Name and SID of the current Windows user, both treated as trusted. */
function currentWindowsPrincipals(): readonly string[] {
	if (cachedIdentity === undefined) {
		const output = runWindowsTool(WHOAMI, ["/user", "/fo", "csv", "/nh"]);
		const match = /^"([^"]+)","(S-1-[0-9-]+)"\s*$/.exec(output.trim());
		if (match?.[1] === undefined || match[2] === undefined) {
			throw aclUnverified();
		}
		cachedIdentity = [match[1], match[2]];
	}
	return cachedIdentity;
}

/* ------------------------------------------------------------------ */
/* Real-disk inspector                                                 */
/* ------------------------------------------------------------------ */

const MAX_TREE_ENTRIES = 100_000;
const NO_FOLLOW = constants.O_NOFOLLOW ?? 0;
const POSIX_PLATFORMS: readonly NodeJS.Platform[] = [
	"linux",
	"darwin",
	"freebsd",
	"openbsd",
];

function errorCode(error: unknown): string | undefined {
	if (typeof error === "object" && error !== null && "code" in error) {
		const code = (error as { code: unknown }).code;
		return typeof code === "string" ? code : undefined;
	}
	return undefined;
}

function entryKind(path: string): EntryKind {
	try {
		const stat = lstatSync(path);
		if (stat.isSymbolicLink()) {
			return "link";
		}
		if (stat.isFile()) {
			return "file";
		}
		return stat.isDirectory() ? "directory" : "other";
	} catch (error) {
		const code = errorCode(error);
		if (code === "ENOENT" || code === "ENOTDIR") {
			return "missing";
		}
		throw error;
	}
}

function readFileBounded(path: string, maxBytes: number): Uint8Array {
	const fd = openSync(path, constants.O_RDONLY | NO_FOLLOW);
	try {
		const stat = fstatSync(fd);
		if (!stat.isFile()) {
			throw new LaunchError("PATH_KIND_INVALID");
		}
		const capacity = Math.min(stat.size, maxBytes) + 1;
		const buffer = new Uint8Array(capacity);
		let total = 0;
		while (total < capacity) {
			const read = readSync(fd, buffer, total, capacity - total, null);
			if (read === 0) {
				break;
			}
			total += read;
		}
		return buffer.subarray(0, total);
	} finally {
		closeSync(fd);
	}
}

/** Every entry under `root` including `root`. Links are listed, never followed. */
function walkTree(root: string): { entries: string[]; links: string[] } {
	const entries: string[] = [];
	const links: string[] = [];
	const pending: string[] = [root];
	for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
		entries.push(next);
		if (entries.length > MAX_TREE_ENTRIES) {
			throw new LaunchError("TREE_TOO_LARGE");
		}
		const stat = lstatSync(next);
		if (stat.isSymbolicLink()) {
			links.push(next);
		} else if (stat.isDirectory()) {
			for (const name of readdirSync(next)) {
				pending.push(join(next, name));
			}
		}
	}
	return { entries, links };
}

function trustedUids(): number[] {
	const uid =
		typeof process.getuid === "function" ? process.getuid() : undefined;
	if (uid === undefined) {
		throw aclUnverified();
	}
	return [uid, 0];
}

function posixDescriptor(stat: { mode: number; uid: number }): string {
	return `posix:uid=${stat.uid},mode=${(stat.mode & 0o777).toString(8)}`;
}

function posixWritersOf(path: string): string[] {
	const stat = lstatSync(path);
	return isPosixWriteUntrusted(stat, trustedUids())
		? [posixDescriptor(stat)]
		: [];
}

function posixWritersInTree(root: string): string[] {
	const { entries, links } = walkTree(root);
	if (links.length > 0) {
		throw new LaunchError("SYMLINK_IN_TREE");
	}
	const uids = trustedUids();
	const found = new Set<string>();
	for (const entry of entries) {
		const stat = lstatSync(entry);
		if (isPosixWriteUntrusted(stat, uids)) {
			found.add(posixDescriptor(stat));
		}
	}
	return [...found];
}

function windowsWritersOf(path: string): string[] {
	return findUntrustedAclWriters(
		runWindowsTool(ICACLS, [path]),
		[path],
		currentWindowsPrincipals(),
	);
}

function windowsWritersInTree(root: string): string[] {
	const { entries, links } = walkTree(root);
	if (links.length > 0) {
		throw new LaunchError("SYMLINK_IN_TREE");
	}
	return findUntrustedAclWriters(
		runWindowsTool(ICACLS, [root, "/T"]),
		entries,
		currentWindowsPrincipals(),
	);
}

/** Inspector backed by the real file system and the platform's access control. */
export function createNodeInstallInspector(): InstallInspector {
	const platform = process.platform;
	const windows = platform === "win32";
	const posix = POSIX_PLATFORMS.includes(platform);
	const refuse = (): never => {
		throw aclUnverified();
	};
	return {
		realpath: (path) => realpathSync.native(path),
		kind: entryKind,
		readFile: readFileBounded,
		linksInTree: (root) => walkTree(root).links,
		untrustedWritersOf: windows
			? windowsWritersOf
			: posix
				? posixWritersOf
				: refuse,
		untrustedWritersInTree: windows
			? windowsWritersInTree
			: posix
				? posixWritersInTree
				: refuse,
	};
}
