/**
 * Signed release pipeline: `npm pack`, SBOM, SHA256SUMS and an Ed25519
 * signature over a closed `ReleaseManifest`.
 *
 * Runs directly on Node with stdlib plus `json-canonicalize`; it needs no
 * compiled `dist/` for itself. Signed bytes are
 * `UTF8("AEGIS-RELEASE-v1\n") || JCS(manifest without signatureValueBase64url)`.
 * Verification takes pinned keys (`keyId -> SPKI base64url`) from the caller and
 * never trusts a key found next to the release.
 *
 * CLI:
 *   node scripts/build-release.js [build] [--root <dir>] [--out <dir>] [--key <pem file>]
 *   node scripts/build-release.js verify --dir <dir> --pubkey <spki base64url file>
 * `build` reads the PKCS#8 PEM key from AEGIS_RELEASE_SIGNING_KEY unless
 * `--key` is given, and fails closed when neither exists.
 */

import { spawnSync } from "node:child_process";
import {
	createHash,
	createPrivateKey,
	createPublicKey,
	sign,
	verify,
} from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { canonicalize } from "json-canonicalize";
import { generateSbom, serializeSbom, validateSbom } from "./generate-sbom.js";

export const RELEASE_DOMAIN = "AEGIS-RELEASE-v1\n";
export const MANIFEST_FILE = "release-manifest.json";
export const SUMS_FILE = "SHA256SUMS";
export const SBOM_FILE = "sbom.cdx.json";
export const DEFAULT_OUT_DIR = "release";

const MANIFEST_KEYS = [
	"createdAtUtc",
	"keyId",
	"sbomSha256",
	"schemaVersion",
	"signatureValueBase64url",
	"tarballSha256",
	"version",
];
const HEX64 = /^[0-9a-f]{64}$/;
const UTC_MS_ZERO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.000Z$/;
const B64URL = /^[A-Za-z0-9_-]+$/;
const SUM_LINE = /^([0-9a-f]{64}) {2}([A-Za-z0-9._@-]+)$/;
const ED25519_SIGNATURE_BYTES = 64;

function sha256Hex(bytes) {
	return createHash("sha256").update(bytes).digest("hex");
}

function isRecord(value) {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function spkiDer(privateKey) {
	return createPublicKey(privateKey).export({ type: "spki", format: "der" });
}

/** Lower-case hex SHA-256 of the Ed25519 SPKI, the key identifier. */
export function keyIdOf(privateKey) {
	return sha256Hex(spkiDer(privateKey));
}

/** Public key as unpadded base64url SPKI, the form pinned out of band. */
export function spkiBase64url(privateKey) {
	return spkiDer(privateKey).toString("base64url");
}

function signedBytes(manifestWithoutSignature) {
	return Buffer.concat([
		Buffer.from(RELEASE_DOMAIN, "utf8"),
		Buffer.from(canonicalize(manifestWithoutSignature), "utf8"),
	]);
}

function requireEd25519(privateKey) {
	if (
		privateKey?.type !== "private" ||
		privateKey.asymmetricKeyType !== "ed25519"
	) {
		throw new Error("release signing requires an Ed25519 private key");
	}
}

/**
 * Signs the manifest fields. The key id is derived from the key and is part
 * of the signed bytes.
 */
export function signReleaseManifest(unsigned, privateKey) {
	requireEd25519(privateKey);
	const body = {
		schemaVersion: unsigned.schemaVersion,
		version: unsigned.version,
		createdAtUtc: unsigned.createdAtUtc,
		tarballSha256: unsigned.tarballSha256,
		sbomSha256: unsigned.sbomSha256,
		keyId: keyIdOf(privateKey),
	};
	const signature = sign(null, signedBytes(body), privateKey);
	return { ...body, signatureValueBase64url: signature.toString("base64url") };
}

function shapeProblem(manifest) {
	if (!isRecord(manifest)) return "manifest is not an object";
	const keys = Object.keys(manifest).sort();
	if (
		keys.length !== MANIFEST_KEYS.length ||
		keys.some((k, i) => k !== MANIFEST_KEYS[i])
	) {
		return "manifest keys are not exactly the closed set";
	}
	if (manifest.schemaVersion !== 1) return "schemaVersion must be 1";
	if (typeof manifest.version !== "string" || manifest.version.length === 0) {
		return "version must be a non-empty string";
	}
	if (
		typeof manifest.createdAtUtc !== "string" ||
		!UTC_MS_ZERO.test(manifest.createdAtUtc) ||
		Number.isNaN(Date.parse(manifest.createdAtUtc))
	) {
		return "createdAtUtc must be an ISO UTC time with .000Z";
	}
	for (const field of ["tarballSha256", "sbomSha256", "keyId"]) {
		if (typeof manifest[field] !== "string" || !HEX64.test(manifest[field])) {
			return `${field} must be 64 lower-case hex characters`;
		}
	}
	const signature = manifest.signatureValueBase64url;
	if (typeof signature !== "string" || !B64URL.test(signature)) {
		return "signatureValueBase64url must be unpadded base64url";
	}
	const raw = Buffer.from(signature, "base64url");
	if (
		raw.length !== ED25519_SIGNATURE_BYTES ||
		raw.toString("base64url") !== signature
	) {
		return "signatureValueBase64url is not a canonical Ed25519 signature";
	}
	return null;
}

/**
 * Verifies the closed manifest shape, the pin for its key id and the Ed25519
 * signature. Never throws for hostile input.
 *
 * @returns {{ ok: boolean, reason: string }}
 */
export function verifyReleaseManifest(manifest, trustedKeys) {
	const problem = shapeProblem(manifest);
	if (problem !== null)
		return { ok: false, reason: `manifest rejected: ${problem}` };
	const pinned = isRecord(trustedKeys)
		? trustedKeys[manifest.keyId]
		: undefined;
	if (typeof pinned !== "string") {
		return { ok: false, reason: "manifest key is not pinned by the verifier" };
	}
	let publicKey;
	try {
		const der = Buffer.from(pinned, "base64url");
		if (sha256Hex(der) !== manifest.keyId) {
			return {
				ok: false,
				reason: "pinned key does not match the manifest keyId",
			};
		}
		publicKey = createPublicKey({ key: der, format: "der", type: "spki" });
	} catch (error) {
		return {
			ok: false,
			reason: `pinned key is unusable: ${error.code ?? error.message}`,
		};
	}
	if (publicKey.asymmetricKeyType !== "ed25519") {
		return { ok: false, reason: "pinned key is not Ed25519" };
	}
	const { signatureValueBase64url, ...body } = manifest;
	const valid = verify(
		null,
		signedBytes(body),
		publicKey,
		Buffer.from(signatureValueBase64url, "base64url"),
	);
	return valid
		? { ok: true, reason: "manifest signature valid" }
		: { ok: false, reason: "release manifest signature is invalid" };
}

function parseSums(text) {
	const sums = new Map();
	for (const line of text.split("\n")) {
		if (line.length === 0) continue;
		const match = SUM_LINE.exec(line);
		if (match === null || sums.has(match[2])) {
			throw new Error(`malformed or duplicate SHA256SUMS line: ${line}`);
		}
		sums.set(match[2], match[1]);
	}
	return sums;
}

/**
 * Verifies a release directory: signature first, then the tarball and SBOM
 * against the signed hashes, then the SHA256SUMS file against both.
 *
 * @returns {{ ok: boolean, reason: string }}
 */
export function verifyRelease(options) {
	try {
		const manifest = JSON.parse(
			readFileSync(join(options.dir, MANIFEST_FILE), "utf8"),
		);
		const signed = verifyReleaseManifest(manifest, options.trustedKeys);
		if (!signed.ok) return signed;
		const sums = parseSums(readFileSync(join(options.dir, SUMS_FILE), "utf8"));
		const tarballs = [...sums.keys()].filter((name) => name.endsWith(".tgz"));
		if (tarballs.length !== 1 || !sums.has(SBOM_FILE) || sums.size !== 2) {
			return {
				ok: false,
				reason: "SHA256SUMS must list exactly one tarball and the sbom",
			};
		}
		const tarball = tarballs[0];
		const checks = [
			[tarball, manifest.tarballSha256],
			[SBOM_FILE, manifest.sbomSha256],
		];
		for (const [name, signedHash] of checks) {
			const actual = sha256Hex(readFileSync(join(options.dir, name)));
			if (actual !== signedHash) {
				return { ok: false, reason: `${name} does not match the signed hash` };
			}
			if (sums.get(name) !== actual) {
				return { ok: false, reason: `${name} does not match SHA256SUMS` };
			}
		}
		return { ok: true, reason: "release verified" };
	} catch (error) {
		return {
			ok: false,
			reason: `release could not be verified: ${error.message}`,
		};
	}
}

function quoteForShell(value) {
	return process.platform === "win32"
		? `"${value.replaceAll('"', '\\"')}"`
		: value;
}

function npmPack(root, outDir) {
	const args = [
		"pack",
		"--ignore-scripts",
		"--json",
		"--pack-destination",
		quoteForShell(outDir),
	];
	const result = spawnSync(
		process.platform === "win32" ? "npm.cmd" : "npm",
		args,
		{
			cwd: root,
			encoding: "utf8",
			shell: process.platform === "win32",
			maxBuffer: 64 * 1024 * 1024,
		},
	);
	if (result.status !== 0) {
		throw new Error(
			`npm pack failed (exit ${result.status}): ${result.stderr}`,
		);
	}
	const parsed = JSON.parse(result.stdout);
	const filename = Array.isArray(parsed) ? parsed[0]?.filename : undefined;
	if (
		typeof filename !== "string" ||
		!/^[A-Za-z0-9._@-]+\.tgz$/.test(filename)
	) {
		throw new Error("npm pack did not report a tarball filename");
	}
	return filename;
}

function normalizeNow(now) {
	const epoch = process.env.SOURCE_DATE_EPOCH;
	const base =
		now !== undefined
			? Date.parse(now)
			: epoch !== undefined && /^\d+$/.test(epoch)
				? Number(epoch) * 1000
				: Date.now();
	if (Number.isNaN(base)) throw new Error("now is not a valid time");
	return new Date(Math.floor(base / 1000) * 1000).toISOString();
}

/**
 * Packs the project, writes the SBOM, SHA256SUMS and signed manifest, then
 * verifies the result with the key it just used.
 */
export function buildRelease(options) {
	requireEd25519(options.privateKey);
	const root = resolve(options.root ?? process.cwd());
	const outDir = resolve(root, options.outDir ?? DEFAULT_OUT_DIR);
	mkdirSync(outDir, { recursive: true });
	const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
	const lock = JSON.parse(
		readFileSync(join(root, "package-lock.json"), "utf8"),
	);

	const tarballName = npmPack(root, outDir);
	const sbom = generateSbom({ root });
	const verdict = validateSbom(sbom, { lock });
	if (!verdict.ok)
		throw new Error(`sbom invalid: ${verdict.errors.join("; ")}`);
	const sbomPath = join(outDir, SBOM_FILE);
	writeFileSync(sbomPath, serializeSbom(sbom));

	const tarballPath = join(outDir, tarballName);
	const tarballSha256 = sha256Hex(readFileSync(tarballPath));
	const sbomSha256 = sha256Hex(readFileSync(sbomPath));
	const manifest = signReleaseManifest(
		{
			schemaVersion: 1,
			version: pkg.version,
			createdAtUtc: normalizeNow(options.now),
			tarballSha256,
			sbomSha256,
		},
		options.privateKey,
	);
	const sumsPath = join(outDir, SUMS_FILE);
	const lines = [
		[SBOM_FILE, sbomSha256],
		[tarballName, tarballSha256],
	]
		.sort((a, b) => (a[0] < b[0] ? -1 : 1))
		.map(([name, hash]) => `${hash}  ${name}`);
	writeFileSync(sumsPath, `${lines.join("\n")}\n`);
	const manifestPath = join(outDir, MANIFEST_FILE);
	writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`);

	const trustedKeys = { [manifest.keyId]: spkiBase64url(options.privateKey) };
	const check = verifyRelease({ dir: outDir, trustedKeys });
	if (!check.ok)
		throw new Error(`built release failed verification: ${check.reason}`);
	return { tarballPath, sbomPath, sumsPath, manifestPath, manifest };
}

function parseFlags(argv, allowed) {
	const flags = {};
	for (let i = 0; i < argv.length; i += 2) {
		const flag = argv[i];
		const value = argv[i + 1];
		if (!allowed.includes(flag) || value === undefined) {
			throw new Error(`unknown or incomplete option: ${flag}`);
		}
		flags[flag.slice(2)] = value;
	}
	return flags;
}

function loadSigningKey(keyFile) {
	const pem =
		keyFile !== undefined
			? readFileSync(keyFile, "utf8")
			: process.env.AEGIS_RELEASE_SIGNING_KEY;
	if (typeof pem !== "string" || pem.trim().length === 0) {
		throw new Error(
			"no signing key: set AEGIS_RELEASE_SIGNING_KEY or pass --key <pem file>",
		);
	}
	return createPrivateKey(pem);
}

function runCli(argv) {
	const command =
		argv[0] === "verify" || argv[0] === "build" ? argv[0] : "build";
	const rest = argv[0] === command ? argv.slice(1) : argv;
	if (command === "verify") {
		const flags = parseFlags(rest, ["--dir", "--pubkey"]);
		if (flags.dir === undefined || flags.pubkey === undefined) {
			throw new Error("usage: verify --dir <dir> --pubkey <file>");
		}
		const spki = readFileSync(flags.pubkey, "utf8").trim();
		const trustedKeys = { [sha256Hex(Buffer.from(spki, "base64url"))]: spki };
		const verdict = verifyRelease({ dir: resolve(flags.dir), trustedKeys });
		if (!verdict.ok) throw new Error(verdict.reason);
		process.stdout.write(`${verdict.reason}\n`);
		return;
	}
	const flags = parseFlags(rest, ["--root", "--out", "--key"]);
	const privateKey = loadSigningKey(flags.key);
	const built = buildRelease({
		root: flags.root,
		outDir: flags.out,
		privateKey,
	});
	process.stdout.write(
		`release built: ${built.tarballPath}\nkeyId: ${built.manifest.keyId}\nmanifest: ${built.manifestPath}\nfiles: ${readdirSync(resolve(built.manifestPath, "..")).join(", ")}\n`,
	);
}

if (
	process.argv[1] !== undefined &&
	import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
	try {
		runCli(process.argv.slice(2));
	} catch (error) {
		process.stderr.write(`build-release failed: ${error.message}\n`);
		process.exitCode = 1;
	}
}
