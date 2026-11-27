/**
 * Deterministic CycloneDX 1.5 SBOM from package.json and package-lock.json.
 *
 * Offline by construction: it reads two local files and imports only Node
 * stdlib modules. The same inputs always give byte-identical output. There is
 * no timestamp, and the serial number is derived from the input bytes.
 *
 * CLI: node scripts/generate-sbom.js [--root <dir>] [--out <file>]
 */

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";

export const SBOM_SPEC_VERSION = "1.5";
export const SBOM_DEFAULT_OUT = "release/sbom.cdx.json";

const NODE_MODULES = "node_modules/";
const INTEGRITY_ALGORITHMS = Object.freeze({
	sha1: { alg: "SHA-1", bytes: 20 },
	sha256: { alg: "SHA-256", bytes: 32 },
	sha384: { alg: "SHA-384", bytes: 48 },
	sha512: { alg: "SHA-512", bytes: 64 },
});

function isRecord(value) {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function readJson(path) {
	return JSON.parse(readFileSync(path, "utf8"));
}

function purlFor(name, version) {
	const encoded = name.startsWith("@") ? `%40${name.slice(1)}` : name;
	return `pkg:npm/${encoded}@${version}`;
}

function nameFromKey(key) {
	return key.slice(key.lastIndexOf(NODE_MODULES) + NODE_MODULES.length);
}

/** Converts an npm SRI string (`sha512-<base64>`) to `{ alg, content }` hex. */
function hashFromIntegrity(integrity) {
	if (typeof integrity !== "string") {
		throw new Error("lock entry has no integrity string");
	}
	const dash = integrity.indexOf("-");
	const algorithm = INTEGRITY_ALGORITHMS[integrity.slice(0, dash)];
	if (dash < 1 || algorithm === undefined) {
		throw new Error(`unsupported integrity algorithm in ${integrity}`);
	}
	const bytes = Buffer.from(integrity.slice(dash + 1), "base64");
	if (bytes.length !== algorithm.bytes) {
		throw new Error(`integrity digest has the wrong length: ${integrity}`);
	}
	return { alg: algorithm.alg, content: bytes.toString("hex") };
}

function requireLock(lock) {
	if (
		!isRecord(lock) ||
		lock.lockfileVersion !== 3 ||
		!isRecord(lock.packages)
	) {
		throw new Error(
			"package-lock.json must be lockfileVersion 3 with packages",
		);
	}
	return lock.packages;
}

/** Locked packages (the root entry excluded) in lock-file key order. */
function lockedEntries(lock) {
	const packages = requireLock(lock);
	const entries = [];
	for (const [key, entry] of Object.entries(packages)) {
		if (key === "") continue;
		if (!key.includes(NODE_MODULES) || !isRecord(entry)) {
			throw new Error(`unexpected lock key: ${key}`);
		}
		if (typeof entry.version !== "string" || entry.version.length === 0) {
			throw new Error(`lock entry ${key} has no exact version`);
		}
		entries.push({
			key,
			name: nameFromKey(key),
			version: entry.version,
			hash: hashFromIntegrity(entry.integrity),
			resolved: typeof entry.resolved === "string" ? entry.resolved : null,
			license: typeof entry.license === "string" ? entry.license : null,
			dev: entry.dev === true,
			optional: entry.optional === true || entry.peer === true,
			entry,
		});
	}
	return entries;
}

/** npm resolution: nearest `node_modules/<name>` walking up from `key`. */
function resolveDependencyKey(packages, fromKey, name) {
	let base = fromKey;
	for (;;) {
		const candidate =
			base === "" ? `${NODE_MODULES}${name}` : `${base}/${NODE_MODULES}${name}`;
		if (Object.hasOwn(packages, candidate)) return candidate;
		if (base === "") return null;
		const cut = base.lastIndexOf(`/${NODE_MODULES}`);
		base = cut === -1 ? "" : base.slice(0, cut);
	}
}

function dependencyNames(entry) {
	const names = new Set();
	for (const field of [
		"dependencies",
		"optionalDependencies",
		"peerDependencies",
	]) {
		if (isRecord(entry[field])) {
			for (const name of Object.keys(entry[field])) names.add(name);
		}
	}
	return [...names].sort();
}

function uuidFrom(bytes) {
	const hex = createHash("sha256").update(bytes).digest("hex");
	const variant = ((Number.parseInt(hex[16] ?? "0", 16) & 0x3) | 0x8).toString(
		16,
	);
	return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-4${hex.slice(13, 16)}-${variant}${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function expectedComponents(lock) {
	const used = new Set();
	return lockedEntries(lock).map((item) => {
		const purl = purlFor(item.name, item.version);
		const ref = used.has(purl) ? `${purl}#${item.key}` : purl;
		used.add(ref);
		return { ...item, purl, ref };
	});
}

/**
 * Builds the SBOM object.
 *
 * @param {{ root?: string, packageJson?: unknown, lock?: unknown }} [options]
 */
export function generateSbom(options = {}) {
	const root = resolve(options.root ?? process.cwd());
	const packageText = readFileSync(resolve(root, "package.json"), "utf8");
	const lockText = readFileSync(resolve(root, "package-lock.json"), "utf8");
	const pkg = options.packageJson ?? JSON.parse(packageText);
	const lock = options.lock ?? JSON.parse(lockText);
	if (
		!isRecord(pkg) ||
		typeof pkg.name !== "string" ||
		typeof pkg.version !== "string"
	) {
		throw new Error("package.json needs a name and an exact version");
	}
	const packages = requireLock(lock);
	const items = expectedComponents(lock);
	const refByKey = new Map(items.map((item) => [item.key, item.ref]));
	const rootRef = purlFor(pkg.name, pkg.version);

	const components = items.map((item) => {
		const component = {
			type: "library",
			"bom-ref": item.ref,
			name: item.name,
			version: item.version,
			scope: item.dev || item.optional ? "optional" : "required",
			hashes: [item.hash],
			purl: item.purl,
		};
		if (item.license !== null) {
			component.licenses = [{ license: { name: item.license } }];
		}
		if (item.resolved !== null) {
			component.externalReferences = [
				{ type: "distribution", url: item.resolved },
			];
		}
		component.properties = [
			{ name: "cdx:npm:package:path", value: item.key },
			{ name: "cdx:npm:package:development", value: String(item.dev) },
		];
		return component;
	});

	const direct = [
		...Object.keys(isRecord(pkg.dependencies) ? pkg.dependencies : {}),
		...Object.keys(isRecord(pkg.devDependencies) ? pkg.devDependencies : {}),
	].sort();
	const rootDepends = direct.map((name) => {
		const key = resolveDependencyKey(packages, "", name);
		const ref = key === null ? undefined : refByKey.get(key);
		if (ref === undefined) {
			throw new Error(`direct dependency ${name} is missing from the lock`);
		}
		return ref;
	});

	const dependencies = [{ ref: rootRef, dependsOn: rootDepends }];
	for (const item of items) {
		const dependsOn = [];
		for (const name of dependencyNames(item.entry)) {
			const key = resolveDependencyKey(packages, item.key, name);
			const ref = key === null ? undefined : refByKey.get(key);
			if (ref !== undefined) dependsOn.push(ref);
		}
		dependencies.push({
			ref: item.ref,
			dependsOn: [...new Set(dependsOn)].sort(),
		});
	}

	return {
		bomFormat: "CycloneDX",
		specVersion: SBOM_SPEC_VERSION,
		serialNumber: `urn:uuid:${uuidFrom(`${packageText}\n${lockText}`)}`,
		version: 1,
		metadata: {
			component: {
				type: "application",
				"bom-ref": rootRef,
				name: pkg.name,
				version: pkg.version,
				purl: rootRef,
			},
		},
		components,
		dependencies,
	};
}

/** Stable text form: two-space JSON with one trailing newline. */
export function serializeSbom(sbom) {
	return `${JSON.stringify(sbom, null, 2)}\n`;
}

const SERIAL_PATTERN =
	/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

/**
 * Checks an SBOM against the lock it claims to describe. Every locked package
 * must appear once with the exact version and digest, and nothing else may.
 *
 * @returns {{ ok: boolean, errors: string[] }}
 */
export function validateSbom(sbom, options) {
	const errors = [];
	if (!isRecord(sbom)) return { ok: false, errors: ["sbom is not an object"] };
	if (sbom.bomFormat !== "CycloneDX")
		errors.push("bomFormat must be CycloneDX");
	if (sbom.specVersion !== SBOM_SPEC_VERSION) {
		errors.push(`specVersion must be ${SBOM_SPEC_VERSION}`);
	}
	if (
		typeof sbom.serialNumber !== "string" ||
		!SERIAL_PATTERN.test(sbom.serialNumber)
	) {
		errors.push("serialNumber must be a urn:uuid");
	}
	if (sbom.version !== 1) errors.push("version must be 1");
	if (!Array.isArray(sbom.components)) {
		errors.push("components must be an array");
		return { ok: false, errors };
	}
	let expected;
	try {
		expected = expectedComponents(options.lock);
	} catch (error) {
		return {
			ok: false,
			errors: [...errors, `lock is unusable: ${error.message}`],
		};
	}
	const want = new Map(
		expected.map((item) => [
			`${item.purl}|${item.name}|${item.version}|${item.hash.alg}|${item.hash.content}`,
			item,
		]),
	);
	const refs = new Set();
	for (const component of sbom.components) {
		if (!isRecord(component) || component.type !== "library") {
			errors.push("component is not a library object");
			continue;
		}
		const hash = Array.isArray(component.hashes)
			? component.hashes[0]
			: undefined;
		const id = `${component.purl}|${component.name}|${component.version}|${hash?.alg}|${hash?.content}`;
		if (!want.delete(id)) {
			errors.push(
				`component not in lock or altered: ${component.name}@${component.version}`,
			);
		}
		const ref = component["bom-ref"];
		if (typeof ref !== "string" || refs.has(ref)) {
			errors.push(`bom-ref missing or duplicated: ${component.name}`);
		} else {
			refs.add(ref);
		}
	}
	for (const item of want.values()) {
		errors.push(
			`locked package missing from sbom: ${item.name}@${item.version}`,
		);
	}
	if (!Array.isArray(sbom.dependencies)) {
		errors.push("dependencies must be an array");
	} else {
		const known = new Set([...refs, sbom.metadata?.component?.["bom-ref"]]);
		for (const edge of sbom.dependencies) {
			const targets =
				isRecord(edge) && Array.isArray(edge.dependsOn) ? edge.dependsOn : null;
			if (
				targets === null ||
				!known.has(edge.ref) ||
				!targets.every((t) => known.has(t))
			) {
				errors.push("dependency edge references an unknown component");
				break;
			}
		}
	}
	return { ok: errors.length === 0, errors };
}

/** Generates, validates and writes the SBOM. Returns the written path. */
export function writeSbom(options = {}) {
	const root = resolve(options.root ?? process.cwd());
	const out = resolve(root, options.out ?? SBOM_DEFAULT_OUT);
	const sbom = generateSbom({ root });
	const verdict = validateSbom(sbom, {
		lock: readJson(resolve(root, "package-lock.json")),
	});
	if (!verdict.ok) {
		throw new Error(
			`generated sbom failed validation: ${verdict.errors.join("; ")}`,
		);
	}
	mkdirSync(dirname(out), { recursive: true });
	writeFileSync(out, serializeSbom(sbom));
	return out;
}

function parseArgs(argv) {
	const parsed = {};
	for (let i = 0; i < argv.length; i += 2) {
		const flag = argv[i];
		const value = argv[i + 1];
		if ((flag !== "--root" && flag !== "--out") || value === undefined) {
			throw new Error(
				`usage: generate-sbom.js [--root <dir>] [--out <file>] (got ${flag})`,
			);
		}
		parsed[flag.slice(2)] = value;
	}
	return parsed;
}

if (
	process.argv[1] !== undefined &&
	import.meta.url === pathToFileURL(resolve(process.argv[1])).href
) {
	try {
		const written = writeSbom(parseArgs(process.argv.slice(2)));
		process.stdout.write(`sbom written: ${written}\n`);
	} catch (error) {
		process.stderr.write(`generate-sbom failed: ${error.message}\n`);
		process.exitCode = 1;
	}
}
