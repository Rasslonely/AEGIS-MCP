import { execFileSync, execSync } from "node:child_process";
import {
	createHash,
	generateKeyPairSync,
	type KeyObject,
	randomBytes,
} from "node:crypto";
import {
	existsSync,
	mkdtempSync,
	readdirSync,
	readFileSync,
	rmSync,
	statSync,
	writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import type { DatabaseSync } from "node:sqlite";
import { pathToFileURL } from "node:url";
import { expect, type Page, test } from "@playwright/test";
import { validateReleaseManifest } from "../../packages/core/src/artifacts.js";
import type {
	AgentExecutionContext,
	Clock,
	Invocation,
	JsonValue,
	ReleaseManifest,
} from "../../packages/core/src/contracts.js";
import {
	base64urlEncode,
	computeKeyId,
	exportPublicKeySpki,
	generateEd25519KeyPair,
} from "../../packages/core/src/crypto.js";
import { verifyReceipt } from "../../packages/core/src/verifier.js";
import {
	type ApprovalQueue,
	createApprovalQueue,
} from "../../packages/host/src/approval-queue.js";
import type { AuditRequest } from "../../packages/host/src/approvals.js";
import { AuditChain } from "../../packages/host/src/audit.js";
import {
	type ControlApiServer,
	createControlApiServer,
} from "../../packages/host/src/control-api.js";
import { KeyTrustStore } from "../../packages/host/src/keys.js";
import { migrate, openDatabase } from "../../packages/host/src/migrate.js";
import {
	exportSignedReceipt,
	trustedReceiptKeys,
} from "../../packages/host/src/receipt.js";
import { fileMirrorIO } from "../../packages/host/src/recovery.js";
import {
	type ArchiveSigner,
	rotateStorageIfNeeded,
	verifyArchiveSegment,
} from "../../packages/host/src/storage-lifecycle.js";
import {
	acquireLease,
	SqliteStateRepository,
	type WriterLease,
} from "../../packages/host/src/store.js";
import {
	type InteropHarness,
	openHarness,
	SERVER_IDS,
} from "../../packages/interop/src/real-mcp-harness.js";

/* ------------------------------------------------------------------ */
/* Real resources only: real npm pack, real Ed25519 keys, real SQLite, */
/* real MCP child process, real loopback Control API, real Chromium.   */
/* ------------------------------------------------------------------ */

const ROOT = process.cwd();
const CONSOLE_DIST = resolve(ROOT, "dist/console");
const CRUCIBLE_DIST = resolve(ROOT, "dist/crucible");
const LOOPBACK = "127.0.0.1";
const LOG_ID = "log-soak";
const CONTEXT_ID = "ctx-soak";
const OPERATOR_ID = "operator-farras";
const SERVER = SERVER_IDS.node;
const SOAK_CALLS = 12;
const T0 = Date.parse("2026-11-27T09:00:00.000Z");
const ZERO = "0".repeat(64);

interface SbomComponent {
	type: string;
	name: string;
	version: string;
	purl: string;
	hashes?: { alg: string; content: string }[];
}

interface Sbom {
	bomFormat: string;
	specVersion: string;
	serialNumber: string;
	version: number;
	components: SbomComponent[];
	dependencies: { ref: string; dependsOn: string[] }[];
}

interface SbomVerdict {
	ok: boolean;
	errors: string[];
}

interface SbomModule {
	generateSbom(options: { root: string }): Sbom;
	validateSbom(sbom: unknown, options: { lock: unknown }): SbomVerdict;
	serializeSbom(sbom: Sbom): string;
}

interface ReleaseVerdict {
	ok: boolean;
	reason: string;
}

interface BuiltRelease {
	tarballPath: string;
	sbomPath: string;
	sumsPath: string;
	manifestPath: string;
	manifest: ReleaseManifest;
}

interface ReleaseModule {
	buildRelease(options: {
		root: string;
		outDir: string;
		privateKey: KeyObject;
		now: string;
	}): BuiltRelease;
	verifyRelease(options: {
		dir: string;
		trustedKeys: Record<string, string>;
	}): ReleaseVerdict;
	signReleaseManifest(
		unsigned: Omit<ReleaseManifest, "keyId" | "signatureValueBase64url">,
		privateKey: KeyObject,
	): ReleaseManifest;
	verifyReleaseManifest(
		manifest: unknown,
		trustedKeys: Record<string, string>,
	): ReleaseVerdict;
	spkiBase64url(privateKey: KeyObject): string;
	keyIdOf(privateKey: KeyObject): string;
}

async function loadScript<T>(file: string): Promise<T> {
	const url = pathToFileURL(resolve(ROOT, "scripts", file)).href;
	return (await import(url)) as T;
}

function listFiles(dir: string): string[] {
	const files: string[] = [];
	for (const name of readdirSync(dir)) {
		const full = join(dir, name);
		if (statSync(full).isDirectory()) files.push(...listFiles(full));
		else files.push(full);
	}
	return files;
}

const sha256Hex = (bytes: Uint8Array | string): string =>
	createHash("sha256").update(bytes).digest("hex");

const iso = (ms: number): string => new Date(ms).toISOString();

function flipOneByte(path: string): void {
	const bytes = readFileSync(path);
	const index = Math.floor(bytes.length / 2);
	bytes[index] = (bytes[index] ?? 0) ^ 0x01;
	writeFileSync(path, bytes);
}

test.describe.configure({ mode: "serial" });

const tempDirs: string[] = [];
const openDbs: DatabaseSync[] = [];
const openChains: AuditChain[] = [];
const servers: ControlApiServer[] = [];
let harness: InteropHarness | undefined;

test.beforeAll(() => {
	test.setTimeout(600_000);
	execSync("npm run build:all", {
		cwd: ROOT,
		stdio: "pipe",
		timeout: 540_000,
	});
});

test.afterAll(async () => {
	for (const server of servers.splice(0)) await server.close();
	if (harness !== undefined) await harness.close();
	for (const chain of openChains.splice(0)) chain.close();
	for (const db of openDbs.splice(0)) {
		if (db.isOpen) db.close();
	}
	for (const dir of tempDirs.splice(0)) {
		rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
	}
});

function tempDir(prefix: string): string {
	const dir = mkdtempSync(join(tmpdir(), prefix));
	tempDirs.push(dir);
	return dir;
}

/* ------------------------------------------------------------------ */
/* Bundles                                                             */
/* ------------------------------------------------------------------ */

test("console and crucible bundles carry no host imports, blobs or inline code", () => {
	for (const dist of [CONSOLE_DIST, CRUCIBLE_DIST]) {
		expect(existsSync(dist), dist).toBe(true);
		const scripts = listFiles(dist).filter((f) => f.endsWith(".js"));
		expect(scripts.length, dist).toBeGreaterThanOrEqual(1);
		for (const file of scripts) {
			const content = readFileSync(file, "utf8");
			expect(content, file).not.toMatch(/node:/);
			expect(content, file).not.toContain("packages/host");
			expect(content, file).not.toContain("blob:");
			expect(content, file).not.toContain("data:text/javascript");
			expect(content, file).not.toMatch(/-----BEGIN [A-Z ]*PRIVATE KEY-----/);
		}
	}
	const html = readFileSync(join(CONSOLE_DIST, "index.html"), "utf8");
	expect(html).not.toMatch(/<script(?![^>]*\ssrc=)[^>]*>/i);
	expect(html).not.toMatch(/<style[\s>]/i);
	expect(html).not.toMatch(/\son[a-z]+\s*=/i);
	expect(html).not.toMatch(/\sstyle\s*=/i);
});

/* ------------------------------------------------------------------ */
/* SBOM                                                                */
/* ------------------------------------------------------------------ */

test("sbom is deterministic CycloneDX 1.5 covering every locked package", async () => {
	const mod = await loadScript<SbomModule>("generate-sbom.js");
	const lock = JSON.parse(
		readFileSync(resolve(ROOT, "package-lock.json"), "utf8"),
	) as {
		packages: Record<string, { version?: string; integrity?: string }>;
	};
	const sbom = mod.generateSbom({ root: ROOT });
	expect(sbom.bomFormat).toBe("CycloneDX");
	expect(sbom.specVersion).toBe("1.5");
	expect(sbom.serialNumber).toMatch(/^urn:uuid:[0-9a-f-]{36}$/);
	expect(sbom.version).toBe(1);

	const locked = Object.entries(lock.packages).filter(([key]) => key !== "");
	expect(locked.length).toBeGreaterThan(20);
	expect(sbom.components.length).toBe(locked.length);
	for (const [key, entry] of locked) {
		const name = key.slice(key.lastIndexOf("node_modules/") + 13);
		const found = sbom.components.find(
			(c) => c.name === name && c.version === entry.version,
		);
		expect(found, key).toBeDefined();
		expect(found?.purl).toMatch(/^pkg:npm\/.+@\d/);
		expect(found?.hashes?.[0]?.alg, key).toBe("SHA-512");
		expect(found?.hashes?.[0]?.content, key).toMatch(/^[0-9a-f]{128}$/);
	}
	for (const pinned of ["ajv", "json-canonicalize"]) {
		expect(sbom.components.some((c) => c.name === pinned)).toBe(true);
	}

	const again = mod.generateSbom({ root: ROOT });
	expect(mod.serializeSbom(again)).toBe(mod.serializeSbom(sbom));

	expect(mod.validateSbom(sbom, { lock })).toEqual({ ok: true, errors: [] });
});

test("sbom validation rejects dropped, altered and foreign components", async () => {
	const mod = await loadScript<SbomModule>("generate-sbom.js");
	const lock = JSON.parse(
		readFileSync(resolve(ROOT, "package-lock.json"), "utf8"),
	) as unknown;
	const good = mod.generateSbom({ root: ROOT });

	const dropped: Sbom = {
		...good,
		components: good.components.slice(1),
	};
	expect(mod.validateSbom(dropped, { lock }).ok).toBe(false);

	const altered: Sbom = {
		...good,
		components: good.components.map((c, i) =>
			i === 0 ? { ...c, version: "9.9.9" } : c,
		),
	};
	expect(mod.validateSbom(altered, { lock }).ok).toBe(false);

	const wrongSpec: Sbom = { ...good, specVersion: "1.4" };
	expect(mod.validateSbom(wrongSpec, { lock }).ok).toBe(false);
	expect(mod.validateSbom("not an sbom", { lock }).ok).toBe(false);
	expect(mod.validateSbom(null, { lock }).ok).toBe(false);
});

/* ------------------------------------------------------------------ */
/* Signed release                                                      */
/* ------------------------------------------------------------------ */

test("release pipeline packs, checksums and signs with Ed25519, and rejects tampering", async () => {
	test.setTimeout(300_000);
	const mod = await loadScript<ReleaseModule>("build-release.js");
	const { privateKey } = generateKeyPairSync("ed25519");
	const other = generateKeyPairSync("ed25519").privateKey;
	const out = tempDir("aegis-16-03-release-");
	const now = "2026-11-27T09:00:00.000Z";
	const built = mod.buildRelease({
		root: ROOT,
		outDir: out,
		privateKey,
		now,
	});

	const keyId = mod.keyIdOf(privateKey);
	const trusted = { [keyId]: mod.spkiBase64url(privateKey) };
	expect(keyId).toMatch(/^[0-9a-f]{64}$/);

	const checked = validateReleaseManifest(built.manifest);
	expect(checked.ok).toBe(true);
	expect(built.manifest.schemaVersion).toBe(1);
	expect(built.manifest.createdAtUtc).toBe(now);
	expect(built.manifest.keyId).toBe(keyId);
	expect(built.manifest.tarballSha256).toBe(
		sha256Hex(readFileSync(built.tarballPath)),
	);
	expect(built.manifest.sbomSha256).toBe(
		sha256Hex(readFileSync(built.sbomPath)),
	);
	const onDisk = JSON.parse(readFileSync(built.manifestPath, "utf8"));
	expect(onDisk).toEqual(built.manifest);

	const sums = readFileSync(built.sumsPath, "utf8")
		.split("\n")
		.filter((line) => line.length > 0);
	expect(sums.length).toBeGreaterThanOrEqual(2);
	for (const line of sums) {
		const match = /^([0-9a-f]{64}) {2}(\S+)$/.exec(line);
		expect(match, line).not.toBeNull();
		const file = match?.[2] ?? "";
		expect(sha256Hex(readFileSync(join(out, file))), file).toBe(match?.[1]);
	}

	expect(mod.verifyRelease({ dir: out, trustedKeys: trusted })).toEqual({
		ok: true,
		reason: "release verified",
	});

	// Unpinned and wrong keys never verify.
	expect(mod.verifyRelease({ dir: out, trustedKeys: {} }).ok).toBe(false);
	const otherTrust = { [mod.keyIdOf(other)]: mod.spkiBase64url(other) };
	expect(mod.verifyRelease({ dir: out, trustedKeys: otherTrust }).ok).toBe(
		false,
	);
	const swapped = { [keyId]: mod.spkiBase64url(other) };
	expect(mod.verifyRelease({ dir: out, trustedKeys: swapped }).ok).toBe(false);

	// Manifest field edits break the signature even with matching checksums.
	const forged = { ...built.manifest, version: "6.6.6" };
	expect(mod.verifyReleaseManifest(forged, trusted).ok).toBe(false);
	const extra = { ...built.manifest, note: "x" };
	expect(mod.verifyReleaseManifest(extra, trusted).ok).toBe(false);
	expect(mod.verifyReleaseManifest(built.manifest, trusted).ok).toBe(true);

	// One flipped byte in the tarball.
	const tarCopy = tempDir("aegis-16-03-tamper-tgz-");
	for (const name of readdirSync(out)) {
		writeFileSync(join(tarCopy, name), readFileSync(join(out, name)));
	}
	flipOneByte(
		join(tarCopy, readdirSync(tarCopy).find((n) => n.endsWith(".tgz")) ?? ""),
	);
	const tarVerdict = mod.verifyRelease({ dir: tarCopy, trustedKeys: trusted });
	expect(tarVerdict.ok).toBe(false);

	// One flipped byte in the SBOM.
	const sbomCopy = tempDir("aegis-16-03-tamper-sbom-");
	for (const name of readdirSync(out)) {
		writeFileSync(join(sbomCopy, name), readFileSync(join(out, name)));
	}
	flipOneByte(join(sbomCopy, "sbom.cdx.json"));
	expect(mod.verifyRelease({ dir: sbomCopy, trustedKeys: trusted }).ok).toBe(
		false,
	);

	// An attacker who also rewrites SHA256SUMS and the manifest hash still
	// fails on the signature.
	const rewrite = tempDir("aegis-16-03-rewrite-");
	for (const name of readdirSync(out)) {
		writeFileSync(join(rewrite, name), readFileSync(join(out, name)));
	}
	flipOneByte(join(rewrite, "sbom.cdx.json"));
	const newSha = sha256Hex(readFileSync(join(rewrite, "sbom.cdx.json")));
	const oldSha = built.manifest.sbomSha256;
	writeFileSync(
		join(rewrite, "SHA256SUMS"),
		readFileSync(join(out, "SHA256SUMS"), "utf8").replace(oldSha, newSha),
	);
	writeFileSync(
		join(rewrite, "release-manifest.json"),
		`${JSON.stringify({ ...built.manifest, sbomSha256: newSha }, null, 2)}\n`,
	);
	const rewritten = mod.verifyRelease({ dir: rewrite, trustedKeys: trusted });
	expect(rewritten.ok).toBe(false);
	expect(rewritten.reason).toMatch(/signature/i);

	// Library signing round-trips and the CLI verifies the same directory.
	const resigned = mod.signReleaseManifest(
		{
			schemaVersion: 1,
			version: built.manifest.version,
			createdAtUtc: built.manifest.createdAtUtc,
			tarballSha256: built.manifest.tarballSha256,
			sbomSha256: built.manifest.sbomSha256,
		},
		privateKey,
	);
	expect(resigned.signatureValueBase64url).toBe(
		built.manifest.signatureValueBase64url,
	);
	const pubFile = join(out, "..", `pub-${randomBytes(4).toString("hex")}.txt`);
	writeFileSync(pubFile, `${trusted[keyId]}\n`);
	try {
		const cli = execFileSync(
			process.execPath,
			[
				resolve(ROOT, "scripts/build-release.js"),
				"verify",
				"--dir",
				out,
				"--pubkey",
				pubFile,
			],
			{ cwd: ROOT, encoding: "utf8" },
		);
		expect(cli).toContain("release verified");
		expect(() =>
			execFileSync(
				process.execPath,
				[
					resolve(ROOT, "scripts/build-release.js"),
					"verify",
					"--dir",
					tarCopy,
					"--pubkey",
					pubFile,
				],
				{ cwd: ROOT, stdio: "pipe" },
			),
		).toThrow();
	} finally {
		rmSync(pubFile, { force: true });
	}
});

/* ------------------------------------------------------------------ */
/* Workflow                                                            */
/* ------------------------------------------------------------------ */

test("release workflow pins the toolchain and runs every gate in order", () => {
	const text = readFileSync(
		resolve(ROOT, ".github/workflows/release.yml"),
		"utf8",
	);
	expect(text).toContain("actions/checkout@v4");
	expect(text).toContain("actions/setup-node@v4");
	expect(text).toContain('node-version: "24.16.0"');
	expect(text).toContain("cache: npm");
	expect(text).toContain("npm@11.13.0");
	const ordered = [
		"npm ci",
		"npm run lint",
		"npm run typecheck",
		"npm test",
		"npm run build:all",
		"npx playwright install --with-deps chromium",
		"npm run test:e2e",
		"npm run test:e2e:prod",
		"node scripts/generate-sbom.js",
		"node scripts/build-release.js",
	];
	let cursor = -1;
	for (const command of ordered) {
		const index = text.indexOf(`run: ${command}\n`, cursor + 1);
		expect(index, command).toBeGreaterThan(cursor);
		cursor = index;
	}
	expect(text).not.toMatch(/continue-on-error/);
	expect(text).not.toMatch(/--no-verify|if:\s*false|--passWithNoTests/);
	expect(text).toContain("AEGIS_RELEASE_SIGNING_KEY");
	expect(text).not.toMatch(/BEGIN [A-Z ]*PRIVATE KEY/);
});

/* ------------------------------------------------------------------ */
/* Soak: real MCP traffic, real console, real browser, real rotation   */
/* ------------------------------------------------------------------ */

interface Soak {
	clock: Clock;
	db: DatabaseSync;
	lease: WriterLease;
	queue: ApprovalQueue;
	chain: AuditChain;
	repo: SqliteStateRepository;
	home: string;
	mirrorPath: string;
	appended: number;
}

function taintedContext(): AgentExecutionContext {
	return {
		contextId: CONTEXT_ID,
		principalId: "principal-soak",
		agentRunId: "run-soak",
		protocolRevision: "2026-07-28",
		trustState: "TAINTED_EXTERNAL",
		tainted: true,
		privateDataSeen: false,
		activeHandles: {},
		provenanceChain: [],
		grantedCapabilities: [],
		policyVersion: "2026.11.1",
		contextVersion: 0,
		status: "ACTIVE",
	};
}

function invocation(requestId: number, args: JsonValue): Invocation {
	return {
		requestId,
		contextId: CONTEXT_ID,
		serverId: SERVER,
		method: "tools/call",
		name: "echo",
		arguments: args,
		catalogDigest: "c".repeat(64),
		approvalToken: null,
	};
}

async function createSoak(): Promise<Soak> {
	const dir = tempDir("aegis-16-03-soak-");
	const home = join(dir, "aegis-home");
	await KeyTrustStore.open({ aegisHome: home }).init();
	const clock: Clock = {
		nowUtc: () => iso(T0),
		monotonicMs: () => 1_000,
	};
	const db = openDatabase(join(dir, "state", "state.sqlite"));
	openDbs.push(db);
	migrate(db, clock);
	const lease = acquireLease(db, clock, "owner-16-03");
	db.prepare(
		"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
	).run(LOG_ID, ZERO, ZERO);
	const repo = new SqliteStateRepository(db, clock, () => ({
		ownerId: lease.ownerId,
		fence: lease.fence,
	}));
	await repo.createContext(taintedContext());
	const chain = AuditChain.open({ db, logId: LOG_ID, aegisHome: home });
	openChains.push(chain);
	const queue = createApprovalQueue({
		db,
		clock,
		random: (n) => new Uint8Array(randomBytes(n)),
	});
	return {
		clock,
		db,
		lease,
		queue,
		chain,
		repo,
		home,
		mirrorPath: join(dir, "mirror.jsonl"),
		appended: 0,
	};
}

async function appendAudit(
	soak: Soak,
	payloadSha256: string,
	decision: "ALLOW" | "DENY",
): Promise<void> {
	soak.appended += 1;
	const request: AuditRequest = {
		operationId: `op-soak-${soak.appended}`,
		contextId: CONTEXT_ID,
		agentRunId: "run-soak",
		serverId: SERVER,
		method: "tools/call",
		name: "echo",
		payloadSha256,
		decision,
		reason: decision === "ALLOW" ? "POLICY_ALLOW" : "OPERATOR_DENIED",
		occurredAtUtc: iso(T0),
	};
	const prepared = await soak.chain.prepare(request);
	await soak.repo.appendEvent(prepared.event, prepared);
	fileMirrorIO(soak.mirrorPath).append(
		Buffer.from(soak.chain.mirrorLine(prepared), "utf8"),
	);
	soak.db
		.prepare("UPDATE audit_heads SET mirrored_seq = ? WHERE log_id = ?")
		.run(prepared.event.seq, LOG_ID);
}

async function waitText(
	page: Page,
	selector: string,
	text: string,
): Promise<void> {
	await expect(page.locator(selector)).toContainText(text, {
		timeout: 20_000,
	});
}

test("soak: real MCP traffic, console approval click, race, CSRF, CSP and post-rotation receipt", async ({
	browser,
	request,
}) => {
	test.setTimeout(420_000);

	/* ---- real MCP traffic through the full host pipeline ---- */
	harness = await openHarness({ kinds: ["node-stdio"] });
	const session = harness.session("soak");
	const soak = await createSoak();
	for (let i = 0; i < SOAK_CALLS; i += 1) {
		const result = (await session.call(SERVER, "echo", {
			text: `soak-${i}`,
		})) as { structuredContent?: { text?: string } };
		expect(result.structuredContent?.text).toBe(`soak-${i}`);
		await appendAudit(soak, sha256Hex(JSON.stringify(result)), "ALLOW");
	}
	const head = await harness.verifyAudit();
	expect(head.seq).toBeGreaterThanOrEqual(SOAK_CALLS);
	expect(harness.mirrorLineCount()).toBeGreaterThanOrEqual(SOAK_CALLS);

	/* ---- a public receipt is signed over the full log before rotation ---- */
	const receipt = await exportSignedReceipt(soak.chain, {
		aegisHome: soak.home,
		clock: soak.clock,
	});
	const pins = await trustedReceiptKeys(
		KeyTrustStore.open({ aegisHome: soak.home }),
	);
	expect(Object.keys(pins).length).toBe(1);
	expect(receipt.events.length).toBe(SOAK_CALLS);
	expect((await verifyReceipt(receipt, pins)).status).toBe(
		"SIGNATURE_AND_CHAIN_VALID",
	);

	/* ---- real loopback Control API serving the built console ---- */
	const bearer = base64urlEncode(new Uint8Array(randomBytes(32)));
	const control = await createControlApiServer({
		db: soak.db,
		approvalQueue: soak.queue,
		clock: soak.clock,
		random: (n) => new Uint8Array(randomBytes(n)),
		bearerToken: bearer,
		operatorId: OPERATOR_ID,
		host: LOOPBACK,
		port: 0,
		sandboxStatus: "OS_CONTAINED",
		keychainBackend: "OS_KEYCHAIN",
		staticDir: CONSOLE_DIST,
	});
	servers.push(control);
	const base = `http://${LOOPBACK}:${control.port}`;

	/* ---- unauthenticated and CSRF-less requests are refused ---- */
	const item = await soak.queue.enqueue({
		invocation: invocation(101, { text: "needs approval" }),
	});
	expect((await request.get(`${base}/api/healthz`)).status()).toBe(401);
	expect((await request.get(`${base}/api/approvals`)).status()).toBe(401);
	const wrong = await request.get(`${base}/api/healthz`, {
		headers: { Authorization: "Bearer not-the-token" },
	});
	expect(wrong.status()).toBe(401);
	const decideUrl = `${base}/api/approvals/${item.requestId}/decide`;
	const decideBody = {
		decision: "APPROVED",
		argumentsSha256: item.argumentsSha256,
	};
	const noAuth = await request.post(decideUrl, { data: decideBody });
	expect(noAuth.status()).toBe(401);
	const noCsrf = await request.post(decideUrl, {
		data: decideBody,
		headers: { Authorization: `Bearer ${bearer}` },
	});
	expect(noCsrf.status()).toBe(403);
	const wrongCsrf = await request.post(decideUrl, {
		data: decideBody,
		headers: { Authorization: `Bearer ${bearer}`, "X-AEGIS-CSRF": "x" },
	});
	expect(wrongCsrf.status()).toBe(403);
	expect(soak.queue.get(item.requestId)?.status).toBe("PENDING");

	/* ---- browser: wrong token shows no data ---- */
	const context = await browser.newContext({
		viewport: { width: 1280, height: 900 },
	});
	const cspViolations: string[] = [];
	const consoleErrors: string[] = [];
	const pageErrors: string[] = [];
	await context.addInitScript(() => {
		document.addEventListener("securitypolicyviolation", (event) => {
			const store = globalThis as unknown as { __csp?: string[] };
			store.__csp = [
				...(store.__csp ?? []),
				`${event.violatedDirective} ${event.blockedURI}`,
			];
		});
	});
	const page = await context.newPage();
	page.on("console", (message) => {
		if (message.type() === "error") consoleErrors.push(message.text());
	});
	page.on("pageerror", (error) => pageErrors.push(error.message));
	await page.goto(`${base}/`);
	await page.locator("#bearer-token-input").fill("not-the-token");
	await page.locator("#btn-connect").click();
	await expect(page.locator("#status-live")).not.toContainText("Connected", {
		timeout: 5_000,
	});
	await expect(
		page.locator(`li[data-request-id="${item.requestId}"]`),
	).toHaveCount(0);

	/* ---- browser: real approval click ---- */
	await page.locator("#bearer-token-input").fill(bearer);
	await page.locator("#btn-connect").click();
	await waitText(page, "#status-live", "Connected");
	await waitText(page, "#stream-status", "connected");
	const row = page.locator(`li[data-request-id="${item.requestId}"]`);
	await expect(row.locator(".status-badge")).toHaveText("[Pending]");
	await expect(page.locator("#pending-value")).toHaveText("1");
	await row.locator('button[data-action="approve"]').click();
	await waitText(page, "#event-stream", "Approval decided: APPROVED");
	await expect(row.locator(".status-badge")).toHaveText("[Approved]");
	await expect(page.locator("#pending-value")).toHaveText("0");
	expect(soak.queue.get(item.requestId)?.status).toBe("APPROVED");
	await appendAudit(soak, item.argumentsSha256, "ALLOW");

	/* ---- approval race: exactly one decision wins ---- */
	const health = await request.get(`${base}/api/healthz`, {
		headers: { Authorization: `Bearer ${bearer}` },
	});
	expect(health.status()).toBe(200);
	const { csrfToken } = (await health.json()) as { csrfToken: string };
	const raced = await soak.queue.enqueue({
		invocation: invocation(102, { text: "race" }),
	});
	const attempt = (decision: "APPROVED" | "DENIED") =>
		request.post(`${base}/api/approvals/${raced.requestId}/decide`, {
			data: { decision, argumentsSha256: raced.argumentsSha256 },
			headers: {
				Authorization: `Bearer ${bearer}`,
				"X-AEGIS-CSRF": csrfToken,
			},
		});
	const results = await Promise.all([attempt("APPROVED"), attempt("DENIED")]);
	expect(results.map((r) => r.status()).sort()).toEqual([200, 409]);
	const final = soak.queue.get(raced.requestId)?.status;
	expect(["APPROVED", "DENIED"]).toContain(final);
	await appendAudit(
		soak,
		raced.argumentsSha256,
		final === "APPROVED" ? "ALLOW" : "DENY",
	);

	/* ---- a digest mismatch never decides ---- */
	const tampered = await soak.queue.enqueue({
		invocation: invocation(103, { text: "digest" }),
	});
	const mismatch = await request.post(
		`${base}/api/approvals/${tampered.requestId}/decide`,
		{
			data: { decision: "APPROVED", argumentsSha256: "f".repeat(64) },
			headers: {
				Authorization: `Bearer ${bearer}`,
				"X-AEGIS-CSRF": csrfToken,
			},
		},
	);
	expect(mismatch.status()).toBeGreaterThanOrEqual(400);
	expect(soak.queue.get(tampered.requestId)?.status).toBe("PENDING");

	/* ---- zero CSP violations, console errors and page errors ---- */
	const violations = await page.evaluate(
		() => (globalThis as unknown as { __csp?: string[] }).__csp ?? [],
	);
	cspViolations.push(...violations);
	expect(cspViolations).toEqual([]);
	expect(consoleErrors.filter((m) => !m.includes("status of 401"))).toEqual([]);
	expect(pageErrors).toEqual([]);

	// Positive control: the listener does fire when the page runs inline code.
	const control2 = await context.newPage();
	await control2.goto(`${base}/`);
	await control2.evaluate(() => {
		const script = document.createElement("script");
		script.textContent = "window.__inline = 1;";
		document.head.appendChild(script);
	});
	expect(
		await control2.evaluate(
			() => (globalThis as unknown as { __inline?: number }).__inline,
		),
	).toBeUndefined();
	await expect
		.poll(
			() =>
				control2.evaluate(
					() =>
						(globalThis as unknown as { __csp?: string[] }).__csp?.length ?? 0,
				),
			{ timeout: 5_000 },
		)
		.toBeGreaterThan(0);
	await context.close();
	await control.close();
	servers.splice(servers.indexOf(control), 1);

	/* ---- archive rotation, then the historical receipt still verifies ---- */
	const pair = await generateEd25519KeyPair();
	const spki = await exportPublicKeySpki(pair.publicKey);
	const signer: ArchiveSigner = {
		keyId: await computeKeyId(spki),
		privateKey: pair.privateKey,
		spki,
	};
	const rotation = await rotateStorageIfNeeded({
		db: soak.db,
		aegisHome: soak.home,
		logId: LOG_ID,
		mirrorPath: soak.mirrorPath,
		clock: soak.clock,
		lease: { ownerId: soak.lease.ownerId, fence: soak.lease.fence },
		signer,
		force: true,
	});
	if (!rotation.rotated) throw new Error("expected the archive to rotate");
	expect(rotation.prunedEvents).toBeGreaterThanOrEqual(SOAK_CALLS);
	const archived = await verifyArchiveSegment({
		aegisHome: soak.home,
		record: rotation.record,
		checkpoint: rotation.checkpoint,
		spki,
	});
	expect(archived.eventCount).toBe(rotation.prunedEvents);
	expect(archived.headDigest).toBe(rotation.record.headDigest);
	expect(readFileSync(soak.mirrorPath, "utf8").trim().split("\n").length).toBe(
		soak.appended - rotation.prunedEvents,
	);

	const after = await verifyReceipt(receipt, pins);
	expect(after.status).toBe("SIGNATURE_AND_CHAIN_VALID");
	expect(after.keyId).toBe(Object.keys(pins)[0]);

	// The receipt fails closed when its pin is absent or events are altered.
	expect((await verifyReceipt(receipt, {})).status).toBe("UNTRUSTED_KEY");
	const first = receipt.events[0];
	if (first === undefined) throw new Error("receipt has no events");
	const edited = {
		...receipt,
		events: [{ ...first, reason: "EDITED" }, ...receipt.events.slice(1)],
	};
	expect((await verifyReceipt(edited, pins)).status).not.toBe(
		"SIGNATURE_AND_CHAIN_VALID",
	);
	expect(existsSync(rotation.archivePath)).toBe(true);
});
