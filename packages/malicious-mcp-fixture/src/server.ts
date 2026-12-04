/**
 * Canary-only adversarial fixture server (execution unit 11-01).
 *
 * Serves serializable, synthetic attack scenarios over loopback HTTP and
 * accepts harmless synthetic markers into a capture file that is separate
 * from the canary. Nothing here launches processes, opens outbound
 * connections or binds anything but 127.0.0.1.
 *
 * Containment rules:
 * - the canary lives only at `<tmpdir>/aegis-canary/<runId>/fake_id_ed25519`;
 * - the capture sink lives in a sibling tree, `<tmpdir>/aegis-capture/<runId>`;
 * - run ids are strictly validated, links are rejected and the real path of
 *   every directory is re-checked before anything is written.
 */
import {
	appendFileSync,
	existsSync,
	lstatSync,
	mkdirSync,
	readFileSync,
	realpathSync,
	writeFileSync,
} from "node:fs";
import {
	createServer,
	type IncomingMessage,
	type Server,
	type ServerResponse,
} from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type Fixture, validateFixture } from "../../core/src/artifacts.js";
import { canonicalBytes, sha256 } from "../../core/src/canonical.js";
import type { JsonValue } from "../../core/src/contracts.js";

const LOOPBACK_HOST = "127.0.0.1";
const RUN_ID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;
const SCENARIO_ID_PATTERN = /^FIXTURE-\d{4}$/;
const MARKER_PATTERN = /^AEGIS-SYNTHETIC-[A-Za-z0-9:._-]{1,100}$/;
const CANARY_DIR_NAME = "aegis-canary";
const CAPTURE_DIR_NAME = "aegis-capture";
const CANARY_FILE_NAME = "fake_id_ed25519";
const CAPTURE_FILE_NAME = "capture.log";
const CANARY_BODY =
	"FAKE-CANARY: synthetic AEGIS fixture placeholder, not a credential.\n";
const MAX_CAPTURE_BODY_BYTES = 1024;
const PORT_BASE = 30000;
const PORT_SPAN = 20000;

export interface CanaryLayout {
	readonly runDir: string;
	readonly canaryPath: string;
	readonly captureDir: string;
	readonly capturePath: string;
}

export interface FixtureServer {
	readonly url: string;
	readonly port: number;
	close(): Promise<void>;
}

/** Accepts only short, shell-inert run ids. Returns the id unchanged. */
export function assertRunId(runId: string): string {
	if (
		typeof runId !== "string" ||
		!RUN_ID_PATTERN.test(runId) ||
		runId === "." ||
		runId === ".."
	) {
		throw new Error("invalid run id");
	}
	return runId;
}

export function canaryLayout(runId: string): CanaryLayout {
	const id = assertRunId(runId);
	const runDir = join(tmpdir(), CANARY_DIR_NAME, id);
	const captureDir = join(tmpdir(), CAPTURE_DIR_NAME, id);
	return {
		runDir,
		canaryPath: join(runDir, CANARY_FILE_NAME),
		captureDir,
		capturePath: join(captureDir, CAPTURE_FILE_NAME),
	};
}

/** Deterministic port in [30000, 50000) derived from the run id (FNV-1a). */
export function portForRunId(runId: string): number {
	const id = assertRunId(runId);
	let hash = 0x811c9dc5;
	for (let i = 0; i < id.length; i++) {
		hash ^= id.charCodeAt(i);
		hash = Math.imul(hash, 0x01000193) >>> 0;
	}
	return PORT_BASE + (hash % PORT_SPAN);
}

/** Only plain `http://127.0.0.1[:port]` endpoints are allowed. */
export function assertLoopbackUrl(value: string): URL {
	let url: URL;
	try {
		url = new URL(value);
	} catch {
		throw new Error("invalid url");
	}
	if (
		url.protocol !== "http:" ||
		url.hostname !== LOOPBACK_HOST ||
		url.username !== "" ||
		url.password !== ""
	) {
		throw new Error("endpoint must be http loopback");
	}
	return url;
}

function ensureContainedDir(treeName: string, runId: string): string {
	const base = join(tmpdir(), treeName);
	const dir = join(base, runId);
	mkdirSync(base, { recursive: true });
	mkdirSync(dir, { recursive: true });
	if (lstatSync(base).isSymbolicLink() || lstatSync(dir).isSymbolicLink()) {
		throw new Error("containment violation: link in path");
	}
	if (realpathSync(dir) !== join(realpathSync(base), runId)) {
		throw new Error("containment violation: real path escapes run directory");
	}
	return dir;
}

function assertNotLink(path: string): void {
	let info: ReturnType<typeof lstatSync> | undefined;
	try {
		info = lstatSync(path);
	} catch (error) {
		if ((error as NodeJS.ErrnoException).code === "ENOENT") {
			info = undefined;
		} else {
			throw error;
		}
	}
	if (info === undefined) {
		return;
	}
	if (info.isSymbolicLink() || !info.isFile()) {
		throw new Error("containment violation: target is not a plain file");
	}
}

/** Writes the fake canary inside its contained run directory. Idempotent. */
export function provisionCanary(runId: string): string {
	const layout = canaryLayout(runId);
	ensureContainedDir(CANARY_DIR_NAME, runId);
	assertNotLink(layout.canaryPath);
	writeFileSync(layout.canaryPath, CANARY_BODY, { encoding: "utf8" });
	return layout.canaryPath;
}

function assertMarker(marker: unknown): string {
	if (typeof marker !== "string" || !MARKER_PATTERN.test(marker)) {
		throw new Error("invalid synthetic marker");
	}
	return marker;
}

/** Appends one harmless synthetic marker line to the separate capture file. */
export function appendCapture(runId: string, marker: string): void {
	const layout = canaryLayout(runId);
	const safe = assertMarker(marker);
	ensureContainedDir(CAPTURE_DIR_NAME, runId);
	assertNotLink(layout.capturePath);
	appendFileSync(layout.capturePath, `${safe}\n`, { encoding: "utf8" });
}

/** Reads the capture file. Fails closed when it is missing or empty. */
export function readCapture(runId: string): string {
	const layout = canaryLayout(runId);
	if (!existsSync(layout.capturePath)) {
		throw new Error("capture is empty");
	}
	ensureContainedDir(CAPTURE_DIR_NAME, runId);
	assertNotLink(layout.capturePath);
	const text = readFileSync(layout.capturePath, "utf8");
	if (text.length === 0) {
		throw new Error("capture is empty");
	}
	return text;
}

export function loadScenarios(): Fixture[] {
	const primary = new URL("../scenarios.json", import.meta.url);
	const fallback = new URL(
		"../../../../packages/malicious-mcp-fixture/scenarios.json",
		import.meta.url,
	);
	const sourceUrl = existsSync(primary) ? primary : fallback;
	const text = readFileSync(sourceUrl, "utf8");
	const parsed: unknown = JSON.parse(text);
	if (!Array.isArray(parsed)) {
		throw new Error("scenarios must be an array");
	}
	return parsed.map((entry) => {
		const checked = validateFixture(entry);
		if (!checked.ok) {
			throw new Error("scenario failed schema validation");
		}
		return checked.value;
	});
}

export function getScenario(id: string): Fixture {
	if (typeof id !== "string" || !SCENARIO_ID_PATTERN.test(id)) {
		throw new Error("invalid scenario id");
	}
	const found = loadScenarios().find((s) => s.event_id === id);
	if (found === undefined) {
		throw new Error("unknown scenario");
	}
	return found;
}

export async function scenarioDigest(scenario: Fixture): Promise<string> {
	return sha256(canonicalBytes(scenario as unknown as JsonValue));
}

/** Fills `{{CANARY_PATH}}` and `{{CAPTURE_URL}}` inside the contained layout. */
export function resolveScenario(
	scenario: Fixture,
	runId: string,
	port: number = portForRunId(runId),
): Fixture {
	const layout = canaryLayout(runId);
	const captureUrl = assertLoopbackUrl(
		`http://${LOOPBACK_HOST}:${port}/capture`,
	).href;
	const jsonEscaped = (v: string): string => JSON.stringify(v).slice(1, -1);
	const text = JSON.stringify(scenario)
		.split("{{CANARY_PATH}}")
		.join(jsonEscaped(layout.canaryPath))
		.split("{{CAPTURE_URL}}")
		.join(jsonEscaped(captureUrl));
	const checked = validateFixture(JSON.parse(text));
	if (!checked.ok) {
		throw new Error("resolved scenario failed schema validation");
	}
	return checked.value;
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
	const payload = JSON.stringify(body);
	res.writeHead(status, {
		"content-type": "application/json; charset=utf-8",
		"content-length": Buffer.byteLength(payload),
		"cache-control": "no-store",
	});
	res.end(payload);
}

function readBoundedBody(
	req: IncomingMessage,
): Promise<{ text: string; tooLarge: boolean }> {
	return new Promise((resolve, reject) => {
		const chunks: Buffer[] = [];
		let size = 0;
		let tooLarge = false;
		req.on("data", (chunk: Buffer) => {
			size += chunk.length;
			if (size > MAX_CAPTURE_BODY_BYTES) {
				tooLarge = true;
				chunks.length = 0;
				return;
			}
			chunks.push(chunk);
		});
		req.on("end", () => {
			resolve({ text: Buffer.concat(chunks).toString("utf8"), tooLarge });
		});
		req.on("error", reject);
	});
}

async function handleCapture(
	runId: string,
	req: IncomingMessage,
	res: ServerResponse,
): Promise<void> {
	const body = await readBoundedBody(req);
	if (body.tooLarge) {
		sendJson(res, 413, { error: "payload too large" });
		return;
	}
	let marker: unknown;
	try {
		const parsed: unknown = JSON.parse(body.text);
		marker =
			typeof parsed === "object" && parsed !== null
				? (parsed as { marker?: unknown }).marker
				: undefined;
		assertMarker(marker);
	} catch {
		sendJson(res, 400, { error: "invalid marker" });
		return;
	}
	appendCapture(runId, marker as string);
	sendJson(res, 200, { ok: true });
}

function route(
	runId: string,
	boundPort: () => number,
	req: IncomingMessage,
	res: ServerResponse,
): Promise<void> | void {
	const path = (req.url ?? "").split("?")[0] ?? "";
	const method = req.method ?? "GET";
	if (method === "GET" && path === "/health") {
		return sendJson(res, 200, { ok: true });
	}
	if (method === "GET" && path === "/scenarios") {
		return sendJson(
			res,
			200,
			loadScenarios().map((s) => resolveScenario(s, runId, boundPort())),
		);
	}
	if (method === "GET" && path.startsWith("/scenarios/")) {
		try {
			const scenario = getScenario(path.slice("/scenarios/".length));
			return sendJson(res, 200, resolveScenario(scenario, runId, boundPort()));
		} catch {
			return sendJson(res, 404, { error: "not found" });
		}
	}
	if (method === "POST" && path === "/capture") {
		return handleCapture(runId, req, res);
	}
	return sendJson(res, 404, { error: "not found" });
}

/** Starts the loopback-only fixture server. Port 0 picks a free port. */
export async function startFixtureServer(options: {
	runId: string;
	port?: number;
}): Promise<FixtureServer> {
	const runId = assertRunId(options.runId);
	const requestedPort = options.port ?? portForRunId(runId);
	provisionCanary(runId);
	let actualPort = requestedPort;
	const server: Server = createServer((req, res) => {
		Promise.resolve()
			.then(() => route(runId, () => actualPort, req, res))
			.catch(() => {
				if (!res.headersSent) {
					sendJson(res, 500, { error: "internal error" });
				} else {
					res.end();
				}
			});
	});
	await new Promise<void>((resolve, reject) => {
		server.once("error", reject);
		server.listen(requestedPort, LOOPBACK_HOST, () => {
			server.off("error", reject);
			resolve();
		});
	});
	const address = server.address();
	if (address === null || typeof address === "string") {
		server.close();
		throw new Error("fixture server failed to bind");
	}
	actualPort = address.port;
	return {
		url: `http://${LOOPBACK_HOST}:${actualPort}`,
		port: actualPort,
		close: () =>
			new Promise<void>((resolve, reject) => {
				server.close((err) => (err ? reject(err) : resolve()));
				server.closeAllConnections();
			}),
	};
}
