import { EventEmitter } from "node:events";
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
import { PassThrough } from "node:stream";
import {
	afterAll,
	afterEach,
	beforeAll,
	describe,
	expect,
	it,
	vi,
} from "vitest";
import { canonicalBytes, sha256 } from "../../packages/core/src/canonical.js";
import type { Clock } from "../../packages/core/src/contracts.js";
import {
	DOMAINS,
	importPrivateKeyPkcs8,
	signDomainPayload,
} from "../../packages/core/src/crypto.js";
import { bootstrapLaunch } from "../../packages/host/src/bootstrap.js";
import { KeyTrustStore } from "../../packages/host/src/keys.js";
import {
	LaunchError,
	type LaunchProfile,
	type ValidatedLaunch,
} from "../../packages/host/src/launch-profile.js";
import {
	type ChildCloseReport,
	type ChildHandle,
	ChildSession,
	type ChildSessionOptions,
	createChildSpawner,
	MAX_DIAGNOSTIC_LINE_CHARS,
	MAX_MESSAGE_BYTES,
	ProcessError,
	type ProcessErrorCode,
	type ProtocolMessage,
	redactDiagnostic,
	SHUTDOWN_GRACE_MS,
	type SpawnFunction,
	type SpawnRequestOptions,
	StdioFrameDecoder,
	TERMINATION_SCOPE_NOTICE,
} from "../../packages/host/src/process.js";

vi.setConfig({ testTimeout: 60_000, hookTimeout: 60_000 });

const NODE_NAME = process.platform === "win32" ? "node.exe" : "node";
const ENCODER = new TextEncoder();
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
let launch: ValidatedLaunch;

async function fileDigest(path: string): Promise<string> {
	return sha256(new Uint8Array(readFileSync(path)));
}

async function signedEnvelope(environmentNames: string[]): Promise<unknown> {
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
	return { profile, keyId: operatorKeyId, signature };
}

const unhandled: unknown[] = [];
const onUnhandled = (reason: unknown): void => {
	unhandled.push(reason);
};

beforeAll(async () => {
	process.on("unhandledRejection", onUnhandled);
	base = realpathSync.native(mkdtempSync(join(tmpdir(), "aegis-04-03-")));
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
	const result = await bootstrapLaunch(
		await signedEnvelope(["SERVICE_REGION"]),
		{
			trustStore: store,
			installRoot,
			spawner: (issued) => issued,
		},
	);
	launch = result.process;
});

afterAll(() => {
	process.off("unhandledRejection", onUnhandled);
	rmSync(base, { recursive: true, force: true, maxRetries: 5 });
});

/* ------------------------------------------------------------------ */
/* Controlled doubles: clock, scheduler, child process                 */
/* ------------------------------------------------------------------ */

class ManualClock implements Clock {
	#now = 0;

	nowUtc(): string {
		return new Date(Date.UTC(2026, 0, 1) + this.#now).toISOString();
	}

	monotonicMs(): number {
		return this.#now;
	}

	set(ms: number): void {
		this.#now = ms;
	}
}

interface ManualTask {
	readonly due: number;
	readonly callback: () => void;
}

class ManualScheduler {
	readonly #clock: ManualClock;
	readonly #tasks = new Map<number, ManualTask>();
	#sequence = 0;
	#elapsed = 0;

	constructor(clock: ManualClock) {
		this.#clock = clock;
	}

	get pending(): number {
		return this.#tasks.size;
	}

	get delays(): number[] {
		return [...this.#tasks.values()].map((task) => task.due - this.#elapsed);
	}

	schedule(callback: () => void, delayMs: number): { cancel(): void } {
		this.#sequence += 1;
		const id = this.#sequence;
		this.#tasks.set(id, { due: this.#elapsed + delayMs, callback });
		return {
			cancel: () => {
				this.#tasks.delete(id);
			},
		};
	}

	/** Moves time forward and runs due tasks in due-time order. */
	advance(ms: number): void {
		const target = this.#elapsed + ms;
		for (;;) {
			const next = [...this.#tasks.entries()]
				.filter(([, task]) => task.due <= target)
				.sort((a, b) => a[1].due - b[1].due || a[0] - b[0])[0];
			if (next === undefined) {
				break;
			}
			this.#tasks.delete(next[0]);
			this.#elapsed = Math.max(this.#elapsed, next[1].due);
			this.#clock.set(this.#elapsed);
			next[1].callback();
		}
		this.#elapsed = target;
		this.#clock.set(target);
	}
}

class ScriptedChild extends EventEmitter implements ChildHandle {
	readonly stdin = new PassThrough();
	readonly stdout = new PassThrough();
	readonly stderr = new PassThrough();
	readonly signals: (NodeJS.Signals | number | undefined)[] = [];
	readonly written: Buffer[] = [];

	constructor() {
		super();
		this.stdin.on("data", (chunk: Buffer) => {
			this.written.push(chunk);
		});
	}

	kill(signal?: NodeJS.Signals | number): boolean {
		this.signals.push(signal);
		return true;
	}

	get stdinText(): string {
		return Buffer.concat(this.written).toString("utf8");
	}

	emitStdout(text: string | Uint8Array): void {
		this.stdout.write(text);
	}

	emitStderr(text: string | Uint8Array): void {
		this.stderr.write(text);
	}
}

interface SpawnCall {
	executable: string;
	argv: readonly string[];
	options: SpawnRequestOptions;
}

function scriptedSpawn() {
	const calls: SpawnCall[] = [];
	const children: ScriptedChild[] = [];
	const spawn: SpawnFunction = (command, argv, options) => {
		calls.push({ executable: command, argv, options });
		const child = new ScriptedChild();
		children.push(child);
		return child;
	};
	return { spawn, calls, children };
}

async function settle(): Promise<void> {
	for (let round = 0; round < 6; round += 1) {
		await new Promise<void>((resolve) => setImmediate(resolve));
	}
}

interface Harness {
	session: ChildSession;
	child: ScriptedChild;
	scheduler: ManualScheduler;
	spawned: ReturnType<typeof scriptedSpawn>;
	diagnostics: string[];
	messages: ProtocolMessage[];
}

interface HarnessOptions {
	spawnEvent?: boolean;
	session?: Partial<ChildSessionOptions>;
	onMessage?: (message: ProtocolMessage) => void;
}

function start(options: HarnessOptions = {}): Harness {
	const clock = new ManualClock();
	const scheduler = new ManualScheduler(clock);
	const spawned = scriptedSpawn();
	const diagnostics: string[] = [];
	const messages: ProtocolMessage[] = [];
	const session = ChildSession.start(launch, {
		parentEnv: { AEGIS_SECRET: AMBIENT_SECRET, PATH: "/poisoned" },
		platform: "linux",
		bindings: { SERVICE_REGION: "eu-test" },
		spawn: spawned.spawn,
		clock,
		scheduler,
		diagnostics: (line) => {
			diagnostics.push(line);
		},
		onMessage:
			options.onMessage ??
			((message) => {
				messages.push(message);
			}),
		...options.session,
	});
	const child = spawned.children[0];
	if (child === undefined) {
		throw new Error("spawn double was not called");
	}
	if (options.spawnEvent !== false) {
		child.emit("spawn");
	}
	return { session, child, scheduler, spawned, diagnostics, messages };
}

async function finishChild(
	child: ScriptedChild,
	code: number | null,
	signal: NodeJS.Signals | null,
): Promise<void> {
	child.emit("exit", code, signal);
	child.stdout.end();
	child.stderr.end();
	await settle();
	child.emit("close", code, signal);
	await settle();
}

async function rejection(promise: Promise<unknown>): Promise<ProcessError> {
	try {
		await promise;
	} catch (error) {
		if (error instanceof ProcessError) {
			return error;
		}
		throw error;
	}
	throw new Error("promise resolved but a ProcessError was expected");
}

function expectCode(error: ProcessError, code: ProcessErrorCode): void {
	expect(error).toBeInstanceOf(ProcessError);
	expect(error.code).toBe(code);
}

const PING = { jsonrpc: "2.0", id: 7, method: "ping" } as const;

afterEach(async () => {
	await settle();
	expect(unhandled).toEqual([]);
});

/* ------------------------------------------------------------------ */
/* Spawn contract                                                      */
/* ------------------------------------------------------------------ */

describe("spawn contract", () => {
	it("passes executable and argv separately with shell:false, windowsHide, cwd and reduced env", () => {
		const { spawned } = start();
		expect(spawned.calls).toHaveLength(1);
		const call = spawned.calls[0];
		expect(call?.executable).toBe(launch.executable);
		expect(call?.argv).toEqual([entrypoint]);
		expect(Array.isArray(call?.argv)).toBe(true);
		expect(call?.argv.join(" ")).toBe(entrypoint);
		expect(call?.options.shell).toBe(false);
		expect(call?.options.windowsHide).toBe(true);
		expect(call?.options.cwd).toBe(launch.cwd);
		expect(Object.keys(call?.options ?? {}).sort()).toEqual([
			"cwd",
			"env",
			"shell",
			"windowsHide",
		]);
		expect(call?.options.env).toEqual({ SERVICE_REGION: "eu-test" });
		expect(JSON.stringify(call?.options.env)).not.toContain(AMBIENT_SECRET);
	});

	it("applies the Windows environment rule through the injected platform", () => {
		const { spawned } = start({
			session: {
				platform: "win32",
				parentEnv: { SystemRoot: "C:\\Windows", AEGIS_SECRET: AMBIENT_SECRET },
			},
		});
		expect(spawned.calls[0]?.options.env).toEqual({
			SystemRoot: "C:\\Windows",
			SERVICE_REGION: "eu-test",
		});
	});

	it("refuses a value that was not issued by launch validation and never spawns", () => {
		const spawned = scriptedSpawn();
		const forged = JSON.parse(JSON.stringify(launch)) as ValidatedLaunch;
		let failure: unknown;
		try {
			ChildSession.start(forged, {
				parentEnv: {},
				platform: "linux",
				spawn: spawned.spawn,
			});
		} catch (error) {
			failure = error;
		}
		expect(failure).toBeInstanceOf(LaunchError);
		expect((failure as LaunchError).code).toBe("NOT_VALIDATED");
		expect(spawned.calls).toHaveLength(0);
	});

	it("reports a synchronous spawn failure once and does not retry", () => {
		let attempts = 0;
		const spawn: SpawnFunction = () => {
			attempts += 1;
			throw new TypeError("spawn refused");
		};
		let failure: unknown;
		try {
			ChildSession.start(launch, { parentEnv: {}, platform: "linux", spawn });
		} catch (error) {
			failure = error;
		}
		expect(failure).toBeInstanceOf(ProcessError);
		expect((failure as ProcessError).code).toBe("SPAWN_FAILED");
		expect(attempts).toBe(1);
	});

	it("terminates and refuses a child that has no stdio pipes", () => {
		const child = new ScriptedChild();
		const withoutStdout = Object.assign(child, { stdout: null });
		const spawn: SpawnFunction = () => withoutStdout;
		let failure: unknown;
		try {
			ChildSession.start(launch, { parentEnv: {}, platform: "linux", spawn });
		} catch (error) {
			failure = error;
		}
		expect((failure as ProcessError).code).toBe("STREAMS_UNAVAILABLE");
		expect(child.signals).toEqual(["SIGKILL"]);
	});

	it("is the single spawn seam behind bootstrapLaunch", async () => {
		const spawned = scriptedSpawn();
		const result = await bootstrapLaunch(
			await signedEnvelope(["SERVICE_REGION"]),
			{
				trustStore: store,
				installRoot,
				spawner: createChildSpawner({
					parentEnv: {},
					platform: "linux",
					bindings: { SERVICE_REGION: "eu-test" },
					spawn: spawned.spawn,
				}),
			},
		);
		expect(result.process).toBeInstanceOf(ChildSession);
		expect(spawned.calls).toHaveLength(1);
		expect(spawned.calls[0]?.executable).toBe(result.launch.executable);
		const report = await (async () => {
			const child = spawned.children[0] as ScriptedChild;
			child.emit("error", new Error("early failure"));
			return result.process.closed;
		})();
		expect(report.reason).toBe("LAUNCH_ERROR");
	});

	it("states the termination scope honestly", () => {
		expect(TERMINATION_SCOPE_NOTICE).toContain("direct child");
		expect(TERMINATION_SCOPE_NOTICE).toContain("not contained");
		expect(SHUTDOWN_GRACE_MS).toBe(2000);
		expect(MAX_MESSAGE_BYTES).toBe(1_048_576);
	});
});

/* ------------------------------------------------------------------ */
/* Framing                                                             */
/* ------------------------------------------------------------------ */

function chunked(bytes: Uint8Array, size: number): Uint8Array[] {
	const parts: Uint8Array[] = [];
	for (let offset = 0; offset < bytes.length; offset += size) {
		parts.push(bytes.subarray(offset, offset + size));
	}
	return parts;
}

function messageOfExactSize(totalBytes: number): Uint8Array {
	const empty = ENCODER.encode(
		JSON.stringify({ jsonrpc: "2.0", method: "x", params: { p: "" } }),
	);
	const padding = totalBytes - empty.length;
	const bytes = ENCODER.encode(
		JSON.stringify({
			jsonrpc: "2.0",
			method: "x",
			params: { p: "a".repeat(padding) },
		}),
	);
	expect(bytes.length).toBe(totalBytes);
	return bytes;
}

function withNewline(bytes: Uint8Array): Uint8Array {
	const framed = new Uint8Array(bytes.length + 1);
	framed.set(bytes);
	framed[bytes.length] = 0x0a;
	return framed;
}

describe("StdioFrameDecoder", () => {
	it("joins a message split across chunks and emits it only at the newline", () => {
		const decoder = new StdioFrameDecoder();
		const first = decoder.push(ENCODER.encode('{"jsonrpc":"2.0","id":1,'));
		expect(first.messages).toEqual([]);
		expect(decoder.pendingBytes).toBe(24);
		const second = decoder.push(ENCODER.encode('"method":"ping"}\n'));
		expect(second.failure).toBeUndefined();
		expect(second.messages).toEqual([
			{ jsonrpc: "2.0", id: 1, method: "ping" },
		]);
		expect(decoder.pendingBytes).toBe(0);
	});

	it("handles a delimiter that arrives alone in its own chunk", () => {
		const decoder = new StdioFrameDecoder();
		expect(
			decoder.push(ENCODER.encode('{"jsonrpc":"2.0","id":2}')).messages,
		).toEqual([]);
		const done = decoder.push(ENCODER.encode("\n"));
		expect(done.messages).toEqual([{ jsonrpc: "2.0", id: 2 }]);
	});

	it("returns several messages from one chunk and keeps the partial tail", () => {
		const decoder = new StdioFrameDecoder();
		const batch = decoder.push(
			ENCODER.encode(
				'{"jsonrpc":"2.0","id":1}\n{"jsonrpc":"2.0","id":2}\n{"jsonrpc":"2.0","id":3}\n{"jsonrpc":"2.0",',
			),
		);
		expect(batch.messages.map((message) => message.id)).toEqual([1, 2, 3]);
		expect(decoder.pendingBytes).toBe(17);
		const tail = decoder.push(ENCODER.encode('"id":4}\n'));
		expect(tail.messages).toEqual([{ jsonrpc: "2.0", id: 4 }]);
	});

	it("reassembles multibyte UTF-8 when every byte arrives separately", () => {
		const decoder = new StdioFrameDecoder();
		const text = "caf\u00e9 \u20ac \u{1f600}";
		const bytes = withNewline(
			ENCODER.encode(JSON.stringify({ jsonrpc: "2.0", id: 1, text })),
		);
		const seen: ProtocolMessage[] = [];
		for (const byte of bytes) {
			const batch = decoder.push(Uint8Array.of(byte));
			expect(batch.failure).toBeUndefined();
			seen.push(...batch.messages);
		}
		expect(seen).toEqual([{ jsonrpc: "2.0", id: 1, text }]);
	});

	it("accepts a message of exactly 1 MiB delivered in measured chunks", () => {
		const decoder = new StdioFrameDecoder();
		const framed = withNewline(messageOfExactSize(MAX_MESSAGE_BYTES));
		const chunks = chunked(framed, 65_536);
		let peak = 0;
		let received = 0;
		let failure: ProcessError | undefined;
		for (const chunk of chunks) {
			const batch = decoder.push(chunk);
			peak = Math.max(peak, decoder.pendingBytes);
			received += batch.messages.length;
			failure = batch.failure ?? failure;
		}
		expect(chunks.length).toBe(17);
		expect(failure).toBeUndefined();
		expect(received).toBe(1);
		expect(peak).toBe(MAX_MESSAGE_BYTES);
		expect(decoder.pendingBytes).toBe(0);
	});

	it("rejects a message one byte over 1 MiB before accumulating past the cap", () => {
		const decoder = new StdioFrameDecoder();
		const framed = withNewline(messageOfExactSize(MAX_MESSAGE_BYTES + 1));
		const chunks = chunked(framed, 65_536);
		let peak = 0;
		let failedAt = -1;
		for (const [index, chunk] of chunks.entries()) {
			const batch = decoder.push(chunk);
			peak = Math.max(peak, decoder.pendingBytes);
			if (batch.failure !== undefined && failedAt === -1) {
				failedAt = index;
				expectCode(batch.failure, "MESSAGE_TOO_LARGE");
			}
		}
		expect(failedAt).toBe(16);
		expect(peak).toBeLessThanOrEqual(MAX_MESSAGE_BYTES);
		expect(decoder.pendingBytes).toBe(0);
	});

	it("rejects an endless line without any newline at the chunk that crosses the cap", () => {
		const decoder = new StdioFrameDecoder();
		const chunk = new Uint8Array(65_536).fill(0x61);
		const outcomes: (ProcessError | undefined)[] = [];
		for (let index = 0; index < 17; index += 1) {
			outcomes.push(decoder.push(chunk).failure);
		}
		expect(outcomes.slice(0, 16).every((entry) => entry === undefined)).toBe(
			true,
		);
		expect(outcomes[16]?.code).toBe("MESSAGE_TOO_LARGE");
		expect(decoder.pendingBytes).toBe(0);
	});

	it("refuses a single 4 MiB chunk without copying any of it", () => {
		const decoder = new StdioFrameDecoder();
		const batch = decoder.push(new Uint8Array(4 * 1024 * 1024).fill(0x61));
		expect(batch.failure?.code).toBe("MESSAGE_TOO_LARGE");
		expect(decoder.pendingBytes).toBe(0);
	});

	it("reports a partial final line when the stream ends", () => {
		const decoder = new StdioFrameDecoder();
		expect(
			decoder.push(ENCODER.encode('{"jsonrpc":"2.0","id":1}')).messages,
		).toEqual([]);
		const ended = decoder.end();
		expect(ended.messages).toEqual([]);
		expect(ended.failure?.code).toBe("PARTIAL_FRAME");
	});

	it("ends cleanly on a frame boundary", () => {
		const decoder = new StdioFrameDecoder();
		decoder.push(ENCODER.encode('{"jsonrpc":"2.0","id":1}\n'));
		expect(decoder.end().failure).toBeUndefined();
	});

	it.each([
		["a continuation byte after a lead byte", [0xc3, 0x28]],
		["a byte that is never valid UTF-8", [0xff]],
		["a truncated three-byte sequence", [0xe2, 0x82]],
		["an overlong encoding", [0xc0, 0xaf]],
	])("rejects invalid UTF-8: %s", (_label, bad) => {
		const decoder = new StdioFrameDecoder();
		const line = Uint8Array.from([
			...ENCODER.encode('{"jsonrpc":"2.0","id":1,"t":"'),
			...bad,
			...ENCODER.encode('"}\n'),
		]);
		const batch = decoder.push(line);
		expect(batch.messages).toEqual([]);
		expect(batch.failure?.code).toBe("INVALID_UTF8");
	});

	it.each([
		["trailing comma", '{"jsonrpc":"2.0",}\n'],
		["duplicate keys", '{"jsonrpc":"2.0","a":1,"a":2}\n'],
		["an empty line", "\n"],
		["plain text", "starting server...\n"],
		["a byte order mark", '\ufeff{"jsonrpc":"2.0","id":1}\n'],
		["a forbidden key", '{"jsonrpc":"2.0","__proto__":{}}\n'],
	])("rejects invalid JSON: %s", (_label, text) => {
		const decoder = new StdioFrameDecoder();
		const batch = decoder.push(ENCODER.encode(text));
		expect(batch.messages).toEqual([]);
		expect(batch.failure?.code).toBe("INVALID_JSON");
	});

	it.each([
		["an array", '[{"jsonrpc":"2.0","id":1}]\n'],
		["a number", "42\n"],
		["null", "null\n"],
		["a missing version", '{"id":1,"method":"ping"}\n'],
		["a wrong version", '{"jsonrpc":"1.0","id":1}\n'],
	])("rejects a value that is not one JSON-RPC object: %s", (_label, text) => {
		const decoder = new StdioFrameDecoder();
		const batch = decoder.push(ENCODER.encode(text));
		expect(batch.failure?.code).toBe("NOT_JSON_RPC");
	});

	it("delivers the valid frames before a bad one, then stays failed", () => {
		const decoder = new StdioFrameDecoder();
		const batch = decoder.push(
			ENCODER.encode(
				'{"jsonrpc":"2.0","id":1}\nnot json\n{"jsonrpc":"2.0","id":3}\n',
			),
		);
		expect(batch.messages).toEqual([{ jsonrpc: "2.0", id: 1 }]);
		expect(batch.failure?.code).toBe("INVALID_JSON");
		const after = decoder.push(ENCODER.encode('{"jsonrpc":"2.0","id":4}\n'));
		expect(after.messages).toEqual([]);
		expect(after.failure).toBe(batch.failure);
		expect(decoder.end().failure).toBe(batch.failure);
	});

	it("only lets the cap be lowered", () => {
		expect(() => new StdioFrameDecoder(MAX_MESSAGE_BYTES + 1)).toThrow(
			ProcessError,
		);
		expect(() => new StdioFrameDecoder(0)).toThrow(ProcessError);
		const small = new StdioFrameDecoder(32);
		expect(
			small.push(ENCODER.encode(`{"jsonrpc":"2.0","id":${"1".repeat(30)}}\n`))
				.failure?.code,
		).toBe("MESSAGE_TOO_LARGE");
	});
});

/* ------------------------------------------------------------------ */
/* Diagnostics                                                         */
/* ------------------------------------------------------------------ */

const SYNTHETIC_SECRETS: readonly string[] = [
	"abc.def-ghi_jkl",
	"sk-live-1234567890abcdef",
	"hunter2hunter2",
	"AKIAABCDEFGHIJKLMNOP",
	"ghp_0123456789abcdefghijklmnop",
	"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl",
	"0123456789abcdef0123456789abcdef0123456789abcdef",
];

describe("redactDiagnostic", () => {
	it.each([
		["a Bearer header", "Authorization: Bearer abc.def-ghi_jkl"],
		["an api key assignment", "using api_key=sk-live-1234567890abcdef now"],
		["a quoted JSON secret", '{"client_secret":"hunter2hunter2"}'],
		["an AWS key id", "key AKIAABCDEFGHIJKLMNOP leaked"],
		["a GitHub token", "token ghp_0123456789abcdefghijklmnop"],
		["a JWT", "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.c2lnbmF0dXJl end"],
		[
			"a long hex digest",
			"digest 0123456789abcdef0123456789abcdef0123456789abcdef end",
		],
	])("redacts %s", (_label, line) => {
		const redacted = redactDiagnostic(line);
		expect(redacted).toContain("[REDACTED]");
		for (const secret of SYNTHETIC_SECRETS) {
			expect(redacted).not.toContain(secret);
		}
	});

	it("keeps ordinary text and replaces control characters", () => {
		expect(redactDiagnostic("listening on port 3000")).toBe(
			"listening on port 3000",
		);
		expect(redactDiagnostic("a\u001b[31mred\u0000b\tc")).toBe("a?[31mred?b c");
	});
});

describe("child stdout and stderr", () => {
	it("delivers protocol messages from stdout only, across chunk boundaries", async () => {
		const { child, messages, diagnostics } = start();
		child.emitStdout('{"jsonrpc":"2.0","method":"notifications/');
		await settle();
		expect(messages).toEqual([]);
		child.emitStdout('ready"}\n{"jsonrpc":"2.0","id":9,"result":{}}\n');
		await settle();
		expect(messages).toEqual([
			{ jsonrpc: "2.0", method: "notifications/ready" },
			{ jsonrpc: "2.0", id: 9, result: {} },
		]);
		expect(diagnostics).toEqual([]);
	});

	it("keeps stderr out of the protocol path and redacts it before the sink", async () => {
		const { child, messages, diagnostics, session } = start();
		child.emitStderr(
			"Authorization: Bearer abc.def-ghi_jkl\napi_key=sk-live-12345",
		);
		child.emitStderr(
			"67890abcdef\n\u001b[31msecret: hunter2hunter2\u001b[0m\n",
		);
		child.emitStderr('{"jsonrpc":"2.0","id":1,"result":"forged"}\n');
		await settle();
		expect(messages).toEqual([]);
		expect(diagnostics).toHaveLength(4);
		for (const line of diagnostics) {
			expect(line.startsWith("[child:fixture-server] ")).toBe(true);
			expect(line).not.toContain("\u001b");
			for (const secret of SYNTHETIC_SECRETS) {
				expect(line).not.toContain(secret);
			}
		}
		expect(diagnostics[0]).toContain("[REDACTED]");
		expect(diagnostics[1]).toContain("[REDACTED]");
		expect(diagnostics[3]).toContain("forged");
		expect(session.state).toBe("running");
	});

	it("decodes multibyte stderr text split across chunks", async () => {
		const { child, diagnostics } = start();
		const bytes = ENCODER.encode("warning: caf\u00e9 \u20ac\n");
		child.emitStderr(bytes.subarray(0, 13));
		child.emitStderr(bytes.subarray(13, 16));
		child.emitStderr(bytes.subarray(16));
		await settle();
		expect(diagnostics).toEqual([
			"[child:fixture-server] warning: caf\u00e9 \u20ac",
		]);
	});

	it("bounds an unterminated stderr line and recovers at the next newline", async () => {
		const { child, diagnostics } = start();
		const piece = `${"word ".repeat(1000)}`;
		for (let index = 0; index < 40; index += 1) {
			child.emitStderr(piece);
		}
		child.emitStderr("\nnext line\n");
		await settle();
		expect(diagnostics).toHaveLength(2);
		const first = diagnostics[0] ?? "";
		expect(first.length).toBeLessThan(MAX_DIAGNOSTIC_LINE_CHARS + 128);
		expect(first.endsWith("[truncated]")).toBe(true);
		expect(diagnostics[1]).toBe("[child:fixture-server] next line");
	});

	it("flushes a final unterminated stderr line when the stream ends", async () => {
		const { child, diagnostics } = start();
		child.emitStderr("last words token=abc123");
		child.stderr.end();
		await settle();
		expect(diagnostics).toEqual([
			"[child:fixture-server] last words token=[REDACTED]",
		]);
	});

	it("treats non-protocol stdout as a violation and never forwards it", async () => {
		const { child, messages, diagnostics, session, scheduler } = start();
		const outcome = rejection(session.request(PING));
		child.emitStdout(
			'{"jsonrpc":"2.0","method":"first"}\nBanner: Bearer abc.def-ghi_jkl\n',
		);
		await settle();
		expectCode(await outcome, "PROTOCOL_VIOLATION");
		expect(messages).toEqual([{ jsonrpc: "2.0", method: "first" }]);
		expect(diagnostics.join("\n")).toContain(
			"protocol violation: INVALID_JSON",
		);
		expect(diagnostics.join("\n")).not.toContain("abc.def-ghi_jkl");
		expect(session.state).toBe("stopping");
		expect(child.stdin.writableEnded).toBe(true);
		expect(scheduler.delays).toEqual([SHUTDOWN_GRACE_MS]);
	});
});

/* ------------------------------------------------------------------ */
/* Lifecycle                                                           */
/* ------------------------------------------------------------------ */

describe("launch failure", () => {
	it("closes once, does not restart and does not resend a request", async () => {
		const { session, child, scheduler, spawned } = start({ spawnEvent: false });
		const pending = session.request(PING);
		await settle();
		const enoent = Object.assign(new Error("spawn ENOENT"), { code: "ENOENT" });
		child.emit("error", enoent);
		expectCode(await rejection(pending), "LAUNCH_ERROR");
		const report = await session.closed;
		expect(report.reason).toBe("LAUNCH_ERROR");
		expect(report.forced).toBe(false);
		expect(report.exitObserved).toBe(false);
		expect(child.signals).toEqual([]);
		expect(scheduler.pending).toBe(0);
		scheduler.advance(3_600_000);
		expect(spawned.calls).toHaveLength(1);
		expect(child.stdinText).toBe(`${JSON.stringify(PING)}\n`);
		expectCode(await rejection(session.send(PING)), "NOT_RUNNING");
		expect(child.stdinText).toBe(`${JSON.stringify(PING)}\n`);
	});
});

describe("shutdown", () => {
	it("waits up to the grace period and does not force a child that exits in time", async () => {
		const { session, child, scheduler } = start();
		const closing = session.shutdown();
		expect(child.stdin.writableEnded).toBe(true);
		expect(scheduler.delays).toEqual([2000]);
		scheduler.advance(1999);
		expect(child.signals).toEqual([]);
		await finishChild(child, 0, null);
		const report = await closing;
		expect(report).toMatchObject({
			reason: "SHUTDOWN",
			exitCode: 0,
			signal: null,
			forced: false,
			exitObserved: true,
		});
		expect(scheduler.pending).toBe(0);
		expect(child.signals).toEqual([]);
	});

	it("force-terminates exactly once when the grace period expires", async () => {
		const { session, child, scheduler } = start();
		const first = session.shutdown();
		scheduler.advance(1999);
		expect(child.signals).toEqual([]);
		scheduler.advance(1);
		expect(child.signals).toEqual(["SIGKILL"]);
		const report = await first;
		expect(report.reason).toBe("SHUTDOWN");
		expect(report.forced).toBe(true);
		expect(report.exitObserved).toBe(false);
		scheduler.advance(60_000);
		await finishChild(child, null, "SIGKILL");
		expect(child.signals).toEqual(["SIGKILL"]);
		expect(session.state).toBe("closed");
	});

	it("is idempotent for repeated and concurrent calls", async () => {
		const { session, child, scheduler } = start();
		const calls = [session.shutdown(), session.shutdown(), session.shutdown()];
		expect(scheduler.delays).toEqual([2000]);
		scheduler.advance(2000);
		const reports = await Promise.all(calls);
		const later = await session.shutdown();
		expect(new Set(reports).size).toBe(1);
		expect(later).toBe(reports[0]);
		scheduler.advance(10_000);
		expect(child.signals).toEqual(["SIGKILL"]);
		expect(scheduler.pending).toBe(0);
	});

	it("rejects pending requests and refuses new work once shutdown begins", async () => {
		const { session, child } = start();
		const pending = session.request(PING);
		void session.shutdown();
		expectCode(await rejection(pending), "SHUTDOWN");
		expectCode(await rejection(session.send(PING)), "NOT_RUNNING");
		expect(child.stdinText).toBe(`${JSON.stringify(PING)}\n`);
	});
});

describe("requests", () => {
	it("writes one newline-framed line and resolves on the matching response", async () => {
		const { session, child, messages, scheduler } = start();
		const reply = session.request(PING);
		await settle();
		expect(child.stdinText).toBe('{"jsonrpc":"2.0","id":7,"method":"ping"}\n');
		expect(scheduler.delays).toEqual([30_000]);
		child.emitStdout('{"jsonrpc":"2.0","id":8,"result":"other"}\n');
		child.emitStdout('{"jsonrpc":"2.0","id":7,"result":{"pong":true}}\n');
		await settle();
		expect(await reply).toEqual({
			jsonrpc: "2.0",
			id: 7,
			result: { pong: true },
		});
		expect(messages).toEqual([{ jsonrpc: "2.0", id: 8, result: "other" }]);
		expect(scheduler.pending).toBe(0);
	});

	it("rejects a duplicate id and an invalid request without writing", async () => {
		const { session, child } = start();
		const first = session.request(PING);
		await settle();
		expectCode(await rejection(session.request(PING)), "DUPLICATE_ID");
		expectCode(
			await rejection(session.request({ jsonrpc: "2.0", method: "ping" })),
			"MESSAGE_INVALID",
		);
		expectCode(
			await rejection(
				session.request({ jsonrpc: "2.0", id: 1, method: "ping" }, 0),
			),
			"MESSAGE_INVALID",
		);
		expect(child.written).toHaveLength(1);
		child.emitStdout('{"jsonrpc":"2.0","id":7,"result":1}\n');
		await first;
	});

	it("rejects an oversized outbound message without writing", async () => {
		const { session, child } = start();
		const huge: ProtocolMessage = {
			jsonrpc: "2.0",
			id: 1,
			method: "x",
			params: { p: "a".repeat(MAX_MESSAGE_BYTES) },
		};
		expectCode(await rejection(session.request(huge)), "MESSAGE_TOO_LARGE");
		expectCode(await rejection(session.send(huge)), "MESSAGE_TOO_LARGE");
		expect(child.written).toHaveLength(0);
		expect(session.state).toBe("running");
	});

	it("sends notifications as one line each", async () => {
		const { session, child } = start();
		await session.send({ jsonrpc: "2.0", method: "notifications/initialized" });
		await session.send({ jsonrpc: "2.0", id: "a", result: {} });
		expect(child.stdinText).toBe(
			'{"jsonrpc":"2.0","method":"notifications/initialized"}\n{"jsonrpc":"2.0","id":"a","result":{}}\n',
		);
	});

	it("terminates on timeout and never resends the request", async () => {
		const { session, child, scheduler, spawned } = start();
		const pending = session.request(PING);
		await settle();
		scheduler.advance(30_000);
		expectCode(await rejection(pending), "REQUEST_TIMEOUT");
		expect(session.state).toBe("stopping");
		expect(child.stdin.writableEnded).toBe(true);
		expect(scheduler.delays).toEqual([2000]);
		scheduler.advance(2000);
		expect(child.signals).toEqual(["SIGKILL"]);
		const report = await session.closed;
		expect(report.reason).toBe("REQUEST_TIMEOUT");
		expect(report.forced).toBe(true);
		scheduler.advance(3_600_000);
		expect(child.written).toHaveLength(1);
		expect(spawned.calls).toHaveLength(1);
		expect(child.signals).toEqual(["SIGKILL"]);
	});

	it("does not force a timed-out child that exits within the grace period", async () => {
		const { session, child, scheduler } = start();
		const pending = session.request(PING);
		await settle();
		scheduler.advance(30_000);
		expectCode(await rejection(pending), "REQUEST_TIMEOUT");
		await finishChild(child, 0, null);
		const report = await session.closed;
		expect(report).toMatchObject({
			reason: "REQUEST_TIMEOUT",
			forced: false,
			exitObserved: true,
		});
		expect(child.signals).toEqual([]);
		expect(scheduler.pending).toBe(0);
	});

	it("rejects every pending request with the close reason when the child exits", async () => {
		const { session, child, scheduler } = start();
		const first = rejection(session.request(PING));
		const second = rejection(session.request({ ...PING, id: 8 }));
		await settle();
		child.emit("exit", 1, null);
		expectCode(await first, "CHILD_EXITED");
		expectCode(await second, "CHILD_EXITED");
		scheduler.advance(30_000);
		await finishChild(child, 1, null);
		const report = await session.closed;
		expect(report).toMatchObject({
			reason: "CHILD_EXITED",
			exitCode: 1,
			forced: false,
		});
		expect(child.written).toHaveLength(2);
		expect(child.signals).toEqual([]);
	});

	it("settles once when exit races a timeout (exit first)", async () => {
		const { session, child, scheduler } = start();
		const pending = session.request(PING);
		await settle();
		child.emit("exit", null, "SIGTERM");
		scheduler.advance(30_000);
		expectCode(await rejection(pending), "CHILD_EXITED");
		const report = await session.closed;
		expect(report.reason).toBe("CHILD_EXITED");
		expect(report.signal).toBe("SIGTERM");
		expect(child.signals).toEqual([]);
		expect(scheduler.pending).toBe(0);
	});

	it("settles once when a timeout races exit (timeout first)", async () => {
		const { session, child, scheduler } = start();
		const pending = session.request(PING);
		await settle();
		scheduler.advance(30_000);
		child.emit("exit", 0, null);
		expectCode(await rejection(pending), "REQUEST_TIMEOUT");
		await finishChild(child, 0, null);
		const report = await session.closed;
		expect(report.reason).toBe("REQUEST_TIMEOUT");
		expect(child.signals).toEqual([]);
		scheduler.advance(60_000);
		expect(child.signals).toEqual([]);
	});

	it("gives a child that exited but keeps stdio open one grace period, then closes without a kill", async () => {
		const { session, child, scheduler } = start();
		child.emit("exit", 0, null);
		expect(session.state).toBe("stopping");
		expect(scheduler.delays).toEqual([2000]);
		scheduler.advance(2000);
		const report = await session.closed;
		expect(report).toMatchObject({
			reason: "CHILD_EXITED",
			forced: false,
			exitObserved: true,
		});
		expect(child.signals).toEqual([]);
		expect(child.stdout.destroyed).toBe(true);
		expect(child.stderr.destroyed).toBe(true);
	});
});

describe("stream and process failures", () => {
	it("handles a stdout stream error without an unhandled exception", async () => {
		const { session, child, scheduler } = start();
		const pending = session.request(PING);
		await settle();
		child.stdout.emit("error", new Error("pipe failure"));
		expectCode(await rejection(pending), "STREAM_ERROR");
		scheduler.advance(2000);
		const report = await session.closed;
		expect(report.reason).toBe("STREAM_ERROR");
		expect(child.signals).toEqual(["SIGKILL"]);
	});

	it("handles a stderr stream error", async () => {
		const { session, child } = start();
		child.stderr.emit("error", new Error("pipe failure"));
		await finishChild(child, 0, null);
		expect((await session.closed).reason).toBe("STREAM_ERROR");
	});

	it("handles a stdin stream error", async () => {
		const { session, child } = start();
		const pending = session.request(PING);
		await settle();
		child.stdin.emit("error", new Error("EPIPE"));
		expectCode(await rejection(pending), "STDIN_FAILED");
		await finishChild(child, 1, null);
		expect((await session.closed).reason).toBe("STDIN_FAILED");
	});

	it("treats a child error after spawn as a failure, not a launch error", async () => {
		const { session, child, scheduler } = start();
		child.emit("error", new Error("kill failed"));
		expect(session.state).toBe("stopping");
		scheduler.advance(2000);
		const report = await session.closed;
		expect(report.reason).toBe("CHILD_ERROR");
		expect(report.forced).toBe(true);
	});

	it("fails closed when stdout ends in the middle of a frame", async () => {
		const { session, child, diagnostics } = start();
		const outcome = rejection(session.request(PING));
		child.emitStdout('{"jsonrpc":"2.0","id":7,"res');
		child.stdout.end();
		await settle();
		expectCode(await outcome, "PROTOCOL_VIOLATION");
		expect(diagnostics.join("\n")).toContain(
			"protocol violation: PARTIAL_FRAME",
		);
		await finishChild(child, 0, null);
		expect((await session.closed).reason).toBe("PROTOCOL_VIOLATION");
	});

	it("fails closed on an oversized frame and stops reading stdout", async () => {
		const { session, child, messages } = start();
		child.emitStdout(new Uint8Array(MAX_MESSAGE_BYTES + 1).fill(0x61));
		await settle();
		expect(session.state).toBe("stopping");
		expect(child.stdout.destroyed).toBe(true);
		expect(messages).toEqual([]);
		await finishChild(child, 0, null);
		expect((await session.closed).reason).toBe("PROTOCOL_VIOLATION");
	});

	it("turns a throwing message handler into a controlled shutdown", async () => {
		const { session, child, scheduler } = start({
			onMessage: () => {
				throw new Error("handler exploded");
			},
		});
		child.emitStdout('{"jsonrpc":"2.0","method":"notifications/x"}\n');
		await settle();
		expect(session.state).toBe("stopping");
		scheduler.advance(2000);
		expect((await session.closed).reason).toBe("HANDLER_FAILED");
	});

	it("turns a throwing diagnostics sink into a controlled shutdown", async () => {
		const { session, child, scheduler } = start({
			session: {
				diagnostics: () => {
					throw new Error("sink exploded");
				},
			},
		});
		child.emitStderr("hello\n");
		await settle();
		expect(session.state).toBe("stopping");
		scheduler.advance(2000);
		expect((await session.closed).reason).toBe("HANDLER_FAILED");
	});

	it("never restarts after any close", async () => {
		const reports: ChildCloseReport[] = [];
		const scenarios: ((h: Harness) => Promise<void>)[] = [
			async (h) => {
				h.child.emit("error", new Error("early"));
			},
			async (h) => {
				await finishChild(h.child, 1, null);
			},
			async (h) => {
				h.child.emitStdout("garbage\n");
				await settle();
				h.scheduler.advance(2000);
			},
		];
		for (const [index, scenario] of scenarios.entries()) {
			const harness = start({ spawnEvent: index !== 0 });
			await scenario(harness);
			harness.scheduler.advance(3_600_000);
			reports.push(await harness.session.closed);
			expect(harness.spawned.calls).toHaveLength(1);
		}
		expect(reports.map((report) => report.reason)).toEqual([
			"LAUNCH_ERROR",
			"CHILD_EXITED",
			"PROTOCOL_VIOLATION",
		]);
	});
});
