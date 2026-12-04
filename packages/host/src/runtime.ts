/**
 * Standalone default CliRuntime for `aegis-mcp-proxy proxy` and `serve`.
 *
 * Wires the full AEGIS host pipeline for real MCP clients (Kiro, Claude Desktop,
 * Cursor, or authenticated loopback HTTP callers):
 *   KeyTrustStore + SQLite + AuditChain + Recovery ->
 *   bootstrapLaunch (STDIO child) / createUpstreamHttpClient (HTTPS) ->
 *   aggregateCatalog + SchemaWorkerSupervisor ->
 *   HostGateway + VerifiedPolicy ->
 *   STDIO JSON-RPC 2.0 loop (`proxy`) or loopback HTTP `/mcp` (`serve`).
 */

import { randomBytes } from "node:crypto";
import {
	existsSync,
	mkdirSync,
	readdirSync,
	readFileSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { LIMITS, validateTlsPinConfig } from "../../core/src/artifacts.js";
import {
	canonicalBytes,
	parseBounded,
	sha256,
} from "../../core/src/canonical.js";
import {
	createContext,
	mintUuidV7,
	type RandomBytes,
} from "../../core/src/context.js";
import type {
	Clock,
	Invocation,
	JsonRpcId,
	JsonValue,
	TlsPinConfig,
} from "../../core/src/contracts.js";
import { DOMAINS, verifyDomainPayload } from "../../core/src/crypto.js";
import { aggregateCatalog } from "../../core/src/manifest.js";
import { buildModernPost, MODERN_REVISION } from "../../core/src/modern.js";
import {
	createSchemaClient,
	type SchemaClient,
	validateStructuredContent,
	validateToolArguments,
} from "../../core/src/schema.js";
import { parseRpcMessage, RPC_ERROR_CODES } from "../../core/src/wire.js";
import {
	ApprovalDispatcher,
	type CatalogDigestSource,
	decodeApprovalToken,
	SqliteApprovalLedger,
} from "./approvals.js";
import { AuditChain } from "./audit.js";
import { bootstrapLaunch } from "./bootstrap.js";
import {
	type CliRuntime,
	EXIT,
	mcpToolAlias,
	type RuntimeLaunch,
} from "./cli.js";
import {
	GatewayError,
	HostGateway,
	type UpstreamCall,
	type UpstreamTransport,
} from "./gateway.js";
import { startHttpServer } from "./http.js";
import {
	createOsPermissionProvider,
	KeyTrustStore,
	type PermissionProvider,
} from "./keys.js";
import { migrate, openDatabase } from "./migrate.js";
import { mirrorPathFor } from "./ops-cli.js";
import { type ChildSession, createChildSpawner } from "./process.js";
import {
	assertRecoveryReady,
	fileMirrorIO,
	type MirrorIO,
	recoverStartup,
} from "./recovery.js";
import {
	createNodeSchemaWorker,
	createSchemaWorkerSupervisor,
} from "./schema-worker.js";
import {
	LEASE_HEARTBEAT_MS,
	releaseLease,
	renewLease,
	SqliteStateRepository,
} from "./store.js";
import {
	createUpstreamHttpClient,
	type UpstreamHttpClient,
} from "./upstream-http.js";

const DEFAULT_LOG_ID = "00000000-0000-7000-8000-000000000001";

const systemClock: Clock = {
	nowUtc: () => new Date().toISOString(),
	monotonicMs: () => Math.round(performance.now()),
};

const randomBytesProvider: RandomBytes = (length: number): Uint8Array =>
	new Uint8Array(randomBytes(length));

function isJsonObject(
	value: JsonValue | undefined,
): value is { [key: string]: JsonValue } {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

interface ToolSchemaPair {
	readonly inputSchema: JsonValue;
	readonly outputSchema: JsonValue | null;
}

interface ConnectedUpstream {
	readonly serverId: string;
	readonly kind: "stdio" | "http";
	readonly stdio?: ChildSession;
	readonly http?: UpstreamHttpClient;
	readonly authFingerprint: string;
	readonly manifestDigest: string;
	readonly effectiveSchemaDigest: string;
	readonly snapshot: JsonValue;
	readonly tools: readonly JsonValue[];
	readonly schemas: Map<string, ToolSchemaPair>;
}

const APPROVAL_TOKEN_MAX_BYTES = 16_384;
const CATALOG_CACHE_TTL_MS = 86_400_000;

export interface PendingTokenMatch {
	readonly token: string;
	readonly filePath: string;
}

/**
 * Finds the first unexpired signed approval token inside `AEGIS_HOME/approvals`
 * matching `(contextId, serverId, method, name, argumentsSha256)`.
 */
export function resolvePendingApprovalToken(
	home: string,
	target: {
		readonly contextId: string;
		readonly serverId: string;
		readonly method: Invocation["method"];
		readonly name: string;
		readonly argumentsSha256: string;
	},
	clock: Clock = systemClock,
	permissions: PermissionProvider = createOsPermissionProvider(),
): PendingTokenMatch | null {
	const dir = join(home, "approvals");
	if (!existsSync(dir)) return null;
	const entries = readdirSync(dir)
		.filter((name) => name.endsWith(".token"))
		.sort();
	if (entries.length === 0) return null;
	permissions.verifyOwnerOnly(dir, "directory");
	const nowIso = clock.nowUtc();
	for (const entry of entries) {
		const filePath = join(dir, entry);
		try {
			permissions.verifyOwnerOnly(filePath, "file");
			const raw = readFileSync(filePath, "utf8").trim();
			if (raw.length === 0 || raw.length > APPROVAL_TOKEN_MAX_BYTES) continue;
			const { claims } = decodeApprovalToken(raw);
			if (claims.expiresAtUtc <= nowIso) {
				rmSync(filePath, { force: true });
				continue;
			}
			if (
				claims.contextId === target.contextId &&
				claims.serverId === target.serverId &&
				claims.approvedAction === target.method &&
				claims.targetToolName === target.name &&
				claims.canonicalArgumentsSha256 === target.argumentsSha256
			) {
				return { token: raw, filePath };
			}
		} catch (error) {
			process.stderr.write(
				`[aegis] ignoring invalid approval token file ${entry}: ${error instanceof Error ? error.message : String(error)}\n`,
			);
		}
	}
	return null;
}

function writePendingApprovalRequest(options: {
	readonly home: string;
	readonly profilePath: string;
	readonly requestId: JsonRpcId;
	readonly contextId: string;
	readonly serverId: string;
	readonly method: Invocation["method"];
	readonly name: string;
	readonly arguments: JsonValue;
	readonly catalogDigest: string;
	readonly argumentsSha256: string;
}): string {
	const dir = join(options.home, "approvals");
	mkdirSync(dir, { recursive: true, mode: 0o700 });
	const permissions = createOsPermissionProvider();
	permissions.enforceOwnerOnly(dir, "directory");
	const filePath = join(
		dir,
		`pending-${options.argumentsSha256.slice(0, 12)}.request.json`,
	);
	const payload = {
		schemaVersion: 1,
		profile: options.profilePath,
		invocation: {
			requestId: options.requestId,
			contextId: options.contextId,
			serverId: options.serverId,
			method: options.method,
			name: options.name,
			arguments: options.arguments,
			catalogDigest: options.catalogDigest,
			approvalToken: null,
		},
		argumentsSha256: options.argumentsSha256,
	};
	writeFileSync(filePath, `${JSON.stringify(payload, null, 2)}\n`, {
		mode: 0o600,
	});
	permissions.enforceOwnerOnly(filePath, "file");
	return filePath;
}

function extractSchemas(
	tools: readonly JsonValue[],
): Map<string, ToolSchemaPair> {
	const map = new Map<string, ToolSchemaPair>();
	for (const tool of tools) {
		if (!isJsonObject(tool) || typeof tool.name !== "string") {
			continue;
		}
		const inputSchema = tool.inputSchema ?? { type: "object" };
		const outputSchema =
			tool.outputSchema !== undefined ? tool.outputSchema : null;
		map.set(tool.name, { inputSchema, outputSchema });
	}
	return map;
}

function writeJsonLine(payload: Record<string, unknown>): void {
	process.stdout.write(`${JSON.stringify(payload)}\n`);
}

function rpcErrorCodeForGateway(error: GatewayError): number {
	if (error.code === "POLICY_DENIED" || error.code === "APPROVAL_REQUIRED") {
		return RPC_ERROR_CODES.POLICY_DENIED;
	}
	return RPC_ERROR_CODES.INTERNAL_ERROR;
}

async function discoverUpstream(options: {
	readonly serverId: string;
	readonly home: string;
	readonly trustStore: KeyTrustStore;
	readonly clock: Clock;
	readonly nextId: () => number;
	readonly upstreamTimeoutMs: number;
}): Promise<ConnectedUpstream | null> {
	const upstreamsDir = join(options.home, "upstreams");
	const launchPath = join(upstreamsDir, `${options.serverId}.launch.json`);
	const httpPath = join(upstreamsDir, `${options.serverId}.http.json`);
	const authFp = await sha256(
		new TextEncoder().encode(`runtime-auth:${options.serverId}`),
	);

	if (existsSync(launchPath)) {
		const raw = readFileSync(launchPath, "utf8");
		const envelope = parseBounded(raw, LIMITS.maxManifestBytes);
		if (!isJsonObject(envelope) || !isJsonObject(envelope.profile)) {
			throw new Error(`invalid launch envelope for ${options.serverId}`);
		}
		const cwdRealPath =
			typeof envelope.profile.cwdRealPath === "string"
				? envelope.profile.cwdRealPath
				: "";
		const booted = await bootstrapLaunch(envelope, {
			trustStore: options.trustStore,
			installRoot: cwdRealPath,
			spawner: createChildSpawner({
				parentEnv: process.env,
				diagnostics: (line: string) => {
					process.stderr.write(`[${options.serverId}] ${line}\n`);
				},
			}),
		});
		const initReply = await booted.process.request(
			{
				jsonrpc: "2.0",
				id: options.nextId(),
				method: "initialize",
				params: {
					protocolVersion: MODERN_REVISION,
					capabilities: {},
					clientInfo: { name: "aegis-mcp-proxy", version: "0.0.0" },
				},
			},
			options.upstreamTimeoutMs,
		);
		if ("error" in initReply) {
			await booted.process.shutdown();
			throw new Error(`upstream ${options.serverId} initialize failed`);
		}
		await booted.process.send({
			jsonrpc: "2.0",
			method: "notifications/initialized",
		});
		const listReply = await booted.process.request(
			{
				jsonrpc: "2.0",
				id: options.nextId(),
				method: "tools/list",
				params: {},
			},
			options.upstreamTimeoutMs,
		);
		const agg = await aggregateCatalog({
			serverId: options.serverId,
			protocolVersion: MODERN_REVISION,
			receivedAtUtc: options.clock.nowUtc(),
			pages: [
				{
					requestCursor: null,
					authFingerprint: authFp,
					response: listReply,
				},
			],
		});
		return {
			serverId: options.serverId,
			kind: "stdio",
			stdio: booted.process,
			authFingerprint: authFp,
			manifestDigest: agg.manifestDigest,
			effectiveSchemaDigest: agg.effectiveSchemaDigest,
			snapshot: agg.snapshot as unknown as JsonValue,
			tools: agg.snapshot.effectiveTools,
			schemas: extractSchemas(agg.snapshot.effectiveTools),
		};
	}

	if (existsSync(httpPath)) {
		const raw = readFileSync(httpPath, "utf8");
		const parsed = parseBounded(raw, LIMITS.maxManifestBytes);
		const checked = validateTlsPinConfig(parsed);
		if (!checked.ok) {
			throw new Error(`invalid TLS pin config for ${options.serverId}`);
		}
		const tlsPin: TlsPinConfig = checked.value;
		const client = createUpstreamHttpClient({
			tlsPin,
			revision: MODERN_REVISION,
			clock: options.clock,
			timeoutMs: options.upstreamTimeoutMs,
		});
		const initPost = buildModernPost({
			request: {
				jsonrpc: "2.0",
				id: options.nextId(),
				method: "initialize",
				params: {
					protocolVersion: MODERN_REVISION,
					capabilities: {},
					clientInfo: { name: "aegis-mcp-proxy", version: "0.0.0" },
				},
			},
		});
		const initRes = await client.request({
			method: "initialize",
			name: null,
			body: initPost.body,
		});
		if (initRes.status !== 200) {
			throw new Error(
				`upstream ${options.serverId} HTTP initialize returned ${initRes.status}`,
			);
		}
		const listPost = buildModernPost({
			request: {
				jsonrpc: "2.0",
				id: options.nextId(),
				method: "tools/list",
				params: {},
			},
		});
		const listRes = await client.request({
			method: "tools/list",
			name: null,
			body: listPost.body,
		});
		const listPayload = parseBounded(listRes.body, LIMITS.maxManifestBytes);
		const agg = await aggregateCatalog({
			serverId: options.serverId,
			protocolVersion: MODERN_REVISION,
			receivedAtUtc: options.clock.nowUtc(),
			pages: [
				{
					requestCursor: null,
					authFingerprint: authFp,
					response: listPayload,
				},
			],
		});
		return {
			serverId: options.serverId,
			kind: "http",
			http: client,
			authFingerprint: authFp,
			manifestDigest: agg.manifestDigest,
			effectiveSchemaDigest: agg.effectiveSchemaDigest,
			snapshot: agg.snapshot as unknown as JsonValue,
			tools: agg.snapshot.effectiveTools,
			schemas: extractSchemas(agg.snapshot.effectiveTools),
		};
	}

	return null;
}

/**
 * Default standalone runtime wired into `aegis-mcp-proxy` binary invocations.
 */
export function createDefaultRuntime(): CliRuntime {
	return {
		async run(launch: RuntimeLaunch): Promise<number> {
			const clock = systemClock;
			const dbPath = join(launch.home, "state.sqlite");
			const db = openDatabase(dbPath);
			migrate(db, clock);

			const existingHead = db
				.prepare("SELECT log_id FROM audit_heads ORDER BY log_id ASC LIMIT 1")
				.get();
			const logId =
				typeof existingHead?.log_id === "string"
					? existingHead.log_id
					: DEFAULT_LOG_ID;
			if (existingHead === undefined) {
				db.prepare(
					"INSERT INTO audit_heads(log_id, last_seq, public_digest, private_hmac, mirrored_seq) VALUES(?, 0, ?, ?, 0)",
				).run(logId, "0".repeat(64), "0".repeat(64));
			}

			const mirrorDir = join(launch.home, "mirror");
			mkdirSync(mirrorDir, { recursive: true, mode: 0o700 });
			const mirrorPath = mirrorPathFor(launch.home, logId);
			const mirror = fileMirrorIO(mirrorPath);
			const trustStore = KeyTrustStore.open({ aegisHome: launch.home, clock });
			const audit = AuditChain.open({ aegisHome: launch.home, db, logId });
			const ownerId = `aegis-runtime-${process.pid}`;

			const recovery = await recoverStartup({
				db,
				clock,
				ownerId,
				logId,
				mirror,
				verifier: audit,
			});
			assertRecoveryReady(recovery, "dispatch");

			let lease = recovery.lease;
			const leaseProvider = () => ({
				ownerId: lease.ownerId,
				fence: lease.fence,
			});
			const leaseHeartbeat = setInterval(() => {
				try {
					lease = renewLease(db, clock, lease);
				} catch (error) {
					clearInterval(leaseHeartbeat);
					process.stderr.write(
						`[aegis] lease renewal stopped: ${error instanceof Error ? error.message : String(error)}\n`,
					);
				}
			}, LEASE_HEARTBEAT_MS);
			leaseHeartbeat.unref();

			const trackedMirror: MirrorIO = {
				size: () => mirror.size(),
				read: () => mirror.read(),
				append(bytes: Uint8Array): void {
					mirror.append(bytes);
					try {
						const text = new TextDecoder().decode(bytes).trim();
						const lastLine = text.split(/\r?\n/).at(-1);
						if (lastLine !== undefined && lastLine.length > 0) {
							const parsedLine = JSON.parse(lastLine) as {
								event?: { seq?: unknown };
							};
							const seq = parsedLine.event?.seq;
							if (typeof seq === "number" && Number.isSafeInteger(seq)) {
								db.prepare(
									"UPDATE audit_heads SET mirrored_seq = MAX(mirrored_seq, ?) WHERE log_id = ? AND ? <= last_seq",
								).run(seq, logId, seq);
							}
						}
					} catch (error) {
						process.stderr.write(
							`[aegis] mirrored_seq hint skipped: ${error instanceof Error ? error.message : String(error)}\n`,
						);
					}
				},
			};

			const repository = new SqliteStateRepository(db, clock, leaseProvider);

			const schemaSupervisor = createSchemaWorkerSupervisor({
				createWorker: () => createNodeSchemaWorker(),
				workDeadlineMs: Math.min(
					100,
					Math.max(10, launch.config.schemaTimeoutMs),
				),
			});
			const schemaClient: SchemaClient = createSchemaClient(schemaSupervisor);

			let rpcSeq = 1;
			const nextRpcId = (): number => {
				rpcSeq += 1;
				return rpcSeq;
			};

			const upstreams = new Map<string, ConnectedUpstream>();
			const cleanup = async (): Promise<void> => {
				clearInterval(leaseHeartbeat);
				for (const entry of upstreams.values()) {
					if (entry.stdio !== undefined) {
						await entry.stdio.shutdown();
					}
				}
				// Advance mirrored_seq only when the on-disk mirror matches the verified ledger head.
				if (existsSync(mirrorPath)) {
					const rawMirror = readFileSync(mirrorPath, "utf8").trim();
					if (rawMirror.length > 0) {
						const lines = rawMirror.split(/\r?\n/);
						const lastLine = lines.at(-1);
						if (lastLine !== undefined) {
							const parsedLast = JSON.parse(lastLine) as {
								event?: { seq?: unknown };
							};
							const mirroredSeq = parsedLast.event?.seq;
							const headRow = db
								.prepare("SELECT last_seq FROM audit_heads WHERE log_id = ?")
								.get(logId) as { last_seq?: unknown } | undefined;
							if (
								typeof mirroredSeq === "number" &&
								typeof headRow?.last_seq === "number" &&
								mirroredSeq === headRow.last_seq
							) {
								db.prepare(
									"UPDATE audit_heads SET mirrored_seq = ? WHERE log_id = ?",
								).run(mirroredSeq, logId);
							}
						}
					}
				}
				schemaSupervisor.dispose();
				audit.close();
				releaseLease(db, lease);
				db.close();
			};

			try {
				const upsertCatalogStmt = db.prepare(
					"INSERT INTO catalogs(cache_key, server_id, auth_fingerprint, revision, catalog_version, manifest_digest, effective_digest, snapshot_json, received_at_utc, expires_at_utc, status) VALUES(?, ?, ?, ?, 1, ?, ?, ?, ?, ?, 'APPROVED') ON CONFLICT(cache_key) DO UPDATE SET effective_digest = excluded.effective_digest, manifest_digest = excluded.manifest_digest, snapshot_json = excluded.snapshot_json, received_at_utc = excluded.received_at_utc, expires_at_utc = excluded.expires_at_utc, status = 'APPROVED'",
				);
				for (const server of launch.policy.profile.servers) {
					const connected = await discoverUpstream({
						serverId: server.serverId,
						home: launch.home,
						trustStore,
						clock,
						nextId: nextRpcId,
						upstreamTimeoutMs: launch.config.upstreamTimeoutMs,
					});
					if (connected !== null) {
						upstreams.set(server.serverId, connected);
						const cacheKey = await sha256(
							new TextEncoder().encode(
								`${server.serverId}:${connected.authFingerprint}`,
							),
						);
						const nowIso = clock.nowUtc();
						const expiresIso = new Date(
							Date.now() + CATALOG_CACHE_TTL_MS,
						).toISOString();
						upsertCatalogStmt.run(
							cacheKey,
							server.serverId,
							connected.authFingerprint,
							MODERN_REVISION,
							connected.manifestDigest,
							connected.effectiveSchemaDigest,
							JSON.stringify(connected.snapshot),
							nowIso,
							expiresIso,
						);
					}
				}

				const principalId = `local-operator-${process.pid}`;
				const ctxOutcome = await createContext(
					{
						clock,
						random: randomBytesProvider,
						repository,
						sink: {
							async record() {
								// Context transitions are persisted through repository + HostGateway.
							},
						},
					},
					{
						principalId,
						protocolRevision: MODERN_REVISION,
						policyVersion: launch.policy.profile.policyVersion,
						grantedCapabilities: [...launch.policy.profile.profileCapabilities],
						origin: "TRUSTED_LOCAL",
					},
				);
				if (!ctxOutcome.ok) {
					throw new Error(`failed to initialize context: ${ctxOutcome.reason}`);
				}
				const contextId = ctxOutcome.context.contextId;

				const catalogSource: CatalogDigestSource = {
					async currentDigest(serverId: string): Promise<string | null> {
						return upstreams.get(serverId)?.effectiveSchemaDigest ?? null;
					},
				};

				const approvals = new ApprovalDispatcher({
					clock,
					random: randomBytesProvider,
					keys: trustStore,
					repository,
					policy: launch.policy,
					catalog: catalogSource,
					audit,
					lease: leaseProvider,
				});

				const upstreamTransport: UpstreamTransport = {
					async send(call: UpstreamCall): Promise<JsonValue> {
						const target = upstreams.get(call.serverId);
						if (target === undefined) {
							throw new Error(`UPSTREAM_NOT_CONFIGURED:${call.serverId}`);
						}
						let result: JsonValue;
						if (target.kind === "stdio" && target.stdio !== undefined) {
							const reply = await target.stdio.request(
								{
									jsonrpc: "2.0",
									id: nextRpcId(),
									method: call.method,
									params: {
										name: call.name,
										arguments: call.arguments,
									},
								},
								launch.config.upstreamTimeoutMs,
							);
							if ("error" in reply) {
								throw new Error("UPSTREAM_RPC_ERROR");
							}
							result = (reply.result ?? null) as JsonValue;
						} else if (target.kind === "http" && target.http !== undefined) {
							const id = nextRpcId();
							const post = buildModernPost({
								request: {
									jsonrpc: "2.0",
									id,
									method: call.method,
									params: {
										name: call.name,
										arguments: call.arguments,
									},
								},
							});
							const res = await target.http.request({
								method: call.method,
								name: call.name,
								body: post.body,
								signal: call.signal,
							});
							const payloadText =
								res.kind === "sse" ? (res.events.at(-1)?.data ?? "") : res.body;
							const parsed = parseRpcMessage(payloadText, {
								direction: "server_to_client",
								activeIds: new Set([id]),
							});
							if (parsed.kind !== "response" || "error" in parsed.message) {
								throw new Error("UPSTREAM_HTTP_RPC_ERROR");
							}
							result = parsed.message.result;
						} else {
							throw new Error(`UPSTREAM_UNAVAILABLE:${call.serverId}`);
						}

						const schemaPair = target.schemas.get(call.name);
						if (schemaPair !== undefined && schemaPair.outputSchema !== null) {
							const structuredContent = isJsonObject(result)
								? result.structuredContent
								: undefined;
							const verdict = await validateStructuredContent(
								schemaClient,
								schemaPair.outputSchema,
								structuredContent,
							);
							if (verdict.decision !== "ALLOW") {
								throw new Error(`OUTPUT_REJECTED:${verdict.reason}`);
							}
						}
						return result;
					},
				};

				const approvalLedger = new SqliteApprovalLedger(
					db,
					clock,
					leaseProvider,
				);
				const gateway = new HostGateway({
					binding: { contextId, principalId },
					clock,
					random: randomBytesProvider,
					repository,
					policy: launch.policy,
					catalog: catalogSource,
					audit,
					approvals,
					mirror: trackedMirror,
					lease: leaseProvider,
					recovery,
					upstream: upstreamTransport,
					upstreamTimeoutMs: launch.config.upstreamTimeoutMs,
					auditDenials: true,
				});

				const recordRuntimeDenial = async (details: {
					readonly serverId: string;
					readonly method: Invocation["method"];
					readonly name: string;
					readonly args: JsonValue;
					readonly reason: string;
				}): Promise<void> => {
					try {
						const payloadSha256 = await sha256(
							canonicalBytes(details.args ?? null),
						);
						const operationId = mintUuidV7(clock, randomBytesProvider);
						const prepared = await audit.prepare({
							operationId,
							contextId,
							agentRunId: ctxOutcome.context.agentRunId,
							serverId: details.serverId,
							method: details.method,
							name: details.name,
							payloadSha256,
							decision: "DENY",
							reason: details.reason,
							occurredAtUtc: clock.nowUtc(),
						});
						await repository.appendPreparedEvent(prepared);
						trackedMirror.append(
							new TextEncoder().encode(audit.mirrorLine(prepared)),
						);
					} catch (error) {
						process.stderr.write(
							`[aegis] denial audit record failed: ${error instanceof Error ? error.message : String(error)}\n`,
						);
					}
				};

				const approvalPermissions = createOsPermissionProvider();
				const admitAndResolveApproval = async (target: {
					readonly contextId: string;
					readonly serverId: string;
					readonly method: Invocation["method"];
					readonly name: string;
					readonly arguments: JsonValue;
				}): Promise<{
					readonly token: string;
					readonly consume: () => void;
				} | null> => {
					let argsSha: string;
					try {
						argsSha = await sha256(canonicalBytes(target.arguments ?? null));
					} catch (error) {
						process.stderr.write(
							`[aegis] approval lookup skipped; non-canonical arguments: ${error instanceof Error ? error.message : String(error)}\n`,
						);
						return null;
					}
					const found = resolvePendingApprovalToken(
						launch.home,
						{
							contextId: target.contextId,
							serverId: target.serverId,
							method: target.method,
							name: target.name,
							argumentsSha256: argsSha,
						},
						clock,
						approvalPermissions,
					);
					if (found === null) return null;
					try {
						const decoded = decodeApprovalToken(found.token);
						const trusted = await trustStore.resolve(
							decoded.signature.keyId,
							"approval",
						);
						const verdict = await verifyDomainPayload(
							DOMAINS.APPROVAL,
							{ ...decoded.claims },
							decoded.signature,
							trusted.spki,
						);
						if (!verdict.ok) {
							rmSync(found.filePath, { force: true });
							return null;
						}
						const existingRow = db
							.prepare("SELECT nonce FROM approvals WHERE nonce = ?")
							.get(decoded.claims.nonce);
						if (existingRow === undefined) {
							await approvalLedger.record(decoded.claims);
						}
						return {
							token: found.token,
							consume: () => {
								rmSync(found.filePath, { force: true });
							},
						};
					} catch (error) {
						process.stderr.write(
							`[aegis] rejected pending approval token: ${error instanceof Error ? error.message : String(error)}\n`,
						);
						rmSync(found.filePath, { force: true });
						return null;
					}
				};

				const emitApprovalHint = async (details: {
					readonly requestId: JsonRpcId;
					readonly contextId: string;
					readonly serverId: string;
					readonly method: Invocation["method"];
					readonly name: string;
					readonly arguments: JsonValue;
					readonly catalogDigest: string;
				}): Promise<void> => {
					try {
						const argumentsSha256 = await sha256(
							canonicalBytes(details.arguments ?? null),
						);
						const reqPath = writePendingApprovalRequest({
							home: launch.home,
							profilePath: launch.profilePath,
							requestId: details.requestId,
							contextId: details.contextId,
							serverId: details.serverId,
							method: details.method,
							name: details.name,
							arguments: details.arguments ?? null,
							catalogDigest: details.catalogDigest,
							argumentsSha256,
						});
						process.stderr.write(
							`[aegis] approval required; run: node dist/packages/host/src/cli.js approve --request ${reqPath}\n`,
						);
					} catch (error) {
						process.stderr.write(
							`[aegis] failed writing pending approval request: ${error instanceof Error ? error.message : String(error)}\n`,
						);
					}
				};

				const singleServerMode = launch.policy.profile.servers.length === 1;
				const aliasToTarget = new Map<
					string,
					{ readonly serverId: string; readonly toolName: string }
				>();
				const exposedTools: JsonValue[] = [];

				for (const server of launch.policy.profile.servers) {
					const connected = upstreams.get(server.serverId);
					if (connected !== undefined) {
						for (const tool of connected.tools) {
							if (!isJsonObject(tool) || typeof tool.name !== "string") {
								continue;
							}
							const exposedName = singleServerMode
								? tool.name
								: mcpToolAlias(server.serverId, tool.name);
							aliasToTarget.set(exposedName, {
								serverId: server.serverId,
								toolName: tool.name,
							});
							aliasToTarget.set(mcpToolAlias(server.serverId, tool.name), {
								serverId: server.serverId,
								toolName: tool.name,
							});
							exposedTools.push({ ...tool, name: exposedName });
						}
					} else {
						for (const tool of server.tools) {
							if (tool.method !== "tools/call") {
								continue;
							}
							const exposedName = singleServerMode
								? tool.name
								: mcpToolAlias(server.serverId, tool.name);
							aliasToTarget.set(exposedName, {
								serverId: server.serverId,
								toolName: tool.name,
							});
							exposedTools.push({
								name: exposedName,
								description: `Policy-declared tool ${tool.name} on ${server.serverId}`,
								inputSchema: { type: "object" },
							});
						}
					}
				}

				const validateInputSchema = async (
					serverId: string,
					toolName: string,
					args: JsonValue,
				): Promise<{
					readonly decision: "ALLOW" | "DENY";
					readonly reason?: string;
				}> => {
					const connected = upstreams.get(serverId);
					const schemaPair = connected?.schemas.get(toolName);
					if (schemaPair === undefined) return { decision: "ALLOW" };
					const verdict = await validateToolArguments(
						schemaClient,
						schemaPair.inputSchema,
						args,
					);
					return verdict.decision === "ALLOW"
						? { decision: "ALLOW" }
						: { decision: "DENY", reason: verdict.reason };
				};

				if (launch.command === "serve") {
					const primaryServer = launch.policy.profile.servers[0];
					if (primaryServer === undefined) {
						throw new Error("POLICY_HAS_NO_SERVERS");
					}
					const httpServer = await startHttpServer({
						config: launch.config,
						gateway,
						binding: { contextId, principalId },
						profile: {
							serverId: primaryServer.serverId,
							revision: MODERN_REVISION,
							allowDowngrade: false,
							samplingEnabled: false,
							rootsAllowlist: [],
						},
						catalog: catalogSource,
						clock,
						discovery: {
							initialize: () => ({
								protocolVersion: MODERN_REVISION,
								capabilities: { tools: {} },
								serverInfo: { name: "aegis-mcp-proxy", version: "0.0.0" },
							}),
							ping: () => ({}),
							toolsList: () => ({ tools: exposedTools }),
							serverDiscover: () => ({
								protocolVersion: MODERN_REVISION,
								capabilities: { tools: {} },
								serverInfo: { name: "aegis-mcp-proxy", version: "0.0.0" },
								tools: exposedTools,
							}),
						},
						resolveTarget: (method, name) => {
							if (method !== "tools/call") {
								return { serverId: primaryServer.serverId, name };
							}
							const target = aliasToTarget.get(name);
							return target === undefined
								? null
								: { serverId: target.serverId, name: target.toolName };
						},
						validateInput: validateInputSchema,
						resolveApprovalToken: (target) =>
							admitAndResolveApproval({
								contextId: target.contextId,
								serverId: target.serverId,
								method: target.method,
								name: target.name,
								arguments: target.arguments,
							}),
						onDenied: async (details) => {
							await recordRuntimeDenial({
								serverId: details.serverId,
								method: details.method,
								name: details.name,
								args: details.arguments,
								reason: details.reason,
							});
						},
						onApprovalRequired: emitApprovalHint,
					});
					process.stderr.write(
						`aegis-mcp-proxy serve listening on http://${httpServer.host}:${httpServer.port}/mcp\n`,
					);
					await new Promise<void>((resolveStop) => {
						const stop = (): void => {
							process.off("SIGINT", stop);
							process.off("SIGTERM", stop);
							resolveStop();
						};
						process.on("SIGINT", stop);
						process.on("SIGTERM", stop);
					});
					await httpServer.close();
					return EXIT.OK;
				}

				// STDIO MCP multiplexing proxy loop (`proxy --profile <reviewed-file>`)

				const handleLine = async (line: string): Promise<void> => {
					const trimmed = line.trim();
					if (trimmed.length === 0) {
						return;
					}
					let parsedMsg: ReturnType<typeof parseRpcMessage>;
					try {
						parsedMsg = parseRpcMessage(trimmed, {
							direction: "client_to_server",
							activeIds: new Set(),
							maxBytes: launch.config.maxMessageBytes,
						});
					} catch {
						writeJsonLine({
							jsonrpc: "2.0",
							id: null,
							error: {
								code: RPC_ERROR_CODES.PARSE_ERROR,
								message: "parse error",
							},
						});
						return;
					}
					if (parsedMsg.kind === "notification") {
						return;
					}
					if (parsedMsg.kind !== "request") {
						return;
					}
					const req = parsedMsg.message;
					const id: JsonRpcId = req.id;

					if (req.method === "initialize") {
						writeJsonLine({
							jsonrpc: "2.0",
							id,
							result: {
								protocolVersion: MODERN_REVISION,
								capabilities: { tools: {} },
								serverInfo: { name: "aegis-mcp-proxy", version: "0.0.0" },
							},
						});
						return;
					}
					if (req.method === "ping") {
						writeJsonLine({ jsonrpc: "2.0", id, result: {} });
						return;
					}
					if (req.method === "tools/list") {
						writeJsonLine({
							jsonrpc: "2.0",
							id,
							result: { tools: exposedTools },
						});
						return;
					}
					if (req.method === "tools/call") {
						const params = isJsonObject(req.params) ? req.params : {};
						const requestedName =
							typeof params.name === "string" ? params.name : "";
						const target = aliasToTarget.get(requestedName);
						const args = (params.arguments ?? {}) as JsonValue;
						if (target === undefined) {
							await recordRuntimeDenial({
								serverId:
									launch.policy.profile.servers[0]?.serverId ?? "unmapped",
								method: "tools/call",
								name: requestedName.length > 0 ? requestedName : "<unknown>",
								args,
								reason: "TOOL_UNMAPPED",
							});
							writeJsonLine({
								jsonrpc: "2.0",
								id,
								error: {
									code: RPC_ERROR_CODES.POLICY_DENIED,
									message: "POLICY_DENIED: tool not mapped in signed policy",
								},
							});
							return;
						}
						const inputVerdict = await validateInputSchema(
							target.serverId,
							target.toolName,
							args,
						);
						if (inputVerdict.decision !== "ALLOW") {
							await recordRuntimeDenial({
								serverId: target.serverId,
								method: "tools/call",
								name: target.toolName,
								args,
								reason: inputVerdict.reason ?? "INVALID_PARAMS",
							});
							writeJsonLine({
								jsonrpc: "2.0",
								id,
								error: {
									code: RPC_ERROR_CODES.INVALID_PARAMS,
									message: `INVALID_PARAMS: ${inputVerdict.reason ?? "invalid arguments"}`,
								},
							});
							return;
						}
						const connected = upstreams.get(target.serverId);
						const digest = connected?.effectiveSchemaDigest ?? "0".repeat(64);
						const pendingApproval = await admitAndResolveApproval({
							contextId,
							serverId: target.serverId,
							method: "tools/call",
							name: target.toolName,
							arguments: args,
						});
						const invocation: Invocation = {
							requestId: id,
							contextId,
							serverId: target.serverId,
							method: "tools/call",
							name: target.toolName,
							arguments: args,
							catalogDigest: digest,
							approvalToken: pendingApproval?.token ?? null,
						};
						try {
							const result = await gateway.dispatch(invocation);
							pendingApproval?.consume();
							writeJsonLine({ jsonrpc: "2.0", id, result });
						} catch (error) {
							if (error instanceof GatewayError) {
								if (
									error.code === "APPROVAL_REQUIRED" &&
									pendingApproval === null
								) {
									await emitApprovalHint({
										requestId: id,
										contextId,
										serverId: target.serverId,
										method: "tools/call",
										name: target.toolName,
										arguments: args,
										catalogDigest: digest,
									});
								} else if (error.code === "APPROVAL_FAILED") {
									pendingApproval?.consume();
								}
								writeJsonLine({
									jsonrpc: "2.0",
									id,
									error: {
										code: rpcErrorCodeForGateway(error),
										message: error.message.startsWith(`${error.code}: `)
											? error.message
											: `${error.code}: ${error.message}`,
									},
								});
								return;
							}
							writeJsonLine({
								jsonrpc: "2.0",
								id,
								error: {
									code: RPC_ERROR_CODES.INTERNAL_ERROR,
									message: "internal gateway error",
								},
							});
						}
						return;
					}

					writeJsonLine({
						jsonrpc: "2.0",
						id,
						error: {
							code: RPC_ERROR_CODES.METHOD_NOT_FOUND,
							message: "method not found",
						},
					});
				};

				const rl = createInterface({
					input: process.stdin,
					crlfDelay: Number.POSITIVE_INFINITY,
				});
				let queue = Promise.resolve();
				await new Promise<void>((resolveClose) => {
					rl.on("line", (line) => {
						queue = queue.then(() => handleLine(line));
					});
					rl.once("close", () => {
						void queue.finally(() => resolveClose());
					});
				});
				return EXIT.OK;
			} finally {
				await cleanup();
			}
		},
	};
}
