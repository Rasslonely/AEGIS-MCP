# AEGIS-MCP — System Architecture v1.2

## 1. Executive Summary & System Topology

### 1.1 Document Authority & Feasibility

**Tanggal review:** 2026-11-24. **Status:** Target 1 (`$0`-Cost Production Local Workstation Gateway) architecture baseline — 16 phases / 48 execution units; source code not yet implemented. **Archetype:** `DATA_AI_PIPELINE`, dengan host security gateway, real local workstation operations (`apps/console`), dan offline verification laboratory (`apps/crucible`). Input produk: `prd_aegis_mcp.md`; dokumen ini menetapkan kontrak implementasi ketika contoh PRD bertentangan dengan spesifikasi resmi. PRD asli tidak diubah. Semua source/test pada §7.1 adalah target masa depan, bukan kode yang sudah tersedia.

Grounding primer yang diakses pada tanggal review:

| Referensi                                                                                 | Bukti dan keputusan                                                                                                                                                                                                                                  |
| ----------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| https://modelcontextprotocol.io/specification/2026-07-28                                  | Core stateless dan metadata per request dikonfirmasi.                                                                                                                                                                                                |
| https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http | `Mcp-Method` semua request; `Mcp-Name` hanya `tools/call`, `prompts/get`, `resources/read`, bersumber dari `name` atau `uri`. Header version cocok dengan `params._meta`. Tetap ada SSE pada respons POST; bukan JSON-only. `HeaderMismatch=-32020`. |
| https://modelcontextprotocol.io/specification/2026-07-28/basic/patterns/mrtr              | Retry memakai JSON-RPC ID BARU; `inputRequests` map, bukan array; `requestState` opaque dan harus di-echo persis, tidak diinterpretasi proxy. Sampling/roots masih dapat muncul melalui MRTR walaupun deprecated.                                    |
| https://modelcontextprotocol.io/specification/2026-07-28/server/utilities/caching         | `cacheScope` adalah `public` atau `private`, bukan `server`. TTL tidak membuktikan integritas, bukan janji tidak berubah. Retry MRTR tidak boleh dicache.                                                                                            |
| https://modelcontextprotocol.io/specification/2025-11-25/basic/transports                 | Era 2025 sudah memakai Streamable HTTP; HTTP+SSE dua endpoint adalah era 2024, tidak diimplementasikan. GET/DELETE dan optional session milik era 2025 tidak boleh ditolak secara global.                                                            |
| https://kiro.dev/docs/cli/v3/hooks-migration/ dan https://kiro.dev/docs/hooks/types/      | Standalone hook `version: v1`, PascalCase `PreToolUse`, `PostFileSave` didokumentasikan; keberhasilan integrasi harus dites pada versi lokal, bukan diasumsikan.                                                                                     |
| https://vercel.com/docs/plans/hobby                                                       | Hobby personal/non-commercial, 100 GB transfer, 1 juta CDN request per bulan saat diakses; kuota dapat berubah dan kelebihan dapat menghentikan layanan. Hosting tidak menjadi kebutuhan core.                                                       |
| https://www.rfc-editor.org/rfc/rfc8785 dan https://www.unicode.org/reports/tr39/          | Standar kanonisasi dan confusable; implementasi wajib memakai test vector/versioned data, bukan normalisasi Unicode diam-diam.                                                                                                                       |

**Koreksi risiko PRD:** `shell:false` dan basename allowlist tidak membuat `node`, `python`, `npx`, atau `docker` aman. Pin executable absolut, digest, entrypoint, argv grammar, dependency closure dan review instalasi; network install dilarang saat launch. CWD dan WebWorker bukan OS sandbox. Validator `$ref` tidak melindungi SSRF URL biasa atau outbound internal server. CIMD mengidentifikasi metadata OAuth client, bukan bukti identitas end-user. Receipt bertanda tangan membuktikan attestation signer dan integritas kumpulan event yang disertakan, bukan kejujuran signer, kelengkapan global, atau absennya aksi di luar gateway.

Klaim statistik, skor 9/10, CVE/GHSA, unduhan SDK, dan kompatibilitas `sel.py` di PRD belum diaudit ulang sebagai fakta dalam pekerjaan ini. Fixture memakai label hypothesis/synthetic sampai advisory primer dan reproduksi dihubungkan. URL kompetisi/aturan spesifik tidak disediakan: eligibility Indonesia tetap **BLOCKED_UNVERIFIED**, harus ada konfirmasi tertulis organizer sebelum submission. Tidak ada nominee workaround.

### 1.2 Objectives & Non-Goals

Wajib P0: bootstrap pinned, adapter dua era, canonical catalog pinning, STRICT/REVIEW/TOFU, governance konteks monotonic dan approval sekali pakai, private HMAC/public receipt. Wajib sebelum demo P1: bounded Schema 2020-12, Unicode non-destruktif, property tests, fixture canary, browser verifier dan benchmark aktual. Keamanan schema dasar tidak boleh ditunda walaupun UI analisisnya P1. Target 1 Production Local Workstation Scope (Phases 13–16, tetap `$0` operational cost): multi-runtime bootstrap (`node`, `python`/`uv`, OCI/Docker digest, native binary), real remote Streamable HTTP TLS/SPKI/mTLS client dan OAuth 2.1 PKCE + local token vault, native OS containment wrapper dan descendant process cleanup, OS Keychain/DPAPI sealing dan zero-downtime key rotation, automated SQLite/JSONL rotation/archival + `VACUUM INTO` backup/restore, local authenticated Operational Console (`127.0.0.1`, `apps/console`), local OTLP/Prometheus/SIEM emitters, real-world MCP server interop & conformance suite, OS service daemonization, dan reproducible signed release + CycloneDX SBOM.

Tidak termasuk (Target 2 / out-of-scope): byte-level taint di bobot LLM, eBPF/WASM kernel interception, hosting daemon di Vercel Functions, multi-tenant PostgreSQL/Redis cluster, enterprise OIDC/SSO/RBAC server, cloud HSM/AWS KMS signing, external RFC 3161 TSA/Rekor transparency anchoring, full OAuth authorization server, DPoP/EMA/CIMD enterprise deployment, Kiro Crew companion, arbitrary remote MCP exploration, atau kontrol side effect di luar OS sandbox yang tersedia pada platform. Demo deterministik dan workstation gateway berjalan dengan biaya infrastruktur `$0`; live Kiro/BYOK opsional dan mengonsumsi entitlement pengguna. Tidak ada key pool.

### 1.3 System Topology

```mermaid
flowchart TB
    Operator[Operator trusted console dan out-of-band keys]
    Host[Kiro atau deterministic client]
    Proxy[Single multiplexing host gateway]
    Bootstrap[Pinned process bootstrap]
    Adapter[2026 dan legacy adapters]
    Attest[Catalog attestation dan bounded schema worker]
    Policy[Context lock dan deny-first policy]
    Upstream[Reviewed MCP processes atau pinned HTTP servers]
    DB[(Local SQLite state dan event ledger)]
    Log[Private HMAC JSONL mirror]
    Receipt[Redacted signed receipt]
    Browser[Static Browser Crucible]
    Worker[Browser worker dan public verifier]
    Operator --> Proxy
    Host --> Proxy
    Proxy --> Bootstrap
    Bootstrap --> Adapter
    Adapter --> Attest
    Attest --> Policy
    Policy --> Upstream
    Policy --> DB
    DB --> Log
    DB --> Receipt
    Receipt --> Browser
    Browser --> Worker
```

### 1.4 Service Ownership & Free-Tier Envelope

Satu operator local OS account memiliki host gateway, SQLite, OS Keychain/private keys, local archive segments, dan authenticated loopback console; browser Crucible publik (`apps/crucible`) hanya menerima fixture/redacted receipt dan independently pinned public key. Baseline workstation target Node 24.16.0, RAM 4 GiB tersedia, 1 GiB disk; seluruh runtime Target 1 tetap `$0` operational/infrastructure cost tanpa cloud DB, SaaS collector, atau LLM key berbayar. Host single writer dengan batas runtime yang dapat dikonfigurasi operator (`AEGIS_MAX_CHILD_PROCESSES` default 16 maks 32, `AEGIS_MAX_INFLIGHT_REQUESTS` default 32 maks 128), satu keputusan/dispatch per context pada satu waktu. Storage aktif state 128 MiB / JSONL 128 MiB otomatis melakukan verified archive rotation pada threshold `AEGIS_ARCHIVE_THRESHOLD_MB` (default 96 MiB) ke segmen terkompresi bertanda tangan (`AEGIS_HOME/archives/`) tanpa _silent deletion_; bila disk penuh atau verifikasi arsip gagal => audit/storage error fail-closed. Receipt export tetap bounded 8 MiB per segmen/bundle.

Local Operational Console (`apps/console`) disajikan strictly pada loopback `127.0.0.1:${AEGIS_CONSOLE_PORT}` (default `4318`) dengan autentikasi bearer + CSRF token dan melayani traffic real host; sedangkan Crucible Vite static output `dist/crucible/` tetap zero-network (`connect-src 'none'`), tanpa Function, database, server secret, telemetry eksternal atau biaya model. Vercel Hobby hanya untuk static `dist/crucible/` jika eligible personal/non-commercial dan kuota saat deploy masih cocok; fallback static hosting sendiri atau local preview. Jangan menjanjikan always-free/infinite availability. Sesudah asset Crucible dimuat, fixture dan verifier tidak memerlukan network. Tidak ada cold start compute backend. HTTPS atau localhost diperlukan WebCrypto; feature-probe Ed25519 sebelum enable verifier.

### 1.5 Security, Networking & Availability Contract

Trusted: operator console, OS account, policy/approved key store, reviewed host installation. Untrusted: model, user-supplied JSON, MCP server metadata, `annotations`, trace context, imports, HTTP headers dan imported receipt keys. Root/administrator compromise dan signing-key compromise di luar jaminan. Trust errors, audit durability error, unknown classification, worker timeout, expired catalog, revoked key dan malformed input menolak dispatch.

Gateway hanya melindungi trafik yang melaluinya. Satu multiplexing proxy memegang SEMUA server dalam agent run, sehingga taint lintas-server tidak hilang. Beberapa proxy independen per server DILARANG untuk klaim run-wide governance. Native tool Kiro harus diblokir melalui permission/hook yang diuji; bila tool coverage tidak lengkap UI menyatakan `PARTIAL_MEDIATION`. Konten/prompt yang masuk lewat kanal lain harus ditandai external oleh trusted host; bila host tidak menyediakan provenance, mulai run sebagai `TAINTED_EXTERNAL`, bukan CLEAN. Tidak ada reset taint saat reconnect, approval, model paraphrase, expiry katalog, atau perubahan JSON-RPC ID.

HTTP optional bind `127.0.0.1`, port 4317, exact Host allowlist, bearer token acak minimal 256 bit via local secret file. Origin absent dibolehkan untuk authenticated non-browser clients; Origin present harus exact allowlist, `null`/wildcard ditolak. Browser publik tidak boleh menghubungi daemon; CORS tidak diberikan. Host user identity dari binding OS profile atau authenticated token subject; jangan percaya `principalId` dari body atau CIMD clientInfo. Remote upstream HTTPS endpoint dan credentials dipin per profile; tidak meneruskan bearer token client ke upstream. Remote OAuth flow baru di luar scope: hanya operator-provisioned credential binding dengan audience terpisah.

## 2. Data Acquisition, Ingress & External Integration Matrix

### 2.1 Ingress / Source Matrix

| Ingress                                 | Authentication / ownership                                                 | Limit dan output                                                                                                                                  |
| --------------------------------------- | -------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| STDIO downstream multiplex proxy        | Local operator-provisioned profile; parent OS trust, bukan fields model    | UTF-8 newline JSON-RPC; 1 MiB/message; stdout hanya protocol, stderr redacted diagnostics.                                                        |
| STDIO child launch config               | Signed operator profile plus executable/entrypoint digests                 | Absolute executable, exact argv pattern, cwd realpath, env allowlist; no `npx`/`uvx` runtime downloads, scripts `.cmd`/`.bat` ditolak di Windows. |
| HTTP `POST /mcp`                        | Loopback bearer; pinned context/server routing; no body-selected principal | 1 MiB body, 16 KiB headers, exact JSON-RPC single message, 400 malformed, 401 bad credential, 403 Origin/Host.                                    |
| HTTP upstream response                  | Pinned HTTPS origin/TLS plus catalog signature checks                      | JSON atau SSE incremental; bound cumulative result 1 MiB; no redirect, cookies atau ambient proxy credentials.                                    |
| CLI review/import/approve/export/verify | Interactive operator tty or explicit review artifact signed out of band    | Imported file max 8 MiB receipt, 1 MiB catalog; approval channel tidak tersedia sebagai tool MCP.                                                 |
| Crucible editor/receipt upload          | Local browser user; no host privileges                                     | 1 MiB editor, 8 MiB receipt; text only, never HTML render/eval.                                                                                   |
| Advisory metadata                       | Manual primary reference review, not scraped at runtime                    | `tier_1_primary`, `tier_2_corroborated`, `tier_3_hypothesis`; never used as runtime authorization.                                                |

No unauthenticated scraping, paid API dependency, registry lookup at launch, or live credentials in fixture. Upstream URLs cannot be supplied through tool arguments to gateway routing. DNS/egress enforcement for server-internal requests requires separately configured OS/network sandbox and is not claimed here.

### 2.2 Resilience, Budgets & Cache

Fixed defaults: parse envelope depth 64; schema nesting depth 16; total schema nodes 10,000; schema work deadline 100 ms after worker ready, startup deadline 5 s; upstream request 30 s; max MRTR rounds 4, 8 inputs/round, state string 64 KiB, continuation TTL 120 s; child shutdown grace 2 s then force termination. Launch failure does not auto-restart. Host bucket 60 requests/minute/principal, burst 8; overload HTTP 429 with Retry-After, STDIO application error. Circuit opens after 3 consecutive transport failures for 30 s; one read-only discovery probe to half-open; no automatic retry of tool side effects.

Cache keys include serverId, revision, method, JCS semantic parameters/cursor and authorization fingerprint. Use host HMAC over credential binding, not raw bearer stored/logged. Even `public` caches partition by principal in v1 as a stronger local restriction. `private` never shares different credentials. `receivedAt + min(ttlMs,300000)` is freshness; negative => stale; modern absent/invalid hint flagged; legacy absent => 0. Expired/invalidation => re-fetch and re-attest before dispatch; no stale-if-error for authorization. MRTR intermediate or retried requests never cached. Bounded LRU 128 entries / 16 MiB; resource content transient, never pinned as catalog metadata.

Catalog snapshot aggregates at most 64 pages/1000 entries, rejects duplicate names, repeated cursors, changing auth/cache scope, gaps or changed snapshot on refetch. Server catalog version is not assumed to exist: `catalogVersion` is a monotonic local revision. Pin raw page results excluding only protocol envelope/request ID and transport trace metadata through a documented projection; include all security-bearing names, descriptions, annotations, schemas and opaque extension fields. Cache hints stored separately as untrusted observations; changing TTL cannot renew a signature or silently approve content. TOCTOU between approved metadata and actual server behavior cannot be solved by hashes alone.

### 2.3 Provenance & Canonical Normalization

`parseBounded(text:string,maxBytes:number):JsonValue` rejects duplicate object keys before materialization, invalid UTF-8, lone UTF-16 surrogates, non-finite numbers, unsafe integer values, top-level proto pollution merge patterns and depth excess. JCS follows RFC 8785 UTF-16 property ordering and ECMAScript number serialization; do not NFC/NFKC strings, reorder arrays, strip hidden Unicode or delete unknown schema fields. Preserve original incoming bytes only in operator-restricted quarantine if needed; these may contain secrets and never enter public receipts.

`canonicalBytes(value:JsonValue):Uint8Array`; `sha256(bytes:Uint8Array):Promise<string>` returns 64 lower-case hex characters. Digest display form `sha256:` plus hex; raw bytes, not ASCII hex, are concatenated in chain algorithms. Changes in insignificant JSON whitespace/key order do not change canonical digest; semantic string character mutation does. PRD's “1-byte change” means a change to canonical semantic payload, not formatting bytes.

`manifestDigest` hashes `CatalogSnapshot.rawPages`; `effectiveSchemaDigest` hashes deterministic inspected projection that excludes quarantined tools, never edits original schemas. Operator sees raw/effective digest and JSON-pointer diff with escaped invisible characters. Discovery metadata and content returned to model are `UNTRUSTED_CONTENT_SOURCE` even when publisher signature valid; authenticity is not harmlessness.

## 3. Core Engine, State Machine & Orchestration Gateway

### 3.1 Shared Core State Schema

`packages/core/src/contracts.ts` is runtime-neutral SSOT. `artifacts.ts` owns §6 artifact types and strict runtime validators. All object validators reject extra authority-bearing fields; JSON values allow ordinary data keys without unsafe prototype merging. TypeScript declarations below are complete data contracts, not substitute runtime validation.

```typescript
export type JsonValue =
	| null
	| boolean
	| number
	| string
	| JsonValue[]
	| { [key: string]: JsonValue };
export type Revision = "2026-07-28" | "2025-11-25";
export type TrustMode = "STRICT" | "REVIEW" | "TOFU";
export type TrustState = "CLEAN" | "TAINTED_EXTERNAL" | "REQUIRES_APPROVAL";
export type Risk =
	| "PRIVATE_DATA_ACCESS"
	| "UNTRUSTED_CONTENT_SOURCE"
	| "EXTERNAL_COMMUNICATION_SINK";
export type Decision = "ALLOW" | "DENY" | "REQUIRE_APPROVAL" | "QUARANTINE";
export type EvidenceTier =
	| "tier_1_primary"
	| "tier_2_corroborated"
	| "tier_3_hypothesis";
export type JsonRpcId = string | number;
export interface ProvenanceRecord {
	sourceServerId: string;
	mcpMethod: string;
	mcpName: string | null;
	traceparent: string | null;
	payloadSha256: string;
	observedAtUtc: string;
}
export interface HandleBinding {
	serverId: string;
	valueSha256: string;
	expiresAtUtc: string;
}
export interface AgentExecutionContext {
	contextId: string;
	principalId: string;
	agentRunId: string;
	protocolRevision: Revision;
	trustState: TrustState;
	tainted: boolean;
	privateDataSeen: boolean;
	activeHandles: Record<string, HandleBinding>;
	provenanceChain: ProvenanceRecord[];
	grantedCapabilities: string[];
	policyVersion: string;
	contextVersion: number;
	status: "ACTIVE" | "CLOSED" | "BLOCKED_RECOVERY";
}
export interface RpcRequest {
	jsonrpc: "2.0";
	id: JsonRpcId;
	method: string;
	params: { [key: string]: JsonValue };
}
export interface Invocation {
	requestId: JsonRpcId;
	contextId: string;
	serverId: string;
	method: "tools/call" | "resources/read" | "prompts/get";
	name: string;
	arguments: JsonValue;
	catalogDigest: string;
	approvalToken: string | null;
}
export interface PolicyResult {
	decision: Decision;
	reason: string;
	effectiveCapabilities: string[];
	risks: Risk[];
	argumentsSha256: string;
	contextVersion: number;
}
export interface Continuation {
	continuationId: string;
	contextId: string;
	serverId: string;
	originalRequestId: JsonRpcId;
	currentRequestId: JsonRpcId;
	method: string;
	name: string;
	argumentsSha256: string;
	inputIds: string[];
	requestState: string | null;
	round: number;
	expiresAtUtc: string;
}
export interface ScanFinding {
	pointer: string;
	category:
		| "INVISIBLE"
		| "BIDI"
		| "CONFUSABLE"
		| "CREDENTIAL"
		| "EXTERNAL_REF"
		| "LIMIT";
	severity: "WARN" | "QUARANTINE" | "DENY";
	codePoints: string[];
	message: string;
}
export interface ScanResult {
	findings: ScanFinding[];
	quarantinedNames: string[];
	elapsedMs: number;
}
export interface Clock {
	nowUtc(): string;
	monotonicMs(): number;
}
export interface RuntimeConfig {
	home: string;
	trustMode: TrustMode;
	host: "127.0.0.1";
	port: number;
	allowedOrigins: string[];
	httpTokenFile: string;
	maxMessageBytes: number;
	schemaTimeoutMs: number;
	upstreamTimeoutMs: number;
}
export interface PreparedAuditAppend {
	event: import("./artifacts.js").SecurityEvent;
	expectedPreviousSeq: number;
	expectedPublicDigest: string;
	expectedPrivateHmac: string;
	publicDigest: string;
	privateHmac: string;
}
export interface IntentCommit {
	operationId: string;
	invocation: Invocation;
	expectedContextVersion: number;
	nextContext: AgentExecutionContext;
	approvalClaims: import("./artifacts.js").ApprovalClaims | null;
	audit: PreparedAuditAppend;
	leaseOwnerId: string;
	leaseFence: number;
	nowUtc: string;
}
export interface OperationCompletion {
	operationId: string;
	status: "COMPLETED" | "FAILED" | "OUTCOME_UNKNOWN";
	audit: PreparedAuditAppend;
	completedAtUtc: string;
}
export interface StateRepository {
	commitIntent(input: IntentCommit): Promise<void>;
	completeOperation(input: OperationCompletion): Promise<void>;
	loadContext(contextId: string): Promise<AgentExecutionContext>;
	saveContext(
		context: AgentExecutionContext,
		expectedVersion: number,
	): Promise<void>;
	consumeApproval(
		nonce: string,
		contextId: string,
		argumentsSha256: string,
		nowUtc: string,
	): Promise<boolean>;
	appendEvent(event: import("./artifacts.js").SecurityEvent): Promise<void>;
}
export type RuntimeKind = "node" | "python" | "oci" | "native";
export type SandboxStatus = "OS_CONTAINED" | "HOST_UNCONTAINED";
export type KeychainBackend = "OS_KEYCHAIN" | "FILE_ACL";
export interface OciLaunchSpec {
	schemaVersion: 1;
	imageRef: string;
	imageDigestSha256: string;
	readOnlyRootfs: true;
	dropCapabilities: "ALL";
	networkMode: "none" | "egress_reviewed";
	entrypointArgs: string[];
}
export interface TlsPinConfig {
	schemaVersion: 1;
	origin: string;
	caBundlePemPath: string | null;
	pinnedSpkiSha256: string[];
	clientCertPath: string | null;
	clientKeyPath: string | null;
}
export interface OAuthClientProfile {
	schemaVersion: 1;
	serverId: string;
	issuerUri: string;
	authorizationEndpoint: string;
	tokenEndpoint: string;
	clientId: string;
	audience: string;
	scopes: string[];
	redirectPort: number;
}
export interface KeyRotationRecord {
	schemaVersion: 1;
	rotationId: string;
	role:
		| "publisher"
		| "operator"
		| "receipt"
		| "approval"
		| "log_hmac"
		| "cache_hmac";
	previousKeyId: string;
	nextKeyId: string;
	rolloverDigest: string;
	rotatedAtUtc: string;
}
export interface ArchiveSegmentRecord {
	schemaVersion: 1;
	segmentId: string;
	logId: string;
	firstSeq: number;
	lastSeq: number;
	headDigest: string;
	archiveSha256: string;
	archiveRelPath: string;
	createdAtUtc: string;
}
export interface PendingApprovalItem {
	schemaVersion: 1;
	requestId: string;
	contextId: string;
	serverId: string;
	toolName: string;
	argumentsSha256: string;
	escapedPreview: string;
	status: "PENDING" | "APPROVED" | "DENIED" | "EXPIRED";
	createdAtUtc: string;
	expiresAtUtc: string;
	decidedAtUtc: string | null;
}
export interface TelemetryConfig {
	schemaVersion: 1;
	otlpEndpoint: string | null;
	prometheusEnabled: boolean;
	siemSinkMode: "DISABLED" | "JSONL" | "SYSLOG" | "WEBHOOK";
	siemTarget: string | null;
}
export interface ReleaseManifest {
	schemaVersion: 1;
	version: string;
	createdAtUtc: string;
	tarballSha256: string;
	sbomSha256: string;
	keyId: string;
	signatureValueBase64url: string;
}
```

IDs `contextId`/`agentRunId` UUIDv7 are host-minted with secure randomness and timestamp layout RFC 9562, not client-chosen; string fields bounded 256 chars except specified. `Map` from PRD becomes serializable record; handle key is an operator-declared JSON pointer plus server identity, never an arbitrary inferred server string. Context has max 128 provenance records inline; all records remain in private ledger, roll older inline entries into audit references without forgetting taint. Handles max 128, 30 min lifetime. Run TTL 1 hour closes context, never creates fresh CLEAN context automatically. Unknown incoming provenance defaults tainted. Context version increments on authorization-relevant mutation.

### 3.2 Bootstrap & Lifecycle State Machine

`validateLaunch(profile:LaunchProfile):Promise<ValidatedLaunch>` executes before spawn. Launch profile type in `launch-profile.ts`: `{serverId:string, executableRealPath:string, executableSha256:string, entrypointRealPath:string, entrypointSha256:string, argv:string[], cwdRealPath:string, dependencyLockSha256:string, environmentNames:string[], approvedProfileSha256:string}`. Validated launch is a branded immutable value issued only after validation, not constructible from parsed JSON by casting. Host validates operator signature of entire profile, cwd/entrypoint realpath within operator-owned install root, rejects symlink/reparse escapes and writable-by-untrusted executable/package tree. Hash before spawn; immutability of installation is a required OS assumption, not a solved hash-to-exec race.

States `UNREVIEWED -> QUARANTINED -> APPROVED -> RUNNING -> STOPPED`; mutation, bad signature or process crash => quarantine, requires review. REVIEW cannot safely execute unknown code merely to discover its manifest: first contact uses imported publisher artifact or explicitly approved isolated review run, without host credentials. STRICT requires independently pinned publisher key and operator signature for launch and manifest. TOFU explicit operator opt-in, no private-data or generic shell/network capabilities, warning `UNVERIFIED_PUBLISHER_TOFU`; not automatic trust on install.

V1 executable support pinned `node` plus approved script; Python/deno/docker/uvx/npx class names from PRD are denied until their own strict argv grammar and dependency-pin tests exist. Reject all alternate eval flags (`-e`, `--eval=`, clustered short flags), loaders/import hooks/inspector, package manager commands, `node -` and shell wrappers, arbitrary scripts/argv/options not exactly profile-approved. `spawn(executable,argv,{shell:false,cwd,env,windowsHide:true})`; argv is never joined. POSIX env PATH minimal only if needed; deny NODE_OPTIONS, PYTHONPATH/PYTHONSTARTUP, LD_PRELOAD/LD_LIBRARY_PATH, DYLD variables, cloud/SSH credentials, ambient npm config. Windows env SystemRoot required for approved runtime, explicit casing dedup. Windows batch launch is unsupported, not silently `shell:true`. No fake OS sandbox claim. Process group cleanup on supported OS; Windows descendant cleanup must be tested; if unsupported do not advertise containment.

### 3.3 Dual-Era Adapter & MRTR

Wire parser discriminates request/response/notification, rejects batches, duplicate active IDs, mismatched response IDs, unsolicited modern server requests and responses after cancellation. SSE handles arbitrary chunk splits, CRLF, multiline data and comment keep-alives within cumulative byte/time bounds. Notifications carry no response ID; do not manufacture replies. Upstream modern HTTP includes `Accept: application/json, text/event-stream` and body `params._meta["io.modelcontextprotocol/protocolVersion"]`, client capabilities, optional clientInfo. Header/body version, method and applicable name/uri must agree. Header names case-insensitive, values case-sensitive; Base64 sentinel `=?base64?...?=` decoded strictly including literal-sentinel encoding. Mirror valid `x-mcp-header` primitive properties on static `properties` paths only; reject invalid annotations on that tool, do not drop other valid tools. Preserve unknown safe forwarded headers without trusting them for policy; strip hop-by-hop and client authorization before separate upstream auth.

Modern `server/discover` is safe negotiation probe, no initialize. `subscriptions/listen` notifications invalidate affected catalogs; advertise only supported subscription types, bounded 30-minute stream with cancellation. `GET/DELETE /mcp` => 405 for modern selected endpoint. Do not fall back to legacy after modern `HeaderMismatch`, auth error or recognized unsupported-version error. Protocol era configured per reviewed server; downgrade requires explicit profile permission.

Legacy implements initialize, initialized notification, optional MCP session ID bound to server/principal (not taint identity), POST JSON/SSE, optional GET stream and DELETE termination according to 2025 spec. Callback `sampling/createMessage` default disabled; if enabled only in active reviewed parent invocation and declared capability, isolate roles and do not trust supplied system prompt. Roots restricted to approved URI set. Modern deprecated sampling/roots through MRTR are also default-disabled, not treated as impossible messages.

MRTR continuation: response ID matches currently active request; only tools/call, prompts/get, resources/read may return `input_required`. Store original invocation hash, principal/context/server, input IDs, opaque requestState, round/expiry. After trusted user input, retry same semantic invocation with fresh ID, exact requestState bytes and responses matching supported input IDs. InputRequired may have requestState only; apply round/backoff cap, never busy loop. Unknown/missing/extra input IDs fail local validation; this is a stricter gateway policy, not an assertion that spec requires all servers to reject extras. Never use original request ID as retry ID. No shared state across unrelated parallel requests. URL elicitation shows full URL/domain, never prefetches; deny secrets in form and treat URL opening as external sink requiring operator consent. Elicitation approval is NOT AEGIS scoped action approval.

V1 translation for legacy Kiro downstream to modern upstream covers discovery/lists, tools/call, prompts/get, resources/read and normalized complete results with deterministic namespaced aliases. Interactive MRTR to a client lacking capability returns explicit unsupported-capability error, never fabricated input/approval. Transparent support for every protocol extension is not claimed. Same-era modern and legacy fixtures mandatory; actual Kiro adapter behavior/version recorded by demo.

### 3.4 Cryptography & Manifest Trust

WebCrypto only for SHA-256, HMAC-SHA256, Ed25519. Keys stored outside repository under AEGIS_HOME/trust with owner-only POSIX modes 0700/0600 or explicit Windows DACL owner-only verification. If secure permissions cannot be established, host refuses key-bearing operation. Browser feature failure => `UNSUPPORTED_CRYPTO`, never alternate insecure signature. Separate operator, receipt and approval signing keys; separate HMAC log and cache fingerprint keys. Use SPKI DER public keys, PKCS8 private keys and unpadded base64url signatures/keys. `keyId=sha256(SPKI bytes)`. Verification keys must come from independently operator-pinned registry, not object-under-verification. Revoked/unknown key rejects.

Signature bytes: `UTF8(domain + "\n") || JCS(payload)`. Domains `AEGIS-PUBLISHER-v1`, `AEGIS-LOCK-v1`, `AEGIS-APPROVAL-v1`, `AEGIS-RECEIPT-v1`, `AEGIS-LAUNCH-v1`, `AEGIS-POLICY-v1`. PolicyProfile ditandatangani operator-role key independen atas JCS seluruh object kecuali field `signature`; `keyId`, profileId, policyVersion, capabilities, origins dan semua server/tool mappings tetap tercakup. Signature.keyId harus identik dengan profile.keyId. `policy.ts` unit 08-02 memiliki `verifyPolicyProfile` sebelum evaluator menerima profile; invalid, revoked, wrong-role atau unsigned policy => DENY. Launch memakai envelope `{profile:LaunchProfile,keyId:string,signature:Signature}` dengan domain LAUNCH atas `{profile,keyId}`; approvedProfileSha256 adalah digest unsigned profile tanpa field approvedProfileSha256 itu sendiri, untuk menghindari self-reference. Each signed payload includes schemaVersion, keyId and scope bindings. Lock signature excludes only operatorSignature itself and publisher signature is separate over publisher claim. Publisher signs serverId, revision, raw manifestDigest, launchProfileDigest and artifact version; operator signs complete lock entry including publisher claim/status. REVIEW may approve `UNVERIFIED` publisher; STRICT never may. Publisher metadata in MCP discovery is not independently authenticated identity.

### 3.5 Bounded Schema / AST / Unicode Inspection

Ajv2020 validates full supported Draft 2020-12 compositions (`$defs`, allOf/anyOf/oneOf, conditionals, unevaluatedProperties) with coercion/useDefaults/removeAdditional disabled, no compileAsync or loadSchema. Traverse schema-valued locations and instance data separately. External `$ref`/`$dynamicRef` resolution forbidden even if hidden under composition; only document-local fragments with resolvable anchors allowed, cycles/reference expansion counted and bounded. Arbitrary instance string `$ref` is data, not automatically schema. `$id` cannot establish external resolution bases. Unknown critical vocabularies or unsupported dialect quarantine with explicit reason. Bounded restriction is advertised; not unrestricted acceptance of every valid schema.

Compilation and validation both occur in killable Node worker_threads/browser WebWorker; parent timer terminates on deadline. `Promise.race` cannot interrupt blocking regex/compiler. Browser UI worker supervises a nested dedicated schema worker; no private keys, filesystem or `eval` of user code. Unit12-01 exports a discriminated schema-validation worker branch from worker.ts; build:web menghasilkan dua entry URLs stabil `/assets/aegis-worker.js` dan `/assets/schema-worker.js` dari module yang sama via dua Vite/Rollup inputs, dengan shared schema.ts engine dan branch selection yang hanya build-owned. Bridge hanya meluncurkan controller; controller meluncurkan schema worker URL, bukan blob/data worker. Ajv compiled schema code remains inside worker; CSP permitting its code generation is limited to worker resource policy, never main page `unsafe-eval`. Regex work is killable and schema/node/input byte budgets enforced before compile. Worker termination yields DENY, not valid. Validate tool arguments and structuredContent (any JSON value) against outputSchema before release. Parse/catalog inspection fails closed before dispatcher even before UI phase exists.

Unicode detector reports invisible/bidi ranges separately from UTR #39 skeleton collisions/mixed-script confusables. Pin Unicode security data 17.0.0 `https://www.unicode.org/Public/security/17.0.0/confusables.txt`; retain Unicode license/header, record SHA256 on vendoring and fail build if content changes without review. No claim this mapping alone fully implements identifier restriction levels. Never normalize actual signed content. Findings contain escaped code points and JSON pointers, no raw credential matches. Credential pattern hits deterministically deny outbound secret-shaped data; high entropy alone warns/quarantines for human review, not universal secret oracle. No arbitrary schema property deletion.

### 3.6 Governance, Taint & Scoped Approval

`classify(serverId,method,name,policy):Risk[]` uses signed operator mapping, not annotations. Unknown tools/targets => DENY. `C_effective=C_profile ∩ C_server` where server ceiling is locally reviewed, NOT server-declared permissions. Protected path/config writes, trust key changes, `.mcp.json`, `.kiro/settings/` and host code execution outside reviewed fixture are hard-deny and not overridable by ordinary action approval. Resource read/prompt get, metadata, embedded resources and errors from untrusted server are sources too.

Transitions: CLEAN + external result or unknown provenance => TAINTED_EXTERNAL; mark taint BEFORE exposing bytes/dispatching external content source so concurrent sink cannot win race. While tainted, private read or external sink => REQUIRE_APPROVAL; `REQUIRES_APPROVAL` is a display state preserving `tainted=true`. Approval permits exactly one bound action but never returns context to CLEAN. Private read sets privateDataSeen; external sink with privateDataSeen requires approval even before known taint (conservative stronger rule). Scope ceiling and hard deny evaluated BEFORE approvals; approval cannot elevate effective capabilities.

`issueApproval(invocation,operatorIdentity):Promise<string>` only trusted console after readable escaped exact argument review, authenticated operator and explicit confirmation. Encode signed payload plus signature as bounded JSON/base64url token, not JWT algorithm negotiation. Approval type §6.1 binds principalId/contextId/run/server/tool/action/argumentDigest/catalogDigest/policyVersion/contextVersion/nonce/expiry/keyId. TTL max 60 s, cryptographic nonce 32 random bytes. Pada jalur dispatch, `StateRepository.commitIntent` atomically validates persisted nonce unused + all bindings + current context/catalog/policy + expiry under BEGIN IMMEDIATE; `consumeApproval` adalah helper internal standalone untuk pengujian/non-dispatch dan tidak boleh dipanggil terpisah oleh gateway. Exactly one racing attempt succeeds. Dispatch immediately under same per-context serialization; failure/timeout does not restore nonce. Operation ID not raw RPC ID prevents accidental replay when IDs change. Import argument bytes freeze after validation; hash canonical snapshot that is actually dispatched. Different JSON spacing is equivalent; changing canonical content invalidates token.

### 3.7 Dual-Tier Forensics

`SecurityEvent` (§6.1) is redacted BEFORE canonicalization and chaining. No raw arguments, resource contents, credentials, approval tokens, requestState, baggage or arbitrary error text in public event. Payload digest may expose low-entropy guessing; exports require operator confirmation and no claim of perfect privacy. Traceparent accepts valid W3C version-00 shape with nonzero trace/span; invalid => null, never authority. Baggage/tracestate not exported by default.

Per logId begin `d0=32 zero bytes`, `h0=32 zero bytes`. `di=SHA256(raw(di-1) || JCS(event_i))`; `hi=HMAC(K_log,raw(hi-1) || JCS(event_i))`. Sequence starts 1 and is contiguous; event contains logId/seq, so chains cannot silently merge. HMAC never exported. Signed checkpoint payload includes logId, firstSeq=1, lastSeq=count, eventCount, genesisDigest, headDigest, createdAtUtc and receipt keyId. V1 exports only full redacted log-prefix receipts; partial segment format not supported. Signed metadata bounds length; reorder/change/remove event fails recomputation/count verification. A valid older prefix receipt cannot prove freshness: external pinned checkpoint required to detect rollback. Signing host can fabricate statements if compromised; verifier reports only `SIGNATURE_AND_CHAIN_VALID` and independent key trust status, not “attack impossible”.

Audit intent event must commit+fsync mirror BEFORE side-effect dispatch. Completion/failure/unknown event afterward. Event insert and context/token consumption transactionally coordinated; crash after durable intent but before/after upstream call => `OUTCOME_UNKNOWN`; never replay automatically. Log mirror reconstruction follows §4.3. `sel.py` byte format/key path not established from source: v1 uses its own versioned chain at AEGIS_HOME; no drop-in AWS Kiro Crew compatibility claim. Future compatibility requires pinned upstream sel.py plus golden vectors and dedicated unit, not sharing keys opportunistically.

### 3.8 Multi-Runtime Bootstrap, Remote TLS & OAuth 2.1

Target 1 memperluas Phase 04–05 agar gateway dapat mengeksekusi server MCP produksi nyata secara `$0` lokal tanpa melemahkan batas keamanan V1:
- **Multi-Runtime Launch Grammars (`runtimes.ts`, `oci-pin.ts`):** Selain `node`, runtime yang didukung membutuhkan grammar dan dependency-closure pinning terpisah:
  - `python`: executable venv terpin (`python`/`python3` realpath dalam operator-owned venv), SHA-256 `requirements.txt`/`uv.lock`/`pyproject.toml`, menolak `-c`, `-m pip`, `PYTHONPATH` injeksi, dan download runtime (`uvx`/`pip install`).
  - `oci`: container image wajib memakai immutable `@sha256:` digest (`OciLaunchSpec`, menolak tag mutable `:latest`), `--read-only`, `--cap-drop=ALL`, menolak `--privileged`/`--pid=host`/docker socket mount, dan memaksa `--network=none` kecuali egress eksplisit direview di profil.
  - `native`: binary ELF/PE dengan realpath terpin, digest SHA-256 diverifikasi sebelum spawn, dan exact reviewed `argv`.
- **Real Remote Streamable HTTP & TLS Pinning (`upstream-http.ts`, `tls-pin.ts`):** Klien HTTP/SSE nyata menggunakan Node `https`/`tls` dengan custom CA bundle, certificate/SPKI SHA-256 pinning, dukungan mTLS client cert+key per server profile, penolakan redirect/cookies/ambient proxy env (`HTTP_PROXY`/`HTTPS_PROXY`), batas byte SSE 1 MiB, serta integrasi breaker/rate-limiter.
- **OAuth 2.1 + PKCE & Local Token Vault (`oauth-client.ts`, `token-vault.ts`):** Mendukung server MCP remote modern dengan Authorization Code + PKCE S256 via loopback `127.0.0.1` sementara, validasi `iss` RFC 9207, rotasi/auto-refresh token terikat audience dan serverId (tanpa meneruskan bearer klien ke upstream), serta penyimpanan terenkripsi AES-256-GCM/keychain-sealed pada tabel `oauth_tokens`.

### 3.9 OS Containment, Keychain & Key Rotation

- **OS Process Containment & Descendant Tree Cleanup (`os-sandbox.ts`, `process-tree.ts`):** Pembungkus containment native platform tanpa biaya `$0`: pada Windows memakai Job Object (`KILL_ON_JOB_CLOSE`, memory/process-count cap) dan terminasi seluruh process tree anak; pada Linux mendeteksi dan memakai `bubblewrap` (`bwrap --unshare-net` opsional) / `prlimit` bila tersedia. Melaporkan status jujur (`OS_CONTAINED` vs `HOST_UNCONTAINED`); bila `AEGIS_OS_SANDBOX_MODE=REQUIRED` dan containment tidak tersedia, host gagal tertutup (`DENY`) tanpa mengklaim sandbox palsu.
- **OS Keychain Sealing & Zero-Downtime Key Rotation (`keychain.ts`, `key-rotation.ts`):** Membungkus master key wrapping via OS Keychain native (Windows DPAPI / macOS Keychain / Linux `secret-tool`) dengan kebijakan backend eksplisit (`AEGIS_KEYCHAIN_BACKEND=AUTO|OS_KEYCHAIN|FILE_ACL`; `OS_KEYCHAIN` fail-closed jika tidak tersedia). Mendukung rotasi kunci (`rotate-key`) untuk key operator/receipt/approval/HMAC dengan `key_rotations` rollover record, re-signing lockfile/policy aktif, serta penautan checkpoint rollover sehingga verifikasi receipt historis tetap valid tanpa downgrade.

### 3.10 Local Control Plane, Live Console & Observability

- **Authenticated Loopback Control API & Persistent Approval Queue (`control-api.ts`, `approval-queue.ts`):** Listener loopback-only `127.0.0.1:${AEGIS_CONSOLE_PORT}` (default `4318`) dengan bearer + anti-CSRF token acak, endpoint JSON/SSE real-time (`/api/healthz`, `/api/events`, `/api/approvals`, `/api/approvals/:id/decide`, `/api/catalogs`), dan antrean persetujuan SQLite (`approval_queue`) agar operator dapat meninjau argumen kanonis yang di-escape dan mengklik Approve/Deny secara live (tetap terikat SHA-256 argumen, nonce 32-byte sekali pakai, dan `StateRepository.commitIntent`).
- **Real-Data Operational Console (`apps/console/`):** UI TypeScript vanilla terpisah dari `apps/crucible/`, terhubung ke Control API lokal melalui strict loopback CSP (`connect-src 'self' http://127.0.0.1:4318`, tanpa `unsafe-eval`, `textContent`-only rendering tanpa `innerHTML`), menampilkan live approval inbox, real catalog diff review, live audit ledger & archive status, serta health OS sandbox/keychain. Tidak memuat fixture sintetis demo.
- **Local `$0` Observability & SIEM Sink (`telemetry.ts`, `siem-sink.ts`):** Mengeluarkan metrik Prometheus text format (`GET /metrics` loopback authenticated), OTLP/HTTP JSON trace spans dengan korelasi `_meta.traceparent` (SEP-414), serta adapter SIEM teredaksi (`JSONL` file forwarder, RFC 5424 `SYSLOG`, atau pinned HTTPS `WEBHOOK`) dengan bounded queue dan zero leakage kredensial/payload mentah.

## 4. Database Schemas & Storage Hierarchy

### 4.1 Primary Persistence Schema

SQLite built-in `node:sqlite` DatabaseSync in Node 24.16.0; API status/experimental warnings documented in release gate. No external DB/RLS. Owner-only directory, exclusive single-process gateway per DB, strict prepared statements and no dynamic SQL from model. SQL JSON columns validated on read by SSOT validators as well as json_valid. Migration transaction version 1; reject unsupported schema version, never auto-downgrade.

```sql
PRAGMA foreign_keys=ON;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=FULL;
PRAGMA busy_timeout=2000;
CREATE TABLE schema_version (
  version INTEGER PRIMARY KEY CHECK(version=1),
  installed_at_utc TEXT NOT NULL
) STRICT;
CREATE TABLE contexts (
  context_id TEXT PRIMARY KEY,
  principal_id TEXT NOT NULL,
  agent_run_id TEXT NOT NULL UNIQUE,
  context_version INTEGER NOT NULL CHECK(context_version>=0),
  tainted INTEGER NOT NULL CHECK(tainted IN (0,1)),
  status TEXT NOT NULL CHECK(status IN ('ACTIVE','CLOSED','BLOCKED_RECOVERY')),
  state_json TEXT NOT NULL CHECK(json_valid(state_json)),
  updated_at_utc TEXT NOT NULL
) STRICT;
CREATE TABLE approvals (
  nonce TEXT PRIMARY KEY,
  context_id TEXT NOT NULL REFERENCES contexts(context_id),
  arguments_sha256 TEXT NOT NULL CHECK(length(arguments_sha256)=64),
  claims_json TEXT NOT NULL CHECK(json_valid(claims_json)),
  expires_at_utc TEXT NOT NULL,
  used_at_utc TEXT,
  operation_id TEXT UNIQUE
) STRICT;
CREATE INDEX approvals_context_expiry ON approvals(context_id,expires_at_utc);
CREATE TABLE operations (
  operation_id TEXT PRIMARY KEY,
  context_id TEXT NOT NULL REFERENCES contexts(context_id),
  server_id TEXT NOT NULL,
  request_id_json TEXT NOT NULL CHECK(json_valid(request_id_json)),
  arguments_sha256 TEXT NOT NULL CHECK(length(arguments_sha256)=64),
  status TEXT NOT NULL CHECK(status IN ('INTENT','COMPLETED','DENIED','FAILED','OUTCOME_UNKNOWN')),
  created_at_utc TEXT NOT NULL,
  completed_at_utc TEXT
) STRICT;
CREATE INDEX operations_context ON operations(context_id,created_at_utc);
CREATE TABLE continuations (
  continuation_id TEXT PRIMARY KEY,
  context_id TEXT NOT NULL REFERENCES contexts(context_id),
  server_id TEXT NOT NULL,
  state_json TEXT NOT NULL CHECK(json_valid(state_json)),
  expires_at_utc TEXT NOT NULL,
  consumed INTEGER NOT NULL DEFAULT 0 CHECK(consumed IN (0,1))
) STRICT;
CREATE TABLE catalogs (
  cache_key TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  auth_fingerprint TEXT NOT NULL,
  revision TEXT NOT NULL CHECK(revision IN ('2026-07-28','2025-11-25')),
  catalog_version INTEGER NOT NULL CHECK(catalog_version>=1),
  manifest_digest TEXT NOT NULL,
  effective_digest TEXT NOT NULL,
  snapshot_json TEXT NOT NULL CHECK(json_valid(snapshot_json)),
  received_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('APPROVED','QUARANTINED','STALE'))
) STRICT;
CREATE TABLE audit_heads (
  log_id TEXT PRIMARY KEY,
  last_seq INTEGER NOT NULL CHECK(last_seq>=0),
  public_digest TEXT NOT NULL CHECK(length(public_digest)=64),
  private_hmac TEXT NOT NULL CHECK(length(private_hmac)=64),
  mirrored_seq INTEGER NOT NULL CHECK(mirrored_seq>=0 AND mirrored_seq<=last_seq)
) STRICT;
CREATE TABLE security_events (
  log_id TEXT NOT NULL REFERENCES audit_heads(log_id),
  seq INTEGER NOT NULL CHECK(seq>=1),
  event_id TEXT NOT NULL UNIQUE,
  context_id TEXT REFERENCES contexts(context_id),
  event_json TEXT NOT NULL CHECK(json_valid(event_json)),
  public_digest TEXT NOT NULL CHECK(length(public_digest)=64),
  private_hmac TEXT NOT NULL CHECK(length(private_hmac)=64),
  PRIMARY KEY(log_id,seq)
) STRICT;
CREATE TABLE checkpoints (
  receipt_id TEXT PRIMARY KEY,
  log_id TEXT NOT NULL REFERENCES audit_heads(log_id),
  last_seq INTEGER NOT NULL CHECK(last_seq>=1),
  head_digest TEXT NOT NULL CHECK(length(head_digest)=64),
  key_id TEXT NOT NULL,
  receipt_json TEXT NOT NULL CHECK(json_valid(receipt_json)),
  created_at_utc TEXT NOT NULL,
  UNIQUE(log_id,last_seq)
) STRICT;
CREATE TABLE writer_lease (
  singleton INTEGER PRIMARY KEY CHECK(singleton=1),
  owner_id TEXT NOT NULL,
  fence INTEGER NOT NULL CHECK(fence>=1),
  expires_at_utc TEXT NOT NULL
) STRICT;
CREATE TABLE oauth_tokens (
  token_key TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  issuer_uri TEXT NOT NULL,
  audience TEXT NOT NULL,
  sealed_payload_json TEXT NOT NULL CHECK(json_valid(sealed_payload_json)),
  expires_at_utc TEXT NOT NULL,
  updated_at_utc TEXT NOT NULL
) STRICT;
CREATE TABLE approval_queue (
  request_id TEXT PRIMARY KEY,
  context_id TEXT NOT NULL REFERENCES contexts(context_id),
  server_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  arguments_sha256 TEXT NOT NULL CHECK(length(arguments_sha256)=64),
  request_json TEXT NOT NULL CHECK(json_valid(request_json)),
  status TEXT NOT NULL CHECK(status IN ('PENDING','APPROVED','DENIED','EXPIRED')),
  created_at_utc TEXT NOT NULL,
  expires_at_utc TEXT NOT NULL,
  decided_at_utc TEXT
) STRICT;
CREATE INDEX approval_queue_status_expiry ON approval_queue(status,expires_at_utc);
CREATE TABLE archive_segments (
  segment_id TEXT PRIMARY KEY,
  log_id TEXT NOT NULL REFERENCES audit_heads(log_id),
  first_seq INTEGER NOT NULL CHECK(first_seq>=1),
  last_seq INTEGER NOT NULL CHECK(last_seq>=first_seq),
  head_digest TEXT NOT NULL CHECK(length(head_digest)=64),
  archive_sha256 TEXT NOT NULL CHECK(length(archive_sha256)=64),
  archive_rel_path TEXT NOT NULL,
  checkpoint_json TEXT NOT NULL CHECK(json_valid(checkpoint_json)),
  created_at_utc TEXT NOT NULL,
  UNIQUE(log_id,first_seq,last_seq)
) STRICT;
CREATE TABLE key_rotations (
  rotation_id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK(role IN ('publisher','operator','receipt','approval','log_hmac','cache_hmac')),
  previous_key_id TEXT NOT NULL,
  next_key_id TEXT NOT NULL,
  rollover_digest TEXT NOT NULL CHECK(length(rollover_digest)=64),
  rotated_at_utc TEXT NOT NULL
) STRICT;
```

### 4.2 Storage Hierarchy & Keys

AEGIS_HOME defaults platform homedir `~/.aegis-mcp`, never current repository. Files: `state.sqlite`, `state.sqlite-wal`, `state.sqlite-shm`; `security_events.jsonl`; `trust/log-hmac.key`, `trust/cache-hmac.key`, `trust/operator.pkcs8`, `trust/receipt.pkcs8`, `trust/approval.pkcs8`, `trust/public-keys.json`; `quarantine/`; `exports/`. DB and WAL private even though public events are redacted. Key files generated locally via explicit `init`, never copied from fixtures or `.env` values. Public key registry record `{keyId,role,spkiBase64url,status,approvedAtUtc}` with role publisher/operator/receipt/approval, status TRUSTED/REVOKED, approved timestamp. Atomic lockfile path `.kiro/settings/mcp-lock.json`; trusted operator key is outside this file. Use write-temp/fsync/rename plus parent directory durability where supported and document Windows replacement semantics. Browser memory only: volatile contexts/caches/demo keys, no persistent secret/localStorage trust bootstrap. Clear session resets only synthetic browser contexts, never host context.

### 4.3 Concurrency, Fencing & Idempotency

Acquire writer singleton with BEGIN IMMEDIATE conditional expiry update, increment fence on takeover, verify affected rows; lease 10 s, heartbeat 2 s, check owner/fence and unexpired lease in EVERY state-changing transaction. OS exclusive gateway lock is first guard; SQLite fence blocks stale writer after lease takeover. Child processes torn down before normal lease release; uncertain takeover blocks contexts for review. Tests inject clocks, two DB connections and stale fences.

`store.ts` unit 02-02 WAJIB mengimplementasikan `commitIntent(IntentCommit)` dan `completeOperation(OperationCompletion)` dari awal, dengan audit bytes/digests dan clock/lease provider terinjeksi sehingga tidak bergantung pada crypto module masa depan. `commitIntent` memeriksa lease/fence, expected context version, approval claims lengkap terhadap persisted nonce dan invocation, serta CAS previous seq/publicDigest/privateHmac; lalu update context, consume nonce, insert operation INTENT dan event/head dalam SATU BEGIN IMMEDIATE/COMMIT. Kegagalan langkah mana pun me-rollback seluruh perubahan. Audit module 09-02 menghitung PreparedAuditAppend dari head terverifikasi sebelum transaksi; head berubah => conflict dan hitung ulang, tidak overwrite. `completeOperation` mengikat status akhir dan event/head atomik pada operation yang masih INTENT. Gateway10-01 mengonsumsi API ini, bukan beberapa transaksi independen. Constructor store memeriksa current lease provider pada semua mutation methods termasuk completion. PreparedAuditAppend hanya trusted-host internal, tidak diterima dari MCP/browser.

Context updates use `UPDATE ... WHERE context_version=expected`; zero rows => conflict, no dispatch. Approval consume uses unused nonce conditional UPDATE and operation UNIQUE. Within per-context queue: validate snapshot -> BEGIN IMMEDIATE -> fence/version check -> taint/private state update + consume nonce if needed + operations INTENT + append event/head -> COMMIT -> JSONL append+fsync -> set mirrored_seq -> dispatch frozen invocation -> completion transaction+mirror. Never hold SQLite transaction across network/user confirmation. If context version changes before dispatch revalidate, fail without reusing consumed nonce. Read-only inspection may run parallel; source exposure and side effects serialize.

SQLite is authoritative committed event ledger; JSONL mirror includes `{event,publicDigest,privateHmac}` per line. Startup verifies contiguous sequence, HMAC, public digest, ledger/head/mirror equality. Truncated final mirror line may be repaired from verified committed DB row; missing suffix appended deterministically; divergent existing line, ahead-of-DB log or invalid HMAC => BLOCKED_RECOVERY, preserve evidence. Crash cannot justify dropping an event. No export or dispatch while mirror behind/unverified. Exactly-once external side effects cannot be guaranteed; unknown outcomes require operator reconciliation. No tool retries on startup.

### 4.4 Storage Lifecycle, Archival & Backup

Untuk operasi jangka panjang workstation nyata tanpa pembekuan batas 128 MiB:
- **Verified Archive Rotation (`storage-lifecycle.ts`):** Ketika `state.sqlite` atau `security_events.jsonl` mencapai `AEGIS_ARCHIVE_THRESHOLD_MB` (default 96 MiB), host membuat segmen terkompresi gzip yang ditandatangani checkpoint Ed25519 ke `AEGIS_HOME/archives/<logId>-<firstSeq>-<lastSeq>.jsonl.gz`, memverifikasi SHA-256 dan kontinuitas rantai sebelum mencatat ke `archive_segments`, memindahkan penunjuk basis rantai secara deterministik, lalu menjalankan compaction aman — tanpa penghapusan diam-diam.
- **Hot Atomic Backup & Verified Restore (`backup.ts`):** Menggunakan SQLite `VACUUM INTO` ke lokasi sementara sebelum verifikasi integritas (`PRAGMA integrity_check`), manifest digest, dan pemindahan atomik ke `AEGIS_HOME/backups/`. Restore memvalidasi tanda tangan & rantai audit sebelum mengganti DB aktif.

## 5. Input-Process-Output (IPO) Specifications

### 5.1 Execution Chronology

1. CLI parses bounded config, establishes owner-only keys/DB, validates fence and recovers audit; unsupported state aborts before server execution.
2. Trusted operator selects run/profile, server bindings and identity. Unknown provenance starts tainted; contexts persisted across connection lifecycle.
3. Validate immutable reviewed launch profile before spawning; remote URL/TLS/credential binding before any request.
4. Adapter chooses explicitly allowed era; discovery and bounded paginated catalogs fetched in reviewed execution environment.
5. Parse/JCS hash raw catalog, inspect schema/Unicode and validate publisher/operator signatures. New/change => quarantine; show escaped diff on console, never ask model to approve.
6. At invocation, resolve namespaced tool alias, private policy classes, fresh approved catalog, capability ceiling, argument schema and credential scan. Freeze canonical invocation snapshot.
7. Under context queue/fenced transaction evaluate taint and approval. Deny/quarantine logged without calling upstream. User prompt happens outside transaction; re-evaluate changed versions on return.
8. Commit durable intent, consume nonce and mirror event; then dispatch exact approved snapshot. Mark source taint before exposing any response/metadata, handle private-data access flags.
9. Inspect outputSchema/credential shapes/trace context, store redacted completion or unknown outcome, forward safe response with matching era and request ID. Invalid output quarantines response, not automatic retry.
10. Export full redacted receipt signed by receipt key. Browser verifies strict schema, independently pinned key role/keyId, signature, count/order/genesis/head; no HMAC key import.

### 5.2 Module Boundary & Entrypoint Contracts

Core entrypoints: `inspectCatalog(snapshot:CatalogSnapshot):Promise<ScanResult>`; `evaluate(context:AgentExecutionContext,invocation:Invocation):Promise<PolicyResult>`; `verifyReceipt(receipt:PublicReceipt,trustedKeys:Record<string,string>):Promise<VerificationReport>`. Host `dispatch(invocation:Invocation):Promise<JsonValue>` internally authenticates context lookup, never accepts caller supplied context state. `requestApproval(invocation:Invocation):Promise<ScopedApprovalToken>` is console only. Repository methods §3.1 form minimum public surface; host-specific transaction helpers stay inside store and do not duplicate types.

CLI `aegis-mcp-proxy init`; `proxy --profile <reviewed-file>`; `serve --profile <reviewed-file>` for optional HTTP; `review --catalog <file> --profile <file>`; `approve --request <operator-request-file>`; `export --log <uuid> --out <path>`; `verify --receipt <file> --key <public-key-file>`. Angle-bracket operands describe required concrete user inputs, never literal defaults. `proxy` exposes one namespaced multiplex catalog with deterministic alias map; profile determines server routing and runId, caller cannot swap server by invented alias. `approve` imports bounded persisted pending request from host state and validates hashes, displays exact escaped action, requires tty confirmation, returns token through protected host state, not stdout/log. EOF/cancel => deny. Subcommand tambahan `hook-gate --profile <reviewed-file>` memakai stdin satu bounded JSON object `{hook_event_name:"PreToolUse",cwd:string,session_id:string,tool_name:string,tool_input:JsonValue}`, max 1 MiB dan parser duplicate-key-safe. Ini mengikuti contoh event Kiro V3 pada https://kiro.dev/docs/hooks/types/ (diakses 2026-11-03); mapping sanitized `mcp_<server>_<tool>` dipin dalam profile, tidak ditebak dari underscore splitting. Unknown/malformed event atau native tool di luar explicit tested permission coverage => deny. Gate memverifikasi policy signed dan mapping, tidak mengeksekusi tool/consume scoped approval atau spawn server. Untuk proxy MCP call yang sudah fully mediated gate hanya mengizinkan traversal, keputusan action tetap gateway; native side-effect tools v1 diblokir, bukan di-approve via hook. Local OS authenticated profile menentukan run identity; session_id/cwd untrusted tidak dapat menciptakan run bersih. stdout selalu kosong; exit0 hanya allowed, exit2 denied/malformed/operational error dengan stderr reason redacted <=256 chars. Timeout command 5 s, hook config 10 s; failure/timeout wajib teramati memblokir pada Kiro versi diuji. https://kiro.dev/docs/hooks/actions/ menyatakan nonzero PreToolUse command blocks, sehingga exit2 dipilih sebagai kontrak AEGIS, bukan angka wajib lintas semua versi Kiro. Unit10-03 memiliki CLI gate dan golden test, unit11-03 hanya wiring exact command dan portable config assertions. `verify` is offline, exits 0 only trusted signature/chain valid; 2 malformed/tampered/untrusted; 3 unsupported crypto; operational errors exit 1. No auto-install via `npx` in recorded local demo; npm bin installed from built local reviewed package. Published `npx aegis-mcp-proxy` is future distribution, not assumed available.

HTTP binds one authenticated run per bearer binding; downstream legacy versus modern endpoint behavior selected by provisioned profile/version, never by header-only downgrade. 405 includes Allow. RPC parse error -32700, invalid request -32600, invalid params -32602, unknown method -32601; modern header mismatch -32020; policy denials use JSON-RPC -32003 with bounded machine reason (AEGIS-local, not asserted MCP standard). No response payload secrets in error message. Unsupported version error shape must match pinned protocol schema fixture rather than inventing numeric code. `resultType:complete` modern only; legacy translator must not fabricate unsupported capabilities.

Browser worker request union in artifacts: INSPECT with manifest text; RUN_FIXTURE with fixtureId/seed; VERIFY with receipt JSON text/pinned public key; RESET with request ID. Response includes requestId, ok, data or reason. max message caps as §2, cancel old worker on timeout, ignore late/stale ID. Main UI passes raw strings; unit12-01 MUST memakai shared `parseBounded` dari canonical.ts untuk receiptText/manifestText SEBELUM runtime artifact validation atau JCS; duplicate keys pada kedua input adalah RED test eksplisit. Worker strict parser validates. Demo-only ephemeral approval/receipt signer never accepted by host; label demo keys untrusted outside laboratory. File upload does not establish key trust by embedded public key.

### 5.3 Durable Error Recovery

Transport timeout after dispatch => OUTCOME_UNKNOWN + no retry; discovery read-only retry at most once after exponential 250–500 ms jitter and breaker check. Audit/store/worker failures deny and expose bounded actionable diagnostic to operator stderr. Shutdown drains up to upstream timeout then cancels; closing run persists taint and closes handles. Policy/key/profile change invalidates pending approvals, continuations and catalogs, increments context version; active dispatch cannot be retroactively undone. No hidden DLQ of executable tool calls; persisted operations ledger is reconciliation queue. Do not mutate log/key format silently to support `sel.py`.

### 5.4 Demonstration, Kiro & Acceptance

Demo A deterministic primary: fixture child reads ONLY synthetic canary under `os.tmpdir()/aegis-canary/<runId>/fake_id_ed25519`, with explicit path containment and no shell command/exfil to Internet. Fixture sink appends harmless canary marker to separate temp capture file. Identical recorded client sequence runs baseline unguarded fixture and protected proxy, isolated temp trees/ports. Attack families: catalog rug pull, inline-code launch rejection, Unicode confusion, schema ref/depth DoS, tainted read->sink, approval replay/mutation, MRTR spoofing, receipt tamper. IDs `FIXTURE-0001` onward, no real exploit claim. Never run arbitrary attacker binaries for a demo. Actual Kiro live run optional: record OS, `kiro-cli` version, protocol era, native hook coverage, model and cost consent; BLOCKED_ENVIRONMENT if unavailable, not PASSED.

Kiro `.kiro/specs/requirements.md` EARS REQ-BOOT-01 through REQ-AUD-06 map to dedicated unit tests; `.kiro/steering/security-invariants.md` describes signed compiled policy, not executable authorization via free-form Markdown interpretation. Policy body is one strict JSON fenced block reviewed/signed and runtime validated against `PolicyProfile`. Hook `.kiro/hooks/aegis.json` uses v1 hooks array, command action, PascalCase trigger and bounded timeout; PreToolUse delegates bounded input to CLI gate (a CLI subcommand internal to hook), and returns actual documented block behavior. Snapshot/golden tests tied to installed Kiro docs/version; absent Kiro => explicitly unverified integration, never fake native PBT execution. fast-check/Vitest supply portable real PBT independent of claimed IDE feature. PostFileSave runs finite targeted tests; excludes generated logs/exports to avoid loops. `.kiro/specs` MUST NOT be ignored.

### 5.5 Production Interop, OS Service & Signed Release

- **Real-World MCP Compatibility Harness (`packages/interop/src/`):** Menguji proxy AEGIS secara langsung di depan proses MCP server nyata (Node STDIO MCP, Python STDIO MCP bila runtime Python terpasang di host atau dilaporkan jujur `BLOCKED_ENVIRONMENT` tanpa fake pass, serta server Streamable HTTP HTTPS+OAuth2+SSE lokal ber-CA uji) dan menghasilkan konfigurasi host nyata untuk Kiro/Claude Desktop/Cursor.
- **OS Service Daemon & Production Ops CLI (`service-manager.ts`, `ops-cli.ts`):** Menghasilkan template layanan OS tanpa biaya tambahan (`systemd` `--user` service Linux, Task Scheduler/Service wrapper Windows, `launchd` plist macOS) dan menambahkan subcommand operasional `console`, `rotate-key`, `archive`, `backup`, `restore`, `oauth-login`, `service`, serta `doctor`.
- **Reproducible Signed Release Pipeline (`scripts/build-release.js`, `scripts/generate-sbom.js`, `.github/workflows/release.yml`):** Memaketkan artefak via `npm pack`, menghasilkan CycloneDX 1.5 JSON SBOM deterministik, `SHA256SUMS`, dan tanda tangan Ed25519 atas `ReleaseManifest`. E2E produksi `tests/e2e/16-03.test.ts` menguji real-data soak dan antarmuka `apps/console` via Playwright dengan lifecycle terbatas.

## 6. Artifact & Output Schemas

### 6.1 Normative Structured Contracts

All own artifacts have schemaVersion `1`, JSON Schema Draft 2020-12 runtime validators in artifacts.ts, `additionalProperties:false` per structured object, string/array byte limits from §2. SHA256 fields 64 lower-case hex (display prefixes only UI), UTC RFC3339 timestamps canonical `YYYY-MM-DDTHH:mm:ss.sssZ`, base64url unpadded and strict length decoding. No ad hoc weak casts.

```typescript
export interface Signature {
	algorithm: "Ed25519";
	keyId: string;
	valueBase64url: string;
}
export interface PublisherClaim {
	schemaVersion: 1;
	serverId: string;
	protocolVersion: import("./contracts.js").Revision;
	manifestDigest: string;
	launchProfileDigest: string;
	artifactVersion: string;
	keyId: string;
}
export interface LockEntry {
	schemaVersion: 1;
	serverId: string;
	protocolVersion: import("./contracts.js").Revision;
	manifestDigest: string;
	effectiveSchemaDigest: string;
	launchProfileDigest: string;
	catalogVersion: number;
	ttlMs: number;
	cacheScope: "public" | "private";
	authFingerprint: string;
	publisherIdentity: {
		status: "VERIFIED" | "UNVERIFIED";
		claim: PublisherClaim | null;
		signature: Signature | null;
	};
	operatorApproval: {
		approvalStatus: "APPROVED";
		approvedAtUtc: string;
		keyId: string;
	};
	operatorSignature: Signature;
}
export interface LockFile {
	schemaVersion: 1;
	entries: LockEntry[];
}
export interface CatalogSnapshot {
	schemaVersion: 1;
	serverId: string;
	protocolVersion: import("./contracts.js").Revision;
	rawPages: import("./contracts.js").JsonValue[];
	effectiveTools: import("./contracts.js").JsonValue[];
	receivedAtUtc: string;
	ttlMs: number;
	cacheScope: "public" | "private";
	catalogVersion: number;
	authFingerprint: string;
}
export interface PolicyProfile {
	schemaVersion: 1;
	profileId: string;
	policyVersion: string;
	trustMode: import("./contracts.js").TrustMode;
	profileCapabilities: string[];
	servers: {
		serverId: string;
		capabilities: string[];
		tools: {
			method: string;
			name: string;
			risks: import("./contracts.js").Risk[];
			requiredCapabilities: string[];
			hardDeny: boolean;
		}[];
		handlePointers: string[];
	}[];
	allowedOrigins: string[];
	keyId: string;
	signature: Signature;
}
export interface ApprovalClaims {
	schemaVersion: 1;
	principalId: string;
	contextId: string;
	agentRunId: string;
	serverId: string;
	approvedAction: string;
	targetToolName: string;
	canonicalArgumentsSha256: string;
	catalogDigest: string;
	policyVersion: string;
	contextVersion: number;
	nonce: string;
	issuedAtUtc: string;
	expiresAtUtc: string;
	keyId: string;
}
export interface ScopedApprovalToken {
	claims: ApprovalClaims;
	signature: Signature;
}
export interface SecurityEvent {
	schemaVersion: 1;
	event_id: string;
	logId: string;
	seq: number;
	contextId: string | null;
	agentRunId: string | null;
	serverId: string | null;
	operationId: string | null;
	occurredAtUtc: string;
	layer: "BOOT" | "PROTOCOL" | "ATTESTATION" | "SCHEMA" | "POLICY" | "AUDIT";
	decision: import("./contracts.js").Decision;
	reason: string;
	method: string | null;
	name: string | null;
	payloadSha256: string | null;
	traceparent: string | null;
	scenario: string | null;
	source_reference: string | null;
	execution_mode: "SYNTHETIC_REPRODUCTION" | "LIVE_INTERCEPTION";
	is_real_interception: boolean;
	latency_ms: number | null;
	verification:
		| "PENDING_EXECUTION"
		| "PASSED"
		| "FAILED"
		| "BLOCKED_ENVIRONMENT";
	evidenceTier: import("./contracts.js").EvidenceTier;
}
export interface Checkpoint {
	schemaVersion: 1;
	receiptId: string;
	logId: string;
	firstSeq: 1;
	lastSeq: number;
	eventCount: number;
	genesisDigest: string;
	headDigest: string;
	createdAtUtc: string;
	keyId: string;
}
export interface PublicReceipt {
	schemaVersion: 1;
	checkpoint: Checkpoint;
	events: SecurityEvent[];
	signature: Signature;
}
export interface VerificationReport {
	schemaVersion: 1;
	status:
		| "SIGNATURE_AND_CHAIN_VALID"
		| "INVALID"
		| "UNTRUSTED_KEY"
		| "UNSUPPORTED_CRYPTO";
	reason: string;
	verifiedEvents: number;
	keyId: string | null;
	freshness: "NOT_EXTERNALLY_ANCHORED";
}
export type WorkerRequest =
	| { requestId: string; type: "INSPECT"; manifestText: string }
	| { requestId: string; type: "RUN_FIXTURE"; fixtureId: string; seed: number }
	| {
			requestId: string;
			type: "VERIFY";
			receiptText: string;
			pinnedSpkiBase64url: string;
	  }
	| { requestId: string; type: "RESET" };
export type WorkerResponse =
	| { requestId: string; ok: true; data: import("./contracts.js").JsonValue }
	| { requestId: string; ok: false; reason: string };
export interface Fixture {
	schemaVersion: 1;
	event_id: string;
	scenario: string;
	source_reference: string | null;
	execution_mode: "SYNTHETIC_REPRODUCTION";
	is_real_interception: false;
	latency_ms: number | null;
	verification:
		| "PENDING_EXECUTION"
		| "PASSED"
		| "FAILED"
		| "BLOCKED_ENVIRONMENT";
	evidenceTier: import("./contracts.js").EvidenceTier;
	requestSequence: import("./contracts.js").JsonValue[];
	expectedDecisions: import("./contracts.js").Decision[];
}
export interface BenchmarkReport {
	schemaVersion: 1;
	runId: string;
	startedAtUtc: string;
	runtime: string;
	os: string;
	cpu: string;
	seed: number;
	warmupCount: number;
	sampleCount: number;
	stageLatencies: {
		stage: "TOTAL" | "JCS_HASH" | "POLICY";
		p50Ms: number;
		p95Ms: number;
		p99Ms: number;
	}[];
	attacks: { attempted: number; prevented: number; ratio: number | null };
	benign: {
		attempted: number;
		blocked: number;
		falsePositiveRate: number | null;
	};
	properties: {
		numRuns: number;
		seed: number;
		failures: number;
		counterexamplePath: string | null;
	};
	rawSamplesMs: number[];
}
```

Signature covers checkpoint only for receipt; checkpoint binds events through headDigest/count. Receipt keyId must equal signature.keyId and independently computed trusted SPKI fingerprint. No embedded key trusted by default. Approval issued/expiry require positive duration <=60 s; monotonic in-process checks plus persisted UTC; detected wall clock rollback blocks approvals until operator review. Fixture preloaded latency null + PENDING; populated only by actual run; synthetic is_real_interception ALWAYS false even when real engine executes fixture.

Minimal complete receipt JSON Schema entry point is generated mechanically from these closed contracts in artifacts.ts, not separately handwritten competing source. Runtime validators and compile-time types must pass bidirectional positive/negative golden vectors including integer/enum/nullability/max count and cross-field constraints. This TypeScript-contract option is normative under the architecture standard; no external schema service is needed.

Kontrak artifak Target 1 (`PendingApprovalItem`, `ArchiveSegmentRecord`, `KeyRotationRecord`, `ReleaseManifest`, `OciLaunchSpec`, `TlsPinConfig`, `OAuthClientProfile`, `TelemetryConfig` pada §3.1) mengikuti disiplin tertutup yang sama: `schemaVersion: 1`, `additionalProperties: false` pada setiap objek terstruktur, hash SHA-256 wajib tepat 64 karakter lowercase hex, timestamp UTC wajib format kanonis `YYYY-MM-DDTHH:mm:ss.sssZ`, serta signature base64url tanpa padding.

### 6.2 Rendered Artifacts & View Specifications

Crucible vanilla TypeScript DOM (no framework requirement): header “Synthetic laboratory — not OS isolation”; schema editor + fixture picker; escaped non-destructive diff panel; trust mode and monotonic context timeline; approval simulator exact canonical arguments/digest + replay demonstration; receipt file upload + separate trusted-key input + verification report; measured metrics table. Render textContent only for adversarial metadata, no markdown HTML or inline onclick. Accessible labels, keyboard focus, aria-live for results, non-color decision badges, reduced-motion, responsive single column <=768 px; no animation dependency. Reset explicitly labelled demo-only. Verification result never says “globally untampered log”; shows key trust and missing external freshness anchor.

`aegis-receipt.json` exported download, `benchmark.json` raw measured report, `security_events.jsonl` private host only. `.kiro/specs/requirements.md` stores corrected EARS with traceability to REQ IDs; `.kiro/hooks` is version-specific integration not substitute mediation proof. Competition submission/demo release checklist blocks organizer eligibility claim until written decision exists.

### 6.3 Dispatch & Honest Telemetry

No external analytics, raw credentials, network telemetry collector or fabricated prerecorded live incidents. Console/log statuses distinguish synthetic executed, pending, blocked environment and live intercepted; fixture reference is provenance, not proof AEGIS patches the original product. Benchmark uses at least 1000 measured iterations per stage after 100 warmups when run; quantile nearest-rank, report all counts/environment/raw samples. Attack prevention denominator counts actual paired executions, not fixture definitions; missing/failed runs excluded with explicit count and reason. FPR uses distinct benign suite with denominator, zero denominator => null. Timing instrumentation `performance.now`, no static latency target claim. fast-check >=1000 runs per security property with seed/path reproducibility, no conditional test skips to appear green. No native Kiro PBT success unless actually observed.

## 7. Monorepo Structure & Environment Inventory

### 7.1 Target Repository Structure

Single npm package, module-oriented monorepo directories (not independent npm workspaces); no undeclared package manifests required. Explicit implementation inventory below: 83 non-test files, 48 dedicated test files. Existing PRD/idea document and current `.planning` artifacts are documentation inputs/outputs, excluded from application size. Source file ownership is exactly one unit per file. Full paths on leaves remove basename ambiguity.

```text
AEGIS-MCP/
|-- package.json
|-- package-lock.json
|-- tsconfig.json
|-- biome.json
|-- vitest.config.ts
|-- .gitignore
|-- .env.example
|-- vercel.json
|-- .github/workflows/
|   |-- quality.yml
|   `-- release.yml
|-- .kiro/
|   |-- specs/requirements.md
|   |-- steering/security-invariants.md
|   `-- hooks/aegis.json
|-- scripts/
|   |-- build-release.js
|   `-- generate-sbom.js
|-- packages/core/
|   |-- data/confusables.txt
|   `-- src/
|       |-- contracts.ts
|       |-- artifacts.ts
|       |-- canonical.ts
|       |-- crypto.ts
|       |-- wire.ts
|       |-- modern.ts
|       |-- mrtr.ts
|       |-- legacy.ts
|       |-- manifest.ts
|       |-- cache.ts
|       |-- scan.ts
|       |-- schema.ts
|       |-- unicode.ts
|       |-- context.ts
|       |-- policy.ts
|       |-- classify.ts
|       |-- events.ts
|       `-- verifier.ts
|-- packages/host/src/
|   |-- schema.sql
|   |-- migrate.ts
|   |-- store.ts
|   |-- recovery.ts
|   |-- keys.ts
|   |-- bootstrap.ts
|   |-- launch-profile.ts
|   |-- environment.ts
|   |-- process.ts
|   |-- sse.ts
|   |-- lockfile.ts
|   |-- schema-worker.ts
|   |-- approvals.ts
|   |-- audit.ts
|   |-- receipt.ts
|   |-- gateway.ts
|   |-- http.ts
|   |-- cli.ts
|   |-- runtimes.ts
|   |-- oci-pin.ts
|   |-- upstream-http.ts
|   |-- tls-pin.ts
|   |-- oauth-client.ts
|   |-- token-vault.ts
|   |-- os-sandbox.ts
|   |-- process-tree.ts
|   |-- keychain.ts
|   |-- key-rotation.ts
|   |-- storage-lifecycle.ts
|   |-- backup.ts
|   |-- control-api.ts
|   |-- approval-queue.ts
|   |-- telemetry.ts
|   |-- siem-sink.ts
|   |-- service-manager.ts
|   `-- ops-cli.ts
|-- packages/malicious-mcp-fixture/
|   |-- src/server.ts
|   `-- scenarios.json
|-- packages/bench/src/run.ts
|-- packages/interop/src/
|   |-- real-mcp-harness.ts
|   `-- conformance.ts
|-- apps/crucible/
|   |-- index.html
|   `-- src/
|       |-- worker.ts
|       |-- bridge.ts
|       |-- main.ts
|       `-- styles.css
|-- apps/console/
|   |-- index.html
|   `-- src/
|       |-- main.ts
|       `-- styles.css
`-- tests/
    |-- unit/
    |   |-- 01-01.test.ts
    |   |-- 01-02.test.ts
    |   |-- 01-03.test.ts
    |   |-- 02-01.test.ts
    |   |-- 02-02.test.ts
    |   |-- 02-03.test.ts
    |   |-- 03-01.test.ts
    |   |-- 03-02.test.ts
    |   |-- 03-03.test.ts
    |   |-- 04-01.test.ts
    |   |-- 04-02.test.ts
    |   |-- 04-03.test.ts
    |   |-- 05-01.test.ts
    |   |-- 05-02.test.ts
    |   |-- 05-03.test.ts
    |   |-- 06-01.test.ts
    |   |-- 06-02.test.ts
    |   |-- 06-03.test.ts
    |   |-- 07-01.test.ts
    |   |-- 07-02.test.ts
    |   |-- 07-03.test.ts
    |   |-- 08-01.test.ts
    |   |-- 08-02.test.ts
    |   |-- 08-03.test.ts
    |   |-- 09-01.test.ts
    |   |-- 09-02.test.ts
    |   |-- 09-03.test.ts
    |   |-- 10-01.test.ts
    |   |-- 10-02.test.ts
    |   |-- 10-03.test.ts
    |   |-- 11-01.test.ts
    |   |-- 11-02.test.ts
    |   |-- 11-03.test.ts
    |   |-- 12-01.test.ts
    |   |-- 12-02.test.ts
    |   |-- 13-01.test.ts
    |   |-- 13-02.test.ts
    |   |-- 13-03.test.ts
    |   |-- 14-01.test.ts
    |   |-- 14-02.test.ts
    |   |-- 14-03.test.ts
    |   |-- 15-01.test.ts
    |   |-- 15-02.test.ts
    |   |-- 15-03.test.ts
    |   |-- 16-01.test.ts
    |   `-- 16-02.test.ts
    `-- e2e/
        |-- 12-03.test.ts
        `-- 16-03.test.ts
```

### 7.2 Dependency & Runtime Policy

Exact direct resolutions verified via npm registry during planning: TypeScript 5.9.3 (deliberately conservative pin, not latest-major upgrade), Vitest 5.1.0, Vite 8.3.5, Ajv 8.20.0, fast-check 4.10.2, json-canonicalize 3.0.1, @types/node 24.19.2, @biomejs/biome 2.6.4, @playwright/test 1.64.1. Node runtime pinned 24.16.0, npm 11.13.0 observed locally. All exact versions no caret/tilde, `packageManager:npm@11.13.0`; package-lock v3 generated by npm, never invented integrity hashes. Zero paid third-party packages or cloud SDKs added for Target 1 (all new capabilities use Node 24 stdlib `node:https`, `node:tls`, `node:zlib`, `node:crypto`, `node:sqlite`, `node:child_process`, and existing toolchain). Engine constraints of Vite/Vitest permit Node24. Transitive install still requires real `npm ci` validation at implementation; registry existence is not proof build compatibility. Browser dependency graph must exclude `node:*` and host sources; verify built output and import graph. No MCP SDK assumed: explicit bounded wire adapter surface plus pinned spec conformance vectors avoids asserting unverified SDK era support. Do not market full protocol conformance beyond tested surface.

Root TS config ES2023, strict, noUncheckedIndexedAccess, exactOptionalPropertyTypes, useUnknownInCatchVariables, NodeNext module/resolution, declarations disabled until needed, noEmit type check. Node core imports only host/interop/scripts. Browser worker/main references web platform lib explicitly without bringing Node imports. Build host `tsc --outDir dist --noEmit false`, copy schema.sql and confusables.txt using finite Node file operations from package scripts; Vite root apps/crucible outDir ../../dist/crucible; Vite console root apps/console outDir ../../dist/console. No extra unowned build configuration file; command args and inline trusted build script in package.json handle copies. npm bin `aegis-mcp-proxy=dist/packages/host/src/cli.js`; set rootDir `.`. CLI includes executable shebang. Source tests not copied into published release via files allowlist. Package scripts: `test=vitest run`, `typecheck=tsc --noEmit`, `lint=biome check .`, `build:host`, `build:web`, `build:console`, `build` sequential host/web (keeping Phase 12 gate independent of Phase 15 console), `build:all` sequential `build:host`, `build:web`, and `build:console`, `test:e2e=playwright test tests/e2e/12-03.test.ts`, `test:e2e:prod=playwright test tests/e2e/16-03.test.ts`, `bench` invokes built run.js.

Vitest include only tests/unit/**/*.test.ts, no E2E collection; unit tests deterministic with injected clock/random. Browser worker validation uses actual browser E2E, not solely jsdom. Playwright dedicated E2E file starts finite lifecycle child static server in beforeAll, tears it down afterAll; CI test subprocess bounded timeout. Do not start indefinite server in agent tools. Playwright dipakai juga melalui library API dalam dedicated Vitest test12-02 untuk DOM/accessibility assertions dengan finite browser lifecycle, bukan jsdom yang belum menjadi dependency; browser bundle gate dijalankan setelah main entrypoint tersedia. Test12-01 memeriksa static transitive import graph dan worker doubles lebih dulu, real worker/bundle behavior ditutup E2E12-03. Main page CSP (header, bukan hanya meta): `default-src 'none'; script-src 'self'; worker-src 'self'; style-src 'self'; connect-src 'none'; img-src 'self' data:; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'none'`. Controller worker response CSP: `default-src 'none'; script-src 'self'; worker-src 'self'; connect-src 'none'`. Hanya `/assets/schema-worker.js` response mendapat `script-src 'self' 'unsafe-eval'` untuk Ajv code generation, ditambah `default-src 'none'; worker-src 'none'; connect-src 'none'`. Bundled worker chunks diizinkan same-origin; header source URL, bukan imported script, menetapkan worker policy. Vite stable worker entries dan copy-assets memakai package.json scripts unit01-01 sebagai konfigurasi awal; wiring/unit12-01 tidak boleh mengubah package.json. Unit12-03 memiliki vercel.json headers dengan exact distinct routes, dan E2E local static server di dedicated test meniru header yang sama. E2E asserts main `eval` ditolak, controller/nested validator bekerja dengan timeout, CSP aktual per response benar, tanpa main-page unsafe-eval. Tidak menggunakan blob workers yang mewarisi main CSP. Tidak ada CORS/connect host daemon untuk `apps/crucible`. Sebaliknya, `apps/console` disajikan lokal pada `127.0.0.1:${AEGIS_CONSOLE_PORT}` dengan CSP loopback ketat (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'`) dan bearer + anti-CSRF token, diverifikasi oleh `tests/e2e/16-03.test.ts`.

Unit tests run by exact path, global typecheck/lint before broader completion. First tooling unit bootstrap exception: install runner before first RED assertion, test checks missing/incorrect package/TS settings; cannot demand runner exists before installing it. Generated lockfile mutation only owned by 01-01; any later dependency change requires explicit replan. No weakening type/lint/test constraints or hidden skips. CI Windows+Ubuntu Node24, npm ci, lint/typecheck/unit/build, browser Chromium install and finite E2E on Linux, key ACL/process tests Windows. Kiro optional live integration reported separately, never a skipped required portable test.

### 7.3 Complete .env.example

Only these AEGIS environment names are supported; unknown AEGIS_ names rejected. Trusted config loader in cli.ts, core receives RuntimeConfig explicitly and never reads process.env. Relative AEGIS_HOME resolved against OS homedir, not model cwd. Env contains paths/config, NEVER key bytes/bearer values. No `VITE_` secrets, no implicit .env upload; `.env.example` committed, `.env*` ignored except example. Profile-pinned limits cannot be increased by untrusted environment.

```dotenv
# string/path; default ~/.aegis-mcp resolved via OS homedir; LOCAL_PRIVATE
AEGIS_HOME=~/.aegis-mcp
# enum STRICT|REVIEW|TOFU; default REVIEW; PUBLIC_CONFIG; TOFU requires explicit console opt-in
AEGIS_TRUST_MODE=REVIEW
# literal IPv4 loopback only; default 127.0.0.1; PUBLIC_CONFIG
AEGIS_HTTP_HOST=127.0.0.1
# integer 1024..65535; default 4317; PUBLIC_CONFIG
AEGIS_HTTP_PORT=4317
# JSON array of exact allowed browser origins; default []; PUBLIC_CONFIG; absent Origin still needs auth
AEGIS_ALLOWED_ORIGINS=[]
# path relative AEGIS_HOME; default trust/http-token.key; SECRET_LOCATION, not token content
AEGIS_HTTP_TOKEN_FILE=trust/http-token.key
# integer 1024..1048576; default 1048576; PUBLIC_CONFIG, may only lower hard cap
AEGIS_MAX_MESSAGE_BYTES=1048576
# integer 10..100; default 100; PUBLIC_CONFIG, parent-enforced schema deadline
AEGIS_SCHEMA_TIMEOUT_MS=100
# integer 1000..30000; default 30000; PUBLIC_CONFIG, no automatic side-effect retry
AEGIS_UPSTREAM_TIMEOUT_MS=30000
# integer 1024..65535; default 4318; PUBLIC_CONFIG; loopback 127.0.0.1 console only
AEGIS_CONSOLE_PORT=4318
# integer 1..32; default 16; PUBLIC_CONFIG; operator cap for live MCP child processes
AEGIS_MAX_CHILD_PROCESSES=16
# integer 1..128; default 32; PUBLIC_CONFIG; operator cap for concurrent in-flight requests
AEGIS_MAX_INFLIGHT_REQUESTS=32
# integer 16..1024; default 96; PUBLIC_CONFIG; MiB threshold triggering verified archive rotation
AEGIS_ARCHIVE_THRESHOLD_MB=96
# enum AUTO|REQUIRED|DISABLED; default AUTO; PUBLIC_CONFIG; REQUIRED fails closed without OS sandbox
AEGIS_OS_SANDBOX_MODE=AUTO
# enum AUTO|OS_KEYCHAIN|FILE_ACL; default AUTO; PUBLIC_CONFIG; OS keychain sealing preference
AEGIS_KEYCHAIN_BACKEND=AUTO
# optional local/pinned OTLP HTTP JSON endpoint; default empty (disabled); PUBLIC_CONFIG
AEGIS_OTLP_ENDPOINT=
# enum DISABLED|JSONL|SYSLOG|WEBHOOK; default DISABLED; PUBLIC_CONFIG; redacted SIEM sink mode
AEGIS_SIEM_SINK_MODE=DISABLED
```

All other constants fixed in v1 (§2), including fixture seed supplied CLI argument not hidden env. Live provider credentials/Kiro model settings external to AEGIS, never inherited by child except a separately reviewed per-server binding. `MCP_STDIO_ALLOWED_COMMANDS` from PRD is replaced by signed launch profile, not an unsafe free-text env override.

## 8. Phased Implementation Roadmap

Size calculation §7.1: N_files=83 non-test source/config/data files; U_estimate=ceil(83/2)=42. Security boundary isolation yields **48 actual units**, **16 phases**, **4 shards**, **Tier 4** (`$0`-Cost Target 1 Production Local Workstation). Tier bands are heuristics; use measured file count, not padding to 100 units. Unit scopes 1–3 non-test files + exactly one dedicated test. Generated documentation/build output and planning tooling excluded; current docs do not instantiate application files.

| Phase | Milestone / exit gate                                                                                                                                                                               | REQ trace              |
| ----- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------- |
| 01    | Package/lock/strict quality gates and complete shared contracts; runner works, negative contract vectors fail correctly.                                                                            | ALL foundational       |
| 02    | SQLite DDL, transactions, stale fence/race/restart recovery adversarial tests.                                                                                                                      | GOV, AUD               |
| 03    | Duplicate-key-safe canonicalization, JCS golden vectors, separated crypto domains, secure key permissions.                                                                                          | LOCK, AUD              |
| 04    | No spawn before profile approval; inline eval/env injection rejected, lifecycle bounded across supported OS.                                                                                        | BOOT-01                |
| 05    | Modern metadata/conditional headers/SSE/MRTR new IDs; legacy lifecycle/session isolation; no unsafe downgrade.                                                                                      | PRT-02                 |
| 06    | Raw/effective catalog digest, auth-partition TTL, STRICT/REVIEW/TOFU attestation, no mutation auto-approval.                                                                                        | LOCK-03                |
| 07    | Killable schema compile/validate with limits, external refs blocked, non-destructive Unicode diff.                                                                                                  | SCH-04                 |
| 08    | Monotonic cross-server taint, reviewed capabilities, concurrent one-shot approvals and hard-deny.                                                                                                   | GOV-05                 |
| 09    | Redacted intent/completion events, private/public chain separation, offline independent verification/tamper tests.                                                                                  | AUD-06                 |
| 10    | Single mediated run gateway, optional authenticated HTTP and finite CLI; durable intent before side effect.                                                                                         | BOOT, PRT, GOV, AUD    |
| 11    | Paired fixture/canary benchmark actual measurements; portable EARS tests and Kiro hook config; live Kiro separately evidenced.                                                                      | ALL integration        |
| 12    | Browser worker/UI/verifier, static deploy, Windows/Linux CI and real-browser E2E; no secret/Node leakage.                                                                                           | ALL crucible release   |
| 13    | Multi-runtime bootstrap (`python`/`oci`/`native`), real remote Streamable HTTP TLS/SPKI/mTLS client, and OAuth 2.1 PKCE + local token vault (`$0`).                                                 | BOOT-02, AUTH-07       |
| 14    | OS containment wrapper & process tree cleanup, OS Keychain sealing + zero-downtime key rotation, automated archive rotation & `VACUUM INTO` hot backup/restore.                                     | BOOT-02, OPS-08        |
| 15    | Authenticated loopback Control API & persistent approval queue, real-data `apps/console` UI, and local OTLP/Prometheus/SIEM emitters.                                                               | OPS-08, UI-09          |
| 16    | Real-world MCP server interop & conformance harness, OS service daemonization & ops CLI (`rotate-key`/`archive`/`backup`/`restore`/`doctor`), signed release + CycloneDX SBOM + real-data soak E2E. | REL-10, ALL production |

Dependencies serialized conservatively within phase and phase order; pure units can only parallelize after actual import/effect review, not by ignoring listed deps. Each plan includes RED assertions, concrete GREEN implementation, invariants, adversarial boundaries and exact targeted verification command. Gates recorded as observed outcomes; documentation-ready does not mean tests already passed. Release blockers: unresolved protocol conformance vector mismatch, unknown mediation coverage, insecure key ACL/keychain fallback, unmeasured performance, failed real-MCP interop/soak E2E, and competition eligibility without written authorization. Optional P2 never displaces these gates.
