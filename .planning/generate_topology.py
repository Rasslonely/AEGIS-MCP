"""Generate the bounded implementation inventory, not implementation code."""
import json
import math
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ROWS = [
    ("Toolchain and reproducible install", ["package.json", "package-lock.json", "tsconfig.json"], ["§7.2"]),
    ("Quality gates and repository hygiene", ["biome.json", "vitest.config.ts", ".gitignore"], ["§7.2"]),
    ("Shared runtime and artifact contracts", ["packages/core/src/contracts.ts", "packages/core/src/artifacts.ts"], ["§3.1", "§6.1"]),
    ("SQLite schema and migration", ["packages/host/src/schema.sql", "packages/host/src/migrate.ts"], ["§4.1"]),
    ("Transactional state repository", ["packages/host/src/store.ts"], ["§4.2", "§4.3"]),
    ("Recovery and single-writer fencing", ["packages/host/src/recovery.ts"], ["§4.3", "§5.3"]),
    ("Bounded canonical JSON parser", ["packages/core/src/canonical.ts"], ["§2.3"]),
    ("WebCrypto domain-separated primitives", ["packages/core/src/crypto.ts"], ["§3.4", "§6.1"]),
    ("Independent public key trust store", ["packages/host/src/keys.ts"], ["§3.4", "§4.2"]),
    ("Pinned executable and argv validation", ["packages/host/src/bootstrap.ts", "packages/host/src/launch-profile.ts"], ["§2.1", "§3.2"]),
    ("Child environment minimization", ["packages/host/src/environment.ts"], ["§3.2", "§7.3"]),
    ("Child lifecycle and STDIO framing", ["packages/host/src/process.ts"], ["§2.2", "§3.2"]),
    ("JSON-RPC and SSE wire decoding", ["packages/core/src/wire.ts", "packages/host/src/sse.ts"], ["§2.1", "§3.3"]),
    ("Modern metadata headers and MRTR", ["packages/core/src/modern.ts", "packages/core/src/mrtr.ts"], ["§3.3"]),
    ("Legacy lifecycle and callback isolation", ["packages/core/src/legacy.ts"], ["§3.3"]),
    ("Canonical catalog and non-destructive projection", ["packages/core/src/manifest.ts"], ["§2.3", "§6.1"]),
    ("Authorization-partitioned catalog cache", ["packages/core/src/cache.ts"], ["§2.2", "§4.2"]),
    ("STRICT REVIEW TOFU lock attestation", ["packages/host/src/lockfile.ts"], ["§3.4", "§6.1"]),
    ("Bounded AST and credential scanning", ["packages/core/src/scan.ts"], ["§3.5"]),
    ("Killable JSON Schema validation", ["packages/core/src/schema.ts", "packages/host/src/schema-worker.ts"], ["§3.5"]),
    ("Pinned Unicode confusables and diff", ["packages/core/src/unicode.ts", "packages/core/data/confusables.txt"], ["§3.5"]),
    ("Monotonic execution contexts", ["packages/core/src/context.ts"], ["§3.1", "§3.6"]),
    ("Capability ceiling and deny-first policy", ["packages/core/src/policy.ts", "packages/core/src/classify.ts"], ["§3.6"]),
    ("Scoped approval and atomic nonce use", ["packages/host/src/approvals.ts"], ["§3.6", "§4.3"]),
    ("Redacted forensic events", ["packages/core/src/events.ts"], ["§3.7", "§6.1"]),
    ("Private HMAC and public digest chains", ["packages/host/src/audit.ts"], ["§3.7", "§4.3"]),
    ("Checkpoint signing and independent verification", ["packages/host/src/receipt.ts", "packages/core/src/verifier.ts"], ["§3.7", "§6.1"]),
    ("Audited dispatch orchestration", ["packages/host/src/gateway.ts"], ["§5.1", "§5.2"]),
    ("Loopback authenticated HTTP entrypoint", ["packages/host/src/http.ts"], ["§2.1", "§5.2"]),
    ("Proxy review approval and verify CLI", ["packages/host/src/cli.ts"], ["§5.2", "§7.2"]),
    ("Canary-only adversarial fixture server", ["packages/malicious-mcp-fixture/src/server.ts", "packages/malicious-mcp-fixture/scenarios.json"], ["§5.4", "§6.2"]),
    ("Reproducible paired benchmark harness", ["packages/bench/src/run.ts"], ["§5.4", "§6.3"]),
    ("Kiro EARS policy and hook integration", [".kiro/specs/requirements.md", ".kiro/steering/security-invariants.md", ".kiro/hooks/aegis.json"], ["§5.4", "§6.2"]),
    ("Browser-only worker and RPC bridge", ["apps/crucible/src/worker.ts", "apps/crucible/src/bridge.ts"], ["§5.2", "§6.2"]),
    ("Accessible Crucible editor and verifier", ["apps/crucible/index.html", "apps/crucible/src/main.ts", "apps/crucible/src/styles.css"], ["§6.2"]),
    ("Static deployment environment and CI", [".env.example", "vercel.json", ".github/workflows/quality.yml"], ["§1.4", "§7.2", "§7.3"]),
    ("Multi-runtime launch grammars and OCI digest pinning", ["packages/host/src/runtimes.ts", "packages/host/src/oci-pin.ts"], ["§3.8"]),
    ("Real remote Streamable HTTP client and TLS pinning", ["packages/host/src/upstream-http.ts", "packages/host/src/tls-pin.ts"], ["§3.8"]),
    ("OAuth 2.1 PKCE issuer validation and token vault", ["packages/host/src/oauth-client.ts", "packages/host/src/token-vault.ts"], ["§3.8", "§4.1"]),
    ("OS process containment and descendant cleanup", ["packages/host/src/os-sandbox.ts", "packages/host/src/process-tree.ts"], ["§3.9"]),
    ("OS keychain sealing and zero-downtime key rotation", ["packages/host/src/keychain.ts", "packages/host/src/key-rotation.ts"], ["§3.9", "§4.1"]),
    ("Automated storage rotation archival and backup", ["packages/host/src/storage-lifecycle.ts", "packages/host/src/backup.ts"], ["§4.4"]),
    ("Authenticated loopback control API and approval queue", ["packages/host/src/control-api.ts", "packages/host/src/approval-queue.ts"], ["§3.10", "§4.1"]),
    ("Real-data operational console UI", ["apps/console/index.html", "apps/console/src/main.ts", "apps/console/src/styles.css"], ["§3.10"]),
    ("OpenTelemetry OTLP metrics and SIEM sink", ["packages/host/src/telemetry.ts", "packages/host/src/siem-sink.ts"], ["§3.10"]),
    ("Real-world MCP server interop and conformance harness", ["packages/interop/src/real-mcp-harness.ts", "packages/interop/src/conformance.ts"], ["§5.5"]),
    ("OS service daemonization and ops CLI subcommands", ["packages/host/src/service-manager.ts", "packages/host/src/ops-cli.ts"], ["§5.5"]),
    ("Signed release pipeline SBOM and real-data soak E2E", ["scripts/build-release.js", "scripts/generate-sbom.js", ".github/workflows/release.yml"], ["§5.5", "§7.2"]),
]
TITLES = [
    "Contracts and Configuration",
    "Local Persistence and Recovery",
    "Canonicalization and Cryptography",
    "Secure Process Bootstrap",
    "Dual-Era Protocol Adapters",
    "Catalog Integrity and Trust Bootstrap",
    "Schema and Unicode Inspection",
    "Execution Context and Runtime Governance",
    "Dual-Tier Forensic Evidence",
    "Host Gateway and CLI Delivery",
    "Adversarial Demonstration and Kiro",
    "Browser Crucible and Release Gates",
    "Multi-Runtime Bootstrap and Real Remote MCP Auth",
    "OS Containment, Keychain, and Storage Lifecycle",
    "Local Operational Control Plane and Observability",
    "Real-World MCP Interop, OS Service, and Signed Release",
]
phases = []
previous = None
for number, title in enumerate(TITLES, 1):
    phase_id = f"{number:02d}"
    units = []
    for offset in range(3):
        label, files, refs = ROWS[(number - 1) * 3 + offset]
        uid = f"{phase_id}-{offset + 1:02d}"
        test = f"tests/e2e/{uid}.test.ts" if uid in ("12-03", "16-03") else f"tests/unit/{uid}.test.ts"
        units.append(dict(unit_id=uid, title=label, target_files=files, target_test=test, arch_refs=refs, deps=[previous] if previous else []))
        previous = uid
    phases.append(dict(phase_id=phase_id, title=title, units=units))
files = [f for phase in phases for unit in phase["units"] for f in unit["target_files"]]
assert len(files) == len(set(files))
shards = []
for index in range(4):
    group = phases[index * 4:(index + 1) * 4]
    first, last = group[0]["phase_id"], group[-1]["phase_id"]
    shards.append(dict(shard_id=f"{index + 1:02d}", phases=[p["phase_id"] for p in group], draft_path=f".planning/drafts/phases-{first}-{last}.md", phase_topology=group))
manifest = dict(project_name="AEGIS-MCP", architecture_version="1.2", domain_archetype="DATA_AI_PIPELINE", complexity_tier="Tier 4", non_test_file_count=len(files), estimated_units=math.ceil(len(files)/2), total_phases=len(phases), total_units=len(ROWS), sizing_note="Target 1 ($0-cost production local workstation): 83 non-test files across 48 units and 16 phases in 4 shards.", shards=shards)
(ROOT / ".planning/topology_manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps({"non_test_files": len(files), "estimated_units": math.ceil(len(files)/2), "actual_units": len(ROWS), "phases": len(phases), "shards": len(shards)}))
