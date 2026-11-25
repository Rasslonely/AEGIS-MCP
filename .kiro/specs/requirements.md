# AEGIS-MCP Requirements (EARS)

Source: PRD requirement table (`prd_aegis_mcp.md`), `SYSTEM_ARCHITECTURE.md` v1.2 and
`.planning/EXECUTION_CONTRACT.md`. Each requirement below names the components that
implement it and the dedicated unit or property tests that trace to it. The portable
test `tests/unit/11-03.test.ts` checks this file on every run without Kiro installed:
all six IDs appear exactly once, each EARS statement has its pattern shape, and every
traced test file and component file exists on disk.

## Requirements

### REQ-BOOT-01 Safe process launch

- Pattern: Unwanted behavior (If...then)
- EARS: If an MCP STDIO launch configuration names an executable outside the allowed command list, carries an inline code-execution flag, or would invoke a shell, then the AEGIS Safe Process Launcher shall abort process creation (spawn with shell: false) and record a critical violation in the audit log.
- Components: packages/host/src/bootstrap.ts, packages/host/src/launch-profile.ts, packages/host/src/environment.ts, packages/host/src/process.ts
- Traces: tests/unit/04-01.test.ts, tests/unit/04-02.test.ts, tests/unit/04-03.test.ts

### REQ-PRT-02 Protocol header and origin binding

- Pattern: Unwanted behavior (If...then)
- EARS: If an inbound Streamable HTTP request (specification 2026-07-28) omits the Mcp-Method and Mcp-Name headers, carries values that differ from the JSON-RPC body method and params.name, or carries an unauthorized Origin header, then the AEGIS Protocol Adapter shall reject the request with HTTP status 400 or 403 before it reaches the MCP server.
- Components: packages/core/src/wire.ts, packages/core/src/modern.ts, packages/core/src/mrtr.ts, packages/core/src/legacy.ts, packages/host/src/http.ts
- Traces: tests/unit/05-01.test.ts, tests/unit/05-02.test.ts, tests/unit/05-03.test.ts, tests/unit/10-02.test.ts

### REQ-LOCK-03 Catalog attestation and quarantine

- Pattern: Event-driven (When)
- EARS: When an MCP server returns a catalog listing (tools/list, resources/list, prompts/list or server/discover) whose RFC 8785 SHA-256 manifestDigest differs from the digest approved in mcp-lock.json, or whose publisher lacks a valid signature in STRICT mode, the AEGIS Manifest Attestation Engine shall stop using that catalog and place the server in quarantine.
- Components: packages/core/src/manifest.ts, packages/core/src/cache.ts, packages/host/src/lockfile.ts
- Traces: tests/unit/06-01.test.ts, tests/unit/06-02.test.ts, tests/unit/06-03.test.ts

### REQ-SCH-04 Schema and Unicode inspection

- Pattern: Ubiquitous
- EARS: The AEGIS Schema Security Engine shall validate tool schemas against JSON Schema 2020-12 with a maximum recursion depth of 16, reject every external $ref URI resolution, and flag invisible Unicode characters and UTR #39 homoglyphs for visual-diff review without altering the original schema evidence.
- Components: packages/core/src/scan.ts, packages/core/src/schema.ts, packages/core/src/unicode.ts, packages/host/src/schema-worker.ts
- Traces: tests/unit/07-01.test.ts, tests/unit/07-02.test.ts, tests/unit/07-03.test.ts

### REQ-GOV-05 Tainted-context governance

- Pattern: State-driven (While)
- EARS: While an AgentExecutionContext is in the TAINTED_EXTERNAL state, when the agent calls a tools/call classified as EXTERNAL_COMMUNICATION_SINK or PRIVATE_DATA_ACCESS, the AEGIS Runtime Policy Engine shall block execution unless a valid ScopedApprovalToken is bound cryptographically to the agentRunId, the action, the SHA-256 of the arguments, a nonce, and an expiry time that has not passed.
- Components: packages/core/src/context.ts, packages/core/src/policy.ts, packages/core/src/classify.ts, packages/host/src/approvals.ts
- Traces: tests/unit/08-01.test.ts, tests/unit/08-02.test.ts, tests/unit/08-03.test.ts

### REQ-AUD-06 Dual-tier forensic evidence

- Pattern: Ubiquitous
- EARS: The AEGIS Forensic Engine shall keep the internal HMAC-SHA256 integrity chain separate from public attestation evidence, build the canonical digest chain d_i = SHA256(d_(i-1) || JCS(e_i)), and sign checkpoints with an Ed25519 private key so that an external party can verify aegis-receipt.json using only the public key.
- Components: packages/core/src/events.ts, packages/core/src/verifier.ts, packages/host/src/audit.ts, packages/host/src/receipt.ts
- Traces: tests/unit/09-01.test.ts, tests/unit/09-02.test.ts, tests/unit/09-03.test.ts

## Integration traces

- Kiro `PreToolUse` gate (`aegis-mcp-proxy hook-gate --profile <reviewed-file>`): golden-tested in `tests/unit/10-03.test.ts` (stdin union, exit 0 allow, exit 2 deny, stdout always empty, reason at most 256 printable ASCII characters).
- Hook configuration, signed-policy steering and this file: `tests/unit/11-03.test.ts`.
- Adversarial scenarios and paired benchmark that exercise the six requirements: `tests/unit/11-01.test.ts`, `tests/unit/11-02.test.ts`.

## Hook configuration

`.kiro/hooks/aegis.json` is a Kiro `v1` hooks document with two command hooks:

- `PreToolUse` with matcher `@mcp` runs exactly `aegis-mcp-proxy hook-gate --profile <reviewed-file>` with `timeout` 10 seconds, the value of `HOOK_CONFIG_TIMEOUT_SECONDS` in `packages/host/src/cli.ts`. The gate itself gives up after `HOOK_GATE_DEADLINE_MS` (5000 ms) and denies. Replace `<reviewed-file>` with the path of the operator-reviewed, signed policy profile before use. The gate denies native (non-`mcp_`) tools, so the matcher must stay `@mcp`.
- `PostFileSave` runs the read-only `npm run lint` for TypeScript sources under `packages`, `apps` and `tests`. Its matcher excludes `dist`, `node_modules`, `exports`, `artifacts`, `.kiro-runner` and `.aegis-mcp` paths. The command never writes, so a save cannot trigger another save.

## Native Kiro Hook Verification Status

- Status: BLOCKED_ENVIRONMENT
- Observed hook blocking: NONE
- Kiro CLI observed: kiro-cli 3.5.0, from `kiro-cli --version` on the build machine while this unit was written
- Documentation consulted: https://kiro.dev/docs/hooks/ (page updated November 15, 2026) and https://kiro.dev/docs/hooks/types/
- Documented, not observed: the `v1` schema (`version`, `hooks[].trigger`, `hooks[].action.type`, `hooks[].timeout` in seconds) and `PreToolUse` command hooks that exit 2 to block a tool call.
- Blocker: no Kiro session has run this hook against a built `aegis-mcp-proxy` and a reviewed signed profile. `aegis-mcp-proxy` is not on `PATH` and `dist/` is not built on this machine. The configuration is therefore unverified in a native session. Absence of the IDE is not a pass.
- Promotion rule: change Status to PASSED only after adding the lines `Kiro version observed:` (an inspectable version), `Documentation consulted:` (an https URL), `Observed hook blocking:` (text containing `exit 2` and `tool_name=<tool>` from a real session) and `Observed at:` (a UTC ISO-8601 timestamp). `tests/unit/11-03.test.ts` rejects PASSED without all four.
