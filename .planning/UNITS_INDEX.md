# Execution Unit Index

Master index mapping every unit to its file budget and dedicated test.

| Milestone | Phase | Unit  | Title                                                 | Target Files | Dedicated Test             | Dependencies |
| --------- | ----- | ----- | ----------------------------------------------------- | -----------: | -------------------------- | ------------ |
| M01       | 01    | 01-01 | Toolchain and reproducible install                    |            3 | `tests/unit/01-01.test.ts` | none         |
| M01       | 01    | 01-02 | Quality gates and repository hygiene                  |            3 | `tests/unit/01-02.test.ts` | 01-01        |
| M01       | 01    | 01-03 | Shared runtime and artifact contracts                 |            2 | `tests/unit/01-03.test.ts` | 01-02        |
| M02       | 02    | 02-01 | SQLite schema and migration                           |            2 | `tests/unit/02-01.test.ts` | 01-03        |
| M02       | 02    | 02-02 | Transactional state repository                        |            1 | `tests/unit/02-02.test.ts` | 02-01        |
| M02       | 02    | 02-03 | Recovery and single-writer fencing                    |            1 | `tests/unit/02-03.test.ts` | 02-02        |
| M03       | 03    | 03-01 | Bounded canonical JSON parser                         |            1 | `tests/unit/03-01.test.ts` | 02-03        |
| M03       | 03    | 03-02 | WebCrypto domain-separated primitives                 |            1 | `tests/unit/03-02.test.ts` | 03-01        |
| M03       | 03    | 03-03 | Independent public key trust store                    |            1 | `tests/unit/03-03.test.ts` | 03-02        |
| M04       | 04    | 04-01 | Pinned executable and argv validation                 |            2 | `tests/unit/04-01.test.ts` | 03-03        |
| M04       | 04    | 04-02 | Child environment minimization                        |            1 | `tests/unit/04-02.test.ts` | 04-01        |
| M04       | 04    | 04-03 | Child lifecycle and STDIO framing                     |            1 | `tests/unit/04-03.test.ts` | 04-02        |
| M05       | 05    | 05-01 | JSON-RPC and SSE wire decoding                        |            2 | `tests/unit/05-01.test.ts` | 04-03        |
| M05       | 05    | 05-02 | Modern metadata headers and MRTR                      |            2 | `tests/unit/05-02.test.ts` | 05-01        |
| M05       | 05    | 05-03 | Legacy lifecycle and callback isolation               |            1 | `tests/unit/05-03.test.ts` | 05-02        |
| M06       | 06    | 06-01 | Canonical catalog and non-destructive projection      |            1 | `tests/unit/06-01.test.ts` | 05-03        |
| M06       | 06    | 06-02 | Authorization-partitioned catalog cache               |            1 | `tests/unit/06-02.test.ts` | 06-01        |
| M06       | 06    | 06-03 | STRICT REVIEW TOFU lock attestation                   |            1 | `tests/unit/06-03.test.ts` | 06-02        |
| M07       | 07    | 07-01 | Bounded AST and credential scanning                   |            1 | `tests/unit/07-01.test.ts` | 06-03        |
| M07       | 07    | 07-02 | Killable JSON Schema validation                       |            2 | `tests/unit/07-02.test.ts` | 07-01        |
| M07       | 07    | 07-03 | Pinned Unicode confusables and diff                   |            2 | `tests/unit/07-03.test.ts` | 07-02        |
| M08       | 08    | 08-01 | Monotonic execution contexts                          |            1 | `tests/unit/08-01.test.ts` | 07-03        |
| M08       | 08    | 08-02 | Capability ceiling and deny-first policy              |            2 | `tests/unit/08-02.test.ts` | 08-01        |
| M08       | 08    | 08-03 | Scoped approval and atomic nonce use                  |            1 | `tests/unit/08-03.test.ts` | 08-02        |
| M09       | 09    | 09-01 | Redacted forensic events                              |            1 | `tests/unit/09-01.test.ts` | 08-03        |
| M09       | 09    | 09-02 | Private HMAC and public digest chains                 |            1 | `tests/unit/09-02.test.ts` | 09-01        |
| M09       | 09    | 09-03 | Checkpoint signing and independent verification       |            2 | `tests/unit/09-03.test.ts` | 09-02        |
| M10       | 10    | 10-01 | Audited dispatch orchestration                        |            1 | `tests/unit/10-01.test.ts` | 09-03        |
| M10       | 10    | 10-02 | Loopback authenticated HTTP entrypoint                |            1 | `tests/unit/10-02.test.ts` | 10-01        |
| M10       | 10    | 10-03 | Proxy review approval and verify CLI                  |            1 | `tests/unit/10-03.test.ts` | 10-02        |
| M11       | 11    | 11-01 | Canary-only adversarial fixture server                |            2 | `tests/unit/11-01.test.ts` | 10-03        |
| M11       | 11    | 11-02 | Reproducible paired benchmark harness                 |            1 | `tests/unit/11-02.test.ts` | 11-01        |
| M11       | 11    | 11-03 | Kiro EARS policy and hook integration                 |            3 | `tests/unit/11-03.test.ts` | 11-02        |
| M12       | 12    | 12-01 | Browser-only worker and RPC bridge                    |            2 | `tests/unit/12-01.test.ts` | 11-03        |
| M12       | 12    | 12-02 | Accessible Crucible editor and verifier               |            3 | `tests/unit/12-02.test.ts` | 12-01        |
| M12       | 12    | 12-03 | Static deployment environment and CI                  |            3 | `tests/e2e/12-03.test.ts`  | 12-02        |
| M13       | 13    | 13-01 | Multi-runtime launch grammars and OCI digest pinning  |            2 | `tests/unit/13-01.test.ts` | 12-03        |
| M13       | 13    | 13-02 | Real remote Streamable HTTP client and TLS pinning    |            2 | `tests/unit/13-02.test.ts` | 13-01        |
| M13       | 13    | 13-03 | OAuth 2.1 PKCE issuer validation and token vault      |            2 | `tests/unit/13-03.test.ts` | 13-02        |
| M14       | 14    | 14-01 | OS process containment and descendant cleanup         |            2 | `tests/unit/14-01.test.ts` | 13-03        |
| M14       | 14    | 14-02 | OS keychain sealing and zero-downtime key rotation    |            2 | `tests/unit/14-02.test.ts` | 14-01        |
| M14       | 14    | 14-03 | Automated storage rotation archival and backup        |            2 | `tests/unit/14-03.test.ts` | 14-02        |
| M15       | 15    | 15-01 | Authenticated loopback control API and approval queue |            2 | `tests/unit/15-01.test.ts` | 14-03        |
| M15       | 15    | 15-02 | Real-data operational console UI                      |            3 | `tests/unit/15-02.test.ts` | 15-01        |
| M15       | 15    | 15-03 | OpenTelemetry OTLP metrics and SIEM sink              |            2 | `tests/unit/15-03.test.ts` | 15-02        |
| M16       | 16    | 16-01 | Real-world MCP server interop and conformance harness |            2 | `tests/unit/16-01.test.ts` | 15-03        |
| M16       | 16    | 16-02 | OS service daemonization and ops CLI subcommands      |            2 | `tests/unit/16-02.test.ts` | 16-01        |
| M16       | 16    | 16-03 | Signed release pipeline SBOM and real-data soak E2E   |            3 | `tests/e2e/16-03.test.ts`  | 16-02        |
