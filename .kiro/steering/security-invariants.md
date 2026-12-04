# AEGIS-MCP Security Invariants

These invariants are requirements on the signed compiled policy, the `PolicyProfile` artifact. Markdown is not executable authorization. This file explains the rules to people and to the Kiro agent. It never grants, widens or narrows what a tool call may do.

## Authority chain

1. An operator reviews the catalog and compiles a `PolicyProfile` as JSON (`aegis-mcp-proxy review`).
2. The operator signs it with an Ed25519 key under the domain `AEGIS-POLICY-v1`. The signature covers the canonical JSON (RFC 8785) of the profile without its `signature` field.
3. `validatePolicyProfile` checks the closed schema. `verifyPolicyProfile` checks the signature against the pinned operator key registry and is the only way to obtain a verified policy.
4. `aegis-mcp-proxy proxy`, `serve` and `hook-gate` load only that verified policy. Anything else, including prose, an unsigned file or a look-alike object, is denied.

Do not paraphrase these rules into a prompt or a comment and expect enforcement. If a rule matters, it must be a field of the signed profile.

## Invariants and their policy fields

Each row binds one invariant to fields of the example profile below and to the unit tests that enforce it. The portable test `tests/unit/11-03.test.ts` fails if a named field does not exist in a schema-valid `PolicyProfile` or a named test file is missing.

| ID     | Invariant                                                                                                                                   | PolicyProfile field                                                        | Enforced and tested by                                 |
| :----- | :------------------------------------------------------------------------------------------------------------------------------------------ | :------------------------------------------------------------------------- | :----------------------------------------------------- |
| INV-01 | Only a profile signed by a trusted operator key under AEGIS-POLICY-v1 grants authority. Unsigned, altered or untrusted profiles are denied. | `signature`, `keyId`                                                       | `tests/unit/08-02.test.ts`                             |
| INV-02 | The profile keyId, the signature keyId, the registry keyId and the SHA-256 of the pinned SPKI must be identical.                            | `keyId`, `signature.keyId`                                                 | `tests/unit/08-02.test.ts`, `tests/unit/03-03.test.ts` |
| INV-03 | The trust mode is one of STRICT, REVIEW or TOFU and is signed with the profile.                                                             | `trustMode`                                                                | `tests/unit/06-03.test.ts`                             |
| INV-04 | A tool that is signed as hard-deny, or requires a reserved host-execution capability, is denied and no approval overrides it.               | `servers[].tools[].hardDeny`, `servers[].tools[].requiredCapabilities`     | `tests/unit/08-02.test.ts`                             |
| INV-05 | The effective capability set is the intersection of the profile and server capabilities. An approval never raises it.                       | `profileCapabilities`, `servers[].capabilities`                            | `tests/unit/08-02.test.ts`, `tests/unit/08-03.test.ts` |
| INV-06 | Browser and HTTP origins are a closed signed allowlist.                                                                                     | `allowedOrigins`                                                           | `tests/unit/05-02.test.ts`, `tests/unit/10-02.test.ts` |
| INV-07 | Signed risk labels drive taint handling: a tainted context needs a scoped approval for sink or private-data tools.                          | `servers[].tools[].risks`                                                  | `tests/unit/08-01.test.ts`, `tests/unit/08-02.test.ts` |
| INV-08 | A tool is addressable only through an unambiguous signed mapping. The Kiro gate denies native tools, unmapped tools and ambiguous mappings. | `servers[].serverId`, `servers[].tools[].method`, `servers[].tools[].name` | `tests/unit/08-02.test.ts`, `tests/unit/10-03.test.ts` |

## Example signed policy structure

The structure below validates against the closed `PolicyProfile` schema. Its signature is a structural placeholder and does not verify, so `verifyPolicyProfile` denies it. A real profile carries an Ed25519 signature over the canonical bytes, produced by the operator key.

```json
{
	"schemaVersion": 1,
	"profileId": "example-local-profile",
	"policyVersion": "2026.11.1",
	"trustMode": "STRICT",
	"profileCapabilities": ["docs.read", "net.fetch"],
	"servers": [
		{
			"serverId": "docs",
			"capabilities": ["docs.read"],
			"tools": [
				{
					"method": "tools/call",
					"name": "read_page",
					"risks": ["UNTRUSTED_CONTENT_SOURCE"],
					"requiredCapabilities": ["docs.read"],
					"hardDeny": false
				},
				{
					"method": "tools/call",
					"name": "run_shell",
					"risks": ["EXTERNAL_COMMUNICATION_SINK"],
					"requiredCapabilities": ["host.shell"],
					"hardDeny": true
				}
			],
			"handlePointers": ["/result/handle"]
		}
	],
	"allowedOrigins": ["http://127.0.0.1:8080"],
	"keyId": "0000000000000000000000000000000000000000000000000000000000000000",
	"signature": {
		"algorithm": "Ed25519",
		"keyId": "0000000000000000000000000000000000000000000000000000000000000000",
		"valueBase64url": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	}
}
```

## Working rules for the Kiro agent

- Never edit `.mcp.json`, `.kiro/settings`, the lock file, key material or the trust store to change what is allowed. The signed policy rejects those paths as protected.
- Change authorization only by producing a new reviewed `PolicyProfile` and signing it through the operator workflow.
- The `PreToolUse` hook in `.kiro/hooks/aegis.json` is a guard, not a substitute for the proxy. The proxy still evaluates every call against the verified policy.
- Report a denied call with its reason. Do not retry it with altered arguments to find a gap.
