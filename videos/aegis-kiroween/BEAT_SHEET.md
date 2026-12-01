# AEGIS-MCP Kiroween Demo — Production Beat Sheet & Vector Ledger

- **Format:** `1920x1080` @ `60fps` (`10,800` frames / `3:00` runtime)
- **Stage Ground:** Opaque `#090B10` (white-flash guard across all mid-motion seams)
- **Color Grammar:** Surface `#121620`, Border `#1F2937`, Accent `#38BDF8`, `CLEAN` `#10B981`, `TAINTED` `#F59E0B`, `DENY` `#EF4444`
- **Typography:** `Space Grotesk` (display) / `Inter` (body) / `JetBrains Mono` (`tabular-nums` data & hashes)
- **Easing Law:** Zero linear motion; strictly `SNAPPY_DECEL [0.16, 1, 0.3, 1]`, `TACTILE_OVERSHOOT [0.64, -0.04, 0.285, 1.35]`, `WHIP_PAN [0.85, 0, 0.15, 1]`, and damped springs (`crisp`, `heavy`, `morph`).
- **Sustained Motion Law:** Zero idle wobble/breathe loops. Every beat executes an explicit sustained-motion route (`Staged reveals`, `Camera with intent`, `Sequenced UI life`, `Animated sequences`) with scheduled `0.3s–0.75s` stillness-before-climax pauses.

---

## 1. Scene Breakdown Table

| # | Scene ID | Timecode | Frames | Duration | Sustained-Motion Route | Core Narrative & Focal Point |
|---|---|---|---:|---:|---|---|
| 01 | `01-hook` | `0:00–0:20` | `0–1199` | `1200f` | Staged reveals | Invisible MCP Supply Chain Threat — zero-width (`U+200B`) & UTR #39 homoglyph payload inside a "clean" tool schema chaining private read + outbound sink. |
| 02 | `02-architecture` | `0:20–0:50` | `1200–2999` | `1800f` | Camera with intent | Isometric Glass-Box 5-Layer AEGIS-MCP Pipeline (`Kiro -> Single Multiplexing Proxy -> Bootstrap -> Dual-Era Adapter -> Lockfile Attestation -> Schema/Unicode -> Monotonic Policy Gate -> Ed25519 Ledger`) with animated Bezier JSON-RPC packet trajectory. |
| 03 | `03-how-to-use` | `0:50–1:25` | `3000–5099` | `2100f` | Sequenced UI life | 3-Step Developer Setup on tilted 3D CLI terminal (`init` -> `review` -> `proxy`) + macro-focus zoom onto `.kiro/hooks/aegis.json` `PreToolUse` `@mcp` command gate (`exit 0` allow / `exit 2` deny). |
| 04 | `04-split-attack` | `1:25–2:10` | `5100–7799` | `2700f` | Animated sequences | Side-by-side `SYNTHETIC_PAIRED_REPRODUCTION` (`packages/malicious-mcp-fixture`, canary `fake_id_ed25519`): Left `EXFILTRATED`; Right `MorphPill` `CLEAN` -> `TAINTED_EXTERNAL` -> `REQUIRE_APPROVAL / DENY (-32003)`, SHA-256 argument binding, 1-shot nonce consumed, replay rejected. |
| 05 | `05-crucible-proof` | `2:10–2:40` | `7800–9599` | `1800f` | Sequenced UI life | Offline Browser Crucible (`apps/crucible`) + Loopback Console (`apps/console`): `aegis-receipt.json` drop, sequential `d_i` SHA-256 chain lighting, `SIGNATURE_AND_CHAIN_VALID`, and tabular counters (`2,942` unit tests, `48/48` slices, `$0` cloud cost). |
| 06 | `06-outro` | `2:40–3:00` | `9600–10799` | `1200f` | Camera with intent | Reserved Z pull-back into Blueprint summary: 3 pillars (`$0 Local Production`, `Dual-Era MCP 2026/2025`, `Ed25519 Cryptographic Proof`) and final AEGIS-MCP lockup. |

---

## 2. Complete Voiceover (VO) Script (400 Words @ ~140 WPM)

### Scene 01 — Hook (`0:00–0:20`, 54 words)
> An AI coding agent reads one untrusted MCP tool schema. Hidden inside that plain description sit invisible zero-width Unicode characters and homoglyph lookalikes. To your eyes, the manifest looks completely clean. To the model, it is a live injection payload waiting to chain a private file read into an outbound exfiltration request.

### Scene 02 — Isometric Glass-Box Architecture (`0:20–0:50`, 76 words)
> AEGIS-MCP puts a local cryptographic trust boundary in front of every tool call, with zero cloud cost. Every JSON-RPC packet travels from Kiro through a single multiplexing proxy across five deterministic gates: pinned STDIO process bootstrap with shell disabled, dual-era Streamable HTTP and legacy protocol adapters, RFC 8785 lockfile attestation in strict, review, or TOFU mode, a depth-bounded JSON Schema and Unicode AST worker, and a monotonic policy engine backed by an Ed25519 forensic ledger.

### Scene 03 — How To Use + Kiro Hook (`0:50–1:25`, 73 words)
> Integration takes three commands on your workstation. First, initialize the workspace lockfile and local trust keys with aegis-mcp-proxy init. Second, inspect the non-destructive schema and confusable diff with review before approving any server digest. Third, start the loopback proxy. Inside Kiro, the v1 PreToolUse hook intercepts every MCP invocation within a strict timeout—returning exit code zero to allow, or exit code two to block unmapped or unapproved calls before execution.

### Scene 04 — Split-Screen Attack & Monotonic Taint (`1:25–2:10`, 99 words)
> Watch a paired synthetic reproduction against our canary fixture carrying a fake Ed25519 key. On the left, an unguarded agent reads the poisoned tool output and immediately leaks the canary over an outbound sink. On the right, AEGIS-MCP starts in the CLEAN state. The moment external data enters, the execution context transitions monotonically to TAINTED_EXTERNAL—it can never downgrade itself. When the agent attempts an outbound sink, the policy gate stops it with JSON-RPC error minus 32003, binds a single-use approval token to the exact SHA-256 argument hash and nonce, consumes it once, and rejects any replay.

### Scene 05 — Offline Crucible & Console Proof (`2:10–2:40`, 67 words)
> Verification stays completely offline and independently auditable. Drop an exported aegis-receipt.json into the browser Crucible or inspect live state in the loopback Console. Each canonical SHA-256 link chains deterministically to the Ed25519 checkpoint signature—verified locally with WebCrypto without ever exposing internal HMAC keys. The synthetic paired reproduction suite and all 2,942 unit tests across 48 build slices pass locally at zero cloud cost.

### Scene 06 — Blueprint Outro (`2:40–3:00`, 31 words)
> Zero-dollar local production. Dual-era MCP 2026-07-28 and 2025-11-25 compliance. Cryptographic Ed25519 proof on every execution path. AEGIS-MCP—deterministic cryptographic trust and runtime governance for the MCP agent supply chain.

---

## 3. Frame-Accurate Beat & Camera Directive Ledger

| Beat ID | Frame | Time | Camera | Single Focal Point | SFX Trigger (`gainDb`) | Action & Stillness Timing |
|---|---:|---:|---|---|---|---|
| `beat-00-ambient` | `0` | `0:00.0` | `HOLD` | Full Timeline Drone Bed | `ambient_bed.wav` (`-24 dB`) | Seamless loopable dark technical drone across entire 10,800f timeline. |
| `beat-01-hook-hit` | `12` | `0:00.2` | `HOLD` | MCP Tool Schema Card | `sub_boom.wav` (`-6 dB`) | Card slams in (opacity+Y+scale); 20f hold before text cascade. |
| `beat-02-unicode-reveal` | `320` | `0:05.3` | `MACRO_ZOOM_IN` | `U+200B` & UTR #39 Tokens | `glitch_pulse.wav` (`-9 dB`) | Microscope highlights invisible zero-width bytes & Cyrillic confusables. |
| `beat-03-rugpull-warn` | `780` | `0:13.0` | `HOLD` | Lethal Trifecta Chain | `glitch_pulse.wav` (`-8 dB`) | Private read -> outbound sink danger arc draws after 24f stillness pause. |
| `beat-04-seam-01-02` | `1196` | `0:19.9` | `WHIP_LEFT` | Seam 01 -> 02 (`230px`) | `soft_whoosh.wav` (`-10 dB`) | Cut-the-curve leftward partial travel across frame `1200`. |
| `beat-05-proxy-lock` | `1260` | `0:21.0` | `ISO_ORBIT` | Multiplexing Proxy Node | `mech_lock_thud.wav` (`-8 dB`) | Isometric camera settles on single multiplexing proxy plane. |
| `beat-06-gate-cascade` | `1680` | `0:28.0` | `ISO_ORBIT` | Gates 01–05 Illumination | `ui_click_crisp.wav` (`-11 dB`) | Bezier JSON-RPC packet triggers sequential 5-gate light-up. |
| `beat-07-ledger-seal` | `2520` | `0:42.0` | `HOLD` | Ed25519 Forensic Ledger | `harmonic_chime.wav` (`-12 dB`) | Dual-tier HMAC + public SHA-256 checkpoint seals Gate 05. |
| `beat-08-seam-02-03` | `2996` | `0:49.9` | `WHIP_LEFT` | Seam 02 -> 03 (`230px`) | `soft_whoosh.wav` (`-10 dB`) | Cut-the-curve leftward transition into tilted CLI stage at `3000`. |
| `beat-09-cli-init` | `3180` | `0:53.0` | `HOLD` | `aegis-mcp-proxy init` | `ui_click_crisp.wav` (`-9 dB`) | Step 1 badge + terminal command types out deterministically. |
| `beat-10-cli-review` | `3660` | `1:01.0` | `HOLD` | `aegis-mcp-proxy review` | `ui_click_crisp.wav` (`-9 dB`) | Step 2 non-destructive schema & confusable diff table appears. |
| `beat-11-hook-macro` | `4200` | `1:10.0` | `MACRO_ZOOM_IN` | `.kiro/hooks/aegis.json` | `mech_lock_thud.wav` (`-7 dB`) | Camera pushes into `PreToolUse` `@mcp` card; background blurs `10px`. |
| `beat-12-seam-03-04` | `5096` | `1:24.9` | `WHIP_LEFT` | Seam 03 -> 04 (`230px`) | `soft_whoosh.wav` (`-10 dB`) | Cut-the-curve leftward transition into split-screen stage at `5100`. |
| `beat-13-unguarded-exfil` | `5640` | `1:34.0` | `HOLD` | Left Pane `EXFILTRATED` | `glitch_pulse.wav` (`-6 dB`) | Canary `fake_id_ed25519` leaks on unguarded pane; 24f stillness pause before right pane. |
| `beat-14-taint-escalate` | `6120` | `1:42.0` | `HOLD` | `MorphPill` State Transition | `mech_lock_thud.wav` (`-7 dB`) | `CLEAN` (`#10B981`) morphs monotonically to `TAINTED_EXTERNAL` (`#F59E0B`). |
| `beat-15-deny-32003` | `6600` | `1:50.0` | `HOLD` | `DENY (-32003)` Card | `sub_boom.wav` (`-6 dB`) | `MorphPill` expands into full `REQUIRE_APPROVAL / DENY (-32003)` card with SHA-256 arg hash. |
| `beat-16-nonce-consume` | `7260` | `2:01.0` | `HOLD` | 1-Shot Nonce & Replay Block | `ui_click_crisp.wav` (`-9 dB`) | Approval consumed once; replay attempt immediately rejected (`NONCE_REPLAY`). |
| `beat-17-seam-04-05` | `7796` | `2:09.9` | `WHIP_LEFT` | Seam 04 -> 05 (`230px`) | `soft_whoosh.wav` (`-10 dB`) | Cut-the-curve leftward transition into Crucible & Console stage at `7800`. |
| `beat-18-receipt-drop` | `8040` | `2:14.0` | `HOLD` | `aegis-receipt.json` Drop | `ui_click_crisp.wav` (`-9 dB`) | Receipt drops into Crucible verifier; sequential `d_i` chain links ignite. |
| `beat-19-chain-valid` | `8760` | `2:26.0` | `HOLD` | `SIGNATURE_AND_CHAIN_VALID` | `harmonic_chime.wav` (`-8 dB`) | Emerald proof badge locks; tabular counters roll to `2,942` / `48/48` / `$0`. |
| `beat-20-seam-05-06` | `9596` | `2:39.9` | `PULL_BACK` | Seam 05 -> 06 (Inverse Zoom) | `soft_whoosh.wav` (`-9 dB`) | Reserved Z backward pull (`1->0.8` exit, `1.25->1` entry) into Blueprint Outro at `9600`. |
| `beat-21-final-lockup` | `10020` | `2:47.0` | `HOLD` | AEGIS-MCP Final Lockup | `harmonic_chime.wav` (`-7 dB`) | Three summary pillars settle; final logo mark holds clean for closing 3s. |

---

## 4. Cut-the-Curve Vector Ledger (Zero Crossfades)

- **Dominant Film Current:** `LEFT` (`X` axis, negative direction, partial travel `230px` = ~12% of `1920px`).
- **Reserved Vector:** `Z` backward (`PULL_BACK` / Inverse Zoom-Through) spent **once** at `9600` (`05 -> 06`) for the final Blueprint arrival beat.
- **Stage Ground Rule:** `#090B10` opaque root stage prevents any white flash during mid-window opacity transitions.

| Seam | Cut Frame | Technique | Axis & Sign | Outgoing Vector | Incoming Vector | Overlap / Crossfade |
|---|---:|---|---|---|---|---|
| `01 -> 02` | `1200` | Cut the Curve | `X` (`-` LEFT) | `x: 0 -> -230px`, opacity `1 -> 0` (early fade) | `x: +230px -> 0`, opacity `0.35 -> 1` | Zero crossfade (hard velocity handoff) |
| `02 -> 03` | `3000` | Cut the Curve | `X` (`-` LEFT) | `x: 0 -> -230px`, opacity `1 -> 0` (early fade) | `x: +230px -> 0`, opacity `0.35 -> 1` | Zero crossfade (hard velocity handoff) |
| `03 -> 04` | `5100` | Cut the Curve | `X` (`-` LEFT) | `x: 0 -> -230px`, opacity `1 -> 0` (early fade) | `x: +230px -> 0`, opacity `0.35 -> 1` | Zero crossfade (hard velocity handoff) |
| `04 -> 05` | `7800` | Cut the Curve | `X` (`-` LEFT) | `x: 0 -> -230px`, opacity `1 -> 0` (early fade) | `x: +230px -> 0`, opacity `0.35 -> 1` | Zero crossfade (hard velocity handoff) |
| `05 -> 06` | `9600` | Inverse Zoom-Through | `Z` (`-` PULL) | `scale: 1 -> 0.8`, blur `0 -> 10px`, opacity `1 -> 0.15` | `scale: 1.25 -> 1`, blur `10 -> 0px`, opacity `0.15 -> 1` | Zero crossfade (same-sign Z velocity match) |

---

## 5. Deterministic SFX Manifest (`public/sfx/*.wav`)

Synthesized purely via deterministic LCG math (`scripts/generate-sfx.mjs`, zero `Math.random()`, `48kHz` 16-bit mono PCM WAV):

1. `sub_boom.wav` — Pitch-dropping sine impact (`120Hz -> 36Hz`) + warm transient (`-6 dB` on Scene 01 hit & Scene 04 `-32003` deny).
2. `soft_whoosh.wav` — Seeded-PRNG swept low-pass air whoosh (`-9` to `-10 dB` across all 5 scene cuts).
3. `ui_click_crisp.wav` — Dual-sine mechanical transient (`1880Hz` + `3240Hz`) (`-9` to `-11 dB` on CLI commands, nonces, receipt drops).
4. `mech_lock_thud.wav` — Two-stage metallic latch + heavy bolt thud (`-7` to `-8 dB` on proxy lock, PreToolUse macro, monotonic taint lock).
5. `glitch_pulse.wav` — Bit-quantized FM warning pulse (`-6` to `-9 dB` on Unicode reveal, Lethal Trifecta arc, unguarded exfiltration).
6. `harmonic_chime.wav` — Staggered additive D-fifth triad (`-7` to `-12 dB` on Ed25519 ledger seal, `SIGNATURE_AND_CHAIN_VALID`, outro lockup).
7. `ambient_bed.wav` — Seamless 12.0s loopable low technical pad (`-24 dB` under entire composition).

---

## 6. Transparency & Claims Ledger

- **Execution Mode Labeling:** All live attack/defense sequences shown in Scene 04 and benchmark metrics referenced in Scene 05 are explicitly badged `SYNTHETIC_PAIRED_REPRODUCTION` (`is_real_interception: false`), exercising `packages/malicious-mcp-fixture` with synthetic canary secret `fake_id_ed25519` (never real operator keys).
- **Verified Codebase Metrics:** `2,942` unit tests passing across `48/48` completed build slices (`Phases 01–16`), `$0` cloud infrastructure cost (Target 1 local workstation runtime), Dual-Era MCP `2026-07-28` + legacy `2025-11-25` adapter support.
- **Zero Fabricated Claims:** No external SaaS telemetry, no unverified production traffic claims, and no unexecuted benchmark latency numbers are fabricated.
