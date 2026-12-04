# Phase 17 — Repo Hygiene Fixes & Kiroween Motion Graphics Demo Pipeline

- **Status:** Completed (V2 Audio-First English Chatterbox Overhaul)
- **Orchestrator:** `/antigravity-auto-phase` (Native Antigravity v3.0)
- **Slices:** `17-01`, `17-02`, `17-03`, `17-04` (+ V2 Audio-First English Overhaul)

## Objective

1. Resolve the two live verification issues discovered after Phase 16 (`tests/unit/06-03.test.ts` flaky base64url test and Biome lint/a11y diagnostics in `apps/crucible/index.html` and `tests/unit/`).
2. Build a deterministic, frame-accurate Remotion Code-as-Video production pipeline in `videos/aegis-kiroween/` (`1920x1080 @ 60fps`), grounded in real AEGIS-MCP architecture, `motion-doctrine` / `cut-the-curve` / `seam-craft` / `remotion-motion-graphics` principles, deterministic synthesized WAV SFX, and English Chatterbox Multilingual zero-shot voiceover.

## V2 Deliverable

- **Final Mastered Render:** `videos/aegis-kiroween/out/aegis-mcp-demo-v2.mp4` (`1920x1080`, `60fps`, `8,726` frames / `145.433s`, H.264 High + 48kHz stereo AAC mastered to `-14 LUFS`)
- **Voiceover Pipeline:** 16 English Chatterbox Multilingual beats synthesized on Colab T4 (`aegis-tts`, VM stopped with 0 active sessions) from user voice prompt, `-14 LUFS` normalized into `videos/aegis-kiroween/public/vo/*.m4a`, mapped via `ffprobe` into `videos/aegis-kiroween/src/voiceover-map.ts`.
