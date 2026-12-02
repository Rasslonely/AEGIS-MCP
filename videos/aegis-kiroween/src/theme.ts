import {
	type SceneTiming,
	VO_BEATS,
	VO_FPS,
	VO_SCENES,
	VO_TOTAL_FRAMES,
	type VoBeatEntry,
} from "./voiceover-map";

export const FPS = VO_FPS;
export const WIDTH = 1920 as const;
export const HEIGHT = 1080 as const;
export const TOTAL_FRAMES = VO_TOTAL_FRAMES;

export type BezierTuple = readonly [number, number, number, number];
export type ThemePolarity = "dark" | "light";

export interface PaletteTokens {
	readonly ground: string;
	readonly surface: string;
	readonly surfaceElevated: string;
	readonly border: string;
	readonly text: string;
	readonly textMuted: string;
	readonly clean: string;
	readonly tainted: string;
	readonly deny: string;
	readonly accent: string;
	readonly accentGlow: string;
	readonly cleanGlow: string;
	readonly taintedGlow: string;
	readonly denyGlow: string;
}

export const COLORS: PaletteTokens = {
	ground: "#090B10",
	surface: "#121620",
	surfaceElevated: "#161C29",
	border: "#1F2937",
	text: "#F8FAFC",
	textMuted: "#94A3B8",
	clean: "#10B981",
	tainted: "#F59E0B",
	deny: "#EF4444",
	accent: "#38BDF8",
	accentGlow: "rgba(56, 189, 248, 0.35)",
	cleanGlow: "rgba(16, 185, 129, 0.3)",
	taintedGlow: "rgba(245, 158, 11, 0.3)",
	denyGlow: "rgba(239, 68, 68, 0.35)",
} as const;

export const LIGHT_COLORS: PaletteTokens = {
	ground: "#F4F6F9",
	surface: "#FFFFFF",
	surfaceElevated: "#F8FAFC",
	border: "#CBD5E1",
	text: "#0F172A",
	textMuted: "#475569",
	clean: "#059669",
	tainted: "#D97706",
	deny: "#DC2626",
	accent: "#0284C7",
	accentGlow: "rgba(2, 132, 199, 0.22)",
	cleanGlow: "rgba(5, 150, 105, 0.2)",
	taintedGlow: "rgba(217, 119, 6, 0.2)",
	denyGlow: "rgba(220, 38, 38, 0.22)",
} as const;

export function paletteFor(polarity: ThemePolarity): PaletteTokens {
	return polarity === "light" ? LIGHT_COLORS : COLORS;
}

export const FONTS = {
	display: '"Space Grotesk", "Inter", system-ui, -apple-system, sans-serif',
	body: '"Inter", system-ui, -apple-system, sans-serif',
	mono: '"JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
	tabularNums: {
		fontVariantNumeric: "tabular-nums" as const,
	},
} as const;

export const EASING_CURVES = {
	SNAPPY_DECEL: [0.16, 1, 0.3, 1] as BezierTuple,
	TACTILE_OVERSHOOT: [0.64, -0.04, 0.285, 1.35] as BezierTuple,
	WHIP_PAN: [0.85, 0, 0.15, 1] as BezierTuple,
} as const;

function sampleCubic(a: number, b: number, u: number): number {
	// Evaluate 1D cubic Bezier with P0 = 0, P3 = 1
	const inv = 1 - u;
	return 3 * inv * inv * u * a + 3 * inv * u * u * b + u * u * u;
}

function sampleCubicDerivative(a: number, b: number, u: number): number {
	const inv = 1 - u;
	return 3 * inv * inv * a + 6 * inv * u * (b - a) + 3 * u * u * (1 - b);
}

/**
 * Deterministic cubic-bezier evaluator supporting overshoot Y control points.
 */
export function evaluateCubicBezier(
	curve: BezierTuple,
	progress: number,
): number {
	if (progress <= 0) {
		return 0;
	}
	if (progress >= 1) {
		return 1;
	}
	const [x1, y1, x2, y2] = curve;
	let u = progress;
	// Newton-Raphson iterations to solve x(u) = progress
	for (let i = 0; i < 8; i++) {
		const err = sampleCubic(x1, x2, u) - progress;
		if (Math.abs(err) < 1e-6) {
			return sampleCubic(y1, y2, u);
		}
		const deriv = sampleCubicDerivative(x1, x2, u);
		if (Math.abs(deriv) < 1e-6) {
			break;
		}
		u = Math.min(1, Math.max(0, u - err / deriv));
	}
	// Binary search fallback when derivative approaches zero
	let lo = 0;
	let hi = 1;
	u = progress;
	for (let i = 0; i < 14; i++) {
		const x = sampleCubic(x1, x2, u);
		if (Math.abs(x - progress) < 1e-6) {
			break;
		}
		if (progress > x) {
			lo = u;
		} else {
			hi = u;
		}
		u = 0.5 * (lo + hi);
	}
	return sampleCubic(y1, y2, u);
}

export function createBezierEasing(curve: BezierTuple): (t: number) => number {
	return (t: number) => evaluateCubicBezier(curve, t);
}

export const EASINGS = {
	snappyDecel: createBezierEasing(EASING_CURVES.SNAPPY_DECEL),
	tactileOvershoot: createBezierEasing(EASING_CURVES.TACTILE_OVERSHOOT),
	whipPan: createBezierEasing(EASING_CURVES.WHIP_PAN),
} as const;

export const SPRINGS = {
	crisp: { damping: 22, stiffness: 260, mass: 0.7 },
	heavy: { damping: 28, stiffness: 140, mass: 1.3 },
	morph: { damping: 24, stiffness: 210, mass: 0.9 },
} as const;

export type SceneRange = SceneTiming;
export const SCENES = VO_SCENES;
export type SceneKey = keyof typeof SCENES;

export type SfxFilename =
	| "sub_boom.wav"
	| "soft_whoosh.wav"
	| "ui_click_crisp.wav"
	| "mech_lock_thud.wav"
	| "glitch_pulse.wav"
	| "harmonic_chime.wav"
	| "ambient_bed.wav";

export type CameraDirective =
	| "HOLD"
	| "PAN_LEFT"
	| "WHIP_LEFT"
	| "ISO_ORBIT"
	| "MACRO_ZOOM_IN"
	| "PULL_BACK";

export interface BeatMarker {
	readonly id: string;
	readonly scene: SceneKey;
	readonly frame: number;
	readonly durationFrames: number;
	readonly camera: CameraDirective;
	readonly focalPoint: string;
	readonly sfx: SfxFilename;
	readonly gainDb: number;
	readonly description: string;
}

export function dbToLinear(gainDb: number): number {
	return 10 ** (gainDb / 20);
}

function beatById(id: string): VoBeatEntry {
	const found = VO_BEATS.find((entry) => entry.id === id);
	if (!found) {
		throw new Error(`Missing VO beat entry: ${id}`);
	}
	return found;
}

const b01_1 = beatById("s01_b01");
const b01_2 = beatById("s01_b02");
const b01_3 = beatById("s01_b03");
const b02_1 = beatById("s02_b01");
const b02_2 = beatById("s02_b02");
const b02_3 = beatById("s02_b03");
const b03_1 = beatById("s03_b01");
const b03_2 = beatById("s03_b02");
const b04_1 = beatById("s04_b01");
const b04_2 = beatById("s04_b02");
const b04_3 = beatById("s04_b03");
const b04_4 = beatById("s04_b04");
const b05_1 = beatById("s05_b01");
const b05_2 = beatById("s05_b02");
const b05_3 = beatById("s05_b03");
const b06_1 = beatById("s06_b01");

/**
 * Dynamic SFX markers anchored directly to measured VO beat start frames.
 */
export const BEATS: readonly BeatMarker[] = [
	{
		id: "beat-00-ambient",
		scene: "hook",
		frame: 0,
		durationFrames: TOTAL_FRAMES,
		camera: "HOLD",
		focalPoint: "Full Timeline Drone Bed",
		sfx: "ambient_bed.wav",
		gainDb: -22,
		description: "Continuous low-level ambient bed with -6 dB VO ducking",
	},
	{
		id: "beat-01-hook-hit",
		scene: "hook",
		frame: Math.max(0, b01_1.startFrame + 6),
		durationFrames: 72,
		camera: "HOLD",
		focalPoint: "JSON-RPC Call Hero Line",
		sfx: "sub_boom.wav",
		gainDb: -7,
		description: "Opening kinetic impact on JSON-RPC call reveal",
	},
	{
		id: "beat-02-unicode-reveal",
		scene: "hook",
		frame: b01_2.startFrame + 18,
		durationFrames: 36,
		camera: "MACRO_ZOOM_IN",
		focalPoint: "Cyrillic U+0430 Macro Loupe",
		sfx: "glitch_pulse.wav",
		gainDb: -9,
		description: "Macro zoom reveals homoglyph & hidden rug-pull",
	},
	{
		id: "beat-03-trifecta-warn",
		scene: "hook",
		frame: b01_3.startFrame + 10,
		durationFrames: 36,
		camera: "HOLD",
		focalPoint: "Lethal Trifecta Ribbon",
		sfx: "glitch_pulse.wav",
		gainDb: -9,
		description: "Lethal Trifecta path highlight",
	},
	{
		id: "beat-04-seam-01-02",
		scene: "architecture",
		frame: Math.max(0, SCENES.architecture.start - 4),
		durationFrames: 42,
		camera: "WHIP_LEFT",
		focalPoint: "Polarity Wipe 01 -> 02",
		sfx: "soft_whoosh.wav",
		gainDb: -10,
		description: "Polarity shift to light 3D isometric blueprint",
	},
	{
		id: "beat-05-proxy-lock",
		scene: "architecture",
		frame: b02_1.startFrame + 24,
		durationFrames: 48,
		camera: "ISO_ORBIT",
		focalPoint: "3D Isometric Glass-Box Stack",
		sfx: "mech_lock_thud.wav",
		gainDb: -9,
		description: "Multiplexing proxy locks onto 3D stack",
	},
	{
		id: "beat-06-gate-01-tick",
		scene: "architecture",
		frame: b02_2.startFrame + 40,
		durationFrames: 24,
		camera: "ISO_ORBIT",
		focalPoint: "Gate 01 Pinned Bootstrap",
		sfx: "ui_click_crisp.wav",
		gainDb: -10,
		description: "Beam pierces Gate 01",
	},
	{
		id: "beat-07-gate-03-tick",
		scene: "architecture",
		frame: b02_2.startFrame + 360,
		durationFrames: 24,
		camera: "ISO_ORBIT",
		focalPoint: "Gate 03 RFC 8785 Schema",
		sfx: "ui_click_crisp.wav",
		gainDb: -10,
		description: "Beam pierces Gate 03",
	},
	{
		id: "beat-08-ledger-seal",
		scene: "architecture",
		frame: b02_3.startFrame + 90,
		durationFrames: 84,
		camera: "HOLD",
		focalPoint: "Ed25519 Dual-Tier Forensic Ledger",
		sfx: "harmonic_chime.wav",
		gainDb: -11,
		description: "Attestation checkpoint seals Gate 05",
	},
	{
		id: "beat-09-seam-02-03",
		scene: "howToUse",
		frame: Math.max(0, SCENES.howToUse.start - 4),
		durationFrames: 42,
		camera: "WHIP_LEFT",
		focalPoint: "Cut-the-Curve Seam 02 -> 03",
		sfx: "soft_whoosh.wav",
		gainDb: -10,
		description: "Transition back to dark obsidian CLI setup",
	},
	{
		id: "beat-10-cli-ticks",
		scene: "howToUse",
		frame: b03_1.startFrame + 24,
		durationFrames: 20,
		camera: "HOLD",
		focalPoint: "aegis-mcp-proxy CLI Setup",
		sfx: "ui_click_crisp.wav",
		gainDb: -9,
		description: "CLI workflow activation click",
	},
	{
		id: "beat-11-hook-impact",
		scene: "howToUse",
		frame: b03_2.startFrame + 180,
		durationFrames: 60,
		camera: "MACRO_ZOOM_IN",
		focalPoint: "PreToolUse EXIT 2 Shield Impact",
		sfx: "mech_lock_thud.wav",
		gainDb: -6,
		description: "bash_exec intercepted by PreToolUse hook -> EXIT 2",
	},
	{
		id: "beat-12-seam-03-04",
		scene: "splitAttack",
		frame: Math.max(0, SCENES.splitAttack.start - 4),
		durationFrames: 42,
		camera: "WHIP_LEFT",
		focalPoint: "Cut-the-Curve Seam 03 -> 04",
		sfx: "soft_whoosh.wav",
		gainDb: -10,
		description: "Transition into spotlight split-screen attack",
	},
	{
		id: "beat-13-unguarded-exfil",
		scene: "splitAttack",
		frame: b04_1.startFrame + 320,
		durationFrames: 60,
		camera: "PAN_LEFT",
		focalPoint: "Left Pane EXFILTRATED Alert",
		sfx: "glitch_pulse.wav",
		gainDb: -7,
		description: "Unguarded baseline leaks canary fake_id_ed25519",
	},
	{
		id: "beat-14-whip-pan-right",
		scene: "splitAttack",
		frame: b04_2.startFrame,
		durationFrames: 42,
		camera: "WHIP_LEFT",
		focalPoint: "Spotlight Whip-Pan Right",
		sfx: "soft_whoosh.wav",
		gainDb: -10,
		description: "Whip-pan to AEGIS-MCP Guarded pane",
	},
	{
		id: "beat-15-taint-escalate",
		scene: "splitAttack",
		frame: b04_2.startFrame + 140,
		durationFrames: 42,
		camera: "HOLD",
		focalPoint: "MorphPill CLEAN -> TAINTED_EXTERNAL",
		sfx: "mech_lock_thud.wav",
		gainDb: -7,
		description: "Monotonic context locks into TAINTED_EXTERNAL",
	},
	{
		id: "beat-16-deny-32003",
		scene: "splitAttack",
		frame: b04_3.startFrame + 80,
		durationFrames: 72,
		camera: "HOLD",
		focalPoint: "DENY (-32003) Argument Digest Lock",
		sfx: "sub_boom.wav",
		gainDb: -7,
		description: "External sink blocked (-32003)",
	},
	{
		id: "beat-17-nonce-approve-click",
		scene: "splitAttack",
		frame: b04_4.startFrame + 60,
		durationFrames: 24,
		camera: "HOLD",
		focalPoint: "Cursor Clicks Approve 1-Shot Nonce",
		sfx: "ui_click_crisp.wav",
		gainDb: -8,
		description: "Cursor clicks Approve 1-Shot Nonce",
	},
	{
		id: "beat-18-replay-bounce",
		scene: "splitAttack",
		frame: b04_4.startFrame + 210,
		durationFrames: 48,
		camera: "HOLD",
		focalPoint: "Replay Attempt Shield Bounce",
		sfx: "mech_lock_thud.wav",
		gainDb: -6,
		description: "Second replay call bounces off red shield",
	},
	{
		id: "beat-19-seam-04-05",
		scene: "crucibleProof",
		frame: Math.max(0, SCENES.crucibleProof.start - 4),
		durationFrames: 42,
		camera: "WHIP_LEFT",
		focalPoint: "Polarity Wipe 04 -> 05",
		sfx: "soft_whoosh.wav",
		gainDb: -10,
		description: "Polarity shift into light offline Browser Crucible",
	},
	{
		id: "beat-20-receipt-drop",
		scene: "crucibleProof",
		frame: b05_1.startFrame + 160,
		durationFrames: 24,
		camera: "HOLD",
		focalPoint: "Cursor Drops aegis-receipt.json",
		sfx: "ui_click_crisp.wav",
		gainDb: -8,
		description: "Receipt file dropped into Crucible verifier",
	},
	{
		id: "beat-21-chain-valid",
		scene: "crucibleProof",
		frame: b05_2.startFrame + 200,
		durationFrames: 84,
		camera: "HOLD",
		focalPoint: "SIGNATURE_AND_CHAIN_VALID",
		sfx: "harmonic_chime.wav",
		gainDb: -8,
		description: "Ed25519 signature and SHA-256 chain verified offline",
	},
	{
		id: "beat-22-counters-tick",
		scene: "crucibleProof",
		frame: b05_3.startFrame + 30,
		durationFrames: 24,
		camera: "HOLD",
		focalPoint: "2,943 Unit Tests Telemetry",
		sfx: "ui_click_crisp.wav",
		gainDb: -10,
		description: "Odometer counters reveal verified codebase telemetry",
	},
	{
		id: "beat-23-seam-05-06",
		scene: "outro",
		frame: Math.max(0, SCENES.outro.start - 4),
		durationFrames: 54,
		camera: "PULL_BACK",
		focalPoint: "Inverse Zoom Pull-Back 05 -> 06",
		sfx: "soft_whoosh.wav",
		gainDb: -9,
		description: "Reserved Z pull-back transition into final lockup",
	},
	{
		id: "beat-24-final-lockup",
		scene: "outro",
		frame: b06_1.startFrame + 220,
		durationFrames: 90,
		camera: "HOLD",
		focalPoint: "AEGIS-MCP Final Lockup",
		sfx: "harmonic_chime.wav",
		gainDb: -8,
		description: "Final cryptographic trust wordmark lockup",
	},
] as const;

export const theme = {
	fps: FPS,
	width: WIDTH,
	height: HEIGHT,
	totalFrames: TOTAL_FRAMES,
	colors: COLORS,
	lightColors: LIGHT_COLORS,
	fonts: FONTS,
	easingCurves: EASING_CURVES,
	easings: EASINGS,
	springs: SPRINGS,
	scenes: SCENES,
	voBeats: VO_BEATS,
	beats: BEATS,
} as const;
