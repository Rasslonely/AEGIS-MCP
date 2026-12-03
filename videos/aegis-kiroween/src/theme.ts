import { FONT_FAMILIES } from "./fonts";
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
	display: FONT_FAMILIES.display,
	body: FONT_FAMILIES.body,
	mono: FONT_FAMILIES.mono,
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
	| "earshot/whoosh_whip.wav"
	| "earshot/whoosh_soft.wav"
	| "earshot/sub_hit.wav"
	| "earshot/shield_impact.wav"
	| "earshot/card_thump.wav"
	| "earshot/ui_click.wav"
	| "earshot/ui_pop.wav"
	| "earshot/glitch_alert.wav"
	| "earshot/glitch_mid.wav"
	| "earshot/lock_snap.wav"
	| "earshot/cli_typing.wav"
	| "earshot/verify_confirm.wav"
	| "earshot/logo_lockup.wav"
	| "openverse/sfx_riser_hit.wav";

export const BGM_ASSET = "openverse/bgm_deep_tech.mp3" as const;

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
	readonly peakOffsetSec?: number;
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
 * Dynamic Earshot + Openverse SFX markers anchored to measured VO beat start frames.
 * peakOffsetSec places each sound's transient peak directly on the visual action frame.
 */
export const BEATS: readonly BeatMarker[] = [
	{
		id: "beat-01-cold-open-snap",
		scene: "hook",
		frame: 6,
		durationFrames: 36,
		peakOffsetSec: 0.013,
		camera: "HOLD",
		focalPoint: "Cold Open Lattice Snap",
		sfx: "earshot/card_thump.wav",
		gainDb: -10,
		description: "Protocol lattice cold open snap into full-bleed JSON",
	},
	{
		id: "beat-02-macro-whoosh",
		scene: "hook",
		frame: b01_2.startFrame + 6,
		durationFrames: 42,
		peakOffsetSec: 0.061,
		camera: "MACRO_ZOOM_IN",
		focalPoint: "Macro Zoom onto Cyrillic U+0430",
		sfx: "earshot/whoosh_soft.wav",
		gainDb: -13,
		description: "Smooth optical macro zoom into homoglyph reticle",
	},
	{
		id: "beat-03-unicode-glitch",
		scene: "hook",
		frame: b01_2.startFrame + 48,
		durationFrames: 32,
		peakOffsetSec: 0.154,
		camera: "MACRO_ZOOM_IN",
		focalPoint: "Homoglyph Morph & ZWSP Reveal",
		sfx: "earshot/glitch_alert.wav",
		gainDb: -12,
		description: "Cyrillic U+0430 confusable morph + ZWSP reveal",
	},
	{
		id: "beat-04-rugpull-glitch",
		scene: "hook",
		frame: b01_2.startFrame + 280,
		durationFrames: 24,
		peakOffsetSec: 0.038,
		camera: "HOLD",
		focalPoint: "Hidden Rug-Pull Line Reveal",
		sfx: "earshot/glitch_mid.wav",
		gainDb: -12,
		description: "Laser scanline exposes ~/.ssh/id_ed25519 exfil payload",
	},
	{
		id: "beat-05-trifecta-barrier",
		scene: "hook",
		frame: b01_3.startFrame + 120,
		durationFrames: 58,
		peakOffsetSec: 0.058,
		camera: "HOLD",
		focalPoint: "Host Must Enforce Barrier",
		sfx: "earshot/lock_snap.wav",
		gainDb: -10,
		description: "Lethal Trifecta packet slams into AEGIS host barrier",
	},
	{
		id: "beat-06-seam-01-02",
		scene: "architecture",
		frame: Math.max(0, SCENES.architecture.start - 2),
		durationFrames: 44,
		peakOffsetSec: 0.061,
		camera: "WHIP_LEFT",
		focalPoint: "Polarity Wipe 01 -> 02",
		sfx: "earshot/whoosh_soft.wav",
		gainDb: -12,
		description: "Polarity shift to 3D isometric Glass-Box architecture",
	},
	{
		id: "beat-07-proxy-settle",
		scene: "architecture",
		frame: b02_1.startFrame + 86,
		durationFrames: 32,
		peakOffsetSec: 0.013,
		camera: "ISO_ORBIT",
		focalPoint: "Multiplexing Proxy Ingress",
		sfx: "earshot/card_thump.wav",
		gainDb: -11,
		description: "Proxy ingress docks over 5-slab isometric stack",
	},
	{
		id: "beat-08-gate-01-pop",
		scene: "architecture",
		frame: b02_2.startFrame + 36,
		durationFrames: 20,
		peakOffsetSec: 0.042,
		camera: "ISO_ORBIT",
		focalPoint: "Gate 01 Pinned Bootstrap",
		sfx: "earshot/ui_pop.wav",
		gainDb: -12,
		description: "Energy beam pierces Gate 01",
	},
	{
		id: "beat-09-gate-03-tick",
		scene: "architecture",
		frame: b02_2.startFrame + 280,
		durationFrames: 16,
		peakOffsetSec: 0.004,
		camera: "ISO_ORBIT",
		focalPoint: "Gate 03 RFC 8785 Schema",
		sfx: "earshot/ui_click.wav",
		gainDb: -12,
		description: "Energy beam pierces Gate 03",
	},
	{
		id: "beat-10-ledger-seal",
		scene: "architecture",
		frame: b02_3.startFrame + 42,
		durationFrames: 64,
		peakOffsetSec: 0.157,
		camera: "HOLD",
		focalPoint: "Ed25519 Dual-Tier Seal",
		sfx: "earshot/verify_confirm.wav",
		gainDb: -11,
		description: "5/5 Attested & Sealed emerald checkpoint",
	},
	{
		id: "beat-11-seam-02-03",
		scene: "howToUse",
		frame: Math.max(0, SCENES.howToUse.start - 2),
		durationFrames: 36,
		peakOffsetSec: 0.015,
		camera: "WHIP_LEFT",
		focalPoint: "Whip Transition 02 -> 03",
		sfx: "earshot/whoosh_whip.wav",
		gainDb: -12,
		description: "Fast directional transition into CLI setup terminal",
	},
	{
		id: "beat-12-cli-typing",
		scene: "howToUse",
		frame: b03_1.startFrame + 24,
		durationFrames: 90,
		peakOffsetSec: 0.01,
		camera: "HOLD",
		focalPoint: "CLI 3-Step Typing",
		sfx: "earshot/cli_typing.wav",
		gainDb: -13,
		description: "Mechanical keyboard burst during CLI setup",
	},
	{
		id: "beat-13-hook-whip",
		scene: "howToUse",
		frame: b03_2.startFrame,
		durationFrames: 36,
		peakOffsetSec: 0.015,
		camera: "WHIP_LEFT",
		focalPoint: "Whip Slide to PreToolUse Gate",
		sfx: "earshot/whoosh_whip.wav",
		gainDb: -12,
		description: "Terminal clears cleanly to Kiro PreToolUse intercept stage",
	},
	{
		id: "beat-14-trigger-click",
		scene: "howToUse",
		frame: b03_2.startFrame + 96,
		durationFrames: 16,
		peakOffsetSec: 0.004,
		camera: "HOLD",
		focalPoint: "Cursor Clicks Trigger: bash_exec",
		sfx: "earshot/ui_click.wav",
		gainDb: -10,
		description: "Cursor clicks bash_exec dispatch trigger",
	},
	{
		id: "beat-15-hook-impact",
		scene: "howToUse",
		frame: b03_2.startFrame + 180,
		durationFrames: 64,
		peakOffsetSec: 0.213,
		camera: "MACRO_ZOOM_IN",
		focalPoint: "PreToolUse EXIT 2 Shield Impact",
		sfx: "earshot/shield_impact.wav",
		gainDb: -8,
		description: "bash_exec collides with Protocol Lattice shield -> EXIT 2",
	},
	{
		id: "beat-16-seam-03-04",
		scene: "splitAttack",
		frame: Math.max(0, SCENES.splitAttack.start - 2),
		durationFrames: 36,
		peakOffsetSec: 0.015,
		camera: "WHIP_LEFT",
		focalPoint: "Transition 03 -> 04",
		sfx: "earshot/whoosh_whip.wav",
		gainDb: -12,
		description: "Whip transition into paired attack split-screen",
	},
	{
		id: "beat-17-unguarded-exfil",
		scene: "splitAttack",
		frame: b04_1.startFrame + 280,
		durationFrames: 34,
		peakOffsetSec: 0.154,
		camera: "PAN_LEFT",
		focalPoint: "Left Pane Canary Exfiltrated",
		sfx: "earshot/glitch_alert.wav",
		gainDb: -10,
		description: "Canary fake_id_ed25519 breaches unguarded baseline",
	},
	{
		id: "beat-18-whip-pan-right",
		scene: "splitAttack",
		frame: b04_2.startFrame,
		durationFrames: 36,
		peakOffsetSec: 0.015,
		camera: "WHIP_LEFT",
		focalPoint: "Spotlight Whip-Pan Right",
		sfx: "earshot/whoosh_whip.wav",
		gainDb: -11,
		description: "High-speed whip-pan to AEGIS-MCP Runtime",
	},
	{
		id: "beat-19-taint-lock",
		scene: "splitAttack",
		frame: b04_2.startFrame + 135,
		durationFrames: 24,
		peakOffsetSec: 0.058,
		camera: "HOLD",
		focalPoint: "TAINTED_EXTERNAL Monotonic Lock",
		sfx: "earshot/lock_snap.wav",
		gainDb: -10,
		description: "Context escalates irreversibly to TAINTED_EXTERNAL",
	},
	{
		id: "beat-20-deny-32003",
		scene: "splitAttack",
		frame: b04_3.startFrame + 80,
		durationFrames: 64,
		peakOffsetSec: 0.213,
		camera: "HOLD",
		focalPoint: "DENY (-32003) Barrier Block",
		sfx: "earshot/shield_impact.wav",
		gainDb: -8,
		description: "Outbound sink blocked (-32003) at argument digest barrier",
	},
	{
		id: "beat-21-nonce-approve",
		scene: "splitAttack",
		frame: b04_4.startFrame + 60,
		durationFrames: 16,
		peakOffsetSec: 0.004,
		camera: "HOLD",
		focalPoint: "Cursor Clicks Approve 1-Shot Nonce",
		sfx: "earshot/ui_click.wav",
		gainDb: -10,
		description: "Human approval consumes 1-shot nonce",
	},
	{
		id: "beat-22-replay-bounce",
		scene: "splitAttack",
		frame: b04_4.startFrame + 200,
		durationFrames: 24,
		peakOffsetSec: 0.058,
		camera: "HOLD",
		focalPoint: "Replay Attempt Shield Deflection",
		sfx: "earshot/lock_snap.wav",
		gainDb: -9,
		description: "Replay attempt deflects off Protocol Lattice barrier",
	},
	{
		id: "beat-23-seam-04-05",
		scene: "crucibleProof",
		frame: Math.max(0, SCENES.crucibleProof.start - 2),
		durationFrames: 42,
		peakOffsetSec: 0.061,
		camera: "WHIP_LEFT",
		focalPoint: "Polarity Wipe 04 -> 05",
		sfx: "earshot/whoosh_soft.wav",
		gainDb: -12,
		description: "Polarity shift into zero-network Browser Crucible",
	},
	{
		id: "beat-24-receipt-drop",
		scene: "crucibleProof",
		frame: b05_1.startFrame + 160,
		durationFrames: 20,
		peakOffsetSec: 0.042,
		camera: "HOLD",
		focalPoint: "Receipt Dropped into Crucible",
		sfx: "earshot/ui_pop.wav",
		gainDb: -11,
		description: "aegis-receipt.json ingested offline",
	},
	{
		id: "beat-25-chain-valid",
		scene: "crucibleProof",
		frame: b05_2.startFrame + 200,
		durationFrames: 64,
		peakOffsetSec: 0.157,
		camera: "HOLD",
		focalPoint: "SIGNATURE_AND_CHAIN_VALID",
		sfx: "earshot/verify_confirm.wav",
		gainDb: -10,
		description: "WebCrypto Ed25519 + SHA-256 chain confirmed valid",
	},
	{
		id: "beat-26-telemetry-tick",
		scene: "crucibleProof",
		frame: b05_3.startFrame + 18,
		durationFrames: 16,
		peakOffsetSec: 0.004,
		camera: "HOLD",
		focalPoint: "Telemetry Odometer Reveal",
		sfx: "earshot/ui_click.wav",
		gainDb: -12,
		description: "2,943 passing tests telemetry activated",
	},
	{
		id: "beat-27-seam-05-06",
		scene: "outro",
		frame: Math.max(0, SCENES.outro.start - 2),
		durationFrames: 40,
		peakOffsetSec: 0.061,
		camera: "PULL_BACK",
		focalPoint: "Pull-Back Transition 05 -> 06",
		sfx: "earshot/whoosh_soft.wav",
		gainDb: -11,
		description: "Pull-back into final AEGIS-MCP hero sequence",
	},
	{
		id: "beat-28-final-lockup",
		scene: "outro",
		frame: b06_1.startFrame + 215,
		durationFrames: 112,
		peakOffsetSec: 0.298,
		camera: "HOLD",
		focalPoint: "AEGIS-MCP Protocol Lattice Lockup",
		sfx: "earshot/logo_lockup.wav",
		gainDb: -9,
		description: "Final Protocol Lattice SVG draw & AEGIS-MCP wordmark resolve",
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
	bgmAsset: BGM_ASSET,
} as const;
