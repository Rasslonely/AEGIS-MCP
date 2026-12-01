export const FPS = 60 as const;
export const WIDTH = 1920 as const;
export const HEIGHT = 1080 as const;
export const TOTAL_FRAMES = 10800 as const;

export type BezierTuple = readonly [number, number, number, number];

export const COLORS = {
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

export interface SceneRange {
	readonly id: string;
	readonly index: number;
	readonly label: string;
	readonly title: string;
	readonly start: number;
	readonly duration: number;
	readonly end: number;
}

export const SCENES = {
	hook: {
		id: "01-hook",
		index: 1,
		label: "01 / HOOK",
		title: "Invisible Supply Chain Threat",
		start: 0,
		duration: 1200,
		end: 1200,
	},
	architecture: {
		id: "02-architecture",
		index: 2,
		label: "02 / ARCHITECTURE",
		title: "Isometric Glass-Box Pipeline",
		start: 1200,
		duration: 1800,
		end: 3000,
	},
	howToUse: {
		id: "03-how-to-use",
		index: 3,
		label: "03 / WORKFLOW",
		title: "3-Step Setup & Kiro PreToolUse Hook",
		start: 3000,
		duration: 2100,
		end: 5100,
	},
	splitAttack: {
		id: "04-split-attack",
		index: 4,
		label: "04 / ENFORCEMENT",
		title: "Split-Screen Attack & Monotonic Taint",
		start: 5100,
		duration: 2700,
		end: 7800,
	},
	crucibleProof: {
		id: "05-crucible-proof",
		index: 5,
		label: "05 / VERIFICATION",
		title: "Offline Crucible & Console Proof",
		start: 7800,
		duration: 1800,
		end: 9600,
	},
	outro: {
		id: "06-outro",
		index: 6,
		label: "06 / BLUEPRINT",
		title: "Deterministic Trust Lockup",
		start: 9600,
		duration: 1200,
		end: 10800,
	},
} as const satisfies Record<string, SceneRange>;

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

export const BEATS: readonly BeatMarker[] = [
	{
		id: "beat-00-ambient",
		scene: "hook",
		frame: 0,
		durationFrames: TOTAL_FRAMES,
		camera: "HOLD",
		focalPoint: "Full Timeline Drone Bed",
		sfx: "ambient_bed.wav",
		gainDb: -24,
		description: "Continuous low-level dark technical pad across 10800 frames",
	},
	{
		id: "beat-01-hook-hit",
		scene: "hook",
		frame: 12,
		durationFrames: 72,
		camera: "HOLD",
		focalPoint: "MCP Tool Schema Card",
		sfx: "sub_boom.wav",
		gainDb: -6,
		description: "Opening kinetic impact as untrusted MCP schema card enters",
	},
	{
		id: "beat-02-unicode-reveal",
		scene: "hook",
		frame: 320,
		durationFrames: 36,
		camera: "MACRO_ZOOM_IN",
		focalPoint: "Zero-Width U+200B & UTR #39 Tokens",
		sfx: "glitch_pulse.wav",
		gainDb: -9,
		description: "Hidden Unicode zero-width and homoglyph markers illuminate",
	},
	{
		id: "beat-03-rugpull-warn",
		scene: "hook",
		frame: 780,
		durationFrames: 36,
		camera: "HOLD",
		focalPoint: "Lethal Trifecta Exfiltration Arrow",
		sfx: "glitch_pulse.wav",
		gainDb: -8,
		description: "Private read + external sink chain flashes red",
	},
	{
		id: "beat-04-seam-01-02",
		scene: "architecture",
		frame: 1196,
		durationFrames: 42,
		camera: "WHIP_LEFT",
		focalPoint: "Cut-the-Curve Seam 01 -> 02",
		sfx: "soft_whoosh.wav",
		gainDb: -10,
		description:
			"Leftward velocity-matched transition into Isometric Glass-Box",
	},
	{
		id: "beat-05-proxy-lock",
		scene: "architecture",
		frame: 1260,
		durationFrames: 48,
		camera: "ISO_ORBIT",
		focalPoint: "Single Multiplexing Proxy Node",
		sfx: "mech_lock_thud.wav",
		gainDb: -8,
		description: "Multiplexing proxy anchors center isometric plane",
	},
	{
		id: "beat-06-gate-cascade",
		scene: "architecture",
		frame: 1680,
		durationFrames: 24,
		camera: "ISO_ORBIT",
		focalPoint: "5-Gate Staggered Illumination",
		sfx: "ui_click_crisp.wav",
		gainDb: -11,
		description: "JSON-RPC Bezier packet traverses Gates 01 through 05",
	},
	{
		id: "beat-07-ledger-seal",
		scene: "architecture",
		frame: 2520,
		durationFrames: 84,
		camera: "HOLD",
		focalPoint: "Ed25519 Dual-Tier Forensic Ledger",
		sfx: "harmonic_chime.wav",
		gainDb: -12,
		description: "Attestation checkpoint locks on Gate 05",
	},
	{
		id: "beat-08-seam-02-03",
		scene: "howToUse",
		frame: 2996,
		durationFrames: 42,
		camera: "WHIP_LEFT",
		focalPoint: "Cut-the-Curve Seam 02 -> 03",
		sfx: "soft_whoosh.wav",
		gainDb: -10,
		description: "Leftward current transition into 3D-tilted CLI workflow",
	},
	{
		id: "beat-09-cli-init",
		scene: "howToUse",
		frame: 3180,
		durationFrames: 20,
		camera: "HOLD",
		focalPoint: "aegis-mcp-proxy init",
		sfx: "ui_click_crisp.wav",
		gainDb: -9,
		description: "Step 1 workspace lockfile & trust store initialization",
	},
	{
		id: "beat-10-cli-review",
		scene: "howToUse",
		frame: 3660,
		durationFrames: 20,
		camera: "HOLD",
		focalPoint: "aegis-mcp-proxy review",
		sfx: "ui_click_crisp.wav",
		gainDb: -9,
		description: "Step 2 non-destructive schema and confusable diff approval",
	},
	{
		id: "beat-11-hook-macro",
		scene: "howToUse",
		frame: 4200,
		durationFrames: 60,
		camera: "MACRO_ZOOM_IN",
		focalPoint: ".kiro/hooks/aegis.json PreToolUse",
		sfx: "mech_lock_thud.wav",
		gainDb: -7,
		description:
			"Macro focus on PreToolUse @mcp matcher and exit 0 / exit 2 gate",
	},
	{
		id: "beat-12-seam-03-04",
		scene: "splitAttack",
		frame: 5096,
		durationFrames: 42,
		camera: "WHIP_LEFT",
		focalPoint: "Cut-the-Curve Seam 03 -> 04",
		sfx: "soft_whoosh.wav",
		gainDb: -10,
		description: "Leftward transition into side-by-side split attack",
	},
	{
		id: "beat-13-unguarded-exfil",
		scene: "splitAttack",
		frame: 5640,
		durationFrames: 60,
		camera: "HOLD",
		focalPoint: "Left Pane EXFILTRATED Alert",
		sfx: "glitch_pulse.wav",
		gainDb: -6,
		description: "Unguarded side leaks synthetic canary fake_id_ed25519",
	},
	{
		id: "beat-14-taint-escalate",
		scene: "splitAttack",
		frame: 6120,
		durationFrames: 36,
		camera: "HOLD",
		focalPoint: "MorphPill CLEAN -> TAINTED_EXTERNAL",
		sfx: "mech_lock_thud.wav",
		gainDb: -7,
		description: "Monotonic context transitions cleanly and locks upward",
	},
	{
		id: "beat-15-deny-32003",
		scene: "splitAttack",
		frame: 6600,
		durationFrames: 72,
		camera: "HOLD",
		focalPoint: "REQUIRE_APPROVAL / DENY (-32003)",
		sfx: "sub_boom.wav",
		gainDb: -6,
		description: "Outbound sink blocked with SHA-256 argument hash binding",
	},
	{
		id: "beat-16-nonce-consume",
		scene: "splitAttack",
		frame: 7260,
		durationFrames: 24,
		camera: "HOLD",
		focalPoint: "1-Shot Nonce Consumed & Replay Rejected",
		sfx: "ui_click_crisp.wav",
		gainDb: -9,
		description: "Single-use approval token consumed; replay attempt blocked",
	},
	{
		id: "beat-17-seam-04-05",
		scene: "crucibleProof",
		frame: 7796,
		durationFrames: 42,
		camera: "WHIP_LEFT",
		focalPoint: "Cut-the-Curve Seam 04 -> 05",
		sfx: "soft_whoosh.wav",
		gainDb: -10,
		description: "Leftward cut into Offline Crucible & Loopback Console",
	},
	{
		id: "beat-18-receipt-drop",
		scene: "crucibleProof",
		frame: 8040,
		durationFrames: 36,
		camera: "HOLD",
		focalPoint: "aegis-receipt.json Drop & Chain Links",
		sfx: "ui_click_crisp.wav",
		gainDb: -9,
		description:
			"Receipt file drops into Crucible; SHA-256 chain lights sequentially",
	},
	{
		id: "beat-19-chain-valid",
		scene: "crucibleProof",
		frame: 8760,
		durationFrames: 84,
		camera: "HOLD",
		focalPoint: "SIGNATURE_AND_CHAIN_VALID Badge",
		sfx: "harmonic_chime.wav",
		gainDb: -8,
		description:
			"Independent WebCrypto Ed25519 proof verified + odometer counts",
	},
	{
		id: "beat-20-seam-05-06",
		scene: "outro",
		frame: 9596,
		durationFrames: 54,
		camera: "PULL_BACK",
		focalPoint: "Inverse Zoom Arrival Seam 05 -> 06",
		sfx: "soft_whoosh.wav",
		gainDb: -9,
		description: "Reserved Z pull-back transition into final blueprint lockup",
	},
	{
		id: "beat-21-final-lockup",
		scene: "outro",
		frame: 10020,
		durationFrames: 90,
		camera: "HOLD",
		focalPoint: "AEGIS-MCP Final Cryptographic Lockup",
		sfx: "harmonic_chime.wav",
		gainDb: -7,
		description: "3-pillar summary and final wordmark settle",
	},
] as const;

export const theme = {
	fps: FPS,
	width: WIDTH,
	height: HEIGHT,
	totalFrames: TOTAL_FRAMES,
	colors: COLORS,
	fonts: FONTS,
	easingCurves: EASING_CURVES,
	easings: EASINGS,
	springs: SPRINGS,
	scenes: SCENES,
	beats: BEATS,
} as const;
