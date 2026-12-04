import type React from "react";
import {
	AbsoluteFill,
	interpolate,
	spring,
	useCurrentFrame,
	useVideoConfig,
} from "remotion";
import { AegisLockup } from "../AegisLogo";
import {
	BreathingFloat,
	CameraRig,
	ChapterChrome,
	StageFrame,
} from "../MotionKit";
import { COLORS, EASINGS, FONTS, SCENES, SPRINGS } from "../theme";
import { getSceneBeats } from "../voiceover-map";

interface KineticStrip {
	readonly num: string;
	readonly headline: string;
	readonly sub: string;
	readonly accent: string;
	readonly enterDelay: number;
}

const KINETIC_STRIPS: readonly KineticStrip[] = [
	{
		num: "01",
		headline: "ZERO-TRUST BOUNDARY",
		sub: "Loopback proxy · SQLite WAL · OS Keychain",
		accent: COLORS.clean,
		enterDelay: 20,
	},
	{
		num: "02",
		headline: "DUAL-ERA MCP PARITY",
		sub: "2026-07-28 Streamable HTTP + 2025-11-25 STDIO",
		accent: COLORS.accent,
		enterDelay: 38,
	},
	{
		num: "03",
		headline: "ED25519 OFFLINE PROOF",
		sub: "SHA-256 hash chain verified zero-network",
		accent: COLORS.tainted,
		enterDelay: 56,
	},
] as const;

export const Scene06Outro: React.FC = () => {
	const frame = useCurrentFrame();
	const { fps } = useVideoConfig();

	const [b1] = getSceneBeats("outro");
	const stripsOutStart = b1.localStartFrame + 180;
	const heroStart = b1.localStartFrame + 198;

	// Inverse-Z arrival settle
	const arrivalScale = interpolate(frame, [0, 22], [1.18, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const arrivalBlur = interpolate(frame, [0, 18], [6, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const arrivalOpacity = interpolate(frame, [0, 16], [0.25, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Phase A: Kinetic typographic strips sweep in, then converge/clear cleanly before hero lockup
	const stripsExitT = interpolate(
		frame,
		[stripsOutStart, stripsOutStart + 22],
		[0, 1],
		{
			easing: EASINGS.whipPan,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const stripsOpacity = interpolate(stripsExitT, [0, 0.8], [1, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Phase B: Hero Custom Protocol Lattice Lockup + Metric Hairline
	const heroOpacity = interpolate(frame, [heroStart, heroStart + 20], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const dividerWidthPct = interpolate(
		frame,
		[heroStart + 96, heroStart + 140],
		[0, 100],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const footerOpacity = interpolate(
		frame,
		[heroStart + 116, heroStart + 150],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const footerY = interpolate(
		frame,
		[heroStart + 116, heroStart + 150],
		[16, 0],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	return (
		<StageFrame accentColor={COLORS.accent} secondaryGlowColor={COLORS.clean}>
			<CameraRig
				scale={arrivalScale}
				style={{
					opacity: arrivalOpacity,
					filter:
						arrivalBlur > 0.15
							? `blur(${arrivalBlur.toFixed(2)}px)`
							: undefined,
				}}
			>
				{/* PHASE A: Full-Width Kinetic Typographic Strips (NO 3-card PPT grid!) */}
				{stripsOpacity > 0.01 ? (
					<AbsoluteFill
						style={{
							padding: "0 140px",
							display: "flex",
							flexDirection: "column",
							justifyContent: "center",
							gap: 34,
							opacity: stripsOpacity,
						}}
					>
						{KINETIC_STRIPS.map((strip, idx) => {
							const s = spring({
								frame: Math.max(0, frame - strip.enterDelay),
								fps,
								config: SPRINGS.heavy,
							});
							const enterX = interpolate(
								s,
								[0, 1],
								[idx % 2 === 0 ? -120 : 120, 0],
								{
									easing: EASINGS.snappyDecel,
									extrapolateLeft: "clamp",
									extrapolateRight: "clamp",
								},
							);
							const exitX = interpolate(
								stripsExitT,
								[0, 1],
								[0, idx % 2 === 0 ? 180 : -180],
								{
									easing: EASINGS.whipPan,
									extrapolateLeft: "clamp",
									extrapolateRight: "clamp",
								},
							);
							const op = interpolate(
								frame,
								[strip.enterDelay, strip.enterDelay + 14],
								[0, 1],
								{
									easing: EASINGS.snappyDecel,
									extrapolateLeft: "clamp",
									extrapolateRight: "clamp",
								},
							);

							return (
								<div
									key={strip.num}
									style={{
										opacity: op,
										transform: `translate3d(${(enterX + exitX).toFixed(2)}px, 0, 0)`,
										paddingBottom: 24,
										borderBottom: `1px solid ${COLORS.border}`,
										display: "flex",
										alignItems: "baseline",
										justifyContent: "space-between",
										gap: 32,
									}}
								>
									<div
										style={{
											display: "flex",
											alignItems: "baseline",
											gap: 28,
										}}
									>
										<span
											style={{
												fontFamily: FONTS.mono,
												fontSize: 24,
												fontWeight: 700,
												color: strip.accent,
												...FONTS.tabularNums,
											}}
										>
											{strip.num}
										</span>
										<span
											style={{
												fontFamily: FONTS.display,
												fontSize: 58,
												fontWeight: 700,
												letterSpacing: "-0.025em",
												color: COLORS.text,
											}}
										>
											{strip.headline}
										</span>
									</div>

									<span
										style={{
											fontFamily: FONTS.mono,
											fontSize: 20,
											color: COLORS.textMuted,
										}}
									>
										{strip.sub}
									</span>
								</div>
							);
						})}
					</AbsoluteFill>
				) : null}

				{/* PHASE B: Full-Stage Custom Protocol Lattice Hero Reveal */}
				{frame >= heroStart ? (
					<AbsoluteFill
						style={{
							display: "flex",
							flexDirection: "column",
							alignItems: "center",
							justifyContent: "center",
							gap: 34,
							opacity: heroOpacity,
						}}
					>
						<BreathingFloat amplitude={3} speed={0.038} scalePulse={0.003}>
							<AegisLockup
								startFrame={heroStart}
								markSize={156}
								wordmarkSize={78}
								color={COLORS.text}
								accentColor={COLORS.accent}
								glowColor={COLORS.accentGlow}
								tagline="Deterministic Cryptographic Trust"
							/>
						</BreathingFloat>

						{/* Hairline divider + verified telemetry footer */}
						<div
							style={{
								width: 1020,
								display: "flex",
								flexDirection: "column",
								alignItems: "center",
								gap: 20,
							}}
						>
							<div
								style={{
									width: `${dividerWidthPct.toFixed(1)}%`,
									height: 1.5,
									background: `linear-gradient(90deg, transparent 0%, ${COLORS.accent}99 35%, ${COLORS.clean} 65%, transparent 100%)`,
								}}
							/>

							<div
								style={{
									opacity: footerOpacity,
									transform: `translate3d(0, ${footerY.toFixed(2)}px, 0)`,
									display: "flex",
									alignItems: "center",
									justifyContent: "center",
									whiteSpace: "nowrap",
									gap: 20,
									fontFamily: FONTS.mono,
									fontSize: 17,
									fontWeight: 600,
									letterSpacing: "0.08em",
									color: COLORS.textMuted,
									...FONTS.tabularNums,
								}}
							>
								<span style={{ color: COLORS.clean }}>2,943 TESTS</span>
								<span style={{ opacity: 0.35 }}>•</span>
								<span style={{ color: COLORS.text }}>48/48 SLICES</span>
								<span style={{ opacity: 0.35 }}>•</span>
								<span style={{ color: COLORS.accent }}>ZERO-EXFIL</span>
								<span style={{ opacity: 0.35 }}>•</span>
								<span>KIRO PRETOOLUSE READY</span>
							</div>
						</div>
					</AbsoluteFill>
				) : null}
			</CameraRig>

			<ChapterChrome
				sceneIndex={SCENES.outro.index}
				sceneTitle={SCENES.outro.title}
				globalStartFrame={SCENES.outro.start}
				accentColor={frame >= heroStart ? COLORS.clean : COLORS.accent}
				hideHeader={true}
			/>
		</StageFrame>
	);
};
