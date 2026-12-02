import type React from "react";
import {
	AbsoluteFill,
	interpolate,
	spring,
	useCurrentFrame,
	useVideoConfig,
} from "remotion";
import {
	AegisIcons,
	CameraRig,
	HudOverlay,
	SpecularCard,
	StageFrame,
	StaggerText,
} from "../MotionKit";
import { COLORS, EASINGS, FONTS, SCENES, SPRINGS } from "../theme";
import { getSceneBeats } from "../voiceover-map";

interface PillarSpec {
	readonly id: string;
	readonly num: string;
	readonly title: string;
	readonly detail: string;
	readonly tag: string;
	readonly accent: string;
	readonly staggerIndex: number;
}

const PILLARS: readonly PillarSpec[] = [
	{
		id: "local-zero",
		num: "01",
		title: "$0 Local Production",
		detail:
			"Loopback proxy, SQLite WAL ledger, OS keychain sealing, and zero cloud SaaS dependencies.",
		tag: "TARGET 1 // ZERO CLOUD",
		accent: COLORS.clean,
		staggerIndex: 0,
	},
	{
		id: "dual-era",
		num: "02",
		title: "Dual-Era MCP (2026/2025)",
		detail:
			"2026-07-28 Streamable HTTP + 2025-11-25 session parity with depth-bounded JCS and UTR #39 gates.",
		tag: "PROTOCOL PARITY",
		accent: COLORS.accent,
		staggerIndex: 1,
	},
	{
		id: "ed25519-proof",
		num: "03",
		title: "Ed25519 Offline Proof",
		detail:
			"Tamper-evident SHA-256 hash chain verified offline in WebCrypto Browser Crucible.",
		tag: "OFFLINE AUDITABLE",
		accent: COLORS.tainted,
		staggerIndex: 2,
	},
] as const;

export const Scene06Outro: React.FC = () => {
	const frame = useCurrentFrame();
	const { fps } = useVideoConfig();

	const beats = getSceneBeats("outro");
	const [b1] = beats;

	const pillarBaseFrame = b1.localStartFrame + 36;
	const lockupFrame = b1.localStartFrame + 220;
	const shieldStrokeStart = lockupFrame + 16;
	const shieldStrokeEnd = lockupFrame + 140;

	// Reserved inverse-Z arrival (scale 1.24 -> 1.0 in first 22f)
	const arrivalScale = interpolate(frame, [0, 22], [1.24, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const arrivalBlur = interpolate(frame, [0, 18], [8, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const arrivalOpacity = interpolate(frame, [0, 16], [0.2, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Final AEGIS-MCP shield SVG + wordmark lockup
	const lockupSpring = spring({
		frame: Math.max(0, frame - lockupFrame),
		fps,
		config: SPRINGS.heavy,
	});
	const lockupOpacity = interpolate(
		frame,
		[lockupFrame, lockupFrame + 20],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const lockupY = interpolate(lockupSpring, [0, 1], [40, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const lockupScale = interpolate(lockupSpring, [0, 1], [0.94, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Shield inner stroke & checkmark completion finishing cleanly by ~frame 450
	const shieldOutlineProgress = interpolate(
		frame,
		[shieldStrokeStart, shieldStrokeEnd],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const checkStrokeProgress = interpolate(
		frame,
		[shieldStrokeStart + 44, lockupFrame + 210],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const metricsBadgeOpacity = interpolate(
		frame,
		[lockupFrame + 70, lockupFrame + 110],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const sealBarProgress = interpolate(
		frame,
		[lockupFrame + 110, lockupFrame + 230],
		[0, 100],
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
				<AbsoluteFill
					style={{
						padding: "82px 104px",
						display: "flex",
						flexDirection: "column",
						justifyContent: "space-between",
					}}
				>
					{/* Top Blueprint Header */}
					<div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
						<div
							style={{
								display: "flex",
								alignItems: "center",
								gap: 12,
								opacity: interpolate(frame, [6, 22], [0, 1], {
									easing: EASINGS.snappyDecel,
									extrapolateLeft: "clamp",
									extrapolateRight: "clamp",
								}),
							}}
						>
							<AegisIcons.CpuNode size={22} color={COLORS.accent} />
							<span
								style={{
									fontFamily: FONTS.mono,
									fontSize: 20,
									fontWeight: 700,
									letterSpacing: "0.08em",
									color: COLORS.accent,
								}}
							>
								{"ARCHITECTURAL BLUEPRINT // TARGET 1 PRODUCTION"}
							</span>
						</div>

						<StaggerText
							text="Deterministic Trust for the MCP Supply Chain"
							startFrame={10}
							weight="heavy"
							style={{
								fontFamily: FONTS.display,
								fontSize: 48,
								fontWeight: 700,
								letterSpacing: "-0.02em",
								lineHeight: 1.12,
								color: COLORS.text,
							}}
						/>
					</div>

					{/* Rapid 12-Frame Staggered 3-Pillar Cards */}
					<div
						style={{
							display: "grid",
							gridTemplateColumns: "repeat(3, 1fr)",
							gap: 24,
						}}
					>
						{PILLARS.map((pillar) => {
							const enterFrame = pillarBaseFrame + pillar.staggerIndex * 12;
							const cardSpring = spring({
								frame: Math.max(0, frame - enterFrame),
								fps,
								config: SPRINGS.crisp,
							});
							const cardOpacity = interpolate(
								frame,
								[enterFrame, enterFrame + 16],
								[0, 1],
								{
									easing: EASINGS.snappyDecel,
									extrapolateLeft: "clamp",
									extrapolateRight: "clamp",
								},
							);
							const cardY = interpolate(cardSpring, [0, 1], [44, 0], {
								easing: EASINGS.snappyDecel,
								extrapolateLeft: "clamp",
								extrapolateRight: "clamp",
							});

							return (
								<div
									key={pillar.id}
									style={{
										opacity: cardOpacity,
										transform: `translateY(${cardY.toFixed(2)}px)`,
										display: "flex",
									}}
								>
									<SpecularCard
										accentColor={pillar.accent}
										borderColor={`${pillar.accent}77`}
										padding={26}
										sweepDelay={enterFrame + 10}
										sweepDuration={56}
										style={{
											flex: 1,
											display: "flex",
											flexDirection: "column",
											justifyContent: "space-between",
											gap: 16,
										}}
									>
										<div
											style={{
												display: "flex",
												justifyContent: "space-between",
												alignItems: "center",
											}}
										>
											<span
												style={{
													fontFamily: FONTS.mono,
													fontSize: 19,
													fontWeight: 700,
													color: pillar.accent,
												}}
											>
												{pillar.tag}
											</span>
											<span
												style={{
													fontFamily: FONTS.mono,
													fontSize: 21,
													fontWeight: 700,
													color: COLORS.textMuted,
													...FONTS.tabularNums,
												}}
											>
												/{pillar.num}
											</span>
										</div>

										<div
											style={{
												fontFamily: FONTS.display,
												fontSize: 30,
												fontWeight: 700,
												lineHeight: 1.2,
												color: COLORS.text,
											}}
										>
											{pillar.title}
										</div>

										<div
											style={{
												fontFamily: FONTS.body,
												fontSize: 21,
												lineHeight: 1.48,
												color: COLORS.textMuted,
											}}
										>
											{pillar.detail}
										</div>
									</SpecularCard>
								</div>
							);
						})}
					</div>

					{/* Bottom AEGIS-MCP Shield SVG Lockup + Verified Summary */}
					<div
						style={{
							opacity: lockupOpacity,
							transform: `translateY(${lockupY.toFixed(2)}px) scale(${lockupScale.toFixed(4)})`,
						}}
					>
						<SpecularCard
							accentColor={COLORS.accent}
							borderColor={`${COLORS.accent}88`}
							backgroundColor={COLORS.surfaceElevated}
							padding="28px 36px"
							sweepDelay={lockupFrame + 120}
							sweepDuration={110}
						>
							<div
								style={{
									display: "flex",
									alignItems: "center",
									justifyContent: "space-between",
									gap: 32,
								}}
							>
								<div style={{ display: "flex", alignItems: "center", gap: 28 }}>
									{/* Hero AEGIS-MCP Shield SVG Emblem */}
									<svg width="92" height="92" viewBox="0 0 96 96" fill="none">
										<title>AEGIS-MCP Shield Emblem</title>
										<path
											d="M48 8L14 22v26c0 21.5 14.5 39.2 34 44 19.5-4.8 34-22.5 34-44V22L48 8z"
											fill="rgba(56, 189, 248, 0.12)"
											stroke={COLORS.accent}
											strokeWidth="3.5"
											strokeLinejoin="round"
											pathLength={1000}
											strokeDasharray="1000"
											strokeDashoffset={1000 * (1 - shieldOutlineProgress)}
										/>
										<path
											d="M48 18L23 28.5V48c0 16 10.6 29.4 25 33.4 14.4-4 25-17.4 25-33.4V28.5L48 18z"
											stroke={COLORS.clean}
											strokeWidth="2"
											strokeLinejoin="round"
											opacity="0.78"
										/>
										<path
											d="M35 49l9 9 18-19"
											stroke={COLORS.clean}
											strokeWidth="4.5"
											strokeLinecap="round"
											strokeLinejoin="round"
											pathLength={1000}
											strokeDasharray="1000"
											strokeDashoffset={1000 * (1 - checkStrokeProgress)}
										/>
									</svg>

									<div>
										<div
											style={{
												fontFamily: FONTS.display,
												fontSize: 60,
												fontWeight: 800,
												letterSpacing: "-0.02em",
												lineHeight: 1.05,
												color: COLORS.text,
											}}
										>
											AEGIS-MCP
										</div>
										<div
											style={{
												fontFamily: FONTS.body,
												fontSize: 24,
												color: COLORS.textMuted,
												marginTop: 6,
											}}
										>
											Deterministic Cryptographic Trust &amp; Runtime Governance
										</div>
									</div>
								</div>

								<div
									style={{
										opacity: metricsBadgeOpacity,
										display: "flex",
										flexDirection: "column",
										alignItems: "flex-end",
										gap: 10,
										fontFamily: FONTS.mono,
										fontSize: 20,
									}}
								>
									<div
										style={{
											padding: "8px 18px",
											borderRadius: 999,
											backgroundColor: `${COLORS.clean}20`,
											border: `1.5px solid ${COLORS.clean}`,
											color: COLORS.clean,
											fontWeight: 700,
											...FONTS.tabularNums,
										}}
									>
										2,943 TESTS • 48/48 SLICES • $0 CLOUD
									</div>
									<div style={{ color: COLORS.textMuted }}>
										Kiro CLI PreToolUse Hook Ready
									</div>
									<div
										style={{
											width: 240,
											height: 4,
											borderRadius: 999,
											backgroundColor: COLORS.ground,
											overflow: "hidden",
										}}
									>
										<div
											style={{
												width: `${sealBarProgress.toFixed(1)}%`,
												height: "100%",
												backgroundColor: COLORS.clean,
											}}
										/>
									</div>
								</div>
							</div>
						</SpecularCard>
					</div>
				</AbsoluteFill>
			</CameraRig>

			<HudOverlay
				sceneIndex={SCENES.outro.index}
				sceneTitle={SCENES.outro.title}
				globalStartFrame={SCENES.outro.start}
				accentColor={frame >= lockupFrame ? COLORS.clean : COLORS.accent}
				statusTag={
					frame >= lockupFrame ? "LOCKUP // AEGIS_MCP" : "BLUEPRINT // SUMMARY"
				}
			/>
		</StageFrame>
	);
};
