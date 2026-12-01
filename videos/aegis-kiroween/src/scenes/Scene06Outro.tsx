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

interface PillarSpec {
	readonly id: string;
	readonly num: string;
	readonly title: string;
	readonly detail: string;
	readonly tag: string;
	readonly accent: string;
	readonly enterFrame: number;
}

const PILLARS: readonly PillarSpec[] = [
	{
		id: "local-zero",
		num: "01",
		title: "$0 Local Workstation",
		detail:
			"Loopback proxy, SQLite WAL ledger, OS keychain sealing, and zero cloud SaaS dependencies.",
		tag: "TARGET 1 // ZERO CLOUD",
		accent: COLORS.clean,
		enterFrame: 60,
	},
	{
		id: "dual-era",
		num: "02",
		title: "Dual-Era MCP (2026-07-28 & 2025-11-25)",
		detail:
			"Streamable HTTP + legacy session parity with depth-bounded RFC 8785 JCS and UTR #39 gates.",
		tag: "PROTOCOL PARITY",
		accent: COLORS.accent,
		enterFrame: 150,
	},
	{
		id: "ed25519-proof",
		num: "03",
		title: "Ed25519 Offline Cryptographic Proof",
		detail:
			"Tamper-evident SHA-256 hash chain verified offline in WebCrypto Browser Crucible.",
		tag: "OFFLINE AUDITABLE",
		accent: COLORS.tainted,
		enterFrame: 240,
	},
] as const;

export const Scene06Outro: React.FC = () => {
	const frame = useCurrentFrame();
	const { fps } = useVideoConfig();

	// Reserved Inverse Zoom Pull-Back arrival (scale 1.25 -> 1, blur 10 -> 0, opacity 0.15 -> 1)
	const arrivalScale = interpolate(frame, [0, 34], [1.25, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const arrivalBlur = interpolate(frame, [0, 26], [10, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const arrivalOpacity = interpolate(frame, [0, 22], [0.15, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 21 (local f420 / global f10020): Final AEGIS-MCP shield SVG emblem + wordmark lockup
	const lockupSpring = spring({
		frame: Math.max(0, frame - 420),
		fps,
		config: SPRINGS.heavy,
	});
	const lockupOpacity = interpolate(frame, [420, 444], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const lockupY = interpolate(lockupSpring, [0, 1], [42, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const lockupScale = interpolate(lockupSpring, [0, 1], [0.94, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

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
						padding: "86px 112px",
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
								opacity: interpolate(frame, [10, 28], [0, 1], {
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
							startFrame={14}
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

					{/* 3 High-Contrast Staggered Pillar Cards */}
					<div
						style={{
							display: "grid",
							gridTemplateColumns: "repeat(3, 1fr)",
							gap: 24,
						}}
					>
						{PILLARS.map((pillar) => {
							const cardSpring = spring({
								frame: Math.max(0, frame - pillar.enterFrame),
								fps,
								config: SPRINGS.crisp,
							});
							const cardOpacity = interpolate(
								frame,
								[pillar.enterFrame, pillar.enterFrame + 18],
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
										sweepDelay={pillar.enterFrame + 6}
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
													fontSize: 20,
													fontWeight: 700,
													color: pillar.accent,
												}}
											>
												{pillar.tag}
											</span>
											<span
												style={{
													fontFamily: FONTS.mono,
													fontSize: 22,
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

					{/* Beat 21 (f420+): Final AEGIS-MCP Shield SVG Emblem + Wordmark Lockup */}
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
							sweepDelay={432}
							sweepDuration={72}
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
									{/* Custom Hero AEGIS-MCP Shield SVG Emblem */}
									<svg width="92" height="92" viewBox="0 0 96 96" fill="none">
										<title>AEGIS-MCP Shield Emblem</title>
										<path
											d="M48 8L14 22v26c0 21.5 14.5 39.2 34 44 19.5-4.8 34-22.5 34-44V22L48 8z"
											fill="rgba(56, 189, 248, 0.12)"
											stroke={COLORS.accent}
											strokeWidth="3.5"
											strokeLinejoin="round"
										/>
										<path
											d="M48 18L23 28.5V48c0 16 10.6 29.4 25 33.4 14.4-4 25-17.4 25-33.4V28.5L48 18z"
											stroke={COLORS.clean}
											strokeWidth="2"
											strokeLinejoin="round"
											opacity="0.75"
										/>
										<path
											d="M35 49l9 9 18-19"
											stroke={COLORS.clean}
											strokeWidth="4.5"
											strokeLinecap="round"
											strokeLinejoin="round"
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
											padding: "8px 16px",
											borderRadius: 999,
											backgroundColor: `${COLORS.clean}20`,
											border: `1px solid ${COLORS.clean}`,
											color: COLORS.clean,
											fontWeight: 700,
										}}
									>
										2,942 TESTS • 48/48 SLICES • $0 CLOUD
									</div>
									<div style={{ color: COLORS.textMuted }}>
										Kiro CLI PreToolUse Hook Ready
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
				accentColor={frame >= 420 ? COLORS.clean : COLORS.accent}
				statusTag={
					frame >= 420 ? "LOCKUP // AEGIS_MCP" : "BLUEPRINT // SUMMARY"
				}
			/>
		</StageFrame>
	);
};
