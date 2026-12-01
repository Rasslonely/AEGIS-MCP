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
	CutTheCurve,
	HudOverlay,
	SpecularCard,
	StageFrame,
	StaggerText,
} from "../MotionKit";
import {
	COLORS,
	createBezierEasing,
	EASINGS,
	FONTS,
	SCENES,
	SPRINGS,
} from "../theme";

const POWER4_IN = createBezierEasing([0.7, 0, 0.84, 0]);

interface ChainLink {
	readonly id: string;
	readonly label: string;
	readonly digest: string;
	readonly eventName: string;
	readonly activateFrame: number;
}

const CHAIN_LINKS: readonly ChainLink[] = [
	{
		id: "d1",
		label: "d_1",
		digest: "4a8f..19c0",
		eventName: "bootstrap.stdio_pin",
		activateFrame: 360,
	},
	{
		id: "d2",
		label: "d_2",
		digest: "91e2..7b04",
		eventName: "schema.jcs_utr39_pass",
		activateFrame: 480,
	},
	{
		id: "d3",
		label: "d_3",
		digest: "c30d..8e52",
		eventName: "taint.escalate_external",
		activateFrame: 600,
	},
	{
		id: "d4",
		label: "d_4",
		digest: "f8a1..02d9",
		eventName: "policy.deny_-32003",
		activateFrame: 720,
	},
] as const;

export const Scene05CrucibleProof: React.FC = () => {
	const frame = useCurrentFrame();
	const { fps, durationInFrames } = useVideoConfig();

	// Beat 18 (local f240 / global f8040): Animated drop of aegis-receipt.json
	const dropSpring = spring({
		frame: Math.max(0, frame - 240),
		fps,
		config: SPRINGS.morph,
	});
	const dropOpacity = interpolate(frame, [230, 250], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const dropY = interpolate(dropSpring, [0, 1], [-58, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const dropScale = interpolate(dropSpring, [0, 1], [1.08, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 19 (local f960 / global f8760): SIGNATURE_AND_CHAIN_VALID emerald badge
	const badgeSpring = spring({
		frame: Math.max(0, frame - 960),
		fps,
		config: SPRINGS.heavy,
	});
	const badgeOpacity = interpolate(frame, [960, 978], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const badgeScale = interpolate(badgeSpring, [0, 1], [0.92, 1], {
		easing: EASINGS.tactileOvershoot,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Rolling tabular-nums odometer counters (frame-interpolated, zero Math.random)
	const testsCount = Math.round(
		interpolate(frame, [980, 1110], [0, 2942], {
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		}),
	);
	const slicesCount = Math.round(
		interpolate(frame, [1000, 1110], [0, 48], {
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		}),
	);
	const formattedTests = testsCount.toLocaleString("en-US");

	// Console panel entrance
	const consoleSpring = spring({
		frame: Math.max(0, frame - 42),
		fps,
		config: SPRINGS.crisp,
	});

	// Reserved Seam 05 -> 06 exit: Inverse Zoom-Through PULL_BACK (last 20 frames)
	const exitStart = durationInFrames - 20;
	const isExiting = frame >= exitStart;
	const exitScale = isExiting
		? interpolate(frame, [exitStart, durationInFrames], [1, 0.8], {
				easing: POWER4_IN,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			})
		: 1;
	const exitBlur = isExiting
		? interpolate(frame, [exitStart, durationInFrames], [0, 10], {
				easing: POWER4_IN,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			})
		: 0;
	const exitOpacity = isExiting
		? interpolate(frame, [exitStart, durationInFrames], [1, 0.15], {
				easing: POWER4_IN,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			})
		: 1;

	const isVerified = frame >= 960;

	return (
		<StageFrame
			accentColor={isVerified ? COLORS.clean : COLORS.accent}
			secondaryGlowColor={COLORS.accent}
		>
			<CutTheCurve
				direction="left"
				enterTravel={230}
				enterDuration={20}
				disableExit={true}
			>
				<AbsoluteFill
					style={{
						padding: "82px 96px",
						display: "flex",
						flexDirection: "column",
						justifyContent: "space-between",
						gap: 24,
						transform: `scale(${exitScale.toFixed(4)})`,
						opacity: exitOpacity,
						filter:
							exitBlur > 0.15 ? `blur(${exitBlur.toFixed(2)}px)` : undefined,
					}}
				>
					{/* Top Header */}
					<div
						style={{
							display: "flex",
							justifyContent: "space-between",
							alignItems: "flex-end",
							gap: 24,
						}}
					>
						<div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
							<div
								style={{
									display: "flex",
									alignItems: "center",
									gap: 12,
									opacity: interpolate(frame, [4, 18], [0, 1], {
										easing: EASINGS.snappyDecel,
										extrapolateLeft: "clamp",
										extrapolateRight: "clamp",
									}),
								}}
							>
								<AegisIcons.Shield size={22} color={COLORS.clean} />
								<span
									style={{
										fontFamily: FONTS.mono,
										fontSize: 20,
										fontWeight: 700,
										letterSpacing: "0.08em",
										color: COLORS.clean,
									}}
								>
									{"OFFLINE CRYPTOGRAPHIC PROOF // ZERO CLOUD TELEMETRY"}
								</span>
							</div>

							<StaggerText
								text="Offline Browser Crucible & Loopback Console"
								startFrame={6}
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

						<div
							style={{
								padding: "10px 18px",
								borderRadius: 12,
								backgroundColor: COLORS.surfaceElevated,
								border: `1px solid ${COLORS.accent}66`,
								fontFamily: FONTS.mono,
								fontSize: 20,
								color: COLORS.accent,
								fontWeight: 600,
								whiteSpace: "nowrap",
							}}
						>
							SYNTHETIC_PAIRED_REPRODUCTION
						</div>
					</div>

					{/* Two-Column Proof Workspace */}
					<div
						style={{
							display: "grid",
							gridTemplateColumns: "1.12fr 0.88fr",
							gap: 28,
							flex: 1,
							alignItems: "stretch",
						}}
					>
						{/* LEFT COLUMN: Offline Browser Crucible */}
						<SpecularCard
							accentColor={isVerified ? COLORS.clean : COLORS.accent}
							borderColor={isVerified ? `${COLORS.clean}99` : COLORS.border}
							padding={28}
							sweepDelay={16}
							style={{
								display: "flex",
								flexDirection: "column",
								justifyContent: "space-between",
							}}
						>
							<div>
								<div
									style={{
										display: "flex",
										justifyContent: "space-between",
										alignItems: "center",
										paddingBottom: 16,
										marginBottom: 18,
										borderBottom: `1px solid ${COLORS.border}`,
									}}
								>
									<div>
										<div
											style={{
												fontFamily: FONTS.mono,
												fontSize: 20,
												color: COLORS.accent,
												fontWeight: 700,
											}}
										>
											{"apps/crucible // OFFLINE VERIFIER"}
										</div>
										<div
											style={{
												fontFamily: FONTS.display,
												fontSize: 32,
												fontWeight: 700,
												color: COLORS.text,
											}}
										>
											WebCrypto Ed25519 Receipt Audit
										</div>
									</div>

									<div
										style={{
											padding: "8px 14px",
											borderRadius: 10,
											backgroundColor: COLORS.ground,
											border: `1px solid ${COLORS.border}`,
											fontFamily: FONTS.mono,
											fontSize: 20,
											color: COLORS.textMuted,
										}}
									>
										connect-src &apos;none&apos;
									</div>
								</div>

								{/* Drop Zone + Animated aegis-receipt.json drop */}
								<div
									style={{
										padding: "18px 22px",
										borderRadius: 14,
										border: `2px dashed ${frame >= 240 ? COLORS.accent : COLORS.border}`,
										backgroundColor: COLORS.ground,
										display: "flex",
										alignItems: "center",
										justifyContent: "space-between",
										marginBottom: 20,
									}}
								>
									<div
										style={{
											opacity: dropOpacity,
											transform: `translateY(${dropY.toFixed(2)}px) scale(${dropScale.toFixed(4)})`,
											display: "flex",
											alignItems: "center",
											gap: 14,
										}}
									>
										<AegisIcons.FileCode size={28} color={COLORS.accent} />
										<div>
											<div
												style={{
													fontFamily: FONTS.mono,
													fontSize: 22,
													fontWeight: 700,
													color: COLORS.text,
												}}
											>
												aegis-receipt.json
											</div>
											<div
												style={{
													fontFamily: FONTS.mono,
													fontSize: 20,
													color: COLORS.textMuted,
												}}
											>
												d_i = SHA256(d_&#123;i-1&#125; || JCS(e_i))
											</div>
										</div>
									</div>

									<span
										style={{
											fontFamily: FONTS.mono,
											fontSize: 20,
											fontWeight: 700,
											color: frame >= 260 ? COLORS.clean : COLORS.textMuted,
										}}
									>
										{frame >= 260 ? "INGESTED" : "DROP RECEIPT"}
									</span>
								</div>

								{/* Sequential d_1 -> d_2 -> d_3 -> d_4 Chain Links */}
								<div
									style={{
										display: "grid",
										gridTemplateColumns: "1fr 1fr",
										gap: 14,
									}}
								>
									{CHAIN_LINKS.map((link) => {
										const active = frame >= link.activateFrame;
										const linkSpring = spring({
											frame: Math.max(0, frame - link.activateFrame),
											fps,
											config: SPRINGS.crisp,
										});
										const linkOpacity = active
											? interpolate(
													frame,
													[link.activateFrame, link.activateFrame + 16],
													[0.35, 1],
													{
														easing: EASINGS.snappyDecel,
														extrapolateLeft: "clamp",
														extrapolateRight: "clamp",
													},
												)
											: 0.32;
										const linkScale = active
											? interpolate(linkSpring, [0, 1], [0.96, 1], {
													easing: EASINGS.snappyDecel,
													extrapolateLeft: "clamp",
													extrapolateRight: "clamp",
												})
											: 1;

										return (
											<div
												key={link.id}
												style={{
													opacity: linkOpacity,
													transform: `scale(${linkScale.toFixed(4)})`,
													padding: "14px 18px",
													borderRadius: 12,
													backgroundColor: active
														? `${COLORS.clean}16`
														: COLORS.surfaceElevated,
													border: `1px solid ${active ? COLORS.clean : COLORS.border}`,
													display: "flex",
													flexDirection: "column",
													gap: 4,
												}}
											>
												<div
													style={{
														display: "flex",
														justifyContent: "space-between",
														alignItems: "center",
														fontFamily: FONTS.mono,
														fontSize: 20,
														fontWeight: 700,
													}}
												>
													<span
														style={{
															color: active ? COLORS.clean : COLORS.textMuted,
														}}
													>
														{link.label} -&gt; {link.digest}
													</span>
													{active ? (
														<AegisIcons.CheckCircle
															size={20}
															color={COLORS.clean}
														/>
													) : null}
												</div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 20,
														color: COLORS.text,
													}}
												>
													{link.eventName}
												</div>
											</div>
										);
									})}
								</div>
							</div>

							{/* Beat 19: SIGNATURE_AND_CHAIN_VALID Emerald Badge */}
							<div
								style={{
									marginTop: 18,
									opacity: badgeOpacity,
									transform: `scale(${badgeScale.toFixed(4)})`,
									padding: "18px 22px",
									borderRadius: 14,
									backgroundColor: `${COLORS.clean}1F`,
									border: `2px solid ${COLORS.clean}`,
									boxShadow: `0 0 36px -10px ${COLORS.cleanGlow}`,
									display: "flex",
									alignItems: "center",
									justifyContent: "space-between",
									gap: 16,
								}}
							>
								<div style={{ display: "flex", alignItems: "center", gap: 14 }}>
									<AegisIcons.CheckCircle size={32} color={COLORS.clean} />
									<div>
										<div
											style={{
												fontFamily: FONTS.mono,
												fontSize: 24,
												fontWeight: 800,
												color: COLORS.clean,
											}}
										>
											SIGNATURE_AND_CHAIN_VALID
										</div>
										<div
											style={{
												fontFamily: FONTS.mono,
												fontSize: 19,
												color: COLORS.text,
											}}
										>
											WebCrypto Ed25519 Public Key • Zero HMAC
										</div>
									</div>
								</div>

								<div
									style={{
										padding: "8px 12px",
										borderRadius: 8,
										backgroundColor: COLORS.ground,
										border: `1px solid ${COLORS.tainted}88`,
										fontFamily: FONTS.mono,
										fontSize: 18,
										color: COLORS.tainted,
										whiteSpace: "nowrap",
									}}
								>
									NOT_EXTERNALLY_ANCHORED
								</div>
							</div>
						</SpecularCard>

						{/* RIGHT COLUMN: Loopback Console + Odometer Metrics */}
						<div
							style={{
								display: "flex",
								flexDirection: "column",
								gap: 22,
								opacity: interpolate(consoleSpring, [0, 1], [0, 1], {
									easing: EASINGS.snappyDecel,
									extrapolateLeft: "clamp",
									extrapolateRight: "clamp",
								}),
								transform: `translateY(${interpolate(consoleSpring, [0, 1], [36, 0], { easing: EASINGS.snappyDecel, extrapolateLeft: "clamp", extrapolateRight: "clamp" }).toFixed(2)}px)`,
							}}
						>
							{/* Loopback Operational Console Card */}
							<SpecularCard
								accentColor={COLORS.accent}
								borderColor={`${COLORS.accent}66`}
								padding={26}
								sweepDelay={28}
							>
								<div
									style={{
										display: "flex",
										justifyContent: "space-between",
										alignItems: "center",
										paddingBottom: 14,
										marginBottom: 16,
										borderBottom: `1px solid ${COLORS.border}`,
									}}
								>
									<div
										style={{ display: "flex", alignItems: "center", gap: 12 }}
									>
										<AegisIcons.Terminal size={26} color={COLORS.accent} />
										<div>
											<div
												style={{
													fontFamily: FONTS.mono,
													fontSize: 20,
													color: COLORS.accent,
													fontWeight: 700,
												}}
											>
												{"apps/console // LOOPBACK UI"}
											</div>
											<div
												style={{
													fontFamily: FONTS.display,
													fontSize: 30,
													fontWeight: 700,
													color: COLORS.text,
												}}
											>
												127.0.0.1:4318
											</div>
										</div>
									</div>

									<span
										style={{
											padding: "6px 14px",
											borderRadius: 999,
											backgroundColor: `${COLORS.clean}20`,
											border: `1px solid ${COLORS.clean}`,
											fontFamily: FONTS.mono,
											fontSize: 20,
											fontWeight: 700,
											color: COLORS.clean,
										}}
									>
										LOCALHOST
									</span>
								</div>

								<div
									style={{
										display: "flex",
										flexDirection: "column",
										gap: 12,
										fontFamily: FONTS.mono,
										fontSize: 20,
									}}
								>
									<div
										style={{
											display: "flex",
											justifyContent: "space-between",
											padding: "10px 14px",
											borderRadius: 10,
											backgroundColor: COLORS.surfaceElevated,
										}}
									>
										<span style={{ color: COLORS.textMuted }}>
											Control Token
										</span>
										<span style={{ color: COLORS.text }}>
											Bearer + Same-Origin
										</span>
									</div>
									<div
										style={{
											display: "flex",
											justifyContent: "space-between",
											padding: "10px 14px",
											borderRadius: 10,
											backgroundColor: COLORS.surfaceElevated,
										}}
									>
										<span style={{ color: COLORS.textMuted }}>
											Protocol Era
										</span>
										<span style={{ color: COLORS.accent }}>
											2026-07-28 + 2025-11-25
										</span>
									</div>
									<div
										style={{
											display: "flex",
											justifyContent: "space-between",
											padding: "10px 14px",
											borderRadius: 10,
											backgroundColor: COLORS.surfaceElevated,
										}}
									>
										<span style={{ color: COLORS.textMuted }}>
											Approval Queue
										</span>
										<span style={{ color: COLORS.clean }}>
											1-Shot Nonce Enforced
										</span>
									</div>
								</div>
							</SpecularCard>

							{/* Rolling Tabular-Nums Odometer Verification Metrics */}
							<SpecularCard
								accentColor={COLORS.clean}
								borderColor={`${COLORS.clean}66`}
								padding={26}
								sweepDelay={46}
								style={{ flex: 1, display: "flex", flexDirection: "column" }}
							>
								<div
									style={{
										fontFamily: FONTS.mono,
										fontSize: 20,
										fontWeight: 700,
										color: COLORS.clean,
										marginBottom: 16,
									}}
								>
									VERIFIED CODEBASE TELEMETRY
								</div>

								<div
									style={{
										display: "grid",
										gridTemplateColumns: "1fr 1fr",
										gap: 16,
										flex: 1,
									}}
								>
									<div
										style={{
											padding: "16px 18px",
											borderRadius: 12,
											backgroundColor: COLORS.surfaceElevated,
											border: `1px solid ${COLORS.border}`,
											display: "flex",
											flexDirection: "column",
											justifyContent: "center",
										}}
									>
										<div
											style={{
												fontFamily: FONTS.mono,
												fontSize: 44,
												fontWeight: 800,
												color: COLORS.text,
												...FONTS.tabularNums,
											}}
										>
											{formattedTests}
										</div>
										<div
											style={{
												fontFamily: FONTS.body,
												fontSize: 20,
												color: COLORS.textMuted,
											}}
										>
											Unit Tests Passing
										</div>
									</div>

									<div
										style={{
											padding: "16px 18px",
											borderRadius: 12,
											backgroundColor: COLORS.surfaceElevated,
											border: `1px solid ${COLORS.border}`,
											display: "flex",
											flexDirection: "column",
											justifyContent: "center",
										}}
									>
										<div
											style={{
												fontFamily: FONTS.mono,
												fontSize: 44,
												fontWeight: 800,
												color: COLORS.clean,
												...FONTS.tabularNums,
											}}
										>
											{slicesCount}/48
										</div>
										<div
											style={{
												fontFamily: FONTS.body,
												fontSize: 20,
												color: COLORS.textMuted,
											}}
										>
											Build Slices Complete
										</div>
									</div>

									<div
										style={{
											gridColumn: "1 / -1",
											padding: "16px 20px",
											borderRadius: 12,
											backgroundColor: `${COLORS.accent}14`,
											border: `1px solid ${COLORS.accent}66`,
											display: "flex",
											alignItems: "center",
											justifyContent: "space-between",
										}}
									>
										<div>
											<div
												style={{
													fontFamily: FONTS.mono,
													fontSize: 36,
													fontWeight: 800,
													color: COLORS.accent,
													...FONTS.tabularNums,
												}}
											>
												$0
											</div>
											<div
												style={{
													fontFamily: FONTS.body,
													fontSize: 20,
													color: COLORS.textMuted,
												}}
											>
												Cloud Cost (Target 1 Local Workstation)
											</div>
										</div>
										<AegisIcons.Lock size={30} color={COLORS.accent} />
									</div>
								</div>
							</SpecularCard>
						</div>
					</div>
				</AbsoluteFill>
			</CutTheCurve>

			<HudOverlay
				sceneIndex={SCENES.crucibleProof.index}
				sceneTitle={SCENES.crucibleProof.title}
				globalStartFrame={SCENES.crucibleProof.start}
				accentColor={isVerified ? COLORS.clean : COLORS.accent}
				statusTag={
					isVerified
						? "CRUCIBLE // SIGNATURE_AND_CHAIN_VALID"
						: "VERIFIER // SHA256_CHAIN_AUDIT"
				}
			/>
		</StageFrame>
	);
};
