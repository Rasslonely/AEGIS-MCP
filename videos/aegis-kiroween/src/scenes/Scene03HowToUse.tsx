import type React from "react";
import {
	AbsoluteFill,
	interpolate,
	interpolateColors,
	spring,
	useCurrentFrame,
	useVideoConfig,
} from "remotion";
import { AegisMark } from "../AegisLogo";
import {
	AegisIcons,
	AnimatedCursor,
	BreathingFloat,
	CameraRig,
	ChapterChrome,
	CutTheCurve,
	GlitchBurst,
	SpecularCard,
	StageFrame,
	StaggerText,
} from "../MotionKit";
import { COLORS, EASINGS, FONTS, SCENES, SPRINGS } from "../theme";
import { getSceneBeats } from "../voiceover-map";

interface CliStep {
	readonly num: string;
	readonly label: string;
	readonly cmd: string;
	readonly outputLine: string;
	readonly startOffset: number;
	readonly endTypeOffset: number;
	readonly outputOffset: number;
}

const CLI_STEPS: readonly CliStep[] = [
	{
		num: "01",
		label: "Init Keys",
		cmd: "aegis-mcp-proxy init",
		outputLine: "[OK] Ed25519 trust store created at ~/.aegis-mcp/keys",
		startOffset: 16,
		endTypeOffset: 84,
		outputOffset: 94,
	},
	{
		num: "02",
		label: "Review Policy",
		cmd: "aegis-mcp-proxy review",
		outputLine:
			"[OK] Signed profile verified: ~/.aegis-mcp/profiles/kiroween-signed.json",
		startOffset: 138,
		endTypeOffset: 210,
		outputOffset: 220,
	},
	{
		num: "03",
		label: "Launch Proxy",
		cmd: "aegis-mcp-proxy proxy --profile ~/.aegis-mcp/profiles/kiroween-signed.json",
		outputLine: "[READY] Loopback 127.0.0.1:4318 · Zero-Trust Active",
		startOffset: 266,
		endTypeOffset: 386,
		outputOffset: 396,
	},
] as const;

function sliceCommand(
	frame: number,
	text: string,
	start: number,
	end: number,
): string {
	if (frame < start) {
		return "";
	}
	const count = Math.round(
		interpolate(frame, [start, end], [0, text.length], {
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		}),
	);
	return text.slice(0, count);
}

// Exact screen coordinates in 1920x1080 so button target & cursor click align 100%
const TRIGGER_CARD_LEFT = 120;
const TRIGGER_CARD_TOP = 356;
const TRIGGER_CARD_WIDTH = 420;
const BTN_TARGET_X = TRIGGER_CARD_LEFT + TRIGGER_CARD_WIDTH / 2;
const BTN_TARGET_Y = TRIGGER_CARD_TOP + 138;

export const Scene03HowToUse: React.FC = () => {
	const frame = useCurrentFrame();
	const { fps } = useVideoConfig();
	const [b1, b2] = getSceneBeats("howToUse");

	const b1Start = b1.localStartFrame;
	const b2Start = b2.localStartFrame;

	// Beat 1: Terminal entrance + clean whip-slide OUT at b2Start (NO messy blurred text underneath Beat 2!)
	const termSpring = spring({
		frame: Math.max(0, frame - (b1Start + 8)),
		fps,
		config: SPRINGS.heavy,
	});
	const termEnterOpacity = interpolate(
		frame,
		[b1Start + 6, b1Start + 22],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const termEnterY = interpolate(termSpring, [0, 1], [44, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	const whipOutT = interpolate(frame, [b2Start, b2Start + 20], [0, 1], {
		easing: EASINGS.whipPan,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const termSlideOutX = interpolate(whipOutT, [0, 1], [0, -1960], {
		easing: EASINGS.whipPan,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const termOutOpacity = interpolate(whipOutT, [0, 0.75], [1, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 2: Clean PreToolUse stage slides in from right
	const hookSlideInT = interpolate(frame, [b2Start + 4, b2Start + 24], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const hookStageX = interpolate(hookSlideInT, [0, 1], [1920, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	const clickFrame = b2Start + 96;
	const pulseStart = b2Start + 104;
	const pulseEnd = b2Start + 154;
	const flashStart = b2Start + 148;
	const impactFrame = b2Start + 180;

	const btnClickSquash =
		frame >= clickFrame && frame <= clickFrame + 16
			? interpolate(
					frame,
					[clickFrame, clickFrame + 5, clickFrame + 16],
					[1, 0.92, 1],
					{
						easing: EASINGS.snappyDecel,
						extrapolateLeft: "clamp",
						extrapolateRight: "clamp",
					},
				)
			: 1;

	// Signal packet shoots x=540 -> x=730 into Protocol Lattice shield
	const pulseActive = frame >= pulseStart && frame <= impactFrame;
	const pulseT = interpolate(frame, [pulseStart, pulseEnd], [0, 1], {
		easing: EASINGS.whipPan,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const pulseX = interpolate(pulseT, [0, 1], [540, 728], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	const amberFlash =
		frame >= flashStart
			? interpolate(
					frame,
					[flashStart, flashStart + 16, impactFrame + 24, impactFrame + 70],
					[0, 1, 1, 0.25],
					{
						easing: EASINGS.snappyDecel,
						extrapolateLeft: "clamp",
						extrapolateRight: "clamp",
					},
				)
			: 0;
	const triggerTextColor = interpolateColors(
		amberFlash,
		[0, 1],
		[COLORS.clean, COLORS.tainted],
	);

	// 8-frame micro shake on shield impact
	const shakeEnvelope =
		frame >= impactFrame && frame <= impactFrame + 8
			? interpolate(frame, [impactFrame, impactFrame + 8], [5, 0], {
					easing: EASINGS.snappyDecel,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				})
			: 0;
	const shakeX =
		shakeEnvelope > 0
			? shakeEnvelope * Math.cos((frame - impactFrame) * Math.PI * 0.85)
			: 0;
	const shakeY =
		shakeEnvelope > 0
			? shakeEnvelope * 0.75 * Math.sin((frame - impactFrame) * Math.PI * 1.1)
			: 0;

	const shieldWaveProgress =
		frame >= impactFrame && frame <= impactFrame + 44
			? interpolate(frame, [impactFrame, impactFrame + 44], [0, 1], {
					easing: EASINGS.snappyDecel,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				})
			: 0;
	const shieldWaveOpacity =
		frame >= impactFrame && frame <= impactFrame + 44
			? interpolate(
					frame,
					[impactFrame, impactFrame + 8, impactFrame + 44],
					[0, 0.95, 0],
					{
						easing: EASINGS.snappyDecel,
						extrapolateLeft: "clamp",
						extrapolateRight: "clamp",
					},
				)
			: 0;

	const blockedSpring = spring({
		frame: Math.max(0, frame - (impactFrame + 8)),
		fps,
		config: SPRINGS.crisp,
	});
	const blockedOpacity = interpolate(
		frame,
		[impactFrame + 6, impactFrame + 24],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const blockedScale = interpolate(blockedSpring, [0, 1], [0.88, 1], {
		easing: EASINGS.tactileOvershoot,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	const cursorVisible = Math.floor(frame / 16) % 2 === 0;
	const livePulse = 0.58 + 0.42 * Math.sin(frame * 0.16);

	return (
		<StageFrame
			accentColor={frame >= impactFrame ? COLORS.deny : COLORS.accent}
			secondaryGlowColor={frame >= b2Start ? COLORS.clean : COLORS.accent}
		>
			<CutTheCurve enterTravel={230} exitTravel={230}>
				<CameraRig x={shakeX} y={shakeY}>
					{/* Top Editorial Title */}
					<div
						style={{
							position: "absolute",
							top: 72,
							left: 120,
							right: 120,
							display: "flex",
							justifyContent: "space-between",
							alignItems: "flex-end",
							paddingBottom: 16,
							borderBottom: `1px solid ${COLORS.border}`,
							zIndex: 20,
						}}
					>
						<div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
							<div
								style={{
									display: "flex",
									alignItems: "center",
									gap: 10,
									opacity: interpolate(frame, [6, 20], [0, 1], {
										easing: EASINGS.snappyDecel,
										extrapolateLeft: "clamp",
										extrapolateRight: "clamp",
									}),
								}}
							>
								<AegisMark size={22} color={COLORS.accent} />
								<span
									style={{
										fontFamily: FONTS.mono,
										fontSize: 17,
										letterSpacing: "0.1em",
										color: COLORS.accent,
										fontWeight: 600,
									}}
								>
									{frame >= b2Start
										? "KIRO IDE INTEGRATION // PRE-DISPATCH HOOK"
										: "LOCAL WORKSTATION SETUP // 3 COMMANDS"}
								</span>
							</div>

							<StaggerText
								text="3-Step Local Setup & PreToolUse Hook"
								startFrame={8}
								weight="heavy"
								style={{
									fontFamily: FONTS.display,
									fontSize: 44,
									fontWeight: 700,
									letterSpacing: "-0.025em",
									color: COLORS.text,
								}}
							/>
						</div>

						<div
							style={{
								fontFamily: FONTS.mono,
								fontSize: 16,
								fontWeight: 700,
								color: frame >= impactFrame ? COLORS.deny : COLORS.clean,
							}}
						>
							{frame >= impactFrame
								? "HOOK VERDICT // EXIT 2 BLOCKED"
								: "LOCAL-FIRST // ZERO-EXFIL"}
						</div>
					</div>

					{/* BEAT 1 STAGE: Full-Width CLI Setup (Slides cleanly OFF LEFT at b2Start) */}
					{termOutOpacity > 0.01 ? (
						<AbsoluteFill
							style={{
								padding: "210px 120px 80px",
								display: "flex",
								flexDirection: "column",
								justifyContent: "center",
								alignItems: "center",
								gap: 22,
								opacity: termEnterOpacity * termOutOpacity,
								transform: `translate3d(${termSlideOutX.toFixed(2)}px, ${termEnterY.toFixed(2)}px, 0)`,
							}}
						>
							{/* 3-Step Indicator Rail */}
							<div style={{ width: 1680, display: "flex", gap: 18 }}>
								{CLI_STEPS.map((step, idx) => {
									const startF = b1Start + step.startOffset;
									const outF = b1Start + step.outputOffset;
									const isReached = frame >= startF;
									const isCompleted = frame >= outF;
									const pillDelay = b1Start + 10 + idx * 10;
									const pillOpacity = interpolate(
										frame,
										[pillDelay, pillDelay + 14],
										[0, 1],
										{
											easing: EASINGS.snappyDecel,
											extrapolateLeft: "clamp",
											extrapolateRight: "clamp",
										},
									);
									const badgeColor = isCompleted
										? COLORS.clean
										: isReached
											? COLORS.accent
											: COLORS.border;

									return (
										<div
											key={step.num}
											style={{
												flex: 1,
												opacity: pillOpacity,
												padding: "16px 22px",
												borderRadius: 12,
												backgroundColor: isReached
													? COLORS.surfaceElevated
													: COLORS.surface,
												borderTop: `3px solid ${badgeColor}`,
												display: "flex",
												alignItems: "center",
												justifyContent: "space-between",
											}}
										>
											<div
												style={{
													display: "flex",
													alignItems: "center",
													gap: 14,
												}}
											>
												<span
													style={{
														fontFamily: FONTS.mono,
														fontSize: 18,
														fontWeight: 800,
														color: isReached ? badgeColor : COLORS.textMuted,
													}}
												>
													{step.num}
												</span>
												<span
													style={{
														fontFamily: FONTS.display,
														fontSize: 23,
														fontWeight: 700,
														color: isReached ? COLORS.text : COLORS.textMuted,
													}}
												>
													{step.label}
												</span>
											</div>
											{isCompleted ? (
												<AegisIcons.CheckCircle
													size={22}
													color={COLORS.clean}
												/>
											) : null}
										</div>
									);
								})}
							</div>

							{/* Full-Stage Terminal */}
							<BreathingFloat amplitude={3} speed={0.04} scalePulse={0.002}>
								<div style={{ width: 1680 }}>
									<SpecularCard
										accentColor={COLORS.accent}
										borderColor={`${COLORS.accent}77`}
										backgroundColor={COLORS.surface}
										padding="32px 40px"
										sweepDelay={b1Start + 18}
										sweepDuration={60}
									>
										<div
											style={{
												display: "flex",
												alignItems: "center",
												justifyContent: "space-between",
												paddingBottom: 16,
												marginBottom: 24,
												borderBottom: `1px solid ${COLORS.border}`,
											}}
										>
											<div
												style={{
													display: "flex",
													alignItems: "center",
													gap: 10,
												}}
											>
												<span
													style={{
														width: 12,
														height: 12,
														borderRadius: "50%",
														backgroundColor: COLORS.deny,
													}}
												/>
												<span
													style={{
														width: 12,
														height: 12,
														borderRadius: "50%",
														backgroundColor: COLORS.tainted,
													}}
												/>
												<span
													style={{
														width: 12,
														height: 12,
														borderRadius: "50%",
														backgroundColor: COLORS.clean,
													}}
												/>
												<span
													style={{
														marginLeft: 12,
														fontFamily: FONTS.mono,
														fontSize: 18,
														color: COLORS.textMuted,
													}}
												>
													pwsh — ~/workspace/AEGIS-MCP
												</span>
											</div>

											<span
												style={{
													fontFamily: FONTS.mono,
													fontSize: 17,
													color: COLORS.clean,
													fontWeight: 700,
												}}
											>
												{"LOCAL ED25519 WORKFLOW"}
											</span>
										</div>

										<div
											style={{
												display: "flex",
												flexDirection: "column",
												gap: 26,
												fontFamily: FONTS.mono,
												fontSize: 26,
												lineHeight: 1.48,
											}}
										>
											{CLI_STEPS.map((step, idx) => {
												const startF = b1Start + step.startOffset;
												const endTypeF = b1Start + step.endTypeOffset;
												const outF = b1Start + step.outputOffset;
												const typed = sliceCommand(
													frame,
													step.cmd,
													startF,
													endTypeF,
												);
												const isActiveRow = frame >= startF;
												const isTyping =
													frame >= startF && frame <= endTypeF + 12;
												const outOpacity = interpolate(
													frame,
													[outF, outF + 14],
													[0, 1],
													{
														easing: EASINGS.snappyDecel,
														extrapolateLeft: "clamp",
														extrapolateRight: "clamp",
													},
												);

												return (
													<div
														key={step.num}
														style={{
															display: "flex",
															flexDirection: "column",
															gap: 6,
															opacity: isActiveRow ? 1 : 0.18,
														}}
													>
														<div
															style={{
																display: "flex",
																alignItems: "center",
																gap: 14,
															}}
														>
															<span
																style={{
																	color: COLORS.accent,
																	fontWeight: 700,
																}}
															>
																$
															</span>
															<span
																style={{ color: COLORS.text, fontWeight: 600 }}
															>
																{typed || " "}
															</span>
															{isTyping && cursorVisible ? (
																<span
																	style={{
																		display: "inline-block",
																		width: 13,
																		height: 26,
																		backgroundColor: COLORS.accent,
																	}}
																/>
															) : null}
														</div>

														<div
															style={{
																paddingLeft: 30,
																opacity: frame >= outF ? outOpacity : 0,
																color:
																	idx === 2 ? COLORS.clean : COLORS.textMuted,
																fontSize: 22,
																fontWeight: idx === 2 ? 700 : 500,
															}}
														>
															{step.outputLine}
														</div>
													</div>
												);
											})}
										</div>
									</SpecularCard>
								</div>
							</BreathingFloat>
						</AbsoluteFill>
					) : null}

					{/* BEAT 2 STAGE: Clean PreToolUse Hook Interception (Zero Muddy Blurred Background!) */}
					{frame >= b2Start ? (
						<AbsoluteFill
							style={{
								transform: `translate3d(${hookStageX.toFixed(2)}px, 0, 0)`,
							}}
						>
							<GlitchBurst
								triggerFrame={impactFrame}
								duration={12}
								intensity={6}
							>
								<AbsoluteFill>
									{/* Left Trigger Card anchored to exact screen coordinates */}
									<div
										style={{
											position: "absolute",
											left: TRIGGER_CARD_LEFT,
											top: TRIGGER_CARD_TOP,
											width: TRIGGER_CARD_WIDTH,
										}}
									>
										<SpecularCard
											accentColor={
												frame >= clickFrame ? COLORS.deny : COLORS.tainted
											}
											borderColor={
												frame >= clickFrame
													? `${COLORS.deny}AA`
													: `${COLORS.tainted}88`
											}
											backgroundColor={COLORS.surfaceElevated}
											padding={24}
											sweepDelay={b2Start + 14}
											sweepDuration={44}
										>
											<div
												style={{
													fontFamily: FONTS.mono,
													fontSize: 15,
													fontWeight: 700,
													color: COLORS.tainted,
													letterSpacing: "0.08em",
													marginBottom: 8,
												}}
											>
												KIRO AGENT DISPATCH
											</div>
											<div
												style={{
													fontFamily: FONTS.display,
													fontSize: 26,
													fontWeight: 700,
													color: COLORS.text,
													marginBottom: 18,
												}}
											>
												Unmapped Tool Attempt
											</div>

											<div
												style={{
													transform: `scale(${btnClickSquash.toFixed(3)})`,
													height: 58,
													display: "flex",
													alignItems: "center",
													justifyContent: "center",
													borderRadius: 12,
													backgroundColor:
														frame >= clickFrame
															? `${COLORS.deny}26`
															: `${COLORS.tainted}1F`,
													border: `2px solid ${frame >= clickFrame ? COLORS.deny : COLORS.tainted}`,
													boxShadow:
														frame >= clickFrame
															? `0 0 26px ${COLORS.denyGlow}`
															: undefined,
													fontFamily: FONTS.mono,
													fontSize: 20,
													fontWeight: 700,
													color: COLORS.text,
												}}
											>
												{"[ Trigger: bash_exec ]"}
											</div>

											<div
												style={{
													marginTop: 16,
													fontFamily: FONTS.mono,
													fontSize: 16,
													color:
														frame >= impactFrame
															? COLORS.deny
															: COLORS.textMuted,
													fontWeight: frame >= impactFrame ? 700 : 500,
												}}
											>
												{frame >= impactFrame
													? "PRE-DISPATCH ABORTED (EXIT 2)"
													: frame >= clickFrame
														? "DISPATCHING -> @mcp..."
														: "Awaiting tool call trigger"}
											</div>
										</SpecularCard>
									</div>

									{/* Conduit SVG + Shield Impact Shockwave (aligned at y=494) */}
									<svg
										width="1920"
										height="1080"
										viewBox="0 0 1920 1080"
										style={{
											position: "absolute",
											inset: 0,
											pointerEvents: "none",
										}}
									>
										<title>PreToolUse Interception Conduit</title>
										<line
											x1="540"
											y1="494"
											x2="754"
											y2="494"
											stroke={
												frame >= impactFrame ? COLORS.deny : COLORS.border
											}
											strokeWidth="4"
											strokeDasharray="8 6"
										/>

										{pulseActive ? (
											<g>
												<line
													x1="540"
													y1="494"
													x2={pulseX}
													y2="494"
													stroke={COLORS.deny}
													strokeWidth="5"
													strokeLinecap="round"
												/>
												<circle
													cx={pulseX}
													cy="494"
													r="14"
													fill={COLORS.deny}
													opacity={0.35}
												/>
												<circle cx={pulseX} cy="494" r="7" fill="#FCA5A5" />
											</g>
										) : null}

										{shieldWaveOpacity > 0.01 ? (
											<circle
												cx="732"
												cy="494"
												r={22 + shieldWaveProgress * 76}
												fill="none"
												stroke={COLORS.deny}
												strokeWidth="3.5"
												opacity={shieldWaveOpacity}
											/>
										) : null}
									</svg>

									{/* Custom AEGIS Protocol Lattice Shield Node */}
									<div
										style={{
											position: "absolute",
											left: 700,
											top: 462,
											width: 64,
											height: 64,
											borderRadius: "50%",
											backgroundColor:
												frame >= impactFrame
													? "#2A1219"
													: COLORS.surfaceElevated,
											border: `2px solid ${frame >= impactFrame ? COLORS.deny : COLORS.clean}`,
											boxShadow:
												frame >= impactFrame
													? `0 0 32px ${COLORS.denyGlow}`
													: `0 0 20px ${COLORS.cleanGlow}`,
											display: "flex",
											alignItems: "center",
											justifyContent: "center",
											zIndex: 30,
										}}
									>
										<AegisMark
											size={36}
											color={frame >= impactFrame ? COLORS.deny : COLORS.clean}
										/>
									</div>

									{/* Right Foreground Card: .kiro/hooks/aegis.json (NO ugly mid-flag line wrap!) */}
									<div
										style={{
											position: "absolute",
											left: 748,
											top: 234,
											right: 120,
										}}
									>
										<SpecularCard
											accentColor={
												frame >= impactFrame ? COLORS.deny : COLORS.clean
											}
											borderColor={
												frame >= impactFrame
													? `${COLORS.deny}AA`
													: `${COLORS.clean}AA`
											}
											backgroundColor={COLORS.surfaceElevated}
											borderRadius={20}
											padding="30px 36px"
											sweepDelay={b2Start + 10}
											sweepDuration={48}
										>
											<div
												style={{
													display: "flex",
													alignItems: "center",
													justifyContent: "space-between",
													paddingBottom: 18,
													marginBottom: 20,
													borderBottom: `1px solid ${COLORS.border}`,
												}}
											>
												<div
													style={{
														display: "flex",
														alignItems: "center",
														gap: 14,
													}}
												>
													<AegisIcons.FileCode size={26} color={COLORS.clean} />
													<div>
														<div
															style={{
																fontFamily: FONTS.mono,
																fontSize: 16,
																color: COLORS.clean,
																fontWeight: 700,
																letterSpacing: "0.08em",
															}}
														>
															{"KIRO IDE HOOK // PRE-DISPATCH GATE"}
														</div>
														<div
															style={{
																fontFamily: FONTS.display,
																fontSize: 32,
																fontWeight: 700,
																color: COLORS.text,
															}}
														>
															.kiro/hooks/aegis.json
														</div>
													</div>
												</div>

												<div
													style={{
														padding: "7px 15px",
														borderRadius: 999,
														backgroundColor: `${COLORS.accent}1F`,
														border: `1px solid ${COLORS.accent}`,
														fontFamily: FONTS.mono,
														fontSize: 17,
														fontWeight: 700,
														color: COLORS.accent,
													}}
												>
													matcher: @mcp
												</div>
											</div>

											{/* Clean Formatted Hook Spec (zero mid-path wrap!) */}
											<div
												style={{
													padding: "22px 26px",
													borderRadius: 14,
													backgroundColor: COLORS.ground,
													border: `1px solid ${COLORS.border}`,
													fontFamily: FONTS.mono,
													fontSize: 20,
													lineHeight: 1.62,
													color: COLORS.text,
												}}
											>
												<div>{"{"}</div>
												<div style={{ paddingLeft: 24 }}>
													<span style={{ color: COLORS.accent }}>"name"</span>:{" "}
													<span>"aegis-hook-gate"</span>,
												</div>
												<div
													style={{
														paddingLeft: 24,
														borderRadius: 8,
														paddingTop: 2,
														paddingBottom: 2,
														backgroundColor:
															amberFlash > 0.05
																? `rgba(245, 158, 11, ${(0.28 * amberFlash).toFixed(3)})`
																: "transparent",
														boxShadow:
															amberFlash > 0.05
																? `inset 0 0 0 1.5px rgba(245, 158, 11, ${amberFlash.toFixed(3)})`
																: undefined,
													}}
												>
													<span style={{ color: COLORS.accent }}>
														"trigger"
													</span>
													:{" "}
													<span
														style={{
															color: triggerTextColor,
															fontWeight: 700,
														}}
													>
														"PreToolUse"
													</span>
													,{" "}
													<span style={{ color: COLORS.accent }}>
														"matcher"
													</span>
													:{" "}
													<span style={{ color: COLORS.tainted }}>"@mcp"</span>,
												</div>
												<div style={{ paddingLeft: 24 }}>
													<span style={{ color: COLORS.accent }}>
														"command"
													</span>
													: <span>{'"aegis-mcp-proxy hook-gate'}</span>
												</div>
												<div
													style={{ paddingLeft: 64, color: COLORS.textMuted }}
												>
													{'--profile ~/.aegis-mcp/profiles/kiroween.json",'}
												</div>
												<div style={{ paddingLeft: 24 }}>
													<span style={{ color: COLORS.accent }}>
														"timeout"
													</span>
													: <span>10</span>
												</div>
												<div>{"}"}</div>
											</div>

											{/* Verdict Bar */}
											<div
												style={{
													display: "flex",
													alignItems: "center",
													justifyContent: "space-between",
													gap: 18,
													marginTop: 22,
												}}
											>
												<div
													style={{
														padding: "14px 18px",
														borderRadius: 12,
														backgroundColor: `${COLORS.clean}14`,
														border: `1px solid ${COLORS.clean}66`,
														fontFamily: FONTS.mono,
														fontSize: 18,
														color: COLORS.clean,
														fontWeight: 700,
														display: "flex",
														alignItems: "center",
														gap: 10,
													}}
												>
													<AegisIcons.CheckCircle
														size={20}
														color={COLORS.clean}
													/>
													<span>EXIT 0 · MAPPED ALLOW</span>
												</div>

												<div
													style={{
														flex: 1,
														opacity: blockedOpacity,
														transform: `scale(${blockedScale.toFixed(4)})`,
														padding: "14px 22px",
														borderRadius: 14,
														backgroundColor: `${COLORS.deny}24`,
														border: `2px solid ${COLORS.deny}`,
														boxShadow: `0 0 28px -6px ${COLORS.denyGlow}`,
														display: "flex",
														alignItems: "center",
														justifyContent: "space-between",
													}}
												>
													<div
														style={{
															display: "flex",
															alignItems: "center",
															gap: 12,
														}}
													>
														<AegisIcons.XCircle size={26} color={COLORS.deny} />
														<span
															style={{
																fontFamily: FONTS.mono,
																fontSize: 23,
																fontWeight: 800,
																color: COLORS.deny,
																letterSpacing: "0.05em",
															}}
														>
															{"EXIT 2 · BLOCKED"}
														</span>
													</div>
													<span
														style={{
															fontFamily: FONTS.mono,
															fontSize: 17,
															color: COLORS.text,
															fontWeight: 600,
															opacity: livePulse,
														}}
													>
														bash_exec DENIED
													</span>
												</div>
											</div>
										</SpecularCard>
									</div>
								</AbsoluteFill>
							</GlitchBurst>
						</AbsoluteFill>
					) : null}
				</CameraRig>

				{/* Cursor enters right before click, clicks EXACTLY on [ Trigger: bash_exec ], and disappears cleanly! */}
				{frame >= b2Start ? (
					<AnimatedCursor
						enterFrame={b2Start + 32}
						exitFrame={clickFrame + 22}
						accentColor={COLORS.deny}
						waypoints={[
							{
								frame: b2Start + 32,
								x: BTN_TARGET_X + 140,
								y: BTN_TARGET_Y + 190,
							},
							{ frame: clickFrame - 10, x: BTN_TARGET_X, y: BTN_TARGET_Y },
							{
								frame: clickFrame,
								x: BTN_TARGET_X,
								y: BTN_TARGET_Y,
								click: true,
							},
							{
								frame: clickFrame + 20,
								x: BTN_TARGET_X + 32,
								y: BTN_TARGET_Y + 24,
							},
						]}
					/>
				) : null}
			</CutTheCurve>

			<ChapterChrome
				sceneIndex={SCENES.howToUse.index}
				sceneTitle={SCENES.howToUse.title}
				globalStartFrame={SCENES.howToUse.start}
				accentColor={frame >= impactFrame ? COLORS.deny : COLORS.accent}
			/>
		</StageFrame>
	);
};
