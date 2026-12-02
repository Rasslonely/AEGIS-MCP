import type React from "react";
import {
	AbsoluteFill,
	interpolate,
	interpolateColors,
	spring,
	useCurrentFrame,
	useVideoConfig,
} from "remotion";
import {
	AegisIcons,
	AnimatedCursor,
	CameraRig,
	CutTheCurve,
	focusAttenuation,
	HudOverlay,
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
		outputLine: "[OK] Ed25519 trust store created",
		startOffset: 16,
		endTypeOffset: 88,
		outputOffset: 98,
	},
	{
		num: "02",
		label: "Review Policy",
		cmd: "aegis-mcp-proxy review",
		outputLine:
			"[OK] Signed policy: ~/.aegis-mcp/profiles/kiroween-signed.json",
		startOffset: 146,
		endTypeOffset: 222,
		outputOffset: 232,
	},
	{
		num: "03",
		label: "Launch Proxy",
		cmd: "aegis-mcp-proxy proxy --profile ~/.aegis-mcp/profiles/kiroween-signed.json",
		outputLine: "[READY] Loopback $0 runtime",
		startOffset: 282,
		endTypeOffset: 406,
		outputOffset: 416,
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

export const Scene03HowToUse: React.FC = () => {
	const frame = useCurrentFrame();
	const { fps } = useVideoConfig();
	const [b1, b2] = getSceneBeats("howToUse");

	const b1Start = b1.localStartFrame;
	const b2Start = b2.localStartFrame;

	// Beat 1: Compact Terminal Card entrance
	const termSpring = spring({
		frame: Math.max(0, frame - (b1Start + 10)),
		fps,
		config: SPRINGS.heavy,
	});
	const termOpacity = interpolate(frame, [b1Start + 8, b1Start + 24], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const termY = interpolate(termSpring, [0, 1], [48, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 2: Terminal softly attenuates while .kiro/hooks/aegis.json slides forward
	const focusShift = interpolate(frame, [b2Start, b2Start + 42], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const bgAtten = focusAttenuation(false, focusShift);

	const hookSpring = spring({
		frame: Math.max(0, frame - (b2Start + 4)),
		fps,
		config: SPRINGS.crisp,
	});
	const hookOpacity = interpolate(frame, [b2Start + 2, b2Start + 28], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const hookSlideX = interpolate(hookSpring, [0, 1], [96, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	const triggerDockSpring = spring({
		frame: Math.max(0, frame - (b2Start + 14)),
		fps,
		config: SPRINGS.crisp,
	});
	const triggerDockX = interpolate(triggerDockSpring, [0, 1], [-56, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Live 4-second interception simulation timeline anchored to b2Start
	const clickFrame = b2Start + 96;
	const pulseStart = b2Start + 104;
	const pulseEnd = b2Start + 152;
	const flashStart = b2Start + 146;
	const impactFrame = b2Start + 180;

	// Button tactile press on cursor click
	const btnClickSquash =
		frame >= clickFrame && frame <= clickFrame + 16
			? interpolate(
					frame,
					[clickFrame, clickFrame + 5, clickFrame + 16],
					[1, 0.94, 1],
					{
						easing: EASINGS.snappyDecel,
						extrapolateLeft: "clamp",
						extrapolateRight: "clamp",
					},
				)
			: 1;

	// Red signal pulse shooting across SVG connector (x: 392 -> 576)
	const pulseActive = frame >= pulseStart && frame <= impactFrame;
	const pulseT = interpolate(frame, [pulseStart, pulseEnd], [0, 1], {
		easing: EASINGS.whipPan,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const pulseX = interpolate(pulseT, [0, 1], [392, 574], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// "trigger": "PreToolUse" flashes amber when signal hits hook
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

	// Deterministic 8-frame micro camera shake (+/-4px) at shield impact (b2Start + 180)
	const shakeEnvelope =
		frame >= impactFrame && frame <= impactFrame + 8
			? interpolate(frame, [impactFrame, impactFrame + 8], [4, 0], {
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

	// Shield impact shockwave ring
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

	// Crimson EXIT 2 · BLOCKED badge springs into focus cleanly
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
					<AbsoluteFill
						style={{
							padding: "78px 136px 84px",
							display: "flex",
							flexDirection: "column",
							justifyContent: "space-between",
						}}
					>
						{/* Top Header */}
						<div
							style={{
								display: "flex",
								flexDirection: "column",
								gap: 8,
								opacity: bgAtten.opacity,
								filter: bgAtten.filter,
							}}
						>
							<div
								style={{
									display: "flex",
									alignItems: "center",
									gap: 12,
									opacity: interpolate(frame, [6, 20], [0, 1], {
										easing: EASINGS.snappyDecel,
										extrapolateLeft: "clamp",
										extrapolateRight: "clamp",
									}),
								}}
							>
								<AegisIcons.Terminal size={22} color={COLORS.accent} />
								<span
									style={{
										fontFamily: FONTS.mono,
										fontSize: 20,
										letterSpacing: "0.1em",
										color: COLORS.accent,
										fontWeight: 600,
									}}
								>
									{"WORKSTATION WORKFLOW // 3 COMMANDS + KIRO HOOK"}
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
									letterSpacing: "-0.02em",
									color: COLORS.text,
								}}
							/>
						</div>

						{/* Beat 1: Compact, Tight, Centered 25px 3-Command Terminal (Zero Bottom Void!) */}
						<div
							style={{
								flex: 1,
								display: "flex",
								flexDirection: "column",
								justifyContent: "center",
								alignItems: "center",
								gap: 20,
								opacity: bgAtten.opacity,
								filter: bgAtten.filter,
							}}
						>
							{/* Compact 3-Step Indicator Rail */}
							<div
								style={{
									width: 1520,
									display: "flex",
									gap: 18,
								}}
							>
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
												padding: "14px 20px",
												borderRadius: 14,
												backgroundColor: isReached
													? COLORS.surfaceElevated
													: COLORS.surface,
												border: `1.5px solid ${isReached ? `${badgeColor}AA` : COLORS.border}`,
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
												<span
													style={{
														width: 36,
														height: 36,
														borderRadius: 9,
														backgroundColor: `${badgeColor}22`,
														border: `1px solid ${badgeColor}`,
														display: "flex",
														alignItems: "center",
														justifyContent: "center",
														fontFamily: FONTS.mono,
														fontSize: 18,
														fontWeight: 700,
														color: isReached ? badgeColor : COLORS.textMuted,
													}}
												>
													{step.num}
												</span>
												<span
													style={{
														fontFamily: FONTS.display,
														fontSize: 22,
														fontWeight: 700,
														color: isReached ? COLORS.text : COLORS.textMuted,
													}}
												>
													{step.label}
												</span>
											</div>
											{isCompleted ? (
												<AegisIcons.CheckCircle
													size={20}
													color={COLORS.clean}
												/>
											) : null}
										</div>
									);
								})}
							</div>

							{/* Tight Terminal Viewport sized strictly to 3 commands + outputs */}
							<div
								style={{
									width: 1520,
									opacity: termOpacity,
									transform: `translate3d(0, ${termY.toFixed(2)}px, 0)`,
								}}
							>
								<SpecularCard
									accentColor={COLORS.accent}
									borderColor={`${COLORS.accent}77`}
									backgroundColor={COLORS.surface}
									padding="26px 34px"
									sweepDelay={b1Start + 18}
									sweepDuration={60}
								>
									{/* Terminal Window Chrome */}
									<div
										style={{
											display: "flex",
											alignItems: "center",
											justifyContent: "space-between",
											paddingBottom: 16,
											marginBottom: 20,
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
													opacity: 0.8,
												}}
											/>
											<span
												style={{
													width: 12,
													height: 12,
													borderRadius: "50%",
													backgroundColor: COLORS.tainted,
													opacity: 0.8,
												}}
											/>
											<span
												style={{
													width: 12,
													height: 12,
													borderRadius: "50%",
													backgroundColor: COLORS.clean,
													opacity: 0.8,
												}}
											/>
											<span
												style={{
													marginLeft: 10,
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
												fontSize: 18,
												color: COLORS.clean,
												fontWeight: 700,
											}}
										>
											{"OFFLINE WORKSTATION // $0"}
										</span>
									</div>

									{/* 25px Large-Font Sequential Commands */}
									<div
										style={{
											display: "flex",
											flexDirection: "column",
											gap: 20,
											fontFamily: FONTS.mono,
											fontSize: 25,
											lineHeight: 1.45,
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
												frame >= startF && frame <= endTypeF + 14;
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
											const outY = interpolate(
												spring({
													frame: Math.max(0, frame - outF),
													fps,
													config: SPRINGS.crisp,
												}),
												[0, 1],
												[12, 0],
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
														opacity: isActiveRow ? 1 : 0.2,
													}}
												>
													<div
														style={{
															display: "flex",
															alignItems: "center",
															gap: 12,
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
															style={{
																color: COLORS.text,
																fontWeight: 600,
															}}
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
															paddingLeft: 28,
															opacity: frame >= outF ? outOpacity : 0,
															transform: `translateY(${outY.toFixed(2)}px)`,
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
						</div>

						{/* Beat 2 Foreground Overlay: Live 4-Second PreToolUse Interception Simulation */}
						{frame >= b2Start ? (
							<AbsoluteFill
								style={{
									padding: "160px 140px 90px",
									pointerEvents: "none",
									zIndex: 25,
								}}
							>
								<div
									style={{
										position: "relative",
										width: 1640,
										height: 760,
									}}
								>
									{/* Left Trigger Dock: [ Trigger: bash_exec ] */}
									<div
										style={{
											position: "absolute",
											left: 0,
											top: 170,
											width: 390,
											opacity: hookOpacity,
											transform: `translate3d(${triggerDockX.toFixed(2)}px, 0, 0)`,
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
											sweepDelay={b2Start + 12}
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
													fontSize: 24,
													fontWeight: 700,
													color: COLORS.text,
													marginBottom: 18,
												}}
											>
												Unmapped Tool Attempt
											</div>

											{/* Interactive Button Target: center in 1920x1080 = (335, 537) */}
											<div
												style={{
													transform: `scale(${btnClickSquash.toFixed(3)})`,
													padding: "16px 18px",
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
													textAlign: "center",
												}}
											>
												{"[ Trigger: bash_exec ]"}
											</div>

											<div
												style={{
													marginTop: 14,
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

									{/* SVG Connector + Red Signal Pulse + Shield Impact Node */}
									<svg
										width="1640"
										height="760"
										viewBox="0 0 1640 760"
										style={{
											position: "absolute",
											inset: 0,
											pointerEvents: "none",
											overflow: "visible",
										}}
									>
										<title>PreToolUse Interception Conduit</title>
										<line
											x1="392"
											y1="376"
											x2="588"
											y2="376"
											stroke={
												frame >= impactFrame ? COLORS.deny : COLORS.border
											}
											strokeWidth="3.5"
											strokeDasharray="8 6"
										/>

										{pulseActive ? (
											<g>
												<line
													x1="392"
													y1="376"
													x2={pulseX}
													y2="376"
													stroke={COLORS.deny}
													strokeWidth="5"
													strokeLinecap="round"
												/>
												<circle
													cx={pulseX}
													cy="376"
													r="12"
													fill={COLORS.deny}
													opacity={0.35}
												/>
												<circle cx={pulseX} cy="376" r="6" fill="#FCA5A5" />
											</g>
										) : null}

										{/* Shield Impact Shockwave Ring */}
										{shieldWaveOpacity > 0.01 ? (
											<circle
												cx="584"
												cy="376"
												r={16 + shieldWaveProgress * 64}
												fill="none"
												stroke={COLORS.deny}
												strokeWidth="3.5"
												opacity={shieldWaveOpacity}
											/>
										) : null}
									</svg>

									{/* Entry Shield Emblem at Gate Boundary */}
									<div
										style={{
											position: "absolute",
											left: 558,
											top: 350,
											width: 52,
											height: 52,
											borderRadius: "50%",
											backgroundColor:
												frame >= impactFrame
													? "#2A1219"
													: COLORS.surfaceElevated,
											border: `2px solid ${frame >= impactFrame ? COLORS.deny : COLORS.clean}`,
											boxShadow:
												frame >= impactFrame
													? `0 0 28px ${COLORS.denyGlow}`
													: `0 0 18px ${COLORS.cleanGlow}`,
											display: "flex",
											alignItems: "center",
											justifyContent: "center",
											zIndex: 30,
										}}
									>
										<AegisIcons.Shield
											size={26}
											color={frame >= impactFrame ? COLORS.deny : COLORS.clean}
										/>
									</div>

									{/* Right Foreground Card: .kiro/hooks/aegis.json */}
									<div
										style={{
											position: "absolute",
											left: 600,
											top: 48,
											right: 0,
											opacity: hookOpacity,
											transform: `translate3d(${hookSlideX.toFixed(2)}px, 0, 0)`,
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
											borderRadius={22}
											padding="28px 34px"
											sweepDelay={b2Start + 8}
											sweepDuration={48}
										>
											<div
												style={{
													display: "flex",
													alignItems: "center",
													justifyContent: "space-between",
													paddingBottom: 16,
													marginBottom: 18,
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
																fontSize: 30,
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

											{/* Exact Hook Spec (ZERO <reviewed-file> placeholder!) */}
											<div
												style={{
													padding: "20px 24px",
													borderRadius: 14,
													backgroundColor: COLORS.ground,
													border: `1px solid ${COLORS.border}`,
													fontFamily: FONTS.mono,
													fontSize: 21,
													lineHeight: 1.58,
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
													:{" "}
													<span>
														{
															'"aegis-mcp-proxy hook-gate --profile ~/.aegis-mcp/profiles/kiroween-signed.json"'
														}
													</span>
													,
												</div>
												<div style={{ paddingLeft: 24 }}>
													<span style={{ color: COLORS.accent }}>
														"timeout"
													</span>
													: <span>10</span>
												</div>
												<div>{"}"}</div>
											</div>

											{/* Verdict Bar: Crimson EXIT 2 · BLOCKED Badge Springs Into Focus */}
											<div
												style={{
													display: "flex",
													alignItems: "center",
													justifyContent: "space-between",
													gap: 18,
													marginTop: 20,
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
								</div>
							</AbsoluteFill>
						) : null}
					</AbsoluteFill>
				</CameraRig>

				{/* Interactive Cursor Gliding to [ Trigger: bash_exec ] */}
				{frame >= b2Start ? (
					<AnimatedCursor
						enterFrame={b2Start + 34}
						exitFrame={b2Start + 280}
						accentColor={COLORS.deny}
						waypoints={[
							{ frame: b2Start + 34, x: 470, y: 760 },
							{ frame: clickFrame, x: 335, y: 537, click: true },
							{ frame: b2Start + 160, x: 380, y: 580 },
						]}
					/>
				) : null}
			</CutTheCurve>

			<HudOverlay
				sceneIndex={SCENES.howToUse.index}
				sceneTitle={SCENES.howToUse.title}
				globalStartFrame={SCENES.howToUse.start}
				accentColor={frame >= impactFrame ? COLORS.deny : COLORS.accent}
				statusTag={
					frame >= impactFrame
						? "BLOCKED // EXIT_2_PRETOOLUSE"
						: frame >= b2Start
							? "KIRO_HOOK // PRE_TOOL_USE"
							: "SETUP // INIT_REVIEW_PROXY"
				}
			/>
		</StageFrame>
	);
};
