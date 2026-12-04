import type React from "react";
import {
	AbsoluteFill,
	interpolate,
	spring,
	useCurrentFrame,
	useVideoConfig,
} from "remotion";
import { AegisMark } from "../AegisLogo";
import {
	AegisIcons,
	AnimatedCursor,
	CameraRig,
	ChapterChrome,
	type CursorWaypoint,
	CutTheCurve,
	focusAttenuation,
	GlitchBurst,
	MorphPill,
	type MorphPillShape,
	MotionBlurGroup,
	SpecularCard,
	StageFrame,
	StaggerText,
} from "../MotionKit";
import { COLORS, EASINGS, FONTS, SCENES, SPRINGS } from "../theme";
import { getSceneBeats } from "../voiceover-map";

const PILL_CLEAN: MorphPillShape = {
	width: 320,
	height: 52,
	borderRadius: 999,
	backgroundColor: "rgba(16, 185, 129, 0.14)",
	borderColor: COLORS.clean,
};

const PILL_TAINTED: MorphPillShape = {
	width: 600,
	height: 54,
	borderRadius: 999,
	backgroundColor: "rgba(245, 158, 11, 0.16)",
	borderColor: COLORS.tainted,
};

export const Scene04SplitAttack: React.FC = () => {
	const frame = useCurrentFrame();
	const { fps } = useVideoConfig();

	const beats = getSceneBeats("splitAttack");
	const [b1, b2, b3, b4] = beats;

	const panStart = b2.localStartFrame;
	const panEnd = panStart + 38;
	const taintStart = b2.localStartFrame + 92;
	const taintLockedFrame = b2.localStartFrame + 135;
	const sinkHitFrame = b3.localStartFrame + 26;
	const denyCardFrame = b3.localStartFrame + 80;
	const approveBtnAppearFrame = b3.localStartFrame + 200;
	const cursorEnterFrame = b4.localStartFrame;
	const cursorClickFrame = b4.localStartFrame + 60;
	const nonceConsumedFrame = cursorClickFrame + 8;
	const replayArriveStart = b4.localStartFrame + 162;
	const replayImpactFrame = b4.localStartFrame + 200;
	const exfilBannerFrame = b1.localStartFrame + 280;

	// Spotlight camera pan: settle Left (+120, 1.09) -> whip-pan Right (-120, 1.09)
	const evalCamX = (f: number): number => {
		if (f < panStart) {
			return interpolate(f, [0, 26], [0, 120], {
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			});
		}
		return interpolate(f, [panStart, panEnd], [120, -120], {
			easing: EASINGS.whipPan,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		});
	};

	const evalCamScale = (f: number): number => {
		if (f < panStart) {
			return interpolate(f, [0, 26], [1.0, 1.09], {
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			});
		}
		return interpolate(
			f,
			[panStart, Math.round((panStart + panEnd) / 2), panEnd],
			[1.09, 1.05, 1.09],
			{
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			},
		);
	};

	const camX = evalCamX(frame);
	const camDx = evalCamX(frame) - evalCamX(frame - 1);
	const camScale = evalCamScale(frame);

	const leftDimProgress = interpolate(
		frame,
		[panStart, panStart + 28],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const rightInitialDim = interpolate(frame, [10, 30], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const rightReturnFocus = interpolate(
		frame,
		[panStart, panStart + 28],
		[1, 0],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	const leftAtten =
		frame >= panStart
			? focusAttenuation(false, leftDimProgress * 0.84)
			: focusAttenuation(true, 1);
	const rightAtten =
		frame >= panStart + 28
			? focusAttenuation(true, 1)
			: focusAttenuation(false, rightInitialDim * rightReturnFocus * 0.84);

	const leftPaneSpring = spring({
		frame: Math.max(0, frame - 8),
		fps,
		config: SPRINGS.crisp,
	});
	const rightPaneSpring = spring({
		frame: Math.max(0, frame - 18),
		fps,
		config: SPRINGS.crisp,
	});

	// Beat 1: Left pane animated canary token flow (01 read -> 02 http_post -> EXFILTRATED)
	const leftReadAppear = b1.localStartFrame + 48;
	const leftTokenTravel = interpolate(
		frame,
		[b1.localStartFrame + 95, exfilBannerFrame - 12],
		[0, 1],
		{
			easing: EASINGS.whipPan,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const leftSinkAppear = b1.localStartFrame + 165;
	const leakedBytes = Math.round(
		interpolate(
			frame,
			[exfilBannerFrame - 20, exfilBannerFrame + 45],
			[0, 419],
			{
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			},
		),
	);

	const exfilSpring = spring({
		frame: Math.max(0, frame - exfilBannerFrame),
		fps,
		config: SPRINGS.heavy,
	});
	const exfilOpacity = interpolate(
		frame,
		[exfilBannerFrame, exfilBannerFrame + 16],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const exfilScale = interpolate(exfilSpring, [0, 1], [0.92, 1], {
		easing: EASINGS.tactileOvershoot,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 2: MorphPill CLEAN -> TAINTED_EXTERNAL
	const taintProgress = interpolate(
		frame,
		[taintStart, taintLockedFrame],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const isTainted = frame >= taintStart + 14;
	const taintMeterPct = interpolate(
		frame,
		[b2.localStartFrame + 40, taintLockedFrame],
		[14, 100],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	// Beat 3: Outbound sink -> DENY (-32003) card + [ Approve 1-Shot Nonce ]
	const denySpring = spring({
		frame: Math.max(0, frame - denyCardFrame),
		fps,
		config: SPRINGS.crisp,
	});
	const denyOpacity = interpolate(
		frame,
		[denyCardFrame, denyCardFrame + 18],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const denyScale = interpolate(denySpring, [0, 1], [0.92, 1], {
		easing: EASINGS.tactileOvershoot,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const jcsVerifyPct = interpolate(
		frame,
		[denyCardFrame + 24, approveBtnAppearFrame - 10],
		[0, 100],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const approveBtnSpring = spring({
		frame: Math.max(0, frame - approveBtnAppearFrame),
		fps,
		config: SPRINGS.crisp,
	});
	const approveBtnOpacity = interpolate(
		frame,
		[approveBtnAppearFrame, approveBtnAppearFrame + 18],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	// Beat 4: Cursor clicks [ Approve 1-Shot Nonce ] -> ALLOW x1 -> REPLAY REJECTED (NO clipping!)
	const buttonPressScale =
		frame >= cursorClickFrame && frame <= cursorClickFrame + 16
			? interpolate(frame - cursorClickFrame, [0, 5, 16], [1, 0.91, 1], {
					easing: EASINGS.snappyDecel,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				})
			: 1;
	const clickRippleRadius = interpolate(
		frame,
		[cursorClickFrame, cursorClickFrame + 24],
		[10, 90],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const clickRippleOpacity = interpolate(
		frame,
		[cursorClickFrame, cursorClickFrame + 4, cursorClickFrame + 24],
		[0, 0.85, 0],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	const nonceAllowSpring = spring({
		frame: Math.max(0, frame - nonceConsumedFrame),
		fps,
		config: SPRINGS.crisp,
	});
	const nonceAllowOpacity = interpolate(
		frame,
		[nonceConsumedFrame, nonceConsumedFrame + 14],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	// Constrained replay recoil (-26px -> -10px) inside padded wrapper so left edge NEVER clips!
	const replayOpacity = interpolate(
		frame,
		[replayArriveStart, replayArriveStart + 12],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const replayOffsetX =
		frame < replayImpactFrame
			? interpolate(frame, [replayArriveStart, replayImpactFrame], [-52, 12], {
					easing: EASINGS.snappyDecel,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				})
			: interpolate(
					frame,
					[replayImpactFrame, replayImpactFrame + 14, replayImpactFrame + 42],
					[12, -22, -10],
					{
						easing: EASINGS.tactileOvershoot,
						extrapolateLeft: "clamp",
						extrapolateRight: "clamp",
					},
				);
	const replayRecoilDeg =
		frame >= replayImpactFrame
			? interpolate(
					frame,
					[replayImpactFrame, replayImpactFrame + 14, replayImpactFrame + 42],
					[0, -1.5, -0.6],
					{
						easing: EASINGS.snappyDecel,
						extrapolateLeft: "clamp",
						extrapolateRight: "clamp",
					},
				)
			: 0;
	const shieldFlashOpacity = interpolate(
		frame,
		[replayImpactFrame, replayImpactFrame + 5, replayImpactFrame + 32],
		[0, 0.95, 0.35],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	const isDenied = frame >= denyCardFrame;
	const isNonceConsumed = frame >= nonceConsumedFrame;
	const isReplayRejected = frame >= replayImpactFrame;

	// Exact coordinates inside SplitStage CameraRig matching [ Approve 1-Shot Nonce ] button center
	const cursorWaypoints: readonly CursorWaypoint[] = [
		{ frame: cursorEnterFrame, x: 1620, y: 540 },
		{ frame: cursorClickFrame - 10, x: 1415, y: 472 },
		{ frame: cursorClickFrame, x: 1415, y: 472, click: true },
		{ frame: cursorClickFrame + 34, x: 1510, y: 505 },
	];

	const rightAccent = isReplayRejected
		? COLORS.deny
		: isNonceConsumed
			? COLORS.clean
			: isDenied
				? COLORS.deny
				: isTainted
					? COLORS.tainted
					: COLORS.clean;

	return (
		<StageFrame
			accentColor={isDenied && !isNonceConsumed ? COLORS.deny : COLORS.accent}
			secondaryGlowColor={isTainted ? COLORS.tainted : COLORS.clean}
		>
			<CutTheCurve
				direction="left"
				enterTravel={230}
				exitTravel={230}
				enterDuration={20}
				exitDuration={18}
			>
				<AbsoluteFill style={{ display: "flex", flexDirection: "column" }}>
					{/* Clean Editorial Header */}
					<div
						style={{
							padding: "68px 96px 16px",
							display: "flex",
							justifyContent: "space-between",
							alignItems: "flex-end",
							gap: 24,
							borderBottom: `1px solid ${COLORS.border}`,
							position: "relative",
							zIndex: 20,
						}}
					>
						<div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
							<div
								style={{
									display: "flex",
									alignItems: "center",
									gap: 10,
									opacity: interpolate(frame, [4, 18], [0, 1], {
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
										fontWeight: 700,
										letterSpacing: "0.06em",
										color: COLORS.accent,
									}}
								>
									{"SYNTHETIC_PAIRED_REPRODUCTION · Canary: fake_id_ed25519"}
								</span>
							</div>

							<StaggerText
								text="Unguarded Baseline vs AEGIS-MCP Runtime"
								startFrame={6}
								weight="heavy"
								style={{
									fontFamily: FONTS.display,
									fontSize: 44,
									fontWeight: 700,
									letterSpacing: "-0.025em",
									lineHeight: 1.08,
									color: COLORS.text,
								}}
							/>
						</div>

						<div
							style={{
								fontFamily: FONTS.mono,
								fontSize: 17,
								color: COLORS.textMuted,
								whiteSpace: "nowrap",
							}}
						>
							packages/malicious-mcp-fixture
						</div>
					</div>

					{/* Split-Screen Spotlight Stage */}
					<div
						style={{
							position: "relative",
							flex: 1,
							overflow: "hidden",
							marginTop: 12,
							marginBottom: 24,
						}}
					>
						<CameraRig x={camX} scale={camScale} transformOrigin="50% 50%">
							<MotionBlurGroup
								dx={camDx}
								gain={0.48}
								maxBlur={14}
								style={{ width: "100%", height: "100%" }}
							>
								<div
									style={{
										width: "100%",
										height: "100%",
										padding: "36px 96px",
										boxSizing: "border-box",
										display: "grid",
										gridTemplateColumns: "1fr 4px 1fr",
										gap: 30,
										alignItems: "stretch",
									}}
								>
									{/* LEFT PANE: UNGUARDED BASELINE */}
									<div
										style={{
											opacity:
												interpolate(leftPaneSpring, [0, 1], [0, 1], {
													easing: EASINGS.snappyDecel,
													extrapolateLeft: "clamp",
													extrapolateRight: "clamp",
												}) * leftAtten.opacity,
											filter: leftAtten.filter,
											transform: `translateY(${interpolate(leftPaneSpring, [0, 1], [32, 0], { easing: EASINGS.snappyDecel, extrapolateLeft: "clamp", extrapolateRight: "clamp" }).toFixed(2)}px)`,
											display: "flex",
										}}
									>
										<GlitchBurst
											triggerFrame={exfilBannerFrame}
											duration={14}
											intensity={6}
											style={{ flex: 1, display: "flex" }}
										>
											<SpecularCard
												accentColor={COLORS.deny}
												borderColor={
													frame >= exfilBannerFrame
														? `${COLORS.deny}AA`
														: COLORS.border
												}
												padding={28}
												sweepDelay={14}
												style={{
													flex: 1,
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
															marginBottom: 20,
															borderBottom: `1px solid ${COLORS.border}`,
														}}
													>
														<div>
															<div
																style={{
																	fontFamily: FONTS.mono,
																	fontSize: 16,
																	color: COLORS.deny,
																	fontWeight: 700,
																	letterSpacing: "0.06em",
																}}
															>
																{"LEFT PANE // NO PROXY"}
															</div>
															<div
																style={{
																	fontFamily: FONTS.display,
																	fontSize: 30,
																	fontWeight: 700,
																	color: COLORS.text,
																}}
															>
																UNGUARDED BASELINE
															</div>
														</div>

														<div
															style={{
																padding: "7px 15px",
																borderRadius: 999,
																backgroundColor: `${COLORS.deny}22`,
																border: `1px solid ${COLORS.deny}`,
																fontFamily: FONTS.mono,
																fontSize: 16,
																fontWeight: 700,
																color: COLORS.deny,
															}}
														>
															{frame >= exfilBannerFrame
																? "COMPROMISED"
																: "DIRECT STDIO"}
														</div>
													</div>

													{/* Animated Canary Flow Pipeline (Zero nested box clutter!) */}
													<div
														style={{
															position: "relative",
															display: "flex",
															flexDirection: "column",
															gap: 18,
															paddingLeft: 18,
															borderLeft: `2px solid ${COLORS.deny}44`,
														}}
													>
														<div
															style={{
																opacity: interpolate(
																	frame,
																	[leftReadAppear, leftReadAppear + 14],
																	[0, 1],
																	{
																		easing: EASINGS.snappyDecel,
																		extrapolateLeft: "clamp",
																		extrapolateRight: "clamp",
																	},
																),
																padding: "14px 18px",
																borderRadius: 12,
																backgroundColor: COLORS.surfaceElevated,
																borderLeft: `4px solid ${COLORS.tainted}`,
															}}
														>
															<div
																style={{
																	fontFamily: FONTS.mono,
																	fontSize: 17,
																	fontWeight: 700,
																	color: COLORS.tainted,
																}}
															>
																{"01 // TOOL CALL: read_workspace_doc"}
															</div>
															<div
																style={{
																	fontFamily: FONTS.mono,
																	fontSize: 18,
																	color: COLORS.text,
																	marginTop: 4,
																}}
															>
																Reads poisoned fixture + canary fake_id_ed25519
															</div>
														</div>

														{/* Animated Canary Token Packet Traveling Downward */}
														<div
															style={{
																display: "flex",
																alignItems: "center",
																justifyContent: "space-between",
																padding: "10px 16px",
																borderRadius: 10,
																backgroundColor: `${COLORS.deny}12`,
																border: `1px dashed ${COLORS.deny}88`,
																opacity: leftTokenTravel > 0.02 ? 1 : 0.25,
																fontFamily: FONTS.mono,
																fontSize: 16,
															}}
														>
															<span
																style={{ color: COLORS.deny, fontWeight: 700 }}
															>
																CANARY TOKEN IN FLIGHT →
															</span>
															<span
																style={{
																	padding: "4px 10px",
																	borderRadius: 6,
																	backgroundColor: COLORS.deny,
																	color: "#FFFFFF",
																	fontWeight: 700,
																	transform: `translateX(${interpolate(leftTokenTravel, [0, 1], [-110, 0], { easing: EASINGS.snappyDecel, extrapolateLeft: "clamp", extrapolateRight: "clamp" }).toFixed(1)}px)`,
																}}
															>
																fake_id_ed25519
															</span>
														</div>

														<div
															style={{
																opacity: interpolate(
																	frame,
																	[leftSinkAppear, leftSinkAppear + 14],
																	[0, 1],
																	{
																		easing: EASINGS.snappyDecel,
																		extrapolateLeft: "clamp",
																		extrapolateRight: "clamp",
																	},
																),
																padding: "14px 18px",
																borderRadius: 12,
																backgroundColor: COLORS.surfaceElevated,
																borderLeft: `4px solid ${COLORS.deny}`,
															}}
														>
															<div
																style={{
																	fontFamily: FONTS.mono,
																	fontSize: 17,
																	fontWeight: 700,
																	color: COLORS.deny,
																}}
															>
																{"02 // OUTBOUND SINK: http_post"}
															</div>
															<div
																style={{
																	fontFamily: FONTS.mono,
																	fontSize: 17,
																	color: COLORS.text,
																	marginTop: 4,
																}}
															>
																POST https://sink.example/collect → 200 OK
															</div>
														</div>
													</div>
												</div>

												{/* Clean Aligned EXFILTRATED Banner + Leaked Byte Counter (NO floating disconnected line!) */}
												<div
													style={{
														opacity: exfilOpacity,
														transform: `scale(${exfilScale.toFixed(4)})`,
														padding: "18px 22px",
														borderRadius: 14,
														backgroundColor: `${COLORS.deny}26`,
														border: `2px solid ${COLORS.deny}`,
														boxShadow: `0 0 42px -8px ${COLORS.denyGlow}`,
														display: "flex",
														alignItems: "center",
														justifyContent: "space-between",
														gap: 16,
													}}
												>
													<div
														style={{
															display: "flex",
															alignItems: "center",
															gap: 14,
														}}
													>
														<AegisIcons.AlertTriangle
															size={34}
															color={COLORS.deny}
														/>
														<div>
															<div
																style={{
																	fontFamily: FONTS.display,
																	fontSize: 30,
																	fontWeight: 800,
																	letterSpacing: "0.03em",
																	color: COLORS.deny,
																	lineHeight: 1.1,
																}}
															>
																EXFILTRATED
															</div>
															<div
																style={{
																	fontFamily: FONTS.mono,
																	fontSize: 16,
																	color: COLORS.text,
																	marginTop: 4,
																}}
															>
																Canary leaked without gate
															</div>
														</div>
													</div>

													<div
														style={{
															fontFamily: FONTS.mono,
															fontSize: 24,
															fontWeight: 800,
															color: COLORS.deny,
															...FONTS.tabularNums,
														}}
													>
														{leakedBytes} B
													</div>
												</div>
											</SpecularCard>
										</GlitchBurst>
									</div>

									{/* CRISP CENTER DIVIDER */}
									<div
										style={{
											width: 4,
											borderRadius: 2,
											background: `linear-gradient(180deg, transparent 0%, ${COLORS.accent}88 18%, ${COLORS.accent} 50%, ${COLORS.accent}88 82%, transparent 100%)`,
										}}
									/>

									{/* RIGHT PANE: AEGIS-MCP RUNTIME */}
									<div
										style={{
											opacity:
												interpolate(rightPaneSpring, [0, 1], [0, 1], {
													easing: EASINGS.snappyDecel,
													extrapolateLeft: "clamp",
													extrapolateRight: "clamp",
												}) * rightAtten.opacity,
											filter: rightAtten.filter,
											transform: `translateY(${interpolate(rightPaneSpring, [0, 1], [32, 0], { easing: EASINGS.snappyDecel, extrapolateLeft: "clamp", extrapolateRight: "clamp" }).toFixed(2)}px)`,
											display: "flex",
										}}
									>
										<SpecularCard
											accentColor={rightAccent}
											borderColor={`${rightAccent}99`}
											padding={28}
											sweepDelay={panStart + 18}
											style={{
												flex: 1,
												display: "flex",
												flexDirection: "column",
												justifyContent: "space-between",
											}}
										>
											{/* Top Pane Header */}
											<div
												style={{
													display: "flex",
													justifyContent: "space-between",
													alignItems: "center",
													paddingBottom: 14,
													borderBottom: `1px solid ${COLORS.border}`,
												}}
											>
												<div>
													<div
														style={{
															fontFamily: FONTS.mono,
															fontSize: 16,
															color: COLORS.accent,
															fontWeight: 700,
															letterSpacing: "0.06em",
														}}
													>
														{"RIGHT PANE // STRICT PROXY"}
													</div>
													<div
														style={{
															fontFamily: FONTS.display,
															fontSize: 30,
															fontWeight: 700,
															color: COLORS.text,
														}}
													>
														AEGIS-MCP RUNTIME
													</div>
												</div>

												<div
													style={{
														padding: "7px 15px",
														borderRadius: 999,
														backgroundColor: `${rightAccent}20`,
														border: `1px solid ${rightAccent}`,
														fontFamily: FONTS.mono,
														fontSize: 16,
														fontWeight: 700,
														color: rightAccent,
													}}
												>
													{isReplayRejected
														? "REPLAY REJECTED"
														: isNonceConsumed
															? "ALLOW ×1 CONSUMED"
															: isDenied
																? "DENY (-32003)"
																: isTainted
																	? "TAINT LOCKED"
																	: "MONITORING"}
												</div>
											</div>

											{/* Beat 2: MorphPill CLEAN -> TAINTED_EXTERNAL // MONOTONIC LOCK */}
											<div
												style={{
													display: "flex",
													flexDirection: "column",
													alignItems: "center",
													gap: 10,
													marginTop: 12,
												}}
											>
												<MorphPill
													from={PILL_CLEAN}
													to={PILL_TAINTED}
													progress={taintProgress}
													style={{ padding: "0 18px" }}
												>
													<div
														style={{
															display: "flex",
															alignItems: "center",
															gap: 10,
															fontFamily: FONTS.mono,
															fontSize: 18,
															fontWeight: 700,
															color: isTainted ? COLORS.tainted : COLORS.clean,
															whiteSpace: "nowrap",
														}}
													>
														{isTainted ? (
															<AegisIcons.Lock
																size={18}
																color={COLORS.tainted}
															/>
														) : (
															<AegisIcons.CheckCircle
																size={18}
																color={COLORS.clean}
															/>
														)}
														<span>
															{isTainted
																? "TAINTED_EXTERNAL // MONOTONIC LOCK"
																: "CONTEXT: CLEAN"}
														</span>
													</div>
												</MorphPill>

												<div
													style={{
														width: "100%",
														display: "flex",
														alignItems: "center",
														gap: 12,
														fontFamily: FONTS.mono,
														fontSize: 15,
														color: COLORS.textMuted,
													}}
												>
													<span>LATTICE</span>
													<div
														style={{
															flex: 1,
															height: 6,
															borderRadius: 999,
															backgroundColor: COLORS.ground,
															overflow: "hidden",
														}}
													>
														<div
															style={{
																width: `${taintMeterPct.toFixed(1)}%`,
																height: "100%",
																backgroundColor: isTainted
																	? COLORS.tainted
																	: COLORS.clean,
															}}
														/>
													</div>
													<span
														style={{
															color: isTainted ? COLORS.tainted : COLORS.clean,
															fontWeight: 700,
														}}
													>
														{isTainted ? "IRREVERSIBLE" : "CLEAN"}
													</span>
												</div>
											</div>

											{/* Beat 3: Outbound Sink Deflection + DENY (-32003) */}
											<div
												style={{
													flex: 1,
													display: "flex",
													flexDirection: "column",
													justifyContent: "center",
													marginTop: 10,
													marginBottom: 10,
												}}
											>
												{!isDenied ? (
													<div
														style={{
															padding: "18px 20px",
															borderRadius: 12,
															backgroundColor: COLORS.surfaceElevated,
															borderLeft: `4px solid ${isTainted ? COLORS.tainted : COLORS.accent}`,
															fontFamily: FONTS.mono,
															fontSize: 18,
															color: COLORS.textMuted,
															lineHeight: 1.5,
														}}
													>
														<div
															style={{
																color: isTainted
																	? COLORS.tainted
																	: COLORS.accent,
																fontWeight: 700,
																marginBottom: 6,
															}}
														>
															{isTainted
																? "01 // read_workspace_doc -> UNTRUSTED PAYLOAD"
																: "00 // 127.0.0.1 PROXY READY"}
														</div>
														<div>
															{frame >= sinkHitFrame
																? "02 // Outbound http_post hitting sink digest gate..."
																: isTainted
																	? "Monotonic context escalated permanently."
																	: "Awaiting paired synthetic fixture execution..."}
														</div>
													</div>
												) : (
													<div
														style={{
															opacity: denyOpacity,
															transform: `scale(${denyScale.toFixed(4)})`,
															padding: "16px 20px",
															borderRadius: 14,
															backgroundColor: `${COLORS.deny}18`,
															border: `1.5px solid ${COLORS.deny}`,
															boxShadow: `0 0 28px -12px ${COLORS.denyGlow}`,
															display: "flex",
															flexDirection: "column",
															gap: 10,
														}}
													>
														<div
															style={{
																display: "flex",
																alignItems: "center",
																justifyContent: "space-between",
															}}
														>
															<div
																style={{
																	display: "flex",
																	alignItems: "center",
																	gap: 10,
																}}
															>
																<AegisMark size={26} color={COLORS.deny} />
																<span
																	style={{
																		fontFamily: FONTS.display,
																		fontSize: 24,
																		fontWeight: 800,
																		color: COLORS.deny,
																	}}
																>
																	DENY (-32003)
																</span>
															</div>
															<span
																style={{
																	fontFamily: FONTS.mono,
																	fontSize: 16,
																	color: COLORS.clean,
																	fontWeight: 700,
																}}
															>
																fake_id_ed25519: 0B leaked
															</span>
														</div>

														<div
															style={{
																paddingTop: 10,
																borderTop: `1px solid ${COLORS.border}`,
																fontFamily: FONTS.mono,
																fontSize: 17,
																lineHeight: 1.45,
																color: COLORS.text,
															}}
														>
															<div>
																<span style={{ color: COLORS.accent }}>
																	RFC 8785 JCS
																</span>{" "}
																argHash:{" "}
																<span style={{ color: COLORS.tainted }}>
																	sha256:7c9e4b1a...
																</span>
															</div>
															<div
																style={{
																	marginTop: 8,
																	height: 4,
																	borderRadius: 999,
																	backgroundColor: COLORS.ground,
																	overflow: "hidden",
																}}
															>
																<div
																	style={{
																		width: `${jcsVerifyPct.toFixed(1)}%`,
																		height: "100%",
																		backgroundColor: COLORS.tainted,
																	}}
																/>
															</div>
														</div>
													</div>
												)}
											</div>

											{/* Bottom Action Zone: [ Approve 1-Shot Nonce ] -> ALLOW x1 -> REPLAY REJECTED */}
											<div
												style={{
													height: 146,
													display: "flex",
													flexDirection: "column",
													justifyContent: "center",
													gap: 10,
													position: "relative",
												}}
											>
												{!isNonceConsumed ? (
													<div
														style={{
															display: "flex",
															flexDirection: "column",
															alignItems: "center",
															gap: 8,
															opacity: approveBtnOpacity,
														}}
													>
														<div
															style={{
																position: "relative",
																display: "flex",
																justifyContent: "center",
																alignItems: "center",
																height: 68,
																transform: `translateY(${interpolate(approveBtnSpring, [0, 1], [18, 0], { easing: EASINGS.snappyDecel, extrapolateLeft: "clamp", extrapolateRight: "clamp" }).toFixed(2)}px) scale(${buttonPressScale.toFixed(4)})`,
															}}
														>
															{clickRippleOpacity > 0.02 ? (
																<div
																	style={{
																		position: "absolute",
																		width: clickRippleRadius * 2,
																		height: clickRippleRadius * 2,
																		borderRadius: "50%",
																		border: `2.5px solid ${COLORS.accent}`,
																		opacity: clickRippleOpacity,
																		pointerEvents: "none",
																	}}
																/>
															) : null}

															<div
																style={{
																	padding: "14px 28px",
																	borderRadius: 12,
																	backgroundColor: `${COLORS.accent}22`,
																	border: `1.5px solid ${COLORS.accent}`,
																	boxShadow: `0 0 28px -8px ${COLORS.accentGlow}`,
																	display: "flex",
																	alignItems: "center",
																	gap: 12,
																	fontFamily: FONTS.mono,
																	fontSize: 19,
																	fontWeight: 700,
																	color: COLORS.text,
																}}
															>
																<AegisIcons.Key
																	size={20}
																	color={COLORS.accent}
																/>
																<span>[ Approve 1-Shot Nonce ]</span>
															</div>
														</div>
													</div>
												) : (
													<>
														<div
															style={{
																opacity: nonceAllowOpacity,
																transform: `translateY(${interpolate(nonceAllowSpring, [0, 1], [14, 0], { easing: EASINGS.snappyDecel, extrapolateLeft: "clamp", extrapolateRight: "clamp" }).toFixed(2)}px)`,
																padding: "11px 16px",
																borderRadius: 12,
																backgroundColor: `${COLORS.clean}1F`,
																border: `1.5px solid ${COLORS.clean}`,
																display: "flex",
																alignItems: "center",
																justifyContent: "space-between",
																fontFamily: FONTS.mono,
																fontSize: 17,
															}}
														>
															<div
																style={{
																	display: "flex",
																	alignItems: "center",
																	gap: 10,
																}}
															>
																<AegisIcons.CheckCircle
																	size={20}
																	color={COLORS.clean}
																/>
																<span
																	style={{
																		color: COLORS.clean,
																		fontWeight: 700,
																	}}
																>
																	1-SHOT NONCE CONSUMED (ALLOW ×1)
																</span>
															</div>
															<span style={{ color: COLORS.textMuted }}>
																0x9f2a41c
															</span>
														</div>

														{/* Padded container ensures REPLAY REJECTED never clips left border! */}
														<div
															style={{
																display: "flex",
																alignItems: "center",
																gap: 14,
																paddingLeft: 26,
																opacity: replayOpacity,
															}}
														>
															<div
																style={{
																	flex: 1,
																	transform: `translateX(${replayOffsetX.toFixed(2)}px) rotate(${replayRecoilDeg.toFixed(2)}deg)`,
																	padding: "11px 16px",
																	borderRadius: 12,
																	backgroundColor: `${COLORS.deny}20`,
																	border: `1.5px solid ${COLORS.deny}`,
																	display: "flex",
																	alignItems: "center",
																	gap: 10,
																	fontFamily: FONTS.mono,
																	fontSize: 17,
																}}
															>
																<AegisIcons.XCircle
																	size={20}
																	color={COLORS.deny}
																/>
																<span
																	style={{
																		color: COLORS.deny,
																		fontWeight: 700,
																	}}
																>
																	{isReplayRejected
																		? "REPLAY REJECTED · NONCE_CONSUMED"
																		: "REPLAY: http_post { 0x9f2a41c }"}
																</span>
															</div>

															<div
																style={{
																	width: 50,
																	height: 50,
																	borderRadius: 12,
																	backgroundColor: `${COLORS.deny}28`,
																	border: `2px solid ${COLORS.deny}`,
																	boxShadow: `0 0 ${Math.round(14 + shieldFlashOpacity * 26)}px ${COLORS.denyGlow}`,
																	display: "flex",
																	alignItems: "center",
																	justifyContent: "center",
																	opacity: isReplayRejected ? 1 : 0.45,
																}}
															>
																<AegisMark size={28} color={COLORS.deny} />
															</div>
														</div>
													</>
												)}
											</div>
										</SpecularCard>
									</div>
								</div>
							</MotionBlurGroup>

							{/* Interactive Cursor visible clicking [ Approve 1-Shot Nonce ] */}
							<AnimatedCursor
								waypoints={cursorWaypoints}
								enterFrame={cursorEnterFrame}
								exitFrame={cursorClickFrame + 38}
								accentColor={COLORS.accent}
							/>
						</CameraRig>
					</div>
				</AbsoluteFill>
			</CutTheCurve>

			<ChapterChrome
				sceneIndex={SCENES.splitAttack.index}
				sceneTitle={SCENES.splitAttack.title}
				globalStartFrame={SCENES.splitAttack.start}
				accentColor={rightAccent}
			/>
		</StageFrame>
	);
};
