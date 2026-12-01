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
	CutTheCurve,
	focusAttenuation,
	HudOverlay,
	SpecularCard,
	StageFrame,
	StaggerText,
} from "../MotionKit";
import { COLORS, EASINGS, FONTS, SCENES, SPRINGS } from "../theme";

interface CliStep {
	readonly num: string;
	readonly label: string;
	readonly cmd: string;
	readonly outputLines: readonly string[];
	readonly startFrame: number;
	readonly endTypeFrame: number;
	readonly outputFrame: number;
}

const CLI_STEPS: readonly CliStep[] = [
	{
		num: "01",
		label: "Init Trust Store & Ed25519 Keys",
		cmd: "aegis-mcp-proxy init",
		outputLines: [
			"[OK] Trust store initialized at .aegis-mcp/trust.db",
			"[OK] Ed25519 operator keypair generated ($0 local)",
		],
		startFrame: 180,
		endTypeFrame: 290,
		outputFrame: 320,
	},
	{
		num: "02",
		label: "Non-Destructive Review & Signed Profile",
		cmd: "aegis-mcp-proxy review",
		outputLines: [
			"[DIFF] 2 tools inspected • 0 confusables • 0 hidden ZWSP",
			"[SIGN] PolicyProfile attested -> signed.json (sha256:9f84..c21a)",
		],
		startFrame: 660,
		endTypeFrame: 770,
		outputFrame: 800,
	},
	{
		num: "03",
		label: "Start Loopback Proxy",
		cmd: "aegis-mcp-proxy proxy --profile signed.json",
		outputLines: [
			"[LIVE] Multiplexing proxy bound to 127.0.0.1 (mode: strict)",
			"[COST] $0 cloud infrastructure • offline Ed25519 ledger ready",
		],
		startFrame: 940,
		endTypeFrame: 1060,
		outputFrame: 1090,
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

	// 3D-tilted CLI terminal entrance
	const termSpring = spring({
		frame: Math.max(0, frame - 24),
		fps,
		config: SPRINGS.heavy,
	});
	const termOpacity = interpolate(frame, [20, 38], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const termY = interpolate(termSpring, [0, 1], [56, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 11 (local f1200 / global f4200): Macro focus shift onto .kiro/hooks/aegis.json
	const macroProgress = interpolate(frame, [1200, 1264], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	const bgAtten = focusAttenuation(false, macroProgress);

	const hookSpring = spring({
		frame: Math.max(0, frame - 1200),
		fps,
		config: SPRINGS.crisp,
	});
	const hookOpacity = interpolate(frame, [1200, 1228], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const hookScale = interpolate(hookSpring, [0, 1], [0.9, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const hookY = interpolate(hookSpring, [0, 1], [48, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Exit 0 / Exit 2 staggered badges inside macro view
	const allowOpacity = interpolate(frame, [1320, 1344], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const allowY = interpolate(
		spring({ frame: Math.max(0, frame - 1320), fps, config: SPRINGS.crisp }),
		[0, 1],
		[28, 0],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	const denyOpacity = interpolate(frame, [1360, 1384], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const denyY = interpolate(
		spring({ frame: Math.max(0, frame - 1360), fps, config: SPRINGS.crisp }),
		[0, 1],
		[28, 0],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	const cursorVisible = Math.floor(frame / 18) % 2 === 0;

	return (
		<StageFrame
			accentColor={frame >= 1200 ? COLORS.clean : COLORS.accent}
			secondaryGlowColor={COLORS.accent}
		>
			<CutTheCurve enterTravel={230} exitTravel={230}>
				<AbsoluteFill
					style={{
						padding: "82px 128px",
						display: "flex",
						flexDirection: "column",
						justifyContent: "space-between",
					}}
				>
					{/* Top Header (attenuates during macro zoom onto hook) */}
					<div
						style={{
							display: "flex",
							flexDirection: "column",
							gap: 10,
							opacity: bgAtten.opacity,
							filter: bgAtten.filter,
						}}
					>
						<div
							style={{
								display: "flex",
								alignItems: "center",
								gap: 12,
								opacity: interpolate(frame, [8, 22], [0, 1], {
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
							text="3-Step Local Setup & PreToolUse Hook Gate"
							startFrame={10}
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

					{/* Background Layer: Stepper Rail + 3D-Tilted CLI Terminal */}
					<div
						style={{
							position: "relative",
							flex: 1,
							marginTop: 22,
							opacity: bgAtten.opacity,
							filter: bgAtten.filter,
							display: "flex",
							flexDirection: "column",
							gap: 24,
						}}
					>
						{/* 3-Step Indicator Rail */}
						<div
							style={{
								display: "flex",
								gap: 20,
								justifyContent: "space-between",
							}}
						>
							{CLI_STEPS.map((step, idx) => {
								const isReached = frame >= step.startFrame;
								const isCompleted = frame >= step.outputFrame;
								const stepDelay = 30 + idx * 8;
								const stepOpacity = interpolate(
									frame,
									[stepDelay, stepDelay + 14],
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
											opacity: stepOpacity,
											padding: "16px 20px",
											borderRadius: 14,
											backgroundColor: isReached
												? COLORS.surfaceElevated
												: COLORS.surface,
											border: `1px solid ${isReached ? `${badgeColor}99` : COLORS.border}`,
											display: "flex",
											alignItems: "center",
											gap: 14,
										}}
									>
										<div
											style={{
												width: 40,
												height: 40,
												borderRadius: 10,
												backgroundColor: `${badgeColor}22`,
												border: `1px solid ${badgeColor}`,
												display: "flex",
												alignItems: "center",
												justifyContent: "center",
												fontFamily: FONTS.mono,
												fontSize: 20,
												fontWeight: 700,
												color: isReached ? badgeColor : COLORS.textMuted,
											}}
										>
											{step.num}
										</div>
										<div
											style={{
												fontFamily: FONTS.display,
												fontSize: 22,
												fontWeight: 600,
												color: isReached ? COLORS.text : COLORS.textMuted,
											}}
										>
											{step.label}
										</div>
									</div>
								);
							})}
						</div>

						{/* 3D-Tilted CLI Terminal Card */}
						<div
							style={{
								position: "relative",
								flex: 1,
								opacity: termOpacity,
								transform: `translateY(${termY.toFixed(2)}px)`,
							}}
						>
							<CameraRig rotateX={2.5} rotateY={-4.2} perspective={1400}>
								<SpecularCard
									accentColor={COLORS.accent}
									borderColor={`${COLORS.accent}66`}
									backgroundColor={COLORS.surface}
									padding={32}
									sweepDelay={40}
									sweepDuration={64}
									style={{ height: "100%" }}
								>
									{/* Terminal Window Chrome */}
									<div
										style={{
											display: "flex",
											alignItems: "center",
											justifyContent: "space-between",
											paddingBottom: 18,
											marginBottom: 22,
											borderBottom: `1px solid ${COLORS.border}`,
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
													width: 12,
													height: 12,
													borderRadius: "50%",
													backgroundColor: COLORS.deny,
													opacity: 0.75,
												}}
											/>
											<span
												style={{
													width: 12,
													height: 12,
													borderRadius: "50%",
													backgroundColor: COLORS.tainted,
													opacity: 0.75,
												}}
											/>
											<span
												style={{
													width: 12,
													height: 12,
													borderRadius: "50%",
													backgroundColor: COLORS.clean,
													opacity: 0.75,
												}}
											/>
											<span
												style={{
													marginLeft: 12,
													fontFamily: FONTS.mono,
													fontSize: 20,
													color: COLORS.textMuted,
												}}
											>
												pwsh — ~/workspace/AEGIS-MCP
											</span>
										</div>

										<span
											style={{
												fontFamily: FONTS.mono,
												fontSize: 19,
												color: COLORS.clean,
												fontWeight: 600,
											}}
										>
											{"OFFLINE WORKSTATION // $0"}
										</span>
									</div>

									{/* Deterministic Command Typing Sequence */}
									<div
										style={{
											display: "flex",
											flexDirection: "column",
											gap: 22,
											fontFamily: FONTS.mono,
											fontSize: 22,
										}}
									>
										{CLI_STEPS.map((step, idx) => {
											if (frame < step.startFrame) {
												return null;
											}
											const typed = sliceCommand(
												frame,
												step.cmd,
												step.startFrame,
												step.endTypeFrame,
											);
											const isTyping =
												frame >= step.startFrame &&
												frame <= step.endTypeFrame + 20;
											const outOpacity = interpolate(
												frame,
												[step.outputFrame, step.outputFrame + 16],
												[0, 1],
												{
													easing: EASINGS.snappyDecel,
													extrapolateLeft: "clamp",
													extrapolateRight: "clamp",
												},
											);
											const outY = interpolate(
												spring({
													frame: Math.max(0, frame - step.outputFrame),
													fps,
													config: SPRINGS.crisp,
												}),
												[0, 1],
												[14, 0],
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
														gap: 8,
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
															style={{ color: COLORS.text, fontWeight: 600 }}
														>
															{typed}
														</span>
														{isTyping && cursorVisible ? (
															<span
																style={{
																	display: "inline-block",
																	width: 12,
																	height: 24,
																	backgroundColor: COLORS.accent,
																}}
															/>
														) : null}
													</div>

													{frame >= step.outputFrame ? (
														<div
															style={{
																paddingLeft: 24,
																opacity: outOpacity,
																transform: `translateY(${outY.toFixed(2)}px)`,
																display: "flex",
																flexDirection: "column",
																gap: 4,
															}}
														>
															{step.outputLines.map((line) => (
																<div
																	key={line}
																	style={{
																		color:
																			idx === 2
																				? COLORS.clean
																				: COLORS.textMuted,
																		fontSize: 20,
																	}}
																>
																	{line}
																</div>
															))}
														</div>
													) : null}
												</div>
											);
										})}
									</div>
								</SpecularCard>
							</CameraRig>
						</div>
					</div>

					{/* Macro Focus Foreground Overlay (f1200+): .kiro/hooks/aegis.json */}
					{frame >= 1200 ? (
						<AbsoluteFill
							style={{
								padding: "96px 168px",
								display: "flex",
								alignItems: "center",
								justifyContent: "center",
								pointerEvents: "none",
							}}
						>
							<div
								style={{
									width: "100%",
									opacity: hookOpacity,
									transform: `translateY(${hookY.toFixed(2)}px) scale(${hookScale.toFixed(4)})`,
								}}
							>
								<SpecularCard
									accentColor={COLORS.clean}
									borderColor={`${COLORS.clean}AA`}
									backgroundColor={COLORS.surfaceElevated}
									borderRadius={24}
									padding={36}
									sweepDelay={1204}
									sweepDuration={50}
								>
									<div
										style={{
											display: "flex",
											alignItems: "center",
											justifyContent: "space-between",
											paddingBottom: 20,
											marginBottom: 22,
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
											<AegisIcons.FileCode size={28} color={COLORS.clean} />
											<div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 18,
														color: COLORS.clean,
														fontWeight: 700,
														letterSpacing: "0.08em",
													}}
												>
													{"KIRO IDE ENFORCEMENT // PRE-EXECUTION GATE"}
												</div>
												<div
													style={{
														fontFamily: FONTS.display,
														fontSize: 34,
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
												padding: "8px 18px",
												borderRadius: 999,
												backgroundColor: `${COLORS.accent}1F`,
												border: `1px solid ${COLORS.accent}`,
												fontFamily: FONTS.mono,
												fontSize: 20,
												fontWeight: 700,
												color: COLORS.accent,
											}}
										>
											trigger: PreToolUse • matcher: @mcp
										</div>
									</div>

									{/* Exact Hook JSON Specification */}
									<div
										style={{
											padding: "22px 26px",
											borderRadius: 14,
											backgroundColor: COLORS.ground,
											border: `1px solid ${COLORS.border}`,
											fontFamily: FONTS.mono,
											fontSize: 22,
											lineHeight: 1.6,
											color: COLORS.text,
										}}
									>
										<div>{`{`}</div>
										<div style={{ paddingLeft: 28 }}>
											<span style={{ color: COLORS.accent }}>"name"</span>:{" "}
											<span style={{ color: COLORS.text }}>
												"aegis-hook-gate"
											</span>
											,
										</div>
										<div style={{ paddingLeft: 28 }}>
											<span style={{ color: COLORS.accent }}>"trigger"</span>:{" "}
											<span style={{ color: COLORS.clean }}>"PreToolUse"</span>,{" "}
											<span style={{ color: COLORS.accent }}>"matcher"</span>:{" "}
											<span style={{ color: COLORS.tainted }}>"@mcp"</span>,
										</div>
										<div style={{ paddingLeft: 28 }}>
											<span style={{ color: COLORS.accent }}>"command"</span>:{" "}
											<span style={{ color: COLORS.text }}>
												{
													"\u0022aegis-mcp-proxy hook-gate --profile <reviewed-file>\u0022"
												}
											</span>
											,
										</div>
										<div style={{ paddingLeft: 28 }}>
											<span style={{ color: COLORS.accent }}>"timeout"</span>:{" "}
											<span style={{ color: COLORS.text }}>10</span>
										</div>
										<div>{`}`}</div>
									</div>

									{/* Staggered Exit 0 / Exit 2 Verdict Row */}
									<div
										style={{
											display: "flex",
											gap: 24,
											marginTop: 24,
										}}
									>
										<div
											style={{
												flex: 1,
												opacity: allowOpacity,
												transform: `translateY(${allowY.toFixed(2)}px)`,
												padding: "18px 22px",
												borderRadius: 14,
												backgroundColor: `${COLORS.clean}18`,
												border: `1px solid ${COLORS.clean}`,
												display: "flex",
												alignItems: "center",
												gap: 16,
											}}
										>
											<AegisIcons.CheckCircle size={28} color={COLORS.clean} />
											<div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 22,
														fontWeight: 700,
														color: COLORS.clean,
													}}
												>
													EXIT 0 -&gt; ALLOW
												</div>
												<div
													style={{
														fontFamily: FONTS.body,
														fontSize: 20,
														color: COLORS.text,
													}}
												>
													Mapped &amp; signed policy verified
												</div>
											</div>
										</div>

										<div
											style={{
												flex: 1,
												opacity: denyOpacity,
												transform: `translateY(${denyY.toFixed(2)}px)`,
												padding: "18px 22px",
												borderRadius: 14,
												backgroundColor: `${COLORS.deny}18`,
												border: `1px solid ${COLORS.deny}`,
												display: "flex",
												alignItems: "center",
												gap: 16,
											}}
										>
											<AegisIcons.XCircle size={28} color={COLORS.deny} />
											<div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 22,
														fontWeight: 700,
														color: COLORS.deny,
													}}
												>
													EXIT 2 -&gt; DENY
												</div>
												<div
													style={{
														fontFamily: FONTS.body,
														fontSize: 20,
														color: COLORS.text,
													}}
												>
													Blocks unmapped call pre-dispatch
												</div>
											</div>
										</div>
									</div>
								</SpecularCard>
							</div>
						</AbsoluteFill>
					) : null}
				</AbsoluteFill>
			</CutTheCurve>

			<HudOverlay
				sceneIndex={SCENES.howToUse.index}
				sceneTitle={SCENES.howToUse.title}
				globalStartFrame={SCENES.howToUse.start}
				accentColor={frame >= 1200 ? COLORS.clean : COLORS.accent}
				statusTag={
					frame >= 1200
						? "KIRO_HOOK // PRE_TOOL_USE"
						: "SETUP // INIT_REVIEW_PROXY"
				}
			/>
		</StageFrame>
	);
};
