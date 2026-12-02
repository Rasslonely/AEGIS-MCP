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
	AnimatedCursor,
	type CursorWaypoint,
	HudOverlay,
	PolarityWipe,
	SpecularCard,
	StageFrame,
	StaggerText,
} from "../MotionKit";
import {
	COLORS,
	createBezierEasing,
	EASINGS,
	FONTS,
	LIGHT_COLORS,
	SCENES,
	SPRINGS,
} from "../theme";
import { getSceneBeats } from "../voiceover-map";

const POWER4_IN = createBezierEasing([0.7, 0, 0.84, 0]);

interface ChainLink {
	readonly id: string;
	readonly label: string;
	readonly digest: string;
	readonly eventName: string;
	readonly offsetFromB2: number;
}

const CHAIN_LINKS: readonly ChainLink[] = [
	{
		id: "d1",
		label: "d_1",
		digest: "4a8f..19c0",
		eventName: "bootstrap.stdio_pin",
		offsetFromB2: 32,
	},
	{
		id: "d2",
		label: "d_2",
		digest: "91e2..7b04",
		eventName: "schema.jcs_utr39_pass",
		offsetFromB2: 80,
	},
	{
		id: "d3",
		label: "d_3",
		digest: "c30d..8e52",
		eventName: "taint.escalate_external",
		offsetFromB2: 128,
	},
	{
		id: "d4",
		label: "d_4",
		digest: "f8a1..02d9",
		eventName: "policy.deny_-32003",
		offsetFromB2: 176,
	},
] as const;

export const Scene05CrucibleProof: React.FC = () => {
	const frame = useCurrentFrame();
	const { fps, durationInFrames } = useVideoConfig();

	const beats = getSceneBeats("crucibleProof");
	const [b1, b2, b3] = beats;

	// Beat 1: Drag-and-drop aegis-receipt.json from top-left tray into DROP RECEIPT
	const pickupFrame = b1.localStartFrame + 56;
	const hoverStartFrame = b1.localStartFrame + 98;
	const dropFrame = b1.localStartFrame + 160;
	const cursorExitFrame = b1.localStartFrame + 236;

	const isDragging = frame >= pickupFrame && frame < dropFrame;
	const isHoveringDrop = frame >= hoverStartFrame && frame < dropFrame;
	const isIngested = frame >= dropFrame;

	// Beat 2: SVG stroke-dashoffset chain beam shoots d_1 -> d_2 -> d_3 -> d_4
	const beamStart = b2.localStartFrame + 20;
	const beamEnd = b2.localStartFrame + 190;
	const chainValidFrame = b2.localStartFrame + 200;

	const beamProgress = interpolate(frame, [beamStart, beamEnd], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const beamDashOffset = 1000 * (1 - beamProgress);

	const badgeSpring = spring({
		frame: Math.max(0, frame - chainValidFrame),
		fps,
		config: SPRINGS.heavy,
	});
	const badgeOpacity = interpolate(
		frame,
		[chainValidFrame, chainValidFrame + 18],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const badgeScale = interpolate(badgeSpring, [0, 1], [0.92, 1], {
		easing: EASINGS.tactileOvershoot,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 3: Verified Telemetry odometers roll up smoothly to verified repo truth
	const odomStart = b3.localStartFrame + 12;
	const odomEnd = b3.localStartFrame + 150;
	const testsCount = Math.round(
		interpolate(frame, [odomStart, odomEnd], [0, 2943], {
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		}),
	);
	const slicesCount = Math.round(
		interpolate(frame, [odomStart + 12, odomEnd], [0, 48], {
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		}),
	);
	const filesCount = Math.round(
		interpolate(frame, [odomStart + 18, odomEnd], [0, 46], {
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		}),
	);
	const formattedTests = testsCount.toLocaleString("en-US");

	// Console panel entrance & Beat 3 highlight pulse
	const consoleSpring = spring({
		frame: Math.max(0, frame - 24),
		fps,
		config: SPRINGS.crisp,
	});
	const loopbackHighlight = interpolate(
		frame,
		[b3.localStartFrame, b3.localStartFrame + 30],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	// Drop zone settle spring on release
	const dropSnapSpring = spring({
		frame: Math.max(0, frame - dropFrame),
		fps,
		config: SPRINGS.crisp,
	});
	const dropSnapScale = isIngested
		? interpolate(dropSnapSpring, [0, 1], [0.97, 1], {
				easing: EASINGS.tactileOvershoot,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			})
		: 1;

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

	const isVerified = frame >= chainValidFrame;
	const ingestQueueProgress = interpolate(
		frame,
		[dropFrame + 24, b2.localStartFrame - 12],
		[0, 100],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const ed25519VerifyPct = interpolate(
		frame,
		[chainValidFrame + 36, b2.localEndFrame - 24],
		[0, 100],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const telemetryVerifyOpacity = interpolate(
		frame,
		[odomEnd + 28, odomEnd + 64],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	// Deterministic drag-and-drop cursor coordinates aligned to Left Column tray -> DROP RECEIPT
	const cursorWaypoints: readonly CursorWaypoint[] = [
		{ frame: b1.localStartFrame + 16, x: 420, y: 260 },
		{ frame: pickupFrame, x: 248, y: 342, click: true },
		{ frame: dropFrame - 18, x: 582, y: 432 },
		{ frame: dropFrame, x: 582, y: 432, click: true },
		{ frame: cursorExitFrame - 12, x: 760, y: 480 },
	];

	return (
		<AbsoluteFill style={{ backgroundColor: COLORS.ground }}>
			<PolarityWipe durationFrames={22} origin="50% 50%">
				<StageFrame
					polarity="light"
					accentColor={isVerified ? LIGHT_COLORS.clean : LIGHT_COLORS.accent}
					secondaryGlowColor={LIGHT_COLORS.accent}
				>
					<AbsoluteFill
						style={{
							padding: "76px 96px",
							display: "flex",
							flexDirection: "column",
							justifyContent: "space-between",
							gap: 20,
							transform: `scale(${exitScale.toFixed(4)})`,
							opacity: exitOpacity,
							filter:
								exitBlur > 0.15 ? `blur(${exitBlur.toFixed(2)}px)` : undefined,
						}}
					>
						{/* Crisp Light Editorial Header */}
						<div
							style={{
								display: "flex",
								justifyContent: "space-between",
								alignItems: "flex-end",
								gap: 24,
							}}
						>
							<div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
								<div
									style={{
										display: "flex",
										alignItems: "center",
										gap: 14,
										opacity: interpolate(frame, [6, 22], [0, 1], {
											easing: EASINGS.snappyDecel,
											extrapolateLeft: "clamp",
											extrapolateRight: "clamp",
										}),
									}}
								>
									<AegisIcons.Shield size={22} color={LIGHT_COLORS.clean} />
									<span
										style={{
											fontFamily: FONTS.mono,
											fontSize: 18,
											fontWeight: 700,
											letterSpacing: "0.05em",
											color: LIGHT_COLORS.clean,
										}}
									>
										{"apps/crucible · connect-src 'none'"}
									</span>
									<span style={{ color: LIGHT_COLORS.border }}>|</span>
									<span
										style={{
											fontFamily: FONTS.mono,
											fontSize: 18,
											fontWeight: 700,
											letterSpacing: "0.05em",
											color: LIGHT_COLORS.accent,
										}}
									>
										{"apps/console · 127.0.0.1:4318"}
									</span>
								</div>

								<StaggerText
									text="Offline Browser Crucible & Loopback Console"
									startFrame={8}
									weight="heavy"
									style={{
										fontFamily: FONTS.display,
										fontSize: 46,
										fontWeight: 700,
										letterSpacing: "-0.02em",
										lineHeight: 1.1,
										color: LIGHT_COLORS.text,
									}}
								/>
							</div>

							<div
								style={{
									padding: "10px 18px",
									borderRadius: 12,
									backgroundColor: LIGHT_COLORS.surface,
									border: `1.5px solid ${LIGHT_COLORS.accent}66`,
									fontFamily: FONTS.mono,
									fontSize: 19,
									color: LIGHT_COLORS.accent,
									fontWeight: 700,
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
								gridTemplateColumns: "1.14fr 0.86fr",
								gap: 28,
								flex: 1,
								alignItems: "stretch",
							}}
						>
							{/* LEFT COLUMN: Offline Browser Crucible */}
							<SpecularCard
								polarity="light"
								accentColor={
									isVerified ? LIGHT_COLORS.clean : LIGHT_COLORS.accent
								}
								borderColor={
									isVerified ? `${LIGHT_COLORS.clean}99` : LIGHT_COLORS.border
								}
								padding={24}
								sweepDelay={16}
								style={{
									display: "flex",
									flexDirection: "column",
									justifyContent: "space-between",
								}}
							>
								<div>
									{/* Crucible Header */}
									<div
										style={{
											display: "flex",
											justifyContent: "space-between",
											alignItems: "center",
											paddingBottom: 12,
											marginBottom: 14,
											borderBottom: `1px solid ${LIGHT_COLORS.border}`,
										}}
									>
										<div>
											<div
												style={{
													fontFamily: FONTS.mono,
													fontSize: 18,
													color: LIGHT_COLORS.accent,
													fontWeight: 700,
												}}
											>
												{"apps/crucible // ZERO-NETWORK VERIFIER"}
											</div>
											<div
												style={{
													fontFamily: FONTS.display,
													fontSize: 28,
													fontWeight: 700,
													color: LIGHT_COLORS.text,
												}}
											>
												WebCrypto Ed25519 Receipt Audit
											</div>
										</div>

										<div
											style={{
												padding: "7px 14px",
												borderRadius: 10,
												backgroundColor: LIGHT_COLORS.ground,
												border: `1px solid ${LIGHT_COLORS.border}`,
												fontFamily: FONTS.mono,
												fontSize: 18,
												color: LIGHT_COLORS.textMuted,
												fontWeight: 600,
											}}
										>
											connect-src &apos;none&apos;
										</div>
									</div>

									{/* Top-Left Receipt Chip Tray */}
									<div
										style={{
											height: 52,
											display: "flex",
											alignItems: "center",
											justifyContent: "space-between",
											marginBottom: 12,
										}}
									>
										<div
											style={{
												padding: "8px 16px",
												borderRadius: 10,
												backgroundColor: LIGHT_COLORS.ground,
												border: `1.5px solid ${frame >= pickupFrame ? LIGHT_COLORS.border : LIGHT_COLORS.accent}`,
												opacity: frame >= pickupFrame ? 0.35 : 1,
												display: "flex",
												alignItems: "center",
												gap: 10,
												fontFamily: FONTS.mono,
												fontSize: 18,
												fontWeight: 700,
												color: LIGHT_COLORS.text,
											}}
										>
											<AegisIcons.FileCode
												size={18}
												color={LIGHT_COLORS.accent}
											/>
											<span>aegis-receipt.json</span>
										</div>

										<span
											style={{
												fontFamily: FONTS.mono,
												fontSize: 17,
												color: LIGHT_COLORS.textMuted,
											}}
										>
											d_i = SHA256(d_&#123;i-1&#125; || JCS(e_i))
										</span>
									</div>

									{/* DROP RECEIPT Zone */}
									<div
										style={{
											height: 88,
											padding: "0 20px",
											borderRadius: 14,
											border: `2px dashed ${
												isIngested
													? LIGHT_COLORS.clean
													: isHoveringDrop
														? LIGHT_COLORS.accent
														: LIGHT_COLORS.border
											}`,
											backgroundColor: isIngested
												? `${LIGHT_COLORS.clean}10`
												: isHoveringDrop
													? `${LIGHT_COLORS.accent}12`
													: LIGHT_COLORS.ground,
											boxShadow: isHoveringDrop
												? `0 0 24px -6px ${LIGHT_COLORS.accentGlow}`
												: undefined,
											transform: `scale(${dropSnapScale.toFixed(4)})`,
											display: "flex",
											alignItems: "center",
											justifyContent: "space-between",
											marginBottom: 18,
										}}
									>
										<div
											style={{
												display: "flex",
												alignItems: "center",
												gap: 14,
											}}
										>
											<AegisIcons.FileCode
												size={26}
												color={
													isIngested
														? LIGHT_COLORS.clean
														: isHoveringDrop
															? LIGHT_COLORS.accent
															: LIGHT_COLORS.textMuted
												}
											/>
											<div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 20,
														fontWeight: 700,
														color: LIGHT_COLORS.text,
													}}
												>
													{isIngested
														? "aegis-receipt.json"
														: "DROP RECEIPT HERE"}
												</div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 17,
														color: LIGHT_COLORS.textMuted,
													}}
												>
													{isIngested
														? "Pinned Key: ed25519:aegis-root-v1 · 0 network calls"
														: "Offline FileReader + WebCrypto SHA-256"}
												</div>
											</div>
										</div>

										<span
											style={{
												padding: "6px 14px",
												borderRadius: 999,
												backgroundColor: isIngested
													? `${LIGHT_COLORS.clean}1E`
													: LIGHT_COLORS.surface,
												border: `1px solid ${isIngested ? LIGHT_COLORS.clean : LIGHT_COLORS.border}`,
												fontFamily: FONTS.mono,
												fontSize: 18,
												fontWeight: 700,
												color: isIngested
													? LIGHT_COLORS.clean
													: isHoveringDrop
														? LIGHT_COLORS.accent
														: LIGHT_COLORS.textMuted,
											}}
										>
											{isIngested ? "INGESTED · 4 EVENTS" : "DROP RECEIPT"}
										</span>
									</div>

									{isIngested && frame < beamStart ? (
										<div
											style={{
												marginTop: -10,
												marginBottom: 14,
												display: "flex",
												alignItems: "center",
												gap: 10,
												fontFamily: FONTS.mono,
												fontSize: 15,
												color: LIGHT_COLORS.textMuted,
											}}
										>
											<span>PARSING_JCS</span>
											<div
												style={{
													flex: 1,
													height: 4,
													borderRadius: 999,
													backgroundColor: LIGHT_COLORS.ground,
													overflow: "hidden",
												}}
											>
												<div
													style={{
														width: `${ingestQueueProgress.toFixed(1)}%`,
														height: "100%",
														backgroundColor: LIGHT_COLORS.accent,
													}}
												/>
											</div>
											<span>4 LINKS</span>
										</div>
									) : null}

									{/* Sequential d_1 -> d_2 -> d_3 -> d_4 Grid + Animated SVG Chain Beam */}
									<div style={{ position: "relative" }}>
										<svg
											width="100%"
											height="100%"
											viewBox="0 0 880 184"
											preserveAspectRatio="none"
											style={{
												position: "absolute",
												inset: 0,
												pointerEvents: "none",
												zIndex: 0,
											}}
										>
											<title>SHA-256 Hash Chain Beam</title>
											{/* Track Rail */}
											<path
												d="M 215 44 L 665 44 L 665 140 L 215 140"
												fill="none"
												stroke={LIGHT_COLORS.border}
												strokeWidth="4"
												strokeLinecap="round"
												strokeLinejoin="round"
											/>
											{/* Animated Emerald Chain Beam */}
											<path
												d="M 215 44 L 665 44 L 665 140 L 215 140"
												fill="none"
												stroke={LIGHT_COLORS.clean}
												strokeWidth="5"
												strokeLinecap="round"
												strokeLinejoin="round"
												pathLength={1000}
												strokeDasharray="1000"
												strokeDashoffset={beamDashOffset}
												opacity={beamProgress > 0.01 ? 0.9 : 0}
											/>
										</svg>

										<div
											style={{
												position: "relative",
												zIndex: 1,
												display: "grid",
												gridTemplateColumns: "1fr 1fr",
												gap: 14,
											}}
										>
											{/* Render in serpentine order visually: d_1, d_2 on top; d_4, d_3 on bottom so beam flows d_1->d_2->d_3->d_4 */}
											{[
												CHAIN_LINKS[0],
												CHAIN_LINKS[1],
												CHAIN_LINKS[3],
												CHAIN_LINKS[2],
											].map((link) => {
												const activateAt =
													b2.localStartFrame + link.offsetFromB2;
												const active = frame >= activateAt;
												const linkSpring = spring({
													frame: Math.max(0, frame - activateAt),
													fps,
													config: SPRINGS.crisp,
												});
												const linkOpacity = active
													? interpolate(
															frame,
															[activateAt, activateAt + 14],
															[0.45, 1],
															{
																easing: EASINGS.snappyDecel,
																extrapolateLeft: "clamp",
																extrapolateRight: "clamp",
															},
														)
													: 0.48;
												const linkScale = active
													? interpolate(linkSpring, [0, 1], [0.95, 1], {
															easing: EASINGS.tactileOvershoot,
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
															padding: "13px 16px",
															borderRadius: 12,
															backgroundColor: active
																? LIGHT_COLORS.surface
																: LIGHT_COLORS.surfaceElevated,
															border: `1.5px solid ${active ? LIGHT_COLORS.clean : LIGHT_COLORS.border}`,
															boxShadow: active
																? `0 8px 20px -10px ${LIGHT_COLORS.cleanGlow}`
																: undefined,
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
																fontSize: 18,
																fontWeight: 700,
															}}
														>
															<span
																style={{
																	color: active
																		? LIGHT_COLORS.clean
																		: LIGHT_COLORS.textMuted,
																}}
															>
																{link.label} -&gt; {link.digest}
															</span>
															{active ? (
																<AegisIcons.CheckCircle
																	size={20}
																	color={LIGHT_COLORS.clean}
																/>
															) : null}
														</div>
														<div
															style={{
																fontFamily: FONTS.mono,
																fontSize: 18,
																color: LIGHT_COLORS.text,
															}}
														>
															{link.eventName}
														</div>
													</div>
												);
											})}
										</div>
									</div>
								</div>

								{/* Beat 2: SIGNATURE_AND_CHAIN_VALID Emerald Card + NOT_EXTERNALLY_ANCHORED */}
								<div
									style={{
										marginTop: 14,
										opacity: badgeOpacity,
										transform: `scale(${badgeScale.toFixed(4)})`,
										padding: "16px 20px",
										borderRadius: 14,
										backgroundColor: `${LIGHT_COLORS.clean}16`,
										border: `2px solid ${LIGHT_COLORS.clean}`,
										boxShadow: `0 12px 30px -12px ${LIGHT_COLORS.cleanGlow}`,
										display: "flex",
										alignItems: "center",
										justifyContent: "space-between",
										gap: 14,
									}}
								>
									<div
										style={{ display: "flex", alignItems: "center", gap: 12 }}
									>
										<AegisIcons.CheckCircle
											size={30}
											color={LIGHT_COLORS.clean}
										/>
										<div>
											<div
												style={{
													fontFamily: FONTS.mono,
													fontSize: 22,
													fontWeight: 800,
													color: LIGHT_COLORS.clean,
												}}
											>
												SIGNATURE_AND_CHAIN_VALID
											</div>
											<div
												style={{
													fontFamily: FONTS.mono,
													fontSize: 17,
													color: LIGHT_COLORS.text,
												}}
											>
												WebCrypto Ed25519 Pinned Key · Zero HMAC
											</div>
											<div
												style={{
													marginTop: 6,
													width: 340,
													height: 4,
													borderRadius: 999,
													backgroundColor: LIGHT_COLORS.surface,
													overflow: "hidden",
												}}
											>
												<div
													style={{
														width: `${ed25519VerifyPct.toFixed(1)}%`,
														height: "100%",
														backgroundColor: LIGHT_COLORS.clean,
													}}
												/>
											</div>
										</div>
									</div>

									<div
										style={{
											padding: "8px 12px",
											borderRadius: 8,
											backgroundColor: LIGHT_COLORS.surface,
											border: `1.5px solid ${LIGHT_COLORS.tainted}`,
											fontFamily: FONTS.mono,
											fontSize: 16,
											fontWeight: 700,
											color: LIGHT_COLORS.tainted,
											whiteSpace: "nowrap",
										}}
									>
										NOT_EXTERNALLY_ANCHORED
									</div>
								</div>
							</SpecularCard>

							{/* RIGHT COLUMN: Authenticated Loopback Console + Verified Telemetry */}
							<div
								style={{
									display: "flex",
									flexDirection: "column",
									gap: 20,
									opacity: interpolate(consoleSpring, [0, 1], [0, 1], {
										easing: EASINGS.snappyDecel,
										extrapolateLeft: "clamp",
										extrapolateRight: "clamp",
									}),
									transform: `translateY(${interpolate(consoleSpring, [0, 1], [32, 0], { easing: EASINGS.snappyDecel, extrapolateLeft: "clamp", extrapolateRight: "clamp" }).toFixed(2)}px)`,
								}}
							>
								{/* Authenticated Loopback Console Card */}
								<SpecularCard
									polarity="light"
									accentColor={
										loopbackHighlight > 0.4
											? LIGHT_COLORS.clean
											: LIGHT_COLORS.accent
									}
									borderColor={
										loopbackHighlight > 0.4
											? `${LIGHT_COLORS.clean}99`
											: `${LIGHT_COLORS.accent}66`
									}
									padding={24}
									sweepDelay={b3.localStartFrame + 8}
								>
									<div
										style={{
											display: "flex",
											justifyContent: "space-between",
											alignItems: "center",
											paddingBottom: 12,
											marginBottom: 14,
											borderBottom: `1px solid ${LIGHT_COLORS.border}`,
										}}
									>
										<div
											style={{ display: "flex", alignItems: "center", gap: 12 }}
										>
											<AegisIcons.Terminal
												size={24}
												color={LIGHT_COLORS.accent}
											/>
											<div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 18,
														color: LIGHT_COLORS.accent,
														fontWeight: 700,
													}}
												>
													{"apps/console // LOOPBACK UI"}
												</div>
												<div
													style={{
														fontFamily: FONTS.display,
														fontSize: 28,
														fontWeight: 700,
														color: LIGHT_COLORS.text,
														...FONTS.tabularNums,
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
												backgroundColor: `${LIGHT_COLORS.clean}1E`,
												border: `1.5px solid ${LIGHT_COLORS.clean}`,
												fontFamily: FONTS.mono,
												fontSize: 17,
												fontWeight: 700,
												color: LIGHT_COLORS.clean,
											}}
										>
											AUTHENTICATED
										</span>
									</div>

									<div
										style={{
											display: "flex",
											flexDirection: "column",
											gap: 10,
											fontFamily: FONTS.mono,
											fontSize: 18,
										}}
									>
										<div
											style={{
												display: "flex",
												justifyContent: "space-between",
												padding: "9px 14px",
												borderRadius: 10,
												backgroundColor: LIGHT_COLORS.ground,
											}}
										>
											<span style={{ color: LIGHT_COLORS.textMuted }}>
												Control Auth
											</span>
											<span
												style={{ color: LIGHT_COLORS.text, fontWeight: 600 }}
											>
												Bearer + Same-Origin
											</span>
										</div>
										<div
											style={{
												display: "flex",
												justifyContent: "space-between",
												padding: "9px 14px",
												borderRadius: 10,
												backgroundColor: LIGHT_COLORS.ground,
											}}
										>
											<span style={{ color: LIGHT_COLORS.textMuted }}>
												Dual-Era MCP
											</span>
											<span
												style={{ color: LIGHT_COLORS.accent, fontWeight: 600 }}
											>
												2026-07-28 + 2025-11-25
											</span>
										</div>
										<div
											style={{
												display: "flex",
												justifyContent: "space-between",
												padding: "9px 14px",
												borderRadius: 10,
												backgroundColor: LIGHT_COLORS.ground,
											}}
										>
											<span style={{ color: LIGHT_COLORS.textMuted }}>
												Approval Queue
											</span>
											<span
												style={{ color: LIGHT_COLORS.clean, fontWeight: 600 }}
											>
												1-Shot Nonce Enforced
											</span>
										</div>
									</div>
								</SpecularCard>

								{/* Beat 3: Verified Telemetry Odometer Cards */}
								<SpecularCard
									polarity="light"
									accentColor={LIGHT_COLORS.clean}
									borderColor={`${LIGHT_COLORS.clean}77`}
									padding={24}
									sweepDelay={b3.localStartFrame + 24}
									style={{ flex: 1, display: "flex", flexDirection: "column" }}
								>
									<div
										style={{
											fontFamily: FONTS.mono,
											fontSize: 18,
											fontWeight: 700,
											color: LIGHT_COLORS.clean,
											marginBottom: 14,
										}}
									>
										VERIFIED TELEMETRY
									</div>

									<div
										style={{
											display: "grid",
											gridTemplateColumns: "1fr 1fr",
											gap: 14,
											flex: 1,
										}}
									>
										<div
											style={{
												padding: "14px 16px",
												borderRadius: 12,
												backgroundColor: LIGHT_COLORS.ground,
												border: `1px solid ${LIGHT_COLORS.border}`,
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
													color: LIGHT_COLORS.text,
													...FONTS.tabularNums,
												}}
											>
												{formattedTests}
											</div>
											<div
												style={{
													fontFamily: FONTS.body,
													fontSize: 18,
													color: LIGHT_COLORS.textMuted,
													fontWeight: 600,
												}}
											>
												Unit Tests Passing ({filesCount} files)
											</div>
										</div>

										<div
											style={{
												padding: "14px 16px",
												borderRadius: 12,
												backgroundColor: LIGHT_COLORS.ground,
												border: `1px solid ${LIGHT_COLORS.border}`,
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
													color: LIGHT_COLORS.clean,
													...FONTS.tabularNums,
												}}
											>
												{slicesCount}/48
											</div>
											<div
												style={{
													fontFamily: FONTS.body,
													fontSize: 18,
													color: LIGHT_COLORS.textMuted,
													fontWeight: 600,
												}}
											>
												Core Slices (52/52 w/ demo)
											</div>
										</div>

										<div
											style={{
												gridColumn: "1 / -1",
												padding: "14px 18px",
												borderRadius: 12,
												backgroundColor: `${LIGHT_COLORS.accent}12`,
												border: `1.5px solid ${LIGHT_COLORS.accent}66`,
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
														color: LIGHT_COLORS.accent,
														...FONTS.tabularNums,
													}}
												>
													$0
												</div>
												<div
													style={{
														fontFamily: FONTS.body,
														fontSize: 18,
														color: LIGHT_COLORS.textMuted,
														fontWeight: 600,
													}}
												>
													Cloud Infrastructure Cost (Local Workstation)
												</div>
												<div
													style={{
														marginTop: 4,
														opacity: telemetryVerifyOpacity,
														fontFamily: FONTS.mono,
														fontSize: 15,
														fontWeight: 700,
														color: LIGHT_COLORS.clean,
													}}
												>
													127.0.0.1:4318 · 0 REMOTE EGRESS
												</div>
											</div>
											<AegisIcons.Lock size={28} color={LIGHT_COLORS.accent} />
										</div>
									</div>
								</SpecularCard>
							</div>
						</div>
					</AbsoluteFill>

					{/* Drag-and-Drop Virtual Actor Cursor */}
					<AnimatedCursor
						waypoints={cursorWaypoints}
						enterFrame={b1.localStartFrame + 16}
						exitFrame={cursorExitFrame}
						accentColor={LIGHT_COLORS.accent}
						dragBadge={{
							label: "aegis-receipt.json",
							visible: isDragging,
							polarity: "light",
						}}
					/>

					<HudOverlay
						polarity="light"
						sceneIndex={SCENES.crucibleProof.index}
						sceneTitle={SCENES.crucibleProof.title}
						globalStartFrame={SCENES.crucibleProof.start}
						accentColor={isVerified ? LIGHT_COLORS.clean : LIGHT_COLORS.accent}
						statusTag={
							isVerified
								? "CRUCIBLE // SIGNATURE_AND_CHAIN_VALID"
								: "VERIFIER // SHA256_CHAIN_AUDIT"
						}
					/>
				</StageFrame>
			</PolarityWipe>
		</AbsoluteFill>
	);
};
