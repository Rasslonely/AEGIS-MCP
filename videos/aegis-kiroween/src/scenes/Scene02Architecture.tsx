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
	PolarityWipe,
	SpecularCard,
	StageFrame,
	StaggerText,
} from "../MotionKit";
import {
	COLORS,
	EASINGS,
	FONTS,
	LIGHT_COLORS,
	SCENES,
	SPRINGS,
} from "../theme";
import { getSceneBeats } from "../voiceover-map";

interface SlabGateSpec {
	readonly index: string;
	readonly title: string;
	readonly slabLabel: string;
	readonly specToken: string;
	readonly summary: string;
	readonly detailRows: readonly {
		readonly key: string;
		readonly value: string;
	}[];
	readonly zOffset: number;
}

const SLAB_GATES: readonly SlabGateSpec[] = [
	{
		index: "01",
		title: "Pinned Bootstrap",
		slabLabel: "01 Pinned Bootstrap",
		specToken: "shell: false",
		summary: "STDIO child spawn pinned to verified binary digest",
		detailRows: [
			{ key: "EXECUTION", value: "shell: false (direct argv)" },
			{ key: "ENVIRONMENT", value: "Scrubbed PATH + zero secret leak" },
			{ key: "TRUST ROOT", value: "Local Ed25519 manifest pin" },
		],
		zOffset: 220,
	},
	{
		index: "02",
		title: "Dual-Era 2026 / 2025",
		slabLabel: "02 Dual-Era 2026/2025",
		specToken: "Mcp-Method / Mcp-Name",
		summary: "Parity bridge across Streamable HTTP & legacy STDIO",
		detailRows: [
			{ key: "HEADERS", value: "Mcp-Method / Mcp-Name normalized" },
			{ key: "TRANSPORT", value: "2026 Streamable + 2025 SSE/STDIO" },
			{ key: "FRAMING", value: "Deterministic JSON-RPC 2.0" },
		],
		zOffset: 110,
	},
	{
		index: "03",
		title: "RFC 8785 & UTR #39",
		slabLabel: "03 RFC 8785 & UTR #39",
		specToken: "JCS + Depth<=16",
		summary: "Canonical JSON digest & confusable homoglyph rejection",
		detailRows: [
			{ key: "CANONICAL", value: "RFC 8785 JCS + Depth<=16 guard" },
			{ key: "UNICODE", value: "UTR #39 skeleton + ZWSP strip" },
			{ key: "ISOLATION", value: "Bounded schema worker pool" },
		],
		zOffset: 0,
	},
	{
		index: "04",
		title: "Monotonic Policy",
		slabLabel: "04 Monotonic Policy",
		specToken: "C_eff = C_prof ∩ C_srv",
		summary: "Escalate-only taint lattice with default-deny sink lock",
		detailRows: [
			{ key: "LATTICE", value: "C_eff = C_prof ∩ C_srv" },
			{ key: "TAINT", value: "CLEAN -> TAINTED_EXTERNAL (irreversible)" },
			{ key: "SINK RULE", value: "DENY (-32003) without 1-shot nonce" },
		],
		zOffset: -110,
	},
	{
		index: "05",
		title: "Ed25519 Ledger",
		slabLabel: "05 Ed25519 Ledger",
		specToken: "HMAC + Ed25519",
		summary: "Dual-tier hash-chained forensic receipt & checkpoint seal",
		detailRows: [
			{ key: "CHAIN", value: "Internal HMAC + Public SHA-256" },
			{ key: "SIGNATURE", value: "Ed25519 offline verifiable seal" },
			{ key: "RUNTIME", value: "$0 Local Workstation Storage" },
		],
		zOffset: -220,
	},
] as const;

export const Scene02Architecture: React.FC = () => {
	const frame = useCurrentFrame();
	const { fps } = useVideoConfig();
	const [b1, b2, b3] = getSceneBeats("architecture");

	const b1Start = b1.localStartFrame;
	const b2Start = b2.localStartFrame;
	const b2End = b2.localEndFrame;
	const b3Start = b3.localStartFrame;
	const b3End = b3.localEndFrame;

	// Gate activation schedule mapped dynamically across Beat 2
	const b2Span = Math.max(100, b2End - b2Start);
	const gateStep = Math.floor((b2Span - 90) / SLAB_GATES.length);
	const gateActivateFrames = SLAB_GATES.map(
		(_, idx) => b2Start + 36 + idx * gateStep,
	);

	// Subtle continuous 3D isometric orbit so slabs stay alive
	const isoTiltX = interpolate(frame, [b1Start, b3End], [49.5, 46.5], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const isoRotZ = interpolate(frame, [b1Start, b3End], [-30, -26], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 1: Proxy anchor badge drops into place above Slab 01
	const proxySpring = spring({
		frame: Math.max(0, frame - (b1Start + 92)),
		fps,
		config: SPRINGS.heavy,
	});
	const proxyOpacity = interpolate(
		frame,
		[b1Start + 90, b1Start + 112],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const proxyDropY = interpolate(proxySpring, [0, 1], [-36, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 2: Energy packet descends vertically straight through the center (0, 0, z) of all 5 slabs
	const packetActive = frame >= b2Start && frame <= b3End;
	const packetZ = ((): number => {
		if (frame < b2Start) {
			return 295;
		}
		if (frame < gateActivateFrames[0]) {
			const t = interpolate(frame, [b2Start, gateActivateFrames[0]], [0, 1], {
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			});
			return interpolate(t, [0, 1], [295, SLAB_GATES[0].zOffset], {
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			});
		}
		for (let i = 0; i < SLAB_GATES.length - 1; i++) {
			const curStart = gateActivateFrames[i];
			const nextStart = gateActivateFrames[i + 1];
			const dwellEnd = curStart + 36;
			if (frame <= dwellEnd) {
				return SLAB_GATES[i].zOffset;
			}
			if (frame <= nextStart) {
				const t = interpolate(frame, [dwellEnd, nextStart], [0, 1], {
					easing: EASINGS.snappyDecel,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				});
				return interpolate(
					t,
					[0, 1],
					[SLAB_GATES[i].zOffset, SLAB_GATES[i + 1].zOffset],
					{
						easing: EASINGS.snappyDecel,
						extrapolateLeft: "clamp",
						extrapolateRight: "clamp",
					},
				);
			}
		}
		return SLAB_GATES[SLAB_GATES.length - 1].zOffset;
	})();

	// Determine active gate index for Inspector panel
	let activeGateIdx = 0;
	for (let i = 0; i < gateActivateFrames.length; i++) {
		if (frame >= gateActivateFrames[i]) {
			activeGateIdx = i;
		}
	}
	const activeGate = SLAB_GATES[activeGateIdx];
	const activeGateTrigger = gateActivateFrames[activeGateIdx];

	// Gate Inspector card transition pulse on each gate switch
	const inspectorShift = spring({
		frame: Math.max(0, frame - activeGateTrigger),
		fps,
		config: SPRINGS.crisp,
	});
	const inspectorSlideY =
		frame >= b2Start
			? interpolate(inspectorShift, [0, 1], [18, 0], {
					easing: EASINGS.snappyDecel,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				})
			: 0;

	// Beat 3: ATTESTED & SEALED emerald banner
	const isSealed = frame >= b3Start + 40;
	const sealSpring = spring({
		frame: Math.max(0, frame - (b3Start + 42)),
		fps,
		config: SPRINGS.heavy,
	});
	const sealOpacity = interpolate(frame, [b3Start + 40, b3Start + 64], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const sealY = interpolate(sealSpring, [0, 1], [28, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Living center beam pulse during Beat 2 & Beat 3
	const beamGlowPulse = 0.65 + 0.35 * Math.sin(frame * 0.16);
	const tiltRad = (isoTiltX * Math.PI) / 180;
	const projectCenterZ = (z: number): number => {
		const y3d = -z * Math.sin(tiltRad);
		const z3d = z * Math.cos(tiltRad);
		return y3d * (1400 / (1400 - z3d));
	};
	const stackPivotX = 390;
	const stackPivotY = 395;
	const beamStartY = stackPivotY + projectCenterZ(285);
	const packetScreenY = stackPivotY + projectCenterZ(packetZ);
	const beamEndY = stackPivotY + projectCenterZ(-220);

	return (
		<AbsoluteFill style={{ backgroundColor: COLORS.ground }}>
			<PolarityWipe durationFrames={22} origin="50% 50%">
				<StageFrame
					polarity="light"
					accentColor={isSealed ? LIGHT_COLORS.clean : LIGHT_COLORS.accent}
					secondaryGlowColor={LIGHT_COLORS.clean}
				>
					<CutTheCurve disableEnter={true} exitTravel={230} exitDuration={18}>
						<AbsoluteFill
							style={{
								padding: "78px 132px 76px",
								display: "flex",
								flexDirection: "column",
							}}
						>
							{/* Top Header in crisp dark ink (#0F172A) */}
							<div
								style={{
									display: "flex",
									alignItems: "flex-end",
									justifyContent: "space-between",
									gap: 24,
								}}
							>
								<div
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
											opacity: interpolate(frame, [8, 22], [0, 1], {
												easing: EASINGS.snappyDecel,
												extrapolateLeft: "clamp",
												extrapolateRight: "clamp",
											}),
										}}
									>
										<AegisIcons.Shield
											size={22}
											color={
												isSealed ? LIGHT_COLORS.clean : LIGHT_COLORS.accent
											}
										/>
										<span
											style={{
												fontFamily: FONTS.mono,
												fontSize: 19,
												letterSpacing: "0.1em",
												color: LIGHT_COLORS.accent,
												fontWeight: 700,
											}}
										>
											{"$0 CLOUD COST // LOCAL WORKSTATION"}
										</span>
									</div>

									<StaggerText
										text="3D Isometric Glass-Box 5-Layer Pipeline"
										startFrame={10}
										weight="heavy"
										style={{
											fontFamily: FONTS.display,
											fontSize: 44,
											fontWeight: 700,
											letterSpacing: "-0.02em",
											color: LIGHT_COLORS.text,
										}}
									/>
								</div>

								{/* Right Header Telemetry Pill */}
								<div
									style={{
										opacity: interpolate(frame, [16, 30], [0, 1], {
											easing: EASINGS.snappyDecel,
											extrapolateLeft: "clamp",
											extrapolateRight: "clamp",
										}),
										padding: "10px 18px",
										borderRadius: 12,
										backgroundColor: LIGHT_COLORS.surface,
										border: `1.5px solid ${isSealed ? LIGHT_COLORS.clean : LIGHT_COLORS.border}`,
										fontFamily: FONTS.mono,
										fontSize: 16,
										fontWeight: 700,
										color: isSealed ? LIGHT_COLORS.clean : LIGHT_COLORS.text,
										display: "flex",
										alignItems: "center",
										gap: 10,
									}}
								>
									<AegisIcons.Lock
										size={18}
										color={isSealed ? LIGHT_COLORS.clean : LIGHT_COLORS.accent}
									/>
									<span>{"5-GATE LOCAL TRUST BOUNDARY"}</span>
								</div>
							</div>

							{/* Two-Zone Main Stage: Center-Left 3D Isometric Stack + Right Live Gate Inspector */}
							<div
								style={{
									position: "relative",
									flex: 1,
									marginTop: 14,
								}}
							>
								{/* CENTER-LEFT (x ~ 180..920): TRUE 3D ISOMETRIC STACK */}
								<div
									style={{
										position: "absolute",
										left: 30,
										top: 0,
										width: 780,
										height: 760,
										perspective: "1400px",
										perspectiveOrigin: "50% 48%",
									}}
								>
									{/* Proxy Ingress Anchor Badge settled directly above Slab 01 */}
									<div
										style={{
											position: "absolute",
											left: "50%",
											top: 14,
											transform: `translate(-50%, ${proxyDropY.toFixed(2)}px)`,
											opacity: proxyOpacity,
											padding: "10px 20px",
											borderRadius: 999,
											backgroundColor: "#FFFFFF",
											border: `2px solid ${LIGHT_COLORS.accent}`,
											boxShadow: "0 12px 28px -8px rgba(2, 132, 199, 0.28)",
											fontFamily: FONTS.mono,
											fontSize: 17,
											fontWeight: 700,
											color: LIGHT_COLORS.text,
											display: "flex",
											alignItems: "center",
											gap: 10,
											whiteSpace: "nowrap",
											zIndex: 70,
										}}
									>
										<AegisIcons.CpuNode size={20} color={LIGHT_COLORS.accent} />
										<span>Single Multiplexing Proxy</span>
									</div>

									{/* 3D Isometric Pivot at center of left zone */}
									<div
										style={{
											position: "absolute",
											left: "50%",
											top: "52%",
											width: 0,
											height: 0,
											transformStyle: "preserve-3d",
											transform: `rotateX(${isoTiltX.toFixed(2)}deg) rotateZ(${isoRotZ.toFixed(2)}deg)`,
										}}
									>
										{/* 5 Frosted-Glass 3D Slabs stacked along Z (+220, +110, 0, -110, -220) */}
										{SLAB_GATES.map((slab, idx) => {
											const staggerDelay = b1Start + 16 + idx * 14;
											const slabSpring = spring({
												frame: Math.max(0, frame - staggerDelay),
												fps,
												config: SPRINGS.crisp,
											});
											const slabOpacity = interpolate(
												frame,
												[staggerDelay, staggerDelay + 16],
												[0, 1],
												{
													easing: EASINGS.snappyDecel,
													extrapolateLeft: "clamp",
													extrapolateRight: "clamp",
												},
											);
											const zEnter = interpolate(
												slabSpring,
												[0, 1],
												[slab.zOffset + 120, slab.zOffset],
												{
													easing: EASINGS.snappyDecel,
													extrapolateLeft: "clamp",
													extrapolateRight: "clamp",
												},
											);

											const actFrame = gateActivateFrames[idx];
											const isLit = frame >= actFrame;
											const isCurrent =
												frame >= b2Start && activeGateIdx === idx && !isSealed;

											// Expanding emerald ripple ring when packet hits center core
											const rippleDt = frame - actFrame;
											const rippleProgress =
												rippleDt >= 0 && rippleDt <= 52
													? interpolate(rippleDt, [0, 52], [0, 1], {
															easing: EASINGS.snappyDecel,
															extrapolateLeft: "clamp",
															extrapolateRight: "clamp",
														})
													: 0;
											const rippleOpacity =
												rippleDt >= 0 && rippleDt <= 52
													? interpolate(rippleDt, [0, 8, 52], [0, 0.92, 0], {
															easing: EASINGS.snappyDecel,
															extrapolateLeft: "clamp",
															extrapolateRight: "clamp",
														})
													: 0;

											const slabColor = isSealed
												? LIGHT_COLORS.clean
												: isLit
													? LIGHT_COLORS.accent
													: "#94A3B8";

											const slabW = 310;
											const slabH = 310;

											return (
												<div
													key={slab.index}
													style={{
														position: "absolute",
														left: -slabW / 2,
														top: -slabH / 2,
														width: slabW,
														height: slabH,
														transformStyle: "preserve-3d",
														transform: `translate3d(0, 0, ${zEnter.toFixed(2)}px)`,
														opacity: slabOpacity,
													}}
												>
													{/* Subtle bottom thickness rim via translateZ */}
													<div
														style={{
															position: "absolute",
															inset: 0,
															borderRadius: 22,
															transform: "translateZ(-10px)",
															backgroundColor: isLit
																? `${slabColor}33`
																: "rgba(148, 163, 184, 0.35)",
															border: `1.5px solid ${isLit ? slabColor : "#CBD5E1"}`,
															boxShadow:
																"0 22px 40px -16px rgba(15, 23, 42, 0.16)",
														}}
													/>

													{/* Frosted Glass Top Face */}
													<div
														style={{
															position: "absolute",
															inset: 0,
															borderRadius: 22,
															backgroundColor: isCurrent
																? "rgba(255, 255, 255, 0.72)"
																: "rgba(255, 255, 255, 0.54)",
															backdropFilter: "blur(6px)",
															border: `2px solid ${isLit ? slabColor : "#CBD5E1"}`,
															boxShadow: isLit
																? `inset 0 1px 0 rgba(255,255,255,0.95), 0 0 28px -8px ${slabColor}66`
																: "inset 0 1px 0 rgba(255,255,255,0.9)",
															display: "flex",
															alignItems: "center",
															justifyContent: "center",
														}}
													>
														{/* Center Target Core Aperture (where cyan packet pierces!) */}
														<div
															style={{
																width: 66,
																height: 66,
																borderRadius: "50%",
																backgroundColor: isLit
																	? `${LIGHT_COLORS.clean}14`
																	: "rgba(226, 232, 240, 0.35)",
																border: `2.5px solid ${isLit ? LIGHT_COLORS.clean : "#94A3B8"}`,
																boxShadow: isLit
																	? `0 0 22px ${LIGHT_COLORS.cleanGlow}`
																	: undefined,
																display: "flex",
																alignItems: "center",
																justifyContent: "center",
															}}
														>
															<div
																style={{
																	width: 16,
																	height: 16,
																	borderRadius: "50%",
																	backgroundColor: isLit
																		? LIGHT_COLORS.clean
																		: "#94A3B8",
																}}
															/>
														</div>

														{/* Expanding Emerald Ripple Ring */}
														{rippleOpacity > 0.01 ? (
															<div
																style={{
																	position: "absolute",
																	left: "50%",
																	top: "50%",
																	width: 66 + rippleProgress * 170,
																	height: 66 + rippleProgress * 170,
																	transform: "translate(-50%, -50%)",
																	borderRadius: "50%",
																	border: `3px solid ${LIGHT_COLORS.clean}`,
																	opacity: rippleOpacity,
																	pointerEvents: "none",
																}}
															/>
														) : null}

														{/* Front-Corner Slab Label (cleanly away from center core) */}
														<div
															style={{
																position: "absolute",
																left: 16,
																bottom: 14,
																padding: "5px 11px",
																borderRadius: 8,
																backgroundColor: isLit
																	? `${slabColor}18`
																	: "rgba(241, 245, 249, 0.9)",
																border: `1px solid ${isLit ? slabColor : "#CBD5E1"}`,
																fontFamily: FONTS.mono,
																fontSize: 14,
																fontWeight: 700,
																color: LIGHT_COLORS.text,
															}}
														>
															{slab.slabLabel}
														</div>
													</div>
												</div>
											);
										})}
									</div>

									{/* Screen-Projected Center Energy Beam + Glowing Cyan Packet (tools/call) */}
									<svg
										width="780"
										height="760"
										viewBox="0 0 780 760"
										style={{
											position: "absolute",
											inset: 0,
											pointerEvents: "none",
											zIndex: 55,
										}}
									>
										<title>3D Center Axis Energy Conduit</title>
										<line
											x1={stackPivotX}
											y1={beamStartY}
											x2={stackPivotX}
											y2={beamEndY}
											stroke="#94A3B8"
											strokeWidth="2.5"
											strokeDasharray="6 6"
											opacity={0.55}
										/>
										{packetActive ? (
											<line
												x1={stackPivotX}
												y1={beamStartY}
												x2={stackPivotX}
												y2={packetScreenY}
												stroke={isSealed ? LIGHT_COLORS.clean : "#0EA5E9"}
												strokeWidth="5"
												strokeLinecap="round"
												opacity={beamGlowPulse}
											/>
										) : null}
									</svg>

									{packetActive ? (
										<div
											style={{
												position: "absolute",
												left: stackPivotX,
												top: packetScreenY,
												pointerEvents: "none",
												zIndex: 65,
											}}
										>
											<div
												style={{
													position: "absolute",
													left: -15,
													top: -15,
													width: 30,
													height: 30,
													borderRadius: "50%",
													backgroundColor: isSealed
														? LIGHT_COLORS.clean
														: "#0EA5E9",
													border: "3px solid #FFFFFF",
													boxShadow: isSealed
														? `0 0 24px 6px ${LIGHT_COLORS.cleanGlow}`
														: "0 0 26px 8px rgba(14, 165, 233, 0.65)",
												}}
											/>
											<div
												style={{
													position: "absolute",
													left: 26,
													top: -18,
													padding: "6px 14px",
													borderRadius: 999,
													backgroundColor: "#0F172A",
													border: `1.5px solid ${isSealed ? LIGHT_COLORS.clean : "#38BDF8"}`,
													fontFamily: FONTS.mono,
													fontSize: 16,
													fontWeight: 700,
													color: "#F8FAFC",
													whiteSpace: "nowrap",
													boxShadow: "0 10px 24px -6px rgba(15, 23, 42, 0.35)",
												}}
											>
												tools/call
											</div>
										</div>
									) : null}
								</div>

								{/* RIGHT SIDE (x ~ 1040..1780): SYNCHRONIZED LIVE GATE INSPECTOR */}
								<div
									style={{
										position: "absolute",
										left: 880,
										top: 26,
										right: 0,
										display: "flex",
										flexDirection: "column",
										gap: 18,
									}}
								>
									{/* Gate Progress Selector Strip */}
									<div
										style={{
											display: "flex",
											gap: 10,
											opacity: interpolate(
												frame,
												[b1Start + 40, b1Start + 64],
												[0, 1],
												{
													easing: EASINGS.snappyDecel,
													extrapolateLeft: "clamp",
													extrapolateRight: "clamp",
												},
											),
										}}
									>
										{SLAB_GATES.map((g, idx) => {
											const reached = frame >= gateActivateFrames[idx];
											const current =
												frame >= b2Start && activeGateIdx === idx && !isSealed;
											const pillColor = isSealed
												? LIGHT_COLORS.clean
												: reached
													? LIGHT_COLORS.accent
													: LIGHT_COLORS.border;

											return (
												<div
													key={g.index}
													style={{
														flex: 1,
														padding: "12px 10px",
														borderRadius: 12,
														backgroundColor: current
															? "#FFFFFF"
															: LIGHT_COLORS.surfaceElevated,
														border: `1.5px solid ${reached ? pillColor : LIGHT_COLORS.border}`,
														boxShadow: current
															? `0 10px 24px -10px ${LIGHT_COLORS.accentGlow}`
															: undefined,
														display: "flex",
														flexDirection: "column",
														alignItems: "center",
														gap: 4,
													}}
												>
													<span
														style={{
															fontFamily: FONTS.mono,
															fontSize: 15,
															fontWeight: 700,
															color: reached
																? pillColor
																: LIGHT_COLORS.textMuted,
														}}
													>
														GATE {g.index}
													</span>
													<span
														style={{
															fontFamily: FONTS.body,
															fontSize: 13,
															fontWeight: 600,
															color: reached
																? LIGHT_COLORS.text
																: LIGHT_COLORS.textMuted,
															textAlign: "center",
														}}
													>
														{g.title.split(" ")[0]}
													</span>
												</div>
											);
										})}
									</div>

									{/* Active Gate Cryptographic Detail Card */}
									<div
										style={{
											transform: `translate3d(0, ${inspectorSlideY.toFixed(2)}px, 0)`,
										}}
									>
										<SpecularCard
											polarity="light"
											accentColor={
												isSealed ? LIGHT_COLORS.clean : LIGHT_COLORS.accent
											}
											borderColor={
												isSealed
													? `${LIGHT_COLORS.clean}99`
													: `${LIGHT_COLORS.accent}88`
											}
											padding="28px 32px"
											sweepDelay={b1Start + 24}
											sweepDuration={56}
										>
											<div
												style={{
													display: "flex",
													alignItems: "center",
													justifyContent: "space-between",
													paddingBottom: 18,
													marginBottom: 20,
													borderBottom: `1px solid ${LIGHT_COLORS.border}`,
												}}
											>
												<div>
													<div
														style={{
															fontFamily: FONTS.mono,
															fontSize: 16,
															fontWeight: 700,
															color: isSealed
																? LIGHT_COLORS.clean
																: LIGHT_COLORS.accent,
															letterSpacing: "0.08em",
														}}
													>
														{frame < b2Start
															? "PIPELINE INSPECTOR // STANDBY"
															: `LIVE GATE INSPECTOR // ${activeGate.index} OF 05`}
													</div>
													<div
														style={{
															fontFamily: FONTS.display,
															fontSize: 32,
															fontWeight: 700,
															color: LIGHT_COLORS.text,
															marginTop: 4,
														}}
													>
														{activeGate.title}
													</div>
												</div>

												<div
													style={{
														padding: "8px 16px",
														borderRadius: 10,
														backgroundColor: isSealed
															? `${LIGHT_COLORS.clean}16`
															: `${LIGHT_COLORS.accent}14`,
														border: `1.5px solid ${isSealed ? LIGHT_COLORS.clean : LIGHT_COLORS.accent}`,
														fontFamily: FONTS.mono,
														fontSize: 18,
														fontWeight: 700,
														color: isSealed
															? LIGHT_COLORS.clean
															: LIGHT_COLORS.accent,
													}}
												>
													{activeGate.specToken}
												</div>
											</div>

											<div
												style={{
													fontFamily: FONTS.body,
													fontSize: 21,
													color: LIGHT_COLORS.textMuted,
													marginBottom: 20,
													lineHeight: 1.45,
												}}
											>
												{activeGate.summary}
											</div>

											<div
												style={{
													display: "flex",
													flexDirection: "column",
													gap: 12,
												}}
											>
												{activeGate.detailRows.map((row) => (
													<div
														key={row.key}
														style={{
															padding: "14px 18px",
															borderRadius: 12,
															backgroundColor: LIGHT_COLORS.ground,
															border: `1px solid ${LIGHT_COLORS.border}`,
															display: "flex",
															alignItems: "center",
															justifyContent: "space-between",
															gap: 16,
														}}
													>
														<span
															style={{
																fontFamily: FONTS.mono,
																fontSize: 16,
																fontWeight: 700,
																color: LIGHT_COLORS.textMuted,
																letterSpacing: "0.06em",
															}}
														>
															{row.key}
														</span>
														<span
															style={{
																fontFamily: FONTS.mono,
																fontSize: 18,
																fontWeight: 600,
																color: LIGHT_COLORS.text,
															}}
														>
															{row.value}
														</span>
													</div>
												))}
											</div>
										</SpecularCard>
									</div>

									{/* Beat 3: ATTESTED & SEALED Emerald Banner */}
									<div
										style={{
											opacity: sealOpacity,
											transform: `translate3d(0, ${sealY.toFixed(2)}px, 0)`,
											padding: "20px 26px",
											borderRadius: 16,
											backgroundColor: `${LIGHT_COLORS.clean}14`,
											border: `2px solid ${LIGHT_COLORS.clean}`,
											boxShadow: `0 16px 36px -14px ${LIGHT_COLORS.cleanGlow}`,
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
											<AegisIcons.Lock size={26} color={LIGHT_COLORS.clean} />
											<div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 21,
														fontWeight: 800,
														color: LIGHT_COLORS.clean,
														letterSpacing: "0.06em",
													}}
												>
													{"ATTESTED & SEALED"}
												</div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 16,
														color: LIGHT_COLORS.text,
														marginTop: 2,
													}}
												>
													HMAC + Ed25519 Dual-Tier Ledger Verified
												</div>
											</div>
										</div>

										<div
											style={{
												display: "flex",
												alignItems: "center",
												gap: 8,
												fontFamily: FONTS.mono,
												fontSize: 18,
												fontWeight: 700,
												color: LIGHT_COLORS.clean,
											}}
										>
											<AegisIcons.CheckCircle
												size={22}
												color={LIGHT_COLORS.clean}
											/>
											<span>5 / 5 PASS</span>
										</div>
									</div>
								</div>
							</div>
						</AbsoluteFill>
					</CutTheCurve>

					<HudOverlay
						sceneIndex={SCENES.architecture.index}
						sceneTitle={SCENES.architecture.title}
						globalStartFrame={SCENES.architecture.start}
						polarity="light"
						accentColor={isSealed ? LIGHT_COLORS.clean : LIGHT_COLORS.accent}
						statusTag={
							isSealed
								? "ATTESTED // ED25519_LEDGER"
								: `GATE_${activeGate.index} // GLASS_BOX`
						}
					/>
				</StageFrame>
			</PolarityWipe>
		</AbsoluteFill>
	);
};
