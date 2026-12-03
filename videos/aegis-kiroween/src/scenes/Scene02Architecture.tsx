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
	ChapterChrome,
	CutTheCurve,
	PolarityWipe,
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
			{ key: "BOUNDARY", value: "Local-First · Zero Cloud Exfil" },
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

	const b2Span = Math.max(100, b2End - b2Start);
	const gateStep = Math.floor((b2Span - 90) / SLAB_GATES.length);
	const gateActivateFrames = SLAB_GATES.map(
		(_, idx) => b2Start + 36 + idx * gateStep,
	);

	// Lively 12-degree 3D isometric orbit across the architecture reveal
	const isoTiltX = interpolate(frame, [b1Start, b3End], [54, 44], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const isoRotZ = interpolate(frame, [b1Start, b3End], [-35, -23], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 1: Proxy anchor badge drops into place above Slab 01
	const proxySpring = spring({
		frame: Math.max(0, frame - (b1Start + 78)),
		fps,
		config: SPRINGS.heavy,
	});
	const proxyOpacity = interpolate(
		frame,
		[b1Start + 76, b1Start + 100],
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

	// Beat 2: Energy packet descends vertically through center apertures (0, 0, z)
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

	let activeGateIdx = 0;
	for (let i = 0; i < gateActivateFrames.length; i++) {
		if (frame >= gateActivateFrames[i]) {
			activeGateIdx = i;
		}
	}
	const activeGate = SLAB_GATES[activeGateIdx];
	const activeGateTrigger = gateActivateFrames[activeGateIdx];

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
	const sealY = interpolate(sealSpring, [0, 1], [24, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	const beamGlowPulse = 0.68 + 0.32 * Math.sin(frame * 0.16);
	const tiltRad = (isoTiltX * Math.PI) / 180;
	const projectCenterZ = (z: number): number => {
		const y3d = -z * Math.sin(tiltRad);
		const z3d = z * Math.cos(tiltRad);
		return y3d * (1400 / (1400 - z3d));
	};

	const stackPivotX = 435;
	const stackPivotY = 405;
	const beamStartY = 66;
	const packetScreenY = stackPivotY + projectCenterZ(packetZ);
	const beamEndY = stackPivotY + projectCenterZ(-220);

	// Animated micro-particles streaming down center conduit
	const streamOffset = (frame * 3.5) % 40;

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
								padding: "74px 104px 56px",
								display: "flex",
								flexDirection: "column",
							}}
						>
							{/* Editorial Light Header */}
							<div
								style={{
									display: "flex",
									alignItems: "flex-end",
									justifyContent: "space-between",
									gap: 24,
									paddingBottom: 18,
									borderBottom: `1px solid ${LIGHT_COLORS.border}`,
								}}
							>
								<div
									style={{
										display: "flex",
										flexDirection: "column",
										gap: 6,
									}}
								>
									<div
										style={{
											display: "flex",
											alignItems: "center",
											gap: 10,
											opacity: interpolate(frame, [8, 22], [0, 1], {
												easing: EASINGS.snappyDecel,
												extrapolateLeft: "clamp",
												extrapolateRight: "clamp",
											}),
										}}
									>
										<AegisMark
											size={22}
											color={
												isSealed ? LIGHT_COLORS.clean : LIGHT_COLORS.accent
											}
										/>
										<span
											style={{
												fontFamily: FONTS.mono,
												fontSize: 17,
												letterSpacing: "0.1em",
												color: LIGHT_COLORS.accent,
												fontWeight: 700,
											}}
										>
											{"LOCAL-FIRST BOUNDARY // ZERO CLOUD EXFIL"}
										</span>
									</div>

									<StaggerText
										text="Glass-Box 5-Layer Inspection"
										startFrame={10}
										weight="heavy"
										style={{
											fontFamily: FONTS.display,
											fontSize: 46,
											fontWeight: 700,
											letterSpacing: "-0.025em",
											color: LIGHT_COLORS.text,
										}}
									/>
								</div>

								<div
									style={{
										opacity: interpolate(frame, [16, 30], [0, 1], {
											easing: EASINGS.snappyDecel,
											extrapolateLeft: "clamp",
											extrapolateRight: "clamp",
										}),
										fontFamily: FONTS.mono,
										fontSize: 16,
										fontWeight: 700,
										color: isSealed
											? LIGHT_COLORS.clean
											: LIGHT_COLORS.textMuted,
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

							{/* Two-Zone Main Stage */}
							<div
								style={{
									position: "relative",
									flex: 1,
									marginTop: 12,
								}}
							>
								{/* CENTER-LEFT: TRUE 3D ISOMETRIC STACK */}
								<div
									style={{
										position: "absolute",
										left: 0,
										top: 0,
										width: 860,
										height: 790,
										perspective: "1400px",
										perspectiveOrigin: "51% 48%",
									}}
								>
									{/* Proxy Ingress Anchor Badge connected via conduit stem */}
									<div
										style={{
											position: "absolute",
											left: stackPivotX,
											top: 10,
											transform: `translate(-50%, ${proxyDropY.toFixed(2)}px)`,
											opacity: proxyOpacity,
											padding: "10px 20px",
											borderRadius: 999,
											backgroundColor: "#FFFFFF",
											border: `2px solid ${LIGHT_COLORS.accent}`,
											boxShadow: "0 12px 28px -8px rgba(2, 132, 199, 0.28)",
											fontFamily: FONTS.mono,
											fontSize: 16,
											fontWeight: 700,
											color: LIGHT_COLORS.text,
											display: "flex",
											alignItems: "center",
											gap: 10,
											whiteSpace: "nowrap",
											zIndex: 70,
										}}
									>
										<AegisMark size={22} color={LIGHT_COLORS.accent} />
										<span>Single Multiplexing Proxy</span>
									</div>

									{/* 3D Isometric Pivot */}
									<div
										style={{
											position: "absolute",
											left: stackPivotX,
											top: stackPivotY,
											width: 0,
											height: 0,
											transformStyle: "preserve-3d",
											transform: `rotateX(${isoTiltX.toFixed(2)}deg) rotateZ(${isoRotZ.toFixed(2)}deg)`,
										}}
									>
										{SLAB_GATES.map((slab, idx) => {
											const staggerDelay = b1Start + 14 + idx * 12;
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
											const actFrame = gateActivateFrames[idx];
											const isLit = frame >= actFrame;
											const isCurrent =
												frame >= b2Start && activeGateIdx === idx && !isSealed;

											const activeLift = isCurrent
												? interpolate(
														spring({
															frame: Math.max(0, frame - actFrame),
															fps,
															config: SPRINGS.crisp,
														}),
														[0, 1],
														[0, 14],
														{
															easing: EASINGS.snappyDecel,
															extrapolateLeft: "clamp",
															extrapolateRight: "clamp",
														},
													)
												: 0;

											const zEnter =
												interpolate(
													slabSpring,
													[0, 1],
													[slab.zOffset + 120, slab.zOffset],
													{
														easing: EASINGS.snappyDecel,
														extrapolateLeft: "clamp",
														extrapolateRight: "clamp",
													},
												) + activeLift;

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
													: "#64748B";

											const slabW = 320;
											const slabH = 320;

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
													{/* Slab thickness rim */}
													<div
														style={{
															position: "absolute",
															inset: 0,
															borderRadius: 22,
															transform: "translateZ(-11px)",
															backgroundColor: isLit
																? `${slabColor}3A`
																: "rgba(100, 116, 139, 0.28)",
															border: `1.5px solid ${isLit ? slabColor : "#94A3B8"}`,
															boxShadow:
																"0 24px 42px -16px rgba(15, 23, 42, 0.2)",
														}}
													/>

													{/* Frosted Glass Face */}
													<div
														style={{
															position: "absolute",
															inset: 0,
															borderRadius: 22,
															backgroundColor: isCurrent
																? "rgba(255, 255, 255, 0.88)"
																: "rgba(255, 255, 255, 0.66)",
															backdropFilter: "blur(6px)",
															border: `2px solid ${isLit ? slabColor : "#94A3B8"}`,
															boxShadow: isLit
																? `inset 0 1px 0 rgba(255,255,255,0.95), 0 0 28px -8px ${slabColor}66`
																: "inset 0 1px 0 rgba(255,255,255,0.9)",
															display: "flex",
															alignItems: "center",
															justifyContent: "center",
														}}
													>
														{/* Center Aperture with Etched Protocol Lattice Mark */}
														<div
															style={{
																width: 72,
																height: 72,
																borderRadius: "50%",
																backgroundColor: isLit
																	? `${LIGHT_COLORS.clean}16`
																	: "rgba(226, 232, 240, 0.45)",
																border: `2px solid ${isLit ? LIGHT_COLORS.clean : "#94A3B8"}`,
																boxShadow: isLit
																	? `0 0 22px ${LIGHT_COLORS.cleanGlow}`
																	: undefined,
																display: "flex",
																alignItems: "center",
																justifyContent: "center",
															}}
														>
															<AegisMark
																size={38}
																color={isLit ? LIGHT_COLORS.clean : "#94A3B8"}
															/>
														</div>

														{/* Expanding Emerald Ripple Ring */}
														{rippleOpacity > 0.01 ? (
															<div
																style={{
																	position: "absolute",
																	left: "50%",
																	top: "50%",
																	width: 72 + rippleProgress * 175,
																	height: 72 + rippleProgress * 175,
																	transform: "translate(-50%, -50%)",
																	borderRadius: "50%",
																	border: `3px solid ${LIGHT_COLORS.clean}`,
																	opacity: rippleOpacity,
																	pointerEvents: "none",
																}}
															/>
														) : null}

														{/* High-Contrast Front-Right Slab Label */}
														<div
															style={{
																position: "absolute",
																right: 16,
																bottom: 14,
																padding: "5px 11px",
																borderRadius: 8,
																backgroundColor: isCurrent
																	? "#0F172A"
																	: "rgba(255, 255, 255, 0.94)",
																border: `1.5px solid ${isLit ? slabColor : "#94A3B8"}`,
																fontFamily: FONTS.mono,
																fontSize: 13,
																fontWeight: 700,
																color: isCurrent
																	? "#F8FAFC"
																	: LIGHT_COLORS.text,
															}}
														>
															{slab.slabLabel}
														</div>
													</div>
												</div>
											);
										})}
									</div>

									{/* Screen-Projected Center Conduit + Animated Leader Line to Left-Positioned tools/call Badge (ZERO Overlap!) */}
									<svg
										width="860"
										height="790"
										viewBox="0 0 860 790"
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
											<>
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
												<line
													x1={stackPivotX}
													y1={beamStartY}
													x2={stackPivotX}
													y2={packetScreenY}
													stroke="#E0F2FE"
													strokeWidth="2.5"
													strokeDasharray="10 30"
													strokeDashoffset={-streamOffset}
													strokeLinecap="round"
												/>
												{/* Clean horizontal leader line to left-margin tools/call pill */}
												<line
													x1={156}
													y1={packetScreenY}
													x2={stackPivotX - 18}
													y2={packetScreenY}
													stroke={isSealed ? LIGHT_COLORS.clean : "#0284C7"}
													strokeWidth="2"
													strokeDasharray="4 4"
												/>
											</>
										) : null}
									</svg>

									{packetActive ? (
										<>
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
														left: -14,
														top: -14,
														width: 28,
														height: 28,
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
											</div>

											{/* Cleanly offset LEFT-SIDE tools/call badge — zero collision with slab labels! */}
											<div
												style={{
													position: "absolute",
													left: 16,
													top: packetScreenY - 19,
													padding: "7px 15px",
													borderRadius: 999,
													backgroundColor: "#0F172A",
													border: `1.5px solid ${isSealed ? LIGHT_COLORS.clean : "#38BDF8"}`,
													fontFamily: FONTS.mono,
													fontSize: 15,
													fontWeight: 700,
													color: "#F8FAFC",
													whiteSpace: "nowrap",
													boxShadow: "0 10px 24px -6px rgba(15, 23, 42, 0.35)",
													zIndex: 66,
												}}
											>
												tools/call
											</div>
										</>
									) : null}
								</div>

								{/* RIGHT SIDE: Editorial Live Gate Inspector (stripped of heavy SaaS widget card nesting) */}
								<div
									style={{
										position: "absolute",
										left: 880,
										top: 20,
										right: 0,
										display: "flex",
										flexDirection: "column",
										gap: 20,
									}}
								>
									{/* Minimalist Gate Progress Strip */}
									<div
										style={{
											display: "flex",
											gap: 10,
											opacity: interpolate(
												frame,
												[b1Start + 36, b1Start + 58],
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
														padding: "10px 8px",
														borderBottom: `3px solid ${reached ? pillColor : LIGHT_COLORS.border}`,
														backgroundColor: current
															? "rgba(255, 255, 255, 0.9)"
															: "transparent",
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
															fontWeight: 800,
															color: reached
																? pillColor
																: LIGHT_COLORS.textMuted,
															...FONTS.tabularNums,
														}}
													>
														{g.index}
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

									{/* Editorial Gate Detail Panel */}
									<div
										style={{
											transform: `translate3d(0, ${inspectorSlideY.toFixed(2)}px, 0)`,
											padding: "28px 32px",
											borderRadius: 18,
											backgroundColor: "rgba(255, 255, 255, 0.88)",
											borderLeft: `4px solid ${isSealed ? LIGHT_COLORS.clean : LIGHT_COLORS.accent}`,
											boxShadow: "0 20px 48px -20px rgba(15, 23, 42, 0.16)",
										}}
									>
										<div
											style={{
												display: "flex",
												alignItems: "center",
												justifyContent: "space-between",
												paddingBottom: 16,
												marginBottom: 18,
												borderBottom: `1px solid ${LIGHT_COLORS.border}`,
											}}
										>
											<div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 15,
														fontWeight: 700,
														color: isSealed
															? LIGHT_COLORS.clean
															: LIGHT_COLORS.accent,
														letterSpacing: "0.08em",
													}}
												>
													{frame < b2Start
														? "PIPELINE INSPECTOR // STANDBY"
														: `LIVE GATE // ${activeGate.index} OF 05`}
												</div>
												<div
													style={{
														fontFamily: FONTS.display,
														fontSize: 34,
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
													padding: "8px 14px",
													borderRadius: 8,
													backgroundColor: isSealed
														? `${LIGHT_COLORS.clean}14`
														: `${LIGHT_COLORS.accent}14`,
													fontFamily: FONTS.mono,
													fontSize: 16,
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
												gap: 0,
											}}
										>
											{activeGate.detailRows.map((row, rowIdx) => {
												const rowDelay =
													activeGateTrigger + 4 + rowIdx * 5;
												const rowOpacity =
													frame >= b2Start
														? interpolate(
																frame,
																[rowDelay, rowDelay + 12],
																[0, 1],
																{
																	easing: EASINGS.snappyDecel,
																	extrapolateLeft: "clamp",
																	extrapolateRight: "clamp",
																},
															)
														: 1;
												const rowX =
													frame >= b2Start
														? interpolate(
																frame,
																[rowDelay, rowDelay + 12],
																[16, 0],
																{
																	easing: EASINGS.snappyDecel,
																	extrapolateLeft: "clamp",
																	extrapolateRight: "clamp",
																},
															)
														: 0;

												return (
													<div
														key={row.key}
														style={{
															opacity: rowOpacity,
															transform: `translate3d(${rowX.toFixed(2)}px, 0, 0)`,
															padding: "14px 4px",
															borderTop:
																rowIdx === 0
																	? "none"
																	: `1px solid ${LIGHT_COLORS.border}`,
															display: "flex",
															alignItems: "center",
															justifyContent: "space-between",
															gap: 16,
														}}
													>
														<span
															style={{
																fontFamily: FONTS.mono,
																fontSize: 15,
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
												);
											})}
										</div>
									</div>

									{/* Beat 3: ATTESTED & SEALED Emerald Banner */}
									<div
										style={{
											opacity: sealOpacity,
											transform: `translate3d(0, ${sealY.toFixed(2)}px, 0)`,
											padding: "18px 26px",
											borderRadius: 14,
											backgroundColor: `${LIGHT_COLORS.clean}16`,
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
											<AegisMark size={30} color={LIGHT_COLORS.clean} />
											<div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 20,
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
														fontSize: 15,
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

					<ChapterChrome
						sceneIndex={SCENES.architecture.index}
						sceneTitle={SCENES.architecture.title}
						globalStartFrame={SCENES.architecture.start}
						polarity="light"
						accentColor={isSealed ? LIGHT_COLORS.clean : LIGHT_COLORS.accent}
					/>
				</StageFrame>
			</PolarityWipe>
		</AbsoluteFill>
	);
};
