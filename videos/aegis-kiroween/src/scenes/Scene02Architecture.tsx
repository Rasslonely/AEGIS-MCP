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
	HudOverlay,
	SpecularCard,
	StageFrame,
	StaggerText,
} from "../MotionKit";
import { COLORS, EASINGS, FONTS, SCENES, SPRINGS } from "../theme";

interface GateSpec {
	readonly index: string;
	readonly title: string;
	readonly subtitle: string;
	readonly metaTag: string;
	readonly activateFrame: number;
	readonly offsetX: number;
	readonly centerY: number;
}

const GATES: readonly GateSpec[] = [
	{
		index: "01",
		title: "Pinned Bootstrap",
		subtitle: "STDIO Spawn • shell: false • Scrubbed Env",
		metaTag: "PID_PINNED",
		activateFrame: 560,
		offsetX: 0,
		centerY: 64,
	},
	{
		index: "02",
		title: "Dual-Era 2026 / 2025 Adapter",
		subtitle: "Streamable HTTP + Legacy Session Framing",
		metaTag: "Mcp-Method",
		activateFrame: 720,
		offsetX: 28,
		centerY: 196,
	},
	{
		index: "03",
		title: "JCS + Schema 2020-12 / UTR #39",
		subtitle: "Depth-Bounded Worker • Confusable AST",
		metaTag: "RFC 8785",
		activateFrame: 880,
		offsetX: 56,
		centerY: 328,
	},
	{
		index: "04",
		title: "Monotonic Taint & Policy Gate",
		subtitle: "Escalate-Only Lattice • Default-Deny Sink",
		metaTag: "C_eff = C_prof ∩ C_srv",
		activateFrame: 1040,
		offsetX: 84,
		centerY: 460,
	},
	{
		index: "05",
		title: "Dual-Tier Ed25519 Ledger",
		subtitle: "Internal HMAC + Public SHA-256 Checkpoint",
		metaTag: "ED25519_SEAL",
		activateFrame: 1200,
		offsetX: 112,
		centerY: 592,
	},
] as const;

interface Point2D {
	readonly x: number;
	readonly y: number;
}

function evalCubicPoint(
	p0: Point2D,
	p1: Point2D,
	p2: Point2D,
	p3: Point2D,
	t: number,
): Point2D {
	const u = 1 - t;
	const tt = t * t;
	const uu = u * u;
	const uuu = uu * u;
	const ttt = tt * t;
	return {
		x: uuu * p0.x + 3 * uu * t * p1.x + 3 * u * tt * p2.x + ttt * p3.x,
		y: uuu * p0.y + 3 * uu * t * p1.y + 3 * u * tt * p2.y + ttt * p3.y,
	};
}

export const Scene02Architecture: React.FC = () => {
	const frame = useCurrentFrame();
	const { fps } = useVideoConfig();

	// Beat 05 (local f60): Multiplexing proxy anchors left isometric plane
	const proxySpring = spring({
		frame: Math.max(0, frame - 42),
		fps,
		config: SPRINGS.heavy,
	});
	const proxyOpacity = interpolate(frame, [36, 56], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const proxyY = interpolate(proxySpring, [0, 1], [54, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Camera ISO_ORBIT settling smoothly across the cascade
	const orbitProgress = interpolate(frame, [60, 1320], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const camRotateY = interpolate(orbitProgress, [0, 1], [-5.5, -1.8], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const camRotateX = interpolate(orbitProgress, [0, 1], [4.2, 1.2], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 06 (local f480..f1240): JSON-RPC Bezier packet traversal through Gates 01-05
	const pipeDraw = interpolate(frame, [460, 1220], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Beat 07 (local f1320): Ledger Seal confirmation
	const sealSpring = spring({
		frame: Math.max(0, frame - 1320),
		fps,
		config: SPRINGS.crisp,
	});
	const sealOpacity = interpolate(frame, [1320, 1344], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Compute Bezier waypoints from Proxy Output (468, 328) -> Gate 01..05 left ports
	const gateStageLeft = 620;
	const proxyPort: Point2D = { x: 468, y: 328 };
	const g0Port: Point2D = {
		x: gateStageLeft + GATES[0].offsetX,
		y: GATES[0].centerY,
	};
	const g1Port: Point2D = {
		x: gateStageLeft + GATES[1].offsetX,
		y: GATES[1].centerY,
	};
	const g2Port: Point2D = {
		x: gateStageLeft + GATES[2].offsetX,
		y: GATES[2].centerY,
	};
	const g3Port: Point2D = {
		x: gateStageLeft + GATES[3].offsetX,
		y: GATES[3].centerY,
	};
	const g4Port: Point2D = {
		x: gateStageLeft + GATES[4].offsetX,
		y: GATES[4].centerY,
	};

	// Primary smooth trunk curve from Proxy to Gate 01 + vertical bus curves between gates
	const pathD = [
		`M ${proxyPort.x} ${proxyPort.y}`,
		`C 545 ${proxyPort.y}, 545 ${g0Port.y}, ${g0Port.x} ${g0Port.y}`,
		`C ${g0Port.x - 42} ${g0Port.y + 66}, ${g1Port.x - 42} ${g1Port.y - 66}, ${g1Port.x} ${g1Port.y}`,
		`C ${g1Port.x - 42} ${g1Port.y + 66}, ${g2Port.x - 42} ${g2Port.y - 66}, ${g2Port.x} ${g2Port.y}`,
		`C ${g2Port.x - 42} ${g2Port.y + 66}, ${g3Port.x - 42} ${g3Port.y - 66}, ${g3Port.x} ${g3Port.y}`,
		`C ${g3Port.x - 42} ${g3Port.y + 66}, ${g4Port.x - 42} ${g4Port.y - 66}, ${g4Port.x} ${g4Port.y}`,
	].join(" ");

	// Compute deterministic packet XY along the 5 Bezier segments
	const packetPos = ((): Point2D | null => {
		if (frame < 470 || frame > 1340) {
			return null;
		}
		if (frame < 580) {
			const t = interpolate(frame, [470, 580], [0, 1], {
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			});
			return evalCubicPoint(
				proxyPort,
				{ x: 545, y: proxyPort.y },
				{ x: 545, y: g0Port.y },
				g0Port,
				t,
			);
		}
		const segs: readonly {
			start: number;
			end: number;
			from: Point2D;
			to: Point2D;
		}[] = [
			{ start: 580, end: 740, from: g0Port, to: g1Port },
			{ start: 740, end: 900, from: g1Port, to: g2Port },
			{ start: 900, end: 1060, from: g2Port, to: g3Port },
			{ start: 1060, end: 1220, from: g3Port, to: g4Port },
		];
		for (const seg of segs) {
			if (frame <= seg.end) {
				const t = interpolate(frame, [seg.start, seg.end], [0, 1], {
					easing: EASINGS.snappyDecel,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				});
				return evalCubicPoint(
					seg.from,
					{ x: seg.from.x - 42, y: seg.from.y + 66 },
					{ x: seg.to.x - 42, y: seg.to.y - 66 },
					seg.to,
					t,
				);
			}
		}
		return g4Port;
	})();

	const totalPathLength = 1280;
	const dashOffset = interpolate(pipeDraw, [0, 1], [totalPathLength, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	return (
		<StageFrame
			accentColor={frame >= 1320 ? COLORS.clean : COLORS.accent}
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
					{/* Header */}
					<div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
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
							<AegisIcons.Shield size={22} color={COLORS.accent} />
							<span
								style={{
									fontFamily: FONTS.mono,
									fontSize: 20,
									letterSpacing: "0.1em",
									color: COLORS.accent,
									fontWeight: 600,
								}}
							>
								{"LOCAL CRYPTOGRAPHIC TRUST BOUNDARY // $0 CLOUD COST"}
							</span>
						</div>

						<StaggerText
							text="Isometric Glass-Box 5-Layer Pipeline"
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

					{/* Isometric 3D Pipeline Stage */}
					<div
						style={{
							position: "relative",
							width: 1664,
							height: 670,
							marginTop: 14,
						}}
					>
						<CameraRig
							rotateX={camRotateX}
							rotateY={camRotateY}
							perspective={1400}
						>
							{/* Left Column: Kiro Client -> Single Multiplexing Proxy */}
							<div
								style={{
									position: "absolute",
									left: 0,
									top: 90,
									width: 468,
									display: "flex",
									flexDirection: "column",
									gap: 24,
									opacity: proxyOpacity,
									transform: `translate3d(0, ${proxyY.toFixed(2)}px, 0)`,
								}}
							>
								{/* Kiro / MCP Client Node */}
								<SpecularCard
									accentColor={COLORS.accent}
									padding={22}
									sweepDelay={24}
									sweepDuration={48}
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
												gap: 14,
											}}
										>
											<AegisIcons.Terminal size={26} color={COLORS.accent} />
											<div>
												<div
													style={{
														fontFamily: FONTS.mono,
														fontSize: 18,
														color: COLORS.accent,
														fontWeight: 600,
													}}
												>
													WORKSTATION HOST
												</div>
												<div
													style={{
														fontFamily: FONTS.display,
														fontSize: 26,
														fontWeight: 700,
														color: COLORS.text,
													}}
												>
													Kiro / MCP Client
												</div>
											</div>
										</div>
										<span
											style={{
												fontFamily: FONTS.mono,
												fontSize: 18,
												color: COLORS.textMuted,
											}}
										>
											JSON-RPC 2.0
										</span>
									</div>
								</SpecularCard>

								{/* Vertical Connector */}
								<div
									style={{
										display: "flex",
										alignItems: "center",
										justifyContent: "center",
										gap: 12,
									}}
								>
									<div
										style={{
											width: 2,
											height: 28,
											backgroundColor: COLORS.accent,
										}}
									/>
									<span
										style={{
											fontFamily: FONTS.mono,
											fontSize: 18,
											color: COLORS.accent,
											letterSpacing: "0.06em",
										}}
									>
										STDIN / LOOPBACK
									</span>
								</div>

								{/* Single Multiplexing Proxy Card */}
								<SpecularCard
									accentColor={frame >= 60 ? COLORS.clean : COLORS.accent}
									borderColor={
										frame >= 60 ? `${COLORS.clean}88` : COLORS.border
									}
									backgroundColor={COLORS.surfaceElevated}
									padding={26}
									sweepDelay={60}
									sweepDuration={56}
								>
									<div
										style={{
											display: "flex",
											alignItems: "center",
											gap: 14,
											marginBottom: 14,
										}}
									>
										<AegisIcons.CpuNode size={28} color={COLORS.clean} />
										<div>
											<div
												style={{
													fontFamily: FONTS.mono,
													fontSize: 18,
													color: COLORS.clean,
													fontWeight: 700,
												}}
											>
												{"ANCHOR NODE // BOUNDARY"}
											</div>
											<div
												style={{
													fontFamily: FONTS.display,
													fontSize: 28,
													fontWeight: 700,
													color: COLORS.text,
												}}
											>
												Single Multiplexing Proxy
											</div>
										</div>
									</div>

									<div
										style={{
											fontFamily: FONTS.mono,
											fontSize: 20,
											lineHeight: 1.55,
											color: COLORS.textMuted,
											display: "flex",
											flexDirection: "column",
											gap: 6,
										}}
									>
										<div>• Fail-closed trust enforcement</div>
										<div>• Zero external cloud SaaS ($0)</div>
										<div>• Sequential 5-gate packet routing</div>
									</div>
								</SpecularCard>
							</div>

							{/* SVG Bezier Conduit + Animated Packet Marker */}
							<svg
								width="1664"
								height="670"
								viewBox="0 0 1664 670"
								style={{
									position: "absolute",
									inset: 0,
									pointerEvents: "none",
									overflow: "visible",
								}}
							>
								<title>JSON-RPC 5-Gate Conduit</title>
								{/* Base ghost conduit */}
								<path
									d={pathD}
									fill="none"
									stroke={COLORS.border}
									strokeWidth="3"
									strokeDasharray="6 6"
								/>
								{/* Active illuminated conduit */}
								<path
									d={pathD}
									fill="none"
									stroke={frame >= 1320 ? COLORS.clean : COLORS.accent}
									strokeWidth="4"
									strokeDasharray={totalPathLength}
									strokeDashoffset={dashOffset}
									strokeLinecap="round"
								/>

								{/* Moving JSON-RPC Packet Node */}
								{packetPos ? (
									<g transform={`translate(${packetPos.x}, ${packetPos.y})`}>
										<circle
											r="18"
											fill={`${COLORS.accent}33`}
											stroke={COLORS.accent}
											strokeWidth="2"
										/>
										<circle r="7" fill={COLORS.text} />
									</g>
								) : null}
							</svg>

							{/* Floating Packet Label */}
							{packetPos ? (
								<div
									style={{
										position: "absolute",
										left: packetPos.x - 160,
										top: packetPos.y - 46,
										padding: "5px 12px",
										borderRadius: 999,
										backgroundColor: COLORS.surfaceElevated,
										border: `1px solid ${COLORS.accent}`,
										fontFamily: FONTS.mono,
										fontSize: 18,
										fontWeight: 700,
										color: COLORS.accent,
										pointerEvents: "none",
										boxShadow: `0 0 20px ${COLORS.accentGlow}`,
									}}
								>
									tools/call
								</div>
							) : null}

							{/* Right Column: 5 Staggered Isometric Glass-Box Gates */}
							{GATES.map((gate, idx) => {
								const gateEnterDelay = 84 + idx * 14;
								const enterSpring = spring({
									frame: Math.max(0, frame - gateEnterDelay),
									fps,
									config: SPRINGS.crisp,
								});
								const enterOpacity = interpolate(
									frame,
									[gateEnterDelay, gateEnterDelay + 14],
									[0, 1],
									{
										easing: EASINGS.snappyDecel,
										extrapolateLeft: "clamp",
										extrapolateRight: "clamp",
									},
								);
								const enterX = interpolate(enterSpring, [0, 1], [64, 0], {
									easing: EASINGS.snappyDecel,
									extrapolateLeft: "clamp",
									extrapolateRight: "clamp",
								});

								const isActive = frame >= gate.activateFrame;
								const isSealed = frame >= 1320;
								const gateColor = isSealed
									? COLORS.clean
									: isActive
										? COLORS.accent
										: COLORS.border;

								return (
									<div
										key={gate.index}
										style={{
											position: "absolute",
											left: gateStageLeft + gate.offsetX,
											top: gate.centerY - 52,
											width: 920,
											opacity: enterOpacity,
											transform: `translate3d(${enterX.toFixed(2)}px, 0, 0)`,
										}}
									>
										<SpecularCard
											accentColor={
												isSealed
													? COLORS.clean
													: isActive
														? COLORS.accent
														: COLORS.border
											}
											borderColor={isActive ? `${gateColor}AA` : COLORS.border}
											backgroundColor={
												isActive ? COLORS.surfaceElevated : COLORS.surface
											}
											borderRadius={16}
											padding="16px 24px"
											sweepDelay={gate.activateFrame}
											sweepDuration={36}
										>
											<div
												style={{
													display: "flex",
													alignItems: "center",
													justifyContent: "space-between",
													gap: 20,
												}}
											>
												<div
													style={{
														display: "flex",
														alignItems: "center",
														gap: 18,
													}}
												>
													<div
														style={{
															width: 44,
															height: 44,
															borderRadius: 10,
															backgroundColor: isActive
																? `${gateColor}22`
																: COLORS.ground,
															border: `1px solid ${gateColor}`,
															display: "flex",
															alignItems: "center",
															justifyContent: "center",
															fontFamily: FONTS.mono,
															fontSize: 20,
															fontWeight: 700,
															color: isActive ? gateColor : COLORS.textMuted,
														}}
													>
														{gate.index}
													</div>

													<div>
														<div
															style={{
																fontFamily: FONTS.display,
																fontSize: 24,
																fontWeight: 700,
																color: COLORS.text,
															}}
														>
															{gate.title}
														</div>
														<div
															style={{
																fontFamily: FONTS.mono,
																fontSize: 19,
																color: COLORS.textMuted,
																marginTop: 2,
															}}
														>
															{gate.subtitle}
														</div>
													</div>
												</div>

												{/* Right Metadata Tag + Status */}
												<div
													style={{
														display: "flex",
														alignItems: "center",
														gap: 12,
													}}
												>
													<span
														style={{
															padding: "6px 12px",
															borderRadius: 8,
															backgroundColor: COLORS.ground,
															border: `1px solid ${isActive ? `${gateColor}88` : COLORS.border}`,
															fontFamily: FONTS.mono,
															fontSize: 18,
															color: isActive ? gateColor : COLORS.textMuted,
															fontWeight: 600,
														}}
													>
														{gate.metaTag}
													</span>
													{isActive ? (
														<AegisIcons.CheckCircle
															size={22}
															color={isSealed ? COLORS.clean : COLORS.accent}
														/>
													) : (
														<div
															style={{
																width: 20,
																height: 20,
																borderRadius: "50%",
																border: `2px solid ${COLORS.border}`,
															}}
														/>
													)}
												</div>
											</div>
										</SpecularCard>
									</div>
								);
							})}
						</CameraRig>
					</div>

					{/* Bottom Seal Confirmation Banner (Beat 07 f1320+) */}
					<div
						style={{
							opacity: sealOpacity,
							transform: `translateY(${interpolate(sealSpring, [0, 1], [24, 0], { easing: EASINGS.snappyDecel, extrapolateLeft: "clamp", extrapolateRight: "clamp" }).toFixed(2)}px)`,
							padding: "16px 26px",
							borderRadius: 14,
							backgroundColor: `${COLORS.clean}1A`,
							border: `1px solid ${COLORS.clean}99`,
							display: "flex",
							alignItems: "center",
							justifyContent: "space-between",
							fontFamily: FONTS.mono,
							fontSize: 20,
						}}
					>
						<div style={{ display: "flex", alignItems: "center", gap: 14 }}>
							<AegisIcons.Lock size={22} color={COLORS.clean} />
							<span style={{ color: COLORS.text, fontWeight: 700 }}>
								GATE 05 CHECKPOINT SEALED
							</span>
							<span style={{ color: COLORS.textMuted }}>
								Dual-Tier HMAC + Ed25519 Signature
							</span>
						</div>
						<span style={{ color: COLORS.clean, fontWeight: 700 }}>
							5 / 5 GATES PASS • $0 LOCAL
						</span>
					</div>
				</AbsoluteFill>
			</CutTheCurve>

			<HudOverlay
				sceneIndex={SCENES.architecture.index}
				sceneTitle={SCENES.architecture.title}
				globalStartFrame={SCENES.architecture.start}
				accentColor={frame >= 1320 ? COLORS.clean : COLORS.accent}
				statusTag={
					frame >= 1320 ? "ATTESTED // ED25519_LEDGER" : "PIPELINE // 5_GATES"
				}
			/>
		</StageFrame>
	);
};
