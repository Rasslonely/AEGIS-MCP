import type React from "react";
import { interpolate, spring, useCurrentFrame, useVideoConfig } from "remotion";
import { COLORS, EASINGS, FONTS, SPRINGS } from "./theme";

export interface AegisMarkProps {
	size?: number;
	color?: string;
	accentNodeColor?: string;
	hexDrawProgress?: number;
	latticeDrawProgress?: number;
	nodeScales?: readonly [number, number, number];
	glowColor?: string;
	style?: React.CSSProperties;
}

/**
 * Custom AEGIS-MCP Protocol Lattice mark matching exports/logos/final/aegis-mcp-mark.svg.
 * Exact viewBox 0 0 100 100 geometry:
 * - Open-top-left containment hexagon: M 50 18 L 77 34 V 66 L 50 82 L 23 66 V 44
 * - Inner Protocol Lattice V-path: M 38 42 L 54 58 L 62 38
 * - 3 asymmetric nodes: (38,42 r=4.5), (54,58 r=5.5), (62,38 r=3.5)
 */
export const AegisMark: React.FC<AegisMarkProps> = ({
	size = 48,
	color = COLORS.text,
	accentNodeColor,
	hexDrawProgress = 1,
	latticeDrawProgress = 1,
	nodeScales = [1, 1, 1],
	glowColor,
	style,
}) => {
	const hexDashOffset = 1000 * (1 - Math.min(1, Math.max(0, hexDrawProgress)));
	const latticeDashOffset =
		1000 * (1 - Math.min(1, Math.max(0, latticeDrawProgress)));
	const nodeColor = accentNodeColor ?? color;

	return (
		<svg
			width={size}
			height={size}
			viewBox="0 0 100 100"
			fill="none"
			style={{
				overflow: "visible",
				filter: glowColor
					? `drop-shadow(0 0 ${Math.max(6, Math.round(size * 0.14))}px ${glowColor})`
					: undefined,
				...style,
			}}
		>
			<title>AEGIS-MCP Protocol Lattice Mark</title>
			<path
				d="M 50 18 L 77 34 V 66 L 50 82 L 23 66 V 44"
				stroke={color}
				strokeWidth="3.5"
				strokeLinecap="round"
				strokeLinejoin="round"
				pathLength={1000}
				strokeDasharray="1000"
				strokeDashoffset={hexDashOffset}
				opacity={hexDrawProgress > 0.01 ? 1 : 0}
			/>
			<path
				d="M 38 42 L 54 58 L 62 38"
				stroke={nodeColor}
				strokeWidth="3"
				strokeLinecap="round"
				strokeLinejoin="round"
				pathLength={1000}
				strokeDasharray="1000"
				strokeDashoffset={latticeDashOffset}
				opacity={latticeDrawProgress > 0.01 ? 1 : 0}
			/>
			<circle
				cx="38"
				cy="42"
				r={4.5 * Math.max(0, nodeScales[0])}
				fill={nodeColor}
			/>
			<circle
				cx="54"
				cy="58"
				r={5.5 * Math.max(0, nodeScales[1])}
				fill={nodeColor}
			/>
			<circle
				cx="62"
				cy="38"
				r={3.5 * Math.max(0, nodeScales[2])}
				fill={nodeColor}
			/>
		</svg>
	);
};

export interface AegisLockupProps {
	startFrame?: number;
	markSize?: number;
	wordmarkSize?: number;
	color?: string;
	accentColor?: string;
	glowColor?: string;
	tagline?: string;
}

const WORDMARK_CHARS = ["A", "E", "G", "I", "S", "-", "M", "C", "P"] as const;
const WORDMARK_ITEMS = WORDMARK_CHARS.map((ch, order) => ({
	id: `char-${order}-${ch}`,
	ch,
	charStart: 70 + order * 3,
}));

/**
 * Hero animated horizontal lockup matching exports/logos/final/aegis-mcp-lockup.svg:
 * 1) Staggered 3-node lattice pop
 * 2) V-lattice stroke draw -> open hexagon perimeter draw
 * 3) Tracked 500-weight AEGIS-MCP wordmark letter-by-letter reveal
 */
export const AegisLockup: React.FC<AegisLockupProps> = ({
	startFrame = 0,
	markSize = 144,
	wordmarkSize = 68,
	color = COLORS.text,
	accentColor = COLORS.accent,
	glowColor = COLORS.accentGlow,
	tagline,
}) => {
	const frame = useCurrentFrame();
	const { fps } = useVideoConfig();
	const f = Math.max(0, frame - startFrame);

	const n0 = spring({ frame: Math.max(0, f - 4), fps, config: SPRINGS.crisp });
	const n1 = spring({ frame: Math.max(0, f - 10), fps, config: SPRINGS.crisp });
	const n2 = spring({ frame: Math.max(0, f - 16), fps, config: SPRINGS.crisp });

	const latticeDraw = interpolate(f, [18, 46], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const hexDraw = interpolate(f, [32, 76], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	// Mark slides smoothly from centered reveal into horizontal lockup position
	const slideLeftT = interpolate(f, [62, 92], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const markShiftX = interpolate(slideLeftT, [0, 1], [195, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	const taglineOpacity = interpolate(f, [104, 128], [0, 1], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const taglineY = interpolate(f, [104, 128], [14, 0], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	return (
		<div
			style={{
				display: "flex",
				flexDirection: "column",
				alignItems: "center",
				gap: 24,
			}}
		>
			<div
				style={{
					display: "flex",
					alignItems: "center",
					gap: 34,
				}}
			>
				<div
					style={{
						transform: `translate3d(${markShiftX.toFixed(2)}px, 0, 0)`,
						display: "flex",
						alignItems: "center",
						justifyContent: "center",
					}}
				>
					<AegisMark
						size={markSize}
						color={color}
						accentNodeColor={accentColor}
						hexDrawProgress={hexDraw}
						latticeDrawProgress={latticeDraw}
						nodeScales={[n0, n1, n2]}
						glowColor={glowColor}
					/>
				</div>

				<div
					style={{
						display: "flex",
						flexDirection: "column",
						gap: 10,
					}}
				>
					<div
						style={{
							display: "flex",
							alignItems: "center",
							fontFamily: FONTS.body,
							fontSize: wordmarkSize,
							fontWeight: 500,
							letterSpacing: "0.14em",
							lineHeight: 1,
							color,
						}}
					>
						{WORDMARK_ITEMS.map(({ id, ch, charStart }) => {
							const charOpacity = interpolate(
								f,
								[charStart, charStart + 12],
								[0, 1],
								{
									easing: EASINGS.snappyDecel,
									extrapolateLeft: "clamp",
									extrapolateRight: "clamp",
								},
							);
							const charY = interpolate(
								f,
								[charStart, charStart + 14],
								[18, 0],
								{
									easing: EASINGS.snappyDecel,
									extrapolateLeft: "clamp",
									extrapolateRight: "clamp",
								},
							);
							const charBlur = interpolate(
								f,
								[charStart, charStart + 12],
								[6, 0],
								{
									easing: EASINGS.snappyDecel,
									extrapolateLeft: "clamp",
									extrapolateRight: "clamp",
								},
							);
							return (
								<span
									key={id}
									style={{
										display: "inline-block",
										opacity: charOpacity,
										transform: `translate3d(0, ${charY.toFixed(2)}px, 0)`,
										filter:
											charBlur > 0.15
												? `blur(${charBlur.toFixed(2)}px)`
												: undefined,
									}}
								>
									{ch}
								</span>
							);
						})}
					</div>

					{tagline ? (
						<div
							style={{
								opacity: taglineOpacity,
								transform: `translate3d(0, ${taglineY.toFixed(2)}px, 0)`,
								fontFamily: FONTS.mono,
								fontSize: 19,
								fontWeight: 600,
								letterSpacing: "0.14em",
								color: accentColor,
								textTransform: "uppercase",
							}}
						>
							{tagline}
						</div>
					) : null}
				</div>
			</div>
		</div>
	);
};
