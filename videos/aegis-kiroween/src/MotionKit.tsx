import type React from "react";
import { useId } from "react";
import {
	AbsoluteFill,
	Audio,
	interpolate,
	interpolateColors,
	Loop,
	Sequence,
	spring,
	staticFile,
	useCurrentFrame,
	useVideoConfig,
} from "remotion";
import { AegisMark } from "./AegisLogo";
import {
	BEATS,
	BGM_ASSET,
	COLORS,
	createBezierEasing,
	dbToLinear,
	EASINGS,
	FONTS,
	FPS,
	paletteFor,
	SPRINGS,
	type ThemePolarity,
	TOTAL_FRAMES,
} from "./theme";
import { isVoActiveAtFrame, VO_BEATS } from "./voiceover-map";

const POWER4_OUT = createBezierEasing([0.16, 1, 0.3, 1]);
const POWER4_IN = createBezierEasing([0.7, 0, 0.84, 0]);

export interface IconProps {
	size?: number;
	color?: string;
	strokeWidth?: number;
}

export const AegisIcons = {
	Shield: ({
		size = 24,
		color = COLORS.accent,
		strokeWidth = 2,
	}: IconProps) => (
		<svg
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke={color}
			strokeWidth={strokeWidth}
			strokeLinecap="round"
			strokeLinejoin="round"
		>
			<title>Shield Verified</title>
			<path d="M12 2.5L4.5 5.8v5.9c0 4.9 3.2 9.4 7.5 10.8 4.3-1.4 7.5-5.9 7.5-10.8V5.8L12 2.5z" />
			<path d="M9 12.2l2.1 2.1 4.2-4.3" />
		</svg>
	),
	Lock: ({ size = 24, color = COLORS.clean, strokeWidth = 2 }: IconProps) => (
		<svg
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke={color}
			strokeWidth={strokeWidth}
			strokeLinecap="round"
			strokeLinejoin="round"
		>
			<title>Lock Seal</title>
			<rect x="4" y="11" width="16" height="10" rx="2" />
			<path d="M8 11V7a4 4 0 0 1 8 0v4" />
			<circle cx="12" cy="16" r="1.2" fill={color} />
		</svg>
	),
	AlertTriangle: ({
		size = 24,
		color = COLORS.deny,
		strokeWidth = 2,
	}: IconProps) => (
		<svg
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke={color}
			strokeWidth={strokeWidth}
			strokeLinecap="round"
			strokeLinejoin="round"
		>
			<title>Warning Alert</title>
			<path d="M10.3 3.9L2.5 17.5a2 2 0 0 0 1.7 3h15.6a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z" />
			<line x1="12" y1="9" x2="12" y2="13.5" />
			<circle cx="12" cy="16.8" r="0.8" fill={color} />
		</svg>
	),
	Terminal: ({
		size = 24,
		color = COLORS.accent,
		strokeWidth = 2,
	}: IconProps) => (
		<svg
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke={color}
			strokeWidth={strokeWidth}
			strokeLinecap="round"
			strokeLinejoin="round"
		>
			<title>Terminal Console</title>
			<rect x="2.5" y="4" width="19" height="16" rx="2.5" />
			<path d="M7 10l3.2 2.5L7 15" />
			<line x1="12.5" y1="15" x2="17" y2="15" />
		</svg>
	),
	FileCode: ({
		size = 24,
		color = COLORS.accent,
		strokeWidth = 2,
	}: IconProps) => (
		<svg
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke={color}
			strokeWidth={strokeWidth}
			strokeLinecap="round"
			strokeLinejoin="round"
		>
			<title>Code Manifest</title>
			<path d="M14 2.5H6.5a2 2 0 0 0-2 2v15a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2V8L14 2.5z" />
			<path d="M14 2.5V8h5.5" />
			<path d="M9.5 13l-2 2 2 2" />
			<path d="M14.5 13l2 2-2 2" />
		</svg>
	),
	Key: ({ size = 24, color = COLORS.tainted, strokeWidth = 2 }: IconProps) => (
		<svg
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke={color}
			strokeWidth={strokeWidth}
			strokeLinecap="round"
			strokeLinejoin="round"
		>
			<title>Cryptographic Key</title>
			<circle cx="7.5" cy="14.5" r="4.5" />
			<path d="M11 11.2L20 2.5" />
			<path d="M16.5 6l2.5 2.5" />
			<path d="M13.5 9l2 2" />
		</svg>
	),
	CheckCircle: ({
		size = 24,
		color = COLORS.clean,
		strokeWidth = 2,
	}: IconProps) => (
		<svg
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke={color}
			strokeWidth={strokeWidth}
			strokeLinecap="round"
			strokeLinejoin="round"
		>
			<title>Check Passed</title>
			<circle cx="12" cy="12" r="9.5" />
			<path d="M8.2 12.2l2.6 2.6 5-5.2" />
		</svg>
	),
	XCircle: ({ size = 24, color = COLORS.deny, strokeWidth = 2 }: IconProps) => (
		<svg
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke={color}
			strokeWidth={strokeWidth}
			strokeLinecap="round"
			strokeLinejoin="round"
		>
			<title>Deny Blocked</title>
			<circle cx="12" cy="12" r="9.5" />
			<line x1="9" y1="9" x2="15" y2="15" />
			<line x1="15" y1="9" x2="9" y2="15" />
		</svg>
	),
	EyeScan: ({
		size = 24,
		color = COLORS.tainted,
		strokeWidth = 2,
	}: IconProps) => (
		<svg
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke={color}
			strokeWidth={strokeWidth}
			strokeLinecap="round"
			strokeLinejoin="round"
		>
			<title>Inspect Scan</title>
			<path d="M3 7V4.5A1.5 1.5 0 0 1 4.5 3H7" />
			<path d="M17 3h2.5A1.5 1.5 0 0 1 21 4.5V7" />
			<path d="M21 17v2.5a1.5 1.5 0 0 1-1.5 1.5H17" />
			<path d="M7 21H4.5A1.5 1.5 0 0 1 3 19.5V17" />
			<circle cx="12" cy="12" r="3.2" />
			<line x1="6" y1="12" x2="18" y2="12" opacity={0.45} />
		</svg>
	),
	CpuNode: ({
		size = 24,
		color = COLORS.accent,
		strokeWidth = 2,
	}: IconProps) => (
		<svg
			width={size}
			height={size}
			viewBox="0 0 24 24"
			fill="none"
			stroke={color}
			strokeWidth={strokeWidth}
			strokeLinecap="round"
			strokeLinejoin="round"
		>
			<title>Proxy Node</title>
			<rect x="6" y="6" width="12" height="12" rx="2" />
			<rect x="9.5" y="9.5" width="5" height="5" rx="0.8" />
			<line x1="9" y1="2.5" x2="9" y2="6" />
			<line x1="15" y1="2.5" x2="15" y2="6" />
			<line x1="9" y1="18" x2="9" y2="21.5" />
			<line x1="15" y1="18" x2="15" y2="21.5" />
			<line x1="2.5" y1="9" x2="6" y2="9" />
			<line x1="2.5" y1="15" x2="6" y2="15" />
			<line x1="18" y1="9" x2="21.5" y2="9" />
			<line x1="18" y1="15" x2="21.5" y2="15" />
		</svg>
	),
};

export interface StageFrameProps {
	children: React.ReactNode;
	polarity?: ThemePolarity;
	microDolly?: boolean;
	accentColor?: string;
	secondaryGlowColor?: string;
	gridOpacity?: number;
	gradeOpacity?: number;
	grainOpacity?: number;
	style?: React.CSSProperties;
}

/**
 * 5-layer depth stack with opaque stage ground (white-flash guard) and dual-polarity theme support.
 * 1) Opaque ground + blueprint crosshair grid + ambient radial glow
 * 2-3) Scene assets, graphics, and typography (children) with subtle living micro-dolly
 * 4) Color grade tint + vertical vignette framing
 * 5) Top-layer deterministic SVG fractalNoise grain + radial edge vignette
 */
export const StageFrame: React.FC<StageFrameProps> = ({
	children,
	polarity = "dark",
	microDolly = true,
	accentColor,
	secondaryGlowColor,
	gridOpacity,
	gradeOpacity,
	grainOpacity,
	style,
}) => {
	const frame = useCurrentFrame();
	const { durationInFrames } = useVideoConfig();
	const uid = useId().replace(/:/g, "");
	const patternId = `aegis-grid-${uid}`;
	const noiseId = `aegis-grain-${uid}`;

	const pal = paletteFor(polarity);
	const resolvedAccent = accentColor ?? pal.accent;
	const resolvedSecondary = secondaryGlowColor ?? pal.clean;
	const resolvedGridOpacity =
		gridOpacity ?? (polarity === "light" ? 0.55 : 0.24);
	const resolvedGradeOpacity =
		gradeOpacity ?? (polarity === "light" ? 0.04 : 0.12);
	const resolvedGrainOpacity =
		grainOpacity ?? (polarity === "light" ? 0.025 : 0.045);

	const glowShiftX = interpolate(frame, [0, durationInFrames], [-80, 90], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const glowShiftY = interpolate(frame, [0, durationInFrames], [-40, 50], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const parallaxX = Math.sin(frame * 0.018) * 18;
	const parallaxY = Math.cos(frame * 0.014) * 12;
	const dollyScale = microDolly
		? interpolate(frame, [0, Math.max(1, durationInFrames - 1)], [1.0, 1.028], {
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			})
		: 1;

	const grainOffsetX = (frame * 11) % 180;
	const grainOffsetY = (frame * 17) % 180;
	const dotColor = polarity === "light" ? "#CBD5E1" : "#334155";
	const crossColor = polarity === "light" ? "#E2E8F0" : "#1E293B";

	return (
		<AbsoluteFill
			style={{
				backgroundColor: pal.ground,
				color: pal.text,
				fontFamily: FONTS.body,
				overflow: "hidden",
				...style,
			}}
		>
			{/* Layer 1: Blueprint crosshair grid + deterministic radial ambient glow */}
			<AbsoluteFill style={{ pointerEvents: "none" }}>
				<svg
					width="106%"
					height="106%"
					style={{
						position: "absolute",
						left: "-3%",
						top: "-3%",
						opacity: resolvedGridOpacity,
						transform: `translate3d(${parallaxX.toFixed(2)}px, ${parallaxY.toFixed(2)}px, 0)`,
					}}
				>
					<title>Blueprint Grid</title>
					<defs>
						<pattern
							id={patternId}
							width="48"
							height="48"
							patternUnits="userSpaceOnUse"
						>
							<circle cx="24" cy="24" r="1.15" fill={dotColor} />
							<path
								d="M24 20.5v7M20.5 24h7"
								stroke={crossColor}
								strokeWidth="1"
							/>
						</pattern>
					</defs>
					<rect width="100%" height="100%" fill={`url(#${patternId})`} />
				</svg>

				{/* Subtle floating Protocol Lattice ghost watermark drifting on parallax plane */}
				<div
					style={{
						position: "absolute",
						right: -120 + parallaxX * 1.6,
						top: 120 - parallaxY * 1.4,
						opacity: polarity === "light" ? 0.04 : 0.035,
						transform: `rotate(${(frame * 0.025).toFixed(2)}deg)`,
						pointerEvents: "none",
					}}
				>
					<AegisMark size={620} color={resolvedAccent} />
				</div>

				<div
					style={{
						position: "absolute",
						width: 1180,
						height: 1180,
						borderRadius: "50%",
						top: -380 + glowShiftY,
						left: -180 + glowShiftX,
						background: `radial-gradient(circle, ${resolvedAccent}${polarity === "light" ? "1A" : "28"} 0%, ${resolvedAccent}08 42%, transparent 70%)`,
					}}
				/>
				<div
					style={{
						position: "absolute",
						width: 960,
						height: 960,
						borderRadius: "50%",
						bottom: -360 - glowShiftY * 0.6,
						right: -180 - glowShiftX * 0.6,
						background: `radial-gradient(circle, ${resolvedSecondary}${polarity === "light" ? "14" : "1F"} 0%, transparent 68%)`,
					}}
				/>
			</AbsoluteFill>

			{/* Layer 2 & 3: Scene assets, diagrams, cards, and typography with continuous living micro-dolly */}
			<AbsoluteFill
				style={{
					transform: `scale(${dollyScale.toFixed(4)})`,
					transformOrigin: "center center",
				}}
			>
				{children}
			</AbsoluteFill>

			{/* Layer 4: Color grade tint */}
			<AbsoluteFill style={{ pointerEvents: "none" }}>
				<AbsoluteFill
					style={{
						backgroundColor: resolvedAccent,
						mixBlendMode: "soft-light",
						opacity: resolvedGradeOpacity,
					}}
				/>
				<AbsoluteFill
					style={{
						background:
							polarity === "light"
								? "linear-gradient(180deg, rgba(226,232,240,0.22) 0%, transparent 18%, transparent 82%, rgba(203,213,225,0.28) 100%)"
								: "linear-gradient(180deg, rgba(6,8,13,0.34) 0%, transparent 22%, transparent 78%, rgba(6,8,13,0.42) 100%)",
					}}
				/>
			</AbsoluteFill>

			{/* Layer 5: Deterministic SVG fractalNoise grain + radial vignette */}
			<AbsoluteFill style={{ pointerEvents: "none" }}>
				<svg
					width="100%"
					height="100%"
					style={{
						position: "absolute",
						inset: 0,
						opacity: resolvedGrainOpacity,
						mixBlendMode: polarity === "light" ? "multiply" : "overlay",
					}}
				>
					<title>Film Grain</title>
					<defs>
						<filter id={noiseId} x="0%" y="0%" width="100%" height="100%">
							<feTurbulence
								type="fractalNoise"
								baseFrequency="0.85"
								numOctaves="2"
								seed="17"
								stitchTiles="stitch"
							/>
							<feOffset dx={grainOffsetX} dy={grainOffsetY} />
						</filter>
					</defs>
					<rect width="100%" height="100%" filter={`url(#${noiseId})`} />
				</svg>
				<AbsoluteFill
					style={{
						background:
							polarity === "light"
								? "radial-gradient(ellipse at center, transparent 66%, rgba(15, 23, 42, 0.08) 100%)"
								: "radial-gradient(ellipse at center, transparent 58%, rgba(4, 6, 10, 0.56) 100%)",
					}}
				/>
			</AbsoluteFill>
		</AbsoluteFill>
	);
};

/**
 * Computes deterministic background attenuation when macro focus shifts.
 * Unfocused layers smoothly attenuate from opacity 1 -> 0.22 and blur 0px -> 6px.
 */
export function focusAttenuation(
	isFocused: boolean,
	transitionProgress: number,
): { opacity: number; filter: string } {
	if (isFocused) {
		return {
			opacity: 1,
			filter: "blur(0px)",
		};
	}
	const clamped = Math.min(1, Math.max(0, transitionProgress));
	const opacity = interpolate(clamped, [0, 1], [1, 0.22], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const blurPx = interpolate(clamped, [0, 1], [0, 6], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	return {
		opacity,
		filter: `blur(${blurPx.toFixed(2)}px)`,
	};
}

export interface CameraRigProps {
	x?: number;
	y?: number;
	scale?: number;
	rotateX?: number;
	rotateY?: number;
	perspective?: number;
	transformOrigin?: string;
	style?: React.CSSProperties;
	children: React.ReactNode;
}

export const CameraRig: React.FC<CameraRigProps> = ({
	x = 0,
	y = 0,
	scale = 1,
	rotateX = 0,
	rotateY = 0,
	perspective = 1200,
	transformOrigin = "center center",
	style,
	children,
}) => {
	return (
		<AbsoluteFill
			style={{
				perspective: `${perspective}px`,
				transformStyle: "preserve-3d",
				...style,
			}}
		>
			<AbsoluteFill
				style={{
					transformOrigin,
					transformStyle: "preserve-3d",
					transform: `translate3d(${x.toFixed(2)}px, ${y.toFixed(2)}px, 0) scale(${scale.toFixed(4)}) rotateX(${rotateX.toFixed(2)}deg) rotateY(${rotateY.toFixed(2)}deg)`,
				}}
			>
				{children}
			</AbsoluteFill>
		</AbsoluteFill>
	);
};

export interface MotionBlurGroupProps {
	dx?: number;
	dy?: number;
	gain?: number;
	maxBlur?: number;
	style?: React.CSSProperties;
	children: React.ReactNode;
}

/**
 * Velocity-linked directional SVG feGaussianBlur wrapper.
 * Skips filter application below 0.1px so stationary UI stays razor-sharp.
 */
export const MotionBlurGroup: React.FC<MotionBlurGroupProps> = ({
	dx = 0,
	dy = 0,
	gain = 0.22,
	maxBlur = 14,
	style,
	children,
}) => {
	const uid = useId().replace(/:/g, "");
	const filterId = `aegis-mblur-${uid}`;
	const blurX = Math.min(maxBlur, Math.abs(dx) * gain);
	const blurY = Math.min(maxBlur, Math.abs(dy) * gain);
	const isActive = blurX >= 0.1 || blurY >= 0.1;

	return (
		<div style={{ position: "relative", ...style }}>
			{isActive ? (
				<svg
					width="0"
					height="0"
					style={{ position: "absolute", pointerEvents: "none" }}
				>
					<title>Motion Blur Filter</title>
					<defs>
						<filter id={filterId} x="-20%" y="-20%" width="140%" height="140%">
							<feGaussianBlur
								in="SourceGraphic"
								stdDeviation={`${blurX.toFixed(2)} ${blurY.toFixed(2)}`}
							/>
						</filter>
					</defs>
				</svg>
			) : null}
			<div style={{ filter: isActive ? `url(#${filterId})` : undefined }}>
				{children}
			</div>
		</div>
	);
};

export interface SpecularCardProps {
	children: React.ReactNode;
	polarity?: ThemePolarity;
	accentColor?: string;
	borderColor?: string;
	backgroundColor?: string;
	borderRadius?: number;
	padding?: number | string;
	sweepDelay?: number;
	sweepDuration?: number;
	glowIntensity?: number;
	style?: React.CSSProperties;
}

/**
 * Specular glass card with frame-driven rim-light sweep supporting dark and editorial light polarities.
 */
export const SpecularCard: React.FC<SpecularCardProps> = ({
	children,
	polarity = "dark",
	accentColor,
	borderColor,
	backgroundColor,
	borderRadius = 20,
	padding = 28,
	sweepDelay = 12,
	sweepDuration = 54,
	glowIntensity,
	style,
}) => {
	const frame = useCurrentFrame();
	const pal = paletteFor(polarity);
	const resolvedAccent = accentColor ?? pal.accent;
	const resolvedBorder = borderColor ?? pal.border;
	const resolvedBg = backgroundColor ?? pal.surface;
	const resolvedGlow = glowIntensity ?? (polarity === "light" ? 0.1 : 0.18);

	const sweepProgress = interpolate(
		frame,
		[sweepDelay, sweepDelay + sweepDuration],
		[-35, 135],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	const sweepAlpha = interpolate(
		frame,
		[sweepDelay, sweepDelay + sweepDuration * 0.45, sweepDelay + sweepDuration],
		[0, resolvedGlow, 0.03],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);

	return (
		<div
			style={{
				position: "relative",
				backgroundColor: resolvedBg,
				borderRadius,
				border: `1px solid ${resolvedBorder}`,
				padding,
				overflow: "hidden",
				boxShadow:
					polarity === "light"
						? `0 20px 50px -18px rgba(15, 23, 42, 0.14), inset 0 1px 0 rgba(255, 255, 255, 0.9), 0 0 24px -14px ${resolvedAccent}33`
						: `0 24px 64px -20px rgba(0, 0, 0, 0.78), inset 0 1px 0 rgba(248, 250, 252, 0.09), 0 0 36px -18px ${resolvedAccent}55`,
				...style,
			}}
		>
			{/* Top specular hairline */}
			<div
				style={{
					position: "absolute",
					top: 0,
					left: "8%",
					right: "8%",
					height: 1,
					pointerEvents: "none",
					background: `linear-gradient(90deg, transparent 0%, ${resolvedAccent}99 50%, transparent 100%)`,
					opacity: 0.65,
				}}
			/>

			{/* Deterministic diagonal rim-light sweep */}
			<div
				style={{
					position: "absolute",
					inset: 0,
					pointerEvents: "none",
					background: `linear-gradient(115deg, transparent ${sweepProgress - 18}%, ${resolvedAccent} ${sweepProgress}%, transparent ${sweepProgress + 18}%)`,
					opacity: sweepAlpha,
				}}
			/>

			<div
				style={{
					position: "relative",
					zIndex: 1,
					height:
						style?.flex !== undefined || style?.height !== undefined
							? "100%"
							: undefined,
					display: style?.display === "flex" ? "flex" : undefined,
					flexDirection: style?.flexDirection,
					justifyContent: style?.justifyContent,
					alignItems: style?.alignItems,
					gap: style?.gap,
				}}
			>
				{children}
			</div>
		</div>
	);
};

export interface MorphPillShape {
	width: number;
	height: number;
	borderRadius: number;
	backgroundColor: string;
	borderColor: string;
}

export interface MorphPillProps {
	from: MorphPillShape;
	to: MorphPillShape;
	startFrame?: number;
	progress?: number;
	children?: React.ReactNode;
	style?: React.CSSProperties;
}

/**
 * Container morph pill interpolating geometry & palette via damped spring or overshoot curve.
 */
export const MorphPill: React.FC<MorphPillProps> = ({
	from,
	to,
	startFrame = 0,
	progress,
	children,
	style,
}) => {
	const frame = useCurrentFrame();
	const { fps } = useVideoConfig();

	const springVal = spring({
		frame: Math.max(0, frame - startFrame),
		fps,
		config: SPRINGS.morph,
	});

	const t =
		progress !== undefined
			? interpolate(progress, [0, 1], [0, 1], {
					easing: EASINGS.tactileOvershoot,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				})
			: springVal;

	const colorT = Math.min(1, Math.max(0, t));
	const width = interpolate(t, [0, 1], [from.width, to.width], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const height = interpolate(t, [0, 1], [from.height, to.height], {
		easing: EASINGS.snappyDecel,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});
	const borderRadius = interpolate(
		t,
		[0, 1],
		[from.borderRadius, to.borderRadius],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const backgroundColor = interpolateColors(
		colorT,
		[0, 1],
		[from.backgroundColor, to.backgroundColor],
	);
	const borderColor = interpolateColors(
		colorT,
		[0, 1],
		[from.borderColor, to.borderColor],
	);

	return (
		<div
			style={{
				width,
				height,
				borderRadius,
				backgroundColor,
				border: `1.5px solid ${borderColor}`,
				display: "flex",
				alignItems: "center",
				justifyContent: "center",
				overflow: "hidden",
				boxSizing: "border-box",
				...style,
			}}
		>
			{children}
		</div>
	);
};

export interface StaggerTextProps {
	text: string;
	startFrame?: number;
	staggerFrames?: number;
	weight?: "heavy" | "normal" | "light";
	mode?: "word" | "line";
	gapPx?: number;
	style?: React.CSSProperties;
	tokenStyle?: React.CSSProperties;
}

/**
 * Weight-tiered waterfall kinetic text reveal combining opacity, translateY, and blur.
 */
export const StaggerText: React.FC<StaggerTextProps> = ({
	text,
	startFrame = 0,
	staggerFrames,
	weight = "normal",
	mode = "word",
	gapPx = 14,
	style,
	tokenStyle,
}) => {
	const frame = useCurrentFrame();
	const { fps } = useVideoConfig();

	const tier =
		weight === "heavy"
			? { offsetY: 64, spring: SPRINGS.heavy, defaultStagger: 5, blurStart: 10 }
			: weight === "light"
				? {
						offsetY: 32,
						spring: SPRINGS.crisp,
						defaultStagger: 3,
						blurStart: 6,
					}
				: {
						offsetY: 44,
						spring: SPRINGS.crisp,
						defaultStagger: 4,
						blurStart: 8,
					};

	const step = staggerFrames ?? tier.defaultStagger;
	const rawTokens = mode === "line" ? text.split("\n") : text.split(" ");
	const seen = new Map<string, number>();
	const tokens = rawTokens.map((token, order) => {
		const count = (seen.get(token) ?? 0) + 1;
		seen.set(token, count);
		return { token, order, key: `${token}#${count}` };
	});

	return (
		<div
			style={{
				display: "flex",
				flexWrap: "wrap",
				flexDirection: mode === "line" ? "column" : "row",
				gap: mode === "line" ? 10 : gapPx,
				...style,
			}}
		>
			{tokens.map(({ token, order, key }) => {
				const localFrame = frame - startFrame - order * step;
				const p =
					localFrame <= 0
						? 0
						: spring({
								frame: localFrame,
								fps,
								config: tier.spring,
							});
				const opacity = interpolate(localFrame, [0, 8], [0, 1], {
					easing: EASINGS.snappyDecel,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				});
				const translateY = interpolate(p, [0, 1], [tier.offsetY, 0], {
					easing: EASINGS.snappyDecel,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				});
				const blurPx = interpolate(localFrame, [0, 10], [tier.blurStart, 0], {
					easing: EASINGS.snappyDecel,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				});

				return (
					<span
						key={key}
						style={{
							display: "inline-block",
							opacity,
							transform: `translateY(${translateY.toFixed(2)}px)`,
							filter: blurPx > 0.15 ? `blur(${blurPx.toFixed(2)}px)` : "none",
							...tokenStyle,
						}}
					>
						{token}
					</span>
				);
			})}
		</div>
	);
};

export interface CutTheCurveProps {
	children: React.ReactNode;
	enterTravel?: number;
	exitTravel?: number;
	enterDuration?: number;
	exitDuration?: number;
	direction?: "left" | "right" | "up" | "down";
	disableEnter?: boolean;
	disableExit?: boolean;
	style?: React.CSSProperties;
}

/**
 * Velocity-matched partial-travel (+/-230px) scene transition wrapper.
 * Honors cut-the-curve mirrored power4 curves and early exit fade over opaque #090B10 ground.
 */
export const CutTheCurve: React.FC<CutTheCurveProps> = ({
	children,
	enterTravel = 230,
	exitTravel = 230,
	enterDuration = 20,
	exitDuration = 18,
	direction = "left",
	disableEnter = false,
	disableExit = false,
	style,
}) => {
	const frame = useCurrentFrame();
	const { durationInFrames } = useVideoConfig();

	const sign = direction === "left" || direction === "up" ? 1 : -1;
	const isHorizontal = direction === "left" || direction === "right";

	let offset = 0;
	let opacity = 1;
	let blur = 0;

	if (!disableEnter && frame < enterDuration) {
		offset = interpolate(frame, [0, enterDuration], [sign * enterTravel, 0], {
			easing: POWER4_OUT,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		});
		opacity = interpolate(
			frame,
			[0, Math.round(enterDuration * 0.75)],
			[0.35, 1],
			{
				easing: POWER4_OUT,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			},
		);
		blur = interpolate(frame, [0, Math.round(enterDuration * 0.7)], [8, 0], {
			easing: POWER4_OUT,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		});
	} else if (!disableExit && frame >= durationInFrames - exitDuration) {
		const exitStart = durationInFrames - exitDuration;
		const fadeEnd = exitStart + Math.round(exitDuration * 0.72);
		offset = interpolate(
			frame,
			[exitStart, durationInFrames],
			[0, -sign * exitTravel],
			{
				easing: POWER4_IN,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			},
		);
		opacity = interpolate(frame, [exitStart, fadeEnd], [1, 0], {
			easing: POWER4_IN,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		});
		blur = interpolate(frame, [exitStart, durationInFrames], [0, 8], {
			easing: POWER4_IN,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		});
	}

	const transform = isHorizontal
		? `translate3d(${offset.toFixed(2)}px, 0, 0)`
		: `translate3d(0, ${offset.toFixed(2)}px, 0)`;

	return (
		<AbsoluteFill
			style={{
				transform,
				opacity,
				filter: blur > 0.15 ? `blur(${blur.toFixed(2)}px)` : undefined,
				...style,
			}}
		>
			{children}
		</AbsoluteFill>
	);
};

export interface HudOverlayProps {
	sceneIndex: number;
	totalScenes?: number;
	sceneTitle: string;
	globalStartFrame: number;
	polarity?: ThemePolarity;
	accentColor?: string;
	statusTag?: string;
}

function pad2(n: number): string {
	return String(Math.floor(n)).padStart(2, "0");
}

function pad3(n: number): string {
	return String(Math.floor(n)).padStart(3, "0");
}

/**
 * Minimalist technical HUD strictly outside the 80-85% title-safe stage.
 * Computes globalProgressPct against TOTAL_FRAMES so progress climbs monotonically 000% -> 100%.
 */
export const HudOverlay: React.FC<HudOverlayProps> = ({
	sceneIndex,
	totalScenes = 6,
	sceneTitle,
	globalStartFrame,
	polarity = "dark",
	accentColor,
	statusTag = "ZERO-TRUST // LOCAL-FIRST",
}) => {
	const localFrame = useCurrentFrame();
	const { fps } = useVideoConfig();
	const globalFrame = globalStartFrame + localFrame;
	const pal = paletteFor(polarity);
	const resolvedAccent = accentColor ?? pal.accent;

	const totalSec = Math.floor(globalFrame / fps);
	const mins = Math.floor(totalSec / 60);
	const secs = totalSec % 60;
	const remFrames = globalFrame % fps;
	const timecode = `${pad2(mins)}:${pad2(secs)}:${pad2(remFrames)}`;

	const globalProgressPct = Math.min(
		100,
		Math.round((globalFrame / Math.max(1, TOTAL_FRAMES - 1)) * 100),
	);

	return (
		<AbsoluteFill style={{ pointerEvents: "none" }}>
			{/* Subtle outer corner reticles */}
			<div
				style={{
					position: "absolute",
					top: 22,
					left: 28,
					width: 18,
					height: 18,
					borderTop: `2px solid ${resolvedAccent}66`,
					borderLeft: `2px solid ${resolvedAccent}66`,
				}}
			/>
			<div
				style={{
					position: "absolute",
					top: 22,
					right: 28,
					width: 18,
					height: 18,
					borderTop: `2px solid ${resolvedAccent}66`,
					borderRight: `2px solid ${resolvedAccent}66`,
				}}
			/>
			<div
				style={{
					position: "absolute",
					bottom: 22,
					left: 28,
					width: 18,
					height: 18,
					borderBottom: `2px solid ${resolvedAccent}66`,
					borderLeft: `2px solid ${resolvedAccent}66`,
				}}
			/>
			<div
				style={{
					position: "absolute",
					bottom: 22,
					right: 28,
					width: 18,
					height: 18,
					borderBottom: `2px solid ${resolvedAccent}66`,
					borderRight: `2px solid ${resolvedAccent}66`,
				}}
			/>

			{/* Top edge telemetry bar */}
			<div
				style={{
					position: "absolute",
					top: 26,
					left: 60,
					right: 60,
					display: "flex",
					justifyContent: "space-between",
					alignItems: "center",
					fontFamily: FONTS.mono,
					fontSize: 15,
					letterSpacing: "0.08em",
					color: pal.textMuted,
					...FONTS.tabularNums,
				}}
			>
				<div style={{ display: "flex", alignItems: "center", gap: 12 }}>
					<span
						style={{
							width: 8,
							height: 8,
							borderRadius: "50%",
							backgroundColor: resolvedAccent,
							display: "inline-block",
						}}
					/>
					<span style={{ color: pal.text, fontWeight: 600 }}>
						SCENE {pad2(sceneIndex)} / {pad2(totalScenes)}
					</span>
					<span style={{ opacity: 0.45 }}>|</span>
					<span>{sceneTitle.toUpperCase()}</span>
				</div>

				<div style={{ display: "flex", alignItems: "center", gap: 18 }}>
					<span style={{ color: resolvedAccent }}>{statusTag}</span>
					<span style={{ opacity: 0.45 }}>|</span>
					<span style={{ color: pal.text }}>{timecode}</span>
				</div>
			</div>

			{/* Bottom edge timeline progress */}
			<div
				style={{
					position: "absolute",
					bottom: 26,
					left: 60,
					right: 60,
					display: "flex",
					justifyContent: "space-between",
					alignItems: "center",
					fontFamily: FONTS.mono,
					fontSize: 14,
					letterSpacing: "0.08em",
					color: pal.textMuted,
					...FONTS.tabularNums,
				}}
			>
				<span>{"AEGIS-MCP // DETERMINISTIC CRYPTOGRAPHIC TRUST"}</span>
				<div style={{ display: "flex", alignItems: "center", gap: 12 }}>
					<div
						style={{
							width: 160,
							height: 4,
							borderRadius: 2,
							backgroundColor: pal.border,
							overflow: "hidden",
						}}
					>
						<div
							style={{
								width: `${globalProgressPct}%`,
								height: "100%",
								backgroundColor: resolvedAccent,
							}}
						/>
					</div>
					<span style={{ color: pal.text }}>{pad3(globalProgressPct)}%</span>
				</div>
			</div>
		</AbsoluteFill>
	);
};

export interface CursorWaypoint {
	readonly frame: number;
	readonly x: number;
	readonly y: number;
	readonly click?: boolean;
}

export interface AnimatedCursorProps {
	waypoints: readonly CursorWaypoint[];
	enterFrame?: number;
	exitFrame?: number;
	accentColor?: string;
	dragBadge?: {
		readonly label: string;
		readonly visible: boolean;
		readonly polarity?: ThemePolarity;
	};
}

/**
 * Deterministic virtual actor cursor gliding between waypoints via cubic-bezier easing,
 * with tactile click squash (scale 0.86), ripple ring, and optional drag-and-drop file badge.
 */
export const AnimatedCursor: React.FC<AnimatedCursorProps> = ({
	waypoints,
	enterFrame = 0,
	exitFrame,
	accentColor = COLORS.accent,
	dragBadge,
}) => {
	const frame = useCurrentFrame();
	if (waypoints.length === 0 || frame < enterFrame) {
		return null;
	}
	if (exitFrame !== undefined && frame > exitFrame) {
		return null;
	}

	let curX = waypoints[0].x;
	let curY = waypoints[0].y;
	for (let i = 0; i < waypoints.length - 1; i++) {
		const a = waypoints[i];
		const b = waypoints[i + 1];
		if (frame >= a.frame && frame <= b.frame) {
			curX = interpolate(frame, [a.frame, b.frame], [a.x, b.x], {
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			});
			curY = interpolate(frame, [a.frame, b.frame], [a.y, b.y], {
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			});
			break;
		}
		if (frame > b.frame) {
			curX = b.x;
			curY = b.y;
		}
	}

	const enterOpacity = interpolate(
		frame,
		[enterFrame, enterFrame + 10],
		[0, 1],
		{
			easing: EASINGS.snappyDecel,
			extrapolateLeft: "clamp",
			extrapolateRight: "clamp",
		},
	);
	const exitOpacity =
		exitFrame !== undefined
			? interpolate(frame, [exitFrame - 10, exitFrame], [1, 0], {
					easing: EASINGS.snappyDecel,
					extrapolateLeft: "clamp",
					extrapolateRight: "clamp",
				})
			: 1;

	let clickScale = 1;
	let rippleRadius = 0;
	let rippleOpacity = 0;
	for (const wp of waypoints) {
		if (!wp.click) {
			continue;
		}
		const dt = frame - wp.frame;
		if (dt >= 0 && dt <= 24) {
			clickScale = interpolate(dt, [0, 5, 14], [1, 0.84, 1], {
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			});
			rippleRadius = interpolate(dt, [0, 22], [6, 54], {
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			});
			rippleOpacity = interpolate(dt, [0, 4, 22], [0, 0.85, 0], {
				easing: EASINGS.snappyDecel,
				extrapolateLeft: "clamp",
				extrapolateRight: "clamp",
			});
		}
	}

	const badgePol = paletteFor(dragBadge?.polarity ?? "dark");

	return (
		<div
			style={{
				position: "absolute",
				left: 0,
				top: 0,
				transform: `translate3d(${curX.toFixed(2)}px, ${curY.toFixed(2)}px, 0)`,
				opacity: Math.min(enterOpacity, exitOpacity),
				pointerEvents: "none",
				zIndex: 60,
			}}
		>
			{rippleOpacity > 0.02 ? (
				<div
					style={{
						position: "absolute",
						left: -rippleRadius,
						top: -rippleRadius,
						width: rippleRadius * 2,
						height: rippleRadius * 2,
						borderRadius: "50%",
						border: `2.5px solid ${accentColor}`,
						opacity: rippleOpacity,
					}}
				/>
			) : null}

			{dragBadge?.visible ? (
				<div
					style={{
						position: "absolute",
						left: 22,
						top: 18,
						padding: "8px 14px",
						borderRadius: 10,
						backgroundColor: badgePol.surface,
						border: `1.5px solid ${accentColor}`,
						color: badgePol.text,
						fontFamily: FONTS.mono,
						fontSize: 16,
						fontWeight: 600,
						whiteSpace: "nowrap",
						boxShadow: `0 12px 28px -8px rgba(0, 0, 0, 0.45), 0 0 16px -4px ${accentColor}55`,
						display: "flex",
						alignItems: "center",
						gap: 8,
					}}
				>
					<AegisIcons.FileCode size={16} color={accentColor} />
					<span>{dragBadge.label}</span>
				</div>
			) : null}

			<svg
				width="34"
				height="38"
				viewBox="0 0 28 32"
				style={{
					transform: `scale(${clickScale.toFixed(3)})`,
					transformOrigin: "4px 4px",
					filter: "drop-shadow(0 6px 10px rgba(0,0,0,0.45))",
				}}
			>
				<title>Interactive Cursor</title>
				<path
					d="M3 2L24 15.5L13.5 17.8L9.2 28L3 2Z"
					fill="#FFFFFF"
					stroke="#0F172A"
					strokeWidth="2.2"
					strokeLinejoin="round"
				/>
			</svg>
		</div>
	);
};

export interface PolarityWipeProps {
	children: React.ReactNode;
	durationFrames?: number;
	origin?: string;
}

/**
 * Circular clip-path expansion reveal for crisp dark <-> light polarity chapter switches.
 */
export const PolarityWipe: React.FC<PolarityWipeProps> = ({
	children,
	durationFrames = 22,
	origin = "50% 50%",
}) => {
	const frame = useCurrentFrame();
	const pct = interpolate(frame, [0, durationFrames], [0, 150], {
		easing: POWER4_OUT,
		extrapolateLeft: "clamp",
		extrapolateRight: "clamp",
	});

	return (
		<AbsoluteFill
			style={{
				clipPath:
					pct >= 149 ? undefined : `circle(${pct.toFixed(1)}% at ${origin})`,
			}}
		>
			{children}
		</AbsoluteFill>
	);
};

export interface ChapterChromeProps {
	sceneIndex: number;
	sceneTitle: string;
	globalStartFrame: number;
	polarity?: ThemePolarity;
	accentColor?: string;
	hideHeader?: boolean;
	hideProgress?: boolean;
}

/**
 * Minimalist non-PPT film chrome: compact top-left Protocol Lattice chapter tag
 * + 2px bottom progress hairline. Automatically hides when full-bleed hero shots need the stage.
 */
export const ChapterChrome: React.FC<ChapterChromeProps> = ({
	sceneIndex,
	sceneTitle,
	globalStartFrame,
	polarity = "dark",
	accentColor,
	hideHeader = false,
	hideProgress = false,
}) => {
	const localFrame = useCurrentFrame();
	const globalFrame = globalStartFrame + localFrame;
	const pal = paletteFor(polarity);
	const resolvedAccent = accentColor ?? pal.accent;
	const globalProgressPct = Math.min(
		100,
		(globalFrame / Math.max(1, TOTAL_FRAMES - 1)) * 100,
	);

	return (
		<AbsoluteFill style={{ pointerEvents: "none", zIndex: 45 }}>
			{!hideHeader ? (
				<div
					style={{
						position: "absolute",
						top: 26,
						left: 40,
						display: "flex",
						alignItems: "center",
						gap: 10,
						padding: "6px 14px 6px 10px",
						borderRadius: 999,
						backgroundColor:
							polarity === "light"
								? "rgba(255, 255, 255, 0.78)"
								: "rgba(15, 23, 42, 0.65)",
						border: `1px solid ${pal.border}`,
						backdropFilter: "blur(8px)",
						fontFamily: FONTS.mono,
						fontSize: 13,
						fontWeight: 600,
						letterSpacing: "0.08em",
						color: pal.textMuted,
						...FONTS.tabularNums,
					}}
				>
					<AegisMark size={18} color={resolvedAccent} />
					<span style={{ color: pal.text }}>{pad2(sceneIndex)}</span>
					<span style={{ opacity: 0.35 }}>/</span>
					<span>{sceneTitle.toUpperCase()}</span>
				</div>
			) : null}

			{!hideProgress ? (
				<div
					style={{
						position: "absolute",
						left: 0,
						right: 0,
						bottom: 0,
						height: 3,
						backgroundColor:
							polarity === "light"
								? "rgba(15, 23, 42, 0.08)"
								: "rgba(255, 255, 255, 0.06)",
					}}
				>
					<div
						style={{
							width: `${globalProgressPct.toFixed(2)}%`,
							height: "100%",
							background: `linear-gradient(90deg, ${resolvedAccent}, ${pal.clean})`,
						}}
					/>
				</div>
			) : null}
		</AbsoluteFill>
	);
};

export interface BreathingFloatProps {
	amplitude?: number;
	speed?: number;
	phase?: number;
	scalePulse?: number;
	style?: React.CSSProperties;
	children: React.ReactNode;
}

/**
 * Deterministic sin-wave idle micro-motion so resting hero elements stay alive.
 */
export const BreathingFloat: React.FC<BreathingFloatProps> = ({
	amplitude = 4,
	speed = 0.045,
	phase = 0,
	scalePulse = 0.004,
	style,
	children,
}) => {
	const frame = useCurrentFrame();
	const dy = Math.sin(frame * speed + phase) * amplitude;
	const scale = 1 + Math.cos(frame * speed * 0.8 + phase) * scalePulse;
	return (
		<div
			style={{
				transform: `translate3d(0, ${dy.toFixed(2)}px, 0) scale(${scale.toFixed(4)})`,
				...style,
			}}
		>
			{children}
		</div>
	);
};

export interface GlitchBurstProps {
	triggerFrame: number;
	duration?: number;
	intensity?: number;
	style?: React.CSSProperties;
	children: React.ReactNode;
}

/**
 * Deterministic chromatic/horizontal-offset glitch burst for threat & attack impacts.
 */
export const GlitchBurst: React.FC<GlitchBurstProps> = ({
	triggerFrame,
	duration = 14,
	intensity = 8,
	style,
	children,
}) => {
	const frame = useCurrentFrame();
	const dt = frame - triggerFrame;
	const active = dt >= 0 && dt <= duration;
	if (!active) {
		return <div style={style}>{children}</div>;
	}
	const env = 1 - dt / duration;
	const dx = Math.sin(dt * 3.7) * intensity * env;
	const dy = Math.cos(dt * 5.1) * (intensity * 0.35) * env;
	const shadowPx = Math.max(1, Math.round(4 * env));

	return (
		<div
			style={{
				transform: `translate3d(${dx.toFixed(2)}px, ${dy.toFixed(2)}px, 0)`,
				filter: `drop-shadow(${shadowPx}px 0 0 rgba(239,68,68,0.65)) drop-shadow(-${shadowPx}px 0 0 rgba(56,189,248,0.65))`,
				...style,
			}}
		>
			{children}
		</div>
	);
};

/**
 * Frame-locked English voiceover track reading VO_BEATS from voiceover-map.ts.
 */
export const VoiceoverTrack: React.FC = () => {
	return (
		<>
			{VO_BEATS.map((beat) => (
				<Sequence
					key={beat.id}
					from={beat.startFrame}
					durationInFrames={beat.audioFrames + 4}
				>
					<Audio src={staticFile(beat.file)} volume={1.0} />
				</Sequence>
			))}
		</>
	);
};

/**
 * Deterministic Earshot + Openverse SFX & sidechain-ducked BGM sequencer aligned to BEATS in theme.ts.
 */
export const SfxTrack: React.FC = () => {
	return (
		<>
			<Sequence from={0} durationInFrames={TOTAL_FRAMES}>
				<Loop durationInFrames={Math.min(TOTAL_FRAMES, 12000)}>
					<Audio
						src={staticFile(`sfx/${BGM_ASSET}`)}
						volume={(loopLocalFrame) => {
							const base = isVoActiveAtFrame(loopLocalFrame)
								? dbToLinear(-30)
								: dbToLinear(-22);
							const fadeIn = interpolate(loopLocalFrame, [0, 36], [0, 1], {
								extrapolateLeft: "clamp",
								extrapolateRight: "clamp",
							});
							const fadeOut = interpolate(
								loopLocalFrame,
								[Math.max(0, TOTAL_FRAMES - 144), TOTAL_FRAMES],
								[1, 0],
								{
									extrapolateLeft: "clamp",
									extrapolateRight: "clamp",
								},
							);
							return base * fadeIn * fadeOut;
						}}
					/>
				</Loop>
			</Sequence>

			{BEATS.map((beat) => {
				const volume = dbToLinear(beat.gainDb);
				const peakShiftFrames = Math.round((beat.peakOffsetSec ?? 0) * FPS);
				const startFrame = Math.max(0, beat.frame - peakShiftFrames);
				return (
					<Sequence
						key={beat.id}
						from={startFrame}
						durationInFrames={beat.durationFrames + peakShiftFrames}
					>
						<Audio src={staticFile(`sfx/${beat.sfx}`)} volume={volume} />
					</Sequence>
				);
			})}
		</>
	);
};
