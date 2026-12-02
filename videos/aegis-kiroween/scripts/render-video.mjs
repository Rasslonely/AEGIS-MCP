/**
 * Resumable V2 video renderer:
 * - Stage A: Deterministically mixes VO_BEATS + BEATS SFX with global VO ducking and -14 LUFS mastering into out/chunks/master-audio.m4a.
 * - Stage B: Renders each of the 6 scenes as an independent muted video chunk under out/chunks/ (skipping valid completed chunks).
 * - Stage C: Losslessly concatenates all 6 video chunks and muxes master-audio.m4a into out/aegis-mcp-demo-v2.mp4.
 */

import { execFileSync } from "node:child_process";
import {
	existsSync,
	mkdirSync,
	readdirSync,
	rmSync,
	writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { bundle } from "@remotion/bundler";
import {
	openBrowser,
	renderMedia,
	selectComposition,
} from "@remotion/renderer";
import { build as esbuild } from "esbuild";
import {
	VO_FPS as FPS,
	VO_BEATS,
	VO_SCENES,
	VO_TOTAL_FRAMES,
} from "../src/voiceover-map.ts";

const rootDir = resolve(import.meta.dirname, "..");
const entryPoint = resolve(rootDir, "src", "index.ts");
const outDir = resolve(rootDir, "out");
const chunksDir = resolve(outDir, "chunks");
const masterAudioPath = resolve(chunksDir, "master-audio.m4a");
const filterScriptPath = resolve(chunksDir, "audio-mix.ffscript");
const concatListPath = resolve(chunksDir, "concat.txt");
const finalVideoPath = resolve(outDir, "aegis-mcp-demo-v2.mp4");
const remotionFfmpeg = resolve(
	rootDir,
	"node_modules",
	"@remotion",
	"compositor-win32-x64-msvc",
	"ffmpeg.exe",
);
const isAudioOnly = process.argv.includes("--audio-only");

const SCENE_ORDER = [
	"hook",
	"architecture",
	"howToUse",
	"splitAttack",
	"crucibleProof",
	"outro",
];

function findPlaywrightChrome() {
	const localAppData = process.env.LOCALAPPDATA ?? "";
	const pwDir = join(localAppData, "ms-playwright");
	if (!existsSync(pwDir)) {
		return undefined;
	}
	const entries = readdirSync(pwDir, { withFileTypes: true });
	for (const entry of entries) {
		if (entry.isDirectory() && entry.name.startsWith("chromium-")) {
			const candidate = join(pwDir, entry.name, "chrome-win64", "chrome.exe");
			if (existsSync(candidate)) {
				return candidate;
			}
		}
	}
	for (const entry of entries) {
		if (
			entry.isDirectory() &&
			entry.name.startsWith("chromium_headless_shell-")
		) {
			const candidate = join(
				pwDir,
				entry.name,
				"chrome-headless-shell-win64",
				"chrome-headless-shell.exe",
			);
			if (existsSync(candidate)) {
				return candidate;
			}
		}
	}
	return undefined;
}

async function loadThemeTimeline() {
	const themeEvalPath = resolve(chunksDir, ".theme-eval.mjs");
	await esbuild({
		entryPoints: [resolve(rootDir, "src", "theme.ts")],
		outfile: themeEvalPath,
		bundle: true,
		platform: "node",
		format: "esm",
		packages: "external",
	});
	try {
		const mod = await import(
			`${pathToFileURL(themeEvalPath).href}?t=${Date.now()}`
		);
		return {
			beats: mod.BEATS,
			dbToLinear: mod.dbToLinear,
		};
	} finally {
		rmSync(themeEvalPath, { force: true });
	}
}

function getChunkFrameCount(chunkPath) {
	if (!existsSync(chunkPath)) {
		return -1;
	}
	try {
		const output = execFileSync(
			"ffprobe",
			[
				"-v",
				"error",
				"-select_streams",
				"v:0",
				"-count_frames",
				"-show_entries",
				"stream=nb_read_frames",
				"-of",
				"default=nw=1:nk=1",
				chunkPath,
			],
			{ encoding: "utf8" },
		).trim();
		const parsed = Number.parseInt(output, 10);
		return Number.isFinite(parsed) ? parsed : -1;
	} catch {
		return -1;
	}
}

function buildMasterAudio(beats, dbToLinear) {
	const totalSeconds = VO_TOTAL_FRAMES / FPS;
	const totalDurStr = totalSeconds.toFixed(3);
	const duckLinear = dbToLinear(-28).toFixed(6);
	const ambientLinear = dbToLinear(-22).toFixed(6);

	const activeWindows = VO_BEATS.map((beat) => {
		const s = (beat.startFrame / FPS).toFixed(3);
		const e = (beat.endFrame / FPS).toFixed(3);
		return `between(t,${s},${e})`;
	});
	const duckExpr = `if(gt(${activeWindows.join("+")},0),${duckLinear},${ambientLinear})`;

	const ffmpegArgs = [
		"-y",
		"-stream_loop",
		"-1",
		"-i",
		resolve(rootDir, "public", "sfx", "ambient_bed.wav"),
	];

	const filterLines = [
		`[0:a]aresample=48000,aformat=channel_layouts=stereo,atrim=0:${totalDurStr},asetpts=PTS-STARTPTS,volume=eval=frame:volume='${duckExpr}',afade=t=out:st=${(totalSeconds - 0.75).toFixed(3)}:d=0.75[amb]`,
	];
	const mixLabels = ["[amb]"];
	let inputIdx = 1;

	for (const [i, beat] of VO_BEATS.entries()) {
		ffmpegArgs.push("-i", resolve(rootDir, "public", beat.file));
		const startMs = Math.round((beat.startFrame / FPS) * 1000);
		const delayStep = startMs > 0 ? `adelay=${startMs}|${startMs},` : "";
		const label = `[vo${i}]`;
		filterLines.push(
			`[${inputIdx}:a]aresample=48000,aformat=channel_layouts=stereo,${delayStep}apad=whole_dur=${totalDurStr}${label}`,
		);
		mixLabels.push(label);
		inputIdx += 1;
	}

	const sfxBeats = beats.filter((beat) => beat.sfx !== "ambient_bed.wav");
	for (const [j, beat] of sfxBeats.entries()) {
		ffmpegArgs.push("-i", resolve(rootDir, "public", "sfx", beat.sfx));
		const startMs = Math.round((beat.frame / FPS) * 1000);
		const delayStep = startMs > 0 ? `adelay=${startMs}|${startMs},` : "";
		const gain = dbToLinear(beat.gainDb).toFixed(6);
		const label = `[sfx${j}]`;
		filterLines.push(
			`[${inputIdx}:a]aresample=48000,aformat=channel_layouts=stereo,volume=${gain},${delayStep}apad=whole_dur=${totalDurStr}${label}`,
		);
		mixLabels.push(label);
		inputIdx += 1;
	}

	filterLines.push(
		`${mixLabels.join("")}amix=inputs=${mixLabels.length}:duration=first:normalize=0,alimiter=limit=0.95,loudnorm=I=-14:TP=-1.5:LRA=11[aout]`,
	);

	const filterComplex = filterLines.join(";");
	writeFileSync(filterScriptPath, `${filterLines.join(";\n")}\n`, "utf8");
	console.log(
		`[audio-v2] Mixing ${VO_BEATS.length} VO beats + ${sfxBeats.length} SFX + ambient bed (${totalDurStr}s -> -14 LUFS)...`,
	);

	ffmpegArgs.push(
		"-filter_complex",
		filterComplex,
		"-map",
		"[aout]",
		"-c:a",
		"aac",
		"-b:a",
		"192k",
		"-ar",
		"48000",
		"-ac",
		"2",
		"-t",
		totalDurStr,
		masterAudioPath,
	);

	execFileSync("ffmpeg", ffmpegArgs, { stdio: "inherit" });
	console.log(`[audio-v2] Master audio written: ${masterAudioPath}`);
}

mkdirSync(chunksDir, { recursive: true });

const { beats, dbToLinear } = await loadThemeTimeline();
buildMasterAudio(beats, dbToLinear);

if (isAudioOnly) {
	console.log("[audio-v2] --audio-only complete; skipping video chunk render.");
	process.exit(0);
}

const browserExecutable = findPlaywrightChrome();
console.log(
	`[render-v2] Bundling ${entryPoint} (browser=${browserExecutable ?? "auto"})...`,
);

const serveUrl = await bundle({
	entryPoint,
	publicDir: resolve(rootDir, "public"),
});

const browser = await openBrowser("chrome", {
	browserExecutable: browserExecutable ?? null,
});

const chunkPaths = [];
try {
	const composition = await selectComposition({
		serveUrl,
		id: "AegisKiroweenDemo",
		puppeteerInstance: browser,
	});

	for (const sceneKey of SCENE_ORDER) {
		const scene = VO_SCENES[sceneKey];
		const chunkPath = resolve(chunksDir, `scene-${scene.id}.mp4`);
		chunkPaths.push(chunkPath);

		const existingFrames = getChunkFrameCount(chunkPath);
		if (existingFrames === scene.duration) {
			console.log(
				`[render-v2] Skipping valid chunk scene-${scene.id}.mp4 (${existingFrames} frames)`,
			);
			continue;
		}

		let lastLoggedPct = -20;
		const startFrame = scene.start;
		const endFrame = scene.end - 1;
		console.log(
			`[render-v2] Rendering scene-${scene.id}.mp4 (frames ${startFrame}..${endFrame}, ${scene.duration}f)...`,
		);

		await renderMedia({
			composition,
			serveUrl,
			codec: "h264",
			crf: 18,
			pixelFormat: "yuv420p",
			x264Preset: "fast",
			muted: true,
			concurrency: 4,
			overwrite: true,
			frameRange: [startFrame, endFrame],
			outputLocation: chunkPath,
			puppeteerInstance: browser,
			onProgress: ({ progress, renderedFrames, encodedFrames }) => {
				const pct = Math.floor(progress * 100);
				if (pct >= lastLoggedPct + 20 || pct === 100) {
					lastLoggedPct = pct;
					console.log(
						`[render-v2] scene-${scene.id}: ${pct}% (rendered=${renderedFrames}, encoded=${encodedFrames})`,
					);
				}
			},
		});
		console.log(`[render-v2] Completed chunk: ${chunkPath}`);
	}
} finally {
	await browser.close({ silent: false });
}

const concatBody = chunkPaths
	.map((p) => `file '${p.replaceAll("\\", "/").replaceAll("'", "'\\''")}'`)
	.join("\n");
writeFileSync(concatListPath, `${concatBody}\n`, "utf8");

const muxFfmpegBin = existsSync(remotionFfmpeg) ? remotionFfmpeg : "ffmpeg";
console.log(
	`[render-v2] Lossless concat + master audio mux -> ${finalVideoPath} (${muxFfmpegBin})...`,
);
execFileSync(
	muxFfmpegBin,
	[
		"-y",
		"-f",
		"concat",
		"-safe",
		"0",
		"-i",
		concatListPath,
		"-i",
		masterAudioPath,
		"-map",
		"0:v:0",
		"-map",
		"1:a:0",
		"-c:v",
		"copy",
		"-c:a",
		"copy",
		"-movflags",
		"+faststart",
		finalVideoPath,
	],
	{ stdio: "inherit" },
);
console.log(`[render-v2] Final video ready: ${finalVideoPath}`);
