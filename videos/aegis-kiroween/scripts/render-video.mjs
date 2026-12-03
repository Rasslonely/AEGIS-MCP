/**
 * V3 Video & Broadcast Audio Renderer:
 * - Stage A: Mixes 16 native English VO beats + Openverse CC0 BGM (speech-pocket EQ + sidechain ducking)
 *            + peak-aligned Earshot/Openverse SFX one-shots, then two-pass loudnorm (-16 LUFS / -4.5 dBTP)
 *            into out/chunks-v3/master-audio.m4a using full-featured system ffmpeg.
 * - Stage B: Renders each of the 6 scenes as an independent muted chunk under out/chunks-v3/.
 * - Stage C: Losslessly concatenates chunks and muxes master-audio.m4a into out/aegis-mcp-demo-v3.mp4.
 */

import { execFileSync, spawnSync } from "node:child_process";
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
const chunksDir = resolve(outDir, "chunks-v3");
const masterAudioPath = resolve(chunksDir, "master-audio.m4a");
const concatListPath = resolve(chunksDir, "concat.txt");
const finalVideoPath = resolve(outDir, "aegis-mcp-demo-v3.mp4");

const systemFfmpeg = "C:\\Users\\PC\\.raea\\bin\\ffmpeg.exe";
const remotionFfmpeg = resolve(
	rootDir,
	"node_modules",
	"@remotion",
	"compositor-win32-x64-msvc",
	"ffmpeg.exe",
);
const audioFfmpegBin = existsSync(systemFfmpeg) ? systemFfmpeg : "ffmpeg";
const muxFfmpegBin = existsSync(remotionFfmpeg)
	? remotionFfmpeg
	: audioFfmpegBin;

const isAudioOnly = process.argv.includes("--audio-only");
const forceRender = process.argv.includes("--force");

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
			bgmAsset: mod.BGM_ASSET,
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

function buildMasterAudioTwoPass(beats, bgmAsset, dbToLinear) {
	const totalSeconds = VO_TOTAL_FRAMES / FPS;
	const totalDurStr = totalSeconds.toFixed(3);
	const bgmSrc = resolve(rootDir, "public", "sfx", bgmAsset);
	const bgmBedWav = resolve(chunksDir, "bgm_bed.wav");
	const voBusWav = resolve(chunksDir, "vo_bus.wav");
	const premasterWav = resolve(chunksDir, "premaster.wav");

	console.log(
		`[audio-v3] Preparing Openverse BGM bed (${bgmAsset} -> -22 LUFS, speech-pocket EQ)...`,
	);
	const fadeOutStart = Math.max(0, totalSeconds - 2.4).toFixed(3);
	execFileSync(
		audioFfmpegBin,
		[
			"-nostdin",
			"-y",
			"-loglevel",
			"error",
			"-stream_loop",
			"-1",
			"-i",
			bgmSrc,
			"-t",
			totalDurStr,
			"-af",
			`aresample=48000,aformat=channel_layouts=stereo,highpass=f=35,equalizer=f=3000:t=q:w=1.2:g=-3.5,loudnorm=I=-22:TP=-4:LRA=11,afade=t=in:st=0:d=0.6,afade=t=out:st=${fadeOutStart}:d=2.4`,
			"-c:a",
			"pcm_f32le",
			bgmBedWav,
		],
		{ stdio: "inherit" },
	);

	const voArgs = ["-nostdin", "-y", "-loglevel", "error"];
	const voFilters = [];
	const voLabels = [];
	for (const [i, beat] of VO_BEATS.entries()) {
		voArgs.push("-i", resolve(rootDir, "public", beat.file));
		const startMs = Math.round((beat.startFrame / FPS) * 1000);
		const delayStep = startMs > 0 ? `adelay=${startMs}|${startMs},` : "";
		const label = `[vo${i}]`;
		voFilters.push(
			`[${i}:a]aresample=48000,aformat=channel_layouts=stereo,${delayStep}apad=whole_dur=${totalDurStr}${label}`,
		);
		voLabels.push(label);
	}
	voFilters.push(
		`${voLabels.join("")}amix=inputs=${voLabels.length}:duration=first:normalize=0[vo_bus]`,
	);
	execFileSync(
		audioFfmpegBin,
		[
			...voArgs,
			"-filter_complex",
			voFilters.join(";"),
			"-map",
			"[vo_bus]",
			"-t",
			totalDurStr,
			"-c:a",
			"pcm_f32le",
			voBusWav,
		],
		{ stdio: "inherit" },
	);

	const mixArgs = [
		"-nostdin",
		"-y",
		"-loglevel",
		"error",
		"-i",
		bgmBedWav,
		"-i",
		voBusWav,
	];
	const mixFilters = [
		"[1:a]asplit=2[sc][vo_main]",
		"[0:a][sc]sidechaincompress=threshold=0.012:ratio=7:attack=25:release=380:makeup=1[bgm_ducked]",
	];
	const mixLabels = ["[bgm_ducked]", "[vo_main]"];
	let inputIdx = 2;

	for (const [j, beat] of beats.entries()) {
		mixArgs.push("-i", resolve(rootDir, "public", "sfx", beat.sfx));
		const cueTimeSec = beat.frame / FPS - (beat.peakOffsetSec ?? 0);
		const startMs = Math.max(0, Math.round(cueTimeSec * 1000));
		const delayStep = startMs > 0 ? `adelay=${startMs}|${startMs},` : "";
		const gain = dbToLinear(beat.gainDb).toFixed(6);
		const label = `[sfx${j}]`;
		mixFilters.push(
			`[${inputIdx}:a]aresample=48000,aformat=channel_layouts=stereo,volume=${gain},${delayStep}apad=whole_dur=${totalDurStr}${label}`,
		);
		mixLabels.push(label);
		inputIdx += 1;
	}

	mixFilters.push(
		`${mixLabels.join("")}amix=inputs=${mixLabels.length}:duration=first:normalize=0[premix]`,
	);

	console.log(
		`[audio-v3] Mixing sidechain-ducked BGM + ${VO_BEATS.length} VO beats + ${beats.length} peak-aligned SFX...`,
	);
	execFileSync(
		audioFfmpegBin,
		[
			...mixArgs,
			"-filter_complex",
			mixFilters.join(";"),
			"-map",
			"[premix]",
			"-t",
			totalDurStr,
			"-c:a",
			"pcm_f32le",
			premasterWav,
		],
		{ stdio: "inherit" },
	);

	console.log("[audio-v3] Pass 1 loudnorm measurement...");
	const p1 = spawnSync(
		audioFfmpegBin,
		[
			"-nostdin",
			"-i",
			premasterWav,
			"-af",
			"loudnorm=I=-16:TP=-4.5:LRA=11:print_format=json",
			"-f",
			"null",
			"-",
		],
		{ encoding: "utf8" },
	);
	if (p1.status !== 0) {
		throw new Error(`loudnorm pass 1 failed: ${p1.stderr}`);
	}
	const jsonMatch = p1.stderr.match(/\{[\s\S]*"input_i"[\s\S]*?\}/);
	if (!jsonMatch) {
		throw new Error(`Could not parse loudnorm pass 1 JSON from:\n${p1.stderr}`);
	}
	const stats = JSON.parse(jsonMatch[0]);
	console.log(
		`[audio-v3] Pass 1 stats: I=${stats.input_i}, TP=${stats.input_tp}, LRA=${stats.input_lra}, thresh=${stats.input_thresh}, offset=${stats.target_offset}`,
	);

	const pass2Filter = `loudnorm=I=-16:TP=-4.5:LRA=11:measured_I=${stats.input_i}:measured_TP=${stats.input_tp}:measured_LRA=${stats.input_lra}:measured_thresh=${stats.input_thresh}:offset=${stats.target_offset}:linear=true`;

	execFileSync(
		audioFfmpegBin,
		[
			"-nostdin",
			"-y",
			"-loglevel",
			"error",
			"-i",
			premasterWav,
			"-af",
			pass2Filter,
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
		],
		{ stdio: "inherit" },
	);
	console.log(`[audio-v3] Master audio written: ${masterAudioPath}`);
}

mkdirSync(chunksDir, { recursive: true });

const { beats, bgmAsset, dbToLinear } = await loadThemeTimeline();
buildMasterAudioTwoPass(beats, bgmAsset, dbToLinear);

if (isAudioOnly) {
	console.log("[audio-v3] --audio-only complete; skipping video chunk render.");
	process.exit(0);
}

const browserExecutable = findPlaywrightChrome();
console.log(
	`[render-v3] Bundling ${entryPoint} (browser=${browserExecutable ?? "auto"})...`,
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

		if (!forceRender) {
			const existingFrames = getChunkFrameCount(chunkPath);
			if (existingFrames === scene.duration) {
				console.log(
					`[render-v3] Skipping valid chunk scene-${scene.id}.mp4 (${existingFrames} frames)`,
				);
				continue;
			}
		}

		let lastLoggedPct = -20;
		const startFrame = scene.start;
		const endFrame = scene.end - 1;
		console.log(
			`[render-v3] Rendering scene-${scene.id}.mp4 (frames ${startFrame}..${endFrame}, ${scene.duration}f)...`,
		);

		await renderMedia({
			composition,
			serveUrl,
			codec: "h264",
			crf: 17,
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
						`[render-v3] scene-${scene.id}: ${pct}% (rendered=${renderedFrames}, encoded=${encodedFrames})`,
					);
				}
			},
		});
		console.log(`[render-v3] Completed chunk: ${chunkPath}`);
	}
} finally {
	await browser.close({ silent: false });
}

const concatBody = chunkPaths
	.map((p) => `file '${p.replaceAll("\\", "/").replaceAll("'", "'\\''")}'`)
	.join("\n");
writeFileSync(concatListPath, `${concatBody}\n`, "utf8");

console.log(
	`[render-v3] Lossless concat + master audio mux -> ${finalVideoPath} (${muxFfmpegBin})...`,
);
execFileSync(
	muxFfmpegBin,
	[
		"-nostdin",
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
console.log(`[render-v3] Final video ready: ${finalVideoPath}`);
