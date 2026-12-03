/**
 * Normalizes raw V3 voiceover WAV beats from scripts/vo_raw_v3/ into
 * broadcast-grade 48kHz stereo AAC clips (-14 LUFS) under public/vo/.
 */

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readdirSync } from "node:fs";
import { basename, join, resolve } from "node:path";

const rootDir = resolve(import.meta.dirname, "..");
const rawDir = resolve(rootDir, "scripts", "vo_raw_v3");
const outDir = resolve(rootDir, "public", "vo");
const ffmpegBin = existsSync("C:\\Users\\PC\\.raea\\bin\\ffmpeg.exe")
	? "C:\\Users\\PC\\.raea\\bin\\ffmpeg.exe"
	: "ffmpeg";

if (!existsSync(rawDir)) {
	throw new Error(`Missing raw VO directory: ${rawDir}`);
}

mkdirSync(outDir, { recursive: true });

const wavFiles = readdirSync(rawDir)
	.filter((f) => f.endsWith(".wav") && !f.startsWith("._"))
	.sort();

if (wavFiles.length === 0) {
	throw new Error(`No WAV files found in ${rawDir}`);
}

const vocalFilter =
	"highpass=f=75,acompressor=threshold=-20dB:ratio=2.5:attack=10:release=120:makeup=2,equalizer=f=3200:t=q:w=1.2:g=1.5,loudnorm=I=-14:TP=-1.5:LRA=7";

for (const file of wavFiles) {
	const id = basename(file, ".wav");
	const src = join(rawDir, file);
	const dst = join(outDir, `${id}.m4a`);

	execFileSync(
		ffmpegBin,
		[
			"-nostdin",
			"-y",
			"-loglevel",
			"error",
			"-i",
			src,
			"-af",
			vocalFilter,
			"-c:a",
			"aac",
			"-b:a",
			"192k",
			"-ar",
			"48000",
			"-ac",
			"2",
			dst,
		],
		{ stdio: "inherit" },
	);
	console.log(`[normalize-vo] ${file} -> public/vo/${id}.m4a (-14 LUFS)`);
}

console.log(`[normalize-vo] Normalized ${wavFiles.length} VO beats cleanly.`);
