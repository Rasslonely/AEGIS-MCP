/**
 * Renders 12 dynamic V3 QA verification stills anchored directly to VO_BEATS
 * in src/voiceover-map.ts into out/qa-v3/ using a single Chromium instance.
 */

import { existsSync, mkdirSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { bundle } from "@remotion/bundler";
import {
	openBrowser,
	renderStill,
	selectComposition,
} from "@remotion/renderer";
import { VO_BEATS, VO_TOTAL_FRAMES } from "../src/voiceover-map.ts";

const rootDir = resolve(import.meta.dirname, "..");
const entryPoint = resolve(rootDir, "src", "index.ts");
const outDir = resolve(rootDir, "out", "qa-v3");

function beatStart(id) {
	const found = VO_BEATS.find((b) => b.id === id);
	if (!found) {
		throw new Error(`Missing VO beat ${id}`);
	}
	return found.startFrame;
}

function clampFrame(f) {
	return Math.max(0, Math.min(VO_TOTAL_FRAMES - 1, Math.round(f)));
}

const QA_FRAMES = [
	{ name: "s01_morph.png", frame: clampFrame(beatStart("s01_b02") + 90) },
	{ name: "s01_trifecta.png", frame: clampFrame(beatStart("s01_b03") + 150) },
	{ name: "s02_iso3d.png", frame: clampFrame(beatStart("s02_b02") + 240) },
	{ name: "s03_terminal.png", frame: clampFrame(beatStart("s03_b01") + 250) },
	{
		name: "s03_hook_impact.png",
		frame: clampFrame(beatStart("s03_b02") + 210),
	},
	{ name: "s04_left_exfil.png", frame: clampFrame(beatStart("s04_b01") + 310) },
	{
		name: "s04_right_cursor.png",
		frame: clampFrame(beatStart("s04_b04") + 56),
	},
	{
		name: "s04_right_replay.png",
		frame: clampFrame(beatStart("s04_b04") + 225),
	},
	{ name: "s05_drag_drop.png", frame: clampFrame(beatStart("s05_b01") + 125) },
	{ name: "s05_verified.png", frame: clampFrame(beatStart("s05_b03") + 150) },
	{
		name: "s06_kinetic_strips.png",
		frame: clampFrame(beatStart("s06_b01") + 90),
	},
	{
		name: "s06_lockup_final.png",
		frame: clampFrame(beatStart("s06_b01") + 360),
	},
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

mkdirSync(outDir, { recursive: true });
const browserExecutable = findPlaywrightChrome();
console.log(
	`[qa-v3] Bundling ${entryPoint} (browser=${browserExecutable ?? "auto"})...`,
);

const serveUrl = await bundle({
	entryPoint,
	publicDir: resolve(rootDir, "public"),
});

const browser = await openBrowser("chrome", {
	browserExecutable: browserExecutable ?? null,
});

try {
	const composition = await selectComposition({
		serveUrl,
		id: "AegisKiroweenDemo",
		puppeteerInstance: browser,
	});
	for (const item of QA_FRAMES) {
		const output = join(outDir, item.name);
		await renderStill({
			composition,
			serveUrl,
			output,
			frame: item.frame,
			imageFormat: "png",
			overwrite: true,
			puppeteerInstance: browser,
		});
		console.log(`[qa-v3] Rendered ${item.name} (frame ${item.frame})`);
	}
} finally {
	await browser.close({ silent: false });
}
