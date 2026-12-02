/**
 * Bundles the Remotion composition once and renders all 8 V2 QA verification
 * stills using a single Chromium instance for rapid visual inspection.
 */

import { existsSync, mkdirSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { bundle } from "@remotion/bundler";
import {
	openBrowser,
	renderStill,
	selectComposition,
} from "@remotion/renderer";

const rootDir = resolve(import.meta.dirname, "..");
const entryPoint = resolve(rootDir, "src", "index.ts");
const outDir = resolve(rootDir, "out", "qa-v2");

const QA_FRAMES = [
	{ name: "s01_loupe.png", frame: 540 },
	{ name: "s02_iso3d.png", frame: 2350 },
	{ name: "s03_hook_impact.png", frame: 4180 },
	{ name: "s04_pan_left.png", frame: 4950 },
	{ name: "s04_cursor_approve.png", frame: 6460 },
	{ name: "s05_drag_drop.png", frame: 6800 },
	{ name: "s05_verified.png", frame: 7750 },
	{ name: "s06_outro.png", frame: 8520 },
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
	`[qa-v2] Bundling ${entryPoint} (browser=${browserExecutable ?? "auto"})...`,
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
		console.log(`[qa-v2] Rendered ${item.name} (frame ${item.frame})`);
	}
} finally {
	await browser.close({ silent: false });
}
