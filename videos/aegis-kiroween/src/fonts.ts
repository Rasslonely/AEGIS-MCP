import { loadFont as loadInter } from "@remotion/google-fonts/Inter";
import { loadFont as loadJetBrainsMono } from "@remotion/google-fonts/JetBrainsMono";
import { loadFont as loadSpaceGrotesk } from "@remotion/google-fonts/SpaceGrotesk";

const spaceGrotesk = loadSpaceGrotesk("normal", {
	weights: ["500", "600", "700"],
	subsets: ["latin"],
});

const inter = loadInter("normal", {
	weights: ["400", "500", "600", "700"],
	subsets: ["latin"],
});

const jetBrainsMono = loadJetBrainsMono("normal", {
	weights: ["400", "500", "600", "700", "800"],
	subsets: ["latin", "cyrillic"],
});

export const FONT_FAMILIES = {
	display: `${spaceGrotesk.fontFamily}, ${inter.fontFamily}, system-ui, sans-serif`,
	body: `${inter.fontFamily}, system-ui, sans-serif`,
	mono: `${jetBrainsMono.fontFamily}, ui-monospace, monospace`,
} as const;

export async function waitForAllFonts(): Promise<void> {
	await Promise.all([
		spaceGrotesk.waitUntilDone(),
		inter.waitUntilDone(),
		jetBrainsMono.waitUntilDone(),
	]);
}
