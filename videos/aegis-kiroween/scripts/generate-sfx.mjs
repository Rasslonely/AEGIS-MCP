import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SAMPLE_RATE = 48000;
const CHANNELS = 1;
const BITS_PER_SAMPLE = 16;

const CURRENT_DIR = dirname(fileURLToPath(import.meta.url));
const OUT_DIR = join(CURRENT_DIR, "..", "public", "sfx");

/**
 * Deterministic 32-bit LCG PRNG (zero Math.random()).
 */
function createSeededPrng(seed) {
	let state = seed >>> 0;
	return () => {
		state = (Math.imul(1664525, state) + 1013904223) >>> 0;
		return (state / 4294967296) * 2 - 1;
	};
}

function clampSample(value) {
	if (value > 1) {
		return 1;
	}
	if (value < -1) {
		return -1;
	}
	return value;
}

function encodeWavMono16(samples) {
	const dataByteLength = samples.length * 2;
	const buffer = Buffer.alloc(44 + dataByteLength);

	// RIFF chunk descriptor
	buffer.write("RIFF", 0, "ascii");
	buffer.writeUInt32LE(36 + dataByteLength, 4);
	buffer.write("WAVE", 8, "ascii");

	// fmt sub-chunk
	buffer.write("fmt ", 12, "ascii");
	buffer.writeUInt32LE(16, 16);
	buffer.writeUInt16LE(1, 20);
	buffer.writeUInt16LE(CHANNELS, 22);
	buffer.writeUInt32LE(SAMPLE_RATE, 24);
	buffer.writeUInt32LE((SAMPLE_RATE * CHANNELS * BITS_PER_SAMPLE) / 8, 28);
	buffer.writeUInt16LE((CHANNELS * BITS_PER_SAMPLE) / 8, 32);
	buffer.writeUInt16LE(BITS_PER_SAMPLE, 34);

	// data sub-chunk
	buffer.write("data", 36, "ascii");
	buffer.writeUInt32LE(dataByteLength, 40);

	for (let i = 0; i < samples.length; i++) {
		const clamped = clampSample(samples[i]);
		buffer.writeInt16LE(Math.round(clamped * 32767), 44 + i * 2);
	}

	return buffer;
}

function synthesizeSubBoom() {
	const durationSec = 1.2;
	const length = Math.floor(SAMPLE_RATE * durationSec);
	const out = new Float64Array(length);
	const nextNoise = createSeededPrng(0x17020001);
	let phase = 0;
	let subPhase = 0;

	for (let i = 0; i < length; i++) {
		const t = i / SAMPLE_RATE;
		const freq = 36 + 84 * Math.exp(-t * 14);
		phase += (2 * Math.PI * freq) / SAMPLE_RATE;
		subPhase += (2 * Math.PI * (freq * 0.5)) / SAMPLE_RATE;

		const attack = Math.min(1, t / 0.004);
		const env = attack * Math.exp(-t * 3.8);
		const click = nextNoise() * Math.exp(-t * 180) * 0.14;
		const body = Math.sin(phase) * 0.72 + Math.sin(subPhase) * 0.25;
		const saturated = Math.tanh((body + click) * 1.25);
		out[i] = saturated * env * 0.9;
	}
	return out;
}

function synthesizeSoftWhoosh() {
	const durationSec = 0.65;
	const length = Math.floor(SAMPLE_RATE * durationSec);
	const out = new Float64Array(length);
	const nextNoise = createSeededPrng(0x17020002);
	let lp1 = 0;
	let lp2 = 0;

	for (let i = 0; i < length; i++) {
		const t = i / SAMPLE_RATE;
		const norm = t / durationSec;
		const bell = Math.sin(Math.PI * norm) ** 1.4;
		const cutoff = 260 + 2400 * Math.sin(Math.PI * norm) ** 2;
		const alpha = (2 * Math.PI * cutoff) / (2 * Math.PI * cutoff + SAMPLE_RATE);

		const white = nextNoise();
		lp1 = lp1 + alpha * (white - lp1);
		lp2 = lp2 + alpha * 0.65 * (lp1 - lp2);

		const airy = (lp1 - lp2 * 0.45) * 2.1;
		out[i] = Math.tanh(airy) * bell * 0.72;
	}
	return out;
}

function synthesizeUiClickCrisp() {
	const durationSec = 0.14;
	const length = Math.floor(SAMPLE_RATE * durationSec);
	const out = new Float64Array(length);
	const nextNoise = createSeededPrng(0x17020003);

	for (let i = 0; i < length; i++) {
		const t = i / SAMPLE_RATE;
		const attack = Math.min(1, t / 0.0015);
		const env = attack * Math.exp(-t * 48);
		const toneA = Math.sin(2 * Math.PI * 1880 * t) * 0.55;
		const toneB = Math.sin(2 * Math.PI * 3240 * t) * 0.35;
		const snap = nextNoise() * Math.exp(-t * 220) * 0.25;
		out[i] = (toneA + toneB + snap) * env * 0.85;
	}
	return out;
}

function synthesizeMechLockThud() {
	const durationSec = 0.45;
	const length = Math.floor(SAMPLE_RATE * durationSec);
	const out = new Float64Array(length);
	const nextNoise = createSeededPrng(0x17020004);
	let latchPhase = 0;
	let boltPhase = 0;

	for (let i = 0; i < length; i++) {
		const t = i / SAMPLE_RATE;
		const latchFreq = 420 + 620 * Math.exp(-t * 70);
		latchPhase += (2 * Math.PI * latchFreq) / SAMPLE_RATE;
		const latchEnv = Math.min(1, t / 0.002) * Math.exp(-t * 36);
		const latch =
			(Math.sin(latchPhase) * 0.5 + nextNoise() * 0.25) * latchEnv;

		const boltT = Math.max(0, t - 0.018);
		const boltGate = t >= 0.018 ? 1 : 0;
		const boltFreq = 54 + 115 * Math.exp(-boltT * 28);
		boltPhase += (2 * Math.PI * boltFreq) / SAMPLE_RATE;
		const boltEnv =
			boltGate * Math.min(1, boltT / 0.003) * Math.exp(-boltT * 14);
		const bolt = Math.sin(boltPhase) * boltEnv * 0.85;

		out[i] = Math.tanh((latch + bolt) * 1.2) * 0.88;
	}
	return out;
}

function synthesizeGlitchPulse() {
	const durationSec = 0.35;
	const length = Math.floor(SAMPLE_RATE * durationSec);
	const out = new Float64Array(length);
	const nextNoise = createSeededPrng(0x17020005);

	let heldNoise = 0;
	for (let i = 0; i < length; i++) {
		const t = i / SAMPLE_RATE;
		if (i % 96 === 0) {
			heldNoise = nextNoise();
		}
		const gateStep = Math.floor(t * 28) % 2 === 0 ? 1 : 0.35;
		const env = Math.min(1, t / 0.003) * Math.exp(-t * 11) * gateStep;
		const mod = Math.sin(2 * Math.PI * 58 * t) * 4.5;
		const carrier = Math.sin(2 * Math.PI * 240 * t + mod);
		const quantized = Math.round(carrier * 6) / 6;
		out[i] = (quantized * 0.65 + heldNoise * 0.25) * env * 0.78;
	}
	return out;
}

function synthesizeHarmonicChime() {
	const durationSec = 1.4;
	const length = Math.floor(SAMPLE_RATE * durationSec);
	const out = new Float64Array(length);
	const partials = [
		{ freq: 587.33, amp: 0.42, delay: 0.0, decay: 2.6 },
		{ freq: 880.0, amp: 0.32, delay: 0.012, decay: 2.9 },
		{ freq: 1174.66, amp: 0.22, delay: 0.024, decay: 3.4 },
		{ freq: 1479.98, amp: 0.16, delay: 0.036, decay: 3.9 },
	];

	for (let i = 0; i < length; i++) {
		const t = i / SAMPLE_RATE;
		let sum = 0;
		for (const p of partials) {
			if (t < p.delay) {
				continue;
			}
			const localT = t - p.delay;
			const attack = Math.min(1, localT / 0.008);
			const env = attack * Math.exp(-localT * p.decay);
			sum += Math.sin(2 * Math.PI * p.freq * localT) * p.amp * env;
		}
		out[i] = Math.tanh(sum * 1.1) * 0.85;
	}
	return out;
}

function synthesizeAmbientBed() {
	const durationSec = 12.0;
	const length = Math.floor(SAMPLE_RATE * durationSec);
	const out = new Float64Array(length);
	const nextNoise = createSeededPrng(0x17020007);
	let airLp = 0;

	// Integer harmonic cycles over 12.0s for seamless looping
	const baseHz = 73.4166666667;
	const fifthHz = 110.0;
	const octaveUpHz = 146.8333333333;
	const detuneHz = 147.0;

	for (let i = 0; i < length; i++) {
		const t = i / SAMPLE_RATE;
		const lfo = 0.82 + 0.18 * Math.sin(2 * Math.PI * (t / durationSec) * 3);
		const pad =
			Math.sin(2 * Math.PI * baseHz * t) * 0.45 +
			Math.sin(2 * Math.PI * fifthHz * t) * 0.28 +
			Math.sin(2 * Math.PI * octaveUpHz * t) * 0.14 +
			Math.sin(2 * Math.PI * detuneHz * t) * 0.12;

		airLp = airLp + 0.012 * (nextNoise() - airLp);
		const edgeFade =
			Math.min(1, t / 0.05) * Math.min(1, (durationSec - t) / 0.05);
		out[i] = (pad * lfo * 0.52 + airLp * 0.04) * edgeFade;
	}
	return out;
}

const GENERATORS = [
	{ filename: "sub_boom.wav", synthesize: synthesizeSubBoom },
	{ filename: "soft_whoosh.wav", synthesize: synthesizeSoftWhoosh },
	{ filename: "ui_click_crisp.wav", synthesize: synthesizeUiClickCrisp },
	{ filename: "mech_lock_thud.wav", synthesize: synthesizeMechLockThud },
	{ filename: "glitch_pulse.wav", synthesize: synthesizeGlitchPulse },
	{ filename: "harmonic_chime.wav", synthesize: synthesizeHarmonicChime },
	{ filename: "ambient_bed.wav", synthesize: synthesizeAmbientBed },
];

mkdirSync(OUT_DIR, { recursive: true });

for (const entry of GENERATORS) {
	const samples = entry.synthesize();
	const wav = encodeWavMono16(samples);
	const filePath = join(OUT_DIR, entry.filename);
	writeFileSync(filePath, wav);
	console.log(`Generated ${entry.filename} (${wav.byteLength} bytes)`);
}
