"""
Generate expressive native US English voiceover beats for AEGIS-MCP Kiroween Demo V3
using Resemble AI ChatterboxTTS (English default studio voice, no voice clone prompt)
with dynamic per-beat exaggeration/cfgWeight and sequential faster-whisper ASR verification.
"""

from __future__ import annotations

import argparse
import gc
import importlib.metadata
import importlib.util
import json
import math
import os
import re
import subprocess
import sys
import tarfile
from pathlib import Path

os.environ["HF_HUB_DISABLE_PROGRESS_BARS"] = "1"
os.environ["TQDM_DISABLE"] = "1"
os.environ["TOKENIZERS_PARALLELISM"] = "false"


def ensure_dependencies() -> None:
	"""Install chatterbox-tts, soundfile, and faster-whisper on Colab preserving CUDA torch."""
	needed = ["chatterbox", "soundfile", "faster_whisper"]
	if all(importlib.util.find_spec(m) is not None for m in needed):
		return

	import torch
	import torchaudio
	import torchvision

	pin_path = Path("/tmp/torch_constraints.txt")
	pin_path.write_text(
		f"torch=={torch.__version__.split('+')[0]}\n"
		f"torchvision=={torchvision.__version__.split('+')[0]}\n"
		f"torchaudio=={torchaudio.__version__.split('+')[0]}\n",
		encoding="utf-8",
	)
	print(
		f"[colab-vo-v3] Preserving Colab CUDA stack: torch={torch.__version__}, torchvision={torchvision.__version__}",
		flush=True,
	)

	if importlib.util.find_spec("chatterbox") is None:
		subprocess.run(
			[sys.executable, "-m", "pip", "install", "-q", "--no-deps", "chatterbox-tts"],
			check=True,
		)

	raw_reqs = importlib.metadata.requires("chatterbox-tts") or []
	extra_reqs: list[str] = ["soundfile", "faster-whisper", "setuptools<81"]
	for req in raw_reqs:
		base = req.split(";")[0].strip()
		pkg_name = (
			base.split("[")[0]
			.split("<")[0]
			.split(">")[0]
			.split("=")[0]
			.split("!")[0]
			.split("~")[0]
			.strip()
			.lower()
		)
		if pkg_name in {"torch", "torchvision", "torchaudio", "numpy"}:
			continue
		if "extra ==" in req:
			continue
		extra_reqs.append(pkg_name)

	print(f"[colab-vo-v3] Installing non-torch deps ({len(extra_reqs)} pkgs)...", flush=True)
	subprocess.run(
		[
			sys.executable,
			"-m",
			"pip",
			"install",
			"-q",
			"-c",
			str(pin_path),
			*extra_reqs,
		],
		check=True,
	)


def trim_silence_edges(audio_np, sample_rate: int, threshold_db: float = -42.0):
	"""Trim leading/trailing silence below threshold_db while preserving natural breath pads."""
	import numpy as np

	mono = audio_np.squeeze()
	if mono.ndim > 1:
		mono = mono.mean(axis=0)
	amp_thresh = 10.0 ** (threshold_db / 20.0)
	active = np.where(np.abs(mono) > amp_thresh)[0]
	if len(active) == 0:
		return mono
	lead_pad = int(0.025 * sample_rate)
	tail_pad = int(0.045 * sample_rate)
	start = max(0, int(active[0]) - lead_pad)
	end = min(len(mono), int(active[-1]) + tail_pad)
	return mono[start:end]


def _normalize_words(text: str) -> set[str]:
	tokens = re.findall(r"[a-z0-9]+", text.lower())
	return {t for t in tokens if len(t) >= 2}


def word_overlap_ratio(expected: str, transcribed: str) -> float:
	exp_words = _normalize_words(expected)
	got_words = _normalize_words(transcribed)
	if not exp_words:
		return 1.0
	return len(exp_words & got_words) / len(exp_words)


def parse_args() -> argparse.Namespace:
	"""Parse CLI flags (with env-var fallbacks for `colab exec --env`) for chunked execution."""
	parser = argparse.ArgumentParser(description="Colab T4 ChatterboxTTS + CPU Whisper VO generator")
	parser.add_argument(
		"--mode",
		choices=["setup", "synth", "asr", "all"],
		default=os.environ.get("AEGIS_VO_MODE", "all"),
	)
	parser.add_argument("--start", type=int, default=int(os.environ.get("AEGIS_VO_START", "0")))
	parser.add_argument("--end", type=int, default=int(os.environ.get("AEGIS_VO_END", "-1")))
	args, _ = parser.parse_known_args()
	return args


def run_synth(beats: list[dict], out_dir: Path, start: int, end: int) -> None:
	"""Synthesize two takes per beat in [start, end) using native US English ChatterboxTTS."""
	import numpy as np
	import soundfile as sf
	import torch
	from chatterbox.tts import ChatterboxTTS

	if not torch.cuda.is_available():
		raise RuntimeError("CUDA GPU not available on Colab session.")

	end_idx = len(beats) if end < 0 else min(len(beats), end)
	target_indices = [i for i in range(max(0, start), end_idx)]
	print(f"[colab-vo-v3] GPU: {torch.cuda.get_device_name(0)} | chunk [{start}:{end_idx})", flush=True)

	print("[colab-vo-v3] Loading native English ChatterboxTTS on cuda...", flush=True)
	model = ChatterboxTTS.from_pretrained(device="cuda")
	sr = int(model.sr)
	print(f"[colab-vo-v3] ChatterboxTTS ready (sr={sr}). Generating 2 takes per beat...", flush=True)

	for idx in target_indices:
		beat = beats[idx]
		beat_id = beat["id"]
		text = beat["ttsText"]
		exaggeration = float(beat.get("exaggeration", 0.65))
		cfg_weight = float(beat.get("cfgWeight", 0.36))
		temperature = float(beat.get("temperature", 0.78))

		for attempt in range(2):
			cand_path = out_dir / f"._{beat_id}_try{attempt}.wav"
			if cand_path.exists() and cand_path.stat().st_size > 0:
				print(f"[colab-vo-v3] Reusing existing {cand_path.name}", flush=True)
				continue

			seed = 202600 + idx * 17 + attempt * 97
			torch.manual_seed(seed)
			torch.cuda.manual_seed_all(seed)

			wav = model.generate(
				text,
				exaggeration=exaggeration,
				cfg_weight=cfg_weight,
				temperature=temperature,
			)
			trimmed = trim_silence_edges(wav.detach().cpu().numpy(), sr)
			if len(trimmed) == 0:
				continue

			peak = float(np.max(np.abs(trimmed)))
			rms = float(np.sqrt(np.mean(np.square(trimmed))))
			dur = len(trimmed) / float(sr)

			if dur < 0.8 or dur > 18.5 or rms < 0.01 or peak > 2.5 or math.isnan(rms) or math.isnan(peak):
				print(
					f"[colab-vo-v3] {beat_id} try {attempt + 1} skipped (dur={dur:.2f}s rms={rms:.4f} peak={peak:.3f})",
					flush=True,
				)
				continue

			# Chatterbox float32 outputs occasionally overshoot +/-1.0 slightly; headroom-scale before PCM_16.
			if peak > 0.96:
				trimmed = trimmed * (0.95 / peak)
				peak = float(np.max(np.abs(trimmed)))
				rms = float(np.sqrt(np.mean(np.square(trimmed))))

			sf.write(str(cand_path), trimmed, sr, subtype="PCM_16")
			print(
				f"[colab-vo-v3] Synthesized {beat_id} try {attempt + 1}: dur={dur:.2f}s rms={rms:.4f} peak={peak:.3f}",
				flush=True,
			)

	del model
	gc.collect()
	torch.cuda.empty_cache()


def run_asr(beats: list[dict], out_dir: Path) -> None:
	"""Score synthesized candidate takes with CPU faster-whisper base.en and pack vo_bundle_v3.tar.gz."""
	import librosa
	import numpy as np
	import soundfile as sf
	from faster_whisper import WhisperModel

	print("[colab-vo-v3] Running faster-whisper base.en ASR gate on CPU (int8)...", flush=True)
	asr = WhisperModel("base.en", device="cpu", compute_type="int8")

	manifest = []
	for beat in beats:
		beat_id = beat["id"]
		text = beat["ttsText"]
		cands = sorted(out_dir.glob(f"._{beat_id}_try*.wav"))
		if not cands:
			raise RuntimeError(f"Beat {beat_id} produced 0 valid audio candidates.")

		best = None
		best_score = -1.0
		for cand_path in cands:
			audio_np, sr = sf.read(str(cand_path), dtype="float32")
			dur = len(audio_np) / float(sr)
			rms = float(np.sqrt(np.mean(np.square(audio_np))))
			peak = float(np.max(np.abs(audio_np)))
			audio_16k = librosa.resample(audio_np, orig_sr=sr, target_sr=16000)
			segments, _ = asr.transcribe(audio_16k, language="en", beam_size=3)
			transcript = " ".join(seg.text.strip() for seg in segments).strip()
			overlap = word_overlap_ratio(text, transcript)
			print(
				f"[colab-vo-v3] ASR {beat_id} ({cand_path.name}): overlap={overlap:.2f} | {transcript}",
				flush=True,
			)
			if overlap > best_score:
				best_score = overlap
				best = (str(cand_path), dur, rms, peak, overlap, transcript)

		assert best is not None
		best_path, dur, rms, peak, overlap, transcript = best
		final_path = out_dir / f"{beat_id}.wav"
		Path(best_path).replace(final_path)
		for p in cands:
			if str(p) != best_path:
				p.unlink(missing_ok=True)

		manifest.append(
			{
				"id": beat_id,
				"dur": round(dur, 3),
				"rms": round(rms, 4),
				"peak": round(peak, 4),
				"asrOverlap": round(overlap, 3),
				"asrText": transcript,
			}
		)

	(out_dir / "asr_manifest.json").write_text(
		json.dumps(manifest, indent=2), encoding="utf-8"
	)

	bundle_path = "/content/vo_bundle_v3.tar.gz"
	with tarfile.open(bundle_path, "w:gz") as tar:
		for wav_file in sorted(out_dir.glob("*.wav")):
			tar.add(wav_file, arcname=wav_file.name)
		tar.add(out_dir / "asr_manifest.json", arcname="asr_manifest.json")

	print(
		f"[colab-vo-v3] Packed {len(manifest)} native US English beats into {bundle_path} ({os.path.getsize(bundle_path)} bytes)",
		flush=True,
	)


def main() -> None:
	args = parse_args()
	ensure_dependencies()

	if args.mode == "setup":
		print("[colab-vo-v3] Setup complete.", flush=True)
		return

	script_path = Path("/content/vo_script.json")
	out_dir = Path("/content/vo_v3")
	out_dir.mkdir(parents=True, exist_ok=True)

	with script_path.open("r", encoding="utf-8") as f:
		beats = json.load(f)

	if args.mode in {"synth", "all"}:
		run_synth(beats, out_dir, args.start, args.end)
	if args.mode in {"asr", "all"}:
		run_asr(beats, out_dir)


if __name__ == "__main__":
	main()
