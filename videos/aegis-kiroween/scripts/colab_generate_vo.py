"""
Generate English voiceover beats for AEGIS-MCP Kiroween Demo V2 using
Resemble AI Chatterbox Multilingual TTS on a Colab T4 GPU.
"""

from __future__ import annotations

import importlib.metadata
import importlib.util
import json
import math
import os
import subprocess
import sys
import tarfile
from pathlib import Path


def ensure_dependencies() -> None:
	"""Install chatterbox-tts on Colab while pinning native CUDA torch/torchvision."""
	if (
		importlib.util.find_spec("chatterbox") is not None
		and importlib.util.find_spec("soundfile") is not None
	):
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
		f"[colab-vo] Preserving Colab CUDA stack: torch={torch.__version__}, torchvision={torchvision.__version__}",
		flush=True,
	)

	subprocess.run(
		[sys.executable, "-m", "pip", "install", "-q", "--no-deps", "chatterbox-tts"],
		check=True,
	)

	raw_reqs = importlib.metadata.requires("chatterbox-tts") or []
	extra_reqs: list[str] = ["soundfile", "setuptools<81"]
	for req in raw_reqs:
		base = req.split(";")[0].strip()
		pkg_name = base.split("[")[0].split("<")[0].split(">")[0].split("=")[0].split("!")[0].split("~")[0].strip().lower()
		if pkg_name in {"torch", "torchvision", "torchaudio", "numpy"}:
			continue
		if "extra ==" in req:
			continue
		extra_reqs.append(pkg_name)

	print(f"[colab-vo] Installing non-torch deps: {', '.join(extra_reqs)}", flush=True)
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


def trim_silence_edges(audio_np, sample_rate: int, threshold_db: float = -45.0):
	"""Trim leading/trailing silence below threshold_db while preserving a 40ms tail."""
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


def main() -> None:
	ensure_dependencies()

	import numpy as np
	import soundfile as sf
	import torch

	if not torch.cuda.is_available():
		raise RuntimeError("CUDA GPU not available on Colab session.")

	print(f"[colab-vo] GPU: {torch.cuda.get_device_name(0)}", flush=True)

	from chatterbox.mtl_tts import ChatterboxMultilingualTTS

	prompt_path = "/content/voice_prompt_clean.wav"
	script_path = "/content/vo_script.json"
	out_dir = Path("/content/vo")
	out_dir.mkdir(parents=True, exist_ok=True)

	with open(script_path, "r", encoding="utf-8") as f:
		beats = json.load(f)

	print("[colab-vo] Loading ChatterboxMultilingualTTS on cuda...", flush=True)
	model = ChatterboxMultilingualTTS.from_pretrained(device="cuda")
	sr = int(model.sr)

	# 1-beat sanity check (cfg_weight=0.15, fallback 0.0 if RMS too low or clipped)
	first = beats[0]
	cfg_used = 0.15
	exaggeration_used = 0.40
	wav = model.generate(
		first["ttsText"],
		language_id="en",
		audio_prompt_path=prompt_path,
		cfg_weight=cfg_used,
		exaggeration=exaggeration_used,
	)
	trimmed = trim_silence_edges(wav.detach().cpu().numpy(), sr)
	rms = float(np.sqrt(np.mean(np.square(trimmed)))) if len(trimmed) > 0 else 0.0
	dur = len(trimmed) / float(sr)
	print(
		f"[colab-vo] Sanity beat {first['id']} (cfg={cfg_used}): dur={dur:.2f}s rms={rms:.4f}",
		flush=True,
	)
	if dur < 1.0 or rms < 0.005 or math.isnan(rms):
		cfg_used = 0.0
		wav = model.generate(
			first["ttsText"],
			language_id="en",
			audio_prompt_path=prompt_path,
			cfg_weight=cfg_used,
			exaggeration=exaggeration_used,
		)
		trimmed = trim_silence_edges(wav.detach().cpu().numpy(), sr)
		rms = float(np.sqrt(np.mean(np.square(trimmed)))) if len(trimmed) > 0 else 0.0
		dur = len(trimmed) / float(sr)
		print(
			f"[colab-vo] Sanity fallback {first['id']} (cfg={cfg_used}): dur={dur:.2f}s rms={rms:.4f}",
			flush=True,
		)
		if dur < 1.0 or rms < 0.005 or math.isnan(rms):
			raise RuntimeError(f"Sanity beat failed audio validation: dur={dur}, rms={rms}")

	sf.write(str(out_dir / f"{first['id']}.wav"), trimmed, sr, subtype="PCM_16")

	for beat in beats[1:]:
		wav = model.generate(
			beat["ttsText"],
			language_id="en",
			audio_prompt_path=prompt_path,
			cfg_weight=cfg_used,
			exaggeration=exaggeration_used,
		)
		trimmed = trim_silence_edges(wav.detach().cpu().numpy(), sr)
		rms = float(np.sqrt(np.mean(np.square(trimmed)))) if len(trimmed) > 0 else 0.0
		dur = len(trimmed) / float(sr)
		if dur < 0.6 or rms < 0.004 or math.isnan(rms):
			raise RuntimeError(f"Beat {beat['id']} failed audio validation: dur={dur}, rms={rms}")
		sf.write(str(out_dir / f"{beat['id']}.wav"), trimmed, sr, subtype="PCM_16")
		print(f"[colab-vo] Generated {beat['id']}.wav ({dur:.2f}s, rms={rms:.4f})", flush=True)

	bundle_path = "/content/vo_bundle.tar.gz"
	with tarfile.open(bundle_path, "w:gz") as tar:
		for wav_file in sorted(out_dir.glob("*.wav")):
			tar.add(wav_file, arcname=wav_file.name)

	print(f"[colab-vo] Packed {len(beats)} beats into {bundle_path} ({os.path.getsize(bundle_path)} bytes)", flush=True)


if __name__ == "__main__":
	main()
