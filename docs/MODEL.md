# Detector model

VAJRANAKH 2.0 uses the MIT-licensed `SpeechAntiSpoofingBenchmarks/AASIST` ONNX checkpoint as its default pretrained countermeasure.

- Architecture: AASIST (Audio Anti-Spoofing using Integrated Spectro-Temporal Graph Attention Networks)
- Training domain: ASVspoof 2019 Logical Access
- Input: mono float32 speech at 16 kHz, deterministic 64,600-sample evaluation window
- Local file: `models/aasist.onnx`
- Expected SHA-256: `130e536266b7c537f9a13029e1612a9f392fd1cc827783683b6d1c062a3db5e1`
- Raw audio is not persisted by VAJRANAKH.

## Why this model

AASIST is small enough to run on ordinary CPUs, has a public pretrained checkpoint, and has a permissive MIT license. It is a real trained anti-spoof model, not a handcrafted spectral score disguised as AI.

## Important limitation

Deepfake detectors can generalize poorly to unseen generators, codecs, languages, microphones, and real-world conditions. VAJRANAKH therefore exposes an `UNCERTAIN` state and labels the UI score as confidence-like rather than a calibrated probability.

Do not use a single detector verdict as authorization for payments, credential release, or other high-risk actions.
