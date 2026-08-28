# VAJRANAKH Local Beta Test Plan

## Scope
This beta validates software reliability, context-risk logic, audio ingestion/quality inspection, auth/session behavior, and an evaluation harness. It does **not** claim production deepfake-detection efficacy until a validated anti-spoof model is attached and benchmarked.

## Voice spoof / clone test matrix
Use only your own voice, speakers who have explicitly consented, or licensed/public research datasets.

1. Bona fide speech: clean microphone, multiple speakers, multiple sessions.
2. TTS: several text-to-speech architectures/voices, including zero/few-shot systems when legally available.
3. Voice conversion: source-to-target conversion, cross-gender and same-gender conditions.
4. Hybrid attacks: synthetic speech passed through voice conversion or additional vocoding.
5. Replay: loudspeaker-to-microphone re-recording at different distances and devices.
6. Channel/codec: PSTN/VoIP-style codecs, resampling, bandwidth limits and compression.
7. Unseen generators: hold out synthesis/VC families from model development.
8. Partial deepfakes/splicing: real utterances with synthetic segments.
9. Robustness extensions: background noise, reverberation, packet loss, transcoding and volume changes.

## Audio normalization
- Preserve the original file for research records outside this app if your consent process allows it.
- Create a standard evaluation copy at 16 kHz, mono, 16-bit PCM or FLAC.
- Do not evaluate only clean studio audio; channel robustness matters.

## Metrics
- EER (Equal Error Rate) for comparability.
- ASVspoof 5-style minDCF as the primary stand-alone countermeasure metric.
- actDCF for threshold/calibration behavior.
- t-DCF only when the spoofing countermeasure is evaluated together with an automatic speaker-verification system.
- Report per-attack and pooled results; do not hide weak attack classes behind one aggregate number.

ASVspoof 5 Track 1 parameters used by the included evaluation utility:
- C_miss = 1
- C_fa = 10
- spoof prior = 0.05
- beta ≈ 1.90

## Acceptance gates before any public efficacy claim
- Independent train/development/evaluation partitions.
- At least one unseen-generator evaluation set.
- Channel/codec stress testing.
- Per-attack false accept / miss analysis.
- Threshold chosen on development data only.
- Reproducible score file and evaluation script.
- Clear model version, dataset provenance and consent/license records.
