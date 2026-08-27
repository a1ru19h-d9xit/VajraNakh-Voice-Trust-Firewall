# NIVRA — Voice Trust Firewall

A runnable prototype of a real-time **Zero-Trust Voice Security** platform. It continuously analyzes microphone audio, optionally compares the current speaker with an enrolled reference, fuses voice evidence with transaction context, and converts the result into an explicit security action.

## What is real in this MVP

- Browser microphone capture with continuous PCM streaming over WebSocket.
- 3-second rolling analysis windows with 1.5-second hop.
- Actual audio feature extraction: spectral, temporal, pitch, MFCC-delta, clipping and signal-quality features.
- Actual voice-profile enrollment and live cosine similarity using an MFCC-statistics embedding.
- Context risk based on transaction value, beneficiary novelty, device status, caller status, privilege and social-engineering flags.
- Dynamic risk classification: LOW / ELEVATED / HIGH / CRITICAL.
- Policy rule that high-impact actions require independent verification even when voice evidence looks reassuring.
- Incident timeline and operator actions.
- A TorchScript anti-spoof model adapter so a trained checkpoint can be integrated without changing the front end or policy engine.

## What is deliberately NOT faked

Without a trained anti-spoof checkpoint, NIVRA does **not** claim to produce a learned deepfake probability. The dashboard labels this state as `MVP forensic mode`. The handcrafted forensic anomaly score is bounded and treated only as supplementary evidence.

The built-in speaker embedding is an MVP feature representation, not production-grade speaker verification. Production should replace it with a calibrated ECAPA/x-vector/SASV model and evaluate it on the actual target domain.

The “Verify device” control creates a policy event only. It is the integration seam for a real passkey/device-push provider; the prototype does not pretend to send an MFA challenge.

## Run

```bash
python -m venv .venv
source .venv/bin/activate      # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

Open `http://localhost:8000`, allow microphone access, optionally enroll a 6-second reference, configure transaction context, then start live analysis.

## Optional learned anti-spoof model

Set:

```bash
export NIVRA_ANTISPOOF_TORCHSCRIPT=/absolute/path/to/antispoof.pt
```

Expected interface:

- sample rate: 16 kHz
- input: float tensor `[batch, samples]`
- output: `[B]`, `[B,1]` logit or `[B,2]` logits where index 1 is spoof

For backward compatibility, older local setups using `VOXTRUST_ANTISPOOF_TORCHSCRIPT` are still accepted, but new deployments should use the NIVRA variable.

**Validate the exact output convention for your checkpoint before use.** Official ASVspoof 5 baseline code is a suitable reference for building the model wrapper around AASIST or RawNet2.

## Recommended production substitutions

1. **Anti-spoof:** ASVspoof-5-evaluated SSL/AASIST-style ensemble with generator-disjoint and codec-disjoint calibration.
2. **Speaker verification:** ECAPA-TDNN or a spoof-aware speaker verification model, calibrated on Indian-language telephony.
3. **Streaming:** move inference to an isolated worker pool; optionally use Triton/ONNX/TensorRT for GPU inference.
4. **Telephony:** add SIP/RTP/WebRTC gateway, jitter handling, codec metadata, STIR/SHAKEN/carrier attestation where available.
5. **Policy:** integrate real banking/enterprise transaction state and independent device-bound authentication.
6. **Privacy:** on-prem/edge feature extraction, retention controls, tenant keys, audit logs, consent/notice flows.

## Security invariants

- A voice match is not identity proof.
- A deepfake model score is not a final authentication factor.
- Poor audio produces uncertainty, not a fake “REAL” answer.
- Sensitive actions can require independent verification regardless of a low voice-risk score.
- Learned model outputs must be calibrated on the deployment domain before they are used for blocking decisions.

## Directory

```text
app/
  main.py            FastAPI + streaming WebSocket
  audio.py           real audio features + MVP speaker embedding
  model_adapter.py   optional TorchScript anti-spoof adapter
  risk.py            evidence fusion + policy engine
static/
  index.html
  styles.css
  app.js
data/enrollments/    local demo enrollment vectors
models/              place optional model artifacts here
tests/
  test_risk.py
```

## Research basis

- ASVspoof 5 official baselines: https://github.com/asvspoof-challenge/asvspoof5
- AASIST reference implementation: https://github.com/clovaai/aasist

NIVRA follows a defense-in-depth architecture rather than treating one binary classifier as the product.
