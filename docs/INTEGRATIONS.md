# Integrations

## Local REST API

Create a token in **Console → Integrations**, then:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/detect \
  -H "Authorization: Bearer vn_YOUR_TOKEN" \
  -F "file=@sample.wav"
```

The endpoint accepts WAV, FLAC, and OGG files and returns the detector verdict, clone score, model score, signal-quality metrics, and warnings.

## Phone companion

Run VAJRANAKH on a laptop or home server. A mobile companion can send short, user-consented audio clips to the local REST API over a trusted network.

## Google Meet, Microsoft Teams, Zoom, Discord, phone-call audio

A normal web page cannot silently capture another app's system audio. Direct integration requires a user-granted capture path such as a browser extension, desktop audio bridge, virtual audio device, or platform-specific SDK. The current web console supports microphone companion mode and the REST API needed by such bridges.

The design intentionally avoids hidden interception or background recording.
