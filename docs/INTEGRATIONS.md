# VAJRANAKH integration model

VAJRANAKH cannot bypass operating-system privacy controls or silently intercept audio inside arbitrary third-party applications. Instead it is designed to work across environments through supported capture and integration surfaces.

## 1. Browser / installable web app

Use the secure VAJRANAKH console in a current browser over HTTPS. This is the default path for:

- Windows
- macOS
- Linux
- Android
- iOS / iPadOS

The public shell includes PWA metadata. Installability and background behavior depend on the browser/OS. Microphone analysis requires explicit user permission.

## 2. Native desktop or mobile client

A native client can implement the same authenticated flow:

1. `POST /api/auth/request-otp`
2. User receives and enters the OTP.
3. `POST /api/auth/verify-otp`
4. Preserve the returned secure session cookie and CSRF cookie.
5. Use account-scoped profile APIs.
6. Connect to `/ws/analyze` and send signed-in session cookies plus 16-bit PCM chunks.

For a future public SDK, replace browser-style session credentials with revocable API/service tokens and device-bound authentication.

## 3. WebSocket live stream

`/ws/analyze` accepts authenticated live audio.

Typical client sequence:

```text
connect authenticated WebSocket
<- {type: session, session_id: ...}
-> {type: config, sample_rate: 16000, profile_id: <uuid|null>, context: {...}}
<- {type: configured, ...}
-> binary PCM16 chunks
<- {type: analysis, risk: ..., audio: ...}
```

The web client downsamples microphone audio to 16 kHz PCM16. Native clients should do the same before transmission for predictable bandwidth and model behavior.

## 4. Telephony / contact-center integration

For PSTN/SIP/contact-center deployments, use a media gateway rather than trying to capture another application's microphone:

```text
SIP / RTP / WebRTC / contact center
             |
             v
      Media / session gateway
             |
             v
       VAJRANAKH streaming API
             |
             v
 Risk + policy + independent verification
```

Production gateway work still needed:

- SIP/RTP ingest
- WebRTC media gateway
- Twilio/Exotel/contact-center adapters
- tenant/service authentication
- jitter/codec normalization
- call-leg correlation

## 5. Meeting applications

For Teams/Zoom/Meet-style environments, supported approaches include:

- approved bot/media APIs from the platform,
- virtual audio devices where the OS and organizational policy permit them,
- meeting recording/stream APIs,
- enterprise contact-center media integrations.

Do not build around unauthorized call interception or OS privacy bypasses.

## Compatibility target

VAJRANAKH should be tested against current versions of:

- Chrome / Chromium
- Edge
- Firefox
- Safari desktop
- Safari iOS/iPadOS
- Chrome Android

and backend CI on:

- Linux
- Windows
- macOS

A browser compatibility test matrix should be added with Playwright before public deployment; real microphone permissions still require manual device testing because CI browsers use synthetic media devices.
