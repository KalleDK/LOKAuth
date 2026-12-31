# TOTP Chain

Request TOTP codes from your phone via a Firefox addon. The relay server cannot read codes.

- `server/` – Go relay (in-memory, 2 min TTL) that sends FCM pushes. `go run . -addr :8080 -fcm-credentials service-account.json` (without credentials, pushes are only logged). Put it behind TLS; use `-trust-xff` behind a reverse proxy.
- `addon/` – Firefox WebExtension (Firefox >= 130 for X25519). `npm install && npm run build`, then load `addon/extension/manifest.json` via `about:debugging`. Tests: `npm test` (includes an end-to-end run against the server).
- `app/` – Android app (Kotlin/Compose, minSdk 30). Put your Firebase `google-services.json` in `app/app/`, then `gradle :app:testDebugUnitTest :app:assembleDebug`. Not built in the dev environment this was written in; treat it as untested on device.
- `docs/PROTOCOL.md` – pairing, encryption, API.

## Usage
1. Install the addon; enter the server URL and show the QR.
2. In the app: Browsers → Add browser → scan. Compare the 6-digit code shown on both sides.
3. On a website, click the addon → Request code. The addon shows an icon; on the phone pick the same icon out of three, then authenticate. The code is returned encrypted and copied to the clipboard.
4. Revoke a browser in the app under Browsers → Revoke.

The addon pairing is one-time per installation. "Remove pairing" in the addon only forgets it locally; revoke in the app to invalidate it on the server.

## License

MIT, see [LICENSE](LICENSE).
