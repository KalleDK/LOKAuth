# Protocol (v1)

Components: **addon** (Firefox), **app** (Android), **server** (relay). The server only relays opaque envelopes.

## Keys
Each side has a long-term X25519 keypair per pairing. Public keys are exchanged at pairing; the addon's public key is delivered out-of-band via QR.

## Pairing (one-time per addon installation)
1. Addon generates: X25519 keypair, `id` (16 random bytes, base64url), `token` (32 random bytes, base64url). It shows a QR containing JSON:
   `{"v":1,"s":"<server base url>","id":"…","pub":"<b64url addon pubkey>","tok":"<addon token>","name":"Firefox on …"}`
2. App scans the QR, generates its own keypair for this pairing, and calls `POST /v1/pairings` with `{id, addon_pub, addon_token, app_pub, fcm_token}`. Server returns `{app_token}`.
3. Addon polls `GET /v1/pairings/{id}` (Bearer addon token) until it gets `app_pub`.
4. Both display a short fingerprint `SAS = (first 4 bytes of SHA-256(addon_pub || app_pub), big-endian uint32) mod 1000000`, zero-padded to 6 digits which the user compares. If it does not match, the user must cancel/revoke.

## Encryption envelope
```
{ "id": "<request id>", "t": "req"|"res", "ts": <unix seconds>, "epk": "<b64url ephemeral pub>", "n": "<b64url 12B nonce>", "ct": "<b64url AES-GCM ciphertext+tag>" }
```
Key: `HKDF-SHA256(ikm = DH(sender_static, recipient_static) || DH(sender_ephemeral, recipient_static), salt = empty, info = "totpchain-v1|" + t, len = 32)`.
The static-static term authenticates the sender (the server knows only public keys and cannot forge); the ephemeral term adds per-message freshness.
AAD (UTF-8): `"v1|" + t + "|" + id + "|" + ts + "|" + epk`.
Receivers reject `|now - ts| > 120s`.

Plaintexts (JSON):
- req: `{"domain":"example.com","emoji":<0..63>}`
- res: `{"status":"approved","code":"123456","account":"user@example.com"}` or `{"status":"denied"}`

## Approval (number matching)
The addon picks a random emoji index and shows that emoji. The app shows 3 distinct emojis (the correct one and 2 decoys) and the user must pick the correct one, then confirm with biometric/device credential. A wrong pick sends `denied`.

## Server API
Auth: `Authorization: Bearer <token>`; addon token for addon calls, app token for app calls.

| Call | Auth | Purpose |
|---|---|---|
| `POST /v1/pairings` | none (knows unguessable id) | app creates pairing |
| `GET /v1/pairings/{id}` | addon | `{app_pub}` or 404 while pending, 410 if revoked |
| `PUT /v1/pairings/{id}/fcm-token` | app | refresh token |
| `DELETE /v1/pairings/{id}` | app | revoke |
| `POST /v1/pairings/{id}/requests` | addon | submit envelope; triggers FCM |
| `GET /v1/pairings/{id}/requests/{rid}` | app | fetch envelope |
| `PUT /v1/pairings/{id}/requests/{rid}/response` | app | submit response envelope |
| `GET /v1/pairings/{id}/requests/{rid}/response?wait=25` | addon | long-poll, 204 on timeout |

Requests and responses expire after 2 minutes. FCM data message: `{pairing_id, request_id}`.

## Revocation
App calls `DELETE /v1/pairings/{id}` and deletes its key. The server then answers 410 to the addon, which shows the pairing QR again. The app also refuses requests for unknown pairings.
