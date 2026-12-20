# Cryptographic / Protection Layers (Cricify)

> Status: TEMPLATE / TO BE COMPLETED BY EXTERNAL AGENT

## Layer table
| Layer | Component | Purpose | Algorithm/Mechanism | Key/secret source | Input -> Output | Evidence | Status |
|---|---|---|---|---|---|---|---|
| 1 | OkHttp/HTTPS | Transport protection | TLS/HTTPS | Platform TLS stack | HTTP request/response over TLS | TBD | TBD |
| 2 | Firebase Remote Config / config endpoints | Endpoint/control indirection | Remote config + HTTPS | Firebase/project config | Config values (`tokenApi`/update flags etc.) | TBD | TBD |
| 3 | `PlaylistCipher` / `Baker` (native) | Tokenization + decrypt/verify/merge | AES-CBC/PKCS5Padding, AES-GCM/NoPadding, HMAC-SHA256 (observed strings) | TBD (reverse native) | token/playlist payload -> decrypted/validated payload | `re_artifacts/dex/class_dump.txt`, `re_artifacts/native/libnative-lib.so.arm64` | PARTIAL |
| 4 | WebView embed resolution | Hide final media URL behind embed player | JS DOM/player scraping (non-crypto) | N/A | embed page/player config -> m3u8/mpd/mp4 URL | `re_artifacts/dex/interesting_strings.txt` | PARTIAL |
| 5 | Media DRM (conditional) | Protect media stream (if enabled) | Media3 DRM / ClearKey or provider DRM (confirm) | License server / stream config | encrypted stream -> decoded playback | TBD | TBD |

## Native crypto details (must reverse)
### `PlaylistCipher`
- `utcAccessToken(Context)`: `TBD`
- `seal(String, Context)` (JNI): `TBD`
- `open(String, Context)` (JNI): `TBD`
- Fields: `ACCESS_HEADER`, `PREFIX`, `UTC_PATTERN` meanings: `TBD`

### `Baker`
- `merge(String, Context)` (JNI): `TBD`

### libnative-lib.so findings to complete
- Confirm `Java_com_android_vending_networking_PlaylistCipher_seal` implementation
- Confirm role of `_Z18AesDecrypt_decrypt`
- Confirm HMAC-SHA256 message format and verification point
- Confirm meaning of `cricfy-playlist-v1`
- Confirm anti-tamper gate `AntiTamperSpace::isLiveTvDevice`

## Final client-facing layer
Describe the exact final object/URL/string handed to ExoPlayer/WebView after all protections are resolved: `TBD`
