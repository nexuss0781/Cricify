# Cricify (CRICFy_v7.5.apk) — Technical RE Handoff (for external agent)

> **Purpose:** Technical handoff, not a polished report. This records all findings, evidence locations, decoded artifacts already extracted, unknowns, and exact tasks/commands for an external agent to complete reverse engineering and confirm the streaming source end-to-end.

## 0) Scope / constraints

- **Repo cloned:** `https://github.com/nexuss0781/Cricify` (original contents: `CRICFy_v7.5.apk`, `README.md`)
- **Work done on:** static analysis only (no emulator, no Frida/runtime hook, no MITM/proxy capture, no live playback traffic)
- **Host limitation (this pass):** `java`/`javac` not installed, so `jadx`/`apktool` decompile could not run. `androguard` full decompilation was attempted but too slow and was stopped; no decompiled Java source tree was produced.
- **Result:** partial but actionable RE. All extracted/decoded materials available in this repo are copied into `re_artifacts/` so another agent can continue without repeating extraction.

## 1) What is included in this repo now (handoff package)

- `CRICFy_v7.5.apk` — original APK
- `re_artifacts/apk_unzipped/` — full APK unzip (classes.dex/classes2.dex/resources/libs/assets/manifest binary)
- `re_artifacts/AndroidManifest.xml.bin` — binary manifest (copied from unpack)
- `re_artifacts/native/libnative-lib.so.arm64` — key native lib (crypto/JNI) copied for quick access
- `re_artifacts/dex/app_classes.txt` — app-owned classes (`com.android.vending.*`, `com.cricfytv.*`) from `classes.dex`
- `re_artifacts/dex/class_dump.txt` — decoded class structures (fields/methods/protos/code refs + selected const strings) for key classes
- `re_artifacts/dex/string_xrefs.txt` — methods referencing key stream/token/config strings
- `re_artifacts/dex/interesting_strings.txt` — URL/API/stream-related strings (includes embedded JS stream-sniffer blobs)
- `re_artifacts/dex/key_string_context.txt` — DEX string-table context around key indicators
- `re_artifacts/dex/string_hits.txt` — broader filtered string dump
- `re_artifacts/notes/manifest_components.txt` — quick manifest/component summary
- `re_artifacts/scripts/make_evidence.py` — script used to regenerate DEX evidence artifacts
- `re_artifacts/make_evidence.py` + raw hit files (`hits.txt`, `class_dump_raw.txt` etc.) — raw extraction leftovers

## 2) APK metadata (confirmed)

- Package: `com.cricfytv.sports`
- Version: `7.5` (versionCode `55`)
- Min SDK: 24 / Target+Compile SDK: 37
- DEX: `classes.dex`, `classes2.dex` (R8 full-mode obfuscated build; mapping-style name present in source attrs)
- Native libs (ABIs): arm64-v8a, armeabi-v7a, x86, x86_64 (+ some mips/jnidispatch variants)
- Notable libs/SDKs: AndroidX Media3/ExoPlayer, OkHttp, Firebase (Analytics/RC/Messaging/Installations), Google Cast, Unity Ads, CashRaven SDK, FFmpeg/Dav1d JNI, OM SDK

## 3) Component / code map (entry points)

### Activities / UI / playback
- `com.android.vending.activities.Splash` (launcher)
- `com.android.vending.activities.MainActivity`
- `com.android.vending.activities.WebActivity` (WebView-based embed loader)
- `com.android.vending.player.PlayerActivity` (ExoPlayer/Media3 path)
- `com.android.vending.player.FloatingPlayerActivity` / `FloatingPlayerService`
- Fragments: `HomeFragment` ("Live Events"), `PlaylistsFragment`, `PlaylistFragment`, `ChannelsFragment`, `WebFragment`, `FavouriteFragment`, `CategorySelectionFragment`, `NotificationsFragment`

### Networking / crypto / messaging
- `com.android.vending.networking.PlaylistCipher` (native-backed)
- `com.android.vending.networking.Baker` (native-backed)
- `com.android.vending.helpers.PushService` (FCM; contains `isStream` usage)
- `com.android.vending.helpers.CricfyCastOptionsProvider`
- `com.android.vending.App`

### Obfuscated classes directly referencing key stream/token strings (from xrefs)
- `Lx44; -> k` references `/api/playlist-token` and `/api/playlist-token?slug=`
- `Lzh4; -> a` references `/api/playlist-token?slug=`
- `Lb8; -> invoke` references `https://rtstv.xyz`
- `Lgd2; -> invoke` references `https://dokoplay.xyz`
- `Lcom/unity3d/services/core/properties/SdkProperties; -> getDefaultConfigUrl` references `/config.json` (Unity config string; verify if app uses same pattern)

## 4) Decoded evidence (key class signatures / fields)

Source: `re_artifacts/dex/class_dump.txt`

### `com.android.vending.networking.PlaylistCipher`
- Static fields: `ACCESS_HEADER` (String), `PREFIX` (String), `UTC_PATTERN` (String), `INSTANCE`
- `<clinit>` loads `native-lib`
- Methods:
  - `utcAccessToken(Context): String` (Java)
  - `seal(String, Context): String` (**native**)
  - `open(String, Context): String` (**native**)

### `com.android.vending.networking.Baker`
- `<clinit>` loads `native-lib`
- `merge(String, Context): String` (**native**)

### `com.android.vending.activities.WebActivity`
- `onCreate` has const strings `http://` and `https://` (WebView URL handling/validation)
- Has `WebView` field and binding to `ActivityWebBinding`

### `com.android.vending.player.PlayerActivity`
- Uses `PlayerViewBinding` / `CricfyPlayerView`
- ExoPlayer/Media3 activity (player lifecycle methods + config change/new intent/PiP handling)

### `com.android.vending.fragments.HomeFragment`
- References `"Live Events"`

### `com.android.vending.fragments.PlaylistsFragment`
- References `"Playlists"` and `"http"`

### `com.android.vending.helpers.PushService`
- Method `c(Lwz2;)` references `"isStream"` (push payload can route/open stream)

### `com.android.vending.activities.Splash`
- references package string `com.cricfytv.sports`; initializes app/startup flow

## 5) Native layer findings (`libnative-lib.so`, arm64)

Source inspected: `re_artifacts/native/libnative-lib.so.arm64` (`strings`, `readelf -Ws`)

### JNI/exported symbols
- `Java_com_android_vending_networking_PlaylistCipher_seal`
- `_Z18AesDecrypt_decryptRKNSt6__ndk112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE` (AES decrypt)
- Anti-tamper: `_ZN15AntiTamperSpace14isLiveTvDeviceEP7_JNIEnvP8_jobject` (`isLiveTvDevice`)

### Crypto-related strings
- `AES/CBC/PKCS5Padding`
- `AES/GCM/NoPadding`
- `AES decrypt failed`
- `HmacSHA256`
- `cricfy-playlist-v1`
- `javax/crypto/spec/SecretKeySpec`

### Interpretation (evidence-based)
- Native code performs playlist/token sealing/decryption/validation using AES (CBC/PKCS5 and/or GCM) and HMAC-SHA256, with version/tag `cricfy-playlist-v1`.
- Exact key derivation, IV/nonce handling, MAC coverage, and payload format are **not recovered yet** (needs native RE).

## 6) Streaming flow (best reconstruction from static evidence)

### 6.1 List/open flow
1. App starts at `Splash` -> `MainActivity`.
2. `HomeFragment` shows `Live Events`; playlist/category fragments load content from remote config/API-backed data.
3. User opens a match/channel item (item model contains URL/slug/headers/DRM metadata fields in DB schema).

### 6.2 Source resolution path A — tokenized playlist API (native-protected)
1. App resolves API base (`tokenApi` field observed) and requests playlist token endpoint:
   - `/api/playlist-token?slug=...` (also `/api/playlist-token` string present)
2. App generates/protects request/token via `PlaylistCipher` (native `seal`, `utcAccessToken`, `ACCESS_HEADER/PREFIX/UTC_PATTERN`) and/or decodes response via native `open`/`Baker.merge`.
3. Native layer decrypts/verifies payload (`AES/CBC/PKCS5Padding`, `AES/GCM/NoPadding`, `HmacSHA256`, `cricfy-playlist-v1`).
4. Resolved manifest/media URL is passed to player.

### 6.3 Source resolution path B — embed/WebView scraping
1. For web/embed sources, `WebActivity` opens `https://...` page in WebView.
2. Embedded JS (extracted in `re_artifacts/dex/interesting_strings.txt`) scans DOM/player state and extracts real stream URL:
   - HTML5 `<video>/<source>`
   - regex scan for `.m3u8/.mpd/.mp4/.webm/.mkv` and `.php?....(m3u8|mpd)`
   - `data-*` attrs (`data-hls`, `data-m3u8`, `data-mpd`, `data-src`, etc.)
   - JWPlayer/Video.js/Hls.js/Clappr/DPlayer/Shaka/Bitmovin/generic player objects
3. Manifest URLs (`m3u8/mpd`) preferred over direct mp4 when both found.
4. Extracted URL is used for playback.

### 6.4 Final playback
- In-app playback is ExoPlayer/Media3 (`PlayerActivity` / `CricfyPlayerView`).
- Supports HLS/DASH/direct media; RTMP datasource class present.
- DB schema supports per-stream playback metadata: `userAgent`, `referrer`, `origin`, `cookie`, `drmLicense`, `drmScheme`.

## 7) Streaming sources / endpoints discovered (static)

### 7.1 Hardcoded embed/source domains (plaintext)
- `https://newembedplay.xyz`
- `https://dokoplay.xyz`
- `https://dokoplay.xyz/server_lookup.php?channel_id=premium`
- `https://rtstv.xyz`

### 7.2 Other relevant URLs seen
- `https://www.cricbuzz.com/`
- `https://www.hotstar.com/`
- Firebase endpoints (`fcmregistrations`, `firebaseinstallations`, `firebaseremoteconfig*`)
- Unity/CashRaven/ads endpoints

### 7.3 API/path fragments (base URL unresolved statically)
- `/config.json`
- `/api/playlist-token`
- `/api/playlist-token?slug=`
- `/api/v1/sdk/consent?key=`

### 7.4 Direct answer (current evidence)
- **Websites/embed sources used to resolve streams:** `newembedplay.xyz`, `dokoplay.xyz` (incl. `server_lookup.php?channel_id=premium`), `rtstv.xyz`.
- **Actual live video/media URL:** runtime-resolved (not a single fixed plaintext URL in APK). Final media is likely `m3u8/mpd/mp4` URL returned by tokenized API/native-decrypted payload or scraped from embed page.

## 8) Crypto/security assessment (requested)

### Cryptographic layers (layered)
1. **TLS/HTTPS transport** (OkHttp/Android stack) — standard channel protection.
2. **Remote config/control plane** (Firebase Remote Config / config endpoints) — dynamic endpoint/control indirection.
3. **Custom native app crypto/obfuscation layer** — `PlaylistCipher.seal/open` + `Baker.merge` in `libnative-lib.so`; AES-CBC/PKCS5 + AES-GCM/NoPadding + HMAC-SHA256 strings, version tag `cricfy-playlist-v1`.
4. **Embed indirection layer (non-crypto)** — WebView + JS extraction from embed players/DOM.
5. **Optional media DRM layer (content-dependent)** — schema supports `drmLicense/drmScheme`; Media3 DRM classes present.

### Security rating (client/stream protection): **4.5 / 10**
- **Pros:** HTTPS, obfuscation, native crypto/tokenization, remote-config indirection, no single static final stream URL.
- **Cons:** client-side secret/logic, recoverable JNI symbols/crypto strings, plaintext domains/API paths, likely bypassable anti-tamper, no proof of strong attestation/per-session key exchange.

## 9) Unknowns / blockers (must be completed by external agent)

- Exact `tokenApi` base URL and config source used at runtime.
- Exact request schema/headers for `/api/playlist-token?slug=` (how `seal`/`utcAccessToken`/`ACCESS_HEADER` are applied).
- Exact `seal/open/merge` algorithms (key derivation, IV/nonce, AES mode selection, HMAC message format, output encoding).
- Which class/method performs final handoff to `PlayerActivity` vs `WebActivity`.
- Runtime-captured final media URLs (m3u8/mpd) for representative matches/channels.
- Whether DRM is enforced on target streams.

## 10) Tasks for external agent (execute)

### A. Decompile Java (targeted)
- Install Java + jadx/apktool in their environment.
- Decompile APK and inspect:
  - `com.android.vending.networking.PlaylistCipher`
  - `com.android.vending.networking.Baker`
  - `com.android.vending.activities.Splash/MainActivity/WebActivity`
  - `com.android.vending.fragments.HomeFragment/PlaylistsFragment/PlaylistFragment`
  - `com.android.vending.player.PlayerActivity`
  - `com.android.vending.helpers.PushService`
  - `com.android.vending.App`
  - xref classes: `Lx44`, `Lzh4`, `Lb8`, `Lgd2` (from this build)

### B. Native RE (Ghidra/rizin/IDA)
- Analyze `re_artifacts/native/libnative-lib.so.arm64`.
- Recover full logic for:
  - `Java_com_android_vending_networking_PlaylistCipher_seal`
  - `open` implementation
  - `Baker.merge`
  - `_Z18AesDecrypt_decrypt...`
  - `AntiTamperSpace::isLiveTvDevice`
- Produce crypto spec: algorithm, mode, key/IV, HMAC input, encoding, version string handling.

### C. Dynamic verification (required for "actual source used")
- Run app on emulator/device.
- Hook with Frida: `PlaylistCipher.utcAccessToken/seal/open`, `Baker.merge`, WebView URL loads, player data source setters.
- Capture traffic (mitmproxy/Burp): config fetch + playlist-token requests + manifest/media URLs.
- Save evidence table: match -> resolver path -> embed/API URL -> final m3u8/mpd URL -> required headers/cookies/drm.

### D. Final deliverables (external agent)
- Confirmed end-to-end streaming flow.
- Confirmed actual live stream source(s)/CDN patterns.
- Full crypto-layer writeup with proof.
- Security rating with evidence.

## 11) Commands (for external agent environment)

```bash
# setup (Ubuntu example)
sudo apt-get update && sudo apt-get install -y openjdk-17-jre-headless unzip wget ripgrep python3

# decompile resources / java
apktool d -f CRICFy_v7.5.apk -o apktool_out
jadx -d jadx_out CRICFy_v7.5.apk

# focused search
rg -n "playlist-token|tokenApi|newembedplay|dokoplay|rtstv|/config.json|m3u8|mpd|isStream|ACCESS_HEADER|cricfy-playlist-v1" jadx_out

# native inspection
readelf -Ws re_artifacts/native/libnative-lib.so.arm64 | rg "seal|decrypt|Aes|Hmac|LiveTvDevice"
strings -n 6 re_artifacts/native/libnative-lib.so.arm64 | rg "AES|Hmac|cricfy|playlist|http|token|key|iv"

# regenerate DEX evidence (after unpacking to work/apk_unzipped/classes.dex as script expects)
python3 re_artifacts/scripts/make_evidence.py
```

## 12) Quick evidence index

- Manifest/components: `re_artifacts/notes/manifest_components.txt`
- App class list: `re_artifacts/dex/app_classes.txt`
- Key class dump: `re_artifacts/dex/class_dump.txt`
- Key string xrefs: `re_artifacts/dex/string_xrefs.txt`
- URLs/JS sniffer strings: `re_artifacts/dex/interesting_strings.txt`
- String context: `re_artifacts/dex/key_string_context.txt`
- Native crypto lib: `re_artifacts/native/libnative-lib.so.arm64`
- Unpacked APK: `re_artifacts/apk_unzipped/`
