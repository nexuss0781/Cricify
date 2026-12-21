# Final Reverse-Engineering Report (Cricify)

## Scope
- **App:** CRICFy TV — `com.cricfytv.sports`, version 7.5 (code 55), minSdk 24 / targetSdk 37, label "CRICFy TV". APK SHA-256 `a6c12f1c5bdc1eff9da78788b27560c9c6fed7527b32e267f207eb746f0a23b7` (see `re_artifacts/meta/apk_file_list.txt`, `apk_inventory.json`).
- **In scope:** static DEX analysis of the app classes, annotated ARM64 disassembly of `libnative-lib.so` (seal/open/merge/AesDecrypt + anti-tamper), manifest/permissions, hardcoded endpoints, crypto and embed-resolution paths, unauthenticated public-domain liveness probe (2026-12-21).
- **Out of scope / blocked:** runtime execution (no Android device/emulator, adb, or Frida in sandbox; sandbox egress blocked — see `RUNTIME_CAPTURE_GUIDE.md` blocker log). No live match was played; no per-match signed manifest URL was captured. Server-side systems are out of scope.
- **Prior material:** `CRICIFY_TECHNICAL_RE_FINDINGS.md` was treated as untrusted leads; every lead below was re-verified (three were disproven — see Streaming Sources).

## Methodology
1. **Inventory** (reproducible): `sha256sum/md5sum`, `unzip -l`, `readelf -Ws/-r/-wF`, custom DEX parser (`re_artifacts/scripts/dex_flow.py`), Androguard 4.1.4 renders (`dex_disasm.py` → `re_artifacts/jadx/snippets/`, 331 methods), verified invoke graph (`verify_xrefs.py` → `re_artifacts/meta/verified_xrefs.{json,txt}` — supersedes the raw hand-scan).
2. **Native RE:** Capstone 5.0.7 annotated disassembly (`native_disasm.py`, `native_helpers.py` → `re_artifacts/ghidra/*.asm.txt`, 1,929 `.eh_frame` FDE boundaries, PLT map `native_plt_map.txt`), string/symbol inventories. Crypto sections read instruction-by-instruction; embedded secret assembled and decoded.
3. **Flow tracing:** `MainActivity.d0` dispatcher → `Lw14;->h`/`Lt14;` playlist path → `Lx44;`/`Lw44;`/`Lzo2;` resolvers → `Lb80;` player; FCM/deeplink entries (`PushService.c`, `li2`, `PlayerActivity.k0`).
4. **External probe:** unauthenticated GETs of the three hardcoded domains via the platform fetch tool (content treated as untrusted data; results in `runtime_captures/network/domain_probe_2026-12-21.md`).
5. **Labels:** CONFIRMED / INFERRED / DISPROVEN as defined in `STREAMING_SOURCE_FINDINGS.md`. No runtime evidence was fabricated; missing runtime items are marked `[ ]` with the exact capture method.

## Match-to-Playback Flow
```
Splash → MainActivity (App.onCreate: RC cric_api2 → jf2.b; Lzy: r2_config_urls → merge → fallback_* in prefs "rtstv")
  HomeFragment("Live Events") / PlaylistsFragment / ChannelsFragment
    └─ click (adapters lv,pv,qp2,vu0,y6) → MainActivity.d0(link,type,api,title,headers,PP,drmType,drmLicense)
        ├─ api==null ───────────────────▶ WebActivity(link) [WebView; l44.sniff .m3u8/.mpd]
        └─ api!=null, link∈http(s)://rtmp://rtsp:// ▶ PlayerActivity (or floating player)
            Resolution as needed:
              (A) Lw14.h GET path/fallbackPath, headers UA-Firefox78 + Accept + x-test:seal(UTC-ts)
                  → converter e81 (2xx body → Baker.merge → code==200 unwrap)
                  → Lt14: CFP1.→open() | `[`→JSON list | `{channels}` | legacy AES-CBC blob
              (B) Lw44 HTTP BFS → x44.k EDGE/CHANNEL/SRC ─▶ EdgePlayer{EDGE/CHANNEL/index.m3u8, EDGE/api/playlist-token?slug=CHANNEL}
              (C) x44.a/c + s44 hidden WebView + JS sniffers + l44 network watch ─▶ captured manifest
              (D) zo2: dokoplay server_lookup→server_key→{key}new.newkso.ru/{key}/premium{id}/mono.m3u8?
                         newembedplay.xyz/<slug>→playback_url
            Player: Lb80.c extension dispatch (m3u8/php/txt→HLS, mpd→DASH, else progressive;
                    type-4→fn0 token DataSource on tokenApi; type-8 api-with-*→Lqy1 wildcard CDN;
                    optional widevine/playready/clearkey DRM) → ExoPlayer via OkHttpDataSource(jf2.c)
```
See `STREAMING_SOURCE_FINDINGS.md` for the step-by-step evidence-linked version.

## Streaming Sources
- **Primary:** server-driven. Playlist documents (`path`/`fallbackPath` nav args, RC `cric_api1/2` bases) and per-embed `EDGE` hosts supply real origins at runtime. Token endpoint pattern: `EDGE/api/playlist-token?slug=<CHANNEL>`; manifest template: `EDGE/CHANNEL/index.m3u8`. (CONFIRMED)
- **Hardcoded fallbacks:** `https://dokoplay.xyz/server_lookup.php?channel_id=premium…` → `server_key` → `https://{key}new.newkso.ru/{key}/premium{id}/mono.m3u8?`; `https://newembedplay.xyz/<slug>` → `playback_url` JSON. (CONFIRMED code)
- **Website (not a stream):** `https://rtstv.xyz` default `website` pref (`Ln14;->h`, `AlertNew`). Referer-only constants: `https://www.hotstar.com/`, `pscp.tv`. Unity Ads `/config.json` is not app config. (CONFIRMED)
- **Probe 2026-12-21:** all three hardcoded domains parked/for-sale — hardcoded paths dead today; production must resolve via RC/playlist data. (CONFIRMED probe)
- **Disproven:** `/api/playlist-token` in `Lzh4;` (protobuf class, false positive); `seal` callers `ku/x14` (false positives — authoritative: `utcAccessToken` only). Details in `STREAMING_SOURCE_FINDINGS.md`.

## Cryptographic Layers
| # | Layer | Mechanism (one line) |
|---|---|---|
| 1 | Transport TLS | Platform-default HTTPS via OkHttp, no pinning observed; WebView cancels on SSL error |
| 2 | RC control plane | Firebase RC keys `cric_api1/2`, `r2_config_urls`, `userAgent`; R2 blobs decrypted by Layer 3b |
| 3a | PlaylistCipher seal/open | Envelope: `CFP1.`+B64URL(salt16‖nonce12‖AES-256-GCM(ct,tag128,AAD="CFP1")), key=`HMAC(HMAC(salt,master), "cricfy-playlist-v1")` |
| 3b | Baker.merge→AesDecrypt | Dual-candidate AES-CBC/PKCS5 via JCE; SHA-256 derivations + embedded 16 B fragments (`sub_68d34`) |
| 4 | Legacy playlist blob | AES-CBC with key+IV embedded at fixed Base64 offsets in the blob |
| 5 | `x-test` token | `seal(UTC timestamp)` header gating playlist fetches |
| 6 | Anti-tamper | Signature verify + Frida×7 + PLT-hook + suspicious-env, gated by `isLiveTvDevice`; fail-closed |
| 7 | Embed indirection | HTTP BFS + hidden-WebView JS sniffing to recover manifest URLs |
| 8 | Playback shaping/DRM | Per-item headers (+ `link\|k=v` blob) and optional Widevine/PlayReady/ClearKey |

Full detail, addresses, and evidence in `CRYPTO_LAYERS.md`. Master secret recovered statically: `N9xUSHvs/GJ8wR8Jewp3shBOqKoSiRlhfnN4WZkYo10=` (32 B). `cricfy-playlist-v1` = KDF label (Layer 3a step 2). (CONFIRMED)

## Security Rating
**3.5/10** — competent algorithm choices and a real anti-tamper suite, undermined by a single static embedded master secret (statically extracted here), embedded CBC fragments, in-blob legacy keys, and no certificate pinning. Rubric and per-category evidence in `SECURITY_RATING.md`.

## Evidence
- APK/manifest: `re_artifacts/meta/apk_inventory.json`, `AndroidManifest.decoded.xml`, `apk_file_list.txt`, `apk.sha256`.
- DEX: `re_artifacts/jadx/snippets/` (331 methods), `re_artifacts/meta/verified_xrefs.{json,txt}`, `dex_flow_xrefs.json`, `re_artifacts/dex/`.
- Native: `re_artifacts/ghidra/` (functions + 19 helpers + `function_map.txt`, `native_xrefs.json`), `native_symbols{,_hits}.txt`, `native_strings{,_all,_hits}.txt`, `native_plt_map.txt`.
- Runtime probe: `runtime_captures/network/domain_probe_2026-12-21.md` (parked domains). Runtime app capture: **blocked** — see `RUNTIME_CAPTURE_GUIDE.md` + checklist; hooks ready at `runtime_captures/frida/cricify_hooks.js`.
- Verification: run `bash scripts/ci_verify.sh` (see `VERIFICATION_CHECKLIST.md`).

## Recommended next steps
1. Run the Frida kit on a physical device (or rooted emulator ≤ Android 13) to capture one live match end-to-end (tokenApi response, final signed manifest, `x-test` on the fn0 leg) and fill the runtime rows.
2. Confirm `sub_68d34` fragment concatenation order in `AesDecrypt_decrypt` with a debugger/Frida dump of the derived keys.
3. Re-probe dokoplay/newembedplay periodically; treat RC `cric_api*` values as the living endpoints.
