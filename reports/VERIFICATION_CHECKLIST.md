# Verification Checklist (Cricify RE)

Legend: `[x]` done with evidence · `[ ]` blocked/pending (blocker documented) · evidence paths are repo-relative.

## Phase 0 — Setup & inventory
- [x] APK hashed (`re_artifacts/meta/apk.sha256`, `apk.md5`)
- [x] File listing captured (`re_artifacts/meta/apk_file_list.txt`, 1620 entries)
- [x] Manifest summary (`re_artifacts/meta/manifest_dump_summary.txt`, `AndroidManifest.decoded.xml`)
- [x] Inventory JSON (`re_artifacts/meta/apk_inventory.json`)

## Phase 1 — Static inventory
- [x] Java/Kotlin classes enumerated (`re_artifacts/dex/app_classes.txt`, 89 app classes)
- [x] Native symbols captured (`re_artifacts/meta/native_symbols.txt`, hits file)
- [x] Native strings captured (`re_artifacts/meta/native_strings_all.txt`, hits file)
- [x] Targeted method disassembly rendered (`re_artifacts/jadx/snippets/`, 331 methods)
- [x] Verified invoke graph built (`re_artifacts/meta/verified_xrefs.{json,txt}`)

## Phase 2 — Match-to-playback flow (static)
- [x] App entry points identified (Splash launcher; MainActivity; WebActivity; PlayerActivity VIEW)
- [x] List UI identified (HomeFragment "Live Events"; Playlists/Channels fragments)
- [x] Open-tap dispatcher traced (`MainActivity.d0` → WebActivity vs PlayerActivity)
- [x] Playlist fetch traced (`Lw14;->h` + `x-test`, `e81` converter, `Lt14;` body dispatch)
- [x] Embed HTTP resolver traced (`Lw44;` BFS → `Lx44;->k/e` → `Lp44 EdgePlayer`)
- [x] Embed WebView resolver traced (`Lx44;->a/c/b`, `Ls44;`, `Ll44;`, ad blocklist, JS sniffers)
- [x] Hardcoded resolvers traced (`Lzo2;` dokoplay + newembedplay)
- [x] Player handoff traced (`Lb80;->c/g/m/l`, `StreamUrl`, `Lfn0;` token DataSource, DRM)
- [x] Push/deeplink entries traced (`PushService.c`, `li2`, `PlayerActivity.k0`)

## Phase 3 — Streaming sources
- [x] Website constants classified (`rtstv.xyz` = website pref, not stream)
- [x] API/path patterns found (`/api/playlist-token?slug=…`, `EDGE/CHANNEL/index.m3u8`, `mono.m3u8?`)
- [x] Media patterns classified (`.m3u8/.php/.txt`→HLS, `.mpd`→DASH, else progressive)
- [x] Hardcoded domains probed publicly (`runtime_captures/network/domain_probe_2026-12-21.md` — all parked)
- [x] Earlier leads disproven with evidence (`Lzh4;`, `ku/x14` seal callers)
- [ ] Runtime-confirmed final source for one match — **BLOCKED**: no device/adb/Frida in sandbox (see `RUNTIME_CAPTURE_GUIDE.md`)

## Phase 4 — Crypto & protection layers
- [x] TLS posture assessed (platform default; no pinning observed — `Lva;`; WebView SSL cancel)
- [x] `PlaylistCipher.utcAccessToken` traced (Java → native `seal`)
- [x] `seal` chain reversed (master decode → salt/nonce → 2× HMAC-SHA256 → AES-GCM → `CFP1.`)
- [x] `open` chain reversed (exact inverse; init mode 2)
- [x] `cricfy-playlist-v1` located and interpreted (KDF label, `.rodata` @0x41158)
- [x] `Baker.merge`/`AesDecrypt_decrypt` traced (Base64 body → dual CBC candidates)
- [x] Legacy playlist AES-CBC format decoded (key+IV in blob; `Lt14;`)
- [x] Anti-tamper suite mapped (`isTampered` composition; `isLiveTvDevice` JNI checks)
- [x] JNI_OnLoad inspected (24 B stub, no RegisterNatives)
- [ ] Exact `sub_68d34` fragment concatenation order — **PARTIAL**: primitives confirmed, order INFERRED (see CRYPTO_LAYERS.md)

## Phase 5 — Runtime capture
- [ ] Frida hooks executed on device — **BLOCKED**: sandbox has no adb/frida/device; script ready (`runtime_captures/frida/cricify_hooks.js`)
- [ ] One live match captured end-to-end — **BLOCKED** (same)
- [ ] Screenshots captured — **BLOCKED** (same)
- [x] Capture runbook + redaction rules written (`reports/RUNTIME_CAPTURE_GUIDE.md`)
- [x] Public-domain probe archived (`runtime_captures/network/domain_probe_2026-12-21.md`)

## Phase 6 — Reports & CI
- [x] `reports/FINAL_RE_REPORT.md` (7 required `##` headings)
- [x] `reports/STREAMING_SOURCE_FINDINGS.md` (2 core-question `##` headings verbatim)
- [x] `reports/CRYPTO_LAYERS.md` (layer table + `cricfy-playlist-v1` verdict)
- [x] `reports/SECURITY_RATING.md` (`3.5/10` + `## Rubric`)
- [x] `reports/EVIDENCE_INDEX.md`
- [x] `reports/RUNTIME_CAPTURE_GUIDE.md`
- [x] `reports/VERIFICATION_CHECKLIST.md` (this file)
- [x] `scripts/ci_verify.sh` strengthened (executable; see repo)
- [x] `.github/workflows/re-verify.yml` (runs ci_verify.sh)
- [x] Local CI verified (`bash scripts/ci_verify.sh` exit 0 — rerun to confirm)
