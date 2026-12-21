# Runtime Capture Guide (Cricify)

## Status
Runtime app capture was **BLOCKED in this sandbox** (no Android device/emulator, no
`adb`/`frida` binaries, sandbox egress restricted to package registries + GitHub).
Nothing in this guide was fabricated: placeholders below are explicitly `[ ]`.
The one runtime-adjacent evidence obtained is the unauthenticated public-domain probe
(`runtime_captures/network/domain_probe_2026-12-21.md`).

## Prerequisites (device host)
- Physical Android device (≤ Android 13 recommended) or emulator with Google Play
  services image; USB debugging; `adb` + `frida-server` (matching ABI) on PATH.
- Install the exact APK under analysis: `CRICFy_v7.5.apk`
  (SHA-256 `a6c12f1c5bdc1eff9da78788b27560c9c6fed7527b32e267f207eb746f0a23b7` — verify before use).
- Note: the app ships an anti-Frida/anti-tamper suite (`AntiTamper.isTampered`, Layer 6).
  On a stock device Frida hooks on the JNI layer may be detected; capture at the Java/OkHttp
  layer first (hooks below avoid native patching except one read-only observer).

## Exact steps
1. Verify + install:
   ```bash
   sha256sum CRICFy_v7.5.apk
   adb install CRICFy_v7.5.apk
   ```
2. Start Frida server on device (matching version), forward ports:
   ```bash
   adb push frida-server /data/local/tmp/frida-server && adb shell chmod 755 /data/local/tmp/frida-server
   adb shell /data/local/tmp/frida-server &
   adb forward tcp:27042 tcp:27042
   ```
3. Spawn app with hooks (`runtime_captures/frida/cricify_hooks.js` logs
   `utcAccessToken`, `seal/open` in/out, `Baker.merge` in/out, WebView loads/JS,
   OkHttp requests+headers, `MainActivity.d0`, `b80.c StreamUrl`):
   ```bash
   frida -U -f com.cricfytv.sports -l runtime_captures/frida/cricify_hooks.js -o runtime_captures/frida/run1.log
   ```
4. In-app: open Home → pick one live match/channel → tap to play. Save screenshots:
   `adb exec-out screencap -p > runtime_captures/screenshots/match_playing.png`
   (list screen, player screen).
5. Network confirmation (device-side `tcpdump` or `mitmproxy` with system CA installed;
   plain HTTP playlist fetches are visible; HTTPS bodies are post-decryption at the Java
   hooks, which is sufficient):
   ```bash
   adb shell tcpdump -i any -w /sdcard/cricify.pcap port 443
   adb pull /sdcard/cricify.pcap runtime_captures/network/
   ```
6. Optional static cross-checks on the same build:
   `python3 re_artifacts/scripts/verify_xrefs.py` and `bash scripts/ci_verify.sh`.

## Expected outputs to archive
- `runtime_captures/frida/run1.log` — redacted (see below).
- `runtime_captures/network/cricify.pcap` (or mitm flows) showing hostnames only after redaction.
- `runtime_captures/screenshots/{list,playing}.png`.
- One redacted mapping row for `STREAMING_SOURCE_FINDINGS.md` (match, resolver, final manifest host/path pattern, manifest type, headers/DRM).

## Redaction rules (mandatory before commit)
Replace with `<redacted>`/`<hash>`: `x-test` values, `CFP1.` tokens, cookies, `Authorization`,
any signed query params, Firebase/RC IDs, device IDs, IP addresses. Keep: hostnames,
paths without tokens, HTTP methods, header NAMES, status codes, manifest types.
Never commit `google-services.json`, signing keys, or account credentials.

## Capture-file checklist
- [ ] `runtime_captures/frida/run1.log` exists and is redacted
- [ ] At least one live match captured end-to-end (list → open → playing)
- [ ] Final resolved manifest URL pattern recorded (redacted) in STREAMING_SOURCE_FINDINGS.md
- [ ] `x-test` presence on playlist leg confirmed in log (name only, value redacted)
- [ ] Screenshots attached: list screen + playing screen
- [ ] PCAP/flows archived (hostnames) or blocker noted here

## Blockers encountered (this sandbox, 2026-12-21)
| Blocker | Detail |
|---|---|
| No Android runtime | `which adb emulator frida` empty; no device attached |
| No JVM toolchain | No `java`/`jadx`/`apktool`/Ghidra; JRE+JADX downloads blocked (GitHub release-assets SSL errors), `apt-get` permission-denied → analysis done with Python (Androguard/Capstone) instead |
| Egress restrictions | Sandbox permits only package registries/GitHub; direct app traffic to stream hosts impossible; public probe done via platform fetch tool only |
| Anti-tamper | `isTampered` suite present — future Frida runs must expect detection on native hooks; Java-layer observation used in the provided script |
