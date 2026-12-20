# HARNESS PROMPT — Cricify APK Reverse Engineering (End-to-End, Evidence-First)

You are a **senior Android reverse-engineering agent** working in this repository. Your job is to complete the reverse engineering of `CRICFy_v7.5.apk` and produce **verified, evidence-backed** findings. Do not guess. Every claim must be tied to code, binary, runtime capture, or reproducible command output.

## Mission (must complete)

1. Determine **exactly how matches are streamed** after a match is listed and a user opens it (UI -> data fetch -> source resolution -> player).
2. Identify the **actual website/embed/live-video source(s)** used (domains/endpoints) and the **final resolved media URL pattern(s)** (m3u8/mpd/mp4/php etc.) observed at runtime.
3. Reverse and document **all cryptographic/protection layers** one by one, from network/config to final client playback (including native JNI crypto in `libnative-lib.so`).
4. Produce a final security assessment with a **score out of 10** and concrete evidence.
5. Record everything as repository artifacts so **GitHub CI can verify** the evidence structure and key findings.

## Repository context (already prepared)

Read these first:
- `CRICIFY_TECHNICAL_RE_FINDINGS.md` (current technical handoff / known leads)
- `re_artifacts/notes/manifest_components.txt`
- `re_artifacts/dex/class_dump.txt`
- `re_artifacts/dex/string_xrefs.txt`
- `re_artifacts/dex/interesting_strings.txt` (contains embedded JS stream-sniffer logic)
- `re_artifacts/dex/key_string_context.txt`
- `re_artifacts/dex/app_classes.txt`
- `re_artifacts/native/libnative-lib.so.arm64` (copied key native lib)
- `re_artifacts/decoded/` (decoded dex/resources/libs from APK)
- `CRICFy_v7.5.apk` (original APK)

Known high-signal leads (verify, don’t assume):
- `com.android.vending.networking.PlaylistCipher` (`utcAccessToken`, native `seal/open`, loads `native-lib`)
- `com.android.vending.networking.Baker` (native `merge`)
- `/api/playlist-token`, `/api/playlist-token?slug=`, `tokenApi`, `slug`
- Domains: `https://newembedplay.xyz`, `https://dokoplay.xyz`, `https://dokoplay.xyz/server_lookup.php?channel_id=premium`, `https://rtstv.xyz`
- Native strings/symbols: `Java_com_android_vending_networking_PlaylistCipher_seal`, `_Z18AesDecrypt_decrypt`, `AES/CBC/PKCS5Padding`, `AES/GCM/NoPadding`, `HmacSHA256`, `cricfy-playlist-v1`, `AntiTamperSpace::isLiveTvDevice`
- WebView embed sniffing JS for `.m3u8/.mpd/.mp4` and JWPlayer/player config extraction

## Operating rules (strict)

- **Evidence-first:** no unsupported claims. If something is inferred, label it `INFERRED` and explain why.
- **No secrets leakage:** do not commit private tokens/credentials. Redact tokens/cookies/PII in logs.
- **Reproducible:** every major step must have a command, script, or note another engineer can rerun.
- **Preserve artifacts:** save outputs under `re_artifacts/` / `reports/` / `runtime_captures/` (text/json/logs/screenshots as appropriate).
- **Do not fabricate runtime captures.** If dynamic capture is blocked, document the blocker and provide exact commands/scripts to run.
- **Prefer targeted decompilation** (relevant classes/methods) over whole-app noise.
- **CI-verifiable output required:** create/update files listed in “Required deliverables”.

## Required deliverables (must exist at end)

Create/update these files (exact paths):

1. `reports/FINAL_RE_REPORT.md`
2. `reports/STREAMING_SOURCE_FINDINGS.md`
3. `reports/CRYPTO_LAYERS.md`
4. `reports/SECURITY_RATING.md`
5. `reports/EVIDENCE_INDEX.md`
6. `reports/RUNTIME_CAPTURE_GUIDE.md` (or `runtime_captures/README.md` + captured evidence)
7. `reports/VERIFICATION_CHECKLIST.md` (filled with `[x]` / `[ ]` and evidence links)
8. `scripts/ci_verify.sh` (or update existing) to validate required files/sections exist

Recommended output folders:
- `re_artifacts/jadx/` (targeted decompiled sources/snippets)
- `re_artifacts/ghidra/` (native RE notes, function map, pseudocode excerpts)
- `runtime_captures/frida/` (scripts + logs)
- `runtime_captures/network/` (mitmproxy/pcap summaries, redacted)
- `runtime_captures/screenshots/`

## Step-by-step workflow (start to end)

### Phase 1 — Baseline & inventory (static)
- Confirm APK hash, package/version, components, libs, permissions.
- Record tool versions used (jadx/apktool/ghidra/rizin/frida/mitmproxy/python/java).
- Produce/refresh a machine-readable inventory (JSON preferred) under `re_artifacts/meta/`.

**Commands (examples, adapt as needed):**
```bash
sha256sum CRICFy_v7.5.apk | tee re_artifacts/meta/apk.sha256
unzip -l CRICFy_v7.5.apk > re_artifacts/meta/apk_file_list.txt
readelf -Ws re_artifacts/native/libnative-lib.so.arm64 | rg "seal|decrypt|Hmac|LiveTvDevice|PlaylistCipher" > re_artifacts/meta/native_symbols.txt
strings -n 6 re_artifacts/native/libnative-lib.so.arm64 | rg "AES|Hmac|cricfy|playlist|token|http|https" > re_artifacts/meta/native_strings_hits.txt
```

### Phase 2 — Decompile Java/Kotlin (targeted) and map control flow
Use `jadx` (and `apktool` if needed for resources/smali). Focus on classes that implement:
- app startup/config fetch
- match listing and click/open handlers
- source resolution (playlist token / embed URL / direct URL)
- handoff to player or WebView
- push/deeplink handling (`isStream`)

**Minimum classes to inspect:**
- `com.android.vending.networking.PlaylistCipher`
- `com.android.vending.networking.Baker`
- `com.android.vending.App`
- `com.android.vending.activities.Splash`
- `com.android.vending.activities.MainActivity`
- `com.android.vending.activities.WebActivity`
- `com.android.vending.fragments.HomeFragment`
- `com.android.vending.fragments.PlaylistsFragment`
- `com.android.vending.fragments.PlaylistFragment`
- `com.android.vending.player.PlayerActivity`
- `com.android.vending.helpers.PushService`
- Obfuscated xref classes from `re_artifacts/dex/string_xrefs.txt` (`Lx44`, `Lzh4`, `Lb8`, `Lgd2` in this build)

**Output required:**
- `reports/STREAMING_SOURCE_FINDINGS.md` must include a step-by-step flow diagram (text is fine): `match list -> click/open -> resolver -> final URL -> player`.
- Save key decompiled snippets (small excerpts) to `re_artifacts/jadx/snippets/` with file+class+method references.

### Phase 3 — Native RE (libnative-lib.so) for crypto/token logic
Analyze ARM64 first (`libnative-lib.so.arm64` / decoded arm64 lib). Recover:
- what `seal()` does (inputs, output encoding, headers/token format)
- what `open()` does (decrypt/verify/parse)
- what `Baker.merge()` does
- AES mode(s), key material source/derivation, IV/nonce, padding/tag handling
- HMAC-SHA256 purpose and exact message format
- meaning/versioning of `cricfy-playlist-v1`
- anti-tamper checks (`isLiveTvDevice`) and whether they gate network/stream flow

**Output required (in `reports/CRYPTO_LAYERS.md`):**
- A layer table (Layer #, purpose, algorithm/protocol, key/secret source, input/output, evidence)
- Function-level evidence (symbol names/offsets/pseudocode excerpts)
- A “client-facing final layer” section describing the final decrypted/validated payload consumed by app

### Phase 4 — Dynamic verification (mandatory for “actual source used”)
Run the app and capture real behavior. This is required to confirm the final stream source.

**At minimum capture:**
- config fetch / remote config values affecting stream base URLs
- token/playlist requests (`/api/playlist-token?slug=...` or actual resolved paths)
- embed page loads (`newembedplay.xyz`, `dokoplay.xyz`, `rtstv.xyz` or others)
- final media manifest URL(s) (`.m3u8` / `.mpd` / direct media) and required request headers
- one example each for available path types (direct/tokenized vs embed-scraped), if both exist

**Suggested tooling:**
- Emulator/device + adb + logcat
- Frida hooks for `PlaylistCipher.utcAccessToken/seal/open` and `Baker.merge`
- Frida/objection hooks for WebView loads and media URL extraction callbacks
- mitmproxy/Burp (with TLS interception setup) for HTTP(S) requests

**Save evidence to:**
- `runtime_captures/frida/` (scripts + redacted logs)
- `runtime_captures/network/` (flows/har/curl summaries, redacted)
- `reports/RUNTIME_CAPTURE_GUIDE.md` (exact setup + commands used)

**Redaction rules:** mask auth tokens, cookies, device IDs, emails, account identifiers.

### Phase 5 — Correlate static + runtime and answer the core questions

`reports/STREAMING_SOURCE_FINDINGS.md` must explicitly answer:
- “After match listed and opened, how are matches streamed?” (step-by-step, with class/method evidence)
- “What website/live video source is used?” (domains/endpoints and role of each)
- “What is the final media URL type/pattern?” (m3u8/mpd/mp4/php; provide redacted real examples)
- “Which headers/cookies/referrer/origin/user-agent/drm are required?”

Include a table of observed examples:
| Match/Channel (redacted) | Entry path | Resolver type | Source domain/endpoint | Final media URL (redacted) | Manifest type | Headers/DRM notes | Evidence |

### Phase 6 — Final crypto/security reports

`reports/CRYPTO_LAYERS.md` must include:
- all layers in order
- exact primitives/modes (AES-CBC/PKCS5, AES-GCM/NoPadding, HMAC-SHA256 etc.) and where used
- key lifecycle (hardcoded/derived/fetched/generated) with proof
- trust boundaries and bypass points

`reports/SECURITY_RATING.md` must include:
- score out of 10 (x/10)
- scoring rubric/categories (crypto design, key management, transport, tamper resistance, code obfuscation, runtime protections, DRM/use of platform protections)
- attack paths (static RE, hook, MITM, replay/tamper)
- concrete remediation recommendations

## GitHub CI verification (you must make this pass)

Add a workflow (e.g. `.github/workflows/re-verify.yml`) that runs on push/PR and verifies:
- required report files exist
- required section headings exist in reports
- evidence index references real files/paths in repo
- no obvious secrets leaked in committed logs (basic grep checks)
- scripts are executable / shellcheck passes (optional but preferred)

Also add `scripts/ci_verify.sh` so local verification matches CI.

**Minimum CI checks (must implement):**
- `reports/FINAL_RE_REPORT.md` contains headings: `## Scope`, `## Methodology`, `## Match-to-Playback Flow`, `## Streaming Sources`, `## Cryptographic Layers`, `## Security Rating`, `## Evidence`
- `reports/STREAMING_SOURCE_FINDINGS.md` contains the two core questions as headings
- `reports/CRYPTO_LAYERS.md` contains a layer table and `cricfy-playlist-v1` reference (if confirmed) or explicit disproval
- `reports/SECURITY_RATING.md` contains `x/10` rating and rubric
- `reports/EVIDENCE_INDEX.md` lists all key artifacts

## Commit / PR expectations

- Use small logical commits (e.g. `docs(re): ...`, `chore(ci): ...`, `feat(re): ...`)
- Do not commit huge unnecessary binaries except already-tracked APK/decoded artifacts unless justified
- Commit messages should explain what evidence was added

## Final response format (when done)

In your final message, include:
1. What was confirmed (bullet list)
2. Exact answers to the 2 core streaming questions
3. Crypto layers summary (1 line per layer)
4. Security rating (x/10)
5. Files changed/created
6. CI status / how to run `scripts/ci_verify.sh`

## If blocked (environment/tooling)

If a step cannot be completed (no device, no Play services, TLS pinning, anti-tamper), do NOT stop silently:
- record blocker in `reports/VERIFICATION_CHECKLIST.md`
- add exact reproduction/setup steps
- provide scripts/commands for the next agent
- still finish all static-analysis deliverables and CI checks
