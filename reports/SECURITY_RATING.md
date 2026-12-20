# Security Rating (Cricify)

> Status: DRAFT BASELINE (static evidence only) — external agent must finalize with runtime + native RE proof

## Rating
- **Current baseline rating:** `4.5/10`
- **Final rating:** `TBD/10` (replace after full verification)

## Rubric
| Category | Weight | Score (0-10) | Weighted | Notes / Evidence |
|---|---:|---:|---:|---|
| Transport security (TLS/use of HTTPS) | 10% | 7.0 | 0.70 | HTTPS/OkHttp present; full pinning/cert validation behavior not confirmed |
| API/auth/token protection | 20% | 5.0 | 1.00 | Tokenized playlist path and native seal/open exist; protocol not fully reversed |
| Cryptographic design/implementation | 20% | 4.5 | 0.90 | AES/HMAC strings indicate crypto, but key mgmt/mode/use unproven; client-side |
| Secret/key management | 15% | 3.0 | 0.45 | Likely client-side/native embedded/derived secrets; no HW-backed attestation evidence |
| Anti-tamper/runtime resistance | 10% | 4.0 | 0.40 | Native + `isLiveTvDevice` symbol present; bypassability untested but likely |
| Obfuscation/resilience to static RE | 10% | 5.0 | 0.50 | R8 obfuscation present, but key classes/symbols remain discoverable |
| Stream/source protection (end goal) | 15% | 4.0 | 0.60 | Endpoints recoverable; final URL likely runtime-resolved but extractable via hooks/MITM |
| **Total** | **100%** |  | **4.55** | Baseline rounded to 4.5/10 |

## Evidence basis (baseline)
- `re_artifacts/dex/class_dump.txt` (PlaylistCipher/Baker/WebActivity/PlayerActivity)
- `re_artifacts/dex/string_xrefs.txt` (token/config/domain xrefs)
- `re_artifacts/dex/interesting_strings.txt` (embedded JS m3u8/mpd extractor + endpoints)
- `re_artifacts/native/libnative-lib.so.arm64` (AES/HMAC/native symbols)
- `CRICIFY_TECHNICAL_RE_FINDINGS.md`

## Required to finalize rating
- Reverse `seal/open/merge` fully
- Capture runtime token/media requests and final stream URLs
- Confirm whether any endpoint uses cert pinning / attestation / DRM enforcement
- Document practical exploit/reproduction paths
