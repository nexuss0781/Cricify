# Evidence Index

## Static baseline evidence (already in repo)
| ID | Path | What it proves | Notes |
|---|---|---|---|
| E-001 | `CRICIFY_TECHNICAL_RE_FINDINGS.md` | Current technical handoff summary and leads | Baseline, not final |
| E-002 | `re_artifacts/AndroidManifest.xml.bin` | Manifest/components/permissions (binary source) | Decode/inspect with apktool/axml tools |
| E-003 | `re_artifacts/notes/manifest_components.txt` | Quick manifest component summary | Human-readable extract |
| E-004 | `re_artifacts/dex/app_classes.txt` | App class inventory (`com.android.vending`, `com.cricfytv`) | From classes.dex |
| E-005 | `re_artifacts/dex/class_dump.txt` | Key class fields/methods/signatures and string refs | PlaylistCipher/Baker/WebActivity/PlayerActivity etc. |
| E-006 | `re_artifacts/dex/string_xrefs.txt` | Which methods reference key token/config/domain strings | Includes `Lx44`, `Lzh4`, `Lb8`, `Lgd2` |
| E-007 | `re_artifacts/dex/interesting_strings.txt` | URLs/API paths/media patterns + embedded JS stream sniffer | Primary static source indicator |
| E-008 | `re_artifacts/dex/key_string_context.txt` | String-table context around key indicators | Supports endpoint discovery |
| E-009 | `re_artifacts/decoded/classes.dex` | Main DEX for decompilation | Input to jadx/androguard |
| E-010 | `re_artifacts/decoded/classes2.dex` | Secondary DEX | Input to jadx/androguard |
| E-011 | `re_artifacts/decoded/resources.arsc` | App resources | IDs/strings/resources mapping |
| E-012 | `re_artifacts/decoded/lib/` | Native libs for all ABIs | Includes libnative-lib.so |
| E-013 | `re_artifacts/native/libnative-lib.so.arm64` | Native crypto/JNI symbols and strings (quick copy) | Used for static native findings |
| E-014 | `re_artifacts/scripts/make_evidence.py` | Repro script for DEX evidence extraction | Regenerates dex evidence files |

## Dynamic/runtime evidence (to be added by agent)
| ID | Path | What it proves | Notes |
|---|---|---|---|
| R-001 | `runtime_captures/network/` | Real config/token/media requests | Redact secrets |
| R-002 | `runtime_captures/frida/` | Hook logs for seal/open/merge/WebView/player | Redact secrets |
| R-003 | `runtime_captures/screenshots/` | UI flow proof (match list -> open -> playback) | Optional but useful |

## Report deliverables
| Path | Purpose |
|---|---|
| `reports/FINAL_RE_REPORT.md` | Final end-to-end report |
| `reports/STREAMING_SOURCE_FINDINGS.md` | Streaming flow + source answer |
| `reports/CRYPTO_LAYERS.md` | Layer-by-layer crypto/protection analysis |
| `reports/SECURITY_RATING.md` | Security rating and rubric |
| `reports/VERIFICATION_CHECKLIST.md` | Completion/verification checklist |
