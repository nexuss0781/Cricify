# Evidence Index (Cricify RE)

> Every artifact below was produced in this repo by the listed command/script. Run
> `bash scripts/ci_verify.sh` to re-verify presence and key strings.

## Deliverable reports
| Artifact | Purpose |
|---|---|
| `reports/FINAL_RE_REPORT.md` | Capstone report (scope, flow, sources, crypto, rating) |
| `reports/STREAMING_SOURCE_FINDINGS.md` | Match→playback resolution + website/source answers (2 core questions) |
| `reports/CRYPTO_LAYERS.md` | Layer table + native JNI detail (seal/open/merge) |
| `reports/SECURITY_RATING.md` | 3.5/10 rating with rubric and evidence |
| `reports/EVIDENCE_INDEX.md` | This index |
| `reports/RUNTIME_CAPTURE_GUIDE.md` | Runtime capture runbook + blocker log |
| `reports/VERIFICATION_CHECKLIST.md` | Phase-by-phase checklist with evidence links |

## APK inventory (`re_artifacts/meta/`)
| Artifact | Source command |
|---|---|
| `apk.sha256`, `apk.md5`, `apk_file_list.txt` | `sha256sum`/`md5sum`/`unzip -l CRICFy_v7.5.apk` (1620 entries) |
| `apk_inventory.json` | Python (Androguard APK header + filesystem sizes) — package, version 7.5/55, SDKs, ABIs, entry points, permissions, tool versions |
| `AndroidManifest.decoded.xml` | Androguard `get_android_manifest_xml()` dump |
| `manifest_dump_summary.txt` | `re_artifacts/scripts/dex_flow.py` (manifest components/permissions) |

## DEX analysis (`re_artifacts/dex/`, `re_artifacts/meta/`, `re_artifacts/jadx/snippets/`)
| Artifact | Source |
|---|---|
| `re_artifacts/dex/{app_classes,class_dump,string_xrefs,interesting_strings,key_string_context,string_hits}.txt` | initial custom DEX scan |
| `re_artifacts/meta/dex_flow_xrefs.json`, `dex_flow_summary.txt` | `python3 re_artifacts/scripts/dex_flow.py` |
| `re_artifacts/meta/verified_xrefs.json` + `.txt` | `python3 re_artifacts/scripts/verify_xrefs.py` (authoritative caller graph; supersedes dex_flow) |
| `re_artifacts/meta/disasm_targets.txt` | cumulative `dex\|Class;method` target list driving rendering |
| `re_artifacts/jadx/snippets/*.smali.txt` (331 methods incl. app classes + `x44,w44,zo2,fn0,b80,t14,w14,e81,zy,va,qf2…`) | `python3 re_artifacts/scripts/dex_disasm.py` (Androguard 4.1.4) |
| `re_artifacts/jadx/snippets/embed_sniffer_js_classes.dex.txt` | `Lx44` injected-JS classes extracted from classes2.dex |

## Native analysis (`re_artifacts/native/`, `re_artifacts/ghidra/`, `re_artifacts/meta/`)
| Artifact | Source |
|---|---|
| `re_artifacts/native/libnative-lib.so.arm64` (919,992 B) | `unzip -p` arm64-v8a copy |
| `native_symbols.txt` (2076), `native_strings_all.txt` (3034), `native_symbols_hits.txt`, `native_strings_hits.txt` | `readelf -Ws`, `strings -n 5 -t x` + grep filters |
| `native_plt_map.txt` (395 stubs) | `re_artifacts/scripts/native_disasm.py` |
| `Java_…_{PlaylistCipher_seal,PlaylistCipher_open,Baker_merge}.asm.txt`, `_Z18AesDecrypt_decrypt….asm.txt`, `JNI_OnLoad.asm.txt`, `_ZN10AntiTamper…`, `_ZN15AntiTamperSpace…` | `native_disasm.py` (Capstone 5.0.7 + PLT/string annotation) |
| `sub_*.asm.txt` ×19 + `function_map.txt` (1,929 FDE boundaries) | `python3 re_artifacts/scripts/native_helpers.py` |
| `native_xrefs.json` | `native_disasm.py` (string xref/call graph) |

Key facts for quick audit: `seal`@0x6b44c, `open`@0x6a038, `merge`@0x68fe4, `AesDecrypt`@0x67f00, `isTampered`@0x66098, `isLiveTvDevice`@0x65c3c, `JNI_OnLoad`@0x67ee8 (24 B stub, returns 0x10006); `cricfy-playlist-v1`@0x41158; `CFP1.`@0x4011a.

## Runtime captures (`runtime_captures/`)
| Artifact | Status |
|---|---|
| `runtime_captures/network/domain_probe_2026-12-21.md` | Public-domain liveness probe (all 3 hardcoded domains parked) — see file |
| `runtime_captures/frida/cricify_hooks.js` | Ready-to-run Frida kit (PlaylistCipher/Baker/WebView/OkHttp/d0/b80) — device required, NOT run here |
| `runtime_captures/screenshots/` | Empty — populate after device run (see guide) |

## CI / verification
| Artifact | Purpose |
|---|---|
| `scripts/ci_verify.sh` | Structural + content verification (headings, rating format, secret-leak grep, exec bits) |
| `.github/workflows/re-verify.yml` | Runs `ci_verify.sh` on push/PR/manual dispatch |
