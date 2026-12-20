# Verification Checklist (Agent)

Use `[x]` when complete and link evidence.

## Static reverse engineering
- [ ] APK hash recorded (`re_artifacts/meta/apk.sha256`)
- [ ] Manifest/components/permissions documented
- [ ] Relevant classes decompiled (jadx) and referenced
- [ ] Match list -> open -> resolver -> player flow mapped
- [ ] Embedded domains/endpoints confirmed with code refs
- [ ] JS stream-sniffer logic analyzed and documented

## Native crypto reverse engineering
- [ ] `PlaylistCipher.seal` reversed
- [ ] `PlaylistCipher.open` reversed
- [ ] `Baker.merge` reversed
- [ ] `AesDecrypt_decrypt` reversed
- [ ] AES mode(s), key/IV/nonce derivation documented
- [ ] HMAC-SHA256 input/verification documented
- [ ] `cricfy-playlist-v1` structure documented
- [ ] `isLiveTvDevice` anti-tamper impact documented

## Dynamic/runtime verification
- [ ] App launched on emulator/device
- [ ] Config/token request captured
- [ ] Match-open to playback path captured
- [ ] Final m3u8/mpd/media URL captured (redacted)
- [ ] Required headers/cookies/referrer/origin confirmed
- [ ] Frida hook logs saved (redacted)

## Final reporting
- [ ] `reports/FINAL_RE_REPORT.md` completed
- [ ] `reports/STREAMING_SOURCE_FINDINGS.md` completed
- [ ] `reports/CRYPTO_LAYERS.md` completed
- [ ] `reports/SECURITY_RATING.md` completed (x/10)
- [ ] `reports/EVIDENCE_INDEX.md` updated with all new artifacts
- [ ] `scripts/ci_verify.sh` passes locally
- [ ] GitHub CI workflow passes

## Blockers (if any)
- Blocker:
- Impact:
- Exact repro/next command:
