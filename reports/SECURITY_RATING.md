# Security Rating (Cricify)

## Rating
### Final score: 3.5/10

## Rubric
| Category | Weight | What is checked | Evidence |
|---|---|---|---|
| Transport (TLS) | 10% | HTTPS everywhere; pinning; WebView SSL handling | OkHttp platform TLS, no pinning observed (`Lva;`); WebView cancels on SSL error (`Ls44;`) — good |
| Token / crypto protocol design | 20% | Sound algorithms, salt/nonce, AAD, key derivation | AES-256-GCM + HMAC KDF + random salt/nonce + AAD is well-built (`seal/open`); but see key management |
| Key management | 20% | Secret storage, rotation, per-user/device keys | **One static embedded 32 B master** for all users/tokens; CBC fragments embedded; legacy keys in-blob. Full extraction done statically |
| Endpoint / source protection | 15% | Playlist/config secrecy, token gating | Embedded secret + RC indirection + `x-test` gate raise the bar vs. plaintext, but mintable offline after extraction |
| Client integrity / anti-tamper | 10% | Signature check, Frida/hook/emulator detection | Real suite (`isTampered`: sig verify + 7 Frida detectors + PLT hook + env check) — above average for this app class, but client-side only |
| WebView / embed handling | 10% | JS exposure, mixed content, navigations | JS-enabled WebView + hidden scraping + broad URL capture; ad-host blocklist present; SSL errors refused (mitigations) |
| Privacy / data exposure | 10% | IDs, logging, analytics identifiers | `ACCESS_ADSERVICES_AD_ID`/AD_ID, `QUERY_ALL_PACKAGES`, install-referer; push `query` args; no custom token logging observed |
| Update / config channel integrity | 5% | RC kill-switch protection | RC values are encrypted blobs (Layer 3b) but keys embedded; fallback URLs accepted from RC |

Scoring: each category 0–10, weighted. Transport 7, protocol design 7, key management 1, endpoint protection 3, anti-tamper 6, WebView 4, privacy 5, update channel 4 → **3.5/10** (weighted sum 3.55, rounded to nearest 0.5).

## Evidence
- Transport: `va.smali.txt` (`TrustManagerFactory` default, `SSL` context, timeouts/specs; no `CertificatePinner`/`HostnameVerifier` customization), `Ls44;->onReceivedSslError` → `handler.cancel()`, `s44`/`l44` release default clients on destroy. INTERNET + ACCESS_NETWORK_STATE permissions.
- Protocol: `Java_…_PlaylistCipher_seal.asm.txt` (salt 16, nonce 12, two HMAC-SHA256, `AES/GCM/NoPadding`, tag 128, AAD `CFP1`, flags-11 Base64URL) and mirror `open` — per-message randomization is correct.
- Key management (the decisive weakness): master secret recovered **purely statically** from `.rodata` fragments @0x3ed38/0x3ed50/0x3ee98/0x3ef08 + immediates `0x596b5a57344e6e66`/`0x3d30316f` → `N9xUSHvs/GJ8wR8Jewp3shBOqKoSiRlhfnN4WZkYo10=` → 32 B. Same secret ecosystem guards `x-test` minting and playlist decryption for every install. CBC layer keys are embedded fragments (`sub_68d34`) or in-band (Layer 4). No per-device/per-user key, no rotation, no server-side secret.
- Endpoint protection: RC-driven bases (`cric_api1/2`, `r2_config_urls`), encrypted config/playlist with fail-closed `seal/open`. Effective only until the embedded secret is known — which this report demonstrates takes static analysis alone.
- Anti-tamper: `sub_66098.asm.txt` — signature verify via `apk_sig` (signing-block parser over `MappedFile`), Frida port/maps/named-pipe/threads/modules/fd/memory-pattern detectors, `detectPltHook`, `detectSuspiciousEnv` gated by `isLiveTvDevice`. `merge` returns ciphertext unchanged when tampered (fail-closed for consumers). All checks are client-side and patchable; exported symbols; `JNI_OnLoad` provides no root of trust.
- WebView: `WebActivity` + `Ls44;` with JavaScript enabled and DOM storage; hidden scraping WebView evaluates injected JS (`Lx44;->b/c/d`). Mitigations: SSL-error cancel, ad-host blocklist (`Lx44;->a` set), release-on-destroy (`x44.a/b` stopLoading + `about:blank` + destroy). Broad URL interception increases attack surface from hostile embed pages.
- Privacy: permissions `ACCESS_ADSERVICES_AD_ID`, `com.google.android.gms.permission.AD_ID`, `QUERY_ALL_PACKAGES`, `REQUEST_INSTALL_PACKAGES`, install-referer binder; FCM service (`PushService`) forwards `query` into player intents. No evidence of custom credential logging in reviewed paths.
- Update channel: RC blobs encrypted (Layer 3b) but with embedded keys; `fallback_main_api_url` persisted and trusted for subsequent fetches; no signature check on RC-delivered playlist JSON beyond Layer 3a/3b.

## Narrative
Cricify's cryptography is implemented competently at the algorithm level (Layer 3a would not be embarrassing in a serious app: salted HMAC KDF, AES-GCM with AAD, URL-safe no-pad encoding, timestamp tokens), and the anti-tamper suite is more thorough than most streaming apps of its class. The rating is nevertheless low because every secret lives in the client: one embedded master key mints and opens all `CFP1.` tokens, the RC/config unwrapping keys are embedded fragments, and the legacy playlist format carries its own key+IV. Once the binary is public, the endpoint "protection" is reproducible offline by anyone — demonstrated here without a device, Frida, or network access. Correct fixes would be server-side token issuance with short-lived per-session keys, key rotation via authenticated RC, and treating the client gates as abuse-friction only.
