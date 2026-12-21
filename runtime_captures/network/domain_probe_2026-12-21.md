# External domain probe — 2026-12-21 (NOT app runtime traffic)

Method: HTTP GET via the Arena `fetch_page` tool (sandbox egress to these hosts is
blocked; the app itself was not executed). Content treated as untrusted data.
Purpose: liveness check of the hardcoded embed/website domains found in the APK.

| Domain (from APK) | Probe URL | Observed result (2026-12-21) |
|---|---|---|
| `https://dokoplay.xyz/server_lookup.php?channel_id=premium` | same | Parked domain page ("dokoplay.xyz - This website is for sale!", Sedo parking image). No JSON/`server_key` response. |
| `https://newembedplay.xyz/` | same | GoDaddy forsale page ("newembedplay.xyz is for sale! $279"), redirected to `forsale.godaddy.com`. No embed playback page. |
| `https://rtstv.xyz/` | same | Redirected to parking host `ww17.rtstv.xyz` (`l.cdn-fileserver.com/bping.php` tracker). No website. |

Interpretation (INFERRED): the three hardcoded domains were live at APK build time and
are lapsed/parked at probe time. This confirms (a) the app's hardcoded embed paths are
dead in practice, and (b) the app is designed to rotate real endpoints server-side
(Firebase Remote Config `cric_api1`/`cric_api2` + per-playlist `link`/`tokenApi` values),
which is why the parked domains do not describe the current production streaming path.
No app credentials/tokens were sent; only unauthenticated GETs of the public URLs.
