# Streaming Source Findings (Cricify)

> Status: TEMPLATE / TO BE COMPLETED BY EXTERNAL AGENT

## After match is listed and opened, how are matches streamed?
### Confirmed flow (fill with evidence)
1. Match list loaded from: `TBD`
2. User opens match via: `TBD (class/method)`
3. App resolves source via: `TBD (token API / embed / direct)`
4. Token/decrypt/scrape step: `TBD`
5. Final URL passed to player: `TBD (PlayerActivity/WebActivity/ExoPlayer datasource)`
6. Playback type: `TBD (HLS/DASH/MP4/RTMP)`

### Flow diagram (text)
`Match List -> Match Detail/Open -> Resolver (PlaylistCipher/Baker or WebView JS sniffer) -> Final Media URL -> ExoPlayer`

### Runtime-confirmed examples (redacted)
| Match/Channel (redacted) | Entry path | Resolver type | Source domain/endpoint | Final media URL (redacted) | Manifest type | Headers/DRM notes | Evidence |
|---|---|---|---|---|---|---|---|
| TBD | TBD | TBD | TBD | TBD | TBD | TBD | TBD |

## What website or live video source is used to stream?
### Confirmed websites/domains (static baseline)
- `https://newembedplay.xyz` (embed/source candidate; confirm runtime use)
- `https://dokoplay.xyz` (embed/source candidate; confirm runtime use)
- `https://dokoplay.xyz/server_lookup.php?channel_id=premium` (endpoint found in APK)
- `https://rtstv.xyz` (embed/source candidate; confirm runtime use)

### Confirmed API/path patterns (static baseline)
- `/config.json`
- `/api/playlist-token`
- `/api/playlist-token?slug=`
- `tokenApi` / `slug` fields used by app logic (confirm exact usage)

### Runtime-confirmed actual source(s)
- Primary source: `TBD`
- Backup/fallback source: `TBD`
- Final media origin/CDN pattern: `TBD`

## Notes
- Static-only conclusion so far: final live media URL is likely runtime-resolved (tokenized API + native decrypt and/or WebView embed scraping). Must be proven with runtime capture.
