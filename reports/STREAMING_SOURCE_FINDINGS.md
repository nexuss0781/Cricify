# Streaming Source Findings (Cricify)

> Status: COMPLETE (static + native). Runtime confirmation pending a device (see
> `reports/RUNTIME_CAPTURE_GUIDE.md` and blockers in `reports/VERIFICATION_CHECKLIST.md`).
> Evidence labels: **CONFIRMED** = directly observed in code/binary output in this repo;
> **INFERRED** = reasoned from confirmed pieces (reason given); **DISPROVEN** = earlier
> lead shown false with evidence. Methods are cited as `Class->method` in the obfuscated
> build; smali-style disassembly is in `re_artifacts/jadx/snippets/`, invoke graph in
> `re_artifacts/meta/verified_xrefs.json`.

## After match is listed and opened, how are matches streamed?
### Confirmed flow (evidence-linked)
1. **Startup.** `Splash` (LAUNCHER + LEANBACK) → `MainActivity`. `App.onCreate` reads
   Firebase Remote Config `cric_api2` into `jf2.b` (base URL) and builds the app
   `OkHttpClient` (`jf2.c`, via `Lva;` lambda: timeouts, connection specs, platform-default
   TLS). `Lzy;->a/b` bootstrap fetches Remote Config key `r2_config_urls`, decrypts the
   returned config blob with native `Baker.merge`, evaluates per-country `conditionalValues`,
   and persists `cric_api1`/`cric_api2`/`userAgent` as `fallback_main_api_url` /
   `fallback_secondary_api_url` / `fallback_user_agent` in SharedPreferences `rtstv`.
   (CONFIRMED: `zy.smali.txt`, `com_android_vending_App.smali.txt`)
2. **Match/channel list.** `HomeFragment` ("Live Events"), `PlaylistsFragment`,
   `ChannelsFragment` render server-supplied items. The item model is
   `PlaylistItem` (`Lvp2;`): `name, link, groupTitle, logo, userAgent, referrer, origin,
   cookie, drmLicense, drmScheme, id` (field semantics from `Lvp2;->toString` iget order —
   CONFIRMED). Playlist navigation arguments are `PlaylistFragmentArgs(path, title, geo,
   fallbackPath)` (`Lsp2;` — CONFIRMED via `Lsp2;->toString`).
3. **Open item → central dispatcher.** Item clicks (adapters `lv`, `pv`, `qp2`, `vu0`, `y6`
   — CONFIRMED callers) invoke `MainActivity.d0(activity, link, type, api, title, headers,
   PPitems, drmType, drmLicense, mask)`, the single open-stream dispatcher:
   - If `api == null` → `Intent(WebActivity, "link"=link)` — the embed page is opened in a
     `WebView` (JS enabled, DOM storage, autoplay allowed). (CONFIRMED `MainActivity.d0`)
   - Else if `link` starts with `http://`, `https://`, `rtmp://` or `rtsp://` → native-player
     path: builds a `Bundle` from the headers map and an `xn2` Parcelable args object, then
     launches `PlayerActivity` (or floating mini-player when enabled). (CONFIRMED `MainActivity.d0`)
   - Push messages and search/deeplinks reach the same player via `PushService.c`
     (`query` + `isStream`) and `li2.invoke` (`query`, `isStream=true`, `displayTitle`),
     and `PlayerActivity.k0` (VIEW intent `getData()` Uri → `xn2` → `gp2.h`). (CONFIRMED)
4. **Source resolution — four resolver paths** (all CONFIRMED except noted):
   - **(A) Tokenized playlist API (primary for playlist screens).** `PlaylistFragment`'s
     ViewModel `Lw14;->h` tries `PlaylistFragmentArgs.path`, then `fallbackPath` (trimmed,
     de-duplicated, http-only). For each candidate it issues an OkHttp/DrakeNet GET through
     the `e81` response converter with headers
     `User-Agent: Mozilla/5.0 (Windows NT 10.0; rv:78.0) Gecko/20100101 Firefox/78.0`,
     `Accept: */*`, and **`x-test: <PlaylistCipher.utcAccessToken(ctx)>`**
     (= native `seal()` of the current UTC timestamp `yyyy-MM-dd'T'HH:mm:ss.SSS'Z'`).
     The body passes `Baker.merge` (converter) and then `Lt14;->invokeSuspend`, which:
     `CFP1.` → `PlaylistCipher.open`; leading `[` → JSON array parse; leading `{` →
     `channels` array parse; otherwise legacy AES-CBC (key/IV embedded in the blob, see
     `CRYPTO_LAYERS.md` Layer 4). Result: `List<PlaylistItem>` grouped for the UI. (CONFIRMED)
   - **(B) Embed-page HTTP resolution (EDGE/CHANNEL/SRC).** Coroutine `Lw44;` BFS-fetches the
     embed page over HTTP with per-item `Origin`/`Referer`/`User-Agent` (default Chrome/126
     Android UA). `Lx44;->k(body,url)` regex-extracts JS assignments
     `var EDGE=…; var CHANNEL=…; var SRC=…` (`Lx44;->l` pattern
     `\b(?:const|let|var)\s+NAME\s*=\s*(["'])(.*?)\1`) and builds
     `EdgePlayer(manifest=EDGE/CHANNEL/index.m3u8, tokenApi=EDGE/api/playlist-token?slug=<CHANNEL urlencoded>, origin=scheme://authority)`
     (`Lp44;` — CONFIRMED). If no EDGE vars, `Lx44;->e` extracts nested `<iframe src>` URLs
     and BFS continues (depth-limited). Success yields a `StreamUrl(type=4, api=tokenApi,
     link=manifest, headers+{Origin, Referer=origin/, User-Agent})`. (CONFIRMED)
   - **(C) Embed-page WebView scraping (fallback).** When HTTP fetch fails, `Lx44;->a/c/b`
     drive a hidden off-screen `WebView` with client `Ls44;`: ad hosts blocked
     (`popcash.net`, `propellerads.com`, `doubleclick.net`, `googlesyndication.com`,
     `googleadservices.com`, `popads.net` — `Lx44;->a` static set), media URLs captured in
     `shouldInterceptRequest`/`onLoadResource` (`.m3u8/.mpd/.mp4/.webm/.mkv` classifiers
     `Lx44;->h/i/g`), and up to three injected JS sniffers evaluate the DOM/player state
     (`Lx44;->b/c/d` statics): script-text regex scan, base64-candidate decode, og:/twitter
     meta, `data-*` attributes, JSON blobs, `<video>/<source>`, JWPlayer (`jwplayer()
     .getPlaylistItem().sources[].file`), Video.js, Hls.js/Shaka/Clappr/DPlayer hooks;
     manifests (`.m3u8/.mpd`, also `.php?….m3u8`) preferred over MP4. Result is fed back as a
     `StreamUrl`. SSL errors are **cancelled, not proceeded** (`Ls44;->onReceivedSslError`
     → `handler.cancel()`). (CONFIRMED mechanism; per-site success is runtime-dependent)
   - **(D) Hardcoded premium resolvers.** Coroutine `Lzo2;`:
     `GET https://dokoplay.xyz/server_lookup.php?channel_id=premium<ij3.a>` → JSON
     `server_key` → manifest `https://{server_key}new.newkso.ru/{server_key}/premium{ij3.a}/mono.m3u8?`
     with `Referer`/`Origin`/Chrome-122 UA headers; or
     `GET https://newembedplay.xyz/<slug>` → JSON `playback_url`. (CONFIRMED code;
     both domains were parked at probe time — see below)
5. **Tokenized playback (type=4).** `Lb80;->c(StreamUrl)` wraps the manifest request in
   data-source `Lfn0;` (config `Len0{api=tokenApi, headers, cachedUrl, expiry}`): on
   `.m3u8` open it (re)fetches `tokenApi` to obtain the signed manifest URL, caches it with
   an expiry, then delegates to the OkHttp data source (`Lkj2;` on client `jf2.c`) with the
   `StreamUrl` headers merged in. (CONFIRMED structure; `x-test` header on this leg is
   INFERRED — the same header is proven on path A, and path A/B share the token endpoint)
6. **Player.** `PlayerActivity` is a thin shell; playback is driven by `Lb80;` +
   `CricfyPlayerView`: headers from `StreamUrl.headers` (plus `link`-suffix `|k=v&k2=v2`
   header blob parsed in `Lb80;->l`, which also auto-adds `Referer` for `*.cdn.hotstar.com`
   → `https://www.hotstar.com/` and for `pscp.tv`); source type chosen by URL extension in
   `Lb80;->c` — `.m3u8`/`.php`/`.txt` → `HlsMediaSource`, `.mpd` → `DashMediaSource`,
   otherwise progressive — with optional wildcard-CDN rewrite when `api` contains `*`
   (`Lqy1;`), and optional DRM (`widevine`/`playready`/`clearkey` from `StreamUrl.drmType`,
   license from `drmLicense`) when the server item provides it. RTMP/RTSP schemes route to
   Media3 RTMP-capable sources (datasource present). (CONFIRMED)

### Flow diagram (text)
```
Splash/App ──RC cric_api2──▶ jf2.b (base)        RC r2_config_urls ──Baker.merge──▶ fallback_*_api_url (prefs "rtstv")
     │
HomeFragment/PlaylistsFragment/ChannelsFragment ──click──▶ MainActivity.d0(link,type,api,headers,PP,drm…)
     ├─ api==null ───────────────▶ WebActivity(link) ──WebView(+l44 watches .m3u8/.mpd)──▶ in-page playback / sniff
     └─ api!=null + http(s)/rtmp/rtsp ─▶ PlayerActivity ─▶ Lb80
            resolver (as needed):  (A) Lw14.h GET path|fallbackPath [x-test: seal(UTC)] ─e81/Baker.merge─▶ Lt14 (CFP1→open │ [ │ {channels │ legacy AES-CBC)
                                    (B) Lw44 HTTP BFS ─x44.k─▶ EdgePlayer{EDGE/CHANNEL/index.m3u8, EDGE/api/playlist-token?slug=CHANNEL}
                                    (C) x44.a/c + s44 hidden WebView + JS sniffers ─▶ captured manifest URL
                                    (D) zo2: dokoplay server_lookup→server_key→new.newkso.ru…/mono.m3u8?  │  newembedplay/<slug>→playback_url
            type 4 ─▶ fn0 token DataSource (GET tokenApi → signed manifest, cached) ─▶ OkHttpDataSource(headers)
            Lb80.c extension dispatch ─▶ HLS / DASH / Progressive (+ optional Widevine/PlayReady/ClearKey DRM) ─▶ ExoPlayer
```

### Runtime-confirmed examples (redacted)
| Match/Channel (redacted) | Entry path | Resolver type | Source domain/endpoint | Final media URL (redacted) | Manifest type | Headers/DRM notes | Evidence |
|---|---|---|---|---|---|---|---|
| — (no device run) | — | A/B/C/D (static) | see table below | runtime-resolved (no fixed URL in APK) | HLS/DASH/progressive/null | `x-test`, UA, Origin/Referer, optional DRM | `VERIFICATION_CHECKLIST.md` blocker; `RUNTIME_CAPTURE_GUIDE.md` |

No runtime capture was fabricated. The empty row above is deliberate: final per-match
manifest URLs are server-issued at runtime and could not be observed in this sandbox
(no Android device/emulator/adb/Frida; egress blocked). Exact capture commands are in
`runtime_captures/frida/cricify_hooks.js` + `reports/RUNTIME_CAPTURE_GUIDE.md`.

## What website or live video source is used to stream?
### Confirmed websites/domains (static baseline)
- `https://newembedplay.xyz` — path D resolver: `GET /<slug>` → JSON `playback_url`. (CONFIRMED `Lzo2;`)
- `https://dokoplay.xyz/server_lookup.php?channel_id=premium` — path D resolver: + `<ij3.a>` → JSON `server_key` → `https://{server_key}new.newkso.ru/{server_key}/premium{…}/mono.m3u8?`. (CONFIRMED `Lzo2;`)
- `https://rtstv.xyz` — **website link, not a stream source**: default value for the
  `website` preference returned by `Ln14;->h` and the `AlertNew` dialog (`Lb8;`), opened in
  browser/WebActivity. (CONFIRMED — corrects the earlier "embed candidate" lead)
- `https://www.hotstar.com/` / `*.cdn.hotstar.com`, `pscp.tv` — only as auto-`Referer`
  values in `Lb80;->l`. (CONFIRMED)
- Runtime-probe 2026-12-21: all three hardcoded domains above are **parked/for-sale**
  (Sedo/GoDaddy/parking redirect). The hardcoded paths are therefore dead today; production
  resolution must come from server-driven values (RC `cric_api1/2`, playlist `link`s,
  per-embed `EDGE` hosts). See `runtime_captures/network/domain_probe_2026-12-21.md`. (CONFIRMED probe; INFERRED production implication)

### Confirmed API/path patterns (static baseline)
- `/api/playlist-token` and `/api/playlist-token?slug=<CHANNEL>` on the **per-embed EDGE
  origin** (`EDGE` JS var), not a fixed host. (CONFIRMED `Lx44;->k`)
- Playlist document URLs: RC `cric_api1`/`cric_api2` bases and per-playlist `path` /
  `fallbackPath` nav args — host is server-controlled, hence the `x-test` gate. (CONFIRMED `Lw14;->h`, `Lzy;`)
- Firebase Remote Config keys actually read: `cric_api2` (`App`, `Lwa;`, `Lp24;`),
  `r2_config_urls`, `userAgent` (`Lzy;`, `Lya;`). (CONFIRMED)
- `/config.json` is **Unity Ads** (`SdkProperties.getDefaultConfigUrl`) — DISPROVEN as an app config endpoint.

### Runtime-confirmed actual source(s)
- Primary source: **server-driven** — playlist JSON (`path`/`fallbackPath`) and per-embed
  `EDGE` hosts supply the real origins at runtime; the APK hardcodes only the dead
  dokoplay/newembedplay premium fallbacks. Final media origin/CDN is therefore
  runtime-specific and **not capturable without a device run** (blocker documented).
- Backup/fallback source: `fallbackPath`, then RC `fallback_*_api_url` prefs; embed BFS
  iframe chase; WebView JS sniffing; zo2 hardcoded resolvers. (CONFIRMED code paths)

### DISPROVEN earlier leads (verified with Androguard decoder)
- `Lzh4;->a` → `/api/playlist-token?slug=` : **false positive** of the hand-rolled original
  scan. `Lzh4;`/`Lci4;` are protobuf-lite classes; no such string reference exists
  (`re_artifacts/jadx/snippets/zh4.smali.txt`). Token-API construction lives solely in `Lx44;->k`.
- `Lku;<init>` / `Lx14;<init>` → `seal` : false positives. Authoritative caller set:
  `seal ← utcAccessToken` only; `open ← Lt14` only; `merge ← Le81.a, Lzy.b` only
  (`re_artifacts/meta/verified_xrefs.json`).
- `CricfyPlayerView.u` → `Baker` type ref and `DrawerLayout`/`support-v4 d` → `Baker`:
  scan artifacts; `u` is channel zapping (`gp2.i/c`).

## Notes
- Static-only conclusion upgraded from the handoff: the flow, resolvers, token endpoint
  construction, header set, and player dispatch above are each tied to named methods in
  `re_artifacts/jadx/snippets/`. The only unproven links are single runtime observations
  (final signed manifest URL example; whether `fn0` also sends `x-test`; live success rate
  of paths B/C/D against current third-party pages).
