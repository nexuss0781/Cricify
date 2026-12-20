# Runtime Capture Guide (for completing Cricify RE)

Goal: capture real evidence for match-open -> stream resolution -> final playback URL.

## Minimum setup
- Android emulator or test device with network capture capability
- `adb`, `frida-tools`, `mitmproxy` (or Burp), `jadx`
- APK installed: `CRICFy_v7.5.apk`

## Suggested steps
1. Start emulator/device and install APK.
2. Start network capture (mitmproxy) and configure device proxy/certs.
3. Launch app and capture:
   - startup/config fetch
   - match list load
   - opening a live match/channel
4. Hook native/Java methods with Frida:
   - `com.android.vending.networking.PlaylistCipher.utcAccessToken`
   - `com.android.vending.networking.PlaylistCipher.seal`
   - `com.android.vending.networking.PlaylistCipher.open`
   - `com.android.vending.networking.Baker.merge`
5. Record the final resolved stream URL and required headers.
6. Save redacted outputs to `runtime_captures/`.

## Evidence to save
- `runtime_captures/network/*` (requests/responses summary, redacted)
- `runtime_captures/frida/*` (hook scripts + logs, redacted)
- `runtime_captures/screenshots/*` (UI state)

## Redaction
- Remove/replace tokens, cookies, auth headers, emails, device IDs.
- Keep URL path and host structure visible where possible.
