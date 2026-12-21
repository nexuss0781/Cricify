// Cricify v7.5 — Frida capture hooks (static-analysis-derived, 2026-12-21)
// Usage (device/emulator required; NOT run in sandbox — no device/adb/frida available):
//   frida -U -f com.cricfytv.sports -l runtime_captures/frida/cricify_hooks.js
// Redact before committing any log: tokens, cookies, device IDs (see reports/RUNTIME_CAPTURE_GUIDE.md).
Java.perform(function () {
  function log(s) { console.log("[cricify] " + s); }
  function red(s) {
    if (s === null || s === undefined) return s;
    s = String(s);
    if (s.length > 220) s = s.substring(0, 220) + "...<len=" + s.length + ">";
    return s;
  }

  // --- Layer: PlaylistCipher (native seal/open + Java utcAccessToken) ---
  try {
    var PC = Java.use("com.android.vending.networking.PlaylistCipher");
    PC.utcAccessToken.implementation = function (ctx) {
      var r = this.utcAccessToken(ctx);
      log("utcAccessToken -> " + red(r));
      return r;
    };
    PC.seal.implementation = function (s, ctx) {
      var r = this.seal(s, ctx);
      log("seal(in=" + red(s) + ") -> " + red(r));
      return r;
    };
    PC.open.implementation = function (s, ctx) {
      var r = this.open(s, ctx);
      log("open(in=" + red(s) + ") -> " + red(r));
      return r;
    };
  } catch (e) { log("PlaylistCipher hook failed: " + e); }

  // --- Layer: Baker.merge (CONFIG + DrakeNet converter unwrap) ---
  try {
    var Bk = Java.use("com.android.vending.networking.Baker");
    Bk.merge.implementation = function (s, ctx) {
      var r = this.merge(s, ctx);
      log("Baker.merge(in=" + red(s) + ") -> " + red(r));
      return r;
    };
  } catch (e) { log("Baker hook failed: " + e); }

  // --- Anti-tamper visibility (defensive instrumentation only) ---
  try {
    var AT = Java.use("com.android.vending.networking.PlaylistCipher");
    // Native isTampered lives in libnative-lib.so; observe via Interceptor if native hooks allowed:
    var base = Module.findBaseAddress("libnative-lib.so");
    if (base) {
      var isTamperedAddr = base.add(0x66098); // _ZN10AntiTamper10isTamperedEP7_JNIEnvP8_jobject
      Interceptor.attach(isTamperedAddr, {
        onLeave: function (retval) { log("AntiTamper.isTampered -> " + retval.toInt32()); }
      });
    }
  } catch (e) { log("native hook note: " + e); }

  // --- WebView embed activity (WebActivity + x44 stealth scrape s44) ---
  try {
    var WV = Java.use("android.webkit.WebView");
    WV.loadUrl.overload("java.lang.String").implementation = function (u) {
      log("WebView.loadUrl " + red(u));
      return this.loadUrl(u);
    };
    WV.evaluateJavascript.implementation = function (js, cb) {
      log("WebView.evaluateJavascript " + red(js));
      return this.evaluateJavascript(js, cb);
    };
  } catch (e) { log("WebView hook failed: " + e); }

  // --- OkHttp: playlist fetch (x-test), config fetch, tokenApi, manifests ---
  try {
    var ReqB = Java.use("okhttp3.Request$Builder");
    ReqB.build.implementation = function () {
      var r = this.build();
      log("OkHttp " + r.method() + " " + red(r.url().toString()));
      var h = r.headers();
      var it = h.names().iterator();
      while (it.hasNext()) { var n = it.next(); log("  hdr " + n + ": " + red(h.get(n))); }
      return r;
    };
  } catch (e) { log("OkHttp hook failed: " + e); }

  // --- Player handoff: MainActivity.d0 dispatcher + PlayerActivity intent data ---
  try {
    var MA = Java.use("com.android.vending.activities.MainActivity");
    MA.d0.implementation = function (a, link, type, api, title, headers, pp, drmType, drmLic, mask) {
      log("MainActivity.d0 link=" + red(link) + " type=" + type + " api=" + red(api) +
          " title=" + red(title) + " drmType=" + red(drmType));
      return this.d0(a, link, type, api, title, headers, pp, drmType, drmLic, mask);
    };
  } catch (e) { log("d0 hook failed: " + e); }

  // --- Media3 source construction (b80.c) ---
  try {
    var B80 = Java.use("b80");
    B80.c.implementation = function (streamUrl) {
      log("b80.c StreamUrl=" + red(streamUrl.toString()));
      return this.c(streamUrl);
    };
  } catch (e) { log("b80 hook failed: " + e); }

  log("hooks installed");
});
