---
name: reverse-engineering
description: Static mobile app analysis for bug hunting - APK/IPA decompilation, manifest and plist review, endpoint and key extraction, deep links, WebView configuration, pinning notes - feeding server-side theses. Load when a program lists Android or iOS apps.
---
# Mobile static analysis (for server-side bugs)

## Android
- `jadx -d out app.apk` (Java/Kotlin source), `apktool d app.apk` (resources and manifest).
- **Manifest:** exported activities, services, receivers and providers (`android:exported="true"`), intent filters and deep links (`<data android:scheme=...>`), `android:debuggable`, `allowBackup`, `networkSecurityConfig` (cleartext, user CAs).
- **Code:** `grep -R "https\?://" out/` for API hosts and paths; Retrofit interfaces (`@GET("...")`), GraphQL documents, `BuildConfig` flags, `SharedPreferences` keys.
- **WebViews:** `setJavaScriptEnabled(true)` + `addJavascriptInterface` + loading attacker-influenced URLs means a bridge to native. `setAllowFileAccess`.
- **Keys:** Firebase config (check if the DB rules are open, using your own reads only), Maps/analytics keys (usually publishable), cloud credentials (report, never use).

## iOS
- Unzip the IPA. `Info.plist` for URL schemes, ATS exceptions and associated domains. `strings`/`otool` on the binary for hosts, paths and keys.

## Turning it into bugs
Mobile APIs are often older or less protected: missing ownership checks, deprecated endpoints still live, client-side-only premium checks. Every server-side thesis goes to the web hunters and is tested through the gate with your own accounts. Deep link handlers that open WebViews with tokens can be account-takeover preconditions: prove them only on your own device and account.
