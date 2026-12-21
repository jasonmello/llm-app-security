# 09 — Mobile apps

Load this for Android, iOS, Flutter, React Native or Expo, next to 01 and 02.
The backend the app calls is the larger part of the risk: audit it with 02
and, outside JS/TS, [10](10-BACKEND.md). For store purchases see
[08 §4](08-GAMES.md), which applies to any app. Section names in brackets are
the matching OWASP MASVS groups.

**Four attackers to keep in mind**: someone who downloaded the app and reads
its contents; a web page or message that gets the user to tap a link; another
app on the same phone; someone on the same network. A
person with the unlocked phone in hand is mostly out of scope.

## 1. Everything in the package is public (MASVS-STORAGE, MASVS-CODE)

- Treat the APK, AAB or IPA as public: anyone reads its endpoints, headers and
  embedded keys, and AI-assisted reverse engineering takes minutes.
- **Secret keys in the package** are critical: `EXPO_PUBLIC_*`, `app.json`
  `extra`, `--dart-define`, `.env` listed under Flutter `assets`,
  `BuildConfig` fields, `strings.xml`, `Info.plist`, `.xcconfig`. Paid-service
  keys (LLM, Stripe secret, email) stay on the backend, which the app calls
  with the user's token.
- **Keys that must ship** (Firebase, Maps, Supabase publishable) are not
  secrets. Restrict them by package name or bundle ID and signing certificate,
  and to the APIs the app uses (owner check in the provider's console).
- Per-user rate limits and quotas on the server bound the damage when someone
  copies the endpoints. App Check, Play Integrity or App Attest make scripted
  calls harder (hardening, not a finding when absent). R8/ProGuard obfuscation
  only delays; it is never the fix for an embedded secret.
- **Signing material in the repository**: `*.jks`, `*.keystore`, `*.p12`,
  `*.p8`, `key.properties`, `google-services` service accounts, passwords in
  `build.gradle`. High: whoever has the key and its password can sign as the
  app. (`debug.keystore` with password `android` is not a finding.)

## 2. Data on the device (MASVS-STORAGE)

| Platform | Not for tokens or personal data | Use |
|---|---|---|
| Android | `SharedPreferences`, plain files, SQLite, external storage | Android Keystore key encrypting the data |
| iOS | `UserDefaults`, plist, plain files | Keychain, `...ThisDeviceOnly` when it must not move to another phone |
| React Native / Expo | `AsyncStorage`, MMKV without a key | `expo-secure-store`, `react-native-keychain` |
| Flutter | `shared_preferences`, Hive without a key | `flutter_secure_storage` |

- Medium, also for health or payment data: the app sandbox already blocks other
  apps, so it takes a rooted, infected or unlocked phone. High only when
  something opens the sandbox (an open provider, a debuggable release, external
  storage); then report that opening as the finding.
- **Backup**: `android:allowBackup="true"` with tokens in the backed-up files
  copies them to the cloud or a new phone. Exclude them with
  `dataExtractionRules` / `fullBackupContent`. With `allowBackup="false"`, some
  phones on Android 12+ still copy files in a phone-to-phone transfer: a note,
  not a finding.
- **Leaks by habit**: tokens or bodies in `Log.d`, `print`, `console.log`,
  crash reports and analytics; secrets copied to the clipboard; sensitive
  screens in the app switcher or screenshots (`FLAG_SECURE`, hidden view on
  iOS); push notifications that show codes or medical data on a locked screen.
- **Sign-out** deletes tokens and cached data, and revokes the session on the
  server.

## 3. What other apps and links can trigger (MASVS-PLATFORM)

```bash
# Android: exported components, debug and network flags, deep links, WebView, PendingIntent
grep -rnE 'android:(exported|debuggable|allowBackup|usesCleartextTraffic|networkSecurityConfig|scheme|autoVerify|permission|protectionLevel)' --include='AndroidManifest.xml' .
grep -rniE 'addJavascriptInterface|javaScriptEnabled|allow(Universal|File)Access|loadUrl\(|onReceivedSslError|FLAG_MUTABLE|checkServerTrusted|hostnameVerifier|intent\.data|getQueryParameter|get[A-Za-z]*Extra\(|ContentProvider|rawQuery\(|SharedPreferences' --include='*.kt' --include='*.java' .
# iOS: network exceptions, URL handling, trust decisions, storage
grep -rnE 'NSAllowsArbitraryLoads|NSExceptionDomains|CFBundleURLSchemes' --include='*.plist' --include='app.json' --include='app.config.*' .
grep -rnE 'openURLContexts|onOpenURL|open url: URL|URLAuthenticationChallenge|serverTrust|UserDefaults|evaluateJavaScript|WKScriptMessageHandler|kSecAttrAccessible' --include='*.swift' --include='*.m' .
# Flutter, React Native
grep -rnE 'badCertificateCallback|SharedPreferences|AsyncStorage|Linking\.(addEventListener|getInitialURL|openURL)|useURL|originWhitelist|injectedJavaScript|onMessage|JavascriptChannel' --include='*.dart' --include='*.ts' --include='*.tsx' --include='*.js' .
```

- **Exported Android components**: `exported="true"` on an activity, service,
  receiver or provider lets any app call it. For each one, read what it does
  with the incoming intent: actions without login, data returned, files
  opened. Fix: `exported="false"`, or a `signature` permission. The launcher
  activity must be exported and is not a finding. From Android 12 the
  attribute is required when there is an intent filter.
- **Deep links**: any web page or app can open one with any parameters. Never
  act on it directly (transfer, delete, change email, accept an invite, set a
  server address): show the screen, check the session, ask. Reset and login
  links use App Links (`autoVerify`) or Universal Links, because any app can
  register the same custom scheme.
- **WebView**: a native bridge (`addJavascriptInterface`,
  `WKScriptMessageHandler`, `onMessage`, `JavascriptChannel`) with pages you
  do not control gives those pages the bridge. Fix: allowlist exact HTTPS
  origins, expose the fewest methods, check the origin of each message, never
  load a URL taken from a deep link without the allowlist. File access from
  file URLs stays off.
- **Values from a link or intent** go through validation before they reach an
  API path, a query or a file name: `/appointments/$id/cancel` with `../` in
  `id` calls another endpoint with the user's login. Accept only the real ID
  format and build the URL with the library's path-segment function.
- **PendingIntent**: `FLAG_MUTABLE` with an intent that names no target lets
  the receiving app change it. Use `FLAG_IMMUTABLE` and an explicit component.
- **File sharing**: a `FileProvider` whose paths cover the whole storage
  (`<root-path>` or `path="."` on internal files), or a provider that opens
  names containing `../`.

**Severity here**: account takeover (a page or app obtains the session token)
or another app reading personal data is high; critical when it needs no action
from the user and reaches many users. An action triggered by a link without
confirmation is high when it moves money, changes the account or takes a
guessable ID, medium otherwise.

## 4. Network (MASVS-NETWORK)

- **Certificate checks turned off**: an empty `checkServerTrusted`,
  a `HostnameVerifier` returning `true`, `onReceivedSslError` calling
  `proceed()`, `badCertificateCallback => true`, an iOS challenge handler that
  accepts any `serverTrust`. High: anyone on the network reads and changes the
  traffic. Not a finding when compiled only into debug builds; prove that.
- **Plain HTTP**: `usesCleartextTraffic="true"` or `NSAllowsArbitraryLoads`
  matter when the app really sends something over `http://`. Look for the URL:
  used with login or personal data is high, unused is low. Exceptions for
  `localhost` in debug are fine.
- Certificate pinning is hardening. Its absence is not a finding.

## 5. Login (MASVS-AUTH, MASVS-CRYPTO)

- **OAuth**: system browser (Custom Tabs, `ASWebAuthenticationSession`) with
  PKCE and `state`; never a client secret in the app and never a login page in
  a WebView the app controls.
- **Biometrics that only change the screen**: `authenticate()` returns true
  and the app shows the data. Acceptable as a convenience lock. For money or
  health data, tie it to a key: `CryptoObject` with a Keystore key on Android,
  a Keychain item with access control on iOS.
- **Paid or admin features decided in the app** (`isPremium`, `isAdmin` read
  from local storage): the server must check on every call. An offline feature
  unlocked by a modified app is info.
- A forced-update path exists, so a version with a hole can be retired.

## 6. Build and updates (MASVS-CODE, MASVS-RESILIENCE)

- Release build with `debuggable="true"`: high, since anyone with the phone
  and a cable reads the app's data. Set by a debug build type: not a finding.
- **Over-the-air updates** (EAS Update, CodePush-style, downloaded code): the
  account and token that publish them can run code on every phone. Protect
  them like the store account, sign updates where supported, never fetch code
  over HTTP. The ship-gate covers `eas update` only if wired (07).
- Test menus, staging addresses and test accounts in the release build.
- Permissions asked for but not used, and third-party SDKs that collect data
  the store listing does not declare (owner check).

**Not findings by themselves**: missing root or jailbreak detection, missing
obfuscation, missing pinning, screenshots allowed on ordinary screens,
publishable keys in the package, `exported="true"` on the launcher.
