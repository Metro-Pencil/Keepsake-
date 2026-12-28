# Upgrading Keepsake APK Without Uninstalling

Android installs a new APK directly over your existing Keepsake app (keeping all notes, native offline files, settings, and login intact) as long as three rules hold:

1. **Same Package Name**: `com.keepsake.notes` (never change `applicationId` in `android/app/build.gradle`)
2. **Same Signing Keystore**: `signing/keepsake-release.jks` (**keep this file safe!** If you ever lose it, Android will refuse in-place updates and require uninstalling first.)
3. **Higher `versionCode`**: `1.17.0` uses `versionCode = 11700` (`major * 10000 + minor * 100 + patch`). For `1.17.1` use `11701`, for `1.18.0` use `11800`, etc.

## How to build a future update APK

1. Replace the updated web files in `www/` (keep `www/native-bridge.js` and the native hooks in `index.html`, `b2.js`, `media.js`, `files.js`, `app.js`).
2. Run:
   ```bash
   ./build-update.sh 1.18.0 11800
   ```
3. Transfer `Keepsake-1.18.0.apk` to your phone and tap it — Android will show **"Update"** instead of "Install", preserving all your data.

If you ask an AI assistant or developer to build a future APK for you, provide `signing/keepsake-release.jks` and `signing/keystore.properties` from this kit so they sign it with the exact same key.
