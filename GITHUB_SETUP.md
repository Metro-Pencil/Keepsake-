# Automatic Keepsake APK Builds on GitHub Actions

Every time you push updated files to GitHub, `.github/workflows/build-apk.yml` automatically builds a signed, **in-place upgradeable** APK (same package ID, same signing key, automatically higher `versionCode`) and attaches it to your repo's **Releases** and **Actions** tabs.

## Important: What NOT to upload to GitHub
Never upload the `signing/` folder (`keepsake-release.jks` or `keystore.properties`), `node_modules/`, or `build/` folders directly to your repo. The included `.gitignore` blocks them automatically.

## One-time GitHub Secrets setup
1. Convert your saved `keepsake-release.jks` to base64:
   - **Windows (PowerShell):** `[Convert]::ToBase64String([IO.File]::ReadAllBytes("keepsake-release.jks")) | Set-Clipboard`
   - **Mac/Linux:** `base64 -w 0 keepsake-release.jks` (on Mac: `base64 -i keepsake-release.jks | pbcopy`)
2. In your GitHub repo, go to **Settings → Secrets and variables → Actions → New repository secret**, and add:
   - `KEEPSAKE_KEYSTORE_BASE64` — the base64 string from step 1
   - `KEEPSAKE_KEYSTORE_PASSWORD` — password from `keystore.properties` (`KeepsakeRelease2026!`)
   - `KEEPSAKE_KEY_ALIAS` — `keepsake-release`
   - `KEEPSAKE_KEY_PASSWORD` — password from `keystore.properties` (`KeepsakeRelease2026!`)
3. Push the files from this kit to `main` (without `signing/`).
4. Open the **Actions** tab (or **Releases**) on GitHub to download your freshly built `Keepsake-<version>.apk` and tap **Update** on your phone!
