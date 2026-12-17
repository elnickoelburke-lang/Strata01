# Strata Android Release Signing Guide (Google Play & Enterprise MDM)

Your GitHub Actions workflow (`/.github/workflows/main.yml`) automatically builds:
1. `strata-duallink-android-apk` (`app-debug.apk`) on every push for instant testing.
2. `strata-duallink-android-release-apk` (`app-release.apk`, R8-optimized & V1/V2/V3 signed for Enterprise MDM / direct distribution) **and** `strata-duallink-android-play-aab` (`app-release.aab` for Google Play Console) as soon as you add your release keystore secrets.

## 3-Step Setup (Run Once on Your Laptop / Cloud Shell)

### Step 1: Generate Your Production Upload Keystore
```bash
keytool -genkeypair -v \
  -keystore strata-release.jks \
  -keyalg RSA -keysize 4096 -validity 10000 \
  -alias strata-release
```
*(Keep `strata-release.jks` backed up offline — never commit it to Git!)*

### Step 2: Base64-Encode the Keystore
```bash
base64 -w 0 strata-release.jks > strata-release.b64
```
*(On macOS use `base64 -i strata-release.jks | tr -d '\n' > strata-release.b64`.)*

### Step 3: Add 4 Repository Secrets in GitHub
In GitHub open **Settings → Secrets and variables → Actions → New repository secret**:

| Secret Name | Value |
|---|---|
| `STRATA_KEYSTORE_BASE64` | Full contents of `strata-release.b64` |
| `STRATA_KEYSTORE_PASSWORD` | Keystore password you chose in Step 1 |
| `STRATA_KEY_ALIAS` | `strata-release` |
| `STRATA_KEY_PASSWORD` | Key password you chose in Step 1 |

Push any commit (or click **Run workflow** in GitHub Actions) to download your signed `app-release.apk` and Play Store `app-release.aab`.
