# Strata01 + SemantLink v2 — Zero-Cost Physical Verification Programme

> **Strict Truthfulness Policy**: No check is marked `PHYSICAL_VERIFIED` until genuine, non-emulator Android hardware evidence has been collected, audited against anti-emulator ADB properties, and validated against Canonical Contract v1.1.0.

---

## 1. Four-Tier Provenance Model

Every test check in `verification-report.json` and `verification-summary.md` is tagged with one of four mutually exclusive provenance tiers (`src/verification/verificationSchema.ts`):

| Provenance Tier | What It Covers | Can Satisfy `PH-1`..`PH-8`? |
| --- | --- | --- |
| `simulated` | In-memory host mocks (e.g. mocked `window.StrataNativeBridge` JS tests) | **No** |
| `ci_unit` | Automated server/protocol/Rust/Android JVM tests (`tests/strata-semantlink-contract.test.ts`, `cargo test`, `gradle testDebugUnitTest`, Vite/TypeScript builds) | **No** |
| `ci_emulator` | Headless Android API 34 AVD smoke tests on free GitHub Actions KVM runners (or local Android Emulators) | **No** |
| `physical_device` | Genuine non-emulator Android handset passing `auditPhysicalDeviceIdentity()` (`ro.kernel.qemu != 1`, non-goldfish/ranchu/sdk_gphone/cuttlefish hardware) with real radios | **Yes** |

If a report claims `physical_device` while ADB/Build properties match emulator markers (`ro.kernel.qemu=1`, `goldfish`, `ranchu`, `sdk_gphone`, `cuttlefish`, `generic_x86`, etc.), `buildVerificationReport()` automatically downgrades it to `ci_emulator`, records an anti-emulator warning, and holds `physicalVerificationStatus` at `AWAITING_HARDWARE`.

---

## 2. Zero-Cost GitHub Actions CI Pipeline (`.github/workflows/main.yml`)

All CI jobs run exclusively on free-tier GitHub-hosted `ubuntu-latest` runners with standard dependency caching (zero paid device farms, zero paid APIs):

1. **`verify-web-and-contract`**: Runs `npm run lint`, `npm run build`, `node --check server.ts`, `tests/native-dual-link-bridge.test.ts` (`simulated`), `tests/strata-semantlink-contract.test.ts` (`ci_unit`), and `tests/verification-pipeline.test.ts` (`ci_unit`).
2. **`build-linux-rust`**: Runs `cargo test` and `cargo build --release` in `native/rust-linux` and uploads the `strata-native-linux-x86_64` binary.
3. **`build-android-apk`**: Runs `gradle testDebugUnitTest`, `gradle assembleDebug` (`strata-duallink-android-apk` → `app-debug.apk`), and `gradle assembleVerify` (`strata-physical-verify-apk` → `app-verify.apk`). Release signing (`assembleRelease` / `bundleRelease`) activates automatically if optional keystore GitHub secrets are present.
4. **`android-emulator-smoke`**: Uses free KVM on `ubuntu-latest` with `reactivecircus/android-emulator-runner@v2` (API 34 `x86_64`) to install `app-verify.apk` and verify crash-free launch of `PhysicalVerificationActivity`. Strictly stamped `ci_emulator`.
5. **`publish-verification-summary`**: Merges all CI job outputs via `scripts/verification/generate-report.ts`, uploads `strata-verification-reports` (`verification-report.json` + `verification-summary.md`), and renders the live provenance table in `$GITHUB_STEP_SUMMARY`.

---

## 3. Dedicated Android Physical-Device Verification APK (`app-verify.apk`)

`native/android/app/build.gradle.kts` adds a `verify` build type (`applicationIdSuffix = ".verify"`, `versionNameSuffix = "-verify"`) with a manifest overlay (`native/android/app/src/verify/AndroidManifest.xml`) that promotes `PhysicalVerificationActivity` to the launcher icon (**Strata Physical Verify**) while leaving the main `app-debug.apk` (`MainActivity`) completely untouched.

Because `app-verify.apk` uses application ID `io.strata.duallink.verify`, testers can install it side-by-side alongside the main `io.strata.duallink` app. Internally, `PhysicalVerificationRunner.kt` calls the exact same `StrataDualLinkController` used by production (`StrataBondingEngine`, `StrataWire`, `DualRadioManager`, `StrataVpnService`) with zero duplicated protocol code.

### Prerequisites (Zero Cost)
- A physical Android phone (Android 9 / API 28 through Android 15 / API 35) with **both Wi-Fi and an active 5G/LTE SIM** enabled simultaneously.
- A workstation (Linux, macOS, or Windows/WSL) with **Android Platform-Tools (`adb`)** and **Node.js v22+**.
- USB Debugging enabled on the phone (`Settings → About phone → tap Build number 7x → Developer options → USB debugging`).

### Option A — Fully Automated ADB Procedure (Recommended)

1. Download `app-verify.apk` from the latest GitHub Actions run (**Artifacts → `strata-physical-verify-apk`**).
2. Connect the physical Android handset via USB and confirm `adb devices` shows `device`.
3. Ensure **both Wi-Fi and Mobile Data (5G/LTE)** are turned ON.
4. Run the automated verification harness from the Strata01 repo root:
   ```bash
   ./scripts/verification/adb-physical-verify.sh \
     --apk /path/to/app-verify.apk \
     --url https://ais-pre-mcoqztgjfq6nqik5n6uhzl-569423774740.asia-southeast1.run.app \
     --two-device
   ```
   What this script automates:
   - Captures authentic ADB `getprop` hardware identity (`adb-device-props.json`).
   - Collects radio-state diagnostics (`dumpsys connectivity`, `dumpsys wifi`, `dumpsys telephony.registry`, `ip addr`, `ip route`).
   - Installs `app-verify.apk` and launches `PhysicalVerificationActivity` with `--ez auto_run true --ez export_pairing_file true`.
   - Pulls `strata-physical-verify-report.json` and sanitized logcat (Bearer tokens redacted).
   - In `--two-device` mode, pulls the ephemeral pairing file, runs `scripts/verification/two-device-receiver.ts` as Device 2, and immediately deletes the temporary pairing token file.
   - Generates `verification-report.json` and `verification-summary.md` in `verification-artifacts/device-run-<UTC>/`.

### Option B — Guided On-Device Manual Procedure (Including Failover & VPN Drills)

To complete **PH-5 (Live Wi-Fi Drop Failover)** and **PH-6 (VpnService Consent/TUN)** on the phone:
1. Open **Strata Physical Verify** on the handset.
2. Tap **1. Run Baseline (Radios + P-384 + SL/SD/SA/SE)** — waits for Wi-Fi (Slot 0) + Cellular (Slot 1) probes, completes mutual P-384 handshake, and sends genuine Contract v1.1.0 `SL`/`SD`/`SA`/`SE v1` frames on `streamId = 2`.
3. Tap **2. Run 25s Wi-Fi Drop Failover Drill**:
   - Swipe down Quick Settings and toggle **Wi-Fi OFF**.
   - Wait 5–8 seconds while the log confirms `SURVIVED on Cellular Slot 1` with canonical `8`-bit quantization.
   - Toggle **Wi-Fi back ON** and wait for `Physical Wi-Fi RESTORED! Dual-radio active`.
4. Tap **3. Verify VpnService Consent / Fallback**:
   - Before this step, enter the reachable public direct-UDP concentrator host and port in the verification harness (a physical handset must not use Android Emulator's `10.0.2.2` alias). If you accept the Android OS VPN prompt, the harness starts `StrataVpnService` and waits for `vpnState=active`. That state is emitted only after `VpnService.Builder.establish()` returns a TUN descriptor configured with the IPv4 lease and `/32` prefix from authenticated session bootstrap (the default pool normally begins at `10.88.0.10/32`). If the service does not reach active state within 30 seconds, PH-6 fails. If you deny consent, the harness runs a fresh HTTPS Dual-Radio probe; the fallback passes only if that probe succeeds and at least one radio remains active.
5. Tap **4. Export Two-Device Pairing File** (if running Device 2 manually).
6. Pull the updated report and generate the combined JSON + Markdown summary:
   ```bash
   ./scripts/verification/adb-physical-verify.sh --skip-install --two-device
   ```
   *(Or pull `/sdcard/Android/data/io.strata.duallink.verify/files/strata-physical-verify-report.json` directly via `adb pull` and pass it to `node scripts/verification/generate-report.ts`.)*

---

## 4. Two-Device Verification Mode (Strata Device 1 → Strata Transport → SemantLink Device 2)

This mode verifies true end-to-end interoperability across two independent endpoints sharing a live Strata session (`CID`) and Contract v1.1.0 (`streamId = 2`):

```
[Device 1: Android Phone running Strata app-verify.apk]
      │  Wi-Fi (Slot 0) + 5G/LTE (Slot 1) -> Mutual P-384 + SL/SD/SA/SE v1 (streamId=2)
      ▼
[Strata Concentrator (Cloud Run / Local Node 22 Server)]
      │  /api/strata/session/join + /ws/strata (receiver subscribeStreams:[2]) + /frames + /pli
      ▼
[Device 2: SemantLink v2 Device OR scripts/verification/two-device-receiver.ts]
```

### Running Device 2 on a Second Machine / Second Phone
- **Via SemantLink v2 App**: Enter the concentrator URL, Device 1's `CID`, session token, and `streamId = 2` to join the live semantic stream and verify real-time `SL`/`SD`/`SA`/`SE v1` decoding, pinned keyframe bootstrap, and PLI recovery.
- **Via Zero-Cost CLI Verifier (`scripts/verification/two-device-receiver.ts`)**:
  ```bash
  node scripts/verification/two-device-receiver.ts \
    --url https://ais-pre-mcoqztgjfq6nqik5n6uhzl-569423774740.asia-southeast1.run.app \
    --cid <16-hex-cid> \
    --token <ephemeral-session-token> \
    --stream-id 2 \
    --provenance physical_device \
    --out verification-artifacts/device2-receiver-report.json
  ```
  Then merge Device 1 + Device 2 + ADB properties into the final report:
  ```bash
  node scripts/verification/generate-report.ts \
    --device1 verification-artifacts/strata-physical-verify-report.json \
    --device2 verification-artifacts/device2-receiver-report.json \
    --adb-props verification-artifacts/adb-device-props.json \
    --out-json verification-artifacts/verification-report.json \
    --out-md verification-artifacts/verification-summary.md
  ```
- **Security**: Neither `strata-physical-verify-report.json` nor `device2-receiver-report.json` ever records Bearer session tokens. Delete any temporary `strata-two-device-pairing.json` immediately after Device 2 completes.

---

## 5. Free, Legitimate Android Developer Communities & Volunteer Testing Channels

When testing across diverse OEMs (Pixel, Samsung One UI, Xiaomi HyperOS, OnePlus OxygenOS, Motorola) and carriers (5G SA/NSA, Wi-Fi 6/7, Android 15 NTN) without paid device farms:

### A. Volunteer / Peer-to-Peer Android Testing Communities (Zero Cost)
1. **Reddit Volunteer Communities**:
   - `r/AndroidClosedTesting`, `r/AndroidTesting`, `r/AndroidAppClosedTest`, `r/ClosedTestingHelp` — active free reciprocal communities where indie Android developers opt into each other's closed tests and provide device/OS feedback.
2. **Free Peer-to-Peer Test-for-Test Platforms**:
   - **Testers Community** (web portal + Android app + Google Group) — credit/reciprocal peer testing by real Android developers.
   - **TestersWiz**, **Closed Test Pro**, **TestMyApps** — free tiers / reciprocal volunteer loops for gathering multi-OEM install and runtime feedback.
3. **Technical Enthusiast & Open-Source Communities**:
   - **XDA-Developers** (*Android Apps and Games* / *Android Software Development* forums) — high-signal technical testers comfortable with sideloading `app-verify.apk`, ADB `logcat`, `dumpsys connectivity`, and toggling Wi-Fi/5G radios.
   - **GitHub Discussions / Issues Volunteer Beta** — publish `app-verify.apk` on a GitHub Release (with SHA-256 checksums) and invite contributors to submit sanitized `verification-report.json` + `verification-summary.md` results via an issue template.
   - **F-Droid / IzzyOnDroid** — legitimate zero-cost open-source Android distribution channels for public beta testing of reproducible APK builds.

### B. Important Policy & Scope Clarifications
- **Google Play Personal Developer Accounts (created after Nov 13, 2023)**: Require at least **12 opted-in human testers continuously for 14 days** on a Closed Testing track before Production access. Use the legitimate volunteer communities above to recruit genuine opt-ins (never buy fake installs/bots, which violate Google Play policy).
- **Firebase Test Lab (Spark Plan — Free Daily Quota)**: Offers a small free daily quota of automated Robo/Instrumentation runs on Google-hosted virtual and physical devices. Useful for **crash/OEM UI sanity checks**, but it **does NOT** replace Google Play human closed-testing opt-ins and **cannot** run real dual-ISP Wi-Fi + 5G carrier failover or human VpnService consent toggles.

---

## 6. Explicit List of Physical Hardware Tests Still Awaiting External Hardware

Until genuine, non-emulator Android hardware evidence is received and validated by `scripts/verification/generate-report.ts`, the following physical checks remain **`AWAITING_HARDWARE`** (never claimed verified):

| Check ID | Physical Hardware Verification Requirement | Mandatory for Sign-Off? |
| --- | --- | --- |
| **PH-1** | **Genuine Non-Emulator Android Hardware Identity** — Real Android handset (API 28–35) passing `auditPhysicalDeviceIdentity()` (`ro.kernel.qemu != 1`, non-emulator hardware/fingerprint). | Mandatory |
| **PH-2** | **Simultaneous Physical Wi-Fi (Slot 0) + Cellular 5G/LTE (Slot 1) Pinning** — Both radios online concurrently via `ConnectivityManager.requestNetwork` with `>= 2` distinct observed ISP/carrier public IPs. | Mandatory |
| **PH-3** | **Mutual P-384 Handshake Over Pinned Physical Radio** — Completed ECDH/ECDSA P-384 epoch handshake with verified server fingerprint over real handset radio. | Mandatory |
| **PH-4** | **Contract v1.1.0 Genuine Frame Burst (`SL`/`SD`/`SA`/`SE v1`)** — Dispatched on reserved `streamId = 2..9` over physical radios with server ACKs and canonical `{16, 12, 8}` quantization. | Mandatory |
| **PH-5** | **Live Mid-Stream Physical Wi-Fi Drop → Cellular Survival & Recovery** — Physical Wi-Fi toggled OFF mid-stream; session survives on 5G/LTE without CID reset and restores dual-radio when Wi-Fi returns. | Mandatory |
| **PH-6** | **Android `VpnService` OS Consent & Safe Fallback / TUN Verification** — Grant passes only after `StrataVpnService` reports active following successful lease-backed TUN establishment; denial passes only when an established HTTPS Dual-Radio session remains available. | Mandatory |
| **PH-7** | **Two-Device End-to-End (`Strata Device 1 → Strata Transport → SemantLink Device 2`)** — Independent Device 2 joins Device 1's live `CID`, receives `SL`/`SD`/`SA`/`SE v1` frames + telemetry, recovers pinned keyframe, and validates PLI (200 + 429). | Mandatory |
| **PH-8** | **Android 15+ Direct-to-Phone Satellite NTN (Slot 2) Detection** — Verified on an Android 15 (API 35+) handset with carrier NTN satellite support (`NET_CAPABILITY_NOT_BANDWIDTH_CONSTRAINED` / `TRANSPORT_SATELLITE`). | Optional (Hardware-Dependent) |
