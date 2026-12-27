#!/usr/bin/env bash
# ==============================================================================
# Strata01 + SemantLink v2 — Automated ADB Physical-Device Verification Harness
# ==============================================================================
# Zero-cost local workstation script (requires only `adb` and `node` v22+).
#
# Automates:
#   1. Device discovery & anti-emulator ADB property capture (`adb-device-props.json`)
#   2. Radio-state & network diagnostics (`dumpsys connectivity`, `wifi`, `telephony`, `ip`)
#   3. Installation & automated launch of `app-verify.apk` (`io.strata.duallink.verify`)
#   4. Pulling `strata-physical-verify-report.json` + sanitized logcat evidence
#   5. Optional Two-Device verification (`--two-device`) running Device 2 receiver
#      against Device 1's live CID (with automatic cleanup of temporary pairing token)
#   6. Unified machine-readable JSON + human-readable Markdown report generation
#
# Usage:
#   ./scripts/verification/adb-physical-verify.sh \
#     [--url https://ais-pre-mcoqztgjfq6nqik5n6uhzl-569423774740.asia-southeast1.run.app] \
#     [--apk path/to/app-verify.apk] \
#     [--serial <adb-serial>] \
#     [--out-dir verification-artifacts/physical-run] \
#     [--ci-checks path/to/ci-checks.json] \
#     [--two-device] \
#     [--skip-install] \
#     [--timeout-sec 90]
# ==============================================================================

set -euo pipefail

APP_ID="io.strata.duallink.verify"
ACTIVITY_COMPONENT="${APP_ID}/io.strata.duallink.PhysicalVerificationActivity"
CONCENTRATOR_URL="https://ais-pre-mcoqztgjfq6nqik5n6uhzl-569423774740.asia-southeast1.run.app"
APK_PATH=""
SERIAL=""
OUT_DIR="verification-artifacts/device-run-$(date -u +%Y%m%dT%H%M%SZ)"
CI_CHECKS=""
TWO_DEVICE="false"
SKIP_INSTALL="false"
TIMEOUT_SEC=90

while [[ $# -gt 0 ]]; do
  case "$1" in
    --url) CONCENTRATOR_URL="$2"; shift 2 ;;
    --apk) APK_PATH="$2"; shift 2 ;;
    --serial) SERIAL="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --ci-checks) CI_CHECKS="$2"; shift 2 ;;
    --two-device) TWO_DEVICE="true"; shift 1 ;;
    --skip-install) SKIP_INSTALL="true"; shift 1 ;;
    --timeout-sec) TIMEOUT_SEC="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,27p' "$0"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

command -v adb >/dev/null 2>&1 || { echo "ERROR: adb not found in PATH. Install Android Platform-Tools." >&2; exit 1; }
command -v node >/dev/null 2>&1 || { echo "ERROR: node (v22+) not found in PATH." >&2; exit 1; }

# Resolve connected ADB device serial
if [[ -z "$SERIAL" ]]; then
  mapfile -t DEVICES < <(adb devices | awk 'NR>1 && $2=="device" {print $1}')
  if [[ "${#DEVICES[@]}" -eq 0 ]]; then
    echo "ERROR: No authorized ADB device found. Enable USB Debugging and run 'adb devices'." >&2
    exit 1
  elif [[ "${#DEVICES[@]}" -gt 1 ]]; then
    echo "ERROR: Multiple ADB devices detected. Specify one with --serial <id>:" >&2
    printf '  - %s\n' "${DEVICES[@]}" >&2
    exit 1
  fi
  SERIAL="${DEVICES[0]}"
fi

ADB=(adb -s "$SERIAL")
DIAG_DIR="${OUT_DIR}/adb-diagnostics"
mkdir -p "$DIAG_DIR"

TMP_PAIRING=""
cleanup() {
  if [[ -n "$TMP_PAIRING" && -f "$TMP_PAIRING" ]]; then
    rm -f "$TMP_PAIRING"
  fi
}
trap cleanup EXIT

echo "=== Strata01 + SemantLink v2 Physical Verification Harness ==="
echo "Device Serial : $SERIAL"
echo "Concentrator  : $CONCENTRATOR_URL"
echo "Output Dir    : $OUT_DIR"

# 1. Capture authoritative ADB device properties (anti-emulator guard input)
echo "[1/6] Capturing ADB device properties for anti-emulator audit..."
getprop_val() {
  "${ADB[@]}" shell getprop "$1" 2>/dev/null | tr -d '\r\n'
}

PROP_MANUFACTURER="$(getprop_val ro.product.manufacturer)"
PROP_MODEL="$(getprop_val ro.product.model)"
PROP_BRAND="$(getprop_val ro.product.brand)"
PROP_DEVICE="$(getprop_val ro.product.device)"
PROP_HARDWARE="$(getprop_val ro.hardware)"
PROP_PRODUCT="$(getprop_val ro.product.name)"
PROP_FINGERPRINT="$(getprop_val ro.build.fingerprint)"
PROP_CHARACTERISTICS="$(getprop_val ro.build.characteristics)"
PROP_QEMU="$(getprop_val ro.kernel.qemu)"
PROP_RELEASE="$(getprop_val ro.build.version.release)"
PROP_SDK="$(getprop_val ro.build.version.sdk)"

node -e '
const fs = require("node:fs");
const out = {
  serial: process.env.P_SERIAL,
  manufacturer: process.env.P_MANUFACTURER || "unknown",
  model: process.env.P_MODEL || "unknown",
  brand: process.env.P_BRAND || "unknown",
  device: process.env.P_DEVICE || "unknown",
  hardware: process.env.P_HARDWARE || "unknown",
  product: process.env.P_PRODUCT || "unknown",
  fingerprint: process.env.P_FINGERPRINT || "unknown",
  characteristics: process.env.P_CHARACTERISTICS || "",
  kernelQemu: process.env.P_QEMU || "0",
  androidRelease: process.env.P_RELEASE || "unknown",
  apiLevel: Number.parseInt(process.env.P_SDK || "0", 10) || 0,
};
fs.writeFileSync(process.env.P_OUT, JSON.stringify(out, null, 2) + "\n", "utf8");
' \
  P_SERIAL="$SERIAL" \
  P_MANUFACTURER="$PROP_MANUFACTURER" \
  P_MODEL="$PROP_MODEL" \
  P_BRAND="$PROP_BRAND" \
  P_DEVICE="$PROP_DEVICE" \
  P_HARDWARE="$PROP_HARDWARE" \
  P_PRODUCT="$PROP_PRODUCT" \
  P_FINGERPRINT="$PROP_FINGERPRINT" \
  P_CHARACTERISTICS="$PROP_CHARACTERISTICS" \
  P_QEMU="$PROP_QEMU" \
  P_RELEASE="$PROP_RELEASE" \
  P_SDK="$PROP_SDK" \
  P_OUT="${OUT_DIR}/adb-device-props.json"

echo "  Detected: ${PROP_MANUFACTURER} ${PROP_MODEL} (Android ${PROP_RELEASE}, API ${PROP_SDK}, qemu=${PROP_QEMU:-0})"

# 2. Capture radio-state & network diagnostics (pre-run snapshot)
echo "[2/6] Collecting radio-state diagnostics (connectivity, wifi, telephony, ip)..."
"${ADB[@]}" shell dumpsys connectivity > "${DIAG_DIR}/connectivity-pre.txt" 2>&1 || true
"${ADB[@]}" shell dumpsys wifi | head -n 250 > "${DIAG_DIR}/wifi-pre.txt" 2>&1 || true
"${ADB[@]}" shell dumpsys telephony.registry | head -n 250 > "${DIAG_DIR}/telephony-pre.txt" 2>&1 || true
"${ADB[@]}" shell ip addr > "${DIAG_DIR}/ip-addr-pre.txt" 2>&1 || true
"${ADB[@]}" shell ip route > "${DIAG_DIR}/ip-route-pre.txt" 2>&1 || true

# 3. Install app-verify.apk if provided
if [[ "$SKIP_INSTALL" == "false" && -n "$APK_PATH" ]]; then
  if [[ ! -f "$APK_PATH" ]]; then
    echo "ERROR: APK not found at $APK_PATH" >&2
    exit 1
  fi
  echo "[3/6] Installing verification APK: $APK_PATH ..."
  "${ADB[@]}" install -r -t "$APK_PATH"
else
  echo "[3/6] Skipping APK installation (expecting ${APP_ID} already installed)..."
fi

# Clear old logcat and remove stale report before launching
"${ADB[@]}" logcat -c || true
REMOTE_DIR="/sdcard/Android/data/${APP_ID}/files"
REMOTE_REPORT="${REMOTE_DIR}/strata-physical-verify-report.json"
REMOTE_PAIRING="${REMOTE_DIR}/strata-two-device-pairing.json"
"${ADB[@]}" shell rm -f "$REMOTE_REPORT" "$REMOTE_PAIRING" >/dev/null 2>&1 || true

# 4. Launch PhysicalVerificationActivity with auto_run enabled
echo "[4/6] Launching ${ACTIVITY_COMPONENT} (auto_run=true, export_pairing_file=${TWO_DEVICE})..."
"${ADB[@]}" shell am start -W -n "$ACTIVITY_COMPONENT" \
  --es concentrator_url "$CONCENTRATOR_URL" \
  --ez auto_run true \
  --ez export_pairing_file "$TWO_DEVICE"

echo "  Waiting up to ${TIMEOUT_SEC}s for on-device baseline verification report..."
START_TS="$(date +%s)"
REPORT_READY="false"
while [[ $(( $(date +%s) - START_TS )) -lt "$TIMEOUT_SEC" ]]; do
  if "${ADB[@]}" logcat -d -s StrataVerify:I | grep -q "VERIFICATION_REPORT_WRITTEN"; then
    REPORT_READY="true"
    break
  fi
  sleep 2
done

# Capture sanitized logcat (strip any Bearer tokens or secret fields defensively)
"${ADB[@]}" logcat -d -s StrataVerify:V StrataDualLink:V StrataVpnService:V AndroidRuntime:E \
  | sed -E 's/Bearer [A-Za-z0-9._-]+/Bearer [REDACTED]/g; s/"token"[[:space:]]*:[[:space:]]*"[^"]+"/"token":"[REDACTED]"/g' \
  > "${DIAG_DIR}/logcat-strata-verify.txt" 2>&1 || true

"${ADB[@]}" shell ip addr > "${DIAG_DIR}/ip-addr-post.txt" 2>&1 || true

if [[ "$REPORT_READY" != "true" ]]; then
  echo "WARNING: Timed out waiting for VERIFICATION_REPORT_WRITTEN; attempting report pull anyway..." >&2
fi

LOCAL_D1_REPORT="${OUT_DIR}/strata-physical-verify-report.json"
if ! "${ADB[@]}" pull "$REMOTE_REPORT" "$LOCAL_D1_REPORT" >/dev/null 2>&1; then
  echo "ERROR: Could not pull ${REMOTE_REPORT}. Inspect ${DIAG_DIR}/logcat-strata-verify.txt" >&2
  exit 1
fi
echo "  Pulled Device 1 report -> ${LOCAL_D1_REPORT}"

# 5. Optional Two-Device Verification (Strata Device 1 -> Transport -> SemantLink Device 2)
LOCAL_D2_REPORT=""
if [[ "$TWO_DEVICE" == "true" ]]; then
  echo "[5/6] Running Two-Device Verification Mode (Device 2 receiver joining Device 1 CID)..."
  TMP_PAIRING="$(mktemp /tmp/strata-pairing-XXXXXX.json)"
  chmod 600 "$TMP_PAIRING"
  if "${ADB[@]}" pull "$REMOTE_PAIRING" "$TMP_PAIRING" >/dev/null 2>&1; then
    LOCAL_D2_REPORT="${OUT_DIR}/device2-receiver-report.json"
    D2_PROVENANCE="physical_device"
    if [[ "${PROP_QEMU:-0}" == "1" ]]; then
      D2_PROVENANCE="ci_emulator"
    fi
    node scripts/verification/two-device-receiver.ts \
      --pairing-file "$TMP_PAIRING" \
      --expected-digests-file "$LOCAL_D1_REPORT" \
      --provenance "$D2_PROVENANCE" \
      --timeout-ms 12000 \
      --out "$LOCAL_D2_REPORT"
    # Clean up on-device pairing file after Device 2 finishes so no token remains on storage
    "${ADB[@]}" shell rm -f "$REMOTE_PAIRING" >/dev/null 2>&1 || true
  else
    echo "WARNING: Pairing file not found on device; skipping Device 2 receiver step." >&2
  fi
else
  echo "[5/6] Two-Device mode not requested (--two-device omitted); skipping Device 2 step."
fi

# 6. Generate canonical machine-readable JSON + human-readable Markdown summary
echo "[6/6] Generating canonical verification report & summary..."
GEN_ARGS=(
  scripts/verification/generate-report.ts
  --device1 "$LOCAL_D1_REPORT"
  --adb-props "${OUT_DIR}/adb-device-props.json"
  --out-json "${OUT_DIR}/verification-report.json"
  --out-md "${OUT_DIR}/verification-summary.md"
)
if [[ -n "$LOCAL_D2_REPORT" && -f "$LOCAL_D2_REPORT" ]]; then
  GEN_ARGS+=(--device2 "$LOCAL_D2_REPORT")
fi
if [[ -n "$CI_CHECKS" ]]; then
  GEN_ARGS+=(--ci-checks "$CI_CHECKS")
fi

node "${GEN_ARGS[@]}"

echo ""
echo "Done! Review:"
echo "  JSON    : ${OUT_DIR}/verification-report.json"
echo "  Summary : ${OUT_DIR}/verification-summary.md"
echo "  ADB Logs: ${DIAG_DIR}/"
