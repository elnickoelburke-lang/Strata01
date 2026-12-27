package io.strata.duallink

import android.content.Context
import android.os.Build
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/**
 * Automated on-device verification runner for Strata01 + SemantLink v2 (Contract v1.1.0).
 *
 * Reuses the single authoritative [StrataDualLinkController] without duplicating any
 * wire codec, FEC, P-384, or radio-pinning implementation.
 *
 * Security notes:
 * - Never writes Bearer session tokens into `strata-physical-verify-report.json` or public logcat.
 * - Strictly distinguishes genuine physical devices from Android Emulators.
 */
class PhysicalVerificationRunner(
    private val context: Context,
    private val controller: StrataDualLinkController,
) {
    companion object {
        const val TAG = "StrataVerify"
        const val REPORT_FILENAME = "strata-physical-verify-report.json"
        const val PAIRING_FILENAME = "strata-two-device-pairing.json"
        const val VERIFICATION_SCHEMA_VERSION = "1.0.0"
    }

    data class FailoverState(
        var executed: Boolean = false,
        var wifiDroppedMidStream: Boolean = false,
        var survivedOnCellular: Boolean = false,
        var recoveredWhenWifiReturned: Boolean = false,
        var detail: String = "Not executed yet",
    )

    data class VpnAuditState(
        var attempted: Boolean = false,
        var consentOutcome: String = "not_attempted", // granted | denied | not_attempted | error
        var tunEstablished: Boolean = false,
        var safeFallbackVerified: Boolean = false,
        var detail: String = "Not attempted yet",
    )

    private val distinctIps = linkedSetOf<String>()
    private val quantBitsObserved = linkedSetOf<Int>()
    private val frameDigests = mutableListOf<String>()
    private var slCount = 0
    private var sdCount = 0
    private var saCount = 0
    private var seCount = 0
    private var ackedCount = 0
    val failoverState = FailoverState()
    val vpnAuditState = VpnAuditState()

    fun isLikelyEmulator(): Boolean {
        val combined = listOf(
            Build.FINGERPRINT,
            Build.MODEL,
            Build.MANUFACTURER,
            Build.BRAND,
            Build.DEVICE,
            Build.PRODUCT,
            Build.HARDWARE,
        ).joinToString(" ").lowercase(Locale.US)
        val markers = listOf(
            "generic",
            "unknown",
            "goldfish",
            "ranchu",
            "sdk_gphone",
            "emulator",
            "android sdk built for",
            "cuttlefish",
            "genymotion",
            "vbox",
        )
        return markers.any { combined.contains(it) }
    }

    suspend fun runBaselineVerification(
        concentratorUrl: String,
        streamId: Int = StrataWire.DEFAULT_SEMANTIC_STREAM_ID,
        exportPairingFile: Boolean = false,
        onLog: (String) -> Unit,
    ): File = withContext(Dispatchers.IO) {
        val cleanUrl = controller.validateConcentratorUrl(concentratorUrl)
        controller.syncSession(cleanUrl, null, null)
        controller.ensureRadioMonitoringStarted()
        // Brief settle window for OS ConnectivityManager callbacks
        delay(800L)

        onLog("Step 1/4: Enumerating physical radios (${controller.radioManager.activeSlots().size} active)...")
        val (probes, epochKeys) = controller.engine.probeRadiosAndHandshakeHttps(cleanUrl)
        for (p in probes) {
            if (p.ok && p.observedIp.isNotBlank() && p.observedIp != "unknown" && p.observedIp != "err") {
                distinctIps.add(p.observedIp)
            }
            onLog(
                if (p.ok) {
                    "  Probe Slot ${p.slot}: OK ${String.format(Locale.US, "%.1fms", p.rttMs)} (IP=${p.observedIp})"
                } else {
                    "  Probe Slot ${p.slot}: FAIL"
                },
            )
        }
        onLog("Step 2/4: Mutual P-384 Epoch ${epochKeys.epoch} verified (fp=${epochKeys.keyFingerprint})")

        if (exportPairingFile) {
            writeTwoDevicePairingFile(cleanUrl, streamId)
            onLog("  Exported app-private Two-Device pairing file for Device 2 receiver")
        }

        // Step 3: Genuine SemantLink v2 Contract v1.1.0 frames (SL, SD, SA, 32B SE v1)
        onLog("Step 3/4: Streaming Contract v1.1.0 SL/SD/SA/SE v1 frames on streamId=$streamId...")
        val slFrame = buildCanonicalSlKeyframe()
        val sdFrame = buildCanonicalSdDelta()
        val saFrame = buildCanonicalSaAudio()
        val seFrame = buildCanonicalSeV1Envelope()

        val burst = listOf(
            Triple("SL", slFrame, true),
            Triple("SD", sdFrame, false),
            Triple("SA", saFrame, false),
            Triple("SE", seFrame, true),
        )

        for ((label, bytes, isKeyframe) in burst) {
            val summary = controller.engine.sendSemanticFrameOverHttps(
                httpBaseUrl = cleanUrl,
                payload = bytes,
                streamId = streamId,
                forceKeyframeFlag = isKeyframe,
            )
            when (label) {
                "SL" -> slCount++
                "SD" -> sdCount++
                "SA" -> saCount++
                "SE" -> seCount++
            }
            if (summary.acksReceived > 0) ackedCount++
            quantBitsObserved.add(summary.recommendedQuantBits)
            frameDigests.add(sha256Hex(bytes))
            onLog(
                "  Sent $label (${bytes.size}B) -> paths=${summary.pathsUsed} acks=${summary.acksReceived} quant=${summary.recommendedQuantBits}b",
            )
        }

        onLog("Step 4/4: Writing machine-readable verification JSON report...")
        val outFile = writeReportJson(cleanUrl, streamId)
        Log.i(TAG, "VERIFICATION_REPORT_WRITTEN path=${outFile.absolutePath} cid=${controller.engine.session?.cidHex ?: "none"}")
        outFile
    }

    /**
     * Runs a guided physical Wi-Fi drop -> Cellular survival -> Wi-Fi recovery drill.
     * Tester toggles Wi-Fi OFF during the active window, then turns Wi-Fi back ON.
     */
    suspend fun runPhysicalFailoverDrill(
        concentratorUrl: String,
        streamId: Int = StrataWire.DEFAULT_SEMANTIC_STREAM_ID,
        durationSeconds: Int = 25,
        onLog: (String) -> Unit,
    ): File = withContext(Dispatchers.IO) {
        val cleanUrl = controller.validateConcentratorUrl(concentratorUrl)
        failoverState.executed = true
        failoverState.detail = "Monitoring physical radio transitions for ${durationSeconds}s..."
        onLog("FAILOVER DRILL: Toggle Wi-Fi OFF now, wait 5s for 5G/LTE frames, then toggle Wi-Fi back ON!")

        var sawInitialWifi = controller.radioManager.activeSlots().contains(0)
        var droppedWifi = false
        var sentWhileWifiDownOnCell = false
        var recoveredWifi = false

        repeat(durationSeconds) { tick ->
            val slots = controller.radioManager.activeSlots()
            val hasWifi = slots.contains(0)
            val hasCell = slots.contains(1)
            val quant = StrataWire.computeRecommendedQuantBits(slots.size)
            quantBitsObserved.add(quant)

            if (hasWifi && !droppedWifi) sawInitialWifi = true
            if (sawInitialWifi && !hasWifi) {
                if (!droppedWifi) {
                    droppedWifi = true
                    onLog("  [t=${tick}s] Detected physical Wi-Fi DROP! Continuing on slots=$slots (${quant}-bit)")
                }
            }
            if (droppedWifi && !hasWifi && hasCell) {
                val res = runCatching {
                    controller.engine.sendSemanticFrameOverHttps(
                        httpBaseUrl = cleanUrl,
                        payload = buildCanonicalSaAudio(seqTag = tick),
                        streamId = streamId,
                        forceKeyframeFlag = false,
                    )
                }.getOrNull()
                if (res != null && res.acksReceived > 0 && res.pathsUsed.contains(1)) {
                    sentWhileWifiDownOnCell = true
                    saCount++
                    ackedCount++
                    onLog("  [t=${tick}s] SURVIVED on Cellular Slot 1 (acks=${res.acksReceived}, quant=${res.recommendedQuantBits}b)")
                }
            }
            if (droppedWifi && hasWifi) {
                if (!recoveredWifi) {
                    recoveredWifi = true
                    onLog("  [t=${tick}s] Physical Wi-Fi RESTORED! Dual-radio active (slots=$slots, ${quant}-bit)")
                    runCatching {
                        val res = controller.engine.sendSemanticFrameOverHttps(
                            httpBaseUrl = cleanUrl,
                            payload = buildCanonicalSlKeyframe(seqTag = tick),
                            streamId = streamId,
                            forceKeyframeFlag = true,
                        )
                        if (res.acksReceived > 0) {
                            slCount++
                            ackedCount++
                        }
                    }
                }
            }
            delay(1000L)
        }

        failoverState.wifiDroppedMidStream = droppedWifi
        failoverState.survivedOnCellular = sentWhileWifiDownOnCell
        failoverState.recoveredWhenWifiReturned = recoveredWifi
        failoverState.detail =
            "droppedWifi=$droppedWifi, survivedOnCellular=$sentWhileWifiDownOnCell, recoveredWifi=$recoveredWifi, handoffs=${controller.radioManager.handoffCount()}"

        val outFile = writeReportJson(cleanUrl, streamId)
        Log.i(TAG, "FAILOVER_DRILL_COMPLETE ${failoverState.detail}")
        outFile
    }

    fun recordVpnAudit(outcome: String, tunEstablished: Boolean, safeFallbackVerified: Boolean, detail: String) {
        vpnAuditState.attempted = true
        vpnAuditState.consentOutcome = outcome
        vpnAuditState.tunEstablished = tunEstablished
        vpnAuditState.safeFallbackVerified = safeFallbackVerified
        vpnAuditState.detail = detail
        writeReportJson(controller.httpBaseUrl, StrataWire.DEFAULT_SEMANTIC_STREAM_ID)
    }

    /**
     * Writes an app-private pairing file (`strata-two-device-pairing.json`) readable only by the
     * app or local USB ADB tester for launching Device 2 (`two-device-receiver.ts`).
     */
    fun writeTwoDevicePairingFile(concentratorUrl: String, streamId: Int): File {
        val creds = controller.engine.session ?: throw IllegalStateException("Session not initialized")
        val dir = context.getExternalFilesDir(null) ?: context.filesDir
        val file = File(dir, PAIRING_FILENAME)
        val json = JSONObject().apply {
            put("concentratorUrl", concentratorUrl)
            put("cid", creds.cidHex)
            put("token", creds.token)
            put("streamId", streamId)
            put("createdAtIso", isoNow())
        }
        file.writeText(json.toString(2))
        return file
    }

    fun writeReportJson(concentratorUrl: String, streamId: Int): File {
        val dir = context.getExternalFilesDir(null) ?: context.filesDir
        val file = File(dir, REPORT_FILENAME)
        val emulator = isLikelyEmulator()
        val radiosSnap = controller.radioManager.getSnapshot()
        val radiosArr = JSONArray()
        for (slot in listOf(0, 1, 2)) {
            val st = radiosSnap[slot] ?: DualRadioManager.RadioStatus(slot, "Slot $slot", false)
            radiosArr.put(
                JSONObject().apply {
                    put("slot", st.slot)
                    put("label", st.label)
                    put("available", st.available)
                    put("rttMs", st.rttMs ?: JSONObject.NULL)
                    put("observedIp", st.observedIp ?: JSONObject.NULL)
                },
            )
        }

        val report = JSONObject().apply {
            put("schemaVersion", VERIFICATION_SCHEMA_VERSION)
            put("contractVersion", StrataDualLinkController.CONTRACT_VERSION)
            put("appId", context.packageName)
            put("appVersion", "0.5.0-verify")
            put("claimedProvenance", if (emulator) "emulator" else "physical_device")
            put("capturedAtIso", isoNow())
            put("concentratorUrl", concentratorUrl)
            put("cid", controller.engine.session?.cidHex ?: JSONObject.NULL)
            put("p384Epoch", controller.engine.p384.currentKeys?.epoch ?: JSONObject.NULL)
            put("p384KeyFp", controller.engine.p384.currentKeys?.keyFingerprint ?: JSONObject.NULL)
            put(
                "device",
                JSONObject().apply {
                    put("manufacturer", Build.MANUFACTURER ?: "unknown")
                    put("model", Build.MODEL ?: "unknown")
                    put("brand", Build.BRAND ?: "unknown")
                    put("device", Build.DEVICE ?: "unknown")
                    put("hardware", Build.HARDWARE ?: "unknown")
                    put("product", Build.PRODUCT ?: "unknown")
                    put("fingerprint", Build.FINGERPRINT ?: "unknown")
                    put("androidRelease", Build.VERSION.RELEASE ?: "unknown")
                    put("apiLevel", Build.VERSION.SDK_INT)
                },
            )
            put("radios", radiosArr)
            put("distinctObservedIps", JSONArray(distinctIps.toList()))
            put("handoffCount", controller.radioManager.handoffCount())
            put("quantBitsObserved", JSONArray(quantBitsObserved.toList()))
            put(
                "semanticFramesSent",
                JSONObject().apply {
                    put("streamId", streamId)
                    put("slCount", slCount)
                    put("sdCount", sdCount)
                    put("saCount", saCount)
                    put("seCount", seCount)
                    put("ackedCount", ackedCount)
                    put("frameDigestsSha256", JSONArray(frameDigests))
                },
            )
            put(
                "failoverDrill",
                JSONObject().apply {
                    put("executed", failoverState.executed)
                    put("wifiDroppedMidStream", failoverState.wifiDroppedMidStream)
                    put("survivedOnCellular", failoverState.survivedOnCellular)
                    put("recoveredWhenWifiReturned", failoverState.recoveredWhenWifiReturned)
                    put("detail", failoverState.detail)
                },
            )
            put(
                "vpnCheck",
                JSONObject().apply {
                    put("attempted", vpnAuditState.attempted)
                    put("consentOutcome", vpnAuditState.consentOutcome)
                    put("tunEstablished", vpnAuditState.tunEstablished)
                    put("safeFallbackVerified", vpnAuditState.safeFallbackVerified)
                    put("detail", vpnAuditState.detail)
                },
            )
        }

        file.writeText(report.toString(2))
        return file
    }

    private fun buildCanonicalSlKeyframe(seqTag: Int = 1): ByteArray =
        byteArrayOf('S'.code.toByte(), 'L'.code.toByte(), 2, 16, (seqTag and 0xFF).toByte()) +
            ByteArray(387) { ((it * 7 + seqTag) and 0xFF).toByte() }

    private fun buildCanonicalSdDelta(seqTag: Int = 2): ByteArray =
        byteArrayOf('S'.code.toByte(), 'D'.code.toByte(), 2, 12, (seqTag and 0xFF).toByte()) +
            ByteArray(123) { ((it * 11 + seqTag) and 0xFF).toByte() }

    private fun buildCanonicalSaAudio(seqTag: Int = 3): ByteArray =
        byteArrayOf('S'.code.toByte(), 'A'.code.toByte(), 2, 8, (seqTag and 0xFF).toByte()) +
            ByteArray(91) { ((it * 5 + seqTag) and 0xFF).toByte() }

    /** Builds a valid 32-byte SE v1 envelope header + ciphertext bytes (zero double-AEAD on Strata). */
    private fun buildCanonicalSeV1Envelope(): ByteArray {
        val header = ByteArray(StrataWire.SE_V1_HEADER_BYTES)
        header[0] = 'S'.code.toByte()
        header[1] = 'E'.code.toByte()
        header[2] = 0x01 // SE v1
        header[3] = 0x01 // AES-256-GCM suite
        for (i in 4 until 32) header[i] = ((i * 19 + 3) and 0xFF).toByte()
        val ciphertext = ByteArray(64) { ((it * 29 + 17) and 0xFF).toByte() }
        return header + ciphertext
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun isoNow(): String {
        val fmt = SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'", Locale.US)
        fmt.timeZone = TimeZone.getTimeZone("UTC")
        return fmt.format(Date())
    }
}
