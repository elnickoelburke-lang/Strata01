package io.strata.duallink

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.ViewGroup
import android.text.InputType
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Dedicated Android Physical-Device Verification Harness Activity (`app-verify.apk`).
 *
 * Supports both:
 * 1. Interactive volunteer/engineer physical testing on a real handset (Wi-Fi + 5G + NTN,
 *    Contract v1.1.0 SL/SD/SA/SE burst, Two-Device pairing for SemantLink Device 2,
 *    mid-stream Wi-Fi drop failover drill, and VpnService consent audit).
 * 2. Zero-cost ADB automation via launch extras:
 *    `adb shell am start -n io.strata.duallink.verify/io.strata.duallink.PhysicalVerificationActivity \
 *       --es concentrator_url "https://..." --ez auto_run true --ez export_pairing_file true`
 */
class PhysicalVerificationActivity : Activity(), StrataDualLinkController.EventListener {
    companion object {
        private const val VPN_VERIFY_REQ_CODE = 8901
        const val EXTRA_CONCENTRATOR_URL = "concentrator_url"
        const val EXTRA_AUTO_RUN = "auto_run"
        const val EXTRA_EXPORT_PAIRING = "export_pairing_file"
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private lateinit var controller: StrataDualLinkController
    private lateinit var runner: PhysicalVerificationRunner

    private lateinit var hardwareBanner: TextView
    private lateinit var radioView: TextView
    private lateinit var urlInput: EditText
    private lateinit var udpHostInput: EditText
    private lateinit var udpPortInput: EditText
    private lateinit var logView: TextView
    private var vpnAuditPending = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        controller = StrataDualLinkController.getInstance(this)
        controller.ensureRadioMonitoringStarted()
        runner = PhysicalVerificationRunner(this, controller)

        val initialUrl = intent?.getStringExtra(EXTRA_CONCENTRATOR_URL)?.takeIf { it.isNotBlank() }
            ?: controller.httpBaseUrl

        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#07090E"))
        }
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(40, 56, 40, 56)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }
        scroll.addView(col)

        val title = TextView(this).apply {
            text = "Strata + SemantLink Physical Verification"
            textSize = 20f
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#F8FAFC"))
        }
        val isEmu = runner.isLikelyEmulator()
        hardwareBanner = TextView(this).apply {
            text = "Device: ${Build.MANUFACTURER} ${Build.MODEL} (Android ${Build.VERSION.RELEASE}, API ${Build.VERSION.SDK_INT})\n" +
                "Provenance Classification: ${if (isEmu) "EMULATOR (NOT PHYSICAL HARDWARE)" else "GENUINE PHYSICAL DEVICE CANDIDATE"}"
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(if (isEmu) Color.parseColor("#FBBF24") else Color.parseColor("#34D399"))
            setBackgroundColor(Color.parseColor("#0B1019"))
            setPadding(24, 20, 24, 20)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 16 }
        }
        radioView = TextView(this).apply {
            text = "Waiting for physical radio status..."
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#22D3EE"))
            setBackgroundColor(Color.parseColor("#0B1019"))
            setPadding(24, 20, 24, 20)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 12 }
        }

        urlInput = EditText(this).apply {
            hint = "Strata Concentrator URL"
            setText(initialUrl)
            setTextColor(Color.parseColor("#F8FAFC"))
            setHintTextColor(Color.parseColor("#64748B"))
            setBackgroundColor(Color.parseColor("#0F172A"))
            setPadding(24, 18, 24, 18)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 14 }
        }

        udpHostInput = EditText(this).apply {
            hint = "Direct UDP Host (public VPS/Linux; required for TUN test)"
            setText(if (isEmu) controller.udpHost else "")
            setTextColor(Color.parseColor("#F8FAFC"))
            setHintTextColor(Color.parseColor("#64748B"))
            setBackgroundColor(Color.parseColor("#0F172A"))
            setPadding(24, 18, 24, 18)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 10 }
        }
        udpPortInput = EditText(this).apply {
            hint = "Direct UDP Port"
            inputType = InputType.TYPE_CLASS_NUMBER
            setText(controller.udpPort.toString())
            setTextColor(Color.parseColor("#F8FAFC"))
            setHintTextColor(Color.parseColor("#64748B"))
            setBackgroundColor(Color.parseColor("#0F172A"))
            setPadding(24, 18, 24, 18)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 10 }
        }

        val btnRunBaseline = makeBtn("1. Run Dual-Radio + P-384 + Contract v1.1.0 Suite", primary = true) {
            runBaselineSuite(exportPairing = true)
        }
        val btnCopyPairing = makeBtn("2. Copy Two-Device Pairing (for SemantLink Device 2)", primary = false) {
            copyPairingForDevice2()
        }
        val btnFailover = makeBtn("3. Run 25s Physical Wi-Fi Drop Failover Drill", primary = true) {
            runFailoverDrill()
        }
        val btnVpnCheck = makeBtn("4. Audit Android VpnService Consent / Safe Fallback", primary = false) {
            auditVpnConsent()
        }
        val btnOpenMainApp = makeBtn("Open Unified Strata01 WebView Host", primary = false) {
            startActivity(Intent(this, MainActivity::class.java))
        }

        logView = TextView(this).apply {
            text = "Ready. Ensure BOTH Wi-Fi and 5G/LTE Mobile Data are enabled before Step 1."
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#CBD5E1"))
            setBackgroundColor(Color.parseColor("#0B1019"))
            setPadding(24, 20, 24, 20)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 16 }
        }

        col.addView(title)
        col.addView(hardwareBanner)
        col.addView(radioView)
        col.addView(urlInput)
        col.addView(udpHostInput)
        col.addView(udpPortInput)
        col.addView(btnRunBaseline)
        col.addView(btnCopyPairing)
        col.addView(btnFailover)
        col.addView(btnVpnCheck)
        col.addView(btnOpenMainApp)
        col.addView(logView)
        setContentView(scroll)

        controller.addListener(this)
        renderRadios(controller.buildStateJson())

        if (intent?.getBooleanExtra(EXTRA_AUTO_RUN, false) == true) {
            val exportPairing = intent.getBooleanExtra(EXTRA_EXPORT_PAIRING, false)
            runBaselineSuite(exportPairing)
        }
    }

    private fun runBaselineSuite(exportPairing: Boolean) {
        val url = urlInput.text.toString().trim()
        appendLog("Starting baseline verification against $url ...")
        scope.launch {
            runCatching {
                val reportFile = runner.runBaselineVerification(
                    concentratorUrl = url,
                    streamId = StrataWire.DEFAULT_SEMANTIC_STREAM_ID,
                    exportPairingFile = exportPairing,
                ) { msg ->
                    runOnUiThread { appendLog(msg) }
                }
                withContext(Dispatchers.Main) {
                    appendLog("DONE. JSON report saved: ${reportFile.absolutePath}")
                    appendLog("Pull via USB: adb pull ${reportFile.absolutePath} ./device1-report.json")
                }
            }.onFailure { err ->
                withContext(Dispatchers.Main) {
                    appendLog("ERROR: ${err.message}")
                }
            }
        }
    }

    private fun copyPairingForDevice2() {
        val creds = controller.engine.session
        if (creds == null) {
            appendLog("Run Step 1 first to establish a session CID before pairing Device 2.")
            return
        }
        val pairingJson = JSONObject().apply {
            put("concentratorUrl", urlInput.text.toString().trim())
            put("cid", creds.cidHex)
            put("token", creds.token)
            put("streamId", StrataWire.DEFAULT_SEMANTIC_STREAM_ID)
        }.toString()
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("Strata Two-Device Pairing", pairingJson))
        appendLog("Copied Two-Device Pairing JSON (CID=${creds.cidHex.take(8)}…, streamId=2) to clipboard for Device 2.")
    }

    private fun runFailoverDrill() {
        val url = urlInput.text.toString().trim()
        scope.launch {
            runCatching {
                val file = runner.runPhysicalFailoverDrill(
                    concentratorUrl = url,
                    streamId = StrataWire.DEFAULT_SEMANTIC_STREAM_ID,
                    durationSeconds = 25,
                ) { msg ->
                    runOnUiThread { appendLog(msg) }
                }
                withContext(Dispatchers.Main) {
                    appendLog("Failover drill complete -> ${file.name}")
                }
            }.onFailure { err ->
                withContext(Dispatchers.Main) { appendLog("Failover error: ${err.message}") }
            }
        }
    }

    private fun auditVpnConsent() {
        if (controller.vpnState == "active") {
            runner.recordVpnAudit(
                outcome = "granted",
                tunEstablished = true,
                safeFallbackVerified = false,
                detail = "StrataVpnService is already active; its TUN interface was established successfully.",
            )
            appendLog("VPN service is already active; confirmed the established TUN interface.")
            return
        }
        val prep = VpnService.prepare(this)
        if (prep != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(prep, VPN_VERIFY_REQ_CODE)
        } else {
            startVpnAuditTunnel()
        }
    }

    private fun startVpnAuditTunnel() {
        val httpUrl = urlInput.text.toString().trim()
        val udpHost = udpHostInput.text.toString().trim()
        val udpPort = udpPortInput.text.toString().trim().toIntOrNull()
        if (httpUrl.isBlank()) {
            runner.recordVpnAudit("granted", false, false, "VPN consent is granted, but no concentrator URL is configured.")
            appendLog("VPN consent is granted, but a concentrator URL is required to establish the leased TUN.")
            return
        }
        if (udpHost.isBlank() || udpPort == null || udpPort !in 1..65535) {
            runner.recordVpnAudit("granted", false, false, "A reachable direct UDP host and valid port are required to establish the TUN.")
            appendLog("Enter the public direct UDP host and a valid port before running the TUN audit.")
            return
        }
        if (!runner.isLikelyEmulator() && udpHost == "10.0.2.2") {
            runner.recordVpnAudit("granted", false, false, "10.0.2.2 is the Android emulator host alias, not a physical-device concentrator address.")
            appendLog("10.0.2.2 is emulator-only. Enter the public UDP host for the physical-device test.")
            return
        }
        runCatching { controller.syncSession(httpUrl, null, null, udpHost, udpPort, null) }.onFailure { err ->
            runner.recordVpnAudit("granted", false, false, "Invalid concentrator URL: ${err.message}")
            appendLog("VPN audit could not start: ${err.message}")
            return
        }

        vpnAuditPending = true
        val serviceIntent = Intent(this, StrataVpnService::class.java).apply {
            action = StrataVpnService.ACTION_START
            putExtra(StrataVpnService.EXTRA_HTTP_URL, httpUrl)
            putExtra(StrataVpnService.EXTRA_UDP_HOST, udpHost)
            putExtra(StrataVpnService.EXTRA_UDP_PORT, udpPort)
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(serviceIntent)
            } else {
                startService(serviceIntent)
            }
        }.onFailure { err ->
            vpnAuditPending = false
            runner.recordVpnAudit("granted", false, false, "VPN service failed to start: ${err.message}")
            appendLog("VPN service failed to start: ${err.message}")
            return
        }

        appendLog("VPN consent granted. Starting StrataVpnService and waiting for Android TUN establishment...")
        scope.launch {
            delay(30_000)
            if (vpnAuditPending) {
                vpnAuditPending = false
                runner.recordVpnAudit(
                    outcome = "granted",
                    tunEstablished = false,
                    safeFallbackVerified = false,
                    detail = "VPN service did not report an active TUN interface within 30 seconds.",
                )
                appendLog("VPN audit timed out: no active TUN interface was confirmed.")
            }
        }
    }

    @Deprecated("Standard VpnService.prepare callback")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_VERIFY_REQ_CODE) {
            if (resultCode == RESULT_OK) {
                controller.notifyVpnPermissionGranted()
                startVpnAuditTunnel()
            } else {
                controller.notifyVpnPermissionDenied()
                appendLog("VPN consent denied. Probing HTTPS Dual-Radio to verify the fallback...")
                controller.probeRadios { result ->
                    runOnUiThread {
                        val probeSucceeded = result.getOrNull()?.optBoolean("ok") == true
                        val fallbackVerified =
                            probeSucceeded &&
                            controller.connectionState in setOf("connected", "degraded") &&
                            controller.radioManager.activeSlots().isNotEmpty()
                        runner.recordVpnAudit(
                            outcome = "denied",
                            tunEstablished = false,
                            safeFallbackVerified = fallbackVerified,
                            detail = if (fallbackVerified) {
                                "User declined VpnService consent; a fresh HTTPS Dual-Radio probe succeeded and at least one radio remains active."
                            } else {
                                "User declined VpnService consent, but the post-denial HTTPS Dual-Radio probe did not establish a usable fallback."
                            },
                        )
                        appendLog(
                            if (fallbackVerified) {
                                "VPN consent DENIED — post-denial HTTPS Dual-Radio fallback confirmed."
                            } else {
                                "VPN consent DENIED — HTTPS Dual-Radio fallback probe failed; PH-6 not passed."
                            }
                        )
                    }
                }
            }
        }
    }

    override fun onBridgeEvent(eventType: String, payload: JSONObject) {
        if (eventType == "state_changed" || eventType == "radio_changed") {
            runOnUiThread { renderRadios(payload) }
        }
        if (eventType == "vpn_changed") {
            runOnUiThread {
                if (vpnAuditPending) {
                    when (payload.optString("vpnState")) {
                        "active" -> {
                            vpnAuditPending = false
                            runner.recordVpnAudit(
                                outcome = "granted",
                                tunEstablished = true,
                                safeFallbackVerified = false,
                                detail = "StrataVpnService reached active after Android VpnService.Builder.establish() returned a TUN descriptor.",
                            )
                            appendLog("VPN TUN ESTABLISHED — confirmed by StrataVpnService active state.")
                        }
                        "error" -> {
                            vpnAuditPending = false
                            val detail = payload.optJSONObject("lastError")?.optString("message")?.takeIf { it.isNotBlank() } ?: "StrataVpnService failed before TUN establishment."
                            runner.recordVpnAudit(
                                outcome = "granted",
                                tunEstablished = false,
                                safeFallbackVerified = false,
                                detail = detail,
                            )
                            appendLog("VPN TUN NOT ESTABLISHED: $detail")
                        }
                    }
                }
            }
        }
    }

    private fun renderRadios(state: JSONObject) {
        val arr = state.optJSONArray("radios") ?: return
        val lines = mutableListOf<String>()
        for (i in 0 until arr.length()) {
            val r = arr.getJSONObject(i)
            val avail = if (r.optBoolean("available")) "ONLINE" else "OFFLINE"
            val rtt = if (!r.isNull("rttMs")) String.format("%.1fms", r.optDouble("rttMs")) else "--"
            val ip = if (!r.isNull("observedIp")) " | ${r.optString("observedIp")}" else ""
            lines.add("Slot ${r.optInt("slot")} [${r.optString("label")}]: $avail | $rtt$ip")
        }
        radioView.text = lines.joinToString("\n")
    }

    private fun makeBtn(label: String, primary: Boolean, onClick: () -> Unit): Button = Button(this).apply {
        text = label
        setTextColor(if (primary) Color.parseColor("#07090E") else Color.parseColor("#E2E8F0"))
        setBackgroundColor(if (primary) Color.parseColor("#22D3EE") else Color.parseColor("#1E293B"))
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = 12 }
    }

    private fun appendLog(line: String) {
        logView.text = "${logView.text}\n$line"
    }

    override fun onDestroy() {
        controller.removeListener(this)
        scope.cancel()
        super.onDestroy()
    }
}
