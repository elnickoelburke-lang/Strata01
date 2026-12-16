package io.strata.duallink

import android.app.Activity
import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.VpnService
import android.os.Bundle
import android.view.ViewGroup
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Field Control Activity for Strata + SemantLink Android Dual-Radio Prototype.
 *
 * - Holds live simultaneous Android OS handles to Wi-Fi (Slot 0), 5G/LTE (Slot 1), and Satellite NTN (Slot 2).
 * - Defaults to HTTPS Dual-Radio Bonding pinned to physical Wi-Fi + 5G radios so it works out of the box
 *   against your live Cloud Run / AI Studio Shared App URL with zero VPS setup.
 * - Also supports switching to Direct UDP :3001 + full two-way `StrataVpnService` TUN against a Linux/VPS host.
 */
class MainActivity : Activity() {
    companion object {
        private const val VPN_REQ_CODE = 8801
        private const val DEFAULT_HTTPS_URL =
            "https://ais-pre-mcoqztgjfq6nqik5n6uhzl-569423774740.asia-southeast1.run.app"
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private lateinit var radioManager: DualRadioManager
    private lateinit var engine: StrataBondingEngine

    private lateinit var httpUrlInput: EditText
    private lateinit var udpHostInput: EditText
    private lateinit var udpPortInput: EditText
    private lateinit var modeBtn: Button
    private lateinit var radioStatusView: TextView
    private lateinit var logView: TextView

    private var useHttpsDualRadio: Boolean = true

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val root = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#07090E"))
        }
        val col = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 64, 48, 64)
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }
        root.addView(col)

        val title = TextView(this).apply {
            text = "Strata Dual-Link Field Agent"
            textSize = 22f
            setTypeface(Typeface.DEFAULT_BOLD)
            setTextColor(Color.parseColor("#F8FAFC"))
        }
        val subtitle = TextView(this).apply {
            text = "STRA v1 · ECDH/ECDSA P-384 · AES-256-GCM · Wi-Fi + 5G + Satellite NTN"
            textSize = 12f
            setTextColor(Color.parseColor("#94A3B8"))
            setPadding(0, 8, 0, 24)
        }
        col.addView(title)
        col.addView(subtitle)

        radioStatusView = TextView(this).apply {
            text = "Initializing physical radio monitors..."
            textSize = 12.5f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#22D3EE"))
            setBackgroundColor(Color.parseColor("#0B1019"))
            setPadding(28, 24, 28, 24)
        }
        col.addView(radioStatusView)

        httpUrlInput = makeInput("Concentrator HTTPS / HTTP URL", DEFAULT_HTTPS_URL)
        udpHostInput = makeInput("Direct UDP Host (for VPS/Linux mode)", "10.0.2.2")
        udpPortInput = makeInput("Direct UDP Port", "3001")
        col.addView(httpUrlInput)
        col.addView(udpHostInput)
        col.addView(udpPortInput)

        modeBtn = makeSecondaryButton("Mode: HTTPS Dual-Radio (Wi-Fi + 5G) — Tap to Switch") {
            useHttpsDualRadio = !useHttpsDualRadio
            modeBtn.text = if (useHttpsDualRadio) {
                "Mode: HTTPS Dual-Radio (Wi-Fi + 5G) — Tap to Switch"
            } else {
                "Mode: Direct UDP :3001 (VPS/Linux) — Tap to Switch"
            }
            engine.clearSession()
            appendLog("Switched transport mode -> ${if (useHttpsDualRadio) "HTTPS Dual-Radio" else "Direct UDP"}")
        }
        val btnProbe = makeButton("1. Probe Wi-Fi + 5G & P-384 Handshake") {
            runDualRadioProbe()
        }
        val btnSemantLink = makeButton("2. Send P-384 AES-256-GCM SemantLink SL Burst") {
            sendTestBurst(isSemantLink = true)
        }
        val btnBonded = makeButton("3. Send 4 KB Bonded XOR-FEC + SHA-256 Proof") {
            sendTestBurst(isSemantLink = false)
        }
        val btnVpnStart = makeSecondaryButton("Start System VpnService TUN (UDP VPS Mode)") {
            requestAndStartVpn()
        }
        val btnVpnStop = makeSecondaryButton("Stop VpnService") {
            startService(Intent(this, StrataVpnService::class.java).setAction(StrataVpnService.ACTION_STOP))
            appendLog("Stopped StrataVpnService TUN.")
        }

        col.addView(modeBtn)
        col.addView(btnProbe)
        col.addView(btnSemantLink)
        col.addView(btnBonded)
        col.addView(btnVpnStart)
        col.addView(btnVpnStop)

        logView = TextView(this).apply {
            text = "Ready. Tap Step 1 to probe Wi-Fi + 5G simultaneously and complete P-384 handshake."
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#CBD5E1"))
            setBackgroundColor(Color.parseColor("#0B1019"))
            setPadding(28, 24, 28, 24)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 20 }
        }
        col.addView(logView)

        setContentView(root)

        radioManager = DualRadioManager(this) { statuses ->
            runOnUiThread {
                val lines = statuses.values.joinToString("\n") { st ->
                    val state = if (st.available) "ONLINE" else "OFFLINE"
                    val rtt = st.rttMs?.let { String.format("%.1fms", it) } ?: "--"
                    val ip = st.observedIp?.let { " | $it" } ?: ""
                    "Slot ${st.slot} [${st.label}]: $state | $rtt$ip"
                }
                radioStatusView.text = lines
            }
        }
        radioManager.start()
        engine = StrataBondingEngine(radioManager)
    }

    private fun runDualRadioProbe() {
        val httpUrl = httpUrlInput.text.toString().trim()
        appendLog("Probing active radios & running P-384 handshake...")
        scope.launch {
            runCatching {
                val (probes, epochKeys) = engine.probeRadiosAndHandshakeHttps(httpUrl)
                val probeLine = probes.joinToString(" | ") { p ->
                    if (p.ok) "Slot ${p.slot}=${String.format("%.1fms", p.rttMs)} (${p.observedIp})" else "Slot ${p.slot}=FAIL"
                }
                withContext(Dispatchers.Main) {
                    appendLog("P-384 Epoch ${epochKeys.epoch} OK (fp=${epochKeys.keyFingerprint})")
                    appendLog("Radios: $probeLine")
                }
            }.onFailure { err ->
                withContext(Dispatchers.Main) {
                    appendLog("Error: ${err.message}")
                }
            }
        }
    }

    private fun sendTestBurst(isSemantLink: Boolean) {
        val httpUrl = httpUrlInput.text.toString().trim()
        val udpHost = udpHostInput.text.toString().trim()
        val udpPort = udpPortInput.text.toString().trim().toIntOrNull() ?: 3001

        scope.launch {
            runCatching {
                val payload = if (isSemantLink) {
                    byteArrayOf('S'.code.toByte(), 'L'.code.toByte(), 2, 12) + ByteArray(388) { (it and 0xFF).toByte() }
                } else {
                    ByteArray(4096) { ((it * 31) and 0xFF).toByte() }
                }

                val summary = if (useHttpsDualRadio) {
                    engine.sendBondedPayloadOverHttps(
                        httpBaseUrl = httpUrl,
                        payload = payload,
                        encryptAes256Gcm = isSemantLink,
                        fecK = 3,
                        dropFirstShardForFecProof = !isSemantLink,
                    )
                } else {
                    if (engine.session == null) engine.bootstrapSession(httpUrl)
                    engine.sendBondedPayload(
                        udpHost = udpHost,
                        udpPort = udpPort,
                        streamId = if (isSemantLink) 42 else 7,
                        payload = payload,
                        encryptAes256Gcm = isSemantLink,
                    )
                }
                val cidHex = engine.session?.cidHex ?: "--"
                val extra = buildString {
                    if (summary.serverVerified != null) append(" sha256=${if (summary.serverVerified) "VERIFIED" else "MISMATCH"}")
                    if (summary.fecRecovered > 0) append(" fecRebuilt=${summary.fecRecovered}")
                    if (summary.p384Epoch != null) append(" P384=E${summary.p384Epoch}")
                }
                withContext(Dispatchers.Main) {
                    appendLog(
                        "[${summary.transport}] CID=$cidHex | sent=${summary.framesSent} acks=${summary.acksReceived} " +
                            "paths=${summary.pathsUsed} SL=${summary.semantLinkKind ?: "none"}$extra",
                    )
                }
            }.onFailure { err ->
                withContext(Dispatchers.Main) {
                    appendLog("Error: ${err.message}")
                }
            }
        }
    }

    private fun requestAndStartVpn() {
        val prep = VpnService.prepare(this)
        if (prep != null) {
            startActivityForResult(prep, VPN_REQ_CODE)
        } else {
            launchVpnService()
        }
    }

    @Deprecated("Required for standard Activity VPN consent flow")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQ_CODE && resultCode == RESULT_OK) {
            launchVpnService()
        }
    }

    private fun launchVpnService() {
        val intent = Intent(this, StrataVpnService::class.java).apply {
            action = StrataVpnService.ACTION_START
            putExtra(StrataVpnService.EXTRA_HTTP_URL, httpUrlInput.text.toString().trim())
            putExtra(StrataVpnService.EXTRA_UDP_HOST, udpHostInput.text.toString().trim())
            putExtra(StrataVpnService.EXTRA_UDP_PORT, udpPortInput.text.toString().trim().toIntOrNull() ?: 3001)
        }
        startService(intent)
        appendLog("Started StrataVpnService TUN (10.88.0.2/24, MTU 1380).")
    }

    private fun makeInput(hintText: String, initialValue: String): EditText = EditText(this).apply {
        hint = hintText
        setText(initialValue)
        setTextColor(Color.parseColor("#F8FAFC"))
        setHintTextColor(Color.parseColor("#64748B"))
        setBackgroundColor(Color.parseColor("#0F172A"))
        setPadding(24, 20, 24, 20)
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = 14 }
    }

    private fun makeButton(label: String, onClick: () -> Unit): Button = Button(this).apply {
        text = label
        setTextColor(Color.parseColor("#07090E"))
        setBackgroundColor(Color.parseColor("#22D3EE"))
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = 14 }
    }

    private fun makeSecondaryButton(label: String, onClick: () -> Unit): Button = Button(this).apply {
        text = label
        setTextColor(Color.parseColor("#E2E8F0"))
        setBackgroundColor(Color.parseColor("#1E293B"))
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = 14 }
    }

    private fun appendLog(line: String) {
        logView.text = "${logView.text}\n$line"
    }

    override fun onDestroy() {
        radioManager.stop()
        scope.cancel()
        super.onDestroy()
    }
}
