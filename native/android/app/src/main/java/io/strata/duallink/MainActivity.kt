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
 * Displays live Wi-Fi / 5G NR / Android 15 Satellite NTN socket handles,
 * bootstraps a Strata CID session, dispatches encrypted SemantLink SL frames,
 * and toggles the device-wide `StrataVpnService` TUN tunnel.
 */
class MainActivity : Activity() {
    companion object {
        private const val VPN_REQ_CODE = 8801
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
    private lateinit var radioManager: DualRadioManager
    private lateinit var engine: StrataBondingEngine

    private lateinit var httpUrlInput: EditText
    private lateinit var udpHostInput: EditText
    private lateinit var udpPortInput: EditText
    private lateinit var radioStatusView: TextView
    private lateinit var logView: TextView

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
            text = "STRA v1 · AES-256-GCM (HKDF-SHA-384) · Wi-Fi + 5G + Satellite NTN · SemantLink Ready"
            textSize = 12f
            setTextColor(Color.parseColor("#94A3B8"))
            setPadding(0, 8, 0, 28)
        }
        col.addView(title)
        col.addView(subtitle)

        radioStatusView = TextView(this).apply {
            text = "Initializing physical radio monitors..."
            textSize = 13f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#22D3EE"))
            setBackgroundColor(Color.parseColor("#0B1019"))
            setPadding(28, 24, 28, 24)
        }
        col.addView(radioStatusView)

        httpUrlInput = makeInput("Concentrator HTTP URL", "http://10.0.2.2:3000")
        udpHostInput = makeInput("Concentrator UDP Host", "10.0.2.2")
        udpPortInput = makeInput("Concentrator UDP Port", "3001")
        col.addView(httpUrlInput)
        col.addView(udpHostInput)
        col.addView(udpPortInput)

        val btnSemantLink = makeButton("Send AES-256-GCM SemantLink SL Burst") {
            sendTestBurst(isSemantLink = true)
        }
        val btnBonded = makeButton("Send 4 KB Bonded XOR-FEC Test") {
            sendTestBurst(isSemantLink = false)
        }
        val btnVpnStart = makeButton("Start System VpnService TUN (10.88.0.2/24)") {
            requestAndStartVpn()
        }
        val btnVpnStop = makeButton("Stop VpnService") {
            startService(Intent(this, StrataVpnService::class.java).setAction(StrataVpnService.ACTION_STOP))
            appendLog("Stopped StrataVpnService TUN.")
        }

        col.addView(btnSemantLink)
        col.addView(btnBonded)
        col.addView(btnVpnStart)
        col.addView(btnVpnStop)

        logView = TextView(this).apply {
            text = "Ready. Point HTTP/UDP fields at your Strata Concentrator."
            textSize = 12f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#CBD5E1"))
            setBackgroundColor(Color.parseColor("#0B1019"))
            setPadding(28, 24, 28, 24)
        }
        col.addView(logView)

        setContentView(root)

        radioManager = DualRadioManager(this) { statuses ->
            runOnUiThread {
                val lines = statuses.values.joinToString("\n") { st ->
                    val state = if (st.available) "ONLINE" else "OFFLINE"
                    val rtt = st.rttMs?.let { String.format("%.1f ms", it) } ?: "--"
                    "Slot ${st.slot} [${st.label}]: $state | RTT $rtt"
                }
                radioStatusView.text = lines
            }
        }
        radioManager.start()
        engine = StrataBondingEngine(radioManager)
    }

    private fun sendTestBurst(isSemantLink: Boolean) {
        val httpUrl = httpUrlInput.text.toString().trim()
        val udpHost = udpHostInput.text.toString().trim()
        val udpPort = udpPortInput.text.toString().trim().toIntOrNull() ?: 3001

        scope.launch {
            runCatching {
                val creds = engine.session ?: engine.bootstrapSession(httpUrl)
                val payload = if (isSemantLink) {
                    // Wire-valid SemantLink SL v2 392-byte visual descriptor
                    byteArrayOf('S'.code.toByte(), 'L'.code.toByte(), 2, 12) + ByteArray(388) { (it and 0xFF).toByte() }
                } else {
                    ByteArray(4096) { ((it * 31) and 0xFF).toByte() }
                }
                val summary = engine.sendBondedPayload(
                    udpHost = udpHost,
                    udpPort = udpPort,
                    streamId = if (isSemantLink) 42 else 7,
                    payload = payload,
                    encryptAes256Gcm = isSemantLink,
                )
                withContext(Dispatchers.Main) {
                    appendLog(
                        "CID=${creds.cidHex} | sent=${summary.framesSent} acks=${summary.acksReceived} " +
                            "paths=${summary.pathsUsed} SL=${summary.semantLinkKind ?: "none"} " +
                            "quant=${summary.recommendedQuantBits}-bit",
                    )
                }
            }.onFailure { err ->
                appendLog("Error: ${err.message}")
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
        ).apply { topMargin = 16 }
    }

    private fun makeButton(label: String, onClick: () -> Unit): Button = Button(this).apply {
        text = label
        setTextColor(Color.parseColor("#07090E"))
        setBackgroundColor(Color.parseColor("#22D3EE"))
        setOnClickListener { onClick() }
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = 16 }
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
