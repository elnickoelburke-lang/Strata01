package io.strata.duallink

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.graphics.Typeface
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.webkit.WebResourceRequest
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import org.json.JSONObject
import java.net.URI

/**
 * Unified Strata01 Android Host Activity.
 *
 * Hosts the main Strata01 web application inside a hardened Android WebView and attaches
 * [StrataNativeBridge] (`window.StrataNativeBridge`) backed by the single shared
 * [StrataDualLinkController] so Strata01 directly controls physical Wi-Fi + 5G + Satellite NTN
 * radio pinning, P-384 handshakes, SemantLink v2 reserved streams (`2..9`), and optional VPN TUN.
 */
class MainActivity : Activity(), StrataDualLinkController.EventListener {
    companion object {
        private const val VPN_REQ_CODE = 8801
        private const val NOTIF_REQ_CODE = 8802
        private const val PREFS_NAME = "strata_unified_host"
        private const val PREF_CONCENTRATOR_URL = "concentrator_url"
    }

    private lateinit var controller: StrataDualLinkController
    private lateinit var bridge: StrataNativeBridge

    private lateinit var webView: WebView
    private lateinit var statusLine: TextView
    private lateinit var drawerContainer: LinearLayout
    private lateinit var urlInput: EditText
    private lateinit var udpHostInput: EditText
    private lateinit var udpPortInput: EditText
    private lateinit var toggleDrawerBtn: Button

    private var pendingVpnLaunch: Triple<String, String, Int>? = null

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        controller = StrataDualLinkController.getInstance(this)
        val prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
        val savedUrl = prefs.getString(PREF_CONCENTRATOR_URL, StrataDualLinkController.DEFAULT_HTTPS_URL)
            ?: StrataDualLinkController.DEFAULT_HTTPS_URL

        runCatching { controller.syncSession(savedUrl, null, null) }
        controller.ensureRadioMonitoringStarted()

        bridge = StrataNativeBridge(
            controller = controller,
            onRequestVpnConsent = { httpUrl, udpHost, udpPort ->
                requestAndStartVpn(httpUrl, udpHost, udpPort)
            },
            onStopVpnService = {
                startService(Intent(this, StrataVpnService::class.java).setAction(StrataVpnService.ACTION_STOP))
            },
        )

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#07090E"))
            layoutParams = ViewGroup.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.MATCH_PARENT,
            )
        }

        // Compact native hardware telemetry strip + toggleable connection drawer
        val topBar = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            setBackgroundColor(Color.parseColor("#0B1019"))
            setPadding(24, 18, 24, 18)
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            )
        }

        statusLine = TextView(this).apply {
            text = "Strata Native Dual-Link · Initializing radios..."
            textSize = 11.5f
            typeface = Typeface.MONOSPACE
            setTextColor(Color.parseColor("#22D3EE"))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
        }

        toggleDrawerBtn = Button(this).apply {
            text = "Native"
            textSize = 11f
            setTextColor(Color.parseColor("#E2E8F0"))
            setBackgroundColor(Color.parseColor("#1E293B"))
            setOnClickListener {
                drawerContainer.visibility =
                    if (drawerContainer.visibility == View.VISIBLE) View.GONE else View.VISIBLE
            }
        }
        topBar.addView(statusLine)
        topBar.addView(toggleDrawerBtn)
        root.addView(topBar)

        drawerContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#0B1019"))
            setPadding(24, 8, 24, 20)
            visibility = View.GONE
        }
        urlInput = makeInput("Strata01 Concentrator URL", controller.httpBaseUrl)
        udpHostInput = makeInput("Direct UDP Host (VPS/Linux)", controller.udpHost)
        udpPortInput = makeInput("Direct UDP Port", controller.udpPort.toString())

        val actionRow = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                ViewGroup.LayoutParams.WRAP_CONTENT,
            ).apply { topMargin = 12 }
        }
        val loadBtn = Button(this).apply {
            text = "Load Strata01"
            setTextColor(Color.parseColor("#07090E"))
            setBackgroundColor(Color.parseColor("#22D3EE"))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f)
            setOnClickListener {
                val candidate = urlInput.text.toString().trim()
                val udpHost = udpHostInput.text.toString().trim()
                val udpPort = udpPortInput.text.toString().trim().toIntOrNull() ?: 3001
                runCatching {
                    val clean = controller.validateConcentratorUrl(candidate)
                    prefs.edit().putString(PREF_CONCENTRATOR_URL, clean).apply()
                    controller.syncSession(clean, null, null, udpHost, udpPort, null)
                    webView.loadUrl(clean)
                    drawerContainer.visibility = View.GONE
                }.onFailure { err ->
                    statusLine.text = "Invalid URL: ${err.message}"
                }
            }
        }
        val probeBtn = Button(this).apply {
            text = "Probe Radios"
            setTextColor(Color.parseColor("#E2E8F0"))
            setBackgroundColor(Color.parseColor("#1E293B"))
            layoutParams = LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f).apply {
                leftMargin = 12
            }
            setOnClickListener { controller.probeRadios() }
        }
        actionRow.addView(loadBtn)
        actionRow.addView(probeBtn)

        drawerContainer.addView(urlInput)
        drawerContainer.addView(udpHostInput)
        drawerContainer.addView(udpPortInput)
        drawerContainer.addView(actionRow)
        root.addView(drawerContainer)

        webView = WebView(this).apply {
            setBackgroundColor(Color.parseColor("#07090E"))
            layoutParams = LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT,
                0,
                1f,
            )
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
            addJavascriptInterface(bridge, StrataNativeBridge.JS_OBJECT_NAME)
            webViewClient = object : WebViewClient() {
                override fun shouldOverrideUrlLoading(view: WebView?, request: WebResourceRequest?): Boolean {
                    val target = request?.url?.toString() ?: return true
                    val targetHost = runCatching { URI(target).host }.getOrNull()
                    val allowedHost = runCatching { URI(controller.httpBaseUrl).host }.getOrNull()
                    // Keep WebView navigation strictly scoped to the configured Strata01 origin
                    return targetHost == null || targetHost != allowedHost
                }
            }
        }
        root.addView(webView)
        setContentView(root)

        bridge.attachWebView(webView)
        controller.addListener(this)
        updateStatusBanner(controller.buildStateJson())
        requestNotificationPermissionIfNeeded()
        webView.loadUrl(controller.httpBaseUrl)
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIF_REQ_CODE)
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == NOTIF_REQ_CODE) {
            val granted = grantResults.isNotEmpty() && grantResults[0] == PackageManager.PERMISSION_GRANTED
            controller.notifyNotificationPermissionResult(granted)
        }
    }

    private fun requestAndStartVpn(httpUrl: String, udpHost: String, udpPort: Int) {
        pendingVpnLaunch = Triple(httpUrl, udpHost, udpPort)
        val prep = VpnService.prepare(this)
        if (prep != null) {
            @Suppress("DEPRECATION")
            startActivityForResult(prep, VPN_REQ_CODE)
        } else {
            controller.notifyVpnPermissionGranted()
            launchVpnService(httpUrl, udpHost, udpPort)
        }
    }

    @Deprecated("Required for standard Activity VPN consent flow")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == VPN_REQ_CODE) {
            val launch = pendingVpnLaunch
            pendingVpnLaunch = null
            if (resultCode == RESULT_OK && launch != null) {
                controller.notifyVpnPermissionGranted()
                launchVpnService(launch.first, launch.second, launch.third)
            } else {
                controller.notifyVpnPermissionDenied()
            }
        }
    }

    private fun launchVpnService(httpUrl: String, udpHost: String, udpPort: Int) {
        val intent = Intent(this, StrataVpnService::class.java).apply {
            action = StrataVpnService.ACTION_START
            putExtra(StrataVpnService.EXTRA_HTTP_URL, httpUrl)
            putExtra(StrataVpnService.EXTRA_UDP_HOST, udpHost)
            putExtra(StrataVpnService.EXTRA_UDP_PORT, udpPort)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    override fun onBridgeEvent(eventType: String, payload: JSONObject) {
        if (eventType == "state_changed" || eventType == "radio_changed" || eventType == "vpn_changed") {
            runOnUiThread { updateStatusBanner(payload) }
        }
    }

    private fun updateStatusBanner(state: JSONObject) {
        val count = state.optInt("activeRadioCount", 0)
        val conn = state.optString("connectionState", "idle").uppercase()
        val vpn = state.optString("vpnState", "inactive").uppercase()
        val quant = state.optInt("recommendedQuantizationBits", 8)
        statusLine.text = "NATIVE $conn · $count Radio(s) · VPN:$vpn · SL ${quant}b"
    }

    private fun makeInput(hintText: String, initialValue: String): EditText = EditText(this).apply {
        hint = hintText
        setText(initialValue)
        setTextColor(Color.parseColor("#F8FAFC"))
        setHintTextColor(Color.parseColor("#64748B"))
        setBackgroundColor(Color.parseColor("#0F172A"))
        setPadding(20, 14, 20, 14)
        textSize = 12.5f
        layoutParams = LinearLayout.LayoutParams(
            ViewGroup.LayoutParams.MATCH_PARENT,
            ViewGroup.LayoutParams.WRAP_CONTENT,
        ).apply { topMargin = 8 }
    }

    override fun onResume() {
        super.onResume()
        controller.updateLifecycle("foreground")
    }

    override fun onPause() {
        controller.updateLifecycle("background")
        super.onPause()
    }

    override fun onDestroy() {
        controller.updateLifecycle("destroyed")
        controller.removeListener(this)
        bridge.detachWebView()
        webView.destroy()
        super.onDestroy()
    }
}
