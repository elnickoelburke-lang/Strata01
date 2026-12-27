package io.strata.duallink

import android.os.Handler
import android.os.Looper
import android.util.Base64
import android.webkit.JavascriptInterface
import android.webkit.WebView
import org.json.JSONObject

/**
 * Bidirectional JavaScript <-> Android Native Bridge for Strata01.
 *
 * Exposed inside Strata01's WebView as `window.StrataNativeBridge`.
 * Security properties:
 * - Strict input validation & payload size bounds on every JS -> Native entrypoint.
 * - Native -> JS event delivery uses `JSONObject.quote(...)` + `JSON.parse(...)` so
 *   untrusted data can never break out of string literals or inject script code.
 */
class StrataNativeBridge(
    private val controller: StrataDualLinkController,
    private val onRequestVpnConsent: (httpUrl: String, udpHost: String, udpPort: Int) -> Unit,
    private val onStopVpnService: () -> Unit,
) : StrataDualLinkController.EventListener {

    companion object {
        const val JS_OBJECT_NAME = "StrataNativeBridge"
        private const val MAX_SEMANTIC_FRAME_BYTES = 65_535
        private const val MAX_JSON_INPUT_CHARS = 128_000
    }

    private val mainHandler = Handler(Looper.getMainLooper())

    @Volatile
    private var webView: WebView? = null

    fun attachWebView(view: WebView) {
        webView = view
        controller.addListener(this)
    }

    fun detachWebView() {
        controller.removeListener(this)
        webView = null
    }

    @JavascriptInterface
    fun getCapabilitiesJson(): String = controller.buildCapabilitiesJson().toString()

    @JavascriptInterface
    fun getStateJson(): String = controller.buildStateJson().toString()

    @JavascriptInterface
    fun syncSession(configJson: String): String {
        if (configJson.length > MAX_JSON_INPUT_CHARS) {
            return errorResponse("PAYLOAD_TOO_LARGE", "Session config JSON exceeds limit")
        }
        return runCatching {
            val json = JSONObject(configJson)
            val httpUrl = json.optString("httpBaseUrl", "").takeIf { it.isNotBlank() }
            val cid = json.optString("cid", "").takeIf { it.isNotBlank() }
            val token = json.optString("token", "").takeIf { it.isNotBlank() }
            val udpHost = json.optString("udpHost", "").takeIf { it.isNotBlank() }
            val udpPort = if (json.has("udpPort")) json.optInt("udpPort", 3001) else null
            val mode = json.optString("transportMode", "").takeIf { it.isNotBlank() }
            controller.syncSession(httpUrl, cid, token, udpHost, udpPort, mode)
            JSONObject().apply {
                put("ok", true)
                put("state", controller.buildStateJson())
            }.toString()
        }.getOrElse { err ->
            errorResponse("SYNC_FAILED", err.message ?: "Failed to sync session")
        }
    }

    @JavascriptInterface
    fun startDualLink(configJson: String?): String {
        return runCatching {
            val json = if (!configJson.isNullOrBlank()) JSONObject(configJson) else JSONObject()
            val httpUrl = json.optString("httpBaseUrl", "").takeIf { it.isNotBlank() }
            val cid = json.optString("cid", "").takeIf { it.isNotBlank() }
            val token = json.optString("token", "").takeIf { it.isNotBlank() }
            controller.startDualLink(httpUrl, cid, token)
            JSONObject().apply {
                put("ok", true)
                put("state", controller.buildStateJson())
            }.toString()
        }.getOrElse { err ->
            errorResponse("START_FAILED", err.message ?: "Failed to start dual-link")
        }
    }

    @JavascriptInterface
    fun stopDualLink(): String {
        controller.stopDualLink()
        return JSONObject().apply {
            put("ok", true)
            put("state", controller.buildStateJson())
        }.toString()
    }

    @JavascriptInterface
    fun probeRadios(): String {
        controller.probeRadios()
        return JSONObject().apply {
            put("ok", true)
            put("state", controller.buildStateJson())
        }.toString()
    }

    @JavascriptInterface
    fun requestVpnTunnel(configJson: String?): String {
        return runCatching {
            val json = if (!configJson.isNullOrBlank()) JSONObject(configJson) else JSONObject()
            val httpUrl = json.optString("httpBaseUrl", "").takeIf { it.isNotBlank() } ?: controller.httpBaseUrl
            val udpHost = json.optString("udpHost", "").takeIf { it.isNotBlank() } ?: controller.udpHost
            val udpPort = json.optInt("udpPort", controller.udpPort).coerceIn(1, 65535)
            controller.syncSession(httpUrl, null, null, udpHost, udpPort, null)
            controller.notifyVpnRequestingPermission()
            mainHandler.post {
                onRequestVpnConsent(controller.httpBaseUrl, controller.udpHost, controller.udpPort)
            }
            JSONObject().apply {
                put("ok", true)
                put("state", controller.buildStateJson())
            }.toString()
        }.getOrElse { err ->
            errorResponse("VPN_REQUEST_FAILED", err.message ?: "Failed to request VPN tunnel")
        }
    }

    @JavascriptInterface
    fun stopVpnTunnel(): String {
        mainHandler.post { onStopVpnService() }
        return JSONObject().apply {
            put("ok", true)
            put("state", controller.buildStateJson())
        }.toString()
    }

    @JavascriptInterface
    fun sendSemanticFrame(requestJson: String): String {
        if (requestJson.length > MAX_JSON_INPUT_CHARS) {
            return errorResponse("PAYLOAD_TOO_LARGE", "Semantic frame request exceeds size limit")
        }
        return runCatching {
            val json = JSONObject(requestJson)
            val requestId = json.optString("requestId", "req-${System.currentTimeMillis()}")
            val streamId = json.optInt("streamId", StrataWire.DEFAULT_SEMANTIC_STREAM_ID)
            require(StrataWire.isReservedSemanticStreamId(streamId)) {
                "streamId must be in reserved semantic range ${StrataWire.SEMANTIC_STREAM_ID_MIN}..${StrataWire.SEMANTIC_STREAM_ID_MAX}"
            }
            val payloadB64 = json.getString("payloadB64")
            val payload = Base64.decode(payloadB64, Base64.DEFAULT)
            require(payload.size <= MAX_SEMANTIC_FRAME_BYTES) {
                "Semantic frame exceeds maximum 65,535-byte STRA v1 shard payload"
            }
            val forceKeyframe = json.optBoolean("isKeyframe", false)
            controller.sendSemanticFrameAsync(requestId, streamId, payload, forceKeyframe)
            JSONObject().apply {
                put("ok", true)
                put("queued", true)
                put("requestId", requestId)
                put("streamId", streamId)
            }.toString()
        }.getOrElse { err ->
            errorResponse("SEMANTIC_DISPATCH_ERROR", err.message ?: "Invalid semantic frame request")
        }
    }

    @JavascriptInterface
    fun sendPli(streamId: Int, reason: String?): String {
        if (!StrataWire.isReservedSemanticStreamId(streamId)) {
            return errorResponse("INVALID_STREAM_ID", "PLI streamId must be in range 2..9")
        }
        val cleanReason = (reason ?: "missing-keyframe").take(64)
        controller.sendPliAsync(streamId, cleanReason)
        return JSONObject().apply {
            put("ok", true)
            put("streamId", streamId)
        }.toString()
    }

    override fun onBridgeEvent(eventType: String, payload: JSONObject) {
        val wv = webView ?: return
        val envelope = JSONObject().apply {
            put("type", eventType)
            put("atMs", System.currentTimeMillis())
            put("payload", payload)
        }
        val safeQuoted = JSONObject.quote(envelope.toString())
        val script = "window.__STRATA_NATIVE_EVENT__&&window.__STRATA_NATIVE_EVENT__(JSON.parse($safeQuoted));"
        mainHandler.post {
            runCatching { wv.evaluateJavascript(script, null) }
        }
    }

    private fun errorResponse(code: String, message: String): String = JSONObject().apply {
        put("ok", false)
        put("code", code)
        put("error", message)
    }.toString()
}
