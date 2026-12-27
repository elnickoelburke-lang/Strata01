package io.strata.duallink

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.util.concurrent.CopyOnWriteArraySet

/**
 * Single Authoritative Native Dual-Link Controller for Strata01 on Android.
 *
 * Eliminates duplicate/competing connection managers by owning the ONE shared
 * [DualRadioManager], ONE [StrataBondingEngine], and ONE [StrataP384Session]
 * across [MainActivity] (WebView + JS Bridge) and [StrataVpnService] (TUN tunnel).
 */
class StrataDualLinkController private constructor(context: Context) {

    interface EventListener {
        fun onBridgeEvent(eventType: String, payload: JSONObject)
    }

    companion object {
        const val BRIDGE_VERSION = "1.0.0"
        const val CONTRACT_VERSION = "1.1.0"
        const val DEFAULT_HTTPS_URL =
            "https://ais-pre-mcoqztgjfq6nqik5n6uhzl-569423774740.asia-southeast1.run.app"

        @Volatile
        private var instance: StrataDualLinkController? = null

        fun getInstance(context: Context): StrataDualLinkController =
            instance ?: synchronized(this) {
                instance ?: StrataDualLinkController(context.applicationContext).also { instance = it }
            }
    }

    private val appContext = context.applicationContext
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val listeners = CopyOnWriteArraySet<EventListener>()

    @Volatile
    var httpBaseUrl: String = DEFAULT_HTTPS_URL
        private set

    @Volatile
    var udpHost: String = "10.0.2.2"
        private set

    @Volatile
    var udpPort: Int = 3001
        private set

    @Volatile
    var transportMode: String = "https_dual_radio" // https_dual_radio | udp_direct | vpn_tun
        private set

    @Volatile
    var connectionState: String = "idle" // idle | connecting | connected | degraded | error
        private set

    @Volatile
    var vpnState: String = "inactive" // inactive | requesting_permission | active | permission_denied | error
        private set

    @Volatile
    var lifecycleState: String = "foreground" // foreground | background | destroyed
        private set

    @Volatile
    var lastErrorCode: String? = null
        private set

    @Volatile
    var lastErrorMessage: String? = null
        private set

    @Volatile
    var lastErrorRecoverable: Boolean = true
        private set

    @Volatile
    var lastErrorAtMs: Long? = null
        private set

    @Volatile
    var vpnConsentGranted: Boolean = false
        private set

    @Volatile
    var changeNetworkStateGranted: Boolean = true
        private set

    val radioManager: DualRadioManager = DualRadioManager(
        context = appContext,
        onStateChanged = { radios -> onRadiosUpdated(radios) },
        onPermissionError = { msg ->
            changeNetworkStateGranted = false
            recordError("NETWORK_PERMISSION_DENIED", msg, recoverable = true)
            emitEvent(
                "permission_result",
                JSONObject().apply {
                    put("permission", "change_network_state")
                    put("granted", false)
                    put("detail", msg)
                },
            )
        },
    )

    val engine: StrataBondingEngine = StrataBondingEngine(radioManager)

    fun addListener(listener: EventListener) {
        listeners.add(listener)
    }

    fun removeListener(listener: EventListener) {
        listeners.remove(listener)
    }

    fun ensureRadioMonitoringStarted() {
        radioManager.start()
    }

    fun updateLifecycle(state: String) {
        lifecycleState = state
        emitEvent(
            "lifecycle_changed",
            JSONObject().apply {
                put("lifecycle", state)
                put("atMs", System.currentTimeMillis())
            },
        )
    }

    /**
     * Validates an HTTP(S) concentrator URL to block non-network schemes (e.g. `file:`, `javascript:`).
     */
    fun validateConcentratorUrl(rawUrl: String): String {
        val trimmed = rawUrl.trim().trimEnd('/')
        val uri = URI(trimmed)
        val scheme = uri.scheme?.lowercase()
        require(scheme == "https" || scheme == "http") {
            "Concentrator URL must use https:// or http://"
        }
        require(!uri.host.isNullOrBlank()) {
            "Concentrator URL must include a valid host"
        }
        return trimmed
    }

    fun syncSession(
        httpUrl: String?,
        cidHex: String?,
        token: String?,
        udpHostOverride: String? = null,
        udpPortOverride: Int? = null,
        modeOverride: String? = null,
    ) {
        if (!httpUrl.isNullOrBlank()) {
            httpBaseUrl = validateConcentratorUrl(httpUrl)
        }
        if (!udpHostOverride.isNullOrBlank()) {
            udpHost = udpHostOverride.trim()
        }
        if (udpPortOverride != null && udpPortOverride in 1..65535) {
            udpPort = udpPortOverride
        }
        if (modeOverride in setOf("https_dual_radio", "udp_direct", "vpn_tun")) {
            transportMode = modeOverride!!
        }
        if (!cidHex.isNullOrBlank() && !token.isNullOrBlank()) {
            engine.attachExternalSession(cidHex, token)
        }
        emitStateSnapshot()
    }

    fun startDualLink(
        httpUrlOverride: String? = null,
        cidHex: String? = null,
        token: String? = null,
        onComplete: ((Result<JSONObject>) -> Unit)? = null,
    ) {
        runCatching {
            syncSession(httpUrlOverride, cidHex, token)
        }.onFailure { err ->
            recordError("INVALID_CONFIG", err.message ?: "Invalid dual-link configuration", recoverable = true)
            onComplete?.invoke(Result.failure(err))
            return
        }

        ensureRadioMonitoringStarted()
        clearError()
        connectionState = "connecting"
        emitStateSnapshot()

        scope.launch {
            val result = runCatching {
                val (probes, epochKeys) = engine.probeRadiosAndHandshakeHttps(httpBaseUrl)
                val okCount = probes.count { it.ok }
                connectionState = when {
                    okCount >= 2 -> "connected"
                    okCount == 1 -> "degraded"
                    else -> "error"
                }
                if (okCount == 0) {
                    recordError(
                        "NO_REACHABLE_RADIOS",
                        "No pinned physical radio could reach $httpBaseUrl",
                        recoverable = true,
                    )
                }
                val summary = JSONObject().apply {
                    put("ok", okCount > 0)
                    put("activeProbeCount", okCount)
                    put("p384Epoch", epochKeys.epoch)
                    put("p384KeyFp", epochKeys.keyFingerprint)
                    put("state", buildStateJson())
                }
                emitStateSnapshot()
                summary
            }.onFailure { err ->
                connectionState = "error"
                recordError("DUAL_LINK_START_FAILED", err.message ?: "Dual-link startup failed", recoverable = true)
            }
            onComplete?.invoke(result)
        }
    }

    fun stopDualLink() {
        connectionState = "idle"
        clearError()
        if (vpnState != "active") {
            radioManager.stop()
        }
        emitStateSnapshot()
    }

    fun probeRadios(onComplete: ((Result<JSONObject>) -> Unit)? = null) {
        ensureRadioMonitoringStarted()
        scope.launch {
            val result = runCatching {
                val (probes, epochKeys) = engine.probeRadiosAndHandshakeHttps(httpBaseUrl)
                val okCount = probes.count { it.ok }
                connectionState = when {
                    okCount >= 2 -> "connected"
                    okCount == 1 -> "degraded"
                    else -> "error"
                }
                emitStateSnapshot()
                JSONObject().apply {
                    put("ok", okCount > 0)
                    put("p384Epoch", epochKeys.epoch)
                    put("p384KeyFp", epochKeys.keyFingerprint)
                    put(
                        "probes",
                        JSONArray().apply {
                            for (p in probes) {
                                put(
                                    JSONObject().apply {
                                        put("slot", p.slot)
                                        put("ok", p.ok)
                                        put("rttMs", p.rttMs)
                                        put("observedIp", p.observedIp)
                                    },
                                )
                            }
                        },
                    )
                }
            }.onFailure { err ->
                recordError("PROBE_FAILED", err.message ?: "Radio probe failed", recoverable = true)
            }
            onComplete?.invoke(result)
        }
    }

    fun sendSemanticFrameAsync(
        requestId: String,
        streamId: Int,
        payload: ByteArray,
        forceKeyframeFlag: Boolean,
    ) {
        scope.launch {
            runCatching {
                val summary = engine.sendSemanticFrameOverHttps(
                    httpBaseUrl = httpBaseUrl,
                    payload = payload,
                    streamId = streamId,
                    forceKeyframeFlag = forceKeyframeFlag,
                )
                emitEvent(
                    "semantic_ack",
                    JSONObject().apply {
                        put("requestId", requestId)
                        put("ok", summary.acksReceived > 0)
                        put("streamId", summary.streamId ?: streamId)
                        put("chunkIdx", summary.chunkIdx ?: 0)
                        put("magic", summary.semantLinkKind ?: "RAW")
                        put("framesSent", summary.framesSent)
                        put("acksReceived", summary.acksReceived)
                        put("pathsUsed", JSONArray(summary.pathsUsed))
                        put("recommendedQuantBits", summary.recommendedQuantBits)
                        put("transport", summary.transport)
                    },
                )
            }.onFailure { err ->
                recordError("SEMANTIC_SEND_FAILED", err.message ?: "Semantic frame send failed", recoverable = true)
                emitEvent(
                    "semantic_ack",
                    JSONObject().apply {
                        put("requestId", requestId)
                        put("ok", false)
                        put("streamId", streamId)
                        put("error", err.message ?: "Semantic frame send failed")
                    },
                )
            }
        }
    }

    fun sendPliAsync(streamId: Int, reason: String) {
        scope.launch {
            runCatching {
                engine.sendPliOverHttps(httpBaseUrl, streamId, reason)
            }.onFailure { err ->
                recordError("PLI_FAILED", err.message ?: "PLI send failed", recoverable = true)
            }
        }
    }

    fun notifyVpnRequestingPermission() {
        vpnState = "requesting_permission"
        emitVpnState()
    }

    fun notifyVpnPermissionDenied() {
        vpnConsentGranted = false
        vpnState = "permission_denied"
        recordError(
            "VPN_PERMISSION_DENIED",
            "Android VPN permission was denied by the user. HTTPS Dual-Radio bonding remains available.",
            recoverable = true,
        )
        emitEvent(
            "permission_result",
            JSONObject().apply {
                put("permission", "vpn")
                put("granted", false)
                put("detail", "User declined VpnService consent dialog")
            },
        )
        emitVpnState()
    }

    fun notifyVpnPermissionGranted() {
        vpnConsentGranted = true
        emitEvent(
            "permission_result",
            JSONObject().apply {
                put("permission", "vpn")
                put("granted", true)
            },
        )
    }

    fun notifyNotificationPermissionResult(granted: Boolean) {
        emitEvent(
            "permission_result",
            JSONObject().apply {
                put("permission", "notifications")
                put("granted", granted)
            },
        )
        emitStateSnapshot()
    }

    fun notifyVpnStateChanged(newState: String, errorDetail: String? = null) {
        vpnState = newState
        if (newState == "active") {
            transportMode = "vpn_tun"
            vpnConsentGranted = true
        } else if (newState == "inactive" && transportMode == "vpn_tun") {
            transportMode = "https_dual_radio"
        }
        if (errorDetail != null) {
            recordError("VPN_TUNNEL_ERROR", errorDetail, recoverable = true)
        }
        emitVpnState()
    }

    private fun onRadiosUpdated(radios: Map<Int, DualRadioManager.RadioStatus>) {
        val activeCount = radios.values.count { it.available }
        if (connectionState == "connected" || connectionState == "degraded") {
            connectionState = when {
                activeCount >= 2 -> "connected"
                activeCount == 1 -> "degraded"
                else -> "error"
            }
            if (activeCount == 0) {
                recordError("ALL_RADIOS_LOST", "All physical radios offline — awaiting recovery", recoverable = true)
            } else if (lastErrorCode == "ALL_RADIOS_LOST") {
                clearError()
            }
        }
        emitEvent("radio_changed", buildStateJson())
    }

    private fun recordError(code: String, message: String, recoverable: Boolean) {
        lastErrorCode = code
        lastErrorMessage = message
        lastErrorRecoverable = recoverable
        lastErrorAtMs = System.currentTimeMillis()
        emitEvent(
            "error",
            JSONObject().apply {
                put("code", code)
                put("message", message)
                put("recoverable", recoverable)
                put("atMs", lastErrorAtMs)
            },
        )
        emitStateSnapshot()
    }

    private fun clearError() {
        lastErrorCode = null
        lastErrorMessage = null
        lastErrorRecoverable = true
        lastErrorAtMs = null
    }

    private fun emitVpnState() {
        emitEvent("vpn_changed", buildStateJson())
    }

    private fun emitStateSnapshot() {
        emitEvent("state_changed", buildStateJson())
    }

    private fun emitEvent(eventType: String, payload: JSONObject) {
        for (listener in listeners) {
            runCatching { listener.onBridgeEvent(eventType, payload) }
        }
    }

    fun buildCapabilitiesJson(): JSONObject = JSONObject().apply {
        put("bridgeVersion", BRIDGE_VERSION)
        put("contractVersion", CONTRACT_VERSION)
        put("platform", "android")
        put("apiLevel", Build.VERSION.SDK_INT)
        put("rawSocketNicPinning", true)
        put("satelliteNtnSupported", Build.VERSION.SDK_INT >= 35)
        put("vpnTunSupported", true)
        put("supportedTransports", JSONArray(listOf("https_dual_radio", "udp_direct", "vpn_tun")))
    }

    fun buildStateJson(): JSONObject {
        val radios = radioManager.getSnapshot()
        val activeSlots = radios.values.filter { it.available }.map { it.slot }
        val rtts = radios.values.mapNotNull { it.rttMs }
        val avgRtt = if (rtts.isNotEmpty()) rtts.average() else 0.0
        val recommendedQuantBits = StrataWire.computeRecommendedQuantBits(
            activePaths = activeSlots.size,
            lossPct = 0.0,
            rttMs = avgRtt,
        )
        val notificationsGranted = if (Build.VERSION.SDK_INT >= 33) {
            appContext.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }

        val radiosArr = JSONArray()
        for (slot in listOf(0, 1, 2)) {
            val st = radios[slot] ?: DualRadioManager.RadioStatus(slot, "Slot $slot", false)
            radiosArr.put(
                JSONObject().apply {
                    put("slot", st.slot)
                    put("label", st.label)
                    put("available", st.available)
                    if (st.rttMs != null) put("rttMs", st.rttMs) else put("rttMs", JSONObject.NULL)
                    if (st.observedIp != null) put("observedIp", st.observedIp) else put("observedIp", JSONObject.NULL)
                },
            )
        }

        return JSONObject().apply {
            put("available", true)
            put("bridgeVersion", BRIDGE_VERSION)
            put("contractVersion", CONTRACT_VERSION)
            put("platform", "android")
            put("connectionState", connectionState)
            put("transportMode", transportMode)
            put("vpnState", vpnState)
            put("lifecycleState", lifecycleState)
            put("httpBaseUrl", httpBaseUrl)
            put("cid", engine.session?.cidHex ?: JSONObject.NULL)
            put("p384Epoch", engine.p384.currentKeys?.epoch ?: JSONObject.NULL)
            put("p384KeyFp", engine.p384.currentKeys?.keyFingerprint ?: JSONObject.NULL)
            put("activeRadioCount", activeSlots.size)
            put("activeRadioSlots", JSONArray(activeSlots))
            put("handoffCount", radioManager.handoffCount())
            put("recommendedQuantizationBits", recommendedQuantBits)
            put("radios", radiosArr)
            put(
                "permissions",
                JSONObject().apply {
                    put("internet", true)
                    put("networkState", true)
                    put("changeNetworkState", changeNetworkStateGranted)
                    put("vpnConsent", vpnConsentGranted)
                    put("notifications", notificationsGranted)
                },
            )
            if (lastErrorCode != null) {
                put(
                    "lastError",
                    JSONObject().apply {
                        put("code", lastErrorCode)
                        put("message", lastErrorMessage ?: "")
                        put("recoverable", lastErrorRecoverable)
                        put("atMs", lastErrorAtMs ?: System.currentTimeMillis())
                    },
                )
            } else {
                put("lastError", JSONObject.NULL)
            }
        }
    }
}
