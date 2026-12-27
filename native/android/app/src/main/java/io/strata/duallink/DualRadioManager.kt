package io.strata.duallink

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Holds simultaneous active Android OS Network handles across physical radios:
 * - Slot 0: Wi-Fi (`TRANSPORT_WIFI`) / Tactical Local Link
 * - Slot 1: 5G NR / LTE Cellular (`TRANSPORT_CELLULAR`)
 * - Slot 2: Android 15+ Direct-to-Phone Satellite (`TRANSPORT_SATELLITE`, API 35+)
 *
 * Owned exclusively by [StrataDualLinkController] so Activity UI, JS Bridge, and
 * [StrataVpnService] share one authoritative physical radio table with zero competing callbacks.
 */
class DualRadioManager(
    context: Context,
    private val onStateChanged: (Map<Int, RadioStatus>) -> Unit,
    private val onPermissionError: ((String) -> Unit)? = null,
) {
    data class RadioStatus(
        val slot: Int,
        val label: String,
        val available: Boolean,
        val rttMs: Double? = null,
        val observedIp: String? = null,
    )

    private val appContext = context.applicationContext
    private val cm = appContext.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val networks = ConcurrentHashMap<Int, Network>()
    private val callbacks = mutableListOf<ConnectivityManager.NetworkCallback>()
    private val rttMap = ConcurrentHashMap<Int, Double>()
    private val ipMap = ConcurrentHashMap<Int, String>()
    private val handoffCounter = AtomicInteger(0)

    @Volatile
    var started: Boolean = false
        private set

    @Synchronized
    fun start() {
        if (started) {
            emitState()
            return
        }
        started = true
        registerTransport(slot = 0, label = "Wi-Fi", transport = NetworkCapabilities.TRANSPORT_WIFI)
        registerTransport(slot = 1, label = "5G/LTE", transport = NetworkCapabilities.TRANSPORT_CELLULAR)
        if (Build.VERSION.SDK_INT >= 35) {
            registerTransport(
                slot = 2,
                label = "Satellite NTN",
                transport = NetworkCapabilities.TRANSPORT_SATELLITE,
            )
        }
        emitState()
    }

    @Synchronized
    fun stop() {
        if (!started) return
        started = false
        for (cb in callbacks) {
            runCatching { cm.unregisterNetworkCallback(cb) }
        }
        callbacks.clear()
        networks.clear()
        rttMap.clear()
        ipMap.clear()
        emitState()
    }

    private fun registerTransport(slot: Int, label: String, transport: Int) {
        val request = NetworkRequest.Builder()
            .addTransportType(transport)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val prev = networks.put(slot, network)
                if (prev != null && prev != network) {
                    handoffCounter.incrementAndGet()
                }
                emitState()
            }

            override fun onLost(network: Network) {
                if (networks[slot] == network) {
                    networks.remove(slot)
                    rttMap.remove(slot)
                    ipMap.remove(slot)
                    handoffCounter.incrementAndGet()
                    emitState()
                }
            }
        }
        callbacks.add(cb)
        try {
            cm.requestNetwork(request, cb)
        } catch (sec: SecurityException) {
            onPermissionError?.invoke("Missing CHANGE_NETWORK_STATE permission for $label: ${sec.message}")
        } catch (_: Exception) {
            // Device may lack this transport hardware (e.g., non-cellular tablet or pre-API-35 NTN)
        }
    }

    fun activeSlots(): List<Int> = networks.keys().toList().sorted()

    fun handoffCount(): Int = handoffCounter.get()

    fun getSnapshot(): Map<Int, RadioStatus> = linkedMapOf(
        0 to RadioStatus(0, "Wi-Fi", networks.containsKey(0), rttMap[0], ipMap[0]),
        1 to RadioStatus(1, "5G / LTE", networks.containsKey(1), rttMap[1], ipMap[1]),
        2 to RadioStatus(2, "Satellite NTN", networks.containsKey(2), rttMap[2], ipMap[2]),
    )

    fun updateRtt(slot: Int, rttMs: Double, observedIp: String? = null) {
        val prev = rttMap[slot]
        rttMap[slot] = if (prev == null) rttMs else prev * 0.75 + rttMs * 0.25
        if (!observedIp.isNullOrBlank()) {
            ipMap[slot] = observedIp
        }
        emitState()
    }

    /**
     * Opens a UDP `DatagramSocket` pinned strictly to the specified physical radio slot.
     * When running inside `StrataVpnService`, passes the socket through `vpn.protect()` to prevent routing loops.
     */
    fun openPinnedUdpSocket(slot: Int, vpnService: VpnService? = null): DatagramSocket? {
        val network = networks[slot] ?: return null
        val socket = DatagramSocket()
        vpnService?.protect(socket)
        network.bindSocket(socket)
        socket.soTimeout = 600
        return socket
    }

    /**
     * Opens an HTTP/HTTPS `HttpURLConnection` pinned strictly to the specified physical radio slot
     * via `network.openConnection(url)`. Falls back to default route if slot is unavailable.
     */
    fun openPinnedHttpConnection(slot: Int, url: URL): HttpURLConnection {
        val network = networks[slot]
        val conn = if (network != null) {
            network.openConnection(url) as HttpURLConnection
        } else {
            url.openConnection() as HttpURLConnection
        }
        conn.connectTimeout = 8000
        conn.readTimeout = 8000
        return conn
    }

    private fun emitState() {
        onStateChanged(getSnapshot())
    }
}
