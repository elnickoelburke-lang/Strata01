package io.strata.duallink

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import java.net.DatagramSocket
import java.util.concurrent.ConcurrentHashMap

/**
 * Holds simultaneous active Android OS Network handles across physical radios:
 * - Slot 0: Wi-Fi (`TRANSPORT_WIFI`) / Tactical Local Link
 * - Slot 1: 5G NR / LTE Cellular (`TRANSPORT_CELLULAR`)
 * - Slot 2: Android 15+ Direct-to-Phone Satellite (`TRANSPORT_SATELLITE`, API 35+)
 *
 * Uses `network.bindSocket(socket)` and `vpnService?.protect(socket)` so each UDP socket
 * bypasses the TUN interface and stays strictly pinned to its physical modem.
 */
class DualRadioManager(
    context: Context,
    private val onStateChanged: (Map<Int, RadioStatus>) -> Unit,
) {
    data class RadioStatus(
        val slot: Int,
        val label: String,
        val available: Boolean,
        val rttMs: Double? = null,
    )

    private val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private val networks = ConcurrentHashMap<Int, Network>()
    private val callbacks = mutableListOf<ConnectivityManager.NetworkCallback>()
    private val rttMap = ConcurrentHashMap<Int, Double>()

    fun start() {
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

    fun stop() {
        for (cb in callbacks) {
            runCatching { cm.unregisterNetworkCallback(cb) }
        }
        callbacks.clear()
        networks.clear()
        emitState()
    }

    private fun registerTransport(slot: Int, label: String, transport: Int) {
        val request = NetworkRequest.Builder()
            .addTransportType(transport)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                networks[slot] = network
                emitState()
            }

            override fun onLost(network: Network) {
                if (networks[slot] == network) {
                    networks.remove(slot)
                    rttMap.remove(slot)
                    emitState()
                }
            }
        }
        callbacks.add(cb)
        runCatching { cm.requestNetwork(request, cb) }
    }

    fun activeSlots(): List<Int> = networks.keys().toList().sorted()

    fun updateRtt(slot: Int, rttMs: Double) {
        val prev = rttMap[slot]
        rttMap[slot] = if (prev == null) rttMs else prev * 0.75 + rttMs * 0.25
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

    private fun emitState() {
        val state = linkedMapOf(
            0 to RadioStatus(0, "Wi-Fi", networks.containsKey(0), rttMap[0]),
            1 to RadioStatus(1, "5G / LTE", networks.containsKey(1), rttMap[1]),
            2 to RadioStatus(2, "Satellite NTN", networks.containsKey(2), rttMap[2]),
        )
        onStateChanged(state)
    }
}
