package io.strata.duallink

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Full Two-Way Android `VpnService` TUN Tunnel (`10.88.0.2/24`, MTU 1380).
 *
 * Uses the single shared [StrataDualLinkController] so there are zero competing
 * `DualRadioManager`, `StrataBondingEngine`, or `StrataP384Session` instances.
 */
class StrataVpnService : VpnService() {
    companion object {
        const val ACTION_START = "io.strata.duallink.START_VPN"
        const val ACTION_STOP = "io.strata.duallink.STOP_VPN"
        const val EXTRA_HTTP_URL = "http_url"
        const val EXTRA_UDP_HOST = "udp_host"
        const val EXTRA_UDP_PORT = "udp_port"
        const val TWO_WAY_TUN_STREAM_ID = 8800
        private const val NOTIFICATION_CHANNEL_ID = "strata_duallink_vpn"
        private const val NOTIFICATION_ID = 8802
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunnelJob: Job? = null
    private var tunInterface: ParcelFileDescriptor? = null
    private val pinnedSockets = ConcurrentHashMap<Int, DatagramSocket>()
    private val seenReturnSeqs = Collections.newSetFromMap(ConcurrentHashMap<Int, Boolean>())
    private val outSeq = AtomicInteger(1)
    private lateinit var controller: StrataDualLinkController

    override fun onCreate() {
        super.onCreate()
        controller = StrataDualLinkController.getInstance(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            stopForegroundCompat()
            stopSelf()
            return START_NOT_STICKY
        }

        val httpUrl = intent?.getStringExtra(EXTRA_HTTP_URL) ?: controller.httpBaseUrl
        val udpHost = intent?.getStringExtra(EXTRA_UDP_HOST) ?: controller.udpHost
        val udpPort = intent?.getIntExtra(EXTRA_UDP_PORT, controller.udpPort) ?: controller.udpPort

        promoteToForeground()
        startTunnel(httpUrl, udpHost, udpPort)
        return START_STICKY
    }

    private fun promoteToForeground() {
        val nm = getSystemService(NotificationManager::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm != null) {
            val channel = NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                "Strata Dual-Link Tunnel",
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = "Active Wi-Fi + 5G + Satellite NTN bonded transport"
            }
            nm.createNotificationChannel(channel)
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, NOTIFICATION_CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        val notification = builder
            .setContentTitle("Strata Dual-Link Active")
            .setContentText("Multi-radio bonded tunnel starting")
            .setSmallIcon(android.R.drawable.stat_sys_upload_done)
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun startTunnel(httpUrl: String, udpHost: String, udpPort: Int) {
        stopTunnel()
        controller.ensureRadioMonitoringStarted()
        val rm = controller.radioManager
        val bonding = controller.engine
        bonding.vpnService = this
        val p384 = bonding.p384

        tunnelJob = scope.launch {
            val tunnelScope = this
            val creds = runCatching { bonding.ensureSessionNetwork(httpUrl) }
                .onFailure { err ->
                    controller.notifyVpnStateChanged("error", "Session bootstrap failed: ${err.message}")
                }
                .getOrNull() ?: return@launch

            val lease = creds.network ?: run {
                controller.notifyVpnStateChanged("error", "Session bootstrap did not provide a tunnel IPv4 lease")
                stopForegroundCompat()
                stopSelf()
                return@launch
            }
            val builder = Builder()
                .setSession("Strata Two-Way Dual-Link Tunnel")
                .addAddress(lease.tunnelIpv4, lease.prefixLength)
                .addRoute("0.0.0.0", 0)
                .setMtu(lease.mtu)
            val pfd = builder.establish()
            if (pfd == null) {
                controller.notifyVpnStateChanged("error", "Android VpnService.Builder.establish() returned null")
                stopForegroundCompat()
                stopSelf()
                return@launch
            }
            tunInterface = pfd
            controller.notifyVpnStateChanged("active")

            runCatching {
                if (p384.currentKeys == null) {
                    val slot = rm.activeSlots().firstOrNull() ?: 0
                    p384.handshakeOrRotate(
                        httpBaseUrl = httpUrl,
                        cidHex = creds.cidHex,
                        cidBytes = creds.cidBytes,
                        token = creds.token,
                        isRotation = false,
                        connectionFactory = { u -> rm.openPinnedHttpConnection(slot, u) },
                    )
                }
            }.onFailure { err ->
                controller.notifyVpnStateChanged("error", "P-384 handshake failed: ${err.message}")
                return@launch
            }

            val remoteAddr = InetAddress.getByName(udpHost)
            val tunIn = FileInputStream(pfd.fileDescriptor)
            val tunOut = FileOutputStream(pfd.fileDescriptor)
            val tunWriteLock = Any()

            fun refreshPinnedSockets() {
                val slots = rm.activeSlots().ifEmpty { listOf(0) }
                for (slot in slots) {
                    if (!pinnedSockets.containsKey(slot)) {
                        val sock = rm.openPinnedUdpSocket(slot, this@StrataVpnService)
                            ?: DatagramSocket().apply { protect(this) }
                        sock.soTimeout = 0
                        pinnedSockets[slot] = sock
                        launchReturnReceiver(tunnelScope, slot, sock, p384, creds.cidBytes, tunOut, tunWriteLock)
                    }
                }
            }

            refreshPinnedSockets()

            // Coroutine 1: 10s NAT Keepalive & Automatic Zero-Drop P-384 Key Rotation
            launch {
                var kaSeq = 1
                while (isActive) {
                    refreshPinnedSockets()
                    if (p384.needsRotation()) {
                        runCatching {
                            val slot = rm.activeSlots().firstOrNull() ?: 0
                            p384.handshakeOrRotate(
                                httpBaseUrl = httpUrl,
                                cidHex = creds.cidHex,
                                cidBytes = creds.cidBytes,
                                token = creds.token,
                                isRotation = true,
                                connectionFactory = { u -> rm.openPinnedHttpConnection(slot, u) },
                            )
                        }
                    }
                    val epoch = p384.currentKeys?.epoch ?: 0
                    for ((slot, sock) in pinnedSockets) {
                        val hdr = StrataWire.FrameHeader(
                            frameType = StrataWire.FRAME_PROBE,
                            pathSlot = slot.toByte(),
                            flags = ((epoch and 0x3F) shl 2).toByte(),
                            cid = creds.cidBytes,
                            streamId = 0,
                            globalSeq = kaSeq,
                            blockId = epoch,
                            originalLen = 4,
                        )
                        val kaFrame = StrataWire.encodeFrame(
                            hdr,
                            byteArrayOf('K'.code.toByte(), 'A'.code.toByte(), slot.toByte(), (kaSeq and 0xFF).toByte()),
                        )
                        runCatching {
                            val signed = p384.signUdpFrame(kaFrame)
                            sock.send(DatagramPacket(signed, signed.size, remoteAddr, udpPort))
                        }
                    }
                    kaSeq++
                    delay(10_000L)
                }
            }

            // Coroutine 2: Outbound TUN IPv4 Reader -> P-384 AES-256-GCM -> Multi-Radio Bonded Send
            val packetBuf = ByteArray(1500)
            while (isActive) {
                val readLen = runCatching { tunIn.read(packetBuf) }.getOrDefault(-1)
                if (readLen <= 0) break
                val ipPacket = packetBuf.copyOf(readLen)
                val keys = p384.currentKeys ?: continue
                val seq = outSeq.getAndIncrement()

                val entries = pinnedSockets.entries.toList()
                entries.forEachIndexed { idx, (slot, sock) ->
                    val frameType = if (idx == 0) StrataWire.FRAME_DATA else StrataWire.FRAME_MIRROR_DUP
                    runCatching {
                        val ct = StrataWire.encryptAes256Gcm(
                            key = keys.aeadKey,
                            cid = creds.cidBytes,
                            streamId = TWO_WAY_TUN_STREAM_ID,
                            globalSeq = seq,
                            frameType = frameType,
                            pathSlot = slot.toByte(),
                            plaintext = ipPacket,
                        )
                        val hdr = StrataWire.FrameHeader(
                            frameType = frameType,
                            pathSlot = slot.toByte(),
                            flags = ((keys.epoch and 0x3F) shl 2).toByte(),
                            cid = creds.cidBytes,
                            streamId = TWO_WAY_TUN_STREAM_ID,
                            globalSeq = seq,
                            blockId = keys.epoch,
                            fecK = 1,
                            shardIndex = 0,
                            originalLen = ct.size,
                        )
                        val signed = p384.signUdpFrame(StrataWire.encodeFrame(hdr, ct))
                        sock.send(DatagramPacket(signed, signed.size, remoteAddr, udpPort))
                    }
                }
            }
        }
    }

    private fun launchReturnReceiver(
        tunnelScope: CoroutineScope,
        slot: Int,
        sock: DatagramSocket,
        p384: StrataP384Session,
        cidBytes: ByteArray,
        tunOut: FileOutputStream,
        tunWriteLock: Any,
    ) {
        tunnelScope.launch {
            val rxBuf = ByteArray(2048)
            val rxPkt = DatagramPacket(rxBuf, rxBuf.size)
            while (isActive && !sock.isClosed) {
                val ok = runCatching { sock.receive(rxPkt) }.isSuccess
                if (!ok) break
                val packet = rxBuf.copyOf(rxPkt.length)
                val verified = p384.verifyUdpDatagram(packet) ?: continue
                val (rawFrame, _, aeadKey) = verified
                val decoded = StrataWire.decodeFrame(rawFrame) ?: continue
                val (hdr, payload) = decoded

                if (hdr.frameType == StrataWire.FRAME_DATA || hdr.frameType == StrataWire.FRAME_MIRROR_DUP) {
                    if (seenReturnSeqs.size > 8192) seenReturnSeqs.clear()
                    if (!seenReturnSeqs.add(hdr.globalSeq)) continue

                    runCatching {
                        val clearIp = StrataWire.decryptAes256Gcm(
                            key = aeadKey,
                            cid = cidBytes,
                            streamId = hdr.streamId,
                            globalSeq = hdr.globalSeq,
                            frameType = hdr.frameType,
                            pathSlot = hdr.pathSlot,
                            ciphertext = payload,
                        )
                        synchronized(tunWriteLock) {
                            tunOut.write(clearIp)
                        }
                    }
                }
            }
            pinnedSockets.remove(slot, sock)
        }
    }

    private fun stopTunnel() {
        // Cancel the entire tunnel coroutine tree before closing its TUN descriptor/sockets.
        // This prevents keepalive/receiver children from reopening sockets after STOP.
        tunnelJob?.cancel()
        tunnelJob = null
        for ((_, sock) in pinnedSockets) {
            runCatching { sock.close() }
        }
        pinnedSockets.clear()
        seenReturnSeqs.clear()
        if (::controller.isInitialized) {
            if (controller.engine.vpnService === this) {
                controller.engine.vpnService = null
            }
            if (controller.vpnState == "active") {
                controller.notifyVpnStateChanged("inactive")
            }
        }
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    override fun onDestroy() {
        stopTunnel()
        scope.cancel()
        super.onDestroy()
    }
}
