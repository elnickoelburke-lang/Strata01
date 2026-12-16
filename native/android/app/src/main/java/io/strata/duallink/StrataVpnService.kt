package io.strata.duallink

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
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
 * - Performs mutual ECDSA P-384 + ephemeral ECDH P-384 handshake & automatic zero-drop key rotation.
 * - Outbound loop reads IPv4 packets from TUN, encrypts with Epoch `AES-256-GCM`, and mirrors/stripes
 *   across pinned Wi-Fi + 5G NR + Android 15 Satellite NTN sockets (`protect()` prevents routing loops).
 * - Inbound return-path listeners run concurrently on every pinned radio socket, verify HMAC-SHA-256
 *   against current or 30s-grace previous epoch keys, deduplicate mirrored packets, decrypt `AES-256-GCM`,
 *   and write decrypted return IPv4 packets directly back into Android's TUN interface.
 * - 10-second NAT keepalive heartbeats keep Carrier CGNAT / Starlink pinholes open across IP changes.
 */
class StrataVpnService : VpnService() {
    companion object {
        const val ACTION_START = "io.strata.duallink.START_VPN"
        const val ACTION_STOP = "io.strata.duallink.STOP_VPN"
        const val EXTRA_HTTP_URL = "http_url"
        const val EXTRA_UDP_HOST = "udp_host"
        const val EXTRA_UDP_PORT = "udp_port"
        const val TWO_WAY_TUN_STREAM_ID = 8800
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var tunInterface: ParcelFileDescriptor? = null
    private var radioManager: DualRadioManager? = null
    private val pinnedSockets = ConcurrentHashMap<Int, DatagramSocket>()
    private val seenReturnSeqs = Collections.newSetFromMap(ConcurrentHashMap<Int, Boolean>())
    private val outSeq = AtomicInteger(1)

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }

        val httpUrl = intent?.getStringExtra(EXTRA_HTTP_URL) ?: "http://10.0.2.2:3000"
        val udpHost = intent?.getStringExtra(EXTRA_UDP_HOST) ?: "10.0.2.2"
        val udpPort = intent?.getIntExtra(EXTRA_UDP_PORT, 3001) ?: 3001

        startTunnel(httpUrl, udpHost, udpPort)
        return START_STICKY
    }

    private fun startTunnel(httpUrl: String, udpHost: String, udpPort: Int) {
        stopTunnel()

        val builder = Builder()
            .setSession("Strata Two-Way Dual-Link Tunnel")
            .addAddress("10.88.0.2", 24)
            .addRoute("0.0.0.0", 0)
            .setMtu(1380)

        val pfd = builder.establish() ?: return
        tunInterface = pfd

        val rm = DualRadioManager(this) { /* Radio availability monitored live */ }
        rm.start()
        radioManager = rm

        val bonding = StrataBondingEngine(rm, vpnService = this)
        val p384 = StrataP384Session(deviceId = "android-vpn-node")

        scope.launch {
            val creds = runCatching { bonding.bootstrapSession(httpUrl) }.getOrNull() ?: return@launch
            runCatching {
                p384.handshakeOrRotate(httpUrl, creds.cidHex, creds.cidBytes, creds.token, isRotation = false)
            }.onFailure { return@launch }

            val remoteAddr = InetAddress.getByName(udpHost)
            val tunIn = FileInputStream(pfd.fileDescriptor)
            val tunOut = FileOutputStream(pfd.fileDescriptor)
            val tunWriteLock = Any()

            // Open long-lived protected UDP sockets on all live physical radios for two-way NAT traversal
            fun refreshPinnedSockets() {
                val slots = rm.activeSlots().ifEmpty { listOf(0) }
                for (slot in slots) {
                    if (!pinnedSockets.containsKey(slot)) {
                        val sock = rm.openPinnedUdpSocket(slot, this@StrataVpnService)
                            ?: DatagramSocket().apply { protect(this) }
                        sock.soTimeout = 0 // blocking receive inside dedicated return-path coroutine
                        pinnedSockets[slot] = sock
                        launchReturnReceiver(slot, sock, p384, creds.cidBytes, tunOut, tunWriteLock)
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
                            p384.handshakeOrRotate(
                                httpUrl,
                                creds.cidHex,
                                creds.cidBytes,
                                creds.token,
                                isRotation = true,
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

    /** Coroutine per physical radio: receives return-path bonded UDP frames, deduplicates, decrypts, writes into TUN. */
    private fun launchReturnReceiver(
        slot: Int,
        sock: DatagramSocket,
        p384: StrataP384Session,
        cidBytes: ByteArray,
        tunOut: FileOutputStream,
        tunWriteLock: Any,
    ) {
        scope.launch {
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
        for ((_, sock) in pinnedSockets) {
            runCatching { sock.close() }
        }
        pinnedSockets.clear()
        seenReturnSeqs.clear()
        radioManager?.stop()
        radioManager = null
        runCatching { tunInterface?.close() }
        tunInterface = null
    }

    override fun onDestroy() {
        stopTunnel()
        scope.cancel()
        super.onDestroy()
    }
}
