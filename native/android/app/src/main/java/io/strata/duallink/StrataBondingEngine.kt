package io.strata.duallink

import android.net.VpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.util.concurrent.atomic.AtomicInteger

/**
 * Live Android Dual/Tri-Radio Strata Bonding Engine.
 *
 * - Bootstraps 64-bit CID + ephemeral session token via HTTPS/HTTP `/api/strata/session`.
 * - Sends HMAC-SHA-256 authenticated `STRA v1` datagrams over pinned physical radio sockets
 *   directly to the Strata UDP Concentrator (`server.ts:3001` or `strata-native concentrator`).
 * - Automatically promotes SemantLink (`SL`/`SD`/`SA`) frames to multi-radio mirroring with
 *   ASD ISM-aligned AES-256-GCM encryption and reports `recommendedQuantizationBits` (12/10/8).
 */
class StrataBondingEngine(
    private val radioManager: DualRadioManager,
    private val vpnService: VpnService? = null,
) {
    data class SessionCredentials(
        val cidHex: String,
        val cidBytes: ByteArray,
        val token: String,
        val aesKey: ByteArray,
    )

    data class DispatchSummary(
        val framesSent: Int,
        val acksReceived: Int,
        val pathsUsed: List<Int>,
        val semantLinkKind: String?,
        val recommendedQuantBits: Int,
    )

    private val seqCounter = AtomicInteger(0)
    @Volatile
    var session: SessionCredentials? = null
        private set

    suspend fun bootstrapSession(httpBaseUrl: String): SessionCredentials = withContext(Dispatchers.IO) {
        val url = URL("${httpBaseUrl.trimEnd('/')}/api/strata/session")
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "POST"
            connectTimeout = 5000
            readTimeout = 5000
        }
        val code = conn.responseCode
        if (code !in 200..299) {
            throw IllegalStateException("Session bootstrap HTTP $code")
        }
        val body = conn.inputStream.bufferedReader().use { it.readText() }
        val json = JSONObject(body)
        val cidHex = json.getString("cid")
        val token = json.getString("token")
        val cidBytes = StrataWire.parseCidHex(cidHex)
        val creds = SessionCredentials(
            cidHex = cidHex,
            cidBytes = cidBytes,
            token = token,
            aesKey = StrataWire.deriveAes256GcmKey(token, cidBytes),
        )
        session = creds
        creds
    }

    /**
     * Dispatches a raw IP packet, SemantLink descriptor, or binary payload across all live pinned
     * radios. Falls back to the system default route if no pinned radio handles are available yet.
     */
    suspend fun sendBondedPayload(
        udpHost: String,
        udpPort: Int,
        streamId: Int,
        payload: ByteArray,
        encryptAes256Gcm: Boolean = true,
        fecK: Int = 3,
    ): DispatchSummary = withContext(Dispatchers.IO) {
        val creds = session ?: throw IllegalStateException("Call bootstrapSession() first")
        val remoteAddr = InetAddress.getByName(udpHost)
        val semantLinkKind = StrataWire.detectSemantLinkMagic(payload)
        val forceMirror = semantLinkKind != null

        val activeSlots = radioManager.activeSlots()
        val sockets: List<Pair<Int, DatagramSocket>> = if (activeSlots.isNotEmpty()) {
            activeSlots.mapNotNull { slot ->
                radioManager.openPinnedUdpSocket(slot, vpnService)?.let { slot to it }
            }
        } else {
            val fallback = DatagramSocket().apply {
                vpnService?.protect(this)
                soTimeout = 600
            }
            listOf(0 to fallback)
        }

        val chunkSize = 1100
        val chunks = mutableListOf<ByteArray>()
        var offset = 0
        while (offset < payload.size || chunks.isEmpty()) {
            val end = minOf(payload.size, offset + chunkSize)
            chunks.add(payload.copyOfRange(offset, end))
            offset = end
            if (offset >= payload.size) break
        }

        var framesSent = 0
        var acksReceived = 0
        val usedSlots = linkedSetOf<Int>()
        var lastRecQuantBits = if (sockets.size >= 2) 12 else 8

        try {
            val blocks = chunks.chunked(fecK.coerceIn(2, 16))
            for ((blockIdx, blockChunks) in blocks.withIndex()) {
                val encoded = StrataFec.encodeBlock(blockIdx, blockChunks)
                for (shard in encoded.dataShards) {
                    val seq = seqCounter.getAndIncrement()
                    val isLast = (blockIdx == blocks.lastIndex && shard.shardIndex == encoded.dataShards.lastIndex)
                    val flags = (StrataWire.FLAG_FEC_ENABLED or if (isLast) StrataWire.FLAG_FIN else 0).toByte()

                    val targets = if (forceMirror && sockets.size >= 2) {
                        sockets
                    } else {
                        listOf(sockets[seq % sockets.size])
                    }

                    targets.forEachIndexed { copyIdx, (slot, sock) ->
                        val frameType = if (copyIdx == 0) StrataWire.FRAME_DATA else StrataWire.FRAME_MIRROR_DUP
                        val wireBody = if (encryptAes256Gcm) {
                            StrataWire.encryptAes256Gcm(
                                key = creds.aesKey,
                                cid = creds.cidBytes,
                                streamId = streamId,
                                globalSeq = seq,
                                frameType = frameType,
                                pathSlot = slot.toByte(),
                                plaintext = shard.data,
                            )
                        } else {
                            shard.data
                        }

                        val hdr = StrataWire.FrameHeader(
                            frameType = frameType,
                            pathSlot = slot.toByte(),
                            flags = flags,
                            cid = creds.cidBytes,
                            streamId = streamId,
                            globalSeq = seq,
                            blockId = blockIdx,
                            fecK = encoded.k.toByte(),
                            shardIndex = shard.shardIndex.toByte(),
                            originalLen = wireBody.size,
                        )
                        val signed = StrataWire.signUdpDatagram(StrataWire.encodeFrame(hdr, wireBody), creds.token)
                        val t0 = System.nanoTime()
                        sock.send(DatagramPacket(signed, signed.size, remoteAddr, udpPort))
                        framesSent++
                        usedSlots.add(slot)

                        val rxBuf = ByteArray(512)
                        val rxPkt = DatagramPacket(rxBuf, rxBuf.size)
                        runCatching {
                            sock.receive(rxPkt)
                            val raw = StrataWire.verifyUdpDatagram(rxBuf.copyOf(rxPkt.length), creds.token)
                            val decoded = raw?.let { StrataWire.decodeFrame(it) }
                            if (decoded != null && decoded.first.frameType == StrataWire.FRAME_ACK) {
                                acksReceived++
                                val rttMs = (System.nanoTime() - t0) / 1_000_000.0
                                radioManager.updateRtt(slot, rttMs)
                                if (decoded.second.size >= 5) {
                                    lastRecQuantBits = decoded.second[4].toInt() and 0xFF
                                }
                            }
                        }
                    }
                }

                // Send XOR-FEC parity shard on backup radio when plaintext FEC is active
                if (encoded.k >= 2 && !encryptAes256Gcm) {
                    val (paritySlot, paritySock) = sockets.last()
                    val parityHdr = StrataWire.FrameHeader(
                        frameType = StrataWire.FRAME_FEC_PARITY,
                        pathSlot = paritySlot.toByte(),
                        flags = StrataWire.FLAG_FEC_ENABLED.toByte(),
                        cid = creds.cidBytes,
                        streamId = streamId,
                        globalSeq = blockIdx * encoded.k,
                        blockId = blockIdx,
                        fecK = encoded.k.toByte(),
                        shardIndex = encoded.k.toByte(),
                        originalLen = encoded.parityShard.size,
                    )
                    val signedParity = StrataWire.signUdpDatagram(
                        StrataWire.encodeFrame(parityHdr, encoded.parityShard),
                        creds.token,
                    )
                    paritySock.send(DatagramPacket(signedParity, signedParity.size, remoteAddr, udpPort))
                    framesSent++
                    usedSlots.add(paritySlot)
                }
            }
        } finally {
            for ((_, sock) in sockets) {
                runCatching { sock.close() }
            }
        }

        DispatchSummary(
            framesSent = framesSent,
            acksReceived = acksReceived,
            pathsUsed = usedSlots.toList().sorted(),
            semantLinkKind = semantLinkKind,
            recommendedQuantBits = lastRecQuantBits,
        )
    }
}
