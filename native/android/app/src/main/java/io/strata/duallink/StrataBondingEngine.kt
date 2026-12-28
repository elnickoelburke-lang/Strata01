package io.strata.duallink

import android.net.VpnService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger

/**
 * Live Android Dual/Tri-Radio Strata Bonding Engine.
 *
 * Supports BOTH:
 * 1. Dual-Radio HTTPS Bonding (`/api/strata/probe/:slot` + `/api/strata/ingest/:slot`) pinned to
 *    physical Wi-Fi (`Slot 0`), 5G/LTE (`Slot 1`), and Satellite NTN (`Slot 2`) via `Network.openConnection(url)`.
 * 2. Direct Authenticated UDP Dual-Link Ingress (`:3001`) via `Network.bindSocket(socket)` for
 *    Linux/VPS gateways and two-way `VpnService` TUN tunnels.
 * 3. Shared session synchronization with Strata01's TypeScript client so the native component
 *    and web app share a single 64-bit CID + Bearer token with zero competing sessions.
 */
class StrataBondingEngine(
    private val radioManager: DualRadioManager,
    @Volatile var vpnService: VpnService? = null,
) {
    data class TunnelNetworkConfig(
        val tunnelIpv4: String,
        val gatewayIpv4: String,
        val prefixLength: Int,
        val mtu: Int,
        val leaseId: String,
        val gatewayReady: Boolean,
    )

    data class SessionCredentials(
        val cidHex: String,
        val cidBytes: ByteArray,
        val token: String,
        val aesKey: ByteArray,
        val network: TunnelNetworkConfig? = null,
    )

    data class RadioProbeResult(
        val slot: Int,
        val ok: Boolean,
        val rttMs: Double,
        val observedIp: String,
    )

    data class DispatchSummary(
        val transport: String,
        val framesSent: Int,
        val acksReceived: Int,
        val pathsUsed: List<Int>,
        val semantLinkKind: String?,
        val recommendedQuantBits: Int,
        val serverVerified: Boolean? = null,
        val fecRecovered: Int = 0,
        val p384Epoch: Int? = null,
        val p384KeyFp: String? = null,
        val streamId: Int? = null,
        val chunkIdx: Int? = null,
    )

    private val seqCounter = AtomicInteger(0)
    private val streamCounter = AtomicInteger(50)
    private val semanticSeqByStream = ConcurrentHashMap<Int, AtomicInteger>()
    private val initializedSemanticStreams = ConcurrentHashMap.newKeySet<Int>()
    val p384 = StrataP384Session(deviceId = "android-strata-phone")

    @Volatile
    var session: SessionCredentials? = null
        private set

    fun clearSession() {
        session = null
        initializedSemanticStreams.clear()
        semanticSeqByStream.clear()
        p384.reset()
    }

    /**
     * Attaches an already-authenticated Strata01 CID + Bearer token from the TypeScript client
     * so native physical-radio transport shares the exact same session without creating duplicates.
     */
    fun attachExternalSession(
        cidHex: String,
        token: String,
        network: TunnelNetworkConfig? = null,
    ): SessionCredentials {
        val cleanCid = cidHex.trim().lowercase()
        val cidBytes = StrataWire.parseCidHex(cleanCid)
        val existing = session
        if (existing != null && existing.cidHex == cleanCid && existing.token == token &&
            (network == null || existing.network != null)
        ) {
            return existing
        }
        initializedSemanticStreams.clear()
        semanticSeqByStream.clear()
        p384.reset()
        val creds = SessionCredentials(
            cidHex = cleanCid,
            cidBytes = cidBytes,
            token = token,
            aesKey = StrataWire.deriveAes256GcmKey(token, cidBytes),
            network = network,
        )
        session = creds
        return creds
    }

    private fun readJsonResponse(conn: HttpURLConnection, label: String): JSONObject {
        val code = conn.responseCode
        val contentType = conn.contentType ?: ""
        val stream = if (code in 200..299) conn.inputStream else (conn.errorStream ?: conn.inputStream)
        val body = stream?.bufferedReader()?.use { it.readText() } ?: ""
        if (code !in 200..299) {
            throw IllegalStateException("$label HTTP $code")
        }
        val trimmed = body.trim()
        if (!trimmed.startsWith("{")) {
            throw IllegalStateException(
                "$label returned non-JSON ($contentType) — make sure you use your public Shared App URL or VPS URL.",
            )
        }
        return JSONObject(trimmed)
    }

    suspend fun bootstrapSession(httpBaseUrl: String): SessionCredentials = withContext(Dispatchers.IO) {
        val url = URL("${httpBaseUrl.trimEnd('/')}/api/strata/session")
        val preferredSlot = radioManager.activeSlots().firstOrNull() ?: 0
        val conn = radioManager.openPinnedHttpConnection(preferredSlot, url).apply {
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
        }
        conn.outputStream.use { it.write("{}".toByteArray(Charsets.UTF_8)) }
        val json = readJsonResponse(conn, "Session bootstrap")
        val cidHex = json.getString("cid")
        val token = json.getString("token")
        attachExternalSession(cidHex, token, parseTunnelNetwork(json.optJSONObject("network")))
    }

    private fun parseTunnelNetwork(json: JSONObject?): TunnelNetworkConfig {
        require(json != null) { "Session bootstrap omitted its tunnel network lease" }
        val tunnelIpv4 = json.getString("tunnelIpv4")
        val gatewayIpv4 = json.getString("gatewayIpv4")
        val prefixLength = json.getInt("prefixLength")
        val mtu = json.getInt("mtu")
        val leaseId = json.getString("leaseId")
        val gatewayReady = json.optBoolean("gatewayReady", false)
        val ipv4Pattern = Regex("^(?:[0-9]{1,3}\\.){3}[0-9]{1,3}$")
        require(ipv4Pattern.matches(tunnelIpv4) && tunnelIpv4.split('.').all { it.toInt() in 0..255 }) {
            "Session lease contains an invalid tunnel IPv4 address"
        }
        require(ipv4Pattern.matches(gatewayIpv4) && gatewayIpv4.split('.').all { it.toInt() in 0..255 }) {
            "Session lease contains an invalid gateway IPv4 address"
        }
        require(prefixLength == 32) { "Unsupported tunnel lease prefix length" }
        require(mtu in 576..9000) { "Session lease contains an invalid MTU" }
        require(leaseId.isNotBlank()) { "Session lease ID is missing" }
        require(gatewayReady) { "Linux gateway sidecar is not connected; refusing to establish a default-route VPN" }
        return TunnelNetworkConfig(tunnelIpv4, gatewayIpv4, prefixLength, mtu, leaseId, gatewayReady)
    }

    suspend fun ensureSessionNetwork(httpBaseUrl: String): SessionCredentials = withContext(Dispatchers.IO) {
        val current = session ?: return@withContext bootstrapSession(httpBaseUrl)
        if (current.network != null) return@withContext current
        val url = URL("${httpBaseUrl.trimEnd('/')}/api/strata/session/join")
        val preferredSlot = radioManager.activeSlots().firstOrNull() ?: 0
        val conn = radioManager.openPinnedHttpConnection(preferredSlot, url).apply {
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
        }
        val body = JSONObject().apply {
            put("cid", current.cidHex)
            put("token", current.token)
        }
        conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
        val json = readJsonResponse(conn, "Session lease refresh")
        attachExternalSession(current.cidHex, current.token, parseTunnelNetwork(json.optJSONObject("network")))
    }

    /**
     * Probes every active physical radio concurrently (Wi-Fi Slot 0 + 5G Slot 1 + Satellite Slot 2)
     * over pinned HTTPS connections and performs mutual ECDSA/ECDH P-384 key exchange.
     */
    suspend fun probeRadiosAndHandshakeHttps(httpBaseUrl: String): Pair<List<RadioProbeResult>, StrataP384Session.EpochKeys> =
        withContext(Dispatchers.IO) {
            val creds = session ?: bootstrapSession(httpBaseUrl)
            val preferredSlot = radioManager.activeSlots().firstOrNull() ?: 0
            val epochKeys = p384.currentKeys ?: p384.handshakeOrRotate(
                httpBaseUrl = httpBaseUrl,
                cidHex = creds.cidHex,
                cidBytes = creds.cidBytes,
                token = creds.token,
                isRotation = false,
                connectionFactory = { u -> radioManager.openPinnedHttpConnection(preferredSlot, u) },
            )

            val slots = radioManager.activeSlots().ifEmpty { listOf(0) }
            val probes = slots.map { slot ->
                async(Dispatchers.IO) {
                    val url = URL("${httpBaseUrl.trimEnd('/')}/api/strata/probe/$slot")
                    val t0 = System.nanoTime()
                    runCatching {
                        val conn = radioManager.openPinnedHttpConnection(slot, url).apply {
                            requestMethod = "GET"
                            setRequestProperty("x-strata-cid", creds.cidHex)
                            setRequestProperty("Authorization", "Bearer ${creds.token}")
                        }
                        val json = readJsonResponse(conn, "Probe slot $slot")
                        val rttMs = (System.nanoTime() - t0) / 1_000_000.0
                        val ip = json.optString("clientIp", "unknown")
                        radioManager.updateRtt(slot, rttMs, ip)
                        RadioProbeResult(slot = slot, ok = true, rttMs = rttMs, observedIp = ip)
                    }.getOrElse {
                        RadioProbeResult(slot = slot, ok = false, rttMs = 0.0, observedIp = "err")
                    }
                }
            }.awaitAll()

            Pair(probes, epochKeys)
        }

    /**
     * Ensures a persistent SemantLink v2 `kind: "semantic-stream"` exists on the concentrator
     * for reserved stream IDs `2..9` (Contract v1.1.0).
     */
    suspend fun initSemanticStreamOverHttps(
        httpBaseUrl: String,
        streamId: Int = StrataWire.DEFAULT_SEMANTIC_STREAM_ID,
    ): Boolean = withContext(Dispatchers.IO) {
        require(StrataWire.isReservedSemanticStreamId(streamId)) {
            "Semantic streamId must be in reserved range ${StrataWire.SEMANTIC_STREAM_ID_MIN}..${StrataWire.SEMANTIC_STREAM_ID_MAX}"
        }
        if (initializedSemanticStreams.contains(streamId)) return@withContext true
        val creds = session ?: bootstrapSession(httpBaseUrl)
        val slot = radioManager.activeSlots().firstOrNull() ?: 0
        val initUrl = URL("${httpBaseUrl.trimEnd('/')}/api/strata/stream/init")
        val initBody = JSONObject().apply {
            put("streamId", streamId)
            put("kind", "semantic-stream")
            put("fileName", "semantlink-stream-$streamId.bin")
            put("mimeType", "application/octet-stream")
            put("expectedChunks", 0)
            put("expectedBytes", 0)
            put("clientSha256", "")
        }
        val conn = radioManager.openPinnedHttpConnection(slot, initUrl).apply {
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("x-strata-cid", creds.cidHex)
            setRequestProperty("Authorization", "Bearer ${creds.token}")
        }
        conn.outputStream.use { it.write(initBody.toString().toByteArray(Charsets.UTF_8)) }
        readJsonResponse(conn, "Semantic stream init")
        initializedSemanticStreams.add(streamId)
        true
    }

    /**
     * Sends a single genuine SemantLink v2 binary frame (`SL`, `SD`, `SA`, or 32-byte E2EE `SE` v1)
     * across physical Wi-Fi + 5G + Satellite NTN pinned HTTPS paths on reserved stream IDs `2..9`.
     * Never double-encrypts `SE` v1 frames.
     */
    suspend fun sendSemanticFrameOverHttps(
        httpBaseUrl: String,
        payload: ByteArray,
        streamId: Int = StrataWire.DEFAULT_SEMANTIC_STREAM_ID,
        forceKeyframeFlag: Boolean = false,
    ): DispatchSummary = withContext(Dispatchers.IO) {
        require(StrataWire.isReservedSemanticStreamId(streamId)) {
            "Semantic streamId must be in reserved range ${StrataWire.SEMANTIC_STREAM_ID_MIN}..${StrataWire.SEMANTIC_STREAM_ID_MAX}"
        }
        val creds = session ?: bootstrapSession(httpBaseUrl)
        initSemanticStreamOverHttps(httpBaseUrl, streamId)

        val base = httpBaseUrl.trimEnd('/')
        val magic = StrataWire.detectSemantLinkMagic(payload)
        val isKeyframe = forceKeyframeFlag || magic == "SL"
        val shouldMirror = magic == "SL" || magic == "SA" || magic == "SE" || isKeyframe
        val slots = radioManager.activeSlots().ifEmpty { listOf(0) }
        val chunkIdx = semanticSeqByStream.computeIfAbsent(streamId) { AtomicInteger(0) }.getAndIncrement()
        val flags = (if (isKeyframe) 0x04 else 0x00).toByte()
        val targetSlots = if (shouldMirror && slots.size >= 2) slots else listOf(slots[chunkIdx % slots.size])

        val jobs = targetSlots.mapIndexed { copyIdx, slot ->
            async(Dispatchers.IO) {
                val frameType = if (copyIdx == 0) StrataWire.FRAME_DATA else StrataWire.FRAME_MIRROR_DUP
                val hdr = StrataWire.FrameHeader(
                    frameType = frameType,
                    pathSlot = slot.toByte(),
                    flags = flags,
                    cid = creds.cidBytes,
                    streamId = streamId,
                    globalSeq = chunkIdx,
                    blockId = 0,
                    fecK = 0,
                    shardIndex = 0,
                    originalLen = payload.size,
                )
                val frameBytes = StrataWire.encodeFrame(hdr, payload)
                val ingestUrl = URL("$base/api/strata/ingest/$slot")
                val t0 = System.nanoTime()
                val conn = radioManager.openPinnedHttpConnection(slot, ingestUrl).apply {
                    requestMethod = "POST"
                    doOutput = true
                    setRequestProperty("Content-Type", "application/octet-stream")
                    setRequestProperty("x-strata-cid", creds.cidHex)
                    setRequestProperty("Authorization", "Bearer ${creds.token}")
                }
                conn.outputStream.use { it.write(frameBytes) }
                val ack = readJsonResponse(conn, "Semantic ingest slot $slot")
                radioManager.updateRtt(slot, (System.nanoTime() - t0) / 1_000_000.0)
                Pair(slot, ack)
            }
        }

        var framesSent = 0
        var acksReceived = 0
        val usedSlots = linkedSetOf<Int>()
        for ((slot, ack) in jobs.awaitAll()) {
            framesSent++
            usedSlots.add(slot)
            if (ack.optBoolean("ok", false)) acksReceived++
        }

        DispatchSummary(
            transport = "HTTPS Dual-Radio Semantic",
            framesSent = framesSent,
            acksReceived = acksReceived,
            pathsUsed = usedSlots.toList().sorted(),
            semantLinkKind = magic,
            recommendedQuantBits = StrataWire.computeRecommendedQuantBits(usedSlots.size),
            p384Epoch = p384.currentKeys?.epoch,
            p384KeyFp = p384.currentKeys?.keyFingerprint,
            streamId = streamId,
            chunkIdx = chunkIdx,
        )
    }

    /**
     * Dispatches a receiver-to-sender Picture Loss Indication (PLI) over pinned HTTPS.
     */
    suspend fun sendPliOverHttps(
        httpBaseUrl: String,
        streamId: Int = StrataWire.DEFAULT_SEMANTIC_STREAM_ID,
        reason: String = "missing-keyframe",
    ): Boolean = withContext(Dispatchers.IO) {
        require(StrataWire.isReservedSemanticStreamId(streamId)) {
            "Semantic streamId must be in reserved range ${StrataWire.SEMANTIC_STREAM_ID_MIN}..${StrataWire.SEMANTIC_STREAM_ID_MAX}"
        }
        val creds = session ?: bootstrapSession(httpBaseUrl)
        val slot = radioManager.activeSlots().firstOrNull() ?: 0
        val pliUrl = URL("${httpBaseUrl.trimEnd('/')}/api/strata/stream/$streamId/pli")
        val body = JSONObject().apply {
            put("reason", reason)
        }
        val conn = radioManager.openPinnedHttpConnection(slot, pliUrl).apply {
            requestMethod = "POST"
            doOutput = true
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("x-strata-cid", creds.cidHex)
            setRequestProperty("Authorization", "Bearer ${creds.token}")
        }
        conn.outputStream.use { it.write(body.toString().toByteArray(Charsets.UTF_8)) }
        val json = readJsonResponse(conn, "PLI request")
        json.optBoolean("ok", false)
    }

    /**
     * Bonds a payload concurrently across physical Wi-Fi (Slot 0) and 5G/LTE (Slot 1) over pinned
     * HTTPS `/api/strata/ingest/:slot` connections — works straight against AI Studio / Cloud Run URLs!
     */
    suspend fun sendBondedPayloadOverHttps(
        httpBaseUrl: String,
        payload: ByteArray,
        encryptAes256Gcm: Boolean = true,
        fecK: Int = 3,
        dropFirstShardForFecProof: Boolean = false,
    ): DispatchSummary = withContext(Dispatchers.IO) {
        val creds = session ?: bootstrapSession(httpBaseUrl)
        val preferredSlot = radioManager.activeSlots().firstOrNull() ?: 0
        val epochKeys = p384.currentKeys ?: p384.handshakeOrRotate(
            httpBaseUrl = httpBaseUrl,
            cidHex = creds.cidHex,
            cidBytes = creds.cidBytes,
            token = creds.token,
            isRotation = false,
            connectionFactory = { u -> radioManager.openPinnedHttpConnection(preferredSlot, u) },
        )

        val base = httpBaseUrl.trimEnd('/')
        val semantLinkKind = StrataWire.detectSemantLinkMagic(payload)
        val isSeV1 = semantLinkKind == "SE"
        val streamId = if (semantLinkKind != null) StrataWire.DEFAULT_SEMANTIC_STREAM_ID else streamCounter.getAndIncrement()
        val isSemanticStream = StrataWire.isReservedSemanticStreamId(streamId)
        val forceMirror = semantLinkKind != null || isSemanticStream
        // Never double-encrypt or disable XOR-FEC when carrying SemantLink SE v1 E2EE frames.
        val useTransportAead = encryptAes256Gcm && !isSeV1 && !isSemanticStream
        val slots = radioManager.activeSlots().ifEmpty { listOf(0) }

        if (isSemanticStream) {
            initSemanticStreamOverHttps(httpBaseUrl, streamId)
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

        val registerStream = !useTransportAead && !isSemanticStream
        if (registerStream) {
            val initUrl = URL("$base/api/strata/stream/init")
            val initBody = JSONObject().apply {
                put("streamId", streamId)
                put("expectedChunks", chunks.size)
                put("expectedBytes", payload.size)
                put("kind", "file")
                put("fileName", "android-dual-radio-test.bin")
                put("mimeType", "application/octet-stream")
                put("clientSha256", sha256Hex(payload))
            }
            val initConn = radioManager.openPinnedHttpConnection(slots.first(), initUrl).apply {
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
                setRequestProperty("x-strata-cid", creds.cidHex)
                setRequestProperty("Authorization", "Bearer ${creds.token}")
            }
            initConn.outputStream.use { it.write(initBody.toString().toByteArray(Charsets.UTF_8)) }
            readJsonResponse(initConn, "Stream init")
        }

        var framesSent = 0
        var acksReceived = 0
        var fecRecovered = 0
        val usedSlots = linkedSetOf<Int>()
        val blocks = chunks.chunked(fecK.coerceIn(2, 16))
        var streamSeq = 0

        for ((blockIdx, blockChunks) in blocks.withIndex()) {
            val encoded = StrataFec.encodeBlock(blockIdx, blockChunks)
            for (shard in encoded.dataShards) {
                val seq = if (registerStream) streamSeq++ else seqCounter.getAndIncrement()
                val isLast = (blockIdx == blocks.lastIndex && shard.shardIndex == encoded.dataShards.lastIndex)
                val flags = (StrataWire.FLAG_FEC_ENABLED or if (isLast) StrataWire.FLAG_FIN else 0).toByte()

                if (dropFirstShardForFecProof && registerStream && blockIdx == 0 && shard.shardIndex == 0 && encoded.k >= 2) {
                    continue
                }

                val targetSlots = if (forceMirror && slots.size >= 2) {
                    slots
                } else {
                    listOf(slots[seq % slots.size])
                }

                val jobs = targetSlots.mapIndexed { copyIdx, slot ->
                    async(Dispatchers.IO) {
                        val frameType = if (copyIdx == 0) StrataWire.FRAME_DATA else StrataWire.FRAME_MIRROR_DUP
                        val wireBody = if (useTransportAead) {
                            StrataWire.encryptAes256Gcm(
                                key = epochKeys.aeadKey,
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
                        val frameBytes = StrataWire.encodeFrame(hdr, wireBody)
                        val ingestUrl = URL("$base/api/strata/ingest/$slot")
                        val t0 = System.nanoTime()
                        val conn = radioManager.openPinnedHttpConnection(slot, ingestUrl).apply {
                            requestMethod = "POST"
                            doOutput = true
                            setRequestProperty("Content-Type", "application/octet-stream")
                            setRequestProperty("x-strata-cid", creds.cidHex)
                            setRequestProperty("Authorization", "Bearer ${creds.token}")
                        }
                        conn.outputStream.use { it.write(frameBytes) }
                        val ack = readJsonResponse(conn, "Ingest slot $slot")
                        val rttMs = (System.nanoTime() - t0) / 1_000_000.0
                        radioManager.updateRtt(slot, rttMs)
                        Pair(slot, ack)
                    }
                }

                for ((slot, ack) in jobs.awaitAll()) {
                    framesSent++
                    usedSlots.add(slot)
                    if (ack.optBoolean("ok", false)) {
                        acksReceived++
                        if (!ack.isNull("fecRecoveredSeq")) fecRecovered++
                    }
                }
            }

            if (encoded.k >= 2 && !useTransportAead) {
                val paritySlot = slots.last()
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
                val parityBytes = StrataWire.encodeFrame(parityHdr, encoded.parityShard)
                val ingestUrl = URL("$base/api/strata/ingest/$paritySlot")
                val t0 = System.nanoTime()
                val conn = radioManager.openPinnedHttpConnection(paritySlot, ingestUrl).apply {
                    requestMethod = "POST"
                    doOutput = true
                    setRequestProperty("Content-Type", "application/octet-stream")
                    setRequestProperty("x-strata-cid", creds.cidHex)
                    setRequestProperty("Authorization", "Bearer ${creds.token}")
                }
                conn.outputStream.use { it.write(parityBytes) }
                val ack = readJsonResponse(conn, "Parity slot $paritySlot")
                radioManager.updateRtt(paritySlot, (System.nanoTime() - t0) / 1_000_000.0)
                framesSent++
                usedSlots.add(paritySlot)
                if (ack.optBoolean("ok", false)) {
                    acksReceived++
                    if (!ack.isNull("fecRecoveredSeq")) fecRecovered++
                }
            }
        }

        var serverVerified: Boolean? = null
        if (registerStream) {
            val finUrl = URL("$base/api/strata/stream/$streamId/finalize")
            val finConn = radioManager.openPinnedHttpConnection(slots.first(), finUrl).apply {
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
                setRequestProperty("x-strata-cid", creds.cidHex)
                setRequestProperty("Authorization", "Bearer ${creds.token}")
            }
            finConn.outputStream.use { it.write("{}".toByteArray(Charsets.UTF_8)) }
            val finJson = readJsonResponse(finConn, "Finalize")
            serverVerified = finJson.optBoolean("verified", false)
            fecRecovered = maxOf(fecRecovered, finJson.optInt("fecRecoveredShards", 0))
        }

        DispatchSummary(
            transport = "HTTPS Dual-Radio",
            framesSent = framesSent,
            acksReceived = acksReceived,
            pathsUsed = usedSlots.toList().sorted(),
            semantLinkKind = semantLinkKind,
            recommendedQuantBits = StrataWire.computeRecommendedQuantBits(usedSlots.size),
            serverVerified = serverVerified,
            fecRecovered = fecRecovered,
            p384Epoch = epochKeys.epoch,
            p384KeyFp = epochKeys.keyFingerprint,
            streamId = streamId,
        )
    }

    /**
     * Dispatches a raw IP packet, SemantLink descriptor, or binary payload across all live pinned
     * radios via direct authenticated UDP port 3001 (for Linux/VPS concentrators).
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
        val isSeV1 = semantLinkKind == "SE"
        val isSemanticStream = StrataWire.isReservedSemanticStreamId(streamId)
        val forceMirror = semantLinkKind != null || isSemanticStream
        val useTransportAead = encryptAes256Gcm && !isSeV1 && !isSemanticStream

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
        var lastRecQuantBits = StrataWire.computeRecommendedQuantBits(sockets.size)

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
                        val wireBody = if (useTransportAead) {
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
                                    lastRecQuantBits = StrataWire.normalizeQuantBits(
                                        decoded.second[4].toInt() and 0xFF
                                    )
                                }
                            }
                        }
                    }
                }

                if (encoded.k >= 2 && !useTransportAead) {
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
            transport = "UDP :$udpPort",
            framesSent = framesSent,
            acksReceived = acksReceived,
            pathsUsed = usedSlots.toList().sorted(),
            semantLinkKind = semantLinkKind,
            recommendedQuantBits = lastRecQuantBits,
            streamId = streamId,
        )
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }
}
