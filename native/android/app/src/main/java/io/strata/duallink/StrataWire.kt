package io.strata.duallink

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.zip.CRC32
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Exact 36-byte STRA v1 big-endian wire codec, constant-time HMAC-SHA-256 UDP packet signing,
 * and ASD ISM-aligned AES-256-GCM + HKDF-SHA-384 payload encryption.
 *
 * Byte-for-byte compatible with Strata `server.ts` and `/native/rust-linux`.
 */
object StrataWire {
    const val MAGIC: Int = 0x53545241 // "STRA"
    const val VERSION: Byte = 1
    const val HEADER_SIZE: Int = 36
    const val UDP_HMAC_TAG_LEN: Int = 32

    const val FLAG_FIN: Int = 0x01
    const val FLAG_FEC_ENABLED: Int = 0x02

    const val FRAME_DATA: Byte = 1
    const val FRAME_FEC_PARITY: Byte = 2
    const val FRAME_MIRROR_DUP: Byte = 3
    const val FRAME_PROBE: Byte = 4
    const val FRAME_ACK: Byte = 5

    data class FrameHeader(
        val version: Byte = VERSION,
        val frameType: Byte,
        val pathSlot: Byte,
        val flags: Byte = 0,
        val cid: ByteArray, // 8 bytes
        val streamId: Int,
        val globalSeq: Int,
        val blockId: Int = 0,
        val fecK: Byte = 0,
        val shardIndex: Byte = 0,
        val originalLen: Int = 0,
    )

    fun parseCidHex(cidHex: String): ByteArray {
        val clean = cidHex.trim()
        require(clean.length == 16) { "CID must be 16 hex characters (64-bit)" }
        return ByteArray(8) { i ->
            clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }

    fun encodeFrame(header: FrameHeader, payload: ByteArray): ByteArray {
        require(header.cid.size == 8) { "CID must be 8 bytes" }
        val buf = ByteBuffer.allocate(HEADER_SIZE + payload.size).order(ByteOrder.BIG_ENDIAN)
        buf.putInt(MAGIC)
        buf.put(header.version)
        buf.put(header.frameType)
        buf.put(header.pathSlot)
        buf.put(header.flags)
        buf.put(header.cid)
        buf.putInt(header.streamId)
        buf.putInt(header.globalSeq)
        buf.putInt(header.blockId)
        buf.put(header.fecK)
        buf.put(header.shardIndex)
        buf.putShort((header.originalLen and 0xFFFF).toShort())
        buf.putInt(0) // CRC32 placeholder [32..36]
        buf.put(payload)

        val out = buf.array()
        val crc = computeCrc32(out, 0, 32, out, HEADER_SIZE, payload.size)
        out[32] = ((crc ushr 24) and 0xFF).toByte()
        out[33] = ((crc ushr 16) and 0xFF).toByte()
        out[34] = ((crc ushr 8) and 0xFF).toByte()
        out[35] = (crc and 0xFF).toByte()
        return out
    }

    fun decodeFrame(bytes: ByteArray): Pair<FrameHeader, ByteArray>? {
        if (bytes.size < HEADER_SIZE) return null
        val buf = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN)
        if (buf.int != MAGIC) return null

        val version = buf.get()
        if (version != VERSION) return null
        val frameType = buf.get()
        val pathSlot = buf.get()
        val flags = buf.get()
        val cid = ByteArray(8)
        buf.get(cid)
        val streamId = buf.int
        val globalSeq = buf.int
        val blockId = buf.int
        val fecK = buf.get()
        val shardIndex = buf.get()
        val originalLen = buf.short.toInt() and 0xFFFF
        val receivedCrc = buf.int.toLong() and 0xFFFFFFFFL

        val payloadLen = bytes.size - HEADER_SIZE
        val computedCrc = computeCrc32(bytes, 0, 32, bytes, HEADER_SIZE, payloadLen)
        if (computedCrc != receivedCrc) return null

        val payload = bytes.copyOfRange(HEADER_SIZE, bytes.size)
        return Pair(
            FrameHeader(
                version = version,
                frameType = frameType,
                pathSlot = pathSlot,
                flags = flags,
                cid = cid,
                streamId = streamId,
                globalSeq = globalSeq,
                blockId = blockId,
                fecK = fecK,
                shardIndex = shardIndex,
                originalLen = originalLen,
            ),
            payload,
        )
    }

    private fun computeCrc32(
        head: ByteArray,
        headOff: Int,
        headLen: Int,
        body: ByteArray,
        bodyOff: Int,
        bodyLen: Int,
    ): Long {
        val crc = CRC32()
        crc.update(head, headOff, headLen)
        if (bodyLen > 0) crc.update(body, bodyOff, bodyLen)
        return crc.value and 0xFFFFFFFFL
    }

    /** Appends 32-byte HMAC-SHA-256 over the full STRA v1 frame for authenticated UDP ingress. */
    fun signUdpDatagram(frame: ByteArray, sessionToken: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(sessionToken.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        val tag = mac.doFinal(frame)
        return frame + tag
    }

    /** Constant-time HMAC-SHA-256 verification on incoming UDP datagrams (ACKs/data). */
    fun verifyUdpDatagram(packet: ByteArray, sessionToken: String): ByteArray? {
        if (packet.size <= UDP_HMAC_TAG_LEN) return null
        val split = packet.size - UDP_HMAC_TAG_LEN
        val frame = packet.copyOfRange(0, split)
        val receivedTag = packet.copyOfRange(split, packet.size)

        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(sessionToken.toByteArray(Charsets.UTF_8), "HmacSHA256"))
        val expectedTag = mac.doFinal(frame)
        return if (MessageDigest.isEqual(expectedTag, receivedTag)) frame else null
    }

    /**
     * HKDF-SHA-384 (RFC 5869) 256-bit AES-GCM traffic key derivation aligned with ASD ISM AACAs.
     * Matches Rust `derive_aes256_gcm_key` byte-for-byte.
     */
    fun deriveAes256GcmKey(sessionToken: String, cid: ByteArray): ByteArray {
        // HKDF-Extract(salt=cid, IKM=sessionToken) using HMAC-SHA-384
        val extract = Mac.getInstance("HmacSHA384")
        extract.init(SecretKeySpec(cid, "HmacSHA384"))
        val prk = extract.doFinal(sessionToken.toByteArray(Charsets.UTF_8))

        // HKDF-Expand(PRK, info="STRATA-V1-ASD-ISM-AES256-GCM-KEY", L=32) — single block counter 0x01
        val info = "STRATA-V1-ASD-ISM-AES256-GCM-KEY".toByteArray(Charsets.UTF_8)
        val expand = Mac.getInstance("HmacSHA384")
        expand.init(SecretKeySpec(prk, "HmacSHA384"))
        expand.update(info)
        expand.update(0x01.toByte())
        return expand.doFinal().copyOf(32)
    }

    private fun buildGcmNonce(
        streamId: Int,
        globalSeq: Int,
        frameType: Byte,
        pathSlot: Byte,
    ): ByteArray {
        val buf = ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN)
        buf.putInt(streamId)
        buf.putInt(globalSeq)
        buf.put(frameType)
        buf.put(pathSlot)
        buf.put(0x53.toByte()) // 'S'
        buf.put(0x54.toByte()) // 'T'
        return buf.array()
    }

    fun encryptAes256Gcm(
        key: ByteArray,
        cid: ByteArray,
        streamId: Int,
        globalSeq: Int,
        frameType: Byte,
        pathSlot: Byte,
        plaintext: ByteArray,
    ): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val nonce = buildGcmNonce(streamId, globalSeq, frameType, pathSlot)
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(cid)
        return cipher.doFinal(plaintext)
    }

    fun decryptAes256Gcm(
        key: ByteArray,
        cid: ByteArray,
        streamId: Int,
        globalSeq: Int,
        frameType: Byte,
        pathSlot: Byte,
        ciphertext: ByteArray,
    ): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val nonce = buildGcmNonce(streamId, globalSeq, frameType, pathSlot)
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        cipher.updateAAD(cid)
        return cipher.doFinal(ciphertext)
    }

    const val SEMANTIC_STREAM_ID_MIN: Int = 2
    const val SEMANTIC_STREAM_ID_MAX: Int = 9
    const val DEFAULT_SEMANTIC_STREAM_ID: Int = 2
    const val SE_V1_HEADER_BYTES: Int = 32

    fun isReservedSemanticStreamId(streamId: Int): Boolean =
        streamId in SEMANTIC_STREAM_ID_MIN..SEMANTIC_STREAM_ID_MAX

    /**
     * Detects SemantLink v2 magic headers (`SL`, `SD`, `SA`, and 32-byte E2EE `SE` v1)
     * for automatic multi-radio mirror priority (zero-FEC-buffering-delay failover objective).
     */
    fun detectSemantLinkMagic(payload: ByteArray): String? {
        if (payload.size < 3 || payload[0] != 'S'.code.toByte()) return null
        return when (payload[1]) {
            'L'.code.toByte() -> "SL"
            'D'.code.toByte() -> "SD"
            'A'.code.toByte() -> "SA"
            'E'.code.toByte() -> {
                if (
                    payload.size >= SE_V1_HEADER_BYTES &&
                    payload[2] == 0x01.toByte() &&
                    payload[3] == 0x01.toByte()
                ) {
                    "SE"
                } else {
                    null
                }
            }
            else -> null
        }
    }

    /**
     * Canonical SemantLink v2 quantization ceiling strictly in `{16, 12, 8}` (never `10`).
     */
    fun computeRecommendedQuantBits(
        activePaths: Int,
        lossPct: Double = 0.0,
        rttMs: Double = 0.0,
    ): Int = when {
        activePaths <= 1 || lossPct > 10.0 -> 8
        lossPct >= 3.0 || rttMs >= 140.0 -> 12
        else -> 16
    }

    /** Normalizes any quantization bit-depth hint into canonical `{16, 12, 8}` (snaps legacy 10 -> 12). */
    fun normalizeQuantBits(bits: Int): Int = when {
        bits >= 16 -> 16
        bits >= 10 -> 12
        else -> 8
    }
}
