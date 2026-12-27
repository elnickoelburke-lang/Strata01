package io.strata.duallink

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * JVM unit tests verifying STRA v1 framing, CRC-32 tamper detection, XOR-FEC reconstruction,
 * AES-256-GCM AEAD round-trip, and SemantLink v2 Contract v1.1.0 magic & quantization rules.
 */
class StrataWireAndFecTest {

    @Test
    fun encodeDecodeFrameAndRejectBitFlip() {
        val cid = StrataWire.parseCidHex("0123456789abcdef")
        val payload = byteArrayOf('S'.code.toByte(), 'L'.code.toByte(), 2, 16, 1, 2, 3, 4)
        val hdr = StrataWire.FrameHeader(
            frameType = StrataWire.FRAME_DATA,
            pathSlot = 0,
            flags = StrataWire.FLAG_FEC_ENABLED.toByte(),
            cid = cid,
            streamId = StrataWire.DEFAULT_SEMANTIC_STREAM_ID,
            globalSeq = 7,
            blockId = 1,
            fecK = 3,
            shardIndex = 0,
            originalLen = payload.size,
        )
        val encoded = StrataWire.encodeFrame(hdr, payload)
        assertEquals(StrataWire.HEADER_SIZE + payload.size, encoded.size)

        val decoded = StrataWire.decodeFrame(encoded)
        assertNotNull(decoded)
        assertEquals(StrataWire.DEFAULT_SEMANTIC_STREAM_ID, decoded!!.first.streamId)
        assertArrayEquals(payload, decoded.second)

        val tampered = encoded.copyOf()
        tampered[StrataWire.HEADER_SIZE] = (tampered[StrataWire.HEADER_SIZE].toInt() xor 0xFF).toByte()
        assertNull(StrataWire.decodeFrame(tampered))
    }

    @Test
    fun xorFecReconstructsUnevenMissingShard() {
        val s0 = ByteArray(1024) { (it * 3 and 0xFF).toByte() }
        val s1 = ByteArray(777) { ((it * 7 + 11) and 0xFF).toByte() }
        val s2 = ByteArray(1024) { ((it * 13 + 5) and 0xFF).toByte() }
        val block = StrataFec.encodeBlock(blockId = 0, chunks = listOf(s0, s1, s2))

        val partial = mapOf(
            0 to block.dataShards[0],
            2 to block.dataShards[2],
        )
        val rebuilt = StrataFec.tryReconstructMissingShard(3, partial, block.parityShard)
        assertNotNull(rebuilt)
        assertEquals(1, rebuilt!!.first)
        assertArrayEquals(s1, rebuilt.second)
    }

    @Test
    fun contractV110MagicAndQuantBitsNormalization() {
        assertEquals("SL", StrataWire.detectSemantLinkMagic(byteArrayOf('S'.code.toByte(), 'L'.code.toByte(), 2)))
        assertEquals("SD", StrataWire.detectSemantLinkMagic(byteArrayOf('S'.code.toByte(), 'D'.code.toByte(), 2)))
        assertEquals("SA", StrataWire.detectSemantLinkMagic(byteArrayOf('S'.code.toByte(), 'A'.code.toByte(), 2)))

        val seValid = ByteArray(32)
        seValid[0] = 'S'.code.toByte()
        seValid[1] = 'E'.code.toByte()
        seValid[2] = 0x01
        seValid[3] = 0x01
        assertEquals("SE", StrataWire.detectSemantLinkMagic(seValid))
        assertNull(StrataWire.detectSemantLinkMagic(seValid.copyOf(16)))

        assertTrue(StrataWire.isReservedSemanticStreamId(2))
        assertTrue(StrataWire.isReservedSemanticStreamId(9))
        assertFalse(StrataWire.isReservedSemanticStreamId(1))
        assertFalse(StrataWire.isReservedSemanticStreamId(10))

        assertEquals(16, StrataWire.computeRecommendedQuantBits(activePaths = 2, lossPct = 0.5, rttMs = 40.0))
        assertEquals(12, StrataWire.computeRecommendedQuantBits(activePaths = 2, lossPct = 4.0, rttMs = 40.0))
        assertEquals(8, StrataWire.computeRecommendedQuantBits(activePaths = 1, lossPct = 0.0, rttMs = 20.0))
        assertEquals(12, StrataWire.normalizeQuantBits(10))
        assertEquals(16, StrataWire.normalizeQuantBits(16))
        assertEquals(8, StrataWire.normalizeQuantBits(8))
    }

    @Test
    fun aes256GcmRoundTripAndUdpHmacVerify() {
        val cid = StrataWire.parseCidHex("fedcba9876543210")
        val token = "strata-test-session-token-256bit"
        val key = StrataWire.deriveAes256GcmKey(token, cid)
        val clear = "Strata unified dual-link payload".toByteArray(Charsets.UTF_8)
        val ct = StrataWire.encryptAes256Gcm(key, cid, 12, 1, StrataWire.FRAME_DATA, 0, clear)
        val pt = StrataWire.decryptAes256Gcm(key, cid, 12, 1, StrataWire.FRAME_DATA, 0, ct)
        assertArrayEquals(clear, pt)

        val signed = StrataWire.signUdpDatagram(ct, token)
        assertArrayEquals(ct, StrataWire.verifyUdpDatagram(signed, token))
        assertNull(StrataWire.verifyUdpDatagram(signed, "wrong-token"))
    }
}
