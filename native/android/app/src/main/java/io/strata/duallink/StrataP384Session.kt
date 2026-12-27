package io.strata.duallink

import android.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.nio.ByteBuffer
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * Automated Mutual ECDSA P-384 + Ephemeral ECDH P-384 Key Exchange & Zero-Drop Rotation for Android.
 *
 * Byte-for-byte compatible with Strata `server.ts` (`/api/strata/handshake`, `/api/strata/handshake/rotate`)
 * and `/native/rust-linux/src/p384.rs`.
 * - Curve: NIST P-384 (`secp384r1`)
 * - Signatures: `SHA384withECDSA`
 * - Key Derivation: SHA-384 transcript salt -> HKDF-SHA-384 -> 256-bit `aeadKey` + 256-bit `udpMacKey`
 * - Zero-Drop Rotation: Retains previous epoch keys for 30s grace window during live re-keying.
 */
class StrataP384Session(
    val deviceId: String = "android-strata-field-01",
) {
    companion object {
        const val KEY_ROTATION_MAX_AGE_MS = 300_000L
        const val KEY_ROTATION_MAX_FRAMES = 50_000L
        const val KEY_ROTATION_GRACE_MS = 30_000L
    }

    data class EpochKeys(
        val epoch: Int,
        val aeadKey: ByteArray,
        val udpMacKey: ByteArray,
        val keyFingerprint: String,
        val createdAtMs: Long,
        var framesUsed: Long = 0,
    )

    private val rng = SecureRandom()
    private val identityKeyPair: KeyPair = generateP384KeyPair()
    private val identityPubPem: String = encodeSpkiPem(identityKeyPair.public)

    @Volatile
    private var serverIdentityKey: PublicKey? = null

    @Volatile
    var currentKeys: EpochKeys? = null
        private set

    @Volatile
    private var previousKeys: EpochKeys? = null

    @Volatile
    private var previousExpiresAtMs: Long = 0L

    fun reset() {
        currentKeys = null
        previousKeys = null
        previousExpiresAtMs = 0L
        serverIdentityKey = null
    }

    fun needsRotation(): Boolean {
        val cur = currentKeys ?: return true
        return (System.currentTimeMillis() - cur.createdAtMs) >= KEY_ROTATION_MAX_AGE_MS ||
            cur.framesUsed >= KEY_ROTATION_MAX_FRAMES
    }

    fun signUdpFrame(frame: ByteArray): ByteArray {
        val cur = currentKeys ?: throw IllegalStateException("P-384 handshake not completed")
        cur.framesUsed += 1
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(cur.udpMacKey, "HmacSHA256"))
        val tag = mac.doFinal(frame)
        return frame + tag
    }

    /** Constant-time verification against current epoch key or previous epoch during 30s grace window. */
    fun verifyUdpDatagram(packet: ByteArray): Triple<ByteArray, Int, ByteArray>? {
        if (packet.size <= StrataWire.UDP_HMAC_TAG_LEN + StrataWire.HEADER_SIZE) return null
        val split = packet.size - StrataWire.UDP_HMAC_TAG_LEN
        val frame = packet.copyOfRange(0, split)
        val tag = packet.copyOfRange(split, packet.size)

        val cur = currentKeys
        if (cur != null && verifyTag(frame, tag, cur.udpMacKey)) {
            return Triple(frame, cur.epoch, cur.aeadKey)
        }
        val prev = previousKeys
        if (prev != null && System.currentTimeMillis() <= previousExpiresAtMs && verifyTag(frame, tag, prev.udpMacKey)) {
            return Triple(frame, prev.epoch, prev.aeadKey)
        }
        return null
    }

    suspend fun handshakeOrRotate(
        httpBaseUrl: String,
        cidHex: String,
        cidBytes: ByteArray,
        token: String,
        isRotation: Boolean,
        connectionFactory: ((URL) -> HttpURLConnection)? = null,
    ): EpochKeys = withContext(Dispatchers.IO) {
        val nextEpoch = if (isRotation) {
            (currentKeys?.epoch ?: throw IllegalStateException("Must handshake before rotating")) + 1
        } else {
            1
        }

        val clientEph = generateP384KeyPair()
        val clientEphPem = encodeSpkiPem(clientEph.public)
        val clientNonce = ByteArray(16).also { rng.nextBytes(it) }
        val clientNonceHex = clientNonce.joinToString("") { "%02x".format(it) }

        val clientTranscript = "STRATA-P384-CLIENT-HELLO|$cidHex|$nextEpoch|$clientNonceHex|${clientEphPem.trim()}"
        val sig = Signature.getInstance("SHA384withECDSA").apply {
            initSign(identityKeyPair.private)
            update(clientTranscript.toByteArray(Charsets.UTF_8))
        }.sign()
        val sigB64 = Base64.encodeToString(sig, Base64.NO_WRAP)

        val path = if (isRotation) "/api/strata/handshake/rotate" else "/api/strata/handshake"
        val url = URL("${httpBaseUrl.trimEnd('/')}$path")
        val payloadJson = JSONObject().apply {
            if (!isRotation) {
                put("deviceId", deviceId)
                put("clientIdentityPubPem", identityPubPem)
            }
            put("clientEphemeralPubPem", clientEphPem)
            put("clientNonceHex", clientNonceHex)
            put("signatureB64", sigB64)
        }

        val conn = (connectionFactory?.invoke(url) ?: (url.openConnection() as HttpURLConnection)).apply {
            requestMethod = "POST"
            doOutput = true
            connectTimeout = 8000
            readTimeout = 8000
            setRequestProperty("Content-Type", "application/json")
            setRequestProperty("x-strata-cid", cidHex)
            setRequestProperty("Authorization", "Bearer $token")
        }
        conn.outputStream.use { it.write(payloadJson.toString().toByteArray(Charsets.UTF_8)) }

        val code = conn.responseCode
        if (code !in 200..299) {
            throw IllegalStateException("P-384 handshake rejected (HTTP $code)")
        }
        val respJson = JSONObject(conn.inputStream.bufferedReader().use { it.readText() })
        val respEpoch = respJson.getInt("epoch")
        val serverNonceHex = respJson.getString("serverNonceHex")
        val serverEphPem = respJson.getString("serverEphemeralPubPem")
        val serverSigB64 = respJson.getString("serverSignatureB64")
        val remoteKeyFp = respJson.getString("keyFingerprint")

        val pinnedServerKey = serverIdentityKey ?: run {
            val pem = respJson.getString("serverIdentityPubPem")
            decodeSpkiPem(pem).also { serverIdentityKey = it }
        }

        val serverTranscript =
            "STRATA-P384-SERVER-HELLO|$cidHex|$respEpoch|$clientNonceHex|$serverNonceHex|${serverEphPem.trim()}|${clientEphPem.trim()}"
        val serverSigOk = Signature.getInstance("SHA384withECDSA").apply {
            initVerify(pinnedServerKey)
            update(serverTranscript.toByteArray(Charsets.UTF_8))
        }.verify(Base64.decode(serverSigB64, Base64.DEFAULT))
        require(serverSigOk) { "Concentrator ECDSA P-384 signature verification failed" }

        val serverEphKey = decodeSpkiPem(serverEphPem)
        val sharedSecret = KeyAgreement.getInstance("ECDH").apply {
            init(clientEph.private)
            doPhase(serverEphKey, true)
        }.generateSecret()

        val serverNonce = hexToBytes(serverNonceHex)
        val derived = deriveEpochKeys(sharedSecret, cidBytes, respEpoch, clientNonce, serverNonce)
        require(derived.keyFingerprint == remoteKeyFp) {
            "Derived P-384 key fingerprint mismatch: local=${derived.keyFingerprint} remote=$remoteKeyFp"
        }

        previousKeys = currentKeys
        previousExpiresAtMs = System.currentTimeMillis() + KEY_ROTATION_GRACE_MS
        currentKeys = derived
        derived
    }

    private fun deriveEpochKeys(
        sharedSecret: ByteArray,
        cidBytes: ByteArray,
        epoch: Int,
        clientNonce: ByteArray,
        serverNonce: ByteArray,
    ): EpochKeys {
        val epochBytes = ByteBuffer.allocate(4).putInt(epoch).array()
        val salt = MessageDigest.getInstance("SHA-384").run {
            update(cidBytes)
            update(epochBytes)
            update(clientNonce)
            update(serverNonce)
            digest()
        }
        val aeadKey = hkdfSha384(sharedSecret, salt, "STRATA-P384-AES256-GCM-V1", 32)
        val udpMacKey = hkdfSha384(sharedSecret, salt, "STRATA-P384-UDP-HMAC-V1", 32)
        val fp = MessageDigest.getInstance("SHA-256").run {
            update(aeadKey)
            update(udpMacKey)
            digest()
        }.joinToString("") { "%02x".format(it) }.substring(0, 16)

        return EpochKeys(
            epoch = epoch,
            aeadKey = aeadKey,
            udpMacKey = udpMacKey,
            keyFingerprint = fp,
            createdAtMs = System.currentTimeMillis(),
        )
    }

    private fun hkdfSha384(ikm: ByteArray, salt: ByteArray, info: String, length: Int): ByteArray {
        val extract = Mac.getInstance("HmacSHA384").apply {
            init(SecretKeySpec(salt, "HmacSHA384"))
        }
        val prk = extract.doFinal(ikm)
        val expand = Mac.getInstance("HmacSHA384").apply {
            init(SecretKeySpec(prk, "HmacSHA384"))
            update(info.toByteArray(Charsets.UTF_8))
            update(0x01.toByte())
        }
        return expand.doFinal().copyOf(length)
    }

    private fun verifyTag(frame: ByteArray, receivedTag: ByteArray, macKey: ByteArray): Boolean {
        val mac = Mac.getInstance("HmacSHA256").apply {
            init(SecretKeySpec(macKey, "HmacSHA256"))
        }
        val expected = mac.doFinal(frame)
        return MessageDigest.isEqual(expected, receivedTag)
    }

    private fun generateP384KeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp384r1"), rng)
        }.generateKeyPair()

    private fun encodeSpkiPem(key: PublicKey): String {
        val b64 = Base64.encodeToString(key.encoded, Base64.NO_WRAP)
        val chunked = b64.chunked(64).joinToString("\n")
        return "-----BEGIN PUBLIC KEY-----\n$chunked\n-----END PUBLIC KEY-----\n"
    }

    private fun decodeSpkiPem(pem: String): PublicKey {
        val clean = pem
            .replace("-----BEGIN PUBLIC KEY-----", "")
            .replace("-----END PUBLIC KEY-----", "")
            .replace("\\s".toRegex(), "")
        val der = Base64.decode(clean, Base64.DEFAULT)
        return KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(der))
    }

    private fun hexToBytes(hex: String): ByteArray =
        ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
}
