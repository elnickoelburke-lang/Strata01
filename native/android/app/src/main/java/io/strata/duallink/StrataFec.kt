package io.strata.duallink

/**
 * Exact Systematic XOR-FEC Codec byte-compatible with Strata `server.ts` and `/native/rust-linux`.
 * Parity shard layout: `[lenXorHi, lenXorLo, ...payloadXor(maxLen)]`.
 */
object StrataFec {
    data class FecShard(
        val shardIndex: Int,
        val originalLen: Int,
        val data: ByteArray,
    )

    data class FecBlock(
        val blockId: Int,
        val k: Int,
        val dataShards: List<FecShard>,
        val parityShard: ByteArray,
    )

    fun encodeBlock(blockId: Int, chunks: List<ByteArray>): FecBlock {
        val k = chunks.size
        val maxLen = chunks.maxOfOrNull { it.size } ?: 0
        val parity = ByteArray(2 + maxLen)
        var lenXor = 0

        val shards = chunks.mapIndexed { idx, chunk ->
            lenXor = lenXor xor (chunk.size and 0xFFFF)
            for (i in chunk.indices) {
                parity[2 + i] = (parity[2 + i].toInt() xor chunk[i].toInt()).toByte()
            }
            FecShard(idx, chunk.size, chunk)
        }

        parity[0] = ((lenXor ushr 8) and 0xFF).toByte()
        parity[1] = (lenXor and 0xFF).toByte()
        return FecBlock(blockId, k, shards, parity)
    }

    fun tryReconstructMissingShard(
        k: Int,
        received: Map<Int, FecShard>,
        parityShard: ByteArray?,
    ): Pair<Int, ByteArray>? {
        if (parityShard == null || parityShard.size < 2) return null
        if (received.size != k - 1) return null

        val missingIdx = (0 until k).firstOrNull { !received.containsKey(it) } ?: return null
        var recoveredLen = ((parityShard[0].toInt() and 0xFF) shl 8) or (parityShard[1].toInt() and 0xFF)
        for (shard in received.values) {
            recoveredLen = recoveredLen xor (shard.originalLen and 0xFFFF)
        }
        val maxPayloadLen = parityShard.size - 2
        if (recoveredLen > maxPayloadLen) return null

        val recovered = ByteArray(recoveredLen)
        System.arraycopy(parityShard, 2, recovered, 0, recoveredLen)
        for (shard in received.values) {
            val limit = minOf(recoveredLen, shard.data.size)
            for (i in 0 until limit) {
                recovered[i] = (recovered[i].toInt() xor shard.data[i].toInt()).toByte()
            }
        }
        return Pair(missingIdx, recovered)
    }
}
