/**
 * Real Systematic XOR-Parity Forward Error Correction (FEC) Engine.
 * Encodes every block of k real data shards into (k data + 1 parity) shards,
 * storing exact byte lengths inside a 2-byte length prefix so any single lost
 * shard in a block is mathematically reconstructed bit-for-bit at 0-RTT without
 * waiting for retransmission.
 */

export interface FecBlockEncoded {
  blockId: number;
  k: number;
  dataShards: Array<{ shardIndex: number; originalLen: number; data: Uint8Array }>;
  parityShard: Uint8Array; // First 2 bytes = XOR of originalLengths, rest = XOR of padded payloads
}

export function encodeFecBlock(
  blockId: number,
  chunks: Uint8Array[]
): FecBlockEncoded {
  const k = chunks.length;
  let maxLen = 0;
  for (const c of chunks) {
    if (c.byteLength > maxLen) maxLen = c.byteLength;
  }

  // Parity payload layout: [lenXorHi, lenXorLo, ...payloadXor(maxLen)]
  const parityShard = new Uint8Array(2 + maxLen);
  let lenXor = 0;

  const dataShards = chunks.map((chunk, idx) => {
    lenXor ^= chunk.byteLength & 0xffff;
    for (let i = 0; i < chunk.byteLength; i++) {
      parityShard[2 + i] ^= chunk[i];
    }
    return {
      shardIndex: idx,
      originalLen: chunk.byteLength,
      data: chunk,
    };
  });

  parityShard[0] = (lenXor >>> 8) & 0xff;
  parityShard[1] = lenXor & 0xff;

  return {
    blockId,
    k,
    dataShards,
    parityShard,
  };
}

/**
 * Attempts real bit-exact reconstruction of a single missing data shard
 * from (k - 1) received data shards + the block's parity shard.
 */
export function tryReconstructMissingShard(
  k: number,
  receivedData: Map<number, { originalLen: number; data: Uint8Array }>,
  parityShard: Uint8Array | null
): { shardIndex: number; data: Uint8Array } | null {
  if (!parityShard || parityShard.byteLength < 2) return null;
  if (receivedData.size !== k - 1) return null;

  // Locate the single missing index in [0..k-1]
  let missingIndex = -1;
  for (let i = 0; i < k; i++) {
    if (!receivedData.has(i)) {
      missingIndex = i;
      break;
    }
  }
  if (missingIndex === -1) return null;

  // Recover exact original byte length via XOR
  let recoveredLen = ((parityShard[0] << 8) | parityShard[1]) & 0xffff;
  for (const shard of receivedData.values()) {
    recoveredLen ^= shard.originalLen & 0xffff;
  }

  const maxPayloadLen = parityShard.byteLength - 2;
  if (recoveredLen > maxPayloadLen) return null;

  // Recover exact payload bytes via XOR
  const recovered = new Uint8Array(recoveredLen);
  for (let i = 0; i < recoveredLen; i++) {
    recovered[i] = parityShard[2 + i];
  }

  for (const shard of receivedData.values()) {
    const limit = Math.min(recoveredLen, shard.data.byteLength);
    for (let i = 0; i < limit; i++) {
      recovered[i] ^= shard.data[i];
    }
  }

  return { shardIndex: missingIndex, data: recovered };
}
