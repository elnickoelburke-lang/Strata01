//! Systematic XOR-Parity Forward Error Correction (FEC) Engine.
//! Byte-for-byte compatible with src/protocol/fec.ts and server.ts.

use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct FecShardData {
    pub shard_index: u8,
    pub original_len: u16,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct FecBlockEncoded {
    #[allow(dead_code)]
    pub block_id: u32,
    pub k: u8,
    pub data_shards: Vec<FecShardData>,
    /// Layout: [lenXorHi, lenXorLo, ...payloadXor(maxLen)]
    pub parity_shard: Vec<u8>,
}

pub fn encode_fec_block(block_id: u32, chunks: &[&[u8]]) -> FecBlockEncoded {
    let k = chunks.len() as u8;
    let max_len = chunks.iter().map(|c| c.len()).max().unwrap_or(0);
    let mut parity = vec![0u8; 2 + max_len];
    let mut len_xor: u16 = 0;

    let mut data_shards = Vec::with_capacity(chunks.len());
    for (idx, chunk) in chunks.iter().enumerate() {
        let len_u16 = chunk.len() as u16;
        len_xor ^= len_u16;
        for (i, &b) in chunk.iter().enumerate() {
            parity[2 + i] ^= b;
        }
        data_shards.push(FecShardData {
            shard_index: idx as u8,
            original_len: len_u16,
            data: chunk.to_vec(),
        });
    }

    parity[0] = (len_xor >> 8) as u8;
    parity[1] = (len_xor & 0xff) as u8;

    FecBlockEncoded {
        block_id,
        k,
        data_shards,
        parity_shard: parity,
    }
}

pub fn try_reconstruct_missing_shard(
    k: u8,
    received: &HashMap<u8, FecShardData>,
    parity_opt: Option<&[u8]>,
) -> Option<(u8, Vec<u8>)> {
    let parity = parity_opt?;
    if parity.len() < 2 || received.len() != (k as usize).saturating_sub(1) {
        return None;
    }

    let missing_idx = (0..k).find(|idx| !received.contains_key(idx))?;

    let mut recovered_len: u16 = ((parity[0] as u16) << 8) | (parity[1] as u16);
    for shard in received.values() {
        recovered_len ^= shard.original_len;
    }

    let recovered_usize = recovered_len as usize;
    if recovered_usize > parity.len() - 2 {
        return None;
    }

    let mut recovered = parity[2..2 + recovered_usize].to_vec();
    for shard in received.values() {
        let limit = recovered_usize.min(shard.data.len());
        for i in 0..limit {
            recovered[i] ^= shard.data[i];
        }
    }

    Some((missing_idx, recovered))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconstructs_uneven_missing_shard_bit_exact() {
        let s0: Vec<u8> = (0..4096).map(|i| (i * 31 % 251) as u8).collect();
        let s1: Vec<u8> = (0..3117).map(|i| (i * 17 % 239) as u8).collect();
        let s2: Vec<u8> = (0..4096).map(|i| (i * 73 % 241) as u8).collect();

        let encoded = encode_fec_block(0, &[&s0, &s1, &s2]);
        let mut received = HashMap::new();
        received.insert(
            0u8,
            FecShardData {
                shard_index: 0,
                original_len: s0.len() as u16,
                data: s0,
            },
        );
        received.insert(
            2u8,
            FecShardData {
                shard_index: 2,
                original_len: s2.len() as u16,
                data: s2,
            },
        );

        let (idx, rebuilt) =
            try_reconstruct_missing_shard(3, &received, Some(&encoded.parity_shard)).unwrap();
        assert_eq!(idx, 1);
        assert_eq!(rebuilt, s1);
    }
}
