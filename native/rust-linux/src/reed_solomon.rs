//! Strata Multi-Erasure Systematic Cauchy Reed-Solomon FEC Codec over GF(2^8).
//!
//! Matches `src/protocol/reedSolomon.ts` byte-for-byte using primitive polynomial 0x11d.
//! Any `k` surviving shards out of `k + m` reconstruct all `k` data shards bit-for-bit,
//! surviving up to `m` simultaneous packet erasures in a single burst over 5G/SATCOM.

#![allow(dead_code)]

use std::collections::BTreeMap;

const GF_POLY: u16 = 0x11d;

struct GfTables {
    exp: [u8; 512],
    log: [u8; 256],
}

fn build_gf_tables() -> GfTables {
    let mut exp = [0u8; 512];
    let mut log = [0u8; 256];
    let mut x: u16 = 1;
    for i in 0..255usize {
        exp[i] = x as u8;
        log[x as usize] = i as u8;
        x <<= 1;
        if (x & 0x100) != 0 {
            x ^= GF_POLY;
        }
    }
    for i in 255..512usize {
        exp[i] = exp[i - 255];
    }
    GfTables { exp, log }
}

#[inline]
fn gf_mul(tables: &GfTables, a: u8, b: u8) -> u8 {
    if a == 0 || b == 0 {
        return 0;
    }
    tables.exp[(tables.log[a as usize] as usize) + (tables.log[b as usize] as usize)]
}

#[inline]
fn gf_inv(tables: &GfTables, a: u8) -> Result<u8, String> {
    if a == 0 {
        return Err("GF(2^8) division by zero".to_string());
    }
    Ok(tables.exp[255 - (tables.log[a as usize] as usize)])
}

fn encoding_row(tables: &GfTables, k: usize, row_idx: usize) -> Result<Vec<u8>, String> {
    let mut row = vec![0u8; k];
    if row_idx < k {
        row[row_idx] = 1;
        return Ok(row);
    }
    for (c, cell) in row.iter_mut().enumerate() {
        let denom = (row_idx ^ c) as u8;
        *cell = gf_inv(tables, denom)?;
    }
    Ok(row)
}

fn invert_matrix(tables: &GfTables, matrix: &[Vec<u8>], k: usize) -> Result<Vec<Vec<u8>>, String> {
    let mut aug: Vec<Vec<u8>> = Vec::with_capacity(k);
    for (r, row_in) in matrix.iter().enumerate().take(k) {
        let mut row = vec![0u8; k * 2];
        row[..k].copy_from_slice(&row_in[..k]);
        row[k + r] = 1;
        aug.push(row);
    }

    for col in 0..k {
        let mut pivot = col;
        while pivot < k && aug[pivot][col] == 0 {
            pivot += 1;
        }
        if pivot == k {
            return Err("Reed-Solomon submatrix is singular".to_string());
        }
        if pivot != col {
            aug.swap(col, pivot);
        }
        let pivot_inv = gf_inv(tables, aug[col][col])?;
        for cell in &mut aug[col] {
            *cell = gf_mul(tables, *cell, pivot_inv);
        }
        let pivot_row = aug[col].clone();
        for (r, target) in aug.iter_mut().enumerate() {
            if r == col {
                continue;
            }
            let factor = target[col];
            if factor == 0 {
                continue;
            }
            for (t_cell, &p_cell) in target.iter_mut().zip(pivot_row.iter()) {
                *t_cell ^= gf_mul(tables, factor, p_cell);
            }
        }
    }

    Ok(aug.into_iter().map(|r| r[k..].to_vec()).collect())
}

pub struct RsBlock {
    pub k: usize,
    pub m: usize,
    pub shard_size: usize,
    pub original_len: usize,
    pub shards: Vec<Vec<u8>>,
}

pub fn encode_rs(payload: &[u8], k: usize, m: usize) -> Result<RsBlock, String> {
    if k == 0 || m == 0 || k + m > 255 {
        return Err(format!("Invalid RS({k}, {m}) parameters"));
    }
    let tables = build_gf_tables();
    let shard_size = std::cmp::max(1, (payload.len() + k - 1) / k);
    let mut shards: Vec<Vec<u8>> = Vec::with_capacity(k + m);

    for i in 0..k {
        let mut shard = vec![0u8; shard_size];
        let start = i * shard_size;
        if start < payload.len() {
            let end = std::cmp::min(payload.len(), start + shard_size);
            shard[..(end - start)].copy_from_slice(&payload[start..end]);
        }
        shards.push(shard);
    }

    for p in 0..m {
        let row = encoding_row(&tables, k, k + p)?;
        let mut parity = vec![0u8; shard_size];
        for (c, &coeff) in row.iter().enumerate() {
            if coeff == 0 {
                continue;
            }
            for (p_byte, &d_byte) in parity.iter_mut().zip(shards[c].iter()) {
                *p_byte ^= gf_mul(&tables, coeff, d_byte);
            }
        }
        shards.push(parity);
    }

    Ok(RsBlock {
        k,
        m,
        shard_size,
        original_len: payload.len(),
        shards,
    })
}

pub fn decode_rs(
    k: usize,
    m: usize,
    original_len: usize,
    received: &BTreeMap<usize, Vec<u8>>,
) -> Result<Vec<u8>, String> {
    if received.len() < k {
        return Err(format!("Insufficient shards: need {k}, got {}", received.len()));
    }
    let tables = build_gf_tables();
    let chosen: Vec<usize> = received
        .keys()
        .copied()
        .filter(|&idx| idx < k + m)
        .take(k)
        .collect();
    if chosen.len() < k {
        return Err("Not enough valid shard indices".to_string());
    }

    let shard_size = received[&chosen[0]].len();
    let mut sub_matrix = Vec::with_capacity(k);
    let mut surviving = Vec::with_capacity(k);
    for &idx in &chosen {
        let s = &received[&idx];
        if s.len() != shard_size {
            return Err("Mismatched RS shard length".to_string());
        }
        sub_matrix.push(encoding_row(&tables, k, idx)?);
        surviving.push(s.as_slice());
    }

    let inv = invert_matrix(&tables, &sub_matrix, k)?;
    let mut combined = Vec::with_capacity(k * shard_size);

    for (d, inv_row) in inv.iter().enumerate().take(k) {
        if let Some(existing) = received.get(&d) {
            combined.extend_from_slice(existing);
            continue;
        }
        let mut out = vec![0u8; shard_size];
        for (c, &coeff) in inv_row.iter().enumerate() {
            if coeff == 0 {
                continue;
            }
            for (o_byte, &s_byte) in out.iter_mut().zip(surviving[c].iter()) {
                *o_byte ^= gf_mul(&tables, coeff, s_byte);
            }
        }
        combined.extend_from_slice(&out);
    }

    combined.truncate(original_len);
    Ok(combined)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovers_two_simultaneous_burst_erasures_in_rs_4_2() {
        let payload: Vec<u8> = (0..4117).map(|i| ((i * 37 + 11) % 251) as u8).collect();
        let block = encode_rs(&payload, 4, 2).expect("RS(4,2) encode");

        // Drop shards 0 and 2 simultaneously (2 data shards lost in same burst!)
        let mut rx = BTreeMap::new();
        for (idx, shard) in block.shards.into_iter().enumerate() {
            if idx != 0 && idx != 2 {
                rx.insert(idx, shard);
            }
        }

        let rebuilt = decode_rs(4, 2, payload.len(), &rx).expect("RS(4,2) decode");
        assert_eq!(rebuilt, payload);
    }

    #[test]
    fn recovers_three_simultaneous_burst_erasures_in_rs_6_3() {
        let payload: Vec<u8> = (0..9013).map(|i| ((i * 73 + 5) % 253) as u8).collect();
        let block = encode_rs(&payload, 6, 3).expect("RS(6,3) encode");

        // Drop shards 1, 3, and 5 simultaneously (3 erasures in same burst!)
        let mut rx = BTreeMap::new();
        for (idx, shard) in block.shards.into_iter().enumerate() {
            if idx != 1 && idx != 3 && idx != 5 {
                rx.insert(idx, shard);
            }
        }

        let rebuilt = decode_rs(6, 3, payload.len(), &rx).expect("RS(6,3) decode");
        assert_eq!(rebuilt, payload);
    }
}
