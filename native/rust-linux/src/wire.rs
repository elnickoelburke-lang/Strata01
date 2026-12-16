//! Exact byte-for-byte STRA v1 36-byte big-endian binary wire codec + IEEE 802.3 CRC-32.
//! Wire-compatible with server.ts, src/protocol/wire.ts, and native/android StrataWire.kt.

pub const STRATA_MAGIC: u32 = 0x5354_5241; // "STRA"
pub const STRATA_VERSION: u8 = 1;
pub const STRATA_HEADER_SIZE: usize = 36;
pub const MAX_SHARD_PAYLOAD: usize = 65_535;
pub const UDP_HMAC_TAG_LEN: usize = 32;

pub const FLAG_FIN: u8 = 0x01;
pub const FLAG_FEC_ENABLED: u8 = 0x02;
#[allow(dead_code)]
pub const FLAG_AEAD_ENCRYPTED: u8 = 0x04;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum FrameType {
    Data = 1,
    FecParity = 2,
    MirrorDup = 3,
    Probe = 4,
    Ack = 5,
}

impl FrameType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Data),
            2 => Some(Self::FecParity),
            3 => Some(Self::MirrorDup),
            4 => Some(Self::Probe),
            5 => Some(Self::Ack),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StrataFrameHeader {
    pub version: u8,
    pub frame_type: FrameType,
    pub path_slot: u8,
    pub flags: u8,
    pub cid: [u8; 8],
    pub stream_id: u32,
    pub global_seq: u32,
    pub block_id: u32,
    pub fec_k: u8,
    pub shard_index: u8,
    pub original_len: u16,
}

/// IEEE 802.3 CRC-32 over header bytes [0..32] + payload bytes [36..N]
pub fn compute_crc32(raw: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for (idx, &byte) in raw.iter().enumerate() {
        if (32..36).contains(&idx) {
            continue;
        }
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                0xEDB8_8320 ^ (crc >> 1)
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Encodes a 36-byte STRA v1 big-endian header + payload with IEEE 802.3 CRC-32 at bytes [32..36].
pub fn encode_strata_frame(header: &StrataFrameHeader, payload: &[u8]) -> Vec<u8> {
    let clamped_len = payload.len().min(MAX_SHARD_PAYLOAD);
    let body = &payload[..clamped_len];

    let mut out = Vec::with_capacity(STRATA_HEADER_SIZE + body.len());
    out.extend_from_slice(&STRATA_MAGIC.to_be_bytes());
    out.push(if header.version == 0 {
        STRATA_VERSION
    } else {
        header.version
    });
    out.push(header.frame_type as u8);
    out.push(header.path_slot);
    out.push(header.flags);
    out.extend_from_slice(&header.cid);
    out.extend_from_slice(&header.stream_id.to_be_bytes());
    out.extend_from_slice(&header.global_seq.to_be_bytes());
    out.extend_from_slice(&header.block_id.to_be_bytes());
    out.push(header.fec_k);
    out.push(header.shard_index);
    out.extend_from_slice(&header.original_len.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes()); // CRC-32 placeholder at [32..36]
    out.extend_from_slice(body);

    let crc = compute_crc32(&out);
    out[32..36].copy_from_slice(&crc.to_be_bytes());
    out
}

/// Decodes and CRC-32-verifies a STRA v1 binary frame, returning `(header, payload_slice)`.
pub fn decode_strata_frame(raw: &[u8]) -> Result<(StrataFrameHeader, &[u8]), String> {
    if raw.len() < STRATA_HEADER_SIZE {
        return Err(format!("Frame too short: {} bytes", raw.len()));
    }
    let magic = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if magic != STRATA_MAGIC {
        return Err(format!("Invalid STRA magic: 0x{magic:08x}"));
    }
    let version = raw[4];
    if version != STRATA_VERSION {
        return Err(format!("Unsupported STRA version: {version}"));
    }
    let frame_type =
        FrameType::from_u8(raw[5]).ok_or_else(|| format!("Unknown frame type: {}", raw[5]))?;

    let expected_crc = u32::from_be_bytes([raw[32], raw[33], raw[34], raw[35]]);
    let actual_crc = compute_crc32(raw);
    if expected_crc != actual_crc {
        return Err("CRC-32 integrity check failed".to_string());
    }

    let mut cid = [0u8; 8];
    cid.copy_from_slice(&raw[8..16]);

    let hdr = StrataFrameHeader {
        version,
        frame_type,
        path_slot: raw[6],
        flags: raw[7],
        cid,
        stream_id: u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]),
        global_seq: u32::from_be_bytes([raw[20], raw[21], raw[22], raw[23]]),
        block_id: u32::from_be_bytes([raw[24], raw[25], raw[26], raw[27]]),
        fec_k: raw[28],
        shard_index: raw[29],
        original_len: u16::from_be_bytes([raw[30], raw[31]]),
    };
    Ok((hdr, &raw[STRATA_HEADER_SIZE..]))
}

pub fn parse_cid_hex(cid_hex: &str) -> Result<[u8; 8], String> {
    let bytes = hex::decode(cid_hex.trim()).map_err(|e| format!("Invalid CID hex: {e}"))?;
    if bytes.len() != 8 {
        return Err(format!(
            "CID must be exactly 8 bytes (16 hex chars), got {}",
            bytes.len()
        ));
    }
    let mut out = [0u8; 8];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_crc_tamper_detection() {
        let hdr = StrataFrameHeader {
            version: 1,
            frame_type: FrameType::Data,
            path_slot: 0,
            flags: FLAG_FEC_ENABLED,
            cid: [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef],
            stream_id: 10,
            global_seq: 42,
            block_id: 7,
            fec_k: 3,
            shard_index: 1,
            original_len: 5,
        };
        let mut wire = encode_strata_frame(&hdr, b"hello");
        assert_eq!(wire.len(), STRATA_HEADER_SIZE + 5);

        let (decoded_hdr, decoded_payload) = decode_strata_frame(&wire).unwrap();
        assert_eq!(decoded_hdr, hdr);
        assert_eq!(decoded_payload, b"hello");

        wire[STRATA_HEADER_SIZE + 2] ^= 0x01;
        assert!(decode_strata_frame(&wire).is_err());
    }
}
