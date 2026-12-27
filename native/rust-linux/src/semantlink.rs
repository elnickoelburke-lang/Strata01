//! SemantLink (SL / SD / SA / SE v1) Binary Payload Inspector & Adaptive Quantization Bridge.
//!
//! Aligned with Canonical Strata <-> SemantLink v2 Integration Contract v1.1.0:
//! - `SL` (0x53 0x4C): Visual State Vector keyframe
//! - `SD` (0x53 0x44): Temporal Delta vector
//! - `SA` (0x53 0x41): Survival Semantic Audio
//! - `SE` (0x53 0x45): SemantLink E2EE v1 envelope (32-byte header:
//!     [0..1] "SE" | [2] ver 0x01 | [3] suite 0x01 AES-256-GCM | [4..15] 12B IV | [16..31] 16B tag)
//!
//! When SemantLink frames (or frames on reserved semantic streams `2..9`) traverse Strata,
//! the bonding scheduler prioritizes multi-radio mirroring for the zero-FEC-buffering-delay
//! failover design objective, passes `SE` payloads opaquely with XOR-FEC intact, and emits
//! canonical quantization ceilings strictly in `16 | 12 | 8` bits (never `10`).

pub const SEMANTIC_STREAM_ID_MIN: u32 = 2;
pub const SEMANTIC_STREAM_ID_MAX: u32 = 9;
pub const DEFAULT_SEMANTIC_STREAM_ID: u32 = 2;
pub const SE_V1_HEADER_BYTES: usize = 32;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SemantLinkKind {
    VisualStateVector, // "SL"
    TemporalDelta,     // "SD"
    SemanticAudio,     // "SA"
    EncryptedEnvelope, // "SE" (v1 32-byte E2EE header)
}

impl SemantLinkKind {
    pub fn magic_str(self) -> &'static str {
        match self {
            SemantLinkKind::VisualStateVector => "SL",
            SemantLinkKind::TemporalDelta => "SD",
            SemantLinkKind::SemanticAudio => "SA",
            SemantLinkKind::EncryptedEnvelope => "SE",
        }
    }

    /// Critical semantic frames (`SL`, `SA`, `SE`) and tactical `SD` streams mirror across
    /// active radio paths for the zero-FEC-buffering-delay failover design objective.
    pub fn requires_mirror_priority(self) -> bool {
        true
    }

    /// Returns true if the payload is already end-to-end encrypted by SemantLink SE v1.
    /// Strata MUST carry SE v1 frames opaquely without double-encrypting or disabling XOR-FEC.
    pub fn is_se_v1_encrypted(self) -> bool {
        matches!(self, SemantLinkKind::EncryptedEnvelope)
    }
}

/// Returns true if `stream_id` falls inside the Contract v1.1.0 reserved semantic range `2..=9`.
pub fn is_reserved_semantic_stream_id(stream_id: u32) -> bool {
    (SEMANTIC_STREAM_ID_MIN..=SEMANTIC_STREAM_ID_MAX).contains(&stream_id)
}

/// Inspects the leading magic bytes of a payload to identify SemantLink frames (`SL`/`SD`/`SA`/`SE`).
pub fn detect_semantlink_frame(payload: &[u8]) -> Option<SemantLinkKind> {
    if payload.len() < 3 {
        return None;
    }
    match (payload[0], payload[1]) {
        (b'S', b'L') => Some(SemantLinkKind::VisualStateVector),
        (b'S', b'D') => Some(SemantLinkKind::TemporalDelta),
        (b'S', b'A') => Some(SemantLinkKind::SemanticAudio),
        (b'S', b'E') if payload.len() >= SE_V1_HEADER_BYTES && payload[2] == 0x01 && payload[3] == 0x01 => {
            Some(SemantLinkKind::EncryptedEnvelope)
        }
        _ => None,
    }
}

/// Computes the canonical SemantLink v2 quantization ceiling strictly in `{16, 12, 8}` (never `10`)
/// from live Strata multipath health (Contract v1.1.0):
/// - `>= 2` healthy paths, loss < 3% -> `16`
/// - `>= 2` constrained paths, loss 3..=10% -> `12`
/// - `<= 1` active path or loss > 10% -> `8`
pub fn recommended_quantization_bits(active_paths: usize, aggregate_loss_pct: f64) -> u8 {
    if active_paths <= 1 || aggregate_loss_pct > 10.0 {
        8
    } else if aggregate_loss_pct >= 3.0 {
        12
    } else {
        16
    }
}

/// Builds a compact transport-only test frame (`SL`/`SD`/`SA`) for link benchmarking.
/// Production codec validation uses the canonical SemantLink v2 golden fixtures.
pub fn build_semantlink_test_frame(
    kind: SemantLinkKind,
    quantization_bits: u8,
    seq: u32,
    descriptor_bytes: &[u8],
) -> Vec<u8> {
    let magic = kind.magic_str().as_bytes();
    let mut out = Vec::with_capacity(10 + descriptor_bytes.len());
    out.extend_from_slice(magic); // [0..2] magic
    out.push(2); // [2] SemantLink v2
    out.push(quantization_bits); // [3] 16 / 12 / 8 bit quantization
    out.extend_from_slice(&seq.to_be_bytes()); // [4..8] semantic frame seq
    out.extend_from_slice(&(descriptor_bytes.len() as u16).to_be_bytes()); // [8..10] descriptor len
    out.extend_from_slice(descriptor_bytes);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sl_sd_sa_and_se_v1_headers() {
        assert_eq!(detect_semantlink_frame(b"SL\x02\x0c"), Some(SemantLinkKind::VisualStateVector));
        assert_eq!(detect_semantlink_frame(b"SD\x02\x0c"), Some(SemantLinkKind::TemporalDelta));
        assert_eq!(detect_semantlink_frame(b"SA\x02\x02"), Some(SemantLinkKind::SemanticAudio));
        let mut se = vec![0u8; 32];
        se[0] = b'S';
        se[1] = b'E';
        se[2] = 0x01;
        se[3] = 0x01;
        assert_eq!(detect_semantlink_frame(&se), Some(SemantLinkKind::EncryptedEnvelope));
        assert_eq!(detect_semantlink_frame(b"SE\x01\x01short"), None);
    }

    #[test]
    fn quantization_strictly_16_12_8() {
        assert_eq!(recommended_quantization_bits(2, 0.0), 16);
        assert_eq!(recommended_quantization_bits(3, 2.5), 16);
        assert_eq!(recommended_quantization_bits(2, 5.0), 12);
        assert_eq!(recommended_quantization_bits(2, 10.0), 12);
        assert_eq!(recommended_quantization_bits(2, 10.5), 8);
        assert_eq!(recommended_quantization_bits(1, 0.0), 8);
        assert_eq!(recommended_quantization_bits(0, 0.0), 8);
    }

    #[test]
    fn reserved_semantic_stream_range() {
        assert!(!is_reserved_semantic_stream_id(1));
        assert!(is_reserved_semantic_stream_id(2));
        assert!(is_reserved_semantic_stream_id(9));
        assert!(!is_reserved_semantic_stream_id(10));
    }
}
