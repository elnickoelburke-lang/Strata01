//! SemantLink (SL / SD / SA v2) Binary Payload Inspector & Adaptive Quantization Bridge.
//!
//! Detects SemantLink sub-kilobyte semantic descriptors carried inside Strata payloads:
//! - `SL` (0x53 0x4C): Visual State Vector (optical scene descriptor)
//! - `SD` (0x53 0x44): Temporal Delta (motion/change vector)
//! - `SA` (0x53 0x41): Semantic Audio (tactical voice descriptor)
//!
//! When SemantLink frames traverse Strata, the bonding scheduler automatically prioritizes
//! multi-radio mirroring so tiny semantic payloads survive sudden 5G/radio jamming, and feeds
//! back `recommended_quantization_bits` (12 / 10 / 8 bits) as link diversity degrades.

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SemantLinkKind {
    VisualStateVector, // "SL"
    TemporalDelta,     // "SD"
    SemanticAudio,     // "SA"
}

impl SemantLinkKind {
    pub fn magic_str(self) -> &'static str {
        match self {
            SemantLinkKind::VisualStateVector => "SL",
            SemantLinkKind::TemporalDelta => "SD",
            SemantLinkKind::SemanticAudio => "SA",
        }
    }

    /// SemantLink frames are compact (~120B–900B) and mission-critical:
    /// mirror across every live radio path so single-link jamming causes 0 ms loss.
    pub fn requires_mirror_priority(self) -> bool {
        true
    }
}

/// Inspects the leading 2 magic bytes of a payload to identify SemantLink frames.
pub fn detect_semantlink_frame(payload: &[u8]) -> Option<SemantLinkKind> {
    if payload.len() < 3 {
        return None;
    }
    match (payload[0], payload[1]) {
        (b'S', b'L') => Some(SemantLinkKind::VisualStateVector),
        (b'S', b'D') => Some(SemantLinkKind::TemporalDelta),
        (b'S', b'A') => Some(SemantLinkKind::SemanticAudio),
        _ => None,
    }
}

/// Computes the adaptive SemantLink quantization bit-depth (12, 10, or 8 bits)
/// from live Strata multipath health so SemantLink shrinks its descriptor rate
/// automatically whenever RF links are jammed or forced onto SATCOM-only fallback.
pub fn recommended_quantization_bits(active_paths: usize, aggregate_loss_pct: f64) -> u8 {
    if active_paths <= 1 || aggregate_loss_pct >= 18.0 {
        8
    } else if aggregate_loss_pct >= 6.0 {
        10
    } else {
        12
    }
}

/// Builds a compact wire-valid SemantLink v2 test frame (`SL`/`SD`/`SA`) for field validation.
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
    out.push(quantization_bits); // [3] 12 / 10 / 8 bit quantization
    out.extend_from_slice(&seq.to_be_bytes()); // [4..8] semantic frame seq
    out.extend_from_slice(&(descriptor_bytes.len() as u16).to_be_bytes()); // [8..10] descriptor len
    out.extend_from_slice(descriptor_bytes);
    out
}
