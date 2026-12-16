//! ASD ISM-aligned Cryptography for Strata Native Dual-Link Transport.
//!
//! Cipher suite aligned with Australian Signals Directorate (ASD) ISM Approved Cryptographic
//! Algorithms (AACAs):
//! - Symmetric AEAD: AES-256-GCM (256-bit key, 96-bit unique nonce, 128-bit GCM auth tag)
//! - Key Derivation: HKDF-SHA-384 (RFC 5869) bound to the 64-bit Strata Connection ID (CID)
//! - Outer UDP Frame Auth: Constant-time HMAC-SHA-256 over the full STRA v1 binary frame
//!
//! Note: Selecting ASD ISM-approved algorithms aligns the wire cryptography with AACA guidance.
//! Formal PROTECTED/SECRET field accreditation additionally requires FIPS 140-3 / ASD-evaluated
//! cryptographic hardware modules (TPM/HSM) and platform IRAP assessment.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384};

use crate::wire::{FrameType, UDP_HMAC_TAG_LEN};

type HmacSha256 = Hmac<Sha256>;

/// Appends a 32-byte HMAC-SHA-256 authentication tag over `strata_frame` using `session_token`.
/// Authenticates every raw UDP datagram without ever placing the bearer token on the wire.
pub fn sign_udp_datagram(strata_frame: &[u8], session_token: &str) -> Vec<u8> {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(session_token.as_bytes())
        .expect("HMAC-SHA-256 accepts any key length");
    mac.update(strata_frame);
    let tag = mac.finalize().into_bytes();

    let mut out = Vec::with_capacity(strata_frame.len() + UDP_HMAC_TAG_LEN);
    out.extend_from_slice(strata_frame);
    out.extend_from_slice(&tag);
    out
}

/// Verifies a signed UDP datagram in constant time and returns the inner STRA v1 frame slice.
pub fn verify_udp_datagram<'a>(packet: &'a [u8], session_token: &str) -> Option<&'a [u8]> {
    if packet.len() <= UDP_HMAC_TAG_LEN {
        return None;
    }
    let split = packet.len() - UDP_HMAC_TAG_LEN;
    let (frame_bytes, tag) = packet.split_at(split);

    let mut mac = <HmacSha256 as Mac>::new_from_slice(session_token.as_bytes()).ok()?;
    mac.update(frame_bytes);
    mac.verify_slice(tag).ok()?;
    Some(frame_bytes)
}

/// Derives a 256-bit AES-GCM traffic key from `(session_token, cid)` via HKDF-SHA-384.
pub fn derive_aes256_gcm_key(session_token: &str, cid: &[u8; 8]) -> [u8; 32] {
    let hk = Hkdf::<Sha384>::new(Some(cid), session_token.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(b"STRATA-V1-ASD-ISM-AES256-GCM-KEY", &mut okm)
        .expect("32-byte OKM is valid for HKDF-SHA-384");
    okm
}

/// Deterministic 96-bit GCM nonce from `(stream_id, global_seq, frame_type, path_slot)`.
/// Guaranteed unique per frame under a given ephemeral session key.
fn build_gcm_nonce(
    stream_id: u32,
    global_seq: u32,
    frame_type: FrameType,
    path_slot: u8,
) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..4].copy_from_slice(&stream_id.to_be_bytes());
    n[4..8].copy_from_slice(&global_seq.to_be_bytes());
    n[8] = frame_type as u8;
    n[9] = path_slot;
    n[10] = 0x53; // 'S' domain separator
    n[11] = 0x54; // 'T' domain separator
    n
}

/// Encrypts an inner payload using AES-256-GCM with the 64-bit CID bound as AAD.
pub fn encrypt_payload_aes256_gcm(
    key: &[u8; 32],
    cid: &[u8; 8],
    stream_id: u32,
    global_seq: u32,
    frame_type: FrameType,
    path_slot: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce_bytes = build_gcm_nonce(stream_id, global_seq, frame_type, path_slot);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: cid,
            },
        )
        .map_err(|_| "AES-256-GCM encryption failed".to_string())
}

/// Decrypts and authenticates an inner AES-256-GCM payload with the 64-bit CID bound as AAD.
pub fn decrypt_payload_aes256_gcm(
    key: &[u8; 32],
    cid: &[u8; 8],
    stream_id: u32,
    global_seq: u32,
    frame_type: FrameType,
    path_slot: u8,
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = Aes256Gcm::new(key.into());
    let nonce_bytes = build_gcm_nonce(stream_id, global_seq, frame_type, path_slot);
    let nonce = Nonce::from_slice(&nonce_bytes);
    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: cid,
            },
        )
        .map_err(|_| "AES-256-GCM authentication failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aes256_gcm_roundtrip_and_tamper_rejection() {
        let cid = [0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04];
        let key = derive_aes256_gcm_key("ephemeral-session-token-test", &cid);
        let msg = b"SL\x02tactical-semantic-vector-payload";

        let mut ct =
            encrypt_payload_aes256_gcm(&key, &cid, 7, 1, FrameType::Data, 0, msg).unwrap();
        let pt =
            decrypt_payload_aes256_gcm(&key, &cid, 7, 1, FrameType::Data, 0, &ct).unwrap();
        assert_eq!(pt, msg);

        // Flip 1 bit in ciphertext — GCM tag must reject
        ct[0] ^= 0x01;
        assert!(decrypt_payload_aes256_gcm(&key, &cid, 7, 1, FrameType::Data, 0, &ct).is_err());
    }
}
