//! Strata Crypto-Agility & Post-Quantum Hybrid Key Combiner (NIST FIPS 203 + ASD ISM).
//!
//! Matches `src/security/cryptoAgility.ts` byte-for-byte:
//! - Combines classical ECDH P-384 (48 bytes) with post-quantum ML-KEM-768 (32 bytes)
//!   via domain-separated SHA-384:
//!     `combined_ikm = SHA-384("STRATA-PQ-HYBRID-COMBINER-V1" || ecdh_shared || kem_shared)`
//! - Derives per-epoch `aead_key` (AES-256-GCM) and `udp_mac_key` (HMAC-SHA-256)
//!   via HKDF-SHA-384 bound to `(cid || epoch_be32 || client_nonce || server_nonce)`.

#![allow(dead_code)]

use hkdf::Hkdf;
use sha2::{Digest, Sha256, Sha384};

pub const STRATA_PQ_HYBRID_SUITE_ID: &str = "STRATA-PQ-HYBRID-V1";
pub const ML_KEM_768_PK_BYTES: usize = 1184;
pub const ML_KEM_768_CT_BYTES: usize = 1088;
pub const ML_KEM_768_SS_BYTES: usize = 32;
pub const ML_DSA_65_PK_BYTES: usize = 1952;
pub const ML_DSA_65_SIG_BYTES: usize = 3309;

/// Crypto-agility descriptor allowing algorithm suite rotation via configuration.
#[derive(Debug, Clone)]
pub struct CryptoSuiteDescriptor {
    pub suite_id: &'static str,
    pub key_exchange: &'static str,
    pub signatures: &'static str,
    pub symmetric_aead: &'static str,
    pub kdf: &'static str,
}

pub const ACTIVE_PQ_HYBRID_SUITE: CryptoSuiteDescriptor = CryptoSuiteDescriptor {
    suite_id: STRATA_PQ_HYBRID_SUITE_ID,
    key_exchange: "ECDH-P384 (secp384r1) + ML-KEM-768 (NIST FIPS 203)",
    signatures: "ECDSA-P384-SHA384 + ML-DSA-65 (NIST FIPS 204)",
    symmetric_aead: "AES-256-GCM",
    kdf: "SHA-384 Hybrid Combiner + HKDF-SHA-384",
};

/// Derived symmetric epoch material from a hybrid classical + post-quantum exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HybridEpochKeys {
    pub epoch: u32,
    pub suite_id: &'static str,
    pub aead_key: [u8; 32],
    pub udp_mac_key: [u8; 32],
    pub key_fingerprint_hex: String,
}

/// Crypto-Agility trait implemented by all Strata transport key combiners.
pub trait CryptoAgilityCombiner {
    fn descriptor(&self) -> &'static CryptoSuiteDescriptor;
    fn derive_epoch_keys(
        &self,
        ecdh_shared: &[u8],
        kem_shared: &[u8],
        cid: [u8; 8],
        epoch: u32,
        client_nonce: &[u8],
        server_nonce: &[u8],
    ) -> Result<HybridEpochKeys, String>;
}

pub struct StrataPqHybridV1;

impl CryptoAgilityCombiner for StrataPqHybridV1 {
    fn descriptor(&self) -> &'static CryptoSuiteDescriptor {
        &ACTIVE_PQ_HYBRID_SUITE
    }

    fn derive_epoch_keys(
        &self,
        ecdh_shared: &[u8],
        kem_shared: &[u8],
        cid: [u8; 8],
        epoch: u32,
        client_nonce: &[u8],
        server_nonce: &[u8],
    ) -> Result<HybridEpochKeys, String> {
        derive_pq_hybrid_epoch_keys(ecdh_shared, kem_shared, cid, epoch, client_nonce, server_nonce)
    }
}

/// Byte-exact Rust equivalent of `deriveHybridEpochKeys` in `src/security/cryptoAgility.ts`.
pub fn derive_pq_hybrid_epoch_keys(
    ecdh_shared: &[u8],
    kem_shared: &[u8],
    cid: [u8; 8],
    epoch: u32,
    client_nonce: &[u8],
    server_nonce: &[u8],
) -> Result<HybridEpochKeys, String> {
    if ecdh_shared.is_empty() {
        return Err("ECDH P-384 shared secret must not be empty".to_string());
    }
    if kem_shared.len() != ML_KEM_768_SS_BYTES {
        return Err(format!(
            "ML-KEM-768 shared secret must be {} bytes, got {}",
            ML_KEM_768_SS_BYTES,
            kem_shared.len()
        ));
    }

    let mut combiner = Sha384::new();
    combiner.update(b"STRATA-PQ-HYBRID-COMBINER-V1");
    combiner.update(ecdh_shared);
    combiner.update(kem_shared);
    let combined_ikm = combiner.finalize();

    let mut salt_hasher = Sha384::new();
    salt_hasher.update(cid);
    salt_hasher.update(epoch.to_be_bytes());
    salt_hasher.update(client_nonce);
    salt_hasher.update(server_nonce);
    let salt = salt_hasher.finalize();

    let hk = Hkdf::<Sha384>::new(Some(&salt), &combined_ikm);

    let mut aead_key = [0u8; 32];
    hk.expand(b"STRATA-PQ-HYBRID-AES256-GCM-V1", &mut aead_key)
        .map_err(|_| "HKDF-SHA-384 expansion failed for aead_key".to_string())?;

    let mut udp_mac_key = [0u8; 32];
    hk.expand(b"STRATA-PQ-HYBRID-UDP-HMAC-V1", &mut udp_mac_key)
        .map_err(|_| "HKDF-SHA-384 expansion failed for udp_mac_key".to_string())?;

    let mut fp = Sha256::new();
    fp.update(aead_key);
    fp.update(udp_mac_key);
    let fp_hex = hex::encode(fp.finalize());

    Ok(HybridEpochKeys {
        epoch,
        suite_id: STRATA_PQ_HYBRID_SUITE_ID,
        aead_key,
        udp_mac_key,
        key_fingerprint_hex: fp_hex[..16].to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_hybrid_combiner_is_deterministic_and_sensitive_to_both_secrets() {
        let ecdh = [0x33u8; 48];
        let kem = [0x77u8; 32];
        let cid = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let c_nonce = [0x11u8; 16];
        let s_nonce = [0x22u8; 16];

        let suite = StrataPqHybridV1;
        let k1 = suite
            .derive_epoch_keys(&ecdh, &kem, cid, 1, &c_nonce, &s_nonce)
            .expect("hybrid derivation should succeed");
        let k1_again = derive_pq_hybrid_epoch_keys(&ecdh, &kem, cid, 1, &c_nonce, &s_nonce)
            .expect("repeat derivation should match");
        assert_eq!(k1, k1_again);
        assert_ne!(k1.aead_key, k1.udp_mac_key);
        assert_eq!(k1.key_fingerprint_hex.len(), 16);

        // Flip 1 bit in classical ECDH shared secret -> distinct epoch keys
        let mut ecdh_flipped = ecdh;
        ecdh_flipped[0] ^= 0x01;
        let k_ecdh_flip = derive_pq_hybrid_epoch_keys(&ecdh_flipped, &kem, cid, 1, &c_nonce, &s_nonce)
            .expect("ecdh-flipped derivation should succeed");
        assert_ne!(k1.aead_key, k_ecdh_flip.aead_key);

        // Flip 1 bit in post-quantum ML-KEM shared secret -> distinct epoch keys
        let mut kem_flipped = kem;
        kem_flipped[31] ^= 0x80;
        let k_kem_flip = derive_pq_hybrid_epoch_keys(&ecdh, &kem_flipped, cid, 1, &c_nonce, &s_nonce)
            .expect("kem-flipped derivation should succeed");
        assert_ne!(k1.aead_key, k_kem_flip.aead_key);

        // Epoch increment rotates all keys
        let k_epoch2 = derive_pq_hybrid_epoch_keys(&ecdh, &kem, cid, 2, &c_nonce, &s_nonce)
            .expect("epoch 2 derivation should succeed");
        assert_ne!(k1.aead_key, k_epoch2.aead_key);
        assert_ne!(k1.udp_mac_key, k_epoch2.udp_mac_key);
    }

    #[test]
    fn rejects_invalid_ml_kem_secret_length() {
        let ecdh = [0x33u8; 48];
        let short_kem = [0x77u8; 16];
        let cid = [0u8; 8];
        let err = derive_pq_hybrid_epoch_keys(&ecdh, &short_kem, cid, 1, &[1u8; 16], &[2u8; 16]);
        assert!(err.is_err());
    }
}
