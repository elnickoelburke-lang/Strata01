//! Automated Mutual ECDSA P-384 Identity + Ephemeral ECDH P-384 Key Exchange & Zero-Drop Rotation.
//!
//! Byte-for-byte compatible with Strata `server.ts` (`/api/strata/handshake` & `/api/strata/handshake/rotate`)
//! and Android `StrataP384Session.kt`:
//! - Curve: NIST P-384 (`secp384r1`, ASD ISM Australian Approved Cryptographic Algorithm)
//! - Signatures: ECDSA-SHA-384 (DER-encoded, base64 over HTTPS JSON)
//! - Key Derivation: SHA-384 transcript salt -> HKDF-SHA-384 -> 256-bit `aead_key` + 256-bit `udp_mac_key`
//! - Zero-Drop Rotation: Retains previous epoch keys in RAM for a 30-second grace window so in-flight
//!   UDP packets never drop during live re-keying.

use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p384::ecdh::EphemeralSecret;
use p384::ecdsa::signature::{Signer, Verifier};
use p384::ecdsa::{DerSignature, SigningKey, VerifyingKey};
use p384::pkcs8::{DecodePublicKey, EncodePublicKey, LineEnding};
use p384::PublicKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};

use crate::wire::UDP_HMAC_TAG_LEN;

type HmacSha256 = Hmac<Sha256>;

pub const KEY_ROTATION_MAX_AGE: Duration = Duration::from_secs(300);
pub const KEY_ROTATION_MAX_FRAMES: u64 = 50_000;
pub const KEY_ROTATION_GRACE: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct P384EpochKeys {
    pub epoch: u32,
    pub aead_key: [u8; 32],
    pub udp_mac_key: [u8; 32],
    pub key_fingerprint: String,
    pub created_at: Instant,
    pub frames_used: u64,
}

/// Manages active + 30-second grace-window previous P-384 epoch keys for zero-drop rotation.
pub struct EpochKeyRing {
    pub device_id: String,
    pub identity_signing_key: SigningKey,
    pub identity_pub_pem: String,
    pub server_identity_key: Option<VerifyingKey>,
    pub current: Option<P384EpochKeys>,
    pub previous: Option<(P384EpochKeys, Instant)>,
}

impl EpochKeyRing {
    pub fn generate(device_id: impl Into<String>) -> Result<Self, String> {
        let signing_key = SigningKey::random(&mut OsRng);
        let verify_key = VerifyingKey::from(&signing_key);
        let pub_pem = PublicKey::from(&verify_key)
            .to_public_key_pem(LineEnding::LF)
            .map_err(|e| format!("SPKI PEM export failed: {e}"))?;
        Ok(Self {
            device_id: device_id.into(),
            identity_signing_key: signing_key,
            identity_pub_pem: pub_pem,
            server_identity_key: None,
            current: None,
            previous: None,
        })
    }

    pub fn needs_rotation(&self) -> bool {
        match &self.current {
            None => true,
            Some(k) => {
                k.created_at.elapsed() >= KEY_ROTATION_MAX_AGE
                    || k.frames_used >= KEY_ROTATION_MAX_FRAMES
            }
        }
    }

    /// Signs a `STRA v1` frame with the current epoch `udp_mac_key`.
    pub fn sign_datagram(&mut self, frame: &[u8]) -> Result<Vec<u8>, String> {
        let cur = self
            .current
            .as_mut()
            .ok_or_else(|| "P-384 handshake not initialized".to_string())?;
        cur.frames_used += 1;
        Ok(sign_with_key(frame, &cur.udp_mac_key))
    }

    /// Constant-time verification against current epoch key, or previous epoch key within 30s grace window.
    pub fn verify_datagram<'a>(&self, packet: &'a [u8]) -> Option<(&'a [u8], u32, [u8; 32])> {
        if let Some(cur) = &self.current {
            if let Some(frame) = verify_with_key(packet, &cur.udp_mac_key) {
                return Some((frame, cur.epoch, cur.aead_key));
            }
        }
        if let Some((prev, expires_at)) = &self.previous {
            if Instant::now() <= *expires_at {
                if let Some(frame) = verify_with_key(packet, &prev.udp_mac_key) {
                    return Some((frame, prev.epoch, prev.aead_key));
                }
            }
        }
        None
    }
}

pub fn sign_with_key(frame: &[u8], mac_key: &[u8; 32]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(mac_key).expect("HMAC key valid");
    mac.update(frame);
    let tag = mac.finalize().into_bytes();
    let mut out = Vec::with_capacity(frame.len() + UDP_HMAC_TAG_LEN);
    out.extend_from_slice(frame);
    out.extend_from_slice(&tag);
    out
}

pub fn verify_with_key<'a>(packet: &'a [u8], mac_key: &[u8; 32]) -> Option<&'a [u8]> {
    if packet.len() <= UDP_HMAC_TAG_LEN {
        return None;
    }
    let split = packet.len() - UDP_HMAC_TAG_LEN;
    let (frame, tag) = packet.split_at(split);
    let mut mac = HmacSha256::new_from_slice(mac_key).ok()?;
    mac.update(frame);
    mac.verify_slice(tag).ok()?;
    Some(frame)
}

/// Derives `(aead_key, udp_mac_key)` from a 48-byte ECDH P-384 shared secret via SHA-384 + HKDF-SHA-384.
pub fn derive_p384_epoch_keys(
    shared_secret: &[u8],
    cid: &[u8; 8],
    epoch: u32,
    client_nonce: &[u8; 16],
    server_nonce: &[u8; 16],
) -> P384EpochKeys {
    let mut salt_hasher = Sha384::new();
    salt_hasher.update(cid);
    salt_hasher.update(epoch.to_be_bytes());
    salt_hasher.update(client_nonce);
    salt_hasher.update(server_nonce);
    let salt = salt_hasher.finalize();

    let hk = Hkdf::<Sha384>::new(Some(&salt), shared_secret);
    let mut aead_key = [0u8; 32];
    let mut udp_mac_key = [0u8; 32];
    hk.expand(b"STRATA-P384-AES256-GCM-V1", &mut aead_key)
        .expect("32B OKM valid");
    hk.expand(b"STRATA-P384-UDP-HMAC-V1", &mut udp_mac_key)
        .expect("32B OKM valid");

    let mut fp_hasher = Sha256::new();
    fp_hasher.update(aead_key);
    fp_hasher.update(udp_mac_key);
    let key_fingerprint = hex::encode(fp_hasher.finalize())[..16].to_string();

    P384EpochKeys {
        epoch,
        aead_key,
        udp_mac_key,
        key_fingerprint,
        created_at: Instant::now(),
        frames_used: 0,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HandshakeRequest {
    device_id: String,
    client_identity_pub_pem: String,
    client_ephemeral_pub_pem: String,
    client_nonce_hex: String,
    signature_b64: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct RotateRequest {
    client_ephemeral_pub_pem: String,
    client_nonce_hex: String,
    signature_b64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HandshakeResponse {
    epoch: u32,
    server_nonce_hex: String,
    server_ephemeral_pub_pem: String,
    server_identity_pub_pem: Option<String>,
    server_signature_b64: String,
    key_fingerprint: String,
}

/// Executes initial mutual ECDSA P-384 + ephemeral ECDH P-384 handshake (Epoch 1)
/// or zero-drop key rotation (Epoch N -> N+1) against Strata `server.ts`.
pub async fn perform_p384_handshake_or_rotate(
    ring: &mut EpochKeyRing,
    http_url: &str,
    cid_hex: &str,
    cid_bytes: &[u8; 8],
    token: &str,
    is_rotation: bool,
) -> Result<P384EpochKeys, String> {
    let next_epoch = if is_rotation {
        ring.current
            .as_ref()
            .map(|k| k.epoch + 1)
            .ok_or_else(|| "Cannot rotate before initial handshake".to_string())?
    } else {
        1
    };

    let client_eph_secret = EphemeralSecret::random(&mut OsRng);
    let client_eph_pub = client_eph_secret.public_key();
    let client_eph_pem = client_eph_pub
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| format!("Ephemeral PEM export failed: {e}"))?;

    let mut client_nonce = [0u8; 16];
    OsRng.fill_bytes(&mut client_nonce);
    let client_nonce_hex = hex::encode(client_nonce);

    let client_transcript = format!(
        "STRATA-P384-CLIENT-HELLO|{cid_hex}|{next_epoch}|{client_nonce_hex}|{}",
        client_eph_pem.trim()
    );
    let sig: DerSignature = ring.identity_signing_key.sign(client_transcript.as_bytes());
    let signature_b64 = B64.encode(sig.as_bytes());

    let client = reqwest::Client::new();
    let endpoint = if is_rotation {
        format!("{}/api/strata/handshake/rotate", http_url.trim_end_matches('/'))
    } else {
        format!("{}/api/strata/handshake", http_url.trim_end_matches('/'))
    };

    let req_builder = client
        .post(&endpoint)
        .header("x-strata-cid", cid_hex)
        .header("Authorization", format!("Bearer {token}"));

    let resp = if is_rotation {
        req_builder
            .json(&RotateRequest {
                client_ephemeral_pub_pem: client_eph_pem.clone(),
                client_nonce_hex: client_nonce_hex.clone(),
                signature_b64,
            })
            .send()
            .await
    } else {
        req_builder
            .json(&HandshakeRequest {
                device_id: ring.device_id.clone(),
                client_identity_pub_pem: ring.identity_pub_pem.clone(),
                client_ephemeral_pub_pem: client_eph_pem.clone(),
                client_nonce_hex: client_nonce_hex.clone(),
                signature_b64,
            })
            .send()
            .await
    }
    .map_err(|e| format!("P-384 handshake HTTP error: {e}"))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("Concentrator rejected P-384 handshake ({status}): {body}"));
    }

    let parsed: HandshakeResponse = resp
        .json()
        .await
        .map_err(|e| format!("Invalid P-384 handshake response: {e}"))?;

    // Pin or verify server long-term ECDSA P-384 identity key
    let server_id_key = if let Some(pinned) = &ring.server_identity_key {
        *pinned
    } else {
        let pem = parsed
            .server_identity_pub_pem
            .as_deref()
            .ok_or_else(|| "Server omitted identity PEM on initial handshake".to_string())?;
        let pk = PublicKey::from_public_key_pem(pem)
            .map_err(|e| format!("Invalid server ECDSA P-384 PEM: {e}"))?;
        let vk = VerifyingKey::from(&pk);
        ring.server_identity_key = Some(vk);
        vk
    };

    let server_transcript = format!(
        "STRATA-P384-SERVER-HELLO|{cid_hex}|{}|{client_nonce_hex}|{}|{}|{}",
        parsed.epoch,
        parsed.server_nonce_hex,
        parsed.server_ephemeral_pub_pem.trim(),
        client_eph_pem.trim()
    );
    let server_sig_bytes = B64
        .decode(&parsed.server_signature_b64)
        .map_err(|e| format!("Invalid server signature base64: {e}"))?;
    let server_sig = DerSignature::from_bytes(server_sig_bytes.as_slice())
        .map_err(|e| format!("Invalid DER ECDSA signature: {e}"))?;
    server_id_key
        .verify(server_transcript.as_bytes(), &server_sig)
        .map_err(|_| "Concentrator ECDSA P-384 signature verification FAILED!".to_string())?;

    // Compute local 48-byte ECDH P-384 shared secret (never crosses the wire)
    let server_eph_pub = PublicKey::from_public_key_pem(&parsed.server_ephemeral_pub_pem)
        .map_err(|e| format!("Invalid server ephemeral P-384 PEM: {e}"))?;
    let shared = client_eph_secret.diffie_hellman(&server_eph_pub);

    let server_nonce_vec = hex::decode(&parsed.server_nonce_hex)
        .map_err(|e| format!("Invalid server nonce hex: {e}"))?;
    if server_nonce_vec.len() != 16 {
        return Err("Server nonce must be 16 bytes".to_string());
    }
    let mut server_nonce = [0u8; 16];
    server_nonce.copy_from_slice(&server_nonce_vec);

    let derived = derive_p384_epoch_keys(
        shared.raw_secret_bytes().as_slice(),
        cid_bytes,
        parsed.epoch,
        &client_nonce,
        &server_nonce,
    );
    if derived.key_fingerprint != parsed.key_fingerprint {
        return Err(format!(
            "Derived key fingerprint mismatch: local={} remote={}",
            derived.key_fingerprint, parsed.key_fingerprint
        ));
    }

    if let Some(old) = ring.current.take() {
        ring.previous = Some((old, Instant::now() + KEY_ROTATION_GRACE));
    }
    ring.current = Some(derived.clone());
    Ok(derived)
}
