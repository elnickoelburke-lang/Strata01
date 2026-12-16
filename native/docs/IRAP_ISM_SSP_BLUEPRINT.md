# Strata Dual-Link Transport — IRAP / ASD ISM System Security Plan (SSP) Blueprint

This document maps Strata's implemented cryptographic, transport, audit, and deployment controls against **FIPS 140-3**, **NIST FIPS 203 / 204 (Post-Quantum Hybrid)**, and the **Australian Signals Directorate (ASD) Information Security Manual (ISM) / Essential Eight** for organizations preparing an IRAP assessment (OFFICIAL: Sensitive or PROTECTED).

---

## 1. System Overview & Cryptographic Boundary

Strata is a multi-path dual-link transport concentrator and field agent (`server.ts`, `native/rust-linux`, `native/android`) that bonds heterogeneous IP links (Wi-Fi, 5G/LTE, LEO SATCOM) under a persistent 64-bit Connection ID (CID) with systematic XOR-FEC recovery and authenticated encryption.

### Implemented Cryptographic Suite (`STRATA-PQ-HYBRID-V1`)
All cryptographic operations sit behind Strata's **Crypto-Agility Abstraction** (`src/security/cryptoAgility.ts` and `native/rust-linux/src/pq_hybrid.rs`):

| Function | Algorithm | Standard Alignment |
|---|---|---|
| Hybrid Key Exchange | **ECDH P-384 (`secp384r1`) + ML-KEM-768** | ASD ISM AACA + NIST FIPS 203 |
| Dual Digital Signatures | **ECDSA P-384 (SHA-384) + ML-DSA-65** | ASD ISM AACA + NIST FIPS 204 |
| Symmetric Transport AEAD | **AES-256-GCM** (256-bit key, 96-bit nonce, 128-bit tag) | FIPS 140-3 / ASD ISM Approved |
| Hybrid Key Combiner & KDF | **SHA-384 Combiner + HKDF-SHA-384 (RFC 5869)** | FIPS 180-4 / SP 800-56C |
| Outer UDP Frame Auth | **Constant-Time HMAC-SHA-256** (32-byte trailer) | FIPS 198-1 |
| Audit Ledger Chaining | **SHA-384 Hash Chain + Dual-Signed Checkpoints** | Tamper-evident WORM chain-of-custody |

### FIPS 140-3 Fail-Closed Boundary (`STRATA_REQUIRE_FIPS`)
- Set `STRATA_REQUIRE_FIPS=true` in production on a FIPS 140-3 validated OpenSSL 3.0+ host.
- At startup, `initializeFipsBoundary()` invokes `crypto.setFips(true)` and verifies `crypto.getFips() === 1`.
- If the FIPS provider fails to load, the concentrator **refuses to boot** rather than falling back to unvalidated software modules.

---

## 2. ASD ISM & Essential Eight Control Mapping (Statement of Applicability Starter)

| Compliance Domain | Target Standard | Implemented in Strata Codebase | Infrastructure / Assessor Action Required |
|---|---|---|---|
| Cryptographic Modules | FIPS 140-3 (L1–L3) | `STRATA_REQUIRE_FIPS=true` fail-closed guard; P-384 / AES-256-GCM / SHA-384 only | Deploy on OpenSSL 3.0+ FIPS-validated Linux container; bind root signing keys to Cloud KMS HSM (FIPS 140-3 L3) |
| Post-Quantum Transition | NIST FIPS 203 & 204 | Live `POST /api/strata/pq-handshake`, `/pq-handshake/rotate`, `ML-KEM-768` + `ML-DSA-65` | Configure ingress LB (Envoy / Cloud Load Balancing) for hybrid TLS 1.3 (`SecP256r1MLKEM768` / `X25519MLKEM768`) |
| Immutable Audit Logging | ASD ISM Logging / WORM | `src/security/auditLog.ts` SHA-384 hash-chained ledger + dual-signed checkpoints (`GET /api/strata/audit-log`) | Stream JSONL audit entries + checkpoints to a Cloud Storage bucket with Retention Policy / Bucket Lock (WORM) |
| Application Control & Browser Hardening | ASD Essential Eight (ML2/3) | Strict `Content-Security-Policy` (`script-src 'self'` in prod), `Permissions-Policy`, `Referrer-Policy`, `HSTS`, `X-Content-Type-Options: nosniff` | Enforce WebAuthn / FIDO2 phishing-resistant MFA on admin IAM & operator portals |
| Australian Data Residency | IRAP PROTECTED | Stateless/in-memory concentrator; zero third-party telemetry beacons | Host backend, KMS HSM, and WORM log buckets strictly in `australia-southeast1` (Sydney) & `australia-southeast2` (Melbourne) |
| Patch & Vulnerability Management | ASD Essential Eight (ML2/3) | Automated GitHub Actions CI (`/.github/workflows/main.yml`) + `bun audit` / `cargo audit` | Enforce automated 48-hour critical CVE patching policy and signed release artifacts |

---

## 3. WORM Audit Ledger Schema

Every security-critical event (`SERVER_BOOT`, `SESSION_CREATED`, `PQ_HANDSHAKE_ESTABLISHED`, `PQ_EPOCH_ROTATED`, `PQ_SIGNATURE_REJECTED`, `PQ_HYBRID_SELF_TEST`) is appended to an immutable chain:

```json
{
  "seq": 1,
  "timestampIso": "2026-12-16T04:00:00.000Z",
  "eventType": "PQ_HANDSHAKE_ESTABLISHED",
  "actor": "192.0.2.10",
  "cid": "a1b2c3d4e5f60718",
  "suiteId": "STRATA-PQ-HYBRID-V1",
  "detail": { "epoch": 1, "keyFingerprint": "..." },
  "prevHash": "<96-hex SHA-384 of previous entry>",
  "entryHash": "<96-hex SHA-384 of canonical current entry>"
}
```

Checkpoints sign `STRATA-AUDIT-CHECKPOINT-V1|<seq>|<headHash>|<issuedAtIso>|<fipsMode>` using **both** ECDSA P-384 and ML-DSA-65 so auditors can verify log integrity today and after quantum threats mature.

---

## 4. Production Deployment & Commercialization Checklist

1. **Commercial Deployment (Ready Now)**:
   - Deploy `server.ts` on a dedicated Linux VPS / Cloud Run / Kubernetes node (Sydney `australia-southeast1`) with UDP port `3001` and HTTPS port `443` exposed.
   - Sign the Android APK with a production release keystore for Google Play or enterprise MDM distribution.
   - Distribute `strata-native` Linux binaries for field gateways and vehicles.
2. **Government / IRAP Accreditation Path (External Audit Phase)**:
   - Provision GCP `australia-southeast1` + `australia-southeast2` with Cloud KMS HSM keys and WORM-locked audit buckets.
   - Engage an independent ASD-accredited IRAP Assessor to complete the Penetration Test, Statement of Applicability (SoA), Incident Response Plan (IRP), and formal IRAP Assessment Report.
