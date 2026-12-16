/**
 * Strata Crypto-Agility Abstraction & Post-Quantum Hybrid Cryptographic Boundary.
 *
 * Implements:
 * - Hybrid Key Encapsulation (NIST FIPS 203 + ASD ISM): ECDH P-384 (secp384r1) + ML-KEM-768
 * - Dual Digital Signatures (NIST FIPS 204 + ASD ISM): ECDSA P-384 (SHA-384) + ML-DSA-65
 * - Authenticated Symmetric Encryption: AES-256-GCM (256-bit key, 96-bit nonce, 128-bit tag)
 * - Key Derivation: SHA-384 hybrid combiner + HKDF-SHA-384 (RFC 5869)
 * - FIPS 140-3 Fail-Closed Boundary Check: honors STRATA_REQUIRE_FIPS=true via crypto.setFips(true)
 */

import crypto from 'node:crypto';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

export const ML_KEM_768_PK_BYTES = 1184;
export const ML_KEM_768_CT_BYTES = 1088;
export const ML_DSA_65_PK_BYTES = 1952;
export const ML_DSA_65_SIG_BYTES = 3309;

export interface CryptoSuiteDescriptor {
  suiteId: string;
  keyExchange: string;
  signatures: string;
  symmetricAead: string;
  kdf: string;
  outerUdpAuth: string;
  standards: string[];
  agilityVersion: number;
}

export interface FipsBoundaryStatus {
  requireFipsEnv: boolean;
  fipsEnabled: boolean;
  opensslVersion: string;
  nodeVersion: string;
  mode: 'FIPS_ENFORCED' | 'STANDARD_OPENSSL_DEV';
  note: string;
}

export interface DualIdentityKeyPair {
  ecdsaPrivateKey: crypto.KeyObject;
  ecdsaPublicKey: crypto.KeyObject;
  ecdsaPublicPem: string;
  ecdsaFingerprint: string;
  mlDsaSecretKey: Uint8Array;
  mlDsaPublicKey: Uint8Array;
  mlDsaPublicB64: string;
  mlDsaFingerprint: string;
}

export interface DualSignatureBundle {
  ecdsaP384SigB64: string;
  mlDsa65SigB64: string;
}

export interface HybridEpochKeys {
  epoch: number;
  suiteId: string;
  aeadKey: Buffer;
  udpMacKey: Buffer;
  keyFingerprint: string;
  createdAt: number;
  framesUsed: number;
}

export const ACTIVE_PQ_HYBRID_SUITE: CryptoSuiteDescriptor = {
  suiteId: 'STRATA-PQ-HYBRID-V1',
  keyExchange: 'ECDH-P384 (secp384r1) + ML-KEM-768 (NIST FIPS 203)',
  signatures: 'ECDSA-P384-SHA384 + ML-DSA-65 (NIST FIPS 204)',
  symmetricAead: 'AES-256-GCM (256-bit key, 96-bit nonce, 128-bit auth tag)',
  kdf: 'SHA-384 Hybrid Combiner + HKDF-SHA-384 (RFC 5869)',
  outerUdpAuth: 'Constant-Time HMAC-SHA-256 (32-byte trailer)',
  standards: ['NIST FIPS 203 (ML-KEM-768)', 'NIST FIPS 204 (ML-DSA-65)', 'ASD ISM AACAs (P-384 / AES-256-GCM / SHA-384)'],
  agilityVersion: 1,
};

/**
 * Evaluates and optionally enforces OpenSSL FIPS 140-3 mode at process startup.
 * When `STRATA_REQUIRE_FIPS=true`, fails closed by throwing if the OpenSSL FIPS provider
 * cannot be activated—preventing silent fallback to non-validated modules in production.
 */
export function initializeFipsBoundary(): FipsBoundaryStatus {
  const requireFipsEnv = String(process.env.STRATA_REQUIRE_FIPS || '').toLowerCase() === 'true';
  const opensslVersion = process.versions.openssl || 'unknown';
  const nodeVersion = process.version;

  if (requireFipsEnv) {
    try {
      if (typeof crypto.setFips === 'function') {
        crypto.setFips(true);
      }
      const active = typeof crypto.getFips === 'function' ? crypto.getFips() === 1 : false;
      if (!active) {
        throw new Error('OpenSSL FIPS provider is not active after crypto.setFips(true)');
      }
      return {
        requireFipsEnv: true,
        fipsEnabled: true,
        opensslVersion,
        nodeVersion,
        mode: 'FIPS_ENFORCED',
        note: 'OpenSSL FIPS 140-3 provider verified active (fail-closed mode enabled).',
      };
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(
        `FATAL: STRATA_REQUIRE_FIPS=true is set, but OpenSSL FIPS provider failed to initialize (${msg}). Refusing to start in non-FIPS mode.`
      );
    }
  }

  const fipsEnabled = typeof crypto.getFips === 'function' ? crypto.getFips() === 1 : false;
  return {
    requireFipsEnv: false,
    fipsEnabled,
    opensslVersion,
    nodeVersion,
    mode: fipsEnabled ? 'FIPS_ENFORCED' : 'STANDARD_OPENSSL_DEV',
    note: fipsEnabled
      ? 'OpenSSL FIPS provider active.'
      : 'Development OpenSSL runtime (set STRATA_REQUIRE_FIPS=true on a FIPS 140-3 validated OpenSSL 3.0+ host to fail-closed).',
  };
}

export function fingerprintBytes(bytes: Uint8Array | Buffer | string): string {
  return crypto.createHash('sha256').update(bytes).digest('hex').slice(0, 16);
}

/**
 * Generates a dual classical + post-quantum identity keypair:
 * - Classical: NIST P-384 (`secp384r1`) ECDSA keypair
 * - Post-Quantum: NIST FIPS 204 `ML-DSA-65` (CRYSTALS-Dilithium) keypair
 */
export function generateDualIdentity(): DualIdentityKeyPair {
  const { publicKey: ecdsaPublicKey, privateKey: ecdsaPrivateKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'secp384r1',
  });
  const ecdsaPublicPem = ecdsaPublicKey.export({ type: 'spki', format: 'pem' }).toString();
  const ecdsaFingerprint = fingerprintBytes(ecdsaPublicPem);

  const mlDsa = ml_dsa65.keygen();
  const mlDsaPublicB64 = Buffer.from(mlDsa.publicKey).toString('base64');
  const mlDsaFingerprint = fingerprintBytes(mlDsa.publicKey);

  return {
    ecdsaPrivateKey,
    ecdsaPublicKey,
    ecdsaPublicPem,
    ecdsaFingerprint,
    mlDsaSecretKey: mlDsa.secretKey,
    mlDsaPublicKey: mlDsa.publicKey,
    mlDsaPublicB64,
    mlDsaFingerprint,
  };
}

/**
 * Crypto-Agile Dual Digital Signature (`ECDSA-P384-SHA384` + `ML-DSA-65`).
 * Both signatures cover the exact same UTF-8 transcript bytes.
 */
export function dualSignPayload(
  identity: Pick<DualIdentityKeyPair, 'ecdsaPrivateKey' | 'mlDsaSecretKey'>,
  message: string | Uint8Array
): DualSignatureBundle {
  const msgBytes = typeof message === 'string' ? Buffer.from(message, 'utf8') : Buffer.from(message);
  const ecdsaSig = crypto.sign('sha384', msgBytes, identity.ecdsaPrivateKey);
  const mlDsaSig = ml_dsa65.sign(new Uint8Array(msgBytes), identity.mlDsaSecretKey);
  return {
    ecdsaP384SigB64: ecdsaSig.toString('base64'),
    mlDsa65SigB64: Buffer.from(mlDsaSig).toString('base64'),
  };
}

/**
 * Verifies BOTH classical ECDSA P-384 and post-quantum ML-DSA-65 signatures.
 * Returns individual flags and an overall `valid` boolean (requires BOTH true).
 */
export function dualVerifyPayload(
  ecdsaPublicPem: string,
  mlDsaPublicB64: string,
  message: string | Uint8Array,
  signatures: DualSignatureBundle
): { valid: boolean; ecdsaValid: boolean; mlDsaValid: boolean } {
  const msgBytes = typeof message === 'string' ? Buffer.from(message, 'utf8') : Buffer.from(message);

  let ecdsaValid = false;
  try {
    const pubKey = crypto.createPublicKey(ecdsaPublicPem);
    const sigBuf = Buffer.from(signatures.ecdsaP384SigB64, 'base64');
    ecdsaValid = crypto.verify('sha384', msgBytes, pubKey, sigBuf);
  } catch {
    ecdsaValid = false;
  }

  let mlDsaValid = false;
  try {
    const pkBytes = new Uint8Array(Buffer.from(mlDsaPublicB64, 'base64'));
    const sigBytes = new Uint8Array(Buffer.from(signatures.mlDsa65SigB64, 'base64'));
    if (pkBytes.length === ML_DSA_65_PK_BYTES && sigBytes.length === ML_DSA_65_SIG_BYTES) {
      mlDsaValid = ml_dsa65.verify(sigBytes, new Uint8Array(msgBytes), pkBytes);
    }
  } catch {
    mlDsaValid = false;
  }

  return {
    valid: ecdsaValid && mlDsaValid,
    ecdsaValid,
    mlDsaValid,
  };
}

/**
 * Client-side ephemeral hybrid keypair generation:
 * - Ephemeral ECDH P-384 keypair
 * - Ephemeral ML-KEM-768 encapsulation/decapsulation keypair
 */
export function generateHybridClientEphemeral() {
  const ecdh = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const ecdhPublicPem = ecdh.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const kem = ml_kem768.keygen();
  return {
    ecdhPrivateKey: ecdh.privateKey,
    ecdhPublicKey: ecdh.publicKey,
    ecdhPublicPem,
    mlKemPublicKey: kem.publicKey,
    mlKemSecretKey: kem.secretKey,
    mlKemPublicB64: Buffer.from(kem.publicKey).toString('base64'),
  };
}

/**
 * Server-side hybrid encapsulation:
 * - Generates ephemeral ECDH P-384 keypair and computes 48B classical shared secret
 * - Encapsulates against client's ML-KEM-768 public key (1184B) -> 1088B ciphertext + 32B PQ shared secret
 */
export function hybridServerEncapsulate(clientEcdhPublicPem: string, clientMlKemPublicB64: string) {
  const clientEcdhPub = crypto.createPublicKey(clientEcdhPublicPem);
  const serverEcdh = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
  const serverEcdhPublicPem = serverEcdh.publicKey.export({ type: 'spki', format: 'pem' }).toString();
  const ecdhShared = crypto.diffieHellman({
    privateKey: serverEcdh.privateKey,
    publicKey: clientEcdhPub,
  });

  const clientKemPk = new Uint8Array(Buffer.from(clientMlKemPublicB64, 'base64'));
  if (clientKemPk.length !== ML_KEM_768_PK_BYTES) {
    throw new Error(`Invalid ML-KEM-768 public key length: expected ${ML_KEM_768_PK_BYTES}, got ${clientKemPk.length}`);
  }
  const { cipherText, sharedSecret: kemShared } = ml_kem768.encapsulate(clientKemPk);

  return {
    serverEcdhPublicPem,
    mlKemCipherTextB64: Buffer.from(cipherText).toString('base64'),
    ecdhShared,
    kemShared: Buffer.from(kemShared),
  };
}

/**
 * Client-side hybrid decapsulation matching `hybridServerEncapsulate`.
 */
export function hybridClientDecapsulate(
  clientEcdhPrivateKey: crypto.KeyObject,
  clientMlKemSecretKey: Uint8Array,
  serverEcdhPublicPem: string,
  mlKemCipherTextB64: string
) {
  const serverEcdhPub = crypto.createPublicKey(serverEcdhPublicPem);
  const ecdhShared = crypto.diffieHellman({
    privateKey: clientEcdhPrivateKey,
    publicKey: serverEcdhPub,
  });

  const ctBytes = new Uint8Array(Buffer.from(mlKemCipherTextB64, 'base64'));
  if (ctBytes.length !== ML_KEM_768_CT_BYTES) {
    throw new Error(`Invalid ML-KEM-768 ciphertext length: expected ${ML_KEM_768_CT_BYTES}, got ${ctBytes.length}`);
  }
  const kemShared = Buffer.from(ml_kem768.decapsulate(ctBytes, clientMlKemSecretKey));

  return { ecdhShared, kemShared };
}

/**
 * Combines classical ECDH P-384 (48B) + post-quantum ML-KEM-768 (32B) shared secrets using
 * a domain-separated SHA-384 combiner and expands distinct 256-bit `aeadKey` and `udpMacKey`
 * via HKDF-SHA-384 bound to `(cid, epoch, clientNonce, serverNonce)`.
 */
export function deriveHybridEpochKeys(
  ecdhShared: Buffer,
  kemShared: Buffer,
  cidHex: string,
  epoch: number,
  clientNonceHex: string,
  serverNonceHex: string
): HybridEpochKeys {
  const combinedIkm = crypto
    .createHash('sha384')
    .update('STRATA-PQ-HYBRID-COMBINER-V1')
    .update(ecdhShared)
    .update(kemShared)
    .digest();

  const epochBuf = Buffer.alloc(4);
  epochBuf.writeUInt32BE(epoch >>> 0, 0);

  const salt = crypto
    .createHash('sha384')
    .update(Buffer.from(cidHex, 'hex'))
    .update(epochBuf)
    .update(Buffer.from(clientNonceHex, 'hex'))
    .update(Buffer.from(serverNonceHex, 'hex'))
    .digest();

  const aeadKey = Buffer.from(
    crypto.hkdfSync('sha384', combinedIkm, salt, Buffer.from('STRATA-PQ-HYBRID-AES256-GCM-V1', 'utf8'), 32)
  );
  const udpMacKey = Buffer.from(
    crypto.hkdfSync('sha384', combinedIkm, salt, Buffer.from('STRATA-PQ-HYBRID-UDP-HMAC-V1', 'utf8'), 32)
  );

  const keyFingerprint = crypto
    .createHash('sha256')
    .update(aeadKey)
    .update(udpMacKey)
    .digest('hex')
    .slice(0, 16);

  return {
    epoch,
    suiteId: ACTIVE_PQ_HYBRID_SUITE.suiteId,
    aeadKey,
    udpMacKey,
    keyFingerprint,
    createdAt: Date.now(),
    framesUsed: 0,
  };
}
