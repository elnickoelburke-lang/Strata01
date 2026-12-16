/**
 * Strata Phishing-Resistant FIDO2 / WebAuthn Operator MFA Engine (ASD Essential Eight ML3).
 *
 * Security properties:
 * - FIPS-approved COSE signature algorithms only: ES384 (-35), ES256 (-7), RS256 (-257)
 * - Hardware User Verification required (`userVerification: 'required'`)
 * - Cryptographically random single-use challenges with 2-minute TTL (deleted on verify)
 * - Strict RP ID + Origin binding (blocks adversary-in-the-middle phishing proxies)
 * - Monotonic authenticator signature counter tracking (detects cloned authenticators)
 * - Zero private keys or session secrets persisted in browser localStorage or IndexedDB
 */

import crypto from 'node:crypto';
import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from '@simplewebauthn/server';
import type {
  AuthenticationResponseJSON,
  CredentialDeviceType,
  RegistrationResponseJSON,
} from '@simplewebauthn/server';

const CHALLENGE_TTL_MS = 2 * 60 * 1000;
const MAX_STORED_CREDENTIALS = 64;
const FIPS_COSE_ALGS = [-35, -7, -257]; // ES384, ES256, RS256

export interface StoredOperatorPasskey {
  id: string;
  operatorId: string;
  label: string;
  publicKey: Uint8Array;
  counter: number;
  deviceType: CredentialDeviceType;
  backedUp: boolean;
  aaguid: string;
  transports?: string[];
  createdAtIso: string;
  lastVerifiedAtIso: string | null;
}

export interface PublicOperatorPasskeySummary {
  id: string;
  operatorId: string;
  label: string;
  counter: number;
  deviceType: CredentialDeviceType;
  backedUp: boolean;
  aaguid: string;
  createdAtIso: string;
  lastVerifiedAtIso: string | null;
}

interface PendingChallenge {
  challenge: string;
  operatorId: string;
  kind: 'registration' | 'authentication';
  rpID: string;
  expectedOrigin: string;
  expiresAt: number;
}

export interface Fido2SelfTestCheck {
  id: string;
  phase: string;
  passed: boolean;
  tMs: number;
  detail: string;
}

export class StrataWebAuthnMfa {
  private readonly credentials = new Map<string, StoredOperatorPasskey>();
  private readonly pendingChallenges = new Map<string, PendingChallenge>();
  private readonly verifiedSessions = new Map<string, { operatorId: string; credentialId: string; verifiedAtIso: string }>();

  private pruneExpiredChallenges() {
    const now = Date.now();
    for (const [key, item] of this.pendingChallenges.entries()) {
      if (item.expiresAt <= now) {
        this.pendingChallenges.delete(key);
      }
    }
  }

  public getStatus(cid: string) {
    const sessionMfa = this.verifiedSessions.get(cid) ?? null;
    const passkeys: PublicOperatorPasskeySummary[] = Array.from(this.credentials.values()).map((c) => ({
      id: c.id,
      operatorId: c.operatorId,
      label: c.label,
      counter: c.counter,
      deviceType: c.deviceType,
      backedUp: c.backedUp,
      aaguid: c.aaguid,
      createdAtIso: c.createdAtIso,
      lastVerifiedAtIso: c.lastVerifiedAtIso,
    }));
    return {
      mfaVerifiedForSession: sessionMfa !== null,
      sessionMfa,
      enrolledCount: passkeys.length,
      fipsApprovedAlgorithms: ['ES384 (P-384)', 'ES256 (P-256)', 'RS256 (RSA-2048+)'],
      clientKeyStoragePolicy: 'ZERO_LOCAL_STORAGE_VOLATILE_RAM_ONLY',
      passkeys,
    };
  }

  public async beginRegistration(
    cid: string,
    operatorId: string,
    rpID: string,
    expectedOrigin: string
  ) {
    this.pruneExpiredChallenges();
    const safeOp = operatorId.replace(/[^a-zA-Z0-9._@-]/g, '').slice(0, 64) || 'strata-operator';
    const existingForOp = Array.from(this.credentials.values()).filter((c) => c.operatorId === safeOp);

    const options = await generateRegistrationOptions({
      rpName: 'Strata Dual-Link Concentrator',
      rpID,
      userName: safeOp,
      userDisplayName: safeOp,
      attestationType: 'none',
      timeout: 90_000,
      supportedAlgorithmIDs: FIPS_COSE_ALGS,
      excludeCredentials: existingForOp.map((c) => ({
        id: c.id,
        transports: c.transports,
      })),
      authenticatorSelection: {
        residentKey: 'preferred',
        userVerification: 'required',
      },
    });

    this.pendingChallenges.set(`reg:${cid}`, {
      challenge: options.challenge,
      operatorId: safeOp,
      kind: 'registration',
      rpID,
      expectedOrigin,
      expiresAt: Date.now() + CHALLENGE_TTL_MS,
    });

    return options;
  }

  public async finishRegistration(
    cid: string,
    response: RegistrationResponseJSON,
    labelRaw?: string
  ): Promise<{ verified: boolean; passkey?: PublicOperatorPasskeySummary; error?: string }> {
    this.pruneExpiredChallenges();
    const key = `reg:${cid}`;
    const pending = this.pendingChallenges.get(key);
    if (!pending || pending.kind !== 'registration') {
      return { verified: false, error: 'Registration challenge missing or expired' };
    }
    // Single-use challenge: consume immediately
    this.pendingChallenges.delete(key);

    try {
      const verification = await verifyRegistrationResponse({
        response,
        expectedChallenge: pending.challenge,
        expectedOrigin: pending.expectedOrigin,
        expectedRPID: pending.rpID,
        requireUserPresence: true,
        requireUserVerification: true,
        supportedAlgorithmIDs: FIPS_COSE_ALGS,
      });

      if (!verification.verified || !verification.registrationInfo) {
        return { verified: false, error: 'WebAuthn attestation verification failed' };
      }

      const info = verification.registrationInfo;
      if (this.credentials.size >= MAX_STORED_CREDENTIALS) {
        const oldestKey = this.credentials.keys().next().value;
        if (oldestKey) this.credentials.delete(oldestKey);
      }

      const safeLabel =
        String(labelRaw || 'Hardware Passkey')
          .replace(/[^a-zA-Z0-9 ._-]/g, '')
          .trim()
          .slice(0, 48) || 'Hardware Passkey';

      const nowIso = new Date().toISOString();
      const stored: StoredOperatorPasskey = {
        id: info.credential.id,
        operatorId: pending.operatorId,
        label: safeLabel,
        publicKey: new Uint8Array(info.credential.publicKey),
        counter: info.credential.counter,
        deviceType: info.credentialDeviceType,
        backedUp: info.credentialBackedUp,
        aaguid: info.aaguid,
        transports: info.credential.transports,
        createdAtIso: nowIso,
        lastVerifiedAtIso: nowIso,
      };
      this.credentials.set(stored.id, stored);
      this.verifiedSessions.set(cid, {
        operatorId: stored.operatorId,
        credentialId: stored.id,
        verifiedAtIso: nowIso,
      });

      return {
        verified: true,
        passkey: {
          id: stored.id,
          operatorId: stored.operatorId,
          label: stored.label,
          counter: stored.counter,
          deviceType: stored.deviceType,
          backedUp: stored.backedUp,
          aaguid: stored.aaguid,
          createdAtIso: stored.createdAtIso,
          lastVerifiedAtIso: stored.lastVerifiedAtIso,
        },
      };
    } catch (err) {
      return {
        verified: false,
        error: err instanceof Error ? err.message : 'WebAuthn registration error',
      };
    }
  }

  public async beginAuthentication(cid: string, rpID: string, expectedOrigin: string) {
    this.pruneExpiredChallenges();
    const creds = Array.from(this.credentials.values());
    if (creds.length === 0) {
      throw new Error('No hardware passkeys enrolled yet');
    }

    const options = await generateAuthenticationOptions({
      rpID,
      timeout: 90_000,
      userVerification: 'required',
      allowCredentials: creds.map((c) => ({
        id: c.id,
        transports: c.transports,
      })),
    });

    this.pendingChallenges.set(`auth:${cid}`, {
      challenge: options.challenge,
      operatorId: creds[0].operatorId,
      kind: 'authentication',
      rpID,
      expectedOrigin,
      expiresAt: Date.now() + CHALLENGE_TTL_MS,
    });

    return options;
  }

  public async finishAuthentication(
    cid: string,
    response: AuthenticationResponseJSON
  ): Promise<{ verified: boolean; operatorId?: string; credentialId?: string; newCounter?: number; error?: string }> {
    this.pruneExpiredChallenges();
    const key = `auth:${cid}`;
    const pending = this.pendingChallenges.get(key);
    if (!pending || pending.kind !== 'authentication') {
      return { verified: false, error: 'Authentication challenge missing or expired' };
    }
    this.pendingChallenges.delete(key);

    const cred = this.credentials.get(response.id);
    if (!cred) {
      return { verified: false, error: 'Unknown passkey credential ID' };
    }

    try {
      const verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge: pending.challenge,
        expectedOrigin: pending.expectedOrigin,
        expectedRPID: pending.rpID,
        requireUserVerification: true,
        credential: {
          id: cred.id,
          publicKey: new Uint8Array(cred.publicKey),
          counter: cred.counter,
          transports: cred.transports,
        },
      });

      if (!verification.verified) {
        return { verified: false, error: 'WebAuthn assertion signature invalid' };
      }

      const nowIso = new Date().toISOString();
      cred.counter = verification.authenticationInfo.newCounter;
      cred.lastVerifiedAtIso = nowIso;
      this.verifiedSessions.set(cid, {
        operatorId: cred.operatorId,
        credentialId: cred.id,
        verifiedAtIso: nowIso,
      });

      return {
        verified: true,
        operatorId: cred.operatorId,
        credentialId: cred.id,
        newCounter: cred.counter,
      };
    } catch (err) {
      return {
        verified: false,
        error: err instanceof Error ? err.message : 'WebAuthn authentication error',
      };
    }
  }

  /**
   * Executes a real cryptographic FIDO2 / WebAuthn server-side verification proof:
   * 1. Generates an ephemeral NIST P-256 authenticator keypair and encodes its COSE EC2 public key in CBOR.
   * 2. Constructs a standards-compliant attestationObject (`fmt: "none"`) and verifies it via `verifyRegistrationResponse`.
   * 3. Signs a real FIDO2 assertion (`authenticatorData || SHA-256(clientDataJSON)`) with UP+UV flags and `signCount = 1`
   *    and verifies it via `verifyAuthenticationResponse`.
   * 4. Replays a phishing-origin assertion (`https://evil-proxy.example`) and proves the verifier REJECTS it.
   * 5. Replays a cloned-authenticator rollback (`signCount = 1` repeated) and proves the verifier REJECTS it.
   */
  public async runCryptographicSelfTest(rpID: string, origin: string) {
    const startedAt = performance.now();
    const elapsed = () => Math.round(performance.now() - startedAt);
    const checks: Fido2SelfTestCheck[] = [];

    // Generate ephemeral NIST P-256 FIDO2 authenticator keypair
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const jwk = publicKey.export({ format: 'jwk' }) as { x: string; y: string };
    const xBytes = Buffer.from(jwk.x, 'base64url');
    const yBytes = Buffer.from(jwk.y, 'base64url');

    // Minimal canonical CBOR encoding for COSE EC2 P-256 key:
    // { 1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x(32B), -3: y(32B) }
    const cosePublicKey = Buffer.concat([
      Buffer.from([0xa5]), // map(5)
      Buffer.from([0x01, 0x02]), // 1: 2 (kty: EC2)
      Buffer.from([0x03, 0x26]), // 3: -7 (alg: ES256)
      Buffer.from([0x20, 0x01]), // -1: 1 (crv: P-256)
      Buffer.from([0x21, 0x58, 0x20]), xBytes, // -2: bstr(32) x
      Buffer.from([0x22, 0x58, 0x20]), yBytes, // -3: bstr(32) y
    ]);

    const credentialIdBytes = crypto.randomBytes(16);
    const credentialIdB64Url = credentialIdBytes.toString('base64url');
    const rpIdHash = crypto.createHash('sha256').update(rpID).digest();

    // Step 1: Registration Attestation Verification
    const regOpts = await generateRegistrationOptions({
      rpName: 'Strata Dual-Link Concentrator',
      rpID,
      userName: 'fido2-selftest-operator',
      attestationType: 'none',
      supportedAlgorithmIDs: FIPS_COSE_ALGS,
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
    });

    const aaguid = Buffer.alloc(16, 0);
    const credLen = Buffer.alloc(2);
    credLen.writeUInt16BE(credentialIdBytes.length, 0);
    const regAuthData = Buffer.concat([
      rpIdHash,
      Buffer.from([0x45]), // flags: UP(0x01) | UV(0x04) | AT(0x40)
      Buffer.from([0x00, 0x00, 0x00, 0x01]), // signCount = 1
      aaguid,
      credLen,
      credentialIdBytes,
      cosePublicKey,
    ]);

    // CBOR map(3): { "fmt": "none", "attStmt": {}, "authData": bstr(regAuthData) }
    const encodeCborBytesHeader = (len: number) => {
      if (len < 24) return Buffer.from([0x40 | len]);
      if (len < 256) return Buffer.from([0x58, len]);
      const b = Buffer.alloc(3);
      b[0] = 0x59;
      b.writeUInt16BE(len, 1);
      return b;
    };
    const attestationObject = Buffer.concat([
      Buffer.from([0xa3]),
      Buffer.from([0x63]), Buffer.from('fmt'), Buffer.from([0x64]), Buffer.from('none'),
      Buffer.from([0x67]), Buffer.from('attStmt'), Buffer.from([0xa0]),
      Buffer.from([0x68]), Buffer.from('authData'), encodeCborBytesHeader(regAuthData.length), regAuthData,
    ]);

    const regClientData = Buffer.from(
      JSON.stringify({
        type: 'webauthn.create',
        challenge: regOpts.challenge,
        origin,
        crossOrigin: false,
      }),
      'utf8'
    );

    const regVerified = await verifyRegistrationResponse({
      response: {
        id: credentialIdB64Url,
        rawId: credentialIdB64Url,
        type: 'public-key',
        clientExtensionResults: {},
        response: {
          clientDataJSON: regClientData.toString('base64url'),
          attestationObject: attestationObject.toString('base64url'),
        },
      },
      expectedChallenge: regOpts.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserPresence: true,
      requireUserVerification: true,
      supportedAlgorithmIDs: FIPS_COSE_ALGS,
    });

    checks.push({
      id: 'fido2-attestation',
      phase: 'FIDO2 Registration (COSE ES256)',
      passed: Boolean(regVerified.verified && regVerified.registrationInfo?.userVerified),
      tMs: elapsed(),
      detail: `Verified CBOR COSE P-256 public key + UV flag for RP "${rpID}" (cred=${credentialIdB64Url.slice(0, 12)}…)`,
    });

    if (!regVerified.verified || !regVerified.registrationInfo) {
      return { ok: false, rpID, origin, durationMs: elapsed(), checks };
    }

    const storedCred = regVerified.registrationInfo.credential;

    // Helper to sign a WebAuthn assertion
    const buildAssertion = (challenge: string, assertOrigin: string, counter: number) => {
      const counterBuf = Buffer.alloc(4);
      counterBuf.writeUInt32BE(counter, 0);
      const authData = Buffer.concat([
        rpIdHash,
        Buffer.from([0x05]), // flags: UP(0x01) | UV(0x04)
        counterBuf,
      ]);
      const clientData = Buffer.from(
        JSON.stringify({
          type: 'webauthn.get',
          challenge,
          origin: assertOrigin,
          crossOrigin: false,
        }),
        'utf8'
      );
      const clientDataHash = crypto.createHash('sha256').update(clientData).digest();
      const signature = crypto.sign('sha256', Buffer.concat([authData, clientDataHash]), privateKey);

      return {
        id: credentialIdB64Url,
        rawId: credentialIdB64Url,
        type: 'public-key' as const,
        clientExtensionResults: {},
        response: {
          authenticatorData: authData.toString('base64url'),
          clientDataJSON: clientData.toString('base64url'),
          signature: signature.toString('base64url'),
        },
      };
    };

    // Step 2: Valid Assertion (signCount = 2 > 1)
    const authOpts = await generateAuthenticationOptions({
      rpID,
      userVerification: 'required',
      allowCredentials: [{ id: storedCred.id }],
    });
    const validAssertion = buildAssertion(authOpts.challenge, origin, 2);
    const authVerified = await verifyAuthenticationResponse({
      response: validAssertion,
      expectedChallenge: authOpts.challenge,
      expectedOrigin: origin,
      expectedRPID: rpID,
      requireUserVerification: true,
      credential: {
        id: storedCred.id,
        publicKey: new Uint8Array(storedCred.publicKey),
        counter: storedCred.counter,
      },
    });
    checks.push({
      id: 'fido2-assertion',
      phase: 'Hardware Assertion (UV + Counter)',
      passed: authVerified.verified && authVerified.authenticationInfo.newCounter === 2,
      tMs: elapsed(),
      detail: `Verified ECDSA signature over authenticatorData || SHA-256(clientDataJSON) · counter 1 -> ${authVerified.authenticationInfo.newCounter}`,
    });

    // Step 3: Phishing-Origin Proxy Attack Rejection
    let phishingRejected = false;
    try {
      const phishOpts = await generateAuthenticationOptions({ rpID, userVerification: 'required' });
      const phishAssertion = buildAssertion(phishOpts.challenge, 'https://phishing-proxy.invalid', 3);
      const res = await verifyAuthenticationResponse({
        response: phishAssertion,
        expectedChallenge: phishOpts.challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        requireUserVerification: true,
        credential: {
          id: storedCred.id,
          publicKey: new Uint8Array(storedCred.publicKey),
          counter: 2,
        },
      });
      phishingRejected = !res.verified;
    } catch {
      phishingRejected = true;
    }
    checks.push({
      id: 'fido2-phishing-guard',
      phase: 'Phishing-Origin Binding Guard',
      passed: phishingRejected,
      tMs: elapsed(),
      detail: `Rejected valid hardware signature bound to spoofed origin "https://phishing-proxy.invalid" (expected "${origin}")`,
    });

    // Step 4: Cloned Authenticator Counter-Rollback Rejection
    let rollbackRejected = false;
    try {
      const cloneOpts = await generateAuthenticationOptions({ rpID, userVerification: 'required' });
      const rollbackAssertion = buildAssertion(cloneOpts.challenge, origin, 2); // counter NOT > 2
      const res = await verifyAuthenticationResponse({
        response: rollbackAssertion,
        expectedChallenge: cloneOpts.challenge,
        expectedOrigin: origin,
        expectedRPID: rpID,
        requireUserVerification: true,
        credential: {
          id: storedCred.id,
          publicKey: new Uint8Array(storedCred.publicKey),
          counter: 2,
        },
      });
      rollbackRejected = !res.verified;
    } catch {
      rollbackRejected = true;
    }
    checks.push({
      id: 'fido2-clone-guard',
      phase: 'Clone / Counter-Rollback Guard',
      passed: rollbackRejected,
      tMs: elapsed(),
      detail: 'Rejected replayed signCount=2 against stored counter=2 (detects cloned authenticator hardware)',
    });

    return {
      ok: checks.every((c) => c.passed),
      rpID,
      origin,
      durationMs: elapsed(),
      checks,
    };
  }
}
