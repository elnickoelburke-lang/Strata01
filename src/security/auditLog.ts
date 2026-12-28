/**
 * Tamper-Evident SHA-384 Hash-Chained Audit Ledger (IRAP / ASD ISM WORM-Ready).
 *
 * Every security-relevant event (boot, session creation, P-384/PQ-Hybrid handshake,
 * key rotation, rejected signature/auth attempt, self-test) is cryptographically chained
 * to the previous entry via SHA-384 and can be exported with a dual ECDSA P-384 + ML-DSA-65
 * signed checkpoint suitable for streaming to immutable WORM cloud storage.
 */

import crypto from 'node:crypto';
import {
  type DualIdentityKeyPair,
  type DualSignatureBundle,
  dualSignPayload,
  dualVerifyPayload,
} from './cryptoAgility.ts';

export type AuditEventType =
  | 'SERVER_BOOT'
  | 'SESSION_CREATED'
  | 'P384_HANDSHAKE'
  | 'PQ_HYBRID_HANDSHAKE'
  | 'KEY_ROTATION'
  | 'AUTH_REJECTED'
  | 'PQ_SELF_TEST'
  | 'AUDIT_CHECKPOINT'
  | 'WEBAUTHN_ENROLLED'
  | 'WEBAUTHN_VERIFIED'
  | 'WEBAUTHN_REJECTED'
  | 'WEBAUTHN_SELF_TEST'
  | 'RS_FEC_SELF_TEST'
  | 'DEVICE_KEY_SYNCED'
  | 'DEVICE_KEY_VERIFIED'
  | 'DEVICE_KEY_REJECTED'
  | 'FLEET_ADMIN_AUTH_REJECTED'
  | 'BILLING_WEBHOOK_VERIFIED'
  | 'BILLING_WEBHOOK_REJECTED';

export interface AuditEntry {
  seq: number;
  timestampIso: string;
  eventType: AuditEventType;
  actor: string;
  cid: string | null;
  detail: Record<string, string | number | boolean | null>;
  prevHash: string;
  entryHash: string;
}

export interface AuditChainVerification {
  valid: boolean;
  genesisHash: string;
  headHash: string;
  checkedEntries: number;
  brokenAtSeq: number | null;
}

export interface DualSignedAuditCheckpoint {
  issuedAtIso: string;
  seq: number;
  entryCount: number;
  headHash: string;
  genesisHash: string;
  suiteId: string;
  signerEcdsaFingerprint: string;
  signerMlDsaFingerprint: string;
  signatures: DualSignatureBundle;
}

const GENESIS_HASH = crypto
  .createHash('sha384')
  .update('STRATA-WORM-AUDIT-GENESIS-V1')
  .digest('hex');

const MAX_RETAINED_ENTRIES = 500;

function computeEntryHash(
  prevHash: string,
  seq: number,
  timestampIso: string,
  eventType: AuditEventType,
  actor: string,
  cid: string | null,
  detail: Record<string, string | number | boolean | null>
): string {
  const canonicalKeys = Object.keys(detail).sort();
  const normalizedDetail: Record<string, string | number | boolean | null> = {};
  for (const k of canonicalKeys) {
    normalizedDetail[k] = detail[k];
  }
  const material = `${prevHash}|${seq}|${timestampIso}|${eventType}|${actor}|${cid ?? ''}|${JSON.stringify(normalizedDetail)}`;
  return crypto.createHash('sha384').update(material, 'utf8').digest('hex');
}

export class StrataAuditLedger {
  private entries: AuditEntry[] = [];
  private anchorPrevHash: string = GENESIS_HASH;
  private nextSeq = 1;

  public append(
    eventType: AuditEventType,
    actor: string,
    cid: string | null,
    detail: Record<string, string | number | boolean | null>
  ): AuditEntry {
    const seq = this.nextSeq++;
    const timestampIso = new Date().toISOString();
    const prevHash = this.entries.length > 0 ? this.entries[this.entries.length - 1].entryHash : this.anchorPrevHash;
    const entryHash = computeEntryHash(prevHash, seq, timestampIso, eventType, actor, cid, detail);

    const entry: AuditEntry = {
      seq,
      timestampIso,
      eventType,
      actor,
      cid,
      detail,
      prevHash,
      entryHash,
    };

    this.entries.push(entry);
    if (this.entries.length > MAX_RETAINED_ENTRIES) {
      const evicted = this.entries.shift()!;
      this.anchorPrevHash = evicted.entryHash;
    }
    return entry;
  }

  public getRecent(limit = 50): AuditEntry[] {
    const safeLimit = Math.max(1, Math.min(limit, MAX_RETAINED_ENTRIES));
    return this.entries.slice(-safeLimit);
  }

  public verifyChain(): AuditChainVerification {
    let expectedPrev = this.anchorPrevHash;
    for (const entry of this.entries) {
      if (entry.prevHash !== expectedPrev) {
        return {
          valid: false,
          genesisHash: GENESIS_HASH,
          headHash: this.getHeadHash(),
          checkedEntries: this.entries.length,
          brokenAtSeq: entry.seq,
        };
      }
      const recomputed = computeEntryHash(
        entry.prevHash,
        entry.seq,
        entry.timestampIso,
        entry.eventType,
        entry.actor,
        entry.cid,
        entry.detail
      );
      if (recomputed !== entry.entryHash) {
        return {
          valid: false,
          genesisHash: GENESIS_HASH,
          headHash: this.getHeadHash(),
          checkedEntries: this.entries.length,
          brokenAtSeq: entry.seq,
        };
      }
      expectedPrev = entry.entryHash;
    }

    return {
      valid: true,
      genesisHash: GENESIS_HASH,
      headHash: this.getHeadHash(),
      checkedEntries: this.entries.length,
      brokenAtSeq: null,
    };
  }

  public getHeadHash(): string {
    return this.entries.length > 0 ? this.entries[this.entries.length - 1].entryHash : this.anchorPrevHash;
  }

  public getLatestSeq(): number {
    return this.entries.length > 0 ? this.entries[this.entries.length - 1].seq : 0;
  }

  public issueDualSignedCheckpoint(identity: DualIdentityKeyPair): DualSignedAuditCheckpoint {
    const issuedAtIso = new Date().toISOString();
    const seq = this.getLatestSeq();
    const entryCount = this.entries.length;
    const headHash = this.getHeadHash();
    const transcript = `STRATA-AUDIT-CHECKPOINT-V1|${seq}|${entryCount}|${issuedAtIso}|${GENESIS_HASH}|${headHash}`;
    const signatures = dualSignPayload(identity, transcript);

    return {
      issuedAtIso,
      seq,
      entryCount,
      headHash,
      genesisHash: GENESIS_HASH,
      suiteId: 'ECDSA-P384-SHA384 + ML-DSA-65',
      signerEcdsaFingerprint: identity.ecdsaFingerprint,
      signerMlDsaFingerprint: identity.mlDsaFingerprint,
      signatures,
    };
  }

  public verifyCheckpoint(
    checkpoint: DualSignedAuditCheckpoint,
    ecdsaPublicPem: string,
    mlDsaPublicB64: string
  ): { valid: boolean; ecdsaValid: boolean; mlDsaValid: boolean } {
    const transcript = `STRATA-AUDIT-CHECKPOINT-V1|${checkpoint.seq}|${checkpoint.entryCount}|${checkpoint.issuedAtIso}|${checkpoint.genesisHash}|${checkpoint.headHash}`;
    return dualVerifyPayload(ecdsaPublicPem, mlDsaPublicB64, transcript, checkpoint.signatures);
  }
}
