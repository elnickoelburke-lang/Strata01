/**
 * Strata Concentrator Live Device Fleet Key Enforcement Registry.
 *
 * Security model:
 * - Never stores raw device secrets (`sk_strata_live_...`); only 64-hex SHA-256 digests.
 * - Verifies presented device secrets using constant-time `crypto.timingSafeEqual`.
 * - Enforces terminal revocation: revoked key hashes are rejected immediately with HTTP 403.
 * - Honors `STRATA_REQUIRE_DEVICE_KEY=true` for commercial production deployments where
 *   anonymous session creation must be disabled.
 */

import crypto from 'node:crypto';

export interface RegisteredDeviceKeyEntry {
  keyHashSha256: string;
  keyPrefix: string;
  deviceName: string;
  platform: 'android' | 'rust-linux' | 'browser';
  accountId: string;
  status: 'active' | 'revoked';
  syncedAtIso: string;
}

export class StrataDeviceKeyRegistry {
  private readonly entriesByHash = new Map<string, RegisteredDeviceKeyEntry>();
  private readonly maxEntries = 512;

  public isEnforcementRequired(): boolean {
    return String(process.env.STRATA_REQUIRE_DEVICE_KEY || '').toLowerCase() === 'true';
  }

  public syncKey(entry: {
    keyHashSha256: string;
    keyPrefix: string;
    deviceName: string;
    platform: 'android' | 'rust-linux' | 'browser';
    accountId: string;
    status: 'active' | 'revoked';
  }): RegisteredDeviceKeyEntry {
    const hash = entry.keyHashSha256.toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(hash)) {
      throw new Error('Invalid SHA-256 key digest (expected 64 lowercase hex chars)');
    }
    const existing = this.entriesByHash.get(hash);
    // Terminal revocation lock: once revoked, cannot be reactivated
    const nextStatus: 'active' | 'revoked' =
      existing?.status === 'revoked' ? 'revoked' : entry.status;

    if (!existing && this.entriesByHash.size >= this.maxEntries) {
      // Never evict a revocation tombstone: doing so could make a later stale sync
      // appear to reactivate a key that was already revoked.
      const oldestActive = [...this.entriesByHash.entries()]
        .find(([, record]) => record.status === 'active')?.[0];
      if (!oldestActive) {
        throw new Error('Device-key registry capacity exhausted; refusing to evict revocation records');
      }
      this.entriesByHash.delete(oldestActive);
    }

    const record: RegisteredDeviceKeyEntry = {
      keyHashSha256: hash,
      keyPrefix: entry.keyPrefix.replace(/[^a-zA-Z0-9_]/g, '').slice(0, 32),
      deviceName: entry.deviceName.trim().slice(0, 64) || 'Field Device',
      platform: entry.platform,
      accountId: entry.accountId.replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 128),
      status: nextStatus,
      syncedAtIso: new Date().toISOString(),
    };
    this.entriesByHash.set(hash, record);
    return record;
  }

  public verifyPresentedSecret(rawSecret: string): {
    valid: boolean;
    reason?: string;
    entry?: RegisteredDeviceKeyEntry;
  } {
    const trimmed = rawSecret.trim();
    if (!trimmed || trimmed.length < 24 || trimmed.length > 160) {
      return { valid: false, reason: 'Malformed device key format' };
    }
    const presentedDigest = crypto.createHash('sha256').update(trimmed, 'utf8').digest();

    for (const entry of this.entriesByHash.values()) {
      const storedDigest = Buffer.from(entry.keyHashSha256, 'hex');
      if (storedDigest.length === presentedDigest.length && crypto.timingSafeEqual(storedDigest, presentedDigest)) {
        if (entry.status !== 'active') {
          return { valid: false, reason: 'Device key has been revoked', entry };
        }
        return { valid: true, entry };
      }
    }

    return { valid: false, reason: 'Unrecognized device key' };
  }

  public getSummary() {
    let activeCount = 0;
    let revokedCount = 0;
    for (const e of this.entriesByHash.values()) {
      if (e.status === 'active') activeCount++;
      else revokedCount++;
    }
    return {
      enforcementRequired: this.isEnforcementRequired(),
      activeCount,
      revokedCount,
      totalSynced: this.entriesByHash.size,
    };
  }
}


/**
 * Verify the separate fleet-administrator credential. A normal Strata session token
 * is deliberately insufficient for fleet-wide key registration or revocation.
 */
export function verifyFleetAdminToken(
  presentedToken: string,
  configuredToken: string | undefined = process.env.STRATA_FLEET_ADMIN_TOKEN
): boolean {
  const expected = (configuredToken ?? '').trim();
  const presented = presentedToken.trim();
  if (expected.length < 32 || presented.length !== expected.length) {
    return false;
  }
  const expectedBytes = Buffer.from(expected, 'utf8');
  const presentedBytes = Buffer.from(presented, 'utf8');
  return expectedBytes.length === presentedBytes.length &&
    crypto.timingSafeEqual(expectedBytes, presentedBytes);
}
