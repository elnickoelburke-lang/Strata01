import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { StrataDeviceKeyRegistry, verifyFleetAdminToken } from '../src/security/deviceKeyAuth.ts';

test('fleet admin token fails closed when missing or too short', () => {
  assert.equal(verifyFleetAdminToken(''), false);
  assert.equal(verifyFleetAdminToken('a'.repeat(40), ''), false);
  assert.equal(verifyFleetAdminToken('short', 'short'), false);
});

test('fleet admin token accepts only an exact configured secret', () => {
  const configured = 'fleet-admin-' + 'x'.repeat(48);
  assert.equal(verifyFleetAdminToken(configured, configured), true);
  assert.equal(verifyFleetAdminToken(configured.slice(1), configured), false);
  assert.equal(verifyFleetAdminToken(configured + 'x', configured), false);
});

test('revoked device keys remain rejected after an attempted active resync', () => {
  const registry = new StrataDeviceKeyRegistry();
  const secret = 'sk_strata_live_' + 'a'.repeat(48);
  const keyHashSha256 = crypto.createHash('sha256').update(secret, 'utf8').digest('hex');
  const entry = {
    keyHashSha256,
    keyPrefix: 'sk_strata_live_',
    deviceName: 'Test Device',
    platform: 'android' as const,
    accountId: 'test-account',
  };

  registry.syncKey({ ...entry, status: 'active' });
  assert.equal(registry.verifyPresentedSecret(secret).valid, true);

  registry.syncKey({ ...entry, status: 'revoked' });
  assert.equal(registry.verifyPresentedSecret(secret).reason, 'Device key has been revoked');

  registry.syncKey({ ...entry, status: 'active' });
  assert.equal(registry.verifyPresentedSecret(secret).reason, 'Device key has been revoked');
});


test('registry capacity never evicts revoked key tombstones', () => {
  const registry = new StrataDeviceKeyRegistry();
  const makeEntry = (index: number, status: 'active' | 'revoked') => {
    const secret = `sk_strata_live_${String(index).padStart(4, '0')}-${'b'.repeat(40)}`;
    return {
      secret,
      entry: {
        keyHashSha256: crypto.createHash('sha256').update(secret, 'utf8').digest('hex'),
        keyPrefix: 'sk_strata_live_',
        deviceName: `Device ${index}`,
        platform: 'android' as const,
        accountId: 'test-account',
        status,
      },
    };
  };

  const revoked = makeEntry(0, 'active');
  registry.syncKey(revoked.entry);
  registry.syncKey({ ...revoked.entry, status: 'revoked' });

  for (let i = 1; i < 512; i += 1) {
    registry.syncKey(makeEntry(i, 'active').entry);
  }
  const newest = makeEntry(512, 'active');
  registry.syncKey(newest.entry);

  assert.equal(registry.verifyPresentedSecret(revoked.secret).reason, 'Device key has been revoked');
  assert.equal(registry.verifyPresentedSecret(newest.secret).valid, true);
});
