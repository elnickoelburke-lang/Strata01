import assert from 'node:assert/strict';
import test from 'node:test';
import { TunnelIpv4LeaseAllocator } from '../src/network/TunnelIpv4LeaseAllocator.ts';

test('allocates unique IPv4 leases and reserves the gateway address', () => {
  const allocator = new TunnelIpv4LeaseAllocator('10.88.0.0/29', 1380, 2);
  const first = allocator.allocate('cid-one');
  const second = allocator.allocate('cid-two');

  assert.equal(first.tunnelIpv4, '10.88.0.2');
  assert.equal(second.tunnelIpv4, '10.88.0.3');
  assert.equal(first.gatewayIpv4, '10.88.0.1');
  assert.equal(first.prefixLength, 32);
  assert.equal(first.mtu, 1380);
  assert.notEqual(first.leaseId, second.leaseId);
});

test('reuses the same lease for a session join and resolves reverse ownership', () => {
  const allocator = new TunnelIpv4LeaseAllocator('10.88.0.0/29', 1380, 2);
  const initial = allocator.allocate('cid-one');
  const joined = allocator.allocate('cid-one');

  assert.deepEqual(joined, initial);
  assert.equal(allocator.getCidForAddress(initial.tunnelIpv4), 'cid-one');
  assert.equal(allocator.getByCid('cid-one')?.leaseId, initial.leaseId);
});

test('releases leases for expired or evicted sessions without reusing active addresses', () => {
  const allocator = new TunnelIpv4LeaseAllocator('10.88.0.0/29', 1380, 2);
  const first = allocator.allocate('cid-one');
  const second = allocator.allocate('cid-two');

  assert.equal(allocator.release('cid-one'), true);
  assert.equal(allocator.getCidForAddress(first.tunnelIpv4), null);
  assert.equal(allocator.allocate('cid-three').tunnelIpv4, first.tunnelIpv4);
  assert.equal(allocator.getCidForAddress(second.tunnelIpv4), 'cid-two');
});

test('fails closed when the address pool is exhausted', () => {
  const allocator = new TunnelIpv4LeaseAllocator('10.88.0.0/30', 1380, 2);
  allocator.allocate('cid-one');
  assert.throws(() => allocator.allocate('cid-two'), /pool exhausted/);
});

test('rejects malformed pools and invalid MTU values', () => {
  assert.throws(() => new TunnelIpv4LeaseAllocator('10.88.0.1/24'), /network address/);
  assert.throws(() => new TunnelIpv4LeaseAllocator('10.88.0.0/31'), /prefix/);
  assert.throws(() => new TunnelIpv4LeaseAllocator('10.88.0.0/24', 100), /MTU/);
});

test('validates IPv4 tunnel packets against the session lease and rejects malformed or fragmented packets', async () => {
  const { isValidTunnelIpv4Packet } = await import('../src/network/TunnelIpv4LeaseAllocator.ts');
  const packet = new Uint8Array(20);
  packet[0] = 0x45;
  packet[2] = 0;
  packet[3] = 20;
  packet.set([10, 88, 0, 10], 12);
  assert.equal(isValidTunnelIpv4Packet(packet, '10.88.0.10'), true);
  assert.equal(isValidTunnelIpv4Packet(packet, '10.88.0.11'), false);
  packet[7] = 1;
  assert.equal(isValidTunnelIpv4Packet(packet, '10.88.0.10'), false);
  packet[7] = 0;
  packet[3] = 19;
  assert.equal(isValidTunnelIpv4Packet(packet, '10.88.0.10'), false);
});
