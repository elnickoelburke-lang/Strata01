import assert from 'node:assert/strict';
import { GatewayIpcClient } from '../src/network/GatewayIpcClient.ts';

const socketPath = process.env.STRATA_GATEWAY_SOCKET || '/run/strata-gateway-netns/gateway.sock';
const sessions = [
  { cid: '1111111111111111', source: '10.88.0.10', sourcePort: 41001, payload: Buffer.from('client-one') },
  { cid: '2222222222222222', source: '10.88.0.11', sourcePort: 41002, payload: Buffer.from('client-two') },
];

function ipv4Checksum(header: Buffer): number {
  let sum = 0;
  for (let offset = 0; offset < header.length; offset += 2) sum += header.readUInt16BE(offset);
  while (sum >> 16) sum = (sum & 0xffff) + (sum >>> 16);
  return (~sum) & 0xffff;
}

function makeUdpPacket(source: string, sourcePort: number, payload: Buffer): Buffer {
  const packet = Buffer.alloc(20 + 8 + payload.length);
  packet[0] = 0x45;
  packet.writeUInt16BE(packet.length, 2);
  packet[8] = 64;
  packet[9] = 17;
  Buffer.from(source.split('.').map(Number)).copy(packet, 12);
  Buffer.from([198, 51, 100, 2]).copy(packet, 16);
  packet.writeUInt16BE(ipv4Checksum(packet.subarray(0, 20)), 10);
  packet.writeUInt16BE(sourcePort, 20);
  packet.writeUInt16BE(9999, 22);
  packet.writeUInt16BE(8 + payload.length, 24);
  packet.writeUInt16BE(0, 26);
  payload.copy(packet, 28);
  return packet;
}

async function main(): Promise<void> {
  const received = new Map<string, Buffer>();
  let resolveAll: (() => void) | undefined;
  const allReceived = new Promise<void>((resolve) => { resolveAll = resolve; });
  const client = new GatewayIpcClient(socketPath, (cid, destination, packet) => {
    const expected = sessions.find((session) => session.cid === cid);
    assert.ok(expected, `unexpected return CID ${cid}`);
    assert.equal(destination, expected.source);
    assert.equal(Array.from(packet.subarray(16, 20)).join('.'), expected.source);
    assert.equal(packet[9], 17);
    received.set(cid, Buffer.from(packet.subarray(28)));
    if (received.size === sessions.length) resolveAll?.();
  });
  try {
    client.connect();
    const deadline = Date.now() + 5000;
    while (!client.isConnected && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 10));
    }
    assert.equal(client.isConnected, true, 'gateway sidecar did not accept Node IPC');
    for (const session of sessions) {
      const packet = makeUdpPacket(session.source, session.sourcePort, session.payload);
      const sent = client.sendPacket(session.cid, session.source, packet);
      process.stdout.write(`IPC send ${session.cid} (${session.source}): ${sent}\n`);
      assert.equal(sent, true);
    }
    await Promise.race([
      allReceived,
      new Promise<never>((_, reject) => setTimeout(() => reject(new Error('NAT return-path timed out')), 5000)),
    ]);
    for (const session of sessions) {
      assert.equal(received.get(session.cid)?.toString(), `reply:${session.payload.toString()}`);
    }
    process.stdout.write('PASS: two independent leased clients traversed TUN, IPv4 forwarding, NAT, and the return IPC path.\n');
  } finally {
    client.close();
  }
}

main().catch((error) => {
  process.stderr.write(`${error instanceof Error ? error.stack : String(error)}\n`);
  process.exitCode = 1;
});
