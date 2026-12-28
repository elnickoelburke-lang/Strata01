import assert from 'node:assert/strict';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs/promises';
import { once } from 'node:events';
import { test } from 'node:test';
import { GatewayIpcClient } from '../src/network/GatewayIpcClient.ts';

function encodeReturn(cid: string, destination: string, packet: Buffer): Buffer {
  const body = Buffer.alloc(26 + packet.length);
  body[0] = 1;
  body[1] = 4;
  Buffer.from(cid, 'ascii').copy(body, 2);
  Buffer.from(destination.split('.').map(Number)).copy(body, 18);
  body.writeUInt32BE(packet.length, 22);
  packet.copy(body, 26);
  const frame = Buffer.alloc(4 + body.length);
  frame.writeUInt32BE(body.length, 0);
  body.copy(frame, 4);
  return frame;
}

test('gateway IPC registers a lease, forwards a packet, and validates return routing', async () => {
  const directory = await fs.mkdtemp(path.join(os.tmpdir(), 'strata-gateway-test-'));
  const socketPath = path.join(directory, 'gateway.sock');
  const receivedTypes: number[] = [];
  let resolveReturn: ((value: { cid: string; destination: string; packet: Uint8Array }) => void) | undefined;
  const returned = new Promise<{ cid: string; destination: string; packet: Uint8Array }>((resolve) => {
    resolveReturn = resolve;
  });
  let serverSocket: net.Socket | undefined;
  const server = net.createServer((socket) => {
    serverSocket = socket;
    let buffer = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 4) {
        const length = buffer.readUInt32BE(0);
        if (buffer.length < length + 4) return;
        const body = buffer.subarray(4, 4 + length);
        buffer = buffer.subarray(4 + length);
        receivedTypes.push(body[1]);
        if (receivedTypes.length === 2) {
          const packet = Buffer.alloc(20);
          packet[0] = 0x45;
          packet.writeUInt16BE(20, 2);
          packet[8] = 64;
          packet[9] = 17;
          Buffer.from([1, 1, 1, 1]).copy(packet, 12);
          Buffer.from([10, 88, 0, 10]).copy(packet, 16);
          socket.write(encodeReturn('0123456789abcdef', '10.88.0.10', packet));
        }
      }
    });
  });
  server.listen(socketPath);
  await once(server, 'listening');

  const client = new GatewayIpcClient(socketPath, (cid, destination, packet) => {
    resolveReturn?.({ cid, destination, packet });
  });
  client.connect();
  await once(server, 'connection');
  const connectDeadline = Date.now() + 2000;
  while (!client.isConnected && Date.now() < connectDeadline) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.equal(client.isConnected, true);

  const outbound = Buffer.alloc(20);
  outbound[0] = 0x45;
  outbound.writeUInt16BE(20, 2);
  Buffer.from([10, 88, 0, 10]).copy(outbound, 12);
  Buffer.from([1, 1, 1, 1]).copy(outbound, 16);
  assert.equal(client.sendPacket('0123456789abcdef', '10.88.0.10', outbound), true);

  const result = await Promise.race([
    returned,
    new Promise<never>((_, reject) => setTimeout(() => reject(new Error('gateway return timed out')), 2000)),
  ]);
  assert.deepEqual(receivedTypes, [1, 2]);
  assert.equal(result.cid, '0123456789abcdef');
  assert.equal(result.destination, '10.88.0.10');
  assert.equal(result.packet.byteLength, 20);

  client.close();
  serverSocket?.destroy();
  await new Promise<void>((resolve) => server.close(() => resolve()));
  await fs.rm(directory, { recursive: true, force: true });
});
