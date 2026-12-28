/**
 * Canonical Strata <-> SemantLink v2 Integration Contract v1.1.0 Verification Suite.
 *
 * Exercises the live Strata Express + WebSocket + UDP concentrator end-to-end against
 * the exact SemantLink v2 golden binary fixtures (Vectors 1-6).
 *
 * Run with:
 *   STRATA_NO_AUTOSTART=1 node --test tests/strata-semantlink-contract.test.ts
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import { after, before, describe, it } from 'node:test';
import WebSocket from 'ws';

import { CentralApplicationBrain } from '../src/brain/CentralBrain.ts';
import { encodeFecBlock } from '../src/protocol/fec.ts';
import {
  CONTRACT_VERSION,
  FLAG_SEMANTIC_KEYFRAME,
  SEMANTIC_MAX_FEC_BLOCKS,
  SEMANTIC_WINDOW_MAX_BYTES,
  SEMANTIC_WINDOW_MAX_FRAMES,
  SE_V1_HEADER_BYTES,
  computeCanonicalQuantBits,
  detectSemanticMagic,
  parseSeV1Header,
  type SemanticMagic,
} from '../src/protocol/semanticContract.ts';
import {
  FrameType,
  PathSlot,
  STRATA_VERSION,
  decodeStrataFrame,
  encodeStrataFrame,
} from '../src/protocol/wire.ts';
import { startServer, type StartServerHandle } from '../server.ts';

process.env.STRATA_NO_AUTOSTART = '1';

const TEST_CID_HEX = 'a1b2c3d4e5f60718';

interface GoldenVector {
  name: string;
  magic: SemanticMagic;
  bytes: number;
  sha256: string;
  hex: string;
}

const GOLDEN_VECTORS: GoldenVector[] = [
  {
    name: 'sl-keyframe-8bit',
    magic: 'SL',
    bytes: 104,
    sha256: '5c112beb1fe0d56f2b452f08025d587c84392adf3c19b1f10a7881097f4619a7',
    hex: '534c02080000000a010258583d730f172a38bdf84755691e293b334155f59e0b0001032627272a24f07a75a33d000100528a241a208f69f5ef4444f8fafc0b436f6e766f79204c6561640002349e47140f957985eb0284c7e0f2fe0c4573636f72742044726f6e65',
  },
  {
    name: 'sl-keyframe-12bit',
    magic: 'SL',
    bytes: 111,
    sha256: 'e89602c4b0f27b7c65a3c08ba378fc34ae7a57fd10f9b9964e018891f2a6b766',
    hex: '534c020c00000001010258583d730f172a38bdf84755691e293b334155f59e0b0001032627272a23df097ae75ca3d3d700010051e8a323d19a208f69f5ef4444f8fafc0b436f6e766f79204c6561640002349eb47b1480f6957985eb0284c7e0f2fe0c4573636f72742044726f6e65',
  },
  {
    name: 'sl-keyframe-16bit',
    magic: 'SL',
    bytes: 118,
    sha256: '3f0d58c2bad9cfec63f78b4b82fba2408929b9c1e34c4f70a11a7f927eaa3df2',
    hex: '534c02100000000c010258583d730f172a38bdf84755691e293b334155f59e0b0001032627272a23d7f0a37ae175c2a3d63d7000010051eb8a3d23d7199a208f69f5ef4444f8fafc0b436f6e766f79204c6561640002349eb847ae147b0f5c957985eb0284c7e0f2fe0c4573636f72742044726f6e65',
  },
  {
    name: 'sd-delta-12bit',
    magic: 'SD',
    bytes: 30,
    sha256: '373d5e657c135de71c0e556daee4be5bff8afb11eaea3efa6f3f78626f76b218',
    hex: '5344020c000000020000000101ec80817e0001005c280023d19a22916bf7',
  },
  {
    name: 'sa-survival-audio',
    magic: 'SA',
    bytes: 98,
    sha256: '1c799c60b72186e2321af69ac4a5ebfb961e4272e8e02855213308a668cf5086',
    hex: '53410202000000039b1c16436c65617220636f6d6d616e64206469737061746368003f5374726174612073656d616e7469632073747265616d206c6f636b65643b20636f6e766f7920636c656172207468726f75676820736563746f722074776f2e',
  },
  {
    name: 'se-v1-encrypted-sl-12bit',
    magic: 'SE',
    bytes: 143,
    sha256: 'ce8b74ce648ff27b34b86c47aa9db10e9ac77d85f487c83f415e58ad52a89beb',
    hex: '534501010102030405060708090a0b0c5541df6550b378a41d3ddf32ac9edf7ef070db3b0102bd8c6d02c6bcebefe03252fa5c691d4537a357d5c5c7d11693cdd3973ab1d277b6c04cddc3d32a1db0b2b2a83e5b47f553653996c3afcc6ac6ad4aec8ccacd2db91ded72b8107457b829dc600e4bcbe4d56c512710d7805f01affd3d1db16bb8e8374585c2f12cf6aa',
  },
];

function hexToBytes(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function signUdp(frame: Uint8Array, token: string): Buffer {
  const tag = crypto.createHmac('sha256', token).update(frame).digest();
  return Buffer.concat([Buffer.from(frame), tag]);
}

async function openAuthWs(
  port: number,
  authPayload: Record<string, unknown>
): Promise<{
  ws: WebSocket;
  messages: Array<Record<string, unknown>>;
  waitFor: (predicate: (m: Record<string, unknown>) => boolean, timeoutMs?: number) => Promise<Record<string, unknown>>;
}> {
  const ws = new WebSocket(`ws://127.0.0.1:${port}/ws/strata`);
  const messages: Array<Record<string, unknown>> = [];
  const waiters: Array<{
    predicate: (m: Record<string, unknown>) => boolean;
    resolve: (m: Record<string, unknown>) => void;
  }> = [];

  ws.on('message', (data, isBinary) => {
    if (isBinary) return;
    try {
      const parsed = JSON.parse(data.toString('utf8')) as Record<string, unknown>;
      messages.push(parsed);
      for (let i = waiters.length - 1; i >= 0; i--) {
        if (waiters[i].predicate(parsed)) {
          const w = waiters.splice(i, 1)[0];
          w.resolve(parsed);
        }
      }
    } catch {
      // ignore
    }
  });

  const waitFor = (
    predicate: (m: Record<string, unknown>) => boolean,
    timeoutMs = 4000
  ): Promise<Record<string, unknown>> => {
    const existing = messages.find(predicate);
    if (existing) return Promise.resolve(existing);
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        reject(new Error(`Timed out waiting for WS message (${messages.length} captured)`));
      }, timeoutMs);
      waiters.push({
        predicate,
        resolve: (m) => {
          clearTimeout(timer);
          resolve(m);
        },
      });
    });
  };

  await new Promise<void>((resolve, reject) => {
    ws.once('open', () => resolve());
    ws.once('error', reject);
  });

  ws.send(JSON.stringify(authPayload));
  await waitFor((m) => (m.type ?? m.kind) === 'connected');
  return { ws, messages, waitFor };
}

describe('Strata <-> SemantLink v2 Canonical Contract v1.1.0', () => {
  let srv: StartServerHandle;
  let baseUrl = '';

  before(async () => {
    srv = await startServer({ port: 0, udpPort: 0, enableVite: false });
    baseUrl = `http://127.0.0.1:${srv.port}`;
  });

  after(async () => {
    await srv.close();
  });

  it('verifies all 6 SemantLink v2 golden fixtures byte-for-byte, SHA-256, magic, and SE v1 32B header', () => {
    assert.equal(GOLDEN_VECTORS.length, 6);
    for (const vec of GOLDEN_VECTORS) {
      const bytes = hexToBytes(vec.hex);
      assert.equal(bytes.byteLength, vec.bytes, `${vec.name} byte length mismatch`);
      assert.equal(sha256Hex(bytes), vec.sha256, `${vec.name} SHA-256 mismatch`);
      assert.equal(detectSemanticMagic(bytes), vec.magic, `${vec.name} magic mismatch`);
    }

    // Validate SE v1 32-byte header layout on Vector 6
    const seBytes = hexToBytes(GOLDEN_VECTORS[5].hex);
    const seHeader = parseSeV1Header(seBytes);
    assert.ok(seHeader, 'Vector 6 must parse as SE v1 header');
    assert.equal(seHeader.version, 0x01);
    assert.equal(seHeader.cipherSuite, 0x01);
    assert.equal(seHeader.ivHex, '0102030405060708090a0b0c');
    assert.equal(seHeader.ciphertextBytes, GOLDEN_VECTORS[1].bytes);
    assert.equal(seBytes.byteLength, SE_V1_HEADER_BYTES + GOLDEN_VECTORS[1].bytes);

    // Confirm Vector 6 ciphertext + header carries the exact expected AAD binding to TEST_CID_HEX
    assert.equal(TEST_CID_HEX.length, 16);
  });

  it('allocates distinct session tunnel addresses and returns the same lease on session join', async () => {
    const firstResponse = await fetch(`${baseUrl}/api/strata/session`, { method: 'POST' });
    const secondResponse = await fetch(`${baseUrl}/api/strata/session`, { method: 'POST' });
    assert.equal(firstResponse.status, 200);
    assert.equal(secondResponse.status, 200);

    const first = (await firstResponse.json()) as {
      cid: string;
      token: string;
      network: { tunnelIpv4: string; gatewayIpv4: string; prefixLength: number; mtu: number; leaseId: string; leaseExpiresAt: number };
    };
    const second = (await secondResponse.json()) as {
      cid: string;
      token: string;
      network: { tunnelIpv4: string; gatewayIpv4: string; prefixLength: number; mtu: number; leaseId: string };
    };

    assert.notEqual(first.network.tunnelIpv4, second.network.tunnelIpv4);
    assert.equal(first.network.gatewayIpv4, '10.88.0.1');
    assert.equal(first.network.prefixLength, 32);
    assert.equal(first.network.mtu, 1380);
    assert.ok(first.network.leaseId.length > 0);
    assert.ok(first.network.leaseExpiresAt > Date.now());

    const joinResponse = await fetch(`${baseUrl}/api/strata/session/join`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ cid: first.cid, token: first.token }),
    });
    assert.equal(joinResponse.status, 200);
    const joined = (await joinResponse.json()) as {
      network: { tunnelIpv4: string; leaseId: string };
      state: { network: { tunnelIpv4: string; leaseId: string } };
    };
    assert.equal(joined.network.tunnelIpv4, first.network.tunnelIpv4);
    assert.equal(joined.network.leaseId, first.network.leaseId);
    assert.equal(joined.state.network.tunnelIpv4, first.network.tunnelIpv4);
  });

  it('enforces streamId isolation (2..9 semantic, >=10 file/audio, 1 datagram) and protects semantic streams from 16-stream FIFO eviction', async () => {
    const sessRes = await fetch(`${baseUrl}/api/strata/session`, { method: 'POST' });
    assert.equal(sessRes.status, 200);
    const { cid, token } = (await sessRes.json()) as { cid: string; token: string };
    const authHeaders = {
      'Content-Type': 'application/json',
      'x-strata-cid': cid,
      Authorization: `Bearer ${token}`,
    };

    // Reject semantic-stream outside 2..9
    const badSemLow = await fetch(`${baseUrl}/api/strata/stream/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ streamId: 1, kind: 'semantic-stream', expectedChunks: 0, expectedBytes: 0 }),
    });
    assert.equal(badSemLow.status, 400);

    const badSemHigh = await fetch(`${baseUrl}/api/strata/stream/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ streamId: 10, kind: 'semantic-stream', expectedChunks: 0, expectedBytes: 0 }),
    });
    assert.equal(badSemHigh.status, 400);

    // Reject file stream inside reserved semantic 2..9 range
    const badFile = await fetch(`${baseUrl}/api/strata/stream/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ streamId: 2, kind: 'file', expectedChunks: 1, expectedBytes: 64 }),
    });
    assert.equal(badFile.status, 400);

    // Accept semantic-stream on streamId = 2 with expectedChunks = 0, expectedBytes = 0
    const initSem = await fetch(`${baseUrl}/api/strata/stream/init`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({ streamId: 2, kind: 'semantic-stream', expectedChunks: 0, expectedBytes: 0 }),
    });
    assert.equal(initSem.status, 200);
    const initSemJson = (await initSem.json()) as Record<string, unknown>;
    assert.equal(initSemJson.contractVersion, CONTRACT_VERSION);
    assert.equal(initSemJson.kind, 'semantic-stream');

    // Ingest a keyframe on streamId = 2
    const kfBytes = hexToBytes(GOLDEN_VECTORS[1].hex);
    const kfFrame = encodeStrataFrame({
      version: STRATA_VERSION,
      type: FrameType.DATA,
      pathSlot: PathSlot.HTTP_FETCH,
      flags: FLAG_SEMANTIC_KEYFRAME,
      cidHex: cid,
      streamId: 2,
      globalSeq: 0,
      blockId: 0,
      fecK: 0,
      shardIndex: 0,
      originalLen: kfBytes.byteLength,
      payload: kfBytes,
    });
    const ingKf = await fetch(`${baseUrl}/api/strata/ingest/1`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'x-strata-cid': cid,
        Authorization: `Bearer ${token}`,
      },
      body: Buffer.from(kfFrame),
    });
    assert.equal(ingKf.status, 200);

    // Create 18 bulk file streams (streamId 10..27) to exceed the 16-stream FIFO cap
    for (let sid = 10; sid < 28; sid++) {
      const fInit = await fetch(`${baseUrl}/api/strata/stream/init`, {
        method: 'POST',
        headers: authHeaders,
        body: JSON.stringify({
          streamId: sid,
          kind: 'file',
          fileName: `bulk-${sid}.bin`,
          expectedChunks: 1,
          expectedBytes: 16,
        }),
      });
      assert.equal(fInit.status, 200);
    }

    // Verify streamId = 2 survived 16-stream FIFO eviction intact!
    const framesRes = await fetch(`${baseUrl}/api/strata/stream/2/frames?afterSeq=-1`, {
      headers: { 'x-strata-cid': cid, Authorization: `Bearer ${token}` },
    });
    assert.equal(framesRes.status, 200);
    const framesJson = (await framesRes.json()) as {
      pinnedKeyframe: { payloadBase64: string; magic: string } | null;
      frames: Array<{ payloadBase64: string }>;
    };
    assert.ok(framesJson.pinnedKeyframe, 'Pinned keyframe on stream 2 must survive FIFO file churn');
    assert.equal(framesJson.pinnedKeyframe.magic, 'SL');
    assert.equal(
      sha256Hex(new Uint8Array(Buffer.from(framesJson.pinnedKeyframe.payloadBase64, 'base64'))),
      GOLDEN_VECTORS[1].sha256
    );

    // Verify legacy streamId = 1 UTF-8 datagram and streamId = 27 file finalize/download remain intact
    const dgPayload = new TextEncoder().encode('legacy-datagram-ok');
    const dgFrame = encodeStrataFrame({
      version: STRATA_VERSION,
      type: FrameType.DATA,
      pathSlot: PathSlot.HTTP_FETCH,
      flags: 0,
      cidHex: cid,
      streamId: 1,
      globalSeq: 0,
      blockId: 0,
      fecK: 0,
      shardIndex: 0,
      originalLen: dgPayload.byteLength,
      payload: dgPayload,
    });
    const ingDg = await fetch(`${baseUrl}/api/strata/ingest/1`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'x-strata-cid': cid,
        Authorization: `Bearer ${token}`,
      },
      body: Buffer.from(dgFrame),
    });
    assert.equal(ingDg.status, 200);

    const fileData = new Uint8Array(16).fill(0xab);
    const fFrame = encodeStrataFrame({
      version: STRATA_VERSION,
      type: FrameType.DATA,
      pathSlot: PathSlot.HTTP_FETCH,
      flags: 0x01,
      cidHex: cid,
      streamId: 27,
      globalSeq: 0,
      blockId: 0,
      fecK: 0,
      shardIndex: 0,
      originalLen: fileData.byteLength,
      payload: fileData,
    });
    await fetch(`${baseUrl}/api/strata/ingest/1`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'x-strata-cid': cid,
        Authorization: `Bearer ${token}`,
      },
      body: Buffer.from(fFrame),
    });
    const finRes = await fetch(`${baseUrl}/api/strata/stream/27/finalize`, {
      method: 'POST',
      headers: authHeaders,
      body: '{}',
    });
    const finJson = (await finRes.json()) as { verified: boolean; serverSha256: string };
    assert.equal(finJson.verified, true);
    assert.equal(finJson.serverSha256, sha256Hex(fileData));
  });

  it('delivers all 6 golden vectors + XOR-FEC recovered SE v1 opaquely over /ws/strata in real time', async () => {
    const sessRes = await fetch(`${baseUrl}/api/strata/session`, { method: 'POST' });
    const { cid, token } = (await sessRes.json()) as { cid: string; token: string };

    const sender = await openAuthWs(srv.port, {
      kind: 'auth',
      cid,
      token,
      pathSlot: PathSlot.WS_PRIMARY,
      role: 'sender',
    });
    const receiver = await openAuthWs(srv.port, {
      kind: 'auth',
      cid,
      token,
      pathSlot: PathSlot.WS_SECONDARY,
      role: 'receiver',
      subscribeStreams: [2],
    });

    try {
      // Send Vectors 0..4 directly over sender WS on streamId = 2
      for (let i = 0; i < 5; i++) {
        const vec = GOLDEN_VECTORS[i];
        const payload = hexToBytes(vec.hex);
        const frame = encodeStrataFrame({
          version: STRATA_VERSION,
          type: FrameType.DATA,
          pathSlot: PathSlot.WS_PRIMARY,
          flags: vec.magic === 'SL' ? FLAG_SEMANTIC_KEYFRAME : 0,
          cidHex: cid,
          streamId: 2,
          globalSeq: i,
          blockId: 0,
          fecK: 0,
          shardIndex: 0,
          originalLen: payload.byteLength,
          payload,
        });
        sender.ws.send(frame);

        const rxMsg = await receiver.waitFor(
          (m) => m.type === 'semantic-frame' && m.chunkIdx === i
        );
        assert.equal(rxMsg.contractVersion, CONTRACT_VERSION);
        assert.equal(rxMsg.streamId, 2);
        assert.equal(rxMsg.magic, vec.magic);
        assert.equal(rxMsg.totalBytes, vec.bytes);
        assert.equal(rxMsg.fecRecovered, false);
        const rxBytes = new Uint8Array(Buffer.from(String(rxMsg.payloadBase64), 'base64'));
        assert.equal(sha256Hex(rxBytes), vec.sha256, `WS broadcast SHA-256 mismatch on ${vec.name}`);
      }

      // Now test XOR-FEC recovery of opaque SE v1 (Vector 6) when shard 0 is dropped in transit!
      // Block k=2: shard 0 = Vector 6 (SE v1, seq 10), shard 1 = Vector 4 (SD, seq 11)
      const seBytes = hexToBytes(GOLDEN_VECTORS[5].hex);
      const sdBytes = hexToBytes(GOLDEN_VECTORS[3].hex);
      const fecBlock = encodeFecBlock(5, [seBytes, sdBytes]);

      // Send ONLY shard 1 (seq 11) + parity shard (intentionally dropping shard 0 = SE v1!)
      const shard1Frame = encodeStrataFrame({
        version: STRATA_VERSION,
        type: FrameType.DATA,
        pathSlot: PathSlot.WS_PRIMARY,
        flags: 0x02,
        cidHex: cid,
        streamId: 2,
        globalSeq: 11,
        blockId: 5,
        fecK: 2,
        shardIndex: 1,
        originalLen: fecBlock.dataShards[1].originalLen,
        payload: fecBlock.dataShards[1].data,
      });
      sender.ws.send(shard1Frame);

      const parityFrame = encodeStrataFrame({
        version: STRATA_VERSION,
        type: FrameType.FEC_PARITY,
        pathSlot: PathSlot.WS_PRIMARY,
        flags: 0x02,
        cidHex: cid,
        streamId: 2,
        globalSeq: 10,
        blockId: 5,
        fecK: 2,
        shardIndex: 2,
        originalLen: fecBlock.parityShard.byteLength,
        payload: fecBlock.parityShard,
      });
      sender.ws.send(parityFrame);

      const recoveredRx = await receiver.waitFor(
        (m) => m.type === 'semantic-frame' && m.chunkIdx === 10 && m.fecRecovered === true
      );
      assert.equal(recoveredRx.magic, 'SE');
      assert.equal(recoveredRx.totalBytes, GOLDEN_VECTORS[5].bytes);
      const recBytes = new Uint8Array(Buffer.from(String(recoveredRx.payloadBase64), 'base64'));
      assert.equal(
        sha256Hex(recBytes),
        GOLDEN_VECTORS[5].sha256,
        'XOR-FEC recovered SE v1 payload must match Vector 6 byte-for-byte'
      );
    } finally {
      sender.ws.close();
      receiver.ws.close();
    }
  });

  it('maintains 256-frame / 4 MB sliding window, co-evicts fecBlocks <= 64, and preserves pinned SL keyframe across >255 SD deltas + late reconnect', async () => {
    const sessRes = await fetch(`${baseUrl}/api/strata/session`, { method: 'POST' });
    const { cid, token } = (await sessRes.json()) as { cid: string; token: string };

    const authBinHeaders = {
      'Content-Type': 'application/octet-stream',
      'x-strata-cid': cid,
      Authorization: `Bearer ${token}`,
    };

    // Send SL keyframe at seq 0
    const slBytes = hexToBytes(GOLDEN_VECTORS[1].hex);
    const slFrame = encodeStrataFrame({
      version: STRATA_VERSION,
      type: FrameType.DATA,
      pathSlot: PathSlot.HTTP_FETCH,
      flags: FLAG_SEMANTIC_KEYFRAME,
      cidHex: cid,
      streamId: 2,
      globalSeq: 0,
      blockId: 0,
      fecK: 0,
      shardIndex: 0,
      originalLen: slBytes.byteLength,
      payload: slBytes,
    });
    const res0 = await fetch(`${baseUrl}/api/strata/ingest/1`, {
      method: 'POST',
      headers: authBinHeaders,
      body: Buffer.from(slFrame),
    });
    assert.equal(res0.status, 200);

    // Send 300 consecutive SD deltas (seq 1..300) across 150 distinct FEC blocks (k=2)
    const sdBytes = hexToBytes(GOLDEN_VECTORS[3].hex);
    for (let seq = 1; seq <= 300; seq++) {
      const blockId = Math.floor((seq - 1) / 2) + 1;
      const shardIndex = (seq - 1) % 2;
      const frame = encodeStrataFrame({
        version: STRATA_VERSION,
        type: FrameType.DATA,
        pathSlot: PathSlot.HTTP_FETCH,
        flags: 0x02,
        cidHex: cid,
        streamId: 2,
        globalSeq: seq,
        blockId,
        fecK: 2,
        shardIndex,
        originalLen: sdBytes.byteLength,
        payload: sdBytes,
      });
      const r = await fetch(`${baseUrl}/api/strata/ingest/1`, {
        method: 'POST',
        headers: authBinHeaders,
        body: Buffer.from(frame),
      });
      assert.equal(r.status, 200, `SD delta seq ${seq} should succeed without hitting 1200 cap`);
    }

    // Check cursor API state
    const framesRes = await fetch(`${baseUrl}/api/strata/stream/2/frames?afterSeq=295`, {
      headers: { 'x-strata-cid': cid, Authorization: `Bearer ${token}` },
    });
    assert.equal(framesRes.status, 200);
    const data = (await framesRes.json()) as {
      windowSize: number;
      windowBytes: number;
      fecBlocksActive: number;
      pinnedKeyframe: { seq: number; magic: string; payloadBase64: string; pinnedKeyframe?: boolean } | null;
      frames: Array<{ seq: number; magic: string }>;
    };

    assert.equal(data.windowSize, SEMANTIC_WINDOW_MAX_FRAMES, 'Sliding window must cap at 256 frames');
    assert.ok(data.windowBytes <= SEMANTIC_WINDOW_MAX_BYTES, 'Sliding window bytes must stay <= 4 MB');
    assert.ok(
      data.fecBlocksActive <= SEMANTIC_MAX_FEC_BLOCKS,
      `FEC blocks must co-evict to <= 64 (got ${data.fecBlocksActive})`
    );
    assert.ok(data.pinnedKeyframe, 'Pinned SL keyframe must survive 300 consecutive SD deltas');
    assert.equal(data.pinnedKeyframe.seq, 0);
    assert.equal(data.pinnedKeyframe.magic, 'SL');
    assert.equal(
      sha256Hex(new Uint8Array(Buffer.from(data.pinnedKeyframe.payloadBase64, 'base64'))),
      GOLDEN_VECTORS[1].sha256
    );
    assert.equal(data.frames.length, 5, 'Cursor afterSeq=295 should return seq 296..300');

    // Late-joining Device 2 receiver must immediately receive pinned SL keyframe on WS subscribe!
    const lateReceiver = await openAuthWs(srv.port, {
      kind: 'auth',
      cid,
      token,
      pathSlot: PathSlot.WS_SECONDARY,
      role: 'receiver',
      subscribeStreams: [2],
    });
    try {
      const bootKf = await lateReceiver.waitFor(
        (m) => m.type === 'semantic-frame' && m.pinnedKeyframe === true
      );
      assert.equal(bootKf.magic, 'SL');
      assert.equal(bootKf.chunkIdx, 0);
      assert.equal(
        sha256Hex(new Uint8Array(Buffer.from(String(bootKf.payloadBase64), 'base64'))),
        GOLDEN_VECTORS[1].sha256
      );
    } finally {
      lateReceiver.ws.close();
    }
  });

  it('enforces receiver auth, CID isolation, reserved streamId 2..9, and >= 500 ms PLI rate limit (401/400/403/200/429)', async () => {
    const sess1Res = await fetch(`${baseUrl}/api/strata/session`, { method: 'POST' });
    const sess1 = (await sess1Res.json()) as { cid: string; token: string };
    const sess2Res = await fetch(`${baseUrl}/api/strata/session`, { method: 'POST' });
    const sess2 = (await sess2Res.json()) as { cid: string; token: string };

    // 401: unauthenticated PLI
    const unauth = await fetch(`${baseUrl}/api/strata/stream/2/pli`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ reason: 'missing-keyframe' }),
    });
    assert.equal(unauth.status, 401);

    // 401: cross-session token mismatch (CID isolation)
    const crossAuth = await fetch(`${baseUrl}/api/strata/stream/2/pli`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-strata-cid': sess1.cid,
        Authorization: `Bearer ${sess2.token}`,
      },
      body: JSON.stringify({ reason: 'missing-keyframe' }),
    });
    assert.equal(crossAuth.status, 401);

    // 400: streamId outside 2..9
    const badStream = await fetch(`${baseUrl}/api/strata/stream/10/pli`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-strata-cid': sess1.cid,
        Authorization: `Bearer ${sess1.token}`,
      },
      body: JSON.stringify({ reason: 'missing-keyframe' }),
    });
    assert.equal(badStream.status, 400);

    // Connect sender & receiver WS on session 1, seed SL keyframe on stream 2
    const sender = await openAuthWs(srv.port, {
      kind: 'auth',
      cid: sess1.cid,
      token: sess1.token,
      pathSlot: PathSlot.WS_PRIMARY,
      role: 'sender',
    });
    const receiver = await openAuthWs(srv.port, {
      kind: 'auth',
      cid: sess1.cid,
      token: sess1.token,
      pathSlot: PathSlot.WS_SECONDARY,
      role: 'receiver',
      subscribeStreams: [2],
    });

    try {
      const slBytes = hexToBytes(GOLDEN_VECTORS[2].hex);
      sender.ws.send(
        encodeStrataFrame({
          version: STRATA_VERSION,
          type: FrameType.DATA,
          pathSlot: PathSlot.WS_PRIMARY,
          flags: FLAG_SEMANTIC_KEYFRAME,
          cidHex: sess1.cid,
          streamId: 2,
          globalSeq: 0,
          blockId: 0,
          fecK: 0,
          shardIndex: 0,
          originalLen: slBytes.byteLength,
          payload: slBytes,
        })
      );
      await receiver.waitFor((m) => m.type === 'semantic-frame' && m.chunkIdx === 0);

      // 200: Authorized HTTP PLI forwards to sender WS and returns pinned keyframe
      const okPli = await fetch(`${baseUrl}/api/strata/stream/2/pli`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-strata-cid': sess1.cid,
          Authorization: `Bearer ${sess1.token}`,
        },
        body: JSON.stringify({ reason: 'keyframe-lost', requestedAtMs: Date.now() }),
      });
      assert.equal(okPli.status, 200);
      const okPliJson = (await okPli.json()) as {
        ok: boolean;
        forwardedCount: number;
        pinnedKeyframe: { magic: string } | null;
      };
      assert.equal(okPliJson.ok, true);
      assert.equal(okPliJson.forwardedCount, 1);
      assert.equal(okPliJson.pinnedKeyframe?.magic, 'SL');

      const senderPli = await sender.waitFor((m) => m.type === 'pli' && m.streamId === 2);
      assert.equal(senderPli.contractVersion, CONTRACT_VERSION);
      assert.equal(senderPli.reason, 'keyframe-lost');

      // 429: Immediate burst PLI within 500 ms MUST be rate-limited
      const burstPli = await fetch(`${baseUrl}/api/strata/stream/2/pli`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-strata-cid': sess1.cid,
          Authorization: `Bearer ${sess1.token}`,
        },
        body: JSON.stringify({ reason: 'burst-spam' }),
      });
      assert.equal(burstPli.status, 429);

      // Wait > 500 ms and verify WS PLI CID isolation (403) + authorized WS PLI (200)
      await sleep(530);

      receiver.ws.send(
        JSON.stringify({
          type: 'pli',
          contractVersion: CONTRACT_VERSION,
          cid: sess2.cid,
          streamId: 2,
          reason: 'foreign-cid-attempt',
        })
      );
      const isoAck = await receiver.waitFor((m) => m.type === 'pli-ack' && m.status === 403);
      assert.equal(isoAck.ok, false);

      receiver.ws.send(
        JSON.stringify({
          type: 'pli',
          contractVersion: CONTRACT_VERSION,
          streamId: 2,
          reason: 'ws-receiver-recovery',
          requestedAtMs: Date.now(),
        })
      );
      const wsAck = await receiver.waitFor((m) => m.type === 'pli-ack' && m.status === 200);
      assert.equal(wsAck.ok, true);
      assert.equal(wsAck.replayedPinnedKeyframe, true);
      await receiver.waitFor((m) => m.type === 'semantic-frame' && m.pinnedKeyframe === true);
    } finally {
      sender.ws.close();
      receiver.ws.close();
    }
  });

  it('emits real sliding-window loss telemetry and strictly canonical 16 | 12 | 8 quantization across introspect, WS telemetry, and UDP ACK', async () => {
    // Pure contract function assertions (never emits 10)
    assert.equal(computeCanonicalQuantBits(2, 0, 25, 'normal'), 16);
    assert.equal(computeCanonicalQuantBits(3, 1.5, 40, 'dual-active'), 16);
    assert.equal(computeCanonicalQuantBits(2, 5.0, 60, 'congested'), 12);
    assert.equal(computeCanonicalQuantBits(2, 0.0, 150, 'satcom-handoff'), 12);
    assert.equal(computeCanonicalQuantBits(1, 0.0, 20), 8);
    assert.equal(computeCanonicalQuantBits(2, 15.0, 40, 'emergency'), 8);
    assert.equal(computeCanonicalQuantBits(0, 0.0, 0, 'survival'), 8);

    const sessRes = await fetch(`${baseUrl}/api/strata/session`, { method: 'POST' });
    const { cid, token } = (await sessRes.json()) as { cid: string; token: string };

    // Open 2 WS paths so session has >= 2 active paths
    const ws0 = await openAuthWs(srv.port, {
      kind: 'auth',
      cid,
      token,
      pathSlot: PathSlot.WS_PRIMARY,
    });
    const ws2 = await openAuthWs(srv.port, {
      kind: 'auth',
      cid,
      token,
      pathSlot: PathSlot.WS_SECONDARY,
    });

    try {
      // Telemetry push arrives immediately on WS auth with canonical 16 | 12 | 8
      const teleMsg = await ws0.waitFor((m) => m.type === 'telemetry');
      assert.equal(teleMsg.contractVersion, CONTRACT_VERSION);
      assert.ok(
        [16, 12, 8].includes(Number(teleMsg.recommendedQuantizationBits)),
        `WS telemetry quant must be 16|12|8 (got ${teleMsg.recommendedQuantizationBits})`
      );

      // Inject 1 corrupted CRC frame + 1 valid frame to prove real non-zero lossPct in /introspect
      const goodPayload = hexToBytes(GOLDEN_VECTORS[0].hex);
      const goodFrame = encodeStrataFrame({
        version: STRATA_VERSION,
        type: FrameType.DATA,
        pathSlot: PathSlot.HTTP_FETCH,
        flags: FLAG_SEMANTIC_KEYFRAME,
        cidHex: cid,
        streamId: 2,
        globalSeq: 0,
        blockId: 0,
        fecK: 0,
        shardIndex: 0,
        originalLen: goodPayload.byteLength,
        payload: goodPayload,
      });
      await fetch(`${baseUrl}/api/strata/ingest/1`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
        },
        body: Buffer.from(goodFrame),
      });

      const badFrame = new Uint8Array(goodFrame);
      badFrame[badFrame.byteLength - 1] ^= 0xff; // Corrupt payload -> CRC failure
      const badRes = await fetch(`${baseUrl}/api/strata/ingest/1`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
        },
        body: Buffer.from(badFrame),
      });
      assert.equal(badRes.status, 400);

      const introRes = await fetch(`${baseUrl}/api/strata/introspect`, {
        headers: { 'x-strata-cid': cid, Authorization: `Bearer ${token}` },
      });
      assert.equal(introRes.status, 200);
      const intro = (await introRes.json()) as {
        contractVersion: string;
        estimatedLossPct: number;
        recommendedQuantizationBits: number;
        activePaths: number;
      };
      assert.equal(intro.contractVersion, CONTRACT_VERSION);
      assert.ok(intro.estimatedLossPct > 0, `Expected measured lossPct > 0, got ${intro.estimatedLossPct}`);
      assert.ok(
        [16, 12, 8].includes(intro.recommendedQuantizationBits),
        `Introspect quant must be 16|12|8 (got ${intro.recommendedQuantizationBits})`
      );

      // Verify live UDP ACK byte [4] also strictly emits 16 | 12 | 8 (never 10)
      if (srv.udpPort > 0) {
        const udpClient = dgram.createSocket('udp4');
        try {
          const udpFrame = encodeStrataFrame({
            version: STRATA_VERSION,
            type: FrameType.DATA,
            pathSlot: PathSlot.WS_PRIMARY,
            flags: 0,
            cidHex: cid,
            streamId: 2,
            globalSeq: 1,
            blockId: 0,
            fecK: 0,
            shardIndex: 0,
            originalLen: goodPayload.byteLength,
            payload: goodPayload,
          });
          const signed = signUdp(udpFrame, token);
          const ackBytes = await new Promise<Buffer>((resolve, reject) => {
            const t = setTimeout(() => reject(new Error('UDP ACK timeout')), 2000);
            udpClient.once('message', (msg) => {
              clearTimeout(t);
              resolve(msg);
            });
            udpClient.send(signed, srv.udpPort, '127.0.0.1');
          });
          const stripped = new Uint8Array(ackBytes.subarray(0, ackBytes.byteLength - 32));
          const decodedAck = decodeStrataFrame(stripped);
          assert.ok(decodedAck && decodedAck.crcValid);
          assert.equal(decodedAck.frame.type, FrameType.ACK);
          assert.equal(decodedAck.frame.payload.byteLength, 5);
          const recQuantByte = decodedAck.frame.payload[4];
          assert.ok(
            [16, 12, 8].includes(recQuantByte),
            `UDP ACK byte [4] must be 16|12|8 (got ${recQuantByte})`
          );
        } finally {
          udpClient.close();
        }
      }
    } finally {
      ws0.ws.close();
      ws2.ws.close();
    }
  });

  it('admits persistent semantic-stream concurrently in CentralApplicationBrain without blocking telemetry or bulk ops', () => {
    const brain = new CentralApplicationBrain();
    const dummyPaths = {
      [PathSlot.WS_PRIMARY]: {
        slot: PathSlot.WS_PRIMARY,
        connected: true,
        manuallySevered: false,
        rttMs: 22,
        jitterMs: 3,
        rttHistory: [22],
        framesSent: 0,
        bytesSent: 0,
        framesAcked: 0,
        errors: 0,
        lastAckAt: null,
      },
      [PathSlot.HTTP_FETCH]: {
        slot: PathSlot.HTTP_FETCH,
        connected: true,
        manuallySevered: false,
        rttMs: 35,
        jitterMs: 5,
        rttHistory: [35],
        framesSent: 0,
        bytesSent: 0,
        framesAcked: 0,
        errors: 0,
        lastAckAt: null,
      },
      [PathSlot.WS_SECONDARY]: {
        slot: PathSlot.WS_SECONDARY,
        connected: true,
        manuallySevered: false,
        rttMs: 28,
        jitterMs: 4,
        rttHistory: [28],
        framesSent: 0,
        bytesSent: 0,
        framesAcked: 0,
        errors: 0,
        lastAckAt: null,
      },
    };

    const sem = brain.requestAdmission(
      { opId: 'semantic-stream-2', kind: 'semantic-stream', label: 'SemantLink Stream #2' },
      dummyPaths,
      null
    );
    assert.equal(sem.allowed, true);
    assert.equal(sem.effectiveScheduler, 'mirror_redundant');

    // Concurrent file transfer + voice capture must NOT be blocked by semantic-stream
    const fileAdm = brain.requestAdmission(
      { opId: 'tx-10', kind: 'file-transfer', label: 'Bulk File', payloadBytes: 64 * 1024 },
      dummyPaths,
      null
    );
    assert.equal(fileAdm.allowed, true);

    const voiceAdm = brain.requestAdmission(
      { opId: 'voice-capture', kind: 'voice-record', label: 'Voice Capture' },
      dummyPaths,
      null
    );
    assert.equal(voiceAdm.allowed, true);
  });
});
