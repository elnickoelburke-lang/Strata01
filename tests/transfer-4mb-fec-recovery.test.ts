/**
 * Permanent Strata 4 MiB Binary Transfer, Deliberate Packet-Loss (k=3) XOR-FEC
 * Recovery & Live Counter Reconciliation Regression Suite.
 *
 * Proves end-to-end against the real Strata Express + WebSocket concentrator:
 *   1. Real 4 MiB (4,194,304 bytes = 256 × 16 KiB shards) transfer across Paths 0, 1, 2
 *      with 1 shard deliberately withheld per k=3 FEC block (85 withheld shards:
 *      seq 0, 3, 6, ..., 252) plus 1 trailing shard (seq 255).
 *   2. Exact SHA-256 match: independent digest === clientSha256 === serverSha256 ===
 *      downloaded reconstructed binary digest, with exact byte count 4,194,304.
 *   3. Exact reconciliation between XOR-FEC reconstruction events (`fecRecoveredSeq`),
 *      live ACK counters (`streamFecRecoveredShards`, `sessionTotalFecRecovered`),
 *      `/finalize` response, and `/api/strata/session/state` at both intermediate
 *      (138/256 -> 46 rebuilt) and final (256/256 -> 85 rebuilt) checkpoints.
 *   4. Live `Mirrors Deduped` (`streamDuplicatesIgnored` / `sessionTotalDuplicatesDeduped`)
 *      reconciliation on cross-path `MIRROR_DUP` frames.
 *   5. `StrataTransportClient` live ACK handler updates `TransferProgress.fecRecoveredShards`
 *      and `TransferProgress.duplicatesIgnored` during upload rather than holding at 0
 *      until finalization.
 *
 * Provenance: `ci_unit` (real local HTTP + WebSocket concentrator, no hardware radio claims).
 *
 * Run with:
 *   STRATA_NO_AUTOSTART=1 node --test tests/transfer-4mb-fec-recovery.test.ts
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import WebSocket from 'ws';

import { encodeFecBlock } from '../src/protocol/fec.ts';
import { FrameType, PathSlot, STRATA_VERSION, encodeStrataFrame } from '../src/protocol/wire.ts';
import { reconcileServerIngestAck } from '../src/transport/transferAckReconciler.ts';
import { startServer, type StartServerHandle } from '../server.ts';

process.env.STRATA_NO_AUTOSTART = '1';

const FOUR_MIB = 4 * 1024 * 1024; // 4,194,304 bytes
const SHARD_BYTES = 16 * 1024; // 16,384 bytes -> 256 shards for 4 MiB
const FEC_K = 3; // 85 full blocks of 3 shards + 1 trailing shard (seq 255)

interface AckMsg {
  kind?: string;
  ok: boolean;
  streamId?: number;
  globalSeq?: number;
  pathSlot?: number;
  duplicate?: boolean;
  fecRecoveredSeq?: number | null;
  streamChunksReceived?: number;
  streamFecRecoveredShards?: number;
  streamDuplicatesIgnored?: number;
  sessionTotalFecRecovered?: number;
  sessionTotalDuplicatesDeduped?: number;
}

interface WsPathHandle {
  ws: WebSocket;
  sendAndWaitAck: (frame: Uint8Array) => Promise<AckMsg>;
  close: () => Promise<void>;
}

async function openAuthenticatedWsPath(
  port: number,
  cid: string,
  token: string,
  pathSlot: PathSlot,
  forwardedIp?: string
): Promise<WsPathHandle> {
  const ws = new WebSocket(
    `ws://127.0.0.1:${port}/ws/strata`,
    forwardedIp ? { headers: { 'x-forwarded-for': forwardedIp } } : undefined
  );
  const ackQueue: Array<(ack: AckMsg) => void> = [];

  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`WS slot ${pathSlot} auth timeout`)), 5000);
    ws.once('open', () => {
      ws.send(JSON.stringify({ kind: 'auth', cid, token, pathSlot }));
    });
    ws.on('message', (data, isBinary) => {
      if (isBinary) return;
      const msg = JSON.parse(data.toString('utf8'));
      const msgType = msg?.type ?? msg?.kind;
      if (msgType === 'connected') {
        clearTimeout(timer);
        resolve();
      } else if (msgType === 'ack') {
        const next = ackQueue.shift();
        if (next) next(msg as AckMsg);
      }
    });
    ws.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });

  return {
    ws,
    sendAndWaitAck(frame: Uint8Array): Promise<AckMsg> {
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`WS slot ${pathSlot} ACK timeout`)), 5000);
        ackQueue.push((ack) => {
          clearTimeout(timer);
          resolve(ack);
        });
        ws.send(frame, (err) => {
          if (err) {
            clearTimeout(timer);
            reject(err);
          }
        });
      });
    },
    close(): Promise<void> {
      return new Promise((resolve) => {
        if (ws.readyState === WebSocket.CLOSED) {
          resolve();
          return;
        }
        ws.once('close', () => resolve());
        ws.close(1000, 'test done');
      });
    },
  };
}

async function postHttpIngest(
  port: number,
  cid: string,
  token: string,
  pathSlot: PathSlot,
  frame: Uint8Array,
  forwardedIp?: string
): Promise<AckMsg> {
  const res = await fetch(`http://127.0.0.1:${port}/api/strata/ingest/${pathSlot}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/octet-stream',
      'x-strata-cid': cid,
      Authorization: `Bearer ${token}`,
      ...(forwardedIp ? { 'x-forwarded-for': forwardedIp } : {}),
    },
    body: Buffer.from(frame),
  });
  assert.equal(res.status, 200, `HTTP ingest on slot ${pathSlot} should return 200`);
  return (await res.json()) as AckMsg;
}

describe('Strata 4 MiB Binary Transfer, XOR-FEC (k=3) Recovery & Live Counter Reconciliation', () => {
  let srv: StartServerHandle;

  before(async () => {
    srv = await startServer({ port: 0, udpPort: 0, enableVite: false });
  });

  after(async () => {
    await srv.close();
  });

  it('recovers all 85 withheld shards in a 4 MiB (256-shard) transfer, reconciles live & final counters, and matches SHA-256 bit-for-bit', async (t) => {
    // 1. Create a real 4 MiB binary payload and independently compute its SHA-256 digest
    const payload = crypto.randomBytes(FOUR_MIB);
    assert.equal(payload.byteLength, FOUR_MIB);
    const independentSha256 = crypto.createHash('sha256').update(payload).digest('hex');

    // 2. Establish a live Strata session and authenticate Path 0 (WS) and Path 2 (WS)
    const sessionRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/session`, {
      method: 'POST',
    });
    assert.equal(sessionRes.status, 200);
    const { cid, token } = (await sessionRes.json()) as { cid: string; token: string };

    const ws0 = await openAuthenticatedWsPath(srv.port, cid, token, PathSlot.WS_PRIMARY);
    const ws2 = await openAuthenticatedWsPath(srv.port, cid, token, PathSlot.WS_SECONDARY);

    try {
      // Slice payload into 256 × 16 KiB shards
      const chunks: Uint8Array[] = [];
      for (let offset = 0; offset < payload.byteLength; offset += SHARD_BYTES) {
        chunks.push(new Uint8Array(payload.subarray(offset, Math.min(payload.byteLength, offset + SHARD_BYTES))));
      }
      assert.equal(chunks.length, 256);

      const streamId = 10;
      const initRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/stream/init`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          streamId,
          kind: 'file',
          fileName: 'strata-payload-4mb.bin',
          mimeType: 'application/octet-stream',
          expectedChunks: chunks.length,
          expectedBytes: payload.byteLength,
          clientSha256: independentSha256,
        }),
      });
      assert.equal(initRes.status, 200);

      const activeSlots: PathSlot[] = [PathSlot.WS_PRIMARY, PathSlot.HTTP_FETCH, PathSlot.WS_SECONDARY];
      const sendOnSlot = async (slot: PathSlot, frame: Uint8Array): Promise<AckMsg> => {
        if (slot === PathSlot.WS_PRIMARY) return ws0.sendAndWaitAck(frame);
        if (slot === PathSlot.WS_SECONDARY) return ws2.sendAndWaitAck(frame);
        return postHttpIngest(srv.port, cid, token, PathSlot.HTTP_FETCH, frame);
      };

      const recoveredSeqEvents: number[] = [];
      let withheldCount = 0;
      let latestLiveStreamFec = 0;
      let latestLiveSessionFec = 0;
      let latestLiveDuplicates = 0;
      let checkpoint138Observed = false;

      let blockId = 0;
      for (let i = 0; i < chunks.length; i += FEC_K) {
        const blockChunks = chunks.slice(i, Math.min(chunks.length, i + FEC_K));
        const actualK = blockChunks.length;
        const useFecForBlock = actualK >= 2;
        const encodedBlock = useFecForBlock ? encodeFecBlock(blockId, blockChunks) : null;

        let lastDataSlot: PathSlot = PathSlot.WS_PRIMARY;

        for (let sIdx = 0; sIdx < actualK; sIdx++) {
          const globalSeq = i + sIdx;
          const chunkData = blockChunks[sIdx];
          const chosenSlot = activeSlots[globalSeq % activeSlots.length];
          lastDataSlot = chosenSlot;

          // Deliberately withhold 1 shard per k=3 FEC block (seq 0, 3, 6, ..., 252 -> 85 total)
          if (useFecForBlock && sIdx === 0) {
            withheldCount += 1;
            continue;
          }

          const frame = encodeStrataFrame({
            version: STRATA_VERSION,
            type: FrameType.DATA,
            pathSlot: chosenSlot,
            flags: useFecForBlock ? 0x02 : 0,
            cidHex: cid,
            streamId,
            globalSeq,
            blockId,
            fecK: useFecForBlock ? actualK : 0,
            shardIndex: sIdx,
            originalLen: chunkData.byteLength,
            payload: chunkData,
          });
          const ack = await sendOnSlot(chosenSlot, frame);
          assert.equal(ack.ok, true);
          if (typeof ack.fecRecoveredSeq === 'number') {
            recoveredSeqEvents.push(ack.fecRecoveredSeq);
          }
          if (typeof ack.streamFecRecoveredShards === 'number') {
            latestLiveStreamFec = ack.streamFecRecoveredShards;
          }
          if (typeof ack.sessionTotalFecRecovered === 'number') {
            latestLiveSessionFec = ack.sessionTotalFecRecovered;
          }
          if (typeof ack.streamDuplicatesIgnored === 'number') {
            latestLiveDuplicates = ack.streamDuplicatesIgnored;
          }
        }

        if (encodedBlock) {
          const paritySlot = activeSlots.find((s) => s !== lastDataSlot) ?? PathSlot.WS_PRIMARY;
          const parityFrame = encodeStrataFrame({
            version: STRATA_VERSION,
            type: FrameType.FEC_PARITY,
            pathSlot: paritySlot,
            flags: 0x02,
            cidHex: cid,
            streamId,
            globalSeq: i,
            blockId,
            fecK: actualK,
            shardIndex: actualK,
            originalLen: encodedBlock.parityShard.byteLength,
            payload: encodedBlock.parityShard,
          });
          const parityAck = await sendOnSlot(paritySlot, parityFrame);
          assert.equal(parityAck.ok, true);
          assert.equal(
            parityAck.fecRecoveredSeq,
            i,
            `Parity shard for block ${blockId} must reconstruct withheld seq #${i}`
          );
          recoveredSeqEvents.push(parityAck.fecRecoveredSeq);
          assert.equal(
            parityAck.streamFecRecoveredShards,
            withheldCount,
            `Live server ACK streamFecRecoveredShards must match withheld count (${withheldCount}) immediately`
          );
          assert.equal(
            parityAck.sessionTotalFecRecovered,
            withheldCount,
            `Live server ACK sessionTotalFecRecovered must match withheld count (${withheldCount}) immediately`
          );
          latestLiveStreamFec = parityAck.streamFecRecoveredShards!;
          latestLiveSessionFec = parityAck.sessionTotalFecRecovered!;
          latestLiveDuplicates = parityAck.streamDuplicatesIgnored ?? 0;
        }

        // Verify the exact intermediate 138/256 checkpoint observed in the audit screenshots (46 blocks × 3 = 138 shards)
        const shardsCovered = i + actualK;
        if (shardsCovered === 138) {
          checkpoint138Observed = true;
          assert.equal(withheldCount, 46, 'At 138/256 shards (46 k=3 blocks), exactly 46 shards are withheld');
          assert.equal(latestLiveStreamFec, 46, 'Live Server FEC Rebuilt must already be 46 at 138/256');
          assert.equal(recoveredSeqEvents.length, 46, 'FEC reconstruction events must equal 46 at 138/256');
        }

        blockId += 1;
      }

      assert.equal(checkpoint138Observed, true, 'Intermediate 138/256 checkpoint must be verified');
      assert.equal(withheldCount, 85, '4 MiB (256 shards) with k=3 must withhold exactly 85 shards');
      assert.equal(recoveredSeqEvents.length, 85, 'Exactly 85 XOR-FEC reconstruction events must fire');
      // Verify sequence numbers increment by 3: 0, 3, 6, ..., 252
      for (let idx = 0; idx < recoveredSeqEvents.length; idx++) {
        assert.equal(recoveredSeqEvents[idx], idx * FEC_K);
      }
      assert.equal(latestLiveStreamFec, 85);
      assert.equal(latestLiveSessionFec, 85);
      assert.equal(latestLiveDuplicates, 0);

      // 3. Finalize on server and verify SHA-256, byte count, and FEC counters
      const finRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/stream/${streamId}/finalize`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
        },
      });
      assert.equal(finRes.status, 200);
      const fin = (await finRes.json()) as {
        ok: boolean;
        verified: boolean;
        expectedBytes: number;
        reconstructedBytes: number;
        totalBytes: number;
        chunksReceived: number;
        expectedChunks: number;
        fecRecoveredShards: number;
        duplicatesIgnored: number;
        clientSha256: string;
        serverSha256: string;
        pathDistribution: Record<number, number>;
      };

      assert.equal(fin.ok, true);
      assert.equal(fin.verified, true, 'Server must verify reconstructed 4 MiB payload');
      assert.equal(fin.expectedBytes, FOUR_MIB);
      assert.equal(fin.reconstructedBytes, FOUR_MIB);
      assert.equal(fin.totalBytes, FOUR_MIB);
      assert.equal(fin.chunksReceived, 256);
      assert.equal(fin.expectedChunks, 256);
      assert.equal(fin.clientSha256, independentSha256);
      assert.equal(fin.serverSha256, independentSha256, 'Server SHA-256 must match independent 4 MiB SHA-256');
      assert.equal(fin.fecRecoveredShards, 85, 'Finalize fecRecoveredShards must equal 85');
      assert.equal(fin.duplicatesIgnored, 0, 'Finalize duplicatesIgnored must equal 0 when no mirrors sent');
      // Verify frames actually crossed all 3 transport subflows
      assert.ok((fin.pathDistribution[0] ?? 0) > 0, 'Path 0 (WS Primary) must carry frames');
      assert.ok((fin.pathDistribution[1] ?? 0) > 0, 'Path 1 (HTTP Fetch) must carry frames');
      assert.ok((fin.pathDistribution[2] ?? 0) > 0, 'Path 2 (WS Backup) must carry frames');

      // 4. Download the server-reconstructed 4 MiB file and verify bit-for-bit equality
      const dlRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/stream/${streamId}/download`, {
        headers: {
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
        },
      });
      assert.equal(dlRes.status, 200);
      const downloaded = Buffer.from(await dlRes.arrayBuffer());
      assert.equal(downloaded.byteLength, FOUR_MIB);
      assert.equal(crypto.createHash('sha256').update(downloaded).digest('hex'), independentSha256);
      assert.equal(Buffer.compare(downloaded, payload), 0, 'Downloaded binary must be bit-identical to source');

      // 5. Verify authoritative session state agrees with live ACKs and finalize response
      const stateRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/session/state`, {
        headers: {
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
        },
      });
      assert.equal(stateRes.status, 200);
      const state = (await stateRes.json()) as {
        totalFecRecovered: number;
        totalDuplicatesDeduped: number;
        pathStats: Record<number, { framesReceived: number; bytesReceived: number; crcErrors: number }>;
        streams: Array<{
          streamId: number;
          chunksReceived: number;
          fecRecoveredShards: number;
          duplicatesIgnored: number;
          serverSha256: string | null;
          verified: boolean | null;
        }>;
      };
      assert.equal(state.totalFecRecovered, 85);
      assert.equal(state.totalDuplicatesDeduped, 0);
      assert.ok(state.pathStats[0].framesReceived > 0 && state.pathStats[0].bytesReceived > 0, 'Path 0 must carry real payload bytes');
      assert.ok(state.pathStats[1].framesReceived > 0 && state.pathStats[1].bytesReceived > 0, 'Path 1 must carry real payload bytes');
      assert.ok(state.pathStats[2].framesReceived > 0 && state.pathStats[2].bytesReceived > 0, 'Path 2 must carry real payload bytes');
      assert.equal(
        state.pathStats[0].framesReceived + state.pathStats[1].framesReceived + state.pathStats[2].framesReceived,
        171 + 85,
        'Total frames received across Paths 0+1+2 must equal 171 data + 85 parity = 256 transmitted frames'
      );
      const streamRec = state.streams.find((s) => s.streamId === streamId);
      assert.ok(streamRec);
      assert.equal(streamRec.chunksReceived, 256);
      assert.equal(streamRec.fecRecoveredShards, 85);
      assert.equal(streamRec.duplicatesIgnored, 0);
      assert.equal(streamRec.serverSha256, independentSha256);
      assert.equal(streamRec.verified, true);

      t.diagnostic(
        JSON.stringify({
          evidence: '4mib_fec_k3_recovery',
          provenance: 'ci_unit',
          cid,
          bytes: fin.reconstructedBytes,
          shards: fin.chunksReceived,
          withheld: withheldCount,
          fecRecoveredLiveAt138: 46,
          fecRecoveredFinal: fin.fecRecoveredShards,
          duplicatesIgnored: fin.duplicatesIgnored,
          clientSha256: fin.clientSha256,
          serverSha256: fin.serverSha256,
          sha256Match: fin.clientSha256 === fin.serverSha256,
          pathDistribution: fin.pathDistribution,
          pathBytes: {
            0: state.pathStats[0].bytesReceived,
            1: state.pathStats[1].bytesReceived,
            2: state.pathStats[2].bytesReceived,
          },
        })
      );
    } finally {
      await ws0.close();
      await ws2.close();
    }
  });

  it('reconciles live Mirrors Deduped counters across ACKs, finalize, and session state', async () => {
    const payload = crypto.randomBytes(64 * 1024); // 4 × 16 KiB shards
    const expectedSha256 = crypto.createHash('sha256').update(payload).digest('hex');

    const sessionRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/session`, { method: 'POST' });
    const { cid, token } = (await sessionRes.json()) as { cid: string; token: string };
    const ws0 = await openAuthenticatedWsPath(srv.port, cid, token, PathSlot.WS_PRIMARY);
    const ws2 = await openAuthenticatedWsPath(srv.port, cid, token, PathSlot.WS_SECONDARY);

    try {
      const streamId = 11;
      const initRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/stream/init`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          streamId,
          kind: 'file',
          fileName: 'mirror-dedup-check.bin',
          mimeType: 'application/octet-stream',
          expectedChunks: 4,
          expectedBytes: payload.byteLength,
          clientSha256: expectedSha256,
        }),
      });
      assert.equal(initRes.status, 200);

      for (let seq = 0; seq < 4; seq++) {
        const chunk = new Uint8Array(payload.subarray(seq * SHARD_BYTES, (seq + 1) * SHARD_BYTES));
        const primary = encodeStrataFrame({
          version: STRATA_VERSION,
          type: FrameType.DATA,
          pathSlot: PathSlot.WS_PRIMARY,
          flags: 0,
          cidHex: cid,
          streamId,
          globalSeq: seq,
          blockId: 0,
          fecK: 0,
          shardIndex: 0,
          originalLen: chunk.byteLength,
          payload: chunk,
        });
        const ack1 = await ws0.sendAndWaitAck(primary);
        assert.equal(ack1.ok, true);
        assert.equal(ack1.duplicate, false);

        const mirror = encodeStrataFrame({
          version: STRATA_VERSION,
          type: FrameType.MIRROR_DUP,
          pathSlot: PathSlot.WS_SECONDARY,
          flags: 0,
          cidHex: cid,
          streamId,
          globalSeq: seq,
          blockId: 0,
          fecK: 0,
          shardIndex: 0,
          originalLen: chunk.byteLength,
          payload: chunk,
        });
        const ack2 = await ws2.sendAndWaitAck(mirror);
        assert.equal(ack2.ok, true);
        assert.equal(ack2.duplicate, true);
        assert.equal(ack2.streamDuplicatesIgnored, seq + 1);
        assert.equal(ack2.sessionTotalDuplicatesDeduped, seq + 1);
      }

      const finRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/stream/${streamId}/finalize`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
        },
      });
      const fin = (await finRes.json()) as {
        verified: boolean;
        serverSha256: string;
        reconstructedBytes: number;
        duplicatesIgnored: number;
        fecRecoveredShards: number;
      };
      assert.equal(fin.verified, true);
      assert.equal(fin.serverSha256, expectedSha256);
      assert.equal(fin.reconstructedBytes, payload.byteLength);
      assert.equal(fin.duplicatesIgnored, 4);
      assert.equal(fin.fecRecoveredShards, 0);
    } finally {
      await ws0.close();
      await ws2.close();
    }
  });

  it('reconcileServerIngestAck updates live transfer FEC & dedup counters during upload and StrataClient wires it on WS + HTTP ACKs', async () => {
    const sessionCounters = { totalFecRecovered: 0, totalDuplicatesDeduped: 0 };
    const activeTransfer = {
      progress: {
        fecRecoveredShards: 0,
        duplicatesIgnored: 0,
      },
      pendingWsAcks: 2,
      serverChunksReceived: 0,
    };

    const r1 = reconcileServerIngestAck({
      ack: {
        streamId: 42,
        fecRecoveredSeq: 135,
        streamChunksReceived: 138,
        streamFecRecoveredShards: 46,
        streamDuplicatesIgnored: 0,
        sessionTotalFecRecovered: 46,
        sessionTotalDuplicatesDeduped: 0,
      },
      isWsAck: true,
      sessionCounters,
      activeTransfer,
    });

    assert.equal(r1.metricsChanged, true);
    assert.equal(activeTransfer.progress.fecRecoveredShards, 46);
    assert.equal(activeTransfer.progress.duplicatesIgnored, 0);
    assert.equal(activeTransfer.serverChunksReceived, 138);
    assert.equal(activeTransfer.pendingWsAcks, 1);
    assert.equal(sessionCounters.totalFecRecovered, 46);

    const r2 = reconcileServerIngestAck({
      ack: {
        streamId: 42,
        duplicate: true,
        streamChunksReceived: 138,
        streamFecRecoveredShards: 46,
        streamDuplicatesIgnored: 3,
        sessionTotalFecRecovered: 46,
        sessionTotalDuplicatesDeduped: 3,
      },
      isWsAck: true,
      sessionCounters,
      activeTransfer,
    });

    assert.equal(r2.metricsChanged, true);
    assert.equal(activeTransfer.progress.duplicatesIgnored, 3);
    assert.equal(activeTransfer.pendingWsAcks, 0);
    assert.equal(sessionCounters.totalDuplicatesDeduped, 3);

    // Confirm StrataClient invokes applyServerIngestAck on BOTH WS and HTTP ACK paths
    // and waits for ACK drain before finalizing
    const clientSrc = await fs.readFile(path.resolve('src/transport/StrataClient.ts'), 'utf8');
    assert.match(clientSrc, /reconcileServerIngestAck\(/);
    assert.match(clientSrc, /this\.applyServerIngestAck\(msg as ServerIngestAckPayload, true\)/);
    assert.match(clientSrc, /this\.applyServerIngestAck\(ack as ServerIngestAckPayload, false\)/);
    assert.match(clientSrc, /waitForTransferAckDrain\(streamId/);

    // Confirm LiveTunnelView renders Server FEC Rebuilt, Mirrors Deduped, and Reconstructed bytes
    const viewSrc = await fs.readFile(path.resolve('src/components/LiveTunnelView.tsx'), 'utf8');
    assert.match(viewSrc, /activeTransfer\.fecRecoveredShards/);
    assert.match(viewSrc, /activeTransfer\.duplicatesIgnored/);
    assert.match(viewSrc, /activeTransfer\.reconstructedBytes/);
  });

  it('preserves 64-bit CID, IPv4 tunnel lease, and bit-exact stream completion across mid-transfer Path 0 drop and source-IP migration (ci_unit)', async (t) => {
    const INITIAL_IP = '198.51.100.10';
    const MIGRATED_IP = '203.0.113.42';
    const payload = crypto.randomBytes(12 * SHARD_BYTES); // 192 KiB = 12 × 16 KiB shards
    const expectedSha256 = crypto.createHash('sha256').update(payload).digest('hex');

    // Create session from initial source IP
    const sessionRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/session`, {
      method: 'POST',
      headers: { 'x-forwarded-for': INITIAL_IP },
    });
    assert.equal(sessionRes.status, 200);
    const created = (await sessionRes.json()) as {
      cid: string;
      token: string;
      network: { tunnelIpv4: string; leaseId: string };
    };
    const { cid, token } = created;
    const initialLeaseIpv4 = created.network.tunnelIpv4;
    assert.match(initialLeaseIpv4, /^10\.88\.0\.\d+$/, 'Session must receive a real tunnel IPv4 lease');

    const ws0 = await openAuthenticatedWsPath(srv.port, cid, token, PathSlot.WS_PRIMARY, INITIAL_IP);
    let ws2Migrated: WsPathHandle | null = null;

    try {
      const streamId = 12;
      const initRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/stream/init`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
          'x-forwarded-for': INITIAL_IP,
        },
        body: JSON.stringify({
          streamId,
          kind: 'file',
          fileName: 'cid-migration-192kb.bin',
          mimeType: 'application/octet-stream',
          expectedChunks: 12,
          expectedBytes: payload.byteLength,
          clientSha256: expectedSha256,
        }),
      });
      assert.equal(initRes.status, 200);

      // Phase 1 (shards 0..5): transmit from INITIAL_IP over Path 0 (WS) and Path 1 (HTTP)
      for (let seq = 0; seq < 6; seq++) {
        const chunk = new Uint8Array(payload.subarray(seq * SHARD_BYTES, (seq + 1) * SHARD_BYTES));
        const slot = seq % 2 === 0 ? PathSlot.WS_PRIMARY : PathSlot.HTTP_FETCH;
        const frame = encodeStrataFrame({
          version: STRATA_VERSION,
          type: FrameType.DATA,
          pathSlot: slot,
          flags: 0,
          cidHex: cid,
          streamId,
          globalSeq: seq,
          blockId: 0,
          fecK: 0,
          shardIndex: 0,
          originalLen: chunk.byteLength,
          payload: chunk,
        });
        const ack =
          slot === PathSlot.WS_PRIMARY
            ? await ws0.sendAndWaitAck(frame)
            : await postHttpIngest(srv.port, cid, token, slot, frame, INITIAL_IP);
        assert.equal(ack.ok, true);
      }

      // Simulate interface loss on Path 0 + source IP change to MIGRATED_IP under the SAME 64-bit CID
      await ws0.close();
      ws2Migrated = await openAuthenticatedWsPath(srv.port, cid, token, PathSlot.WS_SECONDARY, MIGRATED_IP);

      // Phase 2 (shards 6..11): continue stream from MIGRATED_IP over Path 2 (WS) and Path 1 (HTTP)
      for (let seq = 6; seq < 12; seq++) {
        const chunk = new Uint8Array(payload.subarray(seq * SHARD_BYTES, (seq + 1) * SHARD_BYTES));
        const slot = seq % 2 === 0 ? PathSlot.WS_SECONDARY : PathSlot.HTTP_FETCH;
        const frame = encodeStrataFrame({
          version: STRATA_VERSION,
          type: FrameType.DATA,
          pathSlot: slot,
          flags: 0,
          cidHex: cid,
          streamId,
          globalSeq: seq,
          blockId: 0,
          fecK: 0,
          shardIndex: 0,
          originalLen: chunk.byteLength,
          payload: chunk,
        });
        const ack: AckMsg =
          slot === PathSlot.WS_SECONDARY
            ? await ws2Migrated.sendAndWaitAck(frame)
            : await postHttpIngest(srv.port, cid, token, slot, frame, MIGRATED_IP);
        assert.equal(ack.ok, true);
      }

      // Finalize from MIGRATED_IP under the exact same CID
      const finRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/stream/${streamId}/finalize`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
          'x-forwarded-for': MIGRATED_IP,
        },
      });
      assert.equal(finRes.status, 200);
      const fin = (await finRes.json()) as {
        ok: boolean;
        verified: boolean;
        reconstructedBytes: number;
        serverSha256: string;
        pathDistribution: Record<number, number>;
      };
      assert.equal(fin.ok, true);
      assert.equal(fin.verified, true);
      assert.equal(fin.reconstructedBytes, payload.byteLength);
      assert.equal(fin.serverSha256, expectedSha256);
      assert.equal(fin.pathDistribution[0], 3);
      assert.equal(fin.pathDistribution[1], 6);
      assert.equal(fin.pathDistribution[2], 3);

      // Inspect authoritative server session state: same CID, same IPv4 lease, 2 distinct observed IPs
      const stateRes = await fetch(`http://127.0.0.1:${srv.port}/api/strata/session/state`, {
        headers: {
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
          'x-forwarded-for': MIGRATED_IP,
        },
      });
      assert.equal(stateRes.status, 200);
      const state = (await stateRes.json()) as {
        cid: string;
        network: { tunnelIpv4: string; leaseId: string };
        observedIps: Array<{ ip: string; frames: number }>;
      };
      assert.equal(state.cid, cid);
      assert.equal(state.network.tunnelIpv4, initialLeaseIpv4);
      const ips = state.observedIps.map((o) => o.ip).sort();
      assert.deepEqual(ips, [INITIAL_IP, MIGRATED_IP]);
      assert.ok(state.observedIps.every((o) => o.frames > 0));

      t.diagnostic(
        JSON.stringify({
          evidence: 'cid_source_ip_migration_software',
          provenance: 'ci_unit',
          cid,
          tunnelLeaseIpv4: state.network.tunnelIpv4,
          observedIps: state.observedIps.map((o) => ({ ip: o.ip, frames: o.frames })),
          pathDistribution: fin.pathDistribution,
          reconstructedBytes: fin.reconstructedBytes,
          sha256Match: fin.serverSha256 === expectedSha256,
        })
      );
    } finally {
      await ws0.close();
      if (ws2Migrated) await ws2Migrated.close();
    }
  });
});
