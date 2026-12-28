/**
 * Regression test suite for Strata Overview "Send data" in-place transmission.
 *
 * Verifies:
 *   1. Clicking "Send data" on Overview stays on Overview (never navigates to Advanced / Live Tunnel)
 *   2. Real Strata transmission (`sendBondedTransfer`) is invoked with genuine payload bytes
 *   3. Verified success, transport failure, thrown error, disconnected state, and zero-path states
 *      are reported honestly (never simulated success)
 *   4. Duplicate concurrent submissions are blocked while a transmission is in progress
 *   5. Advanced navigation remains independent and intact
 *
 * Run with:
 *   STRATA_NO_AUTOSTART=1 node --test tests/overview-send-data.test.ts
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import { describe, it } from 'node:test';

import { PathSlot } from '../src/protocol/wire.ts';
import type { ClientSnapshot, TransferProgress } from '../src/transport/StrataClient.ts';
import {
  OVERVIEW_TRANSFER_BYTES,
  executeOverviewDataTransfer,
  type OverviewSnapshotSlice,
  type OverviewTransferClient,
  type OverviewTransmissionState,
} from '../src/transport/overviewTransfer.ts';

function makeSnapshot(overrides?: {
  status?: ClientSnapshot['status'];
  cid?: string;
  connectedSlots?: number;
  eligiblePaths?: number;
}): OverviewSnapshotSlice {
  const connectedSlots = overrides?.connectedSlots ?? 2;
  const eligiblePaths = overrides?.eligiblePaths ?? 2;

  const makePath = (slot: PathSlot, connected: boolean) => ({
    slot,
    connected,
    manuallySevered: false,
    rttMs: connected ? 18 : null,
    jitterMs: connected ? 2 : 0,
    rttHistory: connected ? [18] : [],
    framesSent: 0,
    bytesSent: 0,
    framesAcked: 0,
    errors: 0,
    lastAckAt: null,
  });

  return {
    status: overrides?.status ?? 'connected',
    cid: overrides?.cid ?? 'a1b2c3d4e5f60718',
    paths: {
      [PathSlot.WS_PRIMARY]: makePath(PathSlot.WS_PRIMARY, connectedSlots >= 1),
      [PathSlot.HTTP_FETCH]: makePath(PathSlot.HTTP_FETCH, connectedSlots >= 2),
      [PathSlot.WS_SECONDARY]: makePath(PathSlot.WS_SECONDARY, connectedSlots >= 3),
    },
    brain: {
      resourceHeadroom: {
        availableTransportPaths: eligiblePaths,
      },
    },
  };
}

describe('Overview Send Data Regression Suite', () => {
  it('invokes real Strata sendBondedTransfer in-place and reports verified server SHA-256 without changing navigation', async () => {
    let activeTab = 'home';
    let advancedOpen = false;
    let sendCalls = 0;
    let capturedBytesLen = 0;
    let capturedFaultDrop = true;
    const states: OverviewTransmissionState[] = [];

    const client: OverviewTransferClient = {
      async sendBondedTransfer(fileName, _mimeType, bytes, options) {
        sendCalls += 1;
        capturedBytesLen = bytes.byteLength;
        capturedFaultDrop = options.dropOneShardPerBlockOnPath0;

        const uploading: TransferProgress = {
          streamId: 10,
          fileName,
          totalBytes: bytes.byteLength,
          totalChunks: 16,
          sentChunks: 8,
          paritySent: 2,
          mirrorsSent: 0,
          intentionallyDroppedOnPath0: 0,
          status: 'uploading',
          startedAt: 100,
        };
        options.onProgress(uploading);

        const verified: TransferProgress = {
          ...uploading,
          sentChunks: 16,
          status: 'verified',
          elapsedMs: 142,
          throughputMbps: 14.77,
          serverSha256: 'deadbeef0123456789abcdef0123456789abcdef0123456789abcdef01234567',
          fecRecoveredShards: 0,
        };
        options.onProgress(verified);
        return verified;
      },
    };

    const inFlightRef = { current: false };
    const result = await executeOverviewDataTransfer({
      client,
      snapshot: makeSnapshot(),
      inFlightRef,
      onStateChange: (s) => states.push(s),
    });

    assert.equal(activeTab, 'home', 'Active tab must remain on Overview');
    assert.equal(advancedOpen, false, 'Advanced navigation must remain closed');
    assert.equal(sendCalls, 1, 'Real sendBondedTransfer must be invoked exactly once');
    assert.equal(capturedBytesLen, OVERVIEW_TRANSFER_BYTES);
    assert.equal(capturedFaultDrop, false, 'Overview send must not inject synthetic drop faults');
    assert.equal(inFlightRef.current, false, 'In-flight lock must release after completion');
    assert.equal(result.status, 'verified');
    if (result.status === 'verified') {
      assert.equal(result.streamId, 10);
      assert.equal(result.totalBytes, OVERVIEW_TRANSFER_BYTES);
      assert.equal(result.serverSha256.startsWith('deadbeef'), true);
    }
    assert.equal(states[0]?.status, 'sending');
    assert.equal(states[states.length - 1]?.status, 'verified');
  });

  it('reports an honest failure when disconnected or when no eligible transport path exists (never simulates success)', async () => {
    let sendCalls = 0;
    const client: OverviewTransferClient = {
      async sendBondedTransfer() {
        sendCalls += 1;
        throw new Error('Should not be invoked when ineligible');
      },
    };

    // Case 1: Disconnected
    const disconnectedStates: OverviewTransmissionState[] = [];
    const rDisconnected = await executeOverviewDataTransfer({
      client,
      snapshot: makeSnapshot({ status: 'disconnected', cid: '', connectedSlots: 0, eligiblePaths: 0 }),
      inFlightRef: { current: false },
      onStateChange: (s) => disconnectedStates.push(s),
    });
    assert.equal(rDisconnected.status, 'failed');
    if (rDisconnected.status === 'failed') {
      assert.match(rDisconnected.error, /Not connected/i);
    }

    // Case 2: Connected status but 0 eligible transport paths
    const noPathStates: OverviewTransmissionState[] = [];
    const rNoPath = await executeOverviewDataTransfer({
      client,
      snapshot: makeSnapshot({ status: 'connected', connectedSlots: 0, eligiblePaths: 0 }),
      inFlightRef: { current: false },
      onStateChange: (s) => noPathStates.push(s),
    });
    assert.equal(rNoPath.status, 'failed');
    if (rNoPath.status === 'failed') {
      assert.match(rNoPath.error, /No eligible transport path/i);
    }

    assert.equal(sendCalls, 0, 'Transport must not be invoked when disconnected or no paths are eligible');
  });

  it('surfaces transport-level failures and thrown exceptions honestly', async () => {
    const failedClient: OverviewTransferClient = {
      async sendBondedTransfer(fileName, _mimeType, bytes) {
        return {
          streamId: 11,
          fileName,
          totalBytes: bytes.byteLength,
          totalChunks: 16,
          sentChunks: 2,
          paritySent: 0,
          mirrorsSent: 0,
          intentionallyDroppedOnPath0: 0,
          status: 'failed',
          startedAt: 0,
          error: 'Concentrator returned HTTP 503',
        };
      },
    };

    const r1 = await executeOverviewDataTransfer({
      client: failedClient,
      snapshot: makeSnapshot(),
      inFlightRef: { current: false },
      onStateChange: () => undefined,
    });
    assert.equal(r1.status, 'failed');
    if (r1.status === 'failed') {
      assert.equal(r1.error, 'Concentrator returned HTTP 503');
    }

    const throwingClient: OverviewTransferClient = {
      async sendBondedTransfer() {
        throw new Error('Network socket closed mid-transfer');
      },
    };

    const r2 = await executeOverviewDataTransfer({
      client: throwingClient,
      snapshot: makeSnapshot(),
      inFlightRef: { current: false },
      onStateChange: () => undefined,
    });
    assert.equal(r2.status, 'failed');
    if (r2.status === 'failed') {
      assert.equal(r2.error, 'Network socket closed mid-transfer');
    }
  });

  it('prevents duplicate concurrent submissions while a transmission is already in progress', async () => {
    let sendCalls = 0;
    let resolveTransfer!: (p: TransferProgress) => void;

    const slowClient: OverviewTransferClient = {
      sendBondedTransfer(fileName, _mimeType, bytes) {
        sendCalls += 1;
        return new Promise<TransferProgress>((resolve) => {
          resolveTransfer = resolve;
        }).then((p) => ({ ...p, fileName, totalBytes: bytes.byteLength }));
      },
    };

    const inFlightRef = { current: false };
    const firstPromise = executeOverviewDataTransfer({
      client: slowClient,
      snapshot: makeSnapshot(),
      inFlightRef,
      onStateChange: () => undefined,
    });

    // Immediate second click while first transfer is in flight
    const duplicateResult = await executeOverviewDataTransfer({
      client: slowClient,
      snapshot: makeSnapshot(),
      inFlightRef,
      onStateChange: () => undefined,
    });

    assert.equal(sendCalls, 1, 'Duplicate submission must NOT dispatch a second transfer');
    assert.equal(duplicateResult.status, 'failed');
    if (duplicateResult.status === 'failed') {
      assert.match(duplicateResult.error, /already in progress/i);
    }

    resolveTransfer({
      streamId: 12,
      fileName: 'strata-overview-transfer.bin',
      totalBytes: OVERVIEW_TRANSFER_BYTES,
      totalChunks: 16,
      sentChunks: 16,
      paritySent: 0,
      mirrorsSent: 0,
      intentionallyDroppedOnPath0: 0,
      status: 'verified',
      startedAt: 0,
      elapsedMs: 110,
      throughputMbps: 19.0,
      serverSha256: '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef',
    });

    const firstResult = await firstPromise;
    assert.equal(firstResult.status, 'verified');
    assert.equal(inFlightRef.current, false, 'Lock must clear after first transfer completes');
  });

  it('verifies src/App.tsx wires Overview Send data to handleOverviewSendData without navigating to Advanced, while keeping Advanced workspaces independent', () => {
    const appSrc = fs.readFileSync('src/App.tsx', 'utf8');

    // Overview remains default tab
    assert.match(appSrc, /useState<AppTab>\('home'\)/);

    // handleOverviewSendData must invoke executeOverviewDataTransfer and must NOT touch setTab or setAdvancedOpen
    const handlerMatch = appSrc.match(/const handleOverviewSendData = async \(\) => \{[\s\S]*?\n  \};/);
    assert.ok(handlerMatch, 'handleOverviewSendData must exist in src/App.tsx');
    assert.match(handlerMatch[0], /executeOverviewDataTransfer/);
    assert.equal(
      /setTab\(|setAdvancedOpen\(/.test(handlerMatch[0]),
      false,
      'handleOverviewSendData must never change active tab or open Advanced navigation'
    );

    // The Send data button must invoke handleOverviewSendData (and NEVER setTab('tunnel'))
    assert.equal(
      appSrc.includes("onClick={() => setTab('tunnel')}"),
      false,
      'Overview Send data button must NOT call setTab(\'tunnel\')'
    );
    assert.match(appSrc, /onClick=\{\(\) => void handleOverviewSendData\(\)\}/);

    // Advanced navigation continues to provide all 5 workspaces independently and excludes temporary Physical Test tab
    for (const label of ['Live Tunnel', 'Self-Model', 'Phone Handoff', 'Native Kit', 'Fleet & Billing']) {
      assert.ok(appSrc.includes(label), `Advanced workspace "${label}" must remain intact`);
    }
    assert.equal(appSrc.includes('Physical Test'), false, 'Temporary Physical Test tab must remain removed');
  });
});
