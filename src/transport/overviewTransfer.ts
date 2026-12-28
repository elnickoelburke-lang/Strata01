/**
 * Overview in-place data transmission controller.
 *
 * Executes a real Strata bonded transfer on the Overview screen without
 * altering navigation state (`tab` or Advanced menu) and without ever
 * simulating success when no live connection or eligible transport path exists.
 */

import type { ClientSnapshot, TransferProgress } from './StrataClient.ts';

export const OVERVIEW_TRANSFER_BYTES = 256 * 1024; // 256 KiB genuine cryptographic payload
export const OVERVIEW_TRANSFER_FILENAME = 'strata-overview-transfer.bin';
export const OVERVIEW_TRANSFER_MIME = 'application/octet-stream';

export interface OverviewTransferClient {
  sendBondedTransfer: (
    fileName: string,
    mimeType: string,
    bytes: Uint8Array,
    options: {
      kind: 'file' | 'audio';
      dropOneShardPerBlockOnPath0: boolean;
      onProgress: (p: TransferProgress) => void;
    }
  ) => Promise<TransferProgress>;
}

export type OverviewTransmissionState =
  | { status: 'idle' }
  | {
      status: 'sending';
      fileName: string;
      totalBytes: number;
      sentChunks: number;
      totalChunks: number;
    }
  | {
      status: 'verified';
      streamId: number;
      fileName: string;
      totalBytes: number;
      durationMs: number;
      throughputMbps: number;
      serverSha256: string;
      fecRecoveredShards: number;
    }
  | {
      status: 'failed';
      error: string;
    };

export function createOverviewPayloadBytes(byteLength = OVERVIEW_TRANSFER_BYTES): Uint8Array {
  const bytes = new Uint8Array(byteLength);
  for (let offset = 0; offset < byteLength; offset += 65536) {
    crypto.getRandomValues(bytes.subarray(offset, Math.min(byteLength, offset + 65536)));
  }
  return bytes;
}

export interface OverviewSnapshotSlice {
  status: ClientSnapshot['status'];
  cid: string;
  paths: ClientSnapshot['paths'];
  brain: {
    resourceHeadroom: {
      availableTransportPaths: number;
    };
  };
}

export function validateOverviewTransmissionEligibility(
  snapshot: OverviewSnapshotSlice
): { ok: true } | { ok: false; error: string } {
  if (snapshot.status !== 'connected' || !snapshot.cid) {
    return {
      ok: false,
      error:
        snapshot.status === 'connecting'
          ? 'Connection is still being established. Wait for Strata to connect before sending data.'
          : 'Not connected to the Strata service. Connect before sending data.',
    };
  }

  const connectedSlots = Object.values(snapshot.paths).filter((p) => p.connected).length;
  const eligiblePaths = snapshot.brain.resourceHeadroom.availableTransportPaths;
  if (eligiblePaths < 1 || connectedSlots < 1) {
    return {
      ok: false,
      error: 'No eligible transport path is currently available. Check network connectivity and retry.',
    };
  }

  return { ok: true };
}

/**
 * Executes a single Overview data transmission through the real Strata transport client.
 * Prevents duplicate concurrent submissions via the caller-owned `inFlightRef` lock.
 */
export async function executeOverviewDataTransfer(params: {
  client: OverviewTransferClient | null;
  snapshot: OverviewSnapshotSlice;
  inFlightRef: { current: boolean };
  onStateChange: (state: OverviewTransmissionState) => void;
  onActiveTransferProgress?: (progress: TransferProgress) => void;
  payloadBytes?: Uint8Array;
}): Promise<OverviewTransmissionState> {
  const { client, snapshot, inFlightRef, onStateChange, onActiveTransferProgress } = params;

  if (inFlightRef.current) {
    return {
      status: 'failed',
      error: 'A transmission is already in progress.',
    };
  }

  if (!client) {
    const failed: OverviewTransmissionState = {
      status: 'failed',
      error: 'Strata transport client is not initialized.',
    };
    onStateChange(failed);
    return failed;
  }

  const eligibility = validateOverviewTransmissionEligibility(snapshot);
  if (!eligibility.ok) {
    const failed: OverviewTransmissionState = {
      status: 'failed',
      error: eligibility.error,
    };
    onStateChange(failed);
    return failed;
  }

  inFlightRef.current = true;
  const bytes = params.payloadBytes ?? createOverviewPayloadBytes();
  const initialChunks = Math.max(1, Math.ceil(bytes.byteLength / 16384));

  onStateChange({
    status: 'sending',
    fileName: OVERVIEW_TRANSFER_FILENAME,
    totalBytes: bytes.byteLength,
    sentChunks: 0,
    totalChunks: initialChunks,
  });

  try {
    const finalProgress = await client.sendBondedTransfer(
      OVERVIEW_TRANSFER_FILENAME,
      OVERVIEW_TRANSFER_MIME,
      bytes,
      {
        kind: 'file',
        dropOneShardPerBlockOnPath0: false,
        onProgress: (p) => {
          onActiveTransferProgress?.({ ...p });
          if (p.status === 'uploading' || p.status === 'finalizing') {
            onStateChange({
              status: 'sending',
              fileName: p.fileName,
              totalBytes: p.totalBytes,
              sentChunks: p.sentChunks,
              totalChunks: Math.max(1, p.totalChunks),
            });
          }
        },
      }
    );

    if (finalProgress.status === 'verified' && finalProgress.serverSha256) {
      const verified: OverviewTransmissionState = {
        status: 'verified',
        streamId: finalProgress.streamId,
        fileName: finalProgress.fileName,
        totalBytes: finalProgress.totalBytes,
        durationMs: finalProgress.elapsedMs ?? 0,
        throughputMbps: finalProgress.throughputMbps ?? 0,
        serverSha256: finalProgress.serverSha256,
        fecRecoveredShards: finalProgress.fecRecoveredShards ?? 0,
      };
      onStateChange(verified);
      return verified;
    }

    const failed: OverviewTransmissionState = {
      status: 'failed',
      error:
        finalProgress.error ||
        'Transmission did not complete server SHA-256 verification.',
    };
    onStateChange(failed);
    return failed;
  } catch (err) {
    const failed: OverviewTransmissionState = {
      status: 'failed',
      error: err instanceof Error ? err.message : 'Transmission failed unexpectedly.',
    };
    onStateChange(failed);
    return failed;
  } finally {
    inFlightRef.current = false;
  }
}
