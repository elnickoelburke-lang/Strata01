/**
 * Authoritative live server ACK reconciliation for active bonded transfers.
 *
 * Keeps in-progress `Server FEC Rebuilt` and `Mirrors Deduped` counters — as well
 * as cached session totals — strictly synchronized with server-authoritative ingest
 * ACKs (both WebSocket and HTTP) during upload and finalization, rather than leaving
 * them at 0 until `/finalize` completes.
 */

export interface TransferAckCounters {
  fecRecoveredShards?: number;
  duplicatesIgnored?: number;
}

export interface SessionAckCounters {
  totalFecRecovered: number;
  totalDuplicatesDeduped: number;
}

export interface ServerIngestAckPayload {
  streamId?: number;
  duplicate?: boolean;
  fecRecoveredSeq?: number | null;
  streamChunksReceived?: number;
  streamFecRecoveredShards?: number;
  streamDuplicatesIgnored?: number;
  sessionTotalFecRecovered?: number;
  sessionTotalDuplicatesDeduped?: number;
}

export interface TransferAckReconcileResult {
  metricsChanged: boolean;
  serverChunksReceived: number;
  pendingWsAcks: number;
}

/**
 * Applies a single server-authoritative ingest ACK to both cached session totals
 * and (when `streamId` matches) an active transfer's live progress counters.
 */
export function reconcileServerIngestAck(params: {
  ack: ServerIngestAckPayload;
  isWsAck: boolean;
  sessionCounters: SessionAckCounters | null;
  activeTransfer?: {
    progress: TransferAckCounters;
    pendingWsAcks: number;
    serverChunksReceived: number;
  };
}): TransferAckReconcileResult {
  const { ack, isWsAck, sessionCounters, activeTransfer } = params;

  if (sessionCounters) {
    if (typeof ack.sessionTotalFecRecovered === 'number') {
      sessionCounters.totalFecRecovered = Math.max(
        sessionCounters.totalFecRecovered,
        ack.sessionTotalFecRecovered
      );
    }
    if (typeof ack.sessionTotalDuplicatesDeduped === 'number') {
      sessionCounters.totalDuplicatesDeduped = Math.max(
        sessionCounters.totalDuplicatesDeduped,
        ack.sessionTotalDuplicatesDeduped
      );
    }
  }

  if (!activeTransfer) {
    return {
      metricsChanged: false,
      serverChunksReceived: 0,
      pendingWsAcks: 0,
    };
  }

  let metricsChanged = false;

  if (typeof ack.streamFecRecoveredShards === 'number') {
    const nextFec = Math.max(activeTransfer.progress.fecRecoveredShards ?? 0, ack.streamFecRecoveredShards);
    if (nextFec !== activeTransfer.progress.fecRecoveredShards) {
      activeTransfer.progress.fecRecoveredShards = nextFec;
      metricsChanged = true;
    }
  } else if (typeof ack.fecRecoveredSeq === 'number') {
    activeTransfer.progress.fecRecoveredShards = (activeTransfer.progress.fecRecoveredShards ?? 0) + 1;
    metricsChanged = true;
  }

  if (typeof ack.streamDuplicatesIgnored === 'number') {
    const nextDup = Math.max(activeTransfer.progress.duplicatesIgnored ?? 0, ack.streamDuplicatesIgnored);
    if (nextDup !== activeTransfer.progress.duplicatesIgnored) {
      activeTransfer.progress.duplicatesIgnored = nextDup;
      metricsChanged = true;
    }
  } else if (ack.duplicate === true) {
    activeTransfer.progress.duplicatesIgnored = (activeTransfer.progress.duplicatesIgnored ?? 0) + 1;
    metricsChanged = true;
  }

  const nextServerChunks =
    typeof ack.streamChunksReceived === 'number'
      ? Math.max(activeTransfer.serverChunksReceived, ack.streamChunksReceived)
      : activeTransfer.serverChunksReceived;
  activeTransfer.serverChunksReceived = nextServerChunks;

  if (isWsAck) {
    activeTransfer.pendingWsAcks = Math.max(0, activeTransfer.pendingWsAcks - 1);
  }

  return {
    metricsChanged,
    serverChunksReceived: activeTransfer.serverChunksReceived,
    pendingWsAcks: activeTransfer.pendingWsAcks,
  };
}
