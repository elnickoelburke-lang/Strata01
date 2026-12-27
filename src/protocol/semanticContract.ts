/**
 * Canonical Strata <-> SemantLink v2 Integration Contract (v1.1.0).
 *
 * Pure TypeScript protocol definitions shared across `server.ts`, `StrataClient.ts`,
 * `CentralBrain.ts`, and contract verification tests. Zero Node-only dependencies.
 *
 * Wire & Stream Rules (Contract v1.1.0):
 * - Stream 0: Control / PROBE
 * - Stream 1: Legacy UTF-8 datagrams (preserved untouched)
 * - Streams 2..9: Reserved exclusively for persistent `kind: 'semantic-stream'` (default: 2)
 * - Streams >= 10: Bulk `kind: 'file' | 'audio'` transfers
 * - Stream 8800: Two-way authenticated UDP Layer-3 IPv4 TUN tunnel
 *
 * SemantLink v2 Binary Payload Magics:
 * - `SL` (0x53 0x4C): Visual keyframe
 * - `SD` (0x53 0x44): Visual temporal delta
 * - `SA` (0x53 0x41): Survival semantic audio
 * - `SE` (0x53 0x45): SemantLink E2EE v1 envelope (32-byte header:
 *     [0..1] "SE" | [2] ver 0x01 | [3] suite 0x01 AES-256-GCM | [4..15] 12B IV | [16..31] 16B tag)
 *
 * Canonical Quantization Ceiling: strictly `16 | 12 | 8` (never 10).
 * Multipath failover is framed as a zero-FEC-buffering-delay design objective
 * (not a guaranteed 0 ms physical radio metric).
 */

export const CONTRACT_VERSION = '1.1.0' as const;

export const SEMANTIC_STREAM_ID_MIN = 2;
export const SEMANTIC_STREAM_ID_MAX = 9;
export const DEFAULT_SEMANTIC_STREAM_ID = 2;
export const BULK_STREAM_ID_MIN = 10;

export const SEMANTIC_WINDOW_MAX_FRAMES = 256;
export const SEMANTIC_WINDOW_MAX_BYTES = 4 * 1024 * 1024; // 4,194,304 bytes
export const SEMANTIC_MAX_FEC_BLOCKS = 64;
export const SESSION_MAX_SEEN_FRAME_KEYS = 12_000;
export const PLI_MIN_INTERVAL_MS = 500;

/** Optional STRA v1 header flag bit indicating an SE-wrapped payload is a keyframe. */
export const FLAG_SEMANTIC_KEYFRAME = 0x04;

export const SE_V1_HEADER_BYTES = 32;
export const SE_V1_VERSION = 0x01;
export const SE_V1_CIPHER_SUITE_AES256_GCM = 0x01;

export type SemanticMagic = 'SL' | 'SD' | 'SA' | 'SE';
export type CanonicalQuantBits = 16 | 12 | 8;
export type StrataTelemetryMode = 'normal' | 'congested' | 'degraded' | 'survival';
export type StrataOperationalMode =
  | 'nominal'
  | 'degraded-multi-path'
  | 'single-path-constrained'
  | 'offline-buffering';

export interface SeV1HeaderInfo {
  version: number;
  cipherSuite: number;
  ivHex: string;
  authTagHex: string;
  ciphertextBytes: number;
}

export interface SemanticFrameBroadcast {
  type: 'semantic-frame';
  kind: 'semantic-frame';
  contractVersion: typeof CONTRACT_VERSION;
  streamId: number;
  chunkIdx: number;
  seq: number;
  totalBytes: number;
  magic: SemanticMagic | 'RAW';
  payloadBase64: string;
  fecRecovered: boolean;
  recoveredByFec: boolean;
  pathSlot: number;
  receivedAtMs: number;
  receivedAt: number;
  pinnedKeyframe?: boolean;
}

export interface StrataTelemetryMessage {
  type: 'telemetry';
  kind: 'telemetry';
  contractVersion: typeof CONTRACT_VERSION;
  mode: StrataTelemetryMode;
  operationalMode: StrataOperationalMode;
  estimatedLossPct: number;
  rttMs: number;
  avgRttMs: number;
  throughputKbps: number;
  activePaths: number;
  activePathCount: number;
  fecRecoveredTotal: number;
  recommendedQuantizationBits: CanonicalQuantBits;
  timestampMs: number;
}

export interface StrataPliMessage {
  type: 'pli';
  kind: 'pli';
  contractVersion: typeof CONTRACT_VERSION;
  streamId: number;
  reason: string;
  requestedAtMs: number;
  missingBaseSeq?: number;
  lastGoodSeq?: number;
}

export function isReservedSemanticStreamId(streamId: number): boolean {
  return (
    Number.isInteger(streamId) &&
    streamId >= SEMANTIC_STREAM_ID_MIN &&
    streamId <= SEMANTIC_STREAM_ID_MAX
  );
}

/**
 * Inspects a binary payload for SemantLink v2 magic headers (`SL`, `SD`, `SA`, `SE`).
 * For `SE`, validates the full 32-byte SE v1 envelope header (`"SE"`, ver `0x01`, suite `0x01`).
 */
export function detectSemanticMagic(payload: Uint8Array): SemanticMagic | null {
  if (!payload || payload.byteLength < 3 || payload[0] !== 0x53) {
    return null;
  }
  switch (payload[1]) {
    case 0x4c: // 'L'
      return 'SL';
    case 0x44: // 'D'
      return 'SD';
    case 0x41: // 'A'
      return 'SA';
    case 0x45: // 'E'
      if (
        payload.byteLength >= SE_V1_HEADER_BYTES &&
        payload[2] === SE_V1_VERSION &&
        payload[3] === SE_V1_CIPHER_SUITE_AES256_GCM
      ) {
        return 'SE';
      }
      return null;
    default:
      return null;
  }
}

/**
 * Parses the fixed 32-byte SemantLink E2EE v1 header without decrypting the payload.
 * Layout: [0..1] "SE" | [2] 0x01 | [3] 0x01 | [4..15] 12B IV | [16..31] 16B GCM tag.
 */
export function parseSeV1Header(payload: Uint8Array): SeV1HeaderInfo | null {
  if (detectSemanticMagic(payload) !== 'SE') {
    return null;
  }
  const toHex = (start: number, end: number): string => {
    let hex = '';
    for (let i = start; i < end; i++) {
      hex += payload[i].toString(16).padStart(2, '0');
    }
    return hex;
  };
  return {
    version: payload[2],
    cipherSuite: payload[3],
    ivHex: toHex(4, 16),
    authTagHex: toHex(16, 32),
    ciphertextBytes: payload.byteLength - SE_V1_HEADER_BYTES,
  };
}

/**
 * Returns true if the payload requires multipath priority mirroring across all active paths
 * for the zero-FEC-buffering-delay failover design objective.
 * Critical frames: `SA` (survival audio), `SL` (keyframes), `SE` (E2EE semantic frames).
 * `SD` deltas mirror when link conditions are degraded/congested or explicitly requested.
 */
export function requiresSemanticMirroring(
  magic: SemanticMagic | null,
  streamId: number,
  options?: { degraded?: boolean; forceMirror?: boolean }
): boolean {
  if (options?.forceMirror) return true;
  if (magic === 'SA' || magic === 'SL' || magic === 'SE') return true;
  if (magic === 'SD') return Boolean(options?.degraded);
  return isReservedSemanticStreamId(streamId) && Boolean(options?.degraded);
}

/**
 * Computes canonical SemantLink v2 quantization ceiling strictly in `{16, 12, 8}` (never `10`).
 *
 * Mapping (Contract v1.1.0):
 * - `normal` / `dual-active` (`>= 2` paths, loss < 3%, RTT < 140 ms) -> `16`
 * - `degraded` / `congested` / `handover` / `satcom-handoff` (loss 3..10% or RTT >= 140 ms) -> `12`
 * - `emergency` / `survival` / high loss (`<= 1` path or loss > 10%) -> `8`
 */
export function computeCanonicalQuantBits(
  activePaths: number,
  lossPct = 0,
  rttMs = 0,
  modeHint?: string
): CanonicalQuantBits {
  const hint = (modeHint || '').toLowerCase();
  if (
    hint === 'emergency' ||
    hint === 'survival' ||
    hint === 'offline-buffering' ||
    hint === 'single-path-constrained'
  ) {
    return 8;
  }
  if (activePaths <= 1 || lossPct > 10) {
    return 8;
  }
  if (
    hint === 'degraded' ||
    hint === 'congested' ||
    hint === 'handover' ||
    hint === 'satcom-handoff' ||
    hint === 'degraded-multi-path' ||
    lossPct >= 3 ||
    rttMs >= 140
  ) {
    return 12;
  }
  return 16;
}

/** Normalizes any quantization bit-depth hint strictly into `{16, 12, 8}` (snapping legacy 10 -> 12). */
export function normalizeQuantBits(bits: number): CanonicalQuantBits {
  if (bits >= 16) return 16;
  if (bits >= 10) return 12;
  return 8;
}

export function computeTelemetryMode(
  activePaths: number,
  lossPct = 0,
  rttMs = 0
): StrataTelemetryMode {
  if (activePaths <= 0) return 'survival';
  if (activePaths === 1 || lossPct > 10) return 'degraded';
  if (lossPct >= 3 || rttMs >= 140) return 'congested';
  return 'normal';
}

export function computeOperationalMode(
  activePaths: number,
  lossPct = 0,
  rttMs = 0
): StrataOperationalMode {
  if (activePaths <= 0) return 'offline-buffering';
  if (activePaths === 1 || lossPct > 10) return 'single-path-constrained';
  if (activePaths === 2 && (lossPct >= 3 || rttMs >= 140)) return 'degraded-multi-path';
  if (activePaths === 2 && lossPct >= 1) return 'degraded-multi-path';
  return 'nominal';
}
