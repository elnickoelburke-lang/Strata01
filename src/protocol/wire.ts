/**
 * Strata Universal Multi-Path Binary Wire Protocol (v1)
 * Shared between browser transport client and Node.js Edge Bonding Concentrator.
 *
 * Fixed 36-byte header (big-endian):
 *   0..3   Magic: "STRA" (0x53 0x54 0x52 0x41)
 *   4      Version: 1
 *   5      FrameType: 1=DATA, 2=FEC_PARITY, 3=MIRROR_DUP, 4=PROBE, 5=ACK
 *   6      PathSlot: 0=ws-primary, 1=http-fetch, 2=ws-secondary
 *   7      Flags: bit0=FIN, bit1=FEC_ENABLED
 *   8..15  ConnectionID (64-bit IP-independent session identifier)
 *  16..19  StreamID (uint32, isolates concurrent streams; zero HoL blocking)
 *  20..23  GlobalSeq (uint32, unified sequence number across all paths)
 *  24..27  BlockID (uint32, FEC coding group identifier)
 *  28      FecK (uint8, number of data shards in block)
 *  29      ShardIndex (uint8, 0..k-1 data, k=parity)
 *  30..31  OriginalPayloadLen (uint16, actual unpadded byte length)
 *  32..35  CRC32 (uint32 over bytes 0..31 + payload)
 *  36..N   Binary Payload
 */

export const STRATA_MAGIC = 0x53545241; // "STRA"
export const STRATA_VERSION = 1;
export const STRATA_HEADER_SIZE = 36;
export const MAX_SHARD_PAYLOAD = 65535;

export const FrameType = {
  DATA: 1,
  FEC_PARITY: 2,
  MIRROR_DUP: 3,
  PROBE: 4,
  ACK: 5,
} as const;
export type FrameType = (typeof FrameType)[keyof typeof FrameType];

export const PathSlot = {
  WS_PRIMARY: 0,
  HTTP_FETCH: 1,
  WS_SECONDARY: 2,
} as const;
export type PathSlot = (typeof PathSlot)[keyof typeof PathSlot];

export const PATH_LABELS: Record<PathSlot, { id: string; name: string; transport: string }> = {
  [PathSlot.WS_PRIMARY]: {
    id: 'ws-0',
    name: 'Path 0 · WebSocket Primary',
    transport: 'Persistent Binary WS',
  },
  [PathSlot.HTTP_FETCH]: {
    id: 'http-1',
    name: 'Path 1 · HTTP Binary',
    transport: 'Independent Fetch/H2',
  },
  [PathSlot.WS_SECONDARY]: {
    id: 'ws-2',
    name: 'Path 2 · WebSocket Backup',
    transport: 'Redundant Binary WS',
  },
};

export interface StrataFrame {
  version: number;
  type: FrameType;
  pathSlot: PathSlot;
  flags: number;
  cidHex: string; // 16 hex chars (8 bytes)
  streamId: number;
  globalSeq: number;
  blockId: number;
  fecK: number;
  shardIndex: number;
  originalLen: number;
  payload: Uint8Array;
}

// Precomputed IEEE 802.3 CRC-32 table
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

export function crc32(bytes: Uint8Array, skipStart = -1, skipEnd = -1): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    if (i >= skipStart && i < skipEnd) continue;
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function hexToBytes8(hex: string): Uint8Array {
  const clean = hex.replace(/[^0-9a-fA-F]/g, '').padStart(16, '0').slice(0, 16);
  const out = new Uint8Array(8);
  for (let i = 0; i < 8; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytes8ToHex(bytes: Uint8Array, offset = 0): string {
  let hex = '';
  for (let i = 0; i < 8; i++) {
    hex += bytes[offset + i].toString(16).padStart(2, '0');
  }
  return hex;
}

export function encodeStrataFrame(frame: StrataFrame): Uint8Array {
  if (frame.payload.byteLength > MAX_SHARD_PAYLOAD) {
    throw new Error(`Payload exceeds max shard size (${MAX_SHARD_PAYLOAD} bytes)`);
  }
  const totalLen = STRATA_HEADER_SIZE + frame.payload.byteLength;
  const buf = new Uint8Array(totalLen);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);

  view.setUint32(0, STRATA_MAGIC, false);
  view.setUint8(4, frame.version || STRATA_VERSION);
  view.setUint8(5, frame.type);
  view.setUint8(6, frame.pathSlot);
  view.setUint8(7, frame.flags);

  const cidBytes = hexToBytes8(frame.cidHex);
  buf.set(cidBytes, 8);

  view.setUint32(16, frame.streamId >>> 0, false);
  view.setUint32(20, frame.globalSeq >>> 0, false);
  view.setUint32(24, frame.blockId >>> 0, false);
  view.setUint8(28, frame.fecK & 0xff);
  view.setUint8(29, frame.shardIndex & 0xff);
  view.setUint16(30, frame.originalLen & 0xffff, false);

  buf.set(frame.payload, STRATA_HEADER_SIZE);

  // CRC32 covers header bytes 0..31 and payload bytes 36..end (skipping CRC field 32..35)
  const checksum = crc32(buf, 32, 36);
  view.setUint32(32, checksum, false);

  return buf;
}

export function decodeStrataFrame(raw: Uint8Array): { frame: StrataFrame; crcValid: boolean } | null {
  if (raw.byteLength < STRATA_HEADER_SIZE) return null;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  const magic = view.getUint32(0, false);
  if (magic !== STRATA_MAGIC) return null;

  const version = view.getUint8(4);
  const type = view.getUint8(5) as FrameType;
  const pathSlot = view.getUint8(6) as PathSlot;
  const flags = view.getUint8(7);
  const cidHex = bytes8ToHex(raw, 8);
  const streamId = view.getUint32(16, false);
  const globalSeq = view.getUint32(20, false);
  const blockId = view.getUint32(24, false);
  const fecK = view.getUint8(28);
  const shardIndex = view.getUint8(29);
  const originalLen = view.getUint16(30, false);
  const expectedCrc = view.getUint32(32, false);

  const computedCrc = crc32(raw, 32, 36);
  const payload = raw.slice(STRATA_HEADER_SIZE);

  return {
    crcValid: computedCrc === expectedCrc,
    frame: {
      version,
      type,
      pathSlot,
      flags,
      cidHex,
      streamId,
      globalSeq,
      blockId,
      fecK,
      shardIndex,
      originalLen,
      payload,
    },
  };
}
