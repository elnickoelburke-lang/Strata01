import { execFile } from 'node:child_process';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import zlib from 'node:zlib';
import express from 'express';
import { WebSocketServer, WebSocket } from 'ws';
import {
  bytes8ToHex,
  decodeStrataFrame,
  encodeStrataFrame,
  FrameType,
  PathSlot,
  STRATA_HEADER_SIZE,
  STRATA_VERSION,
} from './src/protocol/wire.ts';
import { encodeFecBlock, tryReconstructMissingShard } from './src/protocol/fec.ts';
import {
  ACTIVE_PQ_HYBRID_SUITE,
  dualSignPayload,
  dualVerifyPayload,
  deriveHybridEpochKeys,
  fingerprintBytes,
  generateDualIdentity,
  generateHybridClientEphemeral,
  hybridClientDecapsulate,
  hybridServerEncapsulate,
  initializeFipsBoundary,
  ML_DSA_65_PK_BYTES,
  ML_KEM_768_PK_BYTES,
} from './src/security/cryptoAgility.ts';
import { StrataAuditLedger } from './src/security/auditLog.ts';
import { StrataWebAuthnMfa } from './src/security/webauthnMfa.ts';
import { decodeReedSolomon, encodeReedSolomon } from './src/protocol/reedSolomon.ts';
import { StrataDeviceKeyRegistry, verifyFleetAdminToken } from './src/security/deviceKeyAuth.ts';
import { isValidTunnelIpv4Packet, TunnelIpv4LeaseAllocator, type TunnelIpv4Lease } from './src/network/TunnelIpv4LeaseAllocator.ts';
import { GatewayIpcClient } from './src/network/GatewayIpcClient.ts';
import {
  createStripeCheckoutSession,
  getStripeBillingConfig,
  verifyStripeWebhookSignature,
  type BillingPlanId,
} from './src/security/stripeBilling.ts';
import {
  BULK_STREAM_ID_MIN,
  CONTRACT_VERSION,
  FLAG_SEMANTIC_KEYFRAME,
  PLI_MIN_INTERVAL_MS,
  SEMANTIC_MAX_FEC_BLOCKS,
  SEMANTIC_WINDOW_MAX_BYTES,
  SEMANTIC_WINDOW_MAX_FRAMES,
  SESSION_MAX_SEEN_FRAME_KEYS,
  computeCanonicalQuantBits,
  computeOperationalMode,
  computeTelemetryMode,
  detectSemanticMagic,
  isReservedSemanticStreamId,
  type CanonicalQuantBits,
  type SemanticFrameBroadcast,
  type SemanticMagic,
  type StrataPliMessage,
  type StrataTelemetryMessage,
} from './src/protocol/semanticContract.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT || 3000);
const PARSED_UDP_PORT = Number(process.env.STRATA_UDP_PORT);
const UDP_PORT =
  Number.isInteger(PARSED_UDP_PORT) && PARSED_UDP_PORT > 0 && PARSED_UDP_PORT <= 65535
    ? PARSED_UDP_PORT
    : 3001;
const UDP_HMAC_TAG_LEN = 32;
const MAX_SESSIONS = 64;
const SESSION_TTL_MS = 15 * 60 * 1000;
const MAX_TRANSFER_BYTES = 12 * 1024 * 1024; // 12 MB safety cap per bonded transfer
const MAX_CHUNKS_PER_STREAM = 1200;
let udpActive = false;
let activeUdpPort = UDP_PORT;
let udpAuthFailures = 0;

interface FecBlockState {
  k: number;
  baseSeq: number;
  dataShards: Map<number, { originalLen: number; data: Uint8Array }>;
  parity: Uint8Array | null;
  reconstructed: boolean;
}

interface SemanticChunkMeta {
  seq: number;
  magic: SemanticMagic | 'RAW';
  pathSlot: number;
  fecRecovered: boolean;
  receivedAtMs: number;
  bytes: number;
}

interface PinnedSemanticKeyframe {
  seq: number;
  magic: SemanticMagic | 'RAW';
  bytes: Uint8Array;
  pathSlot: number;
  fecRecovered: boolean;
  receivedAtMs: number;
}

interface StreamAssembler {
  streamId: number;
  kind: 'file' | 'audio' | 'datagram' | 'semantic-stream';
  fileName: string;
  mimeType: string;
  expectedChunks: number;
  expectedBytes: number;
  clientSha256: string;
  createdAt: number;
  chunks: Map<number, Uint8Array>;
  fecBlocks: Map<number, FecBlockState>;
  framesReceived: number;
  duplicatesIgnored: number;
  fecRecoveredShards: number;
  pathDistribution: Record<number, number>;
  finalizedBuffer: Buffer | null;
  serverSha256: string | null;
  verified: boolean | null;
  semanticBytesInWindow: number;
  semanticMeta: Map<number, SemanticChunkMeta>;
  latestKeyframe: PinnedSemanticKeyframe | null;
  lastPliAtMs: number;
  pliCount: number;
}

interface ObservedIpRecord {
  ip: string;
  firstSeenAt: number;
  lastSeenAt: number;
  lastPathSlot: number;
  frames: number;
}

interface PathServerStats {
  framesReceived: number;
  bytesReceived: number;
  crcErrors: number;
  lastSeenAt: number;
  wsConnected: boolean;
}

interface BondedDatagramEvent {
  seq: number;
  streamId: number;
  pathSlot: number;
  bytes: number;
  text: string;
  recoveredByFec: boolean;
  clientIp: string;
  receivedAt: number;
}

interface UdpPeerEndpoint {
  pathSlot: number;
  address: string;
  port: number;
  firstSeenAt: number;
  lastSeenAt: number;
  natChanges: number;
  keepalivesRx: number;
  returnFramesTx: number;
}

interface P384EpochKeys {
  epoch: number;
  aeadKey: Buffer;
  udpMacKey: Buffer;
  keyFingerprint: string;
  createdAt: number;
  framesUsed: number;
}

interface SessionP384State {
  deviceId: string;
  suiteId?: string;
  clientIdentityPubPem: string;
  clientIdentityFingerprint: string;
  clientMlDsaPubB64?: string;
  clientMlDsaFingerprint?: string;
  currentKeys: P384EpochKeys;
  previousKeys: P384EpochKeys | null;
  previousKeysExpireAt: number;
  rotationsCompleted: number;
  returnSeq: number;
}

interface WsSocketSubscription {
  pathSlot: number;
  role: 'sender' | 'receiver' | 'duplex';
  subscribeStreams: Set<number> | null;
}

interface IngestWindowSample {
  at: number;
  bytes: number;
  fecRecovered: boolean;
  crcError: boolean;
  gapEstimated: number;
}

interface BondingSession {
  cid: string;
  token: string;
  tunnelLease: TunnelIpv4Lease;
  createdAt: number;
  lastActivityAt: number;
  observedIps: Map<string, ObservedIpRecord>;
  pathStats: Record<number, PathServerStats>;
  streams: Map<number, StreamAssembler>;
  datagrams: BondedDatagramEvent[];
  sockets: Map<number, Set<WebSocket>>;
  socketMeta: Map<WebSocket, WsSocketSubscription>;
  udpPeers: Map<number, UdpPeerEndpoint>;
  p384: SessionP384State | null;
  totalFrames: number;
  totalBytes: number;
  totalFecRecovered: number;
  totalDuplicatesDeduped: number;
  totalReplaysRejected: number;
  seenFrameKeys: Set<string>;
  seenTunnelPacketKeys: Set<string>;
  recentIngestWindow: IngestWindowSample[];
  highestSeqByStream: Map<number, number>;
  lastMeasuredRttMs: number;
  lastTelemetryBroadcastAt: number;
  lastTelemetryKey: string;
  telemetryTimer: ReturnType<typeof setInterval> | null;
}

const sessions = new Map<string, BondingSession>();
const tunnelLeaseAllocator = new TunnelIpv4LeaseAllocator(
  process.env.STRATA_TUNNEL_POOL_CIDR || '10.88.0.0/24',
  Number(process.env.STRATA_TUNNEL_MTU || 1380),
  Number(process.env.STRATA_TUNNEL_RESERVED_HOSTS || 10)
);

// Enforce OpenSSL FIPS 140-3 boundary at startup when STRATA_REQUIRE_FIPS=true (fails closed).
const FIPS_STATUS = initializeFipsBoundary();

// Concentrator long-term dual identity: NIST ECDSA P-384 (secp384r1) + Post-Quantum ML-DSA-65 (FIPS 204).
// Private keys never leave server RAM; only public keys & SHA-256 fingerprints are exposed.
const SERVER_DUAL_IDENTITY = generateDualIdentity();
const SERVER_IDENTITY_P384 = {
  publicKey: SERVER_DUAL_IDENTITY.ecdsaPublicKey,
  privateKey: SERVER_DUAL_IDENTITY.ecdsaPrivateKey,
};
const SERVER_IDENTITY_PUB_PEM = SERVER_DUAL_IDENTITY.ecdsaPublicPem;
const SERVER_IDENTITY_FINGERPRINT = SERVER_DUAL_IDENTITY.ecdsaFingerprint;

// Tamper-evident SHA-384 hash-chained audit ledger (WORM-ready for IRAP / ASD ISM compliance)
const auditLedger = new StrataAuditLedger();
const webauthnMfa = new StrataWebAuthnMfa();
const deviceKeyRegistry = new StrataDeviceKeyRegistry();
auditLedger.append('SERVER_BOOT', 'concentrator', null, {
  suiteId: ACTIVE_PQ_HYBRID_SUITE.suiteId,
  fipsMode: FIPS_STATUS.mode,
  fipsEnabled: FIPS_STATUS.fipsEnabled,
  opensslVersion: FIPS_STATUS.opensslVersion,
  ecdsaFingerprint: SERVER_DUAL_IDENTITY.ecdsaFingerprint,
  mlDsaFingerprint: SERVER_DUAL_IDENTITY.mlDsaFingerprint,
});

const KEY_ROTATION_GRACE_MS = 30_000;
const KEY_ROTATION_POLICY = { maxAgeSec: 300, maxFrames: 50_000, graceWindowSec: 30 };
const NAT_KEEPALIVE_TTL_MS = 25_000;
const TWO_WAY_TUN_STREAM_ID = 8800;
let activeUdpSocketRef: dgram.Socket | null = null;

function getClientIp(req: http.IncomingMessage): string {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim().length > 0) {
    return fwd.split(',')[0].trim().slice(0, 64);
  }
  const remote = req.socket?.remoteAddress || 'unknown';
  return remote.replace(/^::ffff:/, '').slice(0, 64);
}

function safeTokenEquals(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function sanitizeFileName(name: string): string {
  const cleaned = name.replace(/[^a-zA-Z0-9._-]/g, '_').slice(0, 120);
  return cleaned || 'strata-reconstructed.bin';
}

function signUdpDatagramWithKey(frameBytes: Uint8Array, macKey: Buffer | string): Buffer {
  const frameBuf = Buffer.from(frameBytes.buffer, frameBytes.byteOffset, frameBytes.byteLength);
  const tag = crypto.createHmac('sha256', macKey).update(frameBuf).digest();
  return Buffer.concat([frameBuf, tag]);
}

function signUdpDatagram(frameBytes: Uint8Array, sessionToken: string): Buffer {
  return signUdpDatagramWithKey(frameBytes, sessionToken);
}

function verifyUdpDatagramWithKey(packet: Buffer, macKey: Buffer | string): Uint8Array | null {
  if (packet.byteLength <= UDP_HMAC_TAG_LEN + STRATA_HEADER_SIZE) return null;
  const split = packet.byteLength - UDP_HMAC_TAG_LEN;
  const frameBuf = packet.subarray(0, split);
  const receivedTag = packet.subarray(split);
  const expectedTag = crypto.createHmac('sha256', macKey).update(frameBuf).digest();
  if (expectedTag.byteLength !== receivedTag.byteLength) return null;
  if (!crypto.timingSafeEqual(expectedTag, receivedTag)) return null;
  return new Uint8Array(frameBuf.buffer, frameBuf.byteOffset, frameBuf.byteLength);
}

function verifyUdpDatagram(packet: Buffer, sessionToken: string): Uint8Array | null {
  return verifyUdpDatagramWithKey(packet, sessionToken);
}

/**
 * Verifies an incoming UDP datagram against the session's active P-384 epoch UDP-HMAC key,
 * falling back to the previous epoch key during the 30-second rotation grace window, or the
 * session bootstrap token when P-384 handshake has not been completed yet.
 */
function verifyUdpDatagramForSession(
  packet: Buffer,
  session: BondingSession
): { frame: Uint8Array; epoch: number; aeadKey: Buffer | null; macKey: Buffer | string } | null {
  const now = Date.now();
  if (session.p384) {
    const cur = session.p384.currentKeys;
    const matchedCur = verifyUdpDatagramWithKey(packet, cur.udpMacKey);
    if (matchedCur) {
      cur.framesUsed += 1;
      return { frame: matchedCur, epoch: cur.epoch, aeadKey: cur.aeadKey, macKey: cur.udpMacKey };
    }
    if (session.p384.previousKeys && now <= session.p384.previousKeysExpireAt) {
      const prev = session.p384.previousKeys;
      const matchedPrev = verifyUdpDatagramWithKey(packet, prev.udpMacKey);
      if (matchedPrev) {
        prev.framesUsed += 1;
        return { frame: matchedPrev, epoch: prev.epoch, aeadKey: prev.aeadKey, macKey: prev.udpMacKey };
      }
    }
  }
  const matchedLegacy = verifyUdpDatagramWithKey(packet, session.token);
  if (matchedLegacy) {
    return { frame: matchedLegacy, epoch: 0, aeadKey: null, macKey: session.token };
  }
  return null;
}

/**
 * ASD ISM-aligned ECDH P-384 + HKDF-SHA-384 epoch key derivation.
 * Shared across Node.js `server.ts`, Rust (`p384` + `hkdf`), and Android (`ECDH` + `HmacSHA384`).
 */
function deriveP384EpochKeys(
  sharedSecret: Buffer,
  cidHex: string,
  epoch: number,
  clientNonceHex: string,
  serverNonceHex: string
): P384EpochKeys {
  const epochBuf = Buffer.alloc(4);
  epochBuf.writeUInt32BE(epoch >>> 0, 0);
  const salt = crypto
    .createHash('sha384')
    .update(Buffer.from(cidHex, 'hex'))
    .update(epochBuf)
    .update(Buffer.from(clientNonceHex, 'hex'))
    .update(Buffer.from(serverNonceHex, 'hex'))
    .digest();

  const aeadKey = Buffer.from(
    crypto.hkdfSync('sha384', sharedSecret, salt, Buffer.from('STRATA-P384-AES256-GCM-V1', 'utf8'), 32)
  );
  const udpMacKey = Buffer.from(
    crypto.hkdfSync('sha384', sharedSecret, salt, Buffer.from('STRATA-P384-UDP-HMAC-V1', 'utf8'), 32)
  );
  const keyFingerprint = crypto
    .createHash('sha256')
    .update(aeadKey)
    .update(udpMacKey)
    .digest('hex')
    .slice(0, 16);

  return {
    epoch,
    aeadKey,
    udpMacKey,
    keyFingerprint,
    createdAt: Date.now(),
    framesUsed: 0,
  };
}

function buildClientHelloTranscript(
  cidHex: string,
  epoch: number,
  clientNonceHex: string,
  clientEphemeralPubPem: string
): Buffer {
  return Buffer.from(
    `STRATA-P384-CLIENT-HELLO|${cidHex}|${epoch}|${clientNonceHex}|${clientEphemeralPubPem.trim()}`,
    'utf8'
  );
}

function buildServerHelloTranscript(
  cidHex: string,
  epoch: number,
  clientNonceHex: string,
  serverNonceHex: string,
  serverEphemeralPubPem: string,
  clientEphemeralPubPem: string
): Buffer {
  return Buffer.from(
    `STRATA-P384-SERVER-HELLO|${cidHex}|${epoch}|${clientNonceHex}|${serverNonceHex}|${serverEphemeralPubPem.trim()}|${clientEphemeralPubPem.trim()}`,
    'utf8'
  );
}

/** Updates dynamic NAT peer table (IP + UDP port per physical radio slot) when any authenticated packet arrives. */
function trackUdpPeerEndpoint(
  session: BondingSession,
  pathSlot: number,
  address: string,
  port: number,
  isKeepaliveProbe: boolean
): { natChanged: boolean; peer: UdpPeerEndpoint } {
  const now = Date.now();
  const existing = session.udpPeers.get(pathSlot);
  if (existing) {
    const natChanged = existing.address !== address || existing.port !== port;
    if (natChanged) {
      existing.address = address;
      existing.port = port;
      existing.natChanges += 1;
    }
    existing.lastSeenAt = now;
    if (isKeepaliveProbe) existing.keepalivesRx += 1;
    return { natChanged, peer: existing };
  }
  const peer: UdpPeerEndpoint = {
    pathSlot,
    address,
    port,
    firstSeenAt: now,
    lastSeenAt: now,
    natChanges: 0,
    keepalivesRx: isKeepaliveProbe ? 1 : 0,
    returnFramesTx: 0,
  };
  session.udpPeers.set(pathSlot, peer);
  return { natChanged: false, peer };
}

/**
 * Full two-way return-path bonded dispatch:
 * Encrypts a return payload (e.g., IPv4 TUN response packet) with the session's active AES-256-GCM
 * key and bonds/mirrors it down across every live NAT-tracked UDP radio endpoint.
 */
function isValidGatewayReturnPacket(packet: Uint8Array, expectedDestination: string): boolean {
  if (packet.byteLength < 20 || (packet[0] >> 4) !== 4) return false;
  const ihl = (packet[0] & 0x0f) * 4;
  if (ihl < 20 || ihl > packet.byteLength) return false;
  const totalLength = (packet[2] << 8) | packet[3];
  if (totalLength !== packet.byteLength) return false;
  const fragment = (packet[6] << 8) | packet[7];
  if ((fragment & 0x3fff) !== 0) return false;
  return Array.from(packet.subarray(16, 20)).join('.') === expectedDestination;
}

function dispatchReturnPacketToPeers(
  udpSock: dgram.Socket,
  session: BondingSession,
  streamId: number,
  plaintextPayload: Uint8Array,
  mirrorAllLivePeers = true
): { dispatchedSlots: number[]; returnSeq: number; epoch: number } {
  const now = Date.now();
  const livePeers = Array.from(session.udpPeers.values())
    .filter((p) => now - p.lastSeenAt <= NAT_KEEPALIVE_TTL_MS)
    .sort((a, b) => a.pathSlot - b.pathSlot);

  if (livePeers.length === 0) {
    return { dispatchedSlots: [], returnSeq: 0, epoch: session.p384?.currentKeys.epoch ?? 0 };
  }

  const epoch = session.p384?.currentKeys.epoch ?? 0;
  const returnSeq = session.p384 ? ++session.p384.returnSeq : Math.floor(now % 1_000_000);
  const aeadKey = session.p384
    ? session.p384.currentKeys.aeadKey
    : deriveAes256GcmKey(session.token, session.cid);
  const macKey: Buffer | string = session.p384 ? session.p384.currentKeys.udpMacKey : session.token;

  const targets = mirrorAllLivePeers ? livePeers : [livePeers[returnSeq % livePeers.length]];
  const dispatchedSlots: number[] = [];

  targets.forEach((peer, idx) => {
    const frameType = idx === 0 ? FrameType.DATA : FrameType.MIRROR_DUP;
    const encryptedBody = encryptAes256Gcm(
      aeadKey,
      session.cid,
      streamId,
      returnSeq,
      frameType,
      peer.pathSlot,
      plaintextPayload
    );
    const frame = encodeStrataFrame({
      version: STRATA_VERSION,
      type: frameType,
      pathSlot: peer.pathSlot as PathSlot,
      flags: (epoch & 0x3f) << 2, // top 6 bits encode key epoch (mod 64) for receiver decryption
      cidHex: session.cid,
      streamId,
      globalSeq: returnSeq,
      blockId: epoch,
      fecK: 1,
      shardIndex: 0,
      originalLen: encryptedBody.byteLength,
      payload: new Uint8Array(encryptedBody),
    });
    const signed = signUdpDatagramWithKey(frame, macKey);
    udpSock.send(signed, peer.port, peer.address);
    peer.returnFramesTx += 1;
    dispatchedSlots.push(peer.pathSlot);
  });

  return { dispatchedSlots, returnSeq, epoch };
}

/** ASD ISM-aligned HKDF-SHA-384 -> 256-bit AES-GCM traffic key (matches Rust & Android byte-for-byte). */
function deriveAes256GcmKey(sessionToken: string, cidHex: string): Buffer {
  const salt = Buffer.from(cidHex, 'hex');
  const ikm = Buffer.from(sessionToken, 'utf8');
  const info = Buffer.from('STRATA-V1-ASD-ISM-AES256-GCM-KEY', 'utf8');
  return Buffer.from(crypto.hkdfSync('sha384', ikm, salt, info, 32));
}

function buildGcmNonce(streamId: number, globalSeq: number, frameType: number, pathSlot: number): Buffer {
  const n = Buffer.alloc(12);
  n.writeUInt32BE(streamId >>> 0, 0);
  n.writeUInt32BE(globalSeq >>> 0, 4);
  n[8] = frameType & 0xff;
  n[9] = pathSlot & 0xff;
  n[10] = 0x53; // 'S'
  n[11] = 0x54; // 'T'
  return n;
}

function encryptAes256Gcm(
  key: Buffer,
  cidHex: string,
  streamId: number,
  globalSeq: number,
  frameType: number,
  pathSlot: number,
  plaintext: Uint8Array
): Buffer {
  const nonce = buildGcmNonce(streamId, globalSeq, frameType, pathSlot);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, nonce);
  cipher.setAAD(Buffer.from(cidHex, 'hex'));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ct, tag]);
}

function decryptAes256Gcm(
  key: Buffer,
  cidHex: string,
  streamId: number,
  globalSeq: number,
  frameType: number,
  pathSlot: number,
  ciphertextWithTag: Uint8Array
): Buffer {
  if (ciphertextWithTag.byteLength < 16) {
    throw new Error('Ciphertext shorter than 16-byte GCM tag');
  }
  const nonce = buildGcmNonce(streamId, globalSeq, frameType, pathSlot);
  const buf = Buffer.from(
    ciphertextWithTag.buffer,
    ciphertextWithTag.byteOffset,
    ciphertextWithTag.byteLength
  );
  const ct = buf.subarray(0, buf.byteLength - 16);
  const tag = buf.subarray(buf.byteLength - 16);
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, nonce);
  decipher.setAAD(Buffer.from(cidHex, 'hex'));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function computeRecommendedQuantBits(
  activePaths: number,
  lossPct = 0,
  rttMs = 0,
  modeHint?: string
): CanonicalQuantBits {
  return computeCanonicalQuantBits(activePaths, lossPct, rttMs, modeHint);
}

const TELEMETRY_WINDOW_MS = 30_000;
const TELEMETRY_WINDOW_MAX_SAMPLES = 256;

function recordSessionIngestSample(
  session: BondingSession,
  sample: IngestWindowSample
) {
  session.recentIngestWindow.push(sample);
  const cutoff = sample.at - TELEMETRY_WINDOW_MS;
  while (
    session.recentIngestWindow.length > TELEMETRY_WINDOW_MAX_SAMPLES ||
    (session.recentIngestWindow.length > 0 && session.recentIngestWindow[0].at < cutoff)
  ) {
    session.recentIngestWindow.shift();
  }
}

function computeSessionTelemetry(session: BondingSession, now = Date.now()): StrataTelemetryMessage {
  const cutoff = now - TELEMETRY_WINDOW_MS;
  while (session.recentIngestWindow.length > 0 && session.recentIngestWindow[0].at < cutoff) {
    session.recentIngestWindow.shift();
  }

  const activePaths = [0, 1, 2].filter((slot) => {
    const stat = session.pathStats[slot];
    if (!stat) return false;
    return stat.wsConnected || now - stat.lastSeenAt < 30_000;
  }).length;

  let receivedEvents = 0;
  let lossEvents = 0;
  let windowBytes = 0;
  let oldestAt = now;

  for (const s of session.recentIngestWindow) {
    if (s.at < oldestAt) oldestAt = s.at;
    receivedEvents += 1;
    windowBytes += s.bytes;
    if (s.crcError) lossEvents += 1;
    if (s.fecRecovered) lossEvents += 1;
    if (s.gapEstimated > 0) lossEvents += s.gapEstimated;
  }

  const denominator = receivedEvents + lossEvents;
  const estimatedLossPct =
    denominator > 0
      ? Math.min(100, Math.round((lossEvents / denominator) * 1000) / 10)
      : 0;

  const spanSec = Math.max(1, (now - oldestAt) / 1000);
  const throughputKbps = Math.round(((windowBytes * 8) / 1000 / spanSec) * 10) / 10;
  const rttMs = session.lastMeasuredRttMs;

  const mode = computeTelemetryMode(activePaths, estimatedLossPct, rttMs);
  const operationalMode = computeOperationalMode(activePaths, estimatedLossPct, rttMs);
  const recommendedQuantizationBits = computeCanonicalQuantBits(
    activePaths,
    estimatedLossPct,
    rttMs,
    mode
  );

  return {
    type: 'telemetry',
    kind: 'telemetry',
    contractVersion: CONTRACT_VERSION,
    mode,
    operationalMode,
    estimatedLossPct,
    rttMs,
    avgRttMs: rttMs,
    throughputKbps,
    activePaths,
    activePathCount: activePaths,
    fecRecoveredTotal: session.totalFecRecovered,
    recommendedQuantizationBits,
    timestampMs: now,
  };
}

function broadcastSessionTelemetry(session: BondingSession, force = false) {
  let hasOpenSocket = false;
  for (const set of session.sockets.values()) {
    for (const ws of set) {
      if (ws.readyState === WebSocket.OPEN) {
        hasOpenSocket = true;
        break;
      }
    }
    if (hasOpenSocket) break;
  }
  if (!hasOpenSocket) return;

  const now = Date.now();
  const telemetry = computeSessionTelemetry(session, now);
  const key = `${telemetry.mode}:${telemetry.activePaths}:${telemetry.recommendedQuantizationBits}:${telemetry.estimatedLossPct}`;
  if (!force && key === session.lastTelemetryKey && now - session.lastTelemetryBroadcastAt < 1800) {
    return;
  }
  session.lastTelemetryKey = key;
  session.lastTelemetryBroadcastAt = now;
  broadcastJsonToSessionSockets(session, telemetry);
}

function ensureSessionTelemetryTimer(session: BondingSession) {
  if (session.telemetryTimer) return;
  session.telemetryTimer = setInterval(() => {
    let openCount = 0;
    for (const set of session.sockets.values()) {
      for (const ws of set) {
        if (ws.readyState === WebSocket.OPEN) openCount += 1;
      }
    }
    if (openCount === 0) {
      if (session.telemetryTimer) {
        clearInterval(session.telemetryTimer);
        session.telemetryTimer = null;
      }
      return;
    }
    broadcastSessionTelemetry(session, true);
  }, 2000);
  session.telemetryTimer.unref?.();
}

function buildSemanticFrameBroadcast(
  streamId: number,
  seq: number,
  bytes: Uint8Array,
  magic: SemanticMagic | 'RAW',
  pathSlot: number,
  fecRecovered: boolean,
  receivedAtMs: number,
  pinnedKeyframe = false
): SemanticFrameBroadcast {
  const payload: SemanticFrameBroadcast = {
    type: 'semantic-frame',
    kind: 'semantic-frame',
    contractVersion: CONTRACT_VERSION,
    streamId,
    chunkIdx: seq,
    seq,
    totalBytes: bytes.byteLength,
    magic,
    payloadBase64: Buffer.from(bytes).toString('base64'),
    fecRecovered,
    recoveredByFec: fecRecovered,
    pathSlot,
    receivedAtMs,
    receivedAt: receivedAtMs,
  };
  if (pinnedKeyframe) {
    payload.pinnedKeyframe = true;
  }
  return payload;
}

function broadcastSemanticFrameToSubscribers(
  session: BondingSession,
  frameMsg: SemanticFrameBroadcast
) {
  const encoded = JSON.stringify(frameMsg);
  for (const set of session.sockets.values()) {
    for (const ws of set) {
      if (ws.readyState !== WebSocket.OPEN) continue;
      const meta = session.socketMeta.get(ws);
      if (meta?.role === 'sender') continue;
      if (meta?.subscribeStreams && !meta.subscribeStreams.has(frameMsg.streamId)) continue;
      try {
        ws.send(encoded);
      } catch {
        // ignore closed socket race
      }
    }
  }
}

function evictSemanticFecBlocks(stream: StreamAssembler) {
  if (stream.kind !== 'semantic-stream') return;
  const oldestWindowSeq = stream.chunks.keys().next().value;
  if (oldestWindowSeq !== undefined && stream.chunks.size >= SEMANTIC_WINDOW_MAX_FRAMES) {
    for (const [blockId, blk] of stream.fecBlocks.entries()) {
      if (blk.baseSeq + blk.k <= oldestWindowSeq) {
        stream.fecBlocks.delete(blockId);
      }
    }
  }
  while (stream.fecBlocks.size > SEMANTIC_MAX_FEC_BLOCKS) {
    const oldestBlockId = stream.fecBlocks.keys().next().value;
    if (oldestBlockId === undefined) break;
    stream.fecBlocks.delete(oldestBlockId);
  }
}

function storeSemanticFrame(
  session: BondingSession,
  stream: StreamAssembler,
  seq: number,
  exactBytes: Uint8Array,
  pathSlot: number,
  fecRecovered: boolean,
  now: number,
  flags: number
) {
  const detected = detectSemanticMagic(exactBytes);
  const magic: SemanticMagic | 'RAW' = detected ?? 'RAW';
  const copyBytes = exactBytes.slice();

  // Replace existing seq size if ever overwritten (defensive)
  const prev = stream.chunks.get(seq);
  if (prev) {
    stream.semanticBytesInWindow = Math.max(0, stream.semanticBytesInWindow - prev.byteLength);
  }
  stream.chunks.set(seq, copyBytes);
  stream.semanticBytesInWindow += copyBytes.byteLength;
  stream.semanticMeta.set(seq, {
    seq,
    magic,
    pathSlot,
    fecRecovered,
    receivedAtMs: now,
    bytes: copyBytes.byteLength,
  });

  // Pin latest keyframe separately outside the 256-frame sliding window so >255 consecutive
  // SD deltas never evict the base keyframe required by SceneStateStore.
  const isSeKeyframe =
    detected === 'SE' &&
    ((flags & FLAG_SEMANTIC_KEYFRAME) !== 0 || stream.latestKeyframe === null);
  if (detected === 'SL' || isSeKeyframe) {
    stream.latestKeyframe = {
      seq,
      magic,
      bytes: copyBytes.slice(),
      pathSlot,
      fecRecovered,
      receivedAtMs: now,
    };
  }

  // Enforce dual cap: <= 256 frames AND <= 4 MB (4,194,304 bytes)
  while (
    stream.chunks.size > SEMANTIC_WINDOW_MAX_FRAMES ||
    (stream.semanticBytesInWindow > SEMANTIC_WINDOW_MAX_BYTES && stream.chunks.size > 1)
  ) {
    const oldestSeq = stream.chunks.keys().next().value;
    if (oldestSeq === undefined) break;
    const evicted = stream.chunks.get(oldestSeq);
    stream.chunks.delete(oldestSeq);
    stream.semanticMeta.delete(oldestSeq);
    if (evicted) {
      stream.semanticBytesInWindow = Math.max(0, stream.semanticBytesInWindow - evicted.byteLength);
    }
  }

  evictSemanticFecBlocks(stream);

  const frameMsg = buildSemanticFrameBroadcast(
    stream.streamId,
    seq,
    copyBytes,
    magic,
    pathSlot,
    fecRecovered,
    now,
    false
  );
  broadcastSemanticFrameToSubscribers(session, frameMsg);
}

interface PliDispatchOutcome {
  ok: boolean;
  status: 200 | 400 | 403 | 429;
  error?: string;
  retryAfterMs?: number;
  forwardedCount?: number;
  pinnedKeyframe?: SemanticFrameBroadcast | null;
}

function handleAuthorizedPli(
  session: BondingSession,
  streamId: number,
  rawReason: unknown,
  requestedAtMsInput: unknown,
  originSocket: WebSocket | null,
  extra?: { missingBaseSeq?: number; lastGoodSeq?: number }
): PliDispatchOutcome {
  if (!isReservedSemanticStreamId(streamId)) {
    return {
      ok: false,
      status: 400,
      error: `PLI streamId must be in reserved semantic range 2..9 (got ${streamId})`,
    };
  }

  const now = Date.now();
  const stream = getOrCreateStream(session, streamId);
  stream.kind = 'semantic-stream';

  const elapsed = now - stream.lastPliAtMs;
  if (stream.lastPliAtMs > 0 && elapsed < PLI_MIN_INTERVAL_MS) {
    return {
      ok: false,
      status: 429,
      error: `PLI rate limit exceeded (min ${PLI_MIN_INTERVAL_MS} ms between requests per stream)`,
      retryAfterMs: PLI_MIN_INTERVAL_MS - elapsed,
    };
  }

  stream.lastPliAtMs = now;
  stream.pliCount += 1;

  const reason = String(rawReason || 'missing-keyframe').slice(0, 64);
  const requestedAtMs =
    typeof requestedAtMsInput === 'number' && Number.isFinite(requestedAtMsInput)
      ? requestedAtMsInput
      : now;

  const pliEvent: StrataPliMessage = {
    type: 'pli',
    kind: 'pli',
    contractVersion: CONTRACT_VERSION,
    streamId,
    reason,
    requestedAtMs,
    ...(typeof extra?.missingBaseSeq === 'number' && Number.isFinite(extra.missingBaseSeq)
      ? { missingBaseSeq: extra.missingBaseSeq }
      : {}),
    ...(typeof extra?.lastGoodSeq === 'number' && Number.isFinite(extra.lastGoodSeq)
      ? { lastGoodSeq: extra.lastGoodSeq }
      : {}),
  };

  // Forward PLI strictly within the same CID session to sender/duplex sockets
  const encodedPli = JSON.stringify(pliEvent);
  let forwardedCount = 0;
  for (const set of session.sockets.values()) {
    for (const ws of set) {
      if (ws === originSocket || ws.readyState !== WebSocket.OPEN) continue;
      const meta = session.socketMeta.get(ws);
      if (meta?.role === 'receiver') continue;
      try {
        ws.send(encodedPli);
        forwardedCount += 1;
      } catch {
        // ignore closed socket race
      }
    }
  }

  const pinnedKeyframe = stream.latestKeyframe
    ? buildSemanticFrameBroadcast(
        stream.streamId,
        stream.latestKeyframe.seq,
        stream.latestKeyframe.bytes,
        stream.latestKeyframe.magic,
        stream.latestKeyframe.pathSlot,
        stream.latestKeyframe.fecRecovered,
        stream.latestKeyframe.receivedAtMs,
        true
      )
    : null;

  // Re-emit pinned keyframe immediately to requesting WS receiver if cached
  if (pinnedKeyframe && originSocket && originSocket.readyState === WebSocket.OPEN) {
    try {
      originSocket.send(JSON.stringify(pinnedKeyframe));
    } catch {
      // ignore closed socket race
    }
  }

  return {
    ok: true,
    status: 200,
    forwardedCount,
    pinnedKeyframe,
  };
}

interface NativeProjectFile {
  path: string;
  category: 'rust-linux' | 'android' | 'docs';
  bytes: number;
  content: string;
}

const IGNORED_NATIVE_DIRS = new Set(['target', 'build', '.gradle', '.idea', 'node_modules']);

async function listNativeProjectFiles(): Promise<NativeProjectFile[]> {
  const nativeRoot = path.resolve(__dirname, 'native');
  const results: NativeProjectFile[] = [];

  async function walk(currentDir: string): Promise<void> {
    let entries;
    try {
      entries = await fs.readdir(currentDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.name.startsWith('.') || IGNORED_NATIVE_DIRS.has(entry.name)) continue;
      const resolved = path.resolve(currentDir, entry.name);
      if (!resolved.startsWith(nativeRoot + path.sep)) continue;
      if (entry.isDirectory()) {
        await walk(resolved);
      } else if (entry.isFile()) {
        const rel = path.relative(nativeRoot, resolved).split(path.sep).join('/');
        const stat = await fs.stat(resolved);
        if (stat.size > 512 * 1024) continue;
        const content = await fs.readFile(resolved, 'utf8');
        const category: NativeProjectFile['category'] = rel.startsWith('rust-linux/')
          ? 'rust-linux'
          : rel.startsWith('android/')
            ? 'android'
            : 'docs';
        results.push({ path: rel, category, bytes: stat.size, content });
      }
    }
  }

  await walk(nativeRoot);
  results.sort((a, b) => a.path.localeCompare(b.path));
  return results;
}

function cleanupSessionTimers(s: BondingSession) {
  if (s.telemetryTimer) {
    clearInterval(s.telemetryTimer);
    s.telemetryTimer = null;
  }
}

function pruneIdleSessions() {
  const now = Date.now();
  for (const [cid, s] of sessions.entries()) {
    if (now - s.lastActivityAt > SESSION_TTL_MS) {
      cleanupSessionTimers(s);
      for (const set of s.sockets.values()) {
        for (const ws of set) {
          try {
            ws.close(1000, 'Session expired');
          } catch {
            // ignore
          }
        }
      }
      tunnelLeaseAllocator.release(cid);
      sessions.delete(cid);
    }
  }
  // Evict oldest if over capacity
  if (sessions.size >= MAX_SESSIONS) {
    let oldestCid: string | null = null;
    let oldestTime = Infinity;
    for (const [cid, s] of sessions.entries()) {
      if (s.lastActivityAt < oldestTime) {
        oldestTime = s.lastActivityAt;
        oldestCid = cid;
      }
    }
    if (oldestCid) {
      const oldest = sessions.get(oldestCid);
      if (oldest) cleanupSessionTimers(oldest);
      tunnelLeaseAllocator.release(oldestCid);
      sessions.delete(oldestCid);
    }
  }
}

function createSession(initialIp: string): BondingSession {
  pruneIdleSessions();
  const cid = crypto.randomBytes(8).toString('hex');
  const token = crypto.randomBytes(32).toString('hex');
  const tunnelLease = tunnelLeaseAllocator.allocate(cid);
  const now = Date.now();

  const observedIps = new Map<string, ObservedIpRecord>();
  observedIps.set(initialIp, {
    ip: initialIp,
    firstSeenAt: now,
    lastSeenAt: now,
    lastPathSlot: PathSlot.HTTP_FETCH,
    frames: 0,
  });

  const session: BondingSession = {
    cid,
    token,
    tunnelLease,
    createdAt: now,
    lastActivityAt: now,
    observedIps,
    pathStats: {
      [PathSlot.WS_PRIMARY]: { framesReceived: 0, bytesReceived: 0, crcErrors: 0, lastSeenAt: 0, wsConnected: false },
      [PathSlot.HTTP_FETCH]: { framesReceived: 0, bytesReceived: 0, crcErrors: 0, lastSeenAt: now, wsConnected: false },
      [PathSlot.WS_SECONDARY]: { framesReceived: 0, bytesReceived: 0, crcErrors: 0, lastSeenAt: 0, wsConnected: false },
    },
    streams: new Map(),
    datagrams: [],
    sockets: new Map([
      [PathSlot.WS_PRIMARY, new Set()],
      [PathSlot.WS_SECONDARY, new Set()],
    ]),
    socketMeta: new Map(),
    udpPeers: new Map(),
    p384: null,
    totalFrames: 0,
    totalBytes: 0,
    totalFecRecovered: 0,
    totalDuplicatesDeduped: 0,
    totalReplaysRejected: 0,
    seenFrameKeys: new Set(),
    seenTunnelPacketKeys: new Set(),
    recentIngestWindow: [],
    highestSeqByStream: new Map(),
    lastMeasuredRttMs: 25,
    lastTelemetryBroadcastAt: 0,
    lastTelemetryKey: '',
    telemetryTimer: null,
  };

  sessions.set(cid, session);
  return session;
}

function authenticateRequest(req: express.Request): BondingSession | null {
  const cid = String(req.headers['x-strata-cid'] || '').toLowerCase();
  if (!/^[0-9a-f]{16}$/.test(cid)) return null;
  const session = sessions.get(cid);
  if (!session) return null;

  const authHeader = String(req.headers.authorization || '');
  const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
  if (!bearer || !safeTokenEquals(bearer, session.token)) return null;

  session.lastActivityAt = Date.now();
  return session;
}

/** Fleet administration is a separate authority from ordinary session authentication. */
function authenticateFleetAdmin(
  req: express.Request,
  res: express.Response,
  operation: string
): boolean {
  const configured = (process.env.STRATA_FLEET_ADMIN_TOKEN || '').trim();
  const header = req.headers['x-strata-fleet-admin-token'];
  const presented = typeof header === 'string' ? header : '';
  if (verifyFleetAdminToken(presented, configured)) return true;

  const reason = configured.length >= 32 ? 'missing_or_invalid_admin_token' : 'admin_token_not_configured';
  auditLedger.append('FLEET_ADMIN_AUTH_REJECTED', req.ip || 'unknown', null, {
    operation,
    reason,
  });
  res.setHeader('Cache-Control', 'no-store');
  res.status(configured.length >= 32 ? 403 : 503).json({
    error: configured.length >= 32
      ? 'Fleet administrator authorization required.'
      : 'Fleet administration is disabled until STRATA_FLEET_ADMIN_TOKEN is configured with at least 32 characters.',
  });
  return false;
}

function recordIpObservation(session: BondingSession, ip: string, pathSlot: number) {
  const now = Date.now();
  const existing = session.observedIps.get(ip);
  if (existing) {
    existing.lastSeenAt = now;
    existing.lastPathSlot = pathSlot;
    existing.frames += 1;
  } else {
    session.observedIps.set(ip, {
      ip,
      firstSeenAt: now,
      lastSeenAt: now,
      lastPathSlot: pathSlot,
      frames: 1,
    });
  }
}

function getOrCreateStream(session: BondingSession, streamId: number): StreamAssembler {
  let stream = session.streams.get(streamId);
  if (!stream) {
    // Keep bounded stream history per session while protecting active persistent semantic streams (2..9)
    if (session.streams.size >= 16) {
      let evictKey: number | undefined;
      for (const [k, s] of session.streams.entries()) {
        if (s.kind !== 'semantic-stream') {
          evictKey = k;
          break;
        }
      }
      if (evictKey !== undefined) {
        session.streams.delete(evictKey);
      }
    }
    const inferredKind: StreamAssembler['kind'] =
      streamId === 1
        ? 'datagram'
        : isReservedSemanticStreamId(streamId)
          ? 'semantic-stream'
          : 'file';
    stream = {
      streamId,
      kind: inferredKind,
      fileName: inferredKind === 'semantic-stream' ? `semantic-${streamId}.sl` : `stream-${streamId}.bin`,
      mimeType: 'application/octet-stream',
      expectedChunks: 0,
      expectedBytes: 0,
      clientSha256: '',
      createdAt: Date.now(),
      chunks: new Map(),
      fecBlocks: new Map(),
      framesReceived: 0,
      duplicatesIgnored: 0,
      fecRecoveredShards: 0,
      pathDistribution: { 0: 0, 1: 0, 2: 0 },
      finalizedBuffer: null,
      serverSha256: null,
      verified: null,
      semanticBytesInWindow: 0,
      semanticMeta: new Map(),
      latestKeyframe: null,
      lastPliAtMs: 0,
      pliCount: 0,
    };
    session.streams.set(streamId, stream);
  }
  return stream;
}

interface IngestResult {
  ok: boolean;
  error?: string;
  cid?: string;
  streamId?: number;
  globalSeq?: number;
  pathSlot?: number;
  duplicate?: boolean;
  replayed?: boolean;
  fecRecoveredSeq?: number | null;
  streamChunksReceived?: number;
  streamFecRecoveredShards?: number;
  streamDuplicatesIgnored?: number;
  sessionTotalFecRecovered?: number;
  sessionTotalDuplicatesDeduped?: number;
  clientIp?: string;
  serverTimeMs?: number;
}

function broadcastJsonToSessionSockets(session: BondingSession, payload: unknown) {
  const encoded = JSON.stringify(payload);
  for (const set of session.sockets.values()) {
    for (const ws of set) {
      if (ws.readyState === WebSocket.OPEN) {
        try {
          ws.send(encoded);
        } catch {
          // ignore closed socket race
        }
      }
    }
  }
}

function ingestBinaryFrame(
  session: BondingSession,
  raw: Uint8Array,
  overridePathSlot: number | null,
  clientIp: string
): IngestResult {
  if (raw.byteLength < STRATA_HEADER_SIZE) {
    return { ok: false, error: 'Frame shorter than 36-byte STRATA header' };
  }

  const decoded = decodeStrataFrame(raw);
  if (!decoded) {
    return { ok: false, error: 'Invalid STRATA magic header' };
  }

  const { frame, crcValid } = decoded;
  const pathSlot = overridePathSlot !== null ? overridePathSlot : frame.pathSlot;
  const pStats = session.pathStats[pathSlot] ?? session.pathStats[PathSlot.HTTP_FETCH];

  if (!crcValid) {
    pStats.crcErrors += 1;
    recordSessionIngestSample(session, {
      at: Date.now(),
      bytes: raw.byteLength,
      fecRecovered: false,
      crcError: true,
      gapEstimated: 0,
    });
    return { ok: false, error: 'CRC-32 integrity check failed' };
  }

  if (frame.cidHex !== session.cid) {
    return { ok: false, error: 'Connection ID mismatch' };
  }

  const now = Date.now();
  session.lastActivityAt = now;
  session.totalFrames += 1;
  session.totalBytes += raw.byteLength;
  pStats.framesReceived += 1;
  pStats.bytesReceived += raw.byteLength;
  pStats.lastSeenAt = now;

  recordIpObservation(session, clientIp, pathSlot);

  // Real anti-replay check: reject identical (streamId, globalSeq, type, pathSlot) replays
  // while permitting legitimate cross-path MIRROR_DUP frames arriving on a different pathSlot.
  const replayKey = `${frame.streamId}:${frame.globalSeq}:${frame.type}:${pathSlot}`;
  if (session.seenFrameKeys.has(replayKey)) {
    session.totalReplaysRejected += 1;
    return {
      ok: false,
      replayed: true,
      error: `Replay rejected for stream ${frame.streamId} seq #${frame.globalSeq} on path ${pathSlot}`,
      cid: session.cid,
      streamId: frame.streamId,
      globalSeq: frame.globalSeq,
      pathSlot,
      clientIp,
      serverTimeMs: now,
    };
  }
  while (session.seenFrameKeys.size >= SESSION_MAX_SEEN_FRAME_KEYS) {
    // Strictly bounded sliding window eviction (<= 12,000 keys)
    const firstKey = session.seenFrameKeys.values().next().value;
    if (firstKey === undefined) break;
    session.seenFrameKeys.delete(firstKey);
  }
  session.seenFrameKeys.add(replayKey);

  // Handle lightweight timing probe frame
  if (frame.type === FrameType.PROBE) {
    return {
      ok: true,
      cid: session.cid,
      streamId: frame.streamId,
      globalSeq: frame.globalSeq,
      pathSlot,
      duplicate: false,
      fecRecoveredSeq: null,
      clientIp,
      serverTimeMs: now,
    };
  }

  const stream = getOrCreateStream(session, frame.streamId);
  stream.framesReceived += 1;
  stream.pathDistribution[pathSlot] = (stream.pathDistribution[pathSlot] || 0) + 1;

  let duplicate = false;
  let fecRecoveredSeq: number | null = null;
  let gapEstimated = 0;

  if (frame.type === FrameType.DATA || frame.type === FrameType.MIRROR_DUP) {
    // Only non-semantic streams enforce the fixed MAX_CHUNKS_PER_STREAM = 1200 hard cap.
    // Persistent semantic streams use the bounded 256-frame / 4 MB keyframe-pinned sliding window.
    if (
      stream.kind !== 'semantic-stream' &&
      stream.chunks.size >= MAX_CHUNKS_PER_STREAM &&
      !stream.chunks.has(frame.globalSeq)
    ) {
      return { ok: false, error: 'Stream chunk limit exceeded' };
    }

    if (stream.chunks.has(frame.globalSeq)) {
      duplicate = true;
      stream.duplicatesIgnored += 1;
      session.totalDuplicatesDeduped += 1;
    } else {
      const prevHigh = session.highestSeqByStream.get(frame.streamId);
      if (prevHigh !== undefined && frame.globalSeq > prevHigh + 1) {
        // Count small forward sequence gaps (clamped to prevent skew on stream restarts)
        const jump = frame.globalSeq - prevHigh - 1;
        if (jump <= 8) gapEstimated = jump;
      }
      if (prevHigh === undefined || frame.globalSeq > prevHigh) {
        session.highestSeqByStream.set(frame.streamId, frame.globalSeq);
      }

      const exactBytes = frame.payload.slice(0, frame.originalLen);

      if (stream.kind === 'semantic-stream') {
        storeSemanticFrame(
          session,
          stream,
          frame.globalSeq,
          exactBytes,
          pathSlot,
          false,
          now,
          frame.flags
        );
      } else {
        stream.chunks.set(frame.globalSeq, exactBytes);

        // If this is a live datagram stream (streamId === 1), decode UTF-8 payload & broadcast live receipt
        if (stream.kind === 'datagram') {
          const text = Buffer.from(exactBytes).toString('utf8').slice(0, 512);
          const ev: BondedDatagramEvent = {
            seq: frame.globalSeq,
            streamId: frame.streamId,
            pathSlot,
            bytes: exactBytes.byteLength,
            text,
            recoveredByFec: false,
            clientIp,
            receivedAt: now,
          };
          session.datagrams.unshift(ev);
          if (session.datagrams.length > 40) session.datagrams.pop();
          broadcastJsonToSessionSockets(session, { kind: 'datagram', event: ev });
        }
      }
    }

    // Register shard in FEC block if FEC is enabled (fecK >= 2)
    if (frame.fecK >= 2 && frame.fecK <= 16 && frame.shardIndex < frame.fecK) {
      const derivedBaseSeq = frame.globalSeq - frame.shardIndex;
      let block = stream.fecBlocks.get(frame.blockId);
      if (!block) {
        block = {
          k: frame.fecK,
          baseSeq: derivedBaseSeq,
          dataShards: new Map(),
          parity: null,
          reconstructed: false,
        };
        stream.fecBlocks.set(frame.blockId, block);
      } else {
        // Always prefer baseSeq derived from a real data shard over parityFrame.globalSeq
        block.baseSeq = derivedBaseSeq;
      }
      if (!block.dataShards.has(frame.shardIndex)) {
        block.dataShards.set(frame.shardIndex, {
          originalLen: frame.originalLen,
          data: frame.payload.slice(0, frame.originalLen),
        });
      }
      fecRecoveredSeq = attemptBlockRecovery(session, stream, block, pathSlot, clientIp, now);
      evictSemanticFecBlocks(stream);
    }
  } else if (frame.type === FrameType.FEC_PARITY) {
    if (frame.fecK >= 2 && frame.fecK <= 16) {
      let block = stream.fecBlocks.get(frame.blockId);
      if (!block) {
        block = {
          k: frame.fecK,
          // Temporary fallback until a data shard arrives and confirms baseSeq = globalSeq - shardIndex
          baseSeq: frame.globalSeq,
          dataShards: new Map(),
          parity: null,
          reconstructed: false,
        };
        stream.fecBlocks.set(frame.blockId, block);
      }
      block.parity = frame.payload;
      fecRecoveredSeq = attemptBlockRecovery(session, stream, block, pathSlot, clientIp, now);
      evictSemanticFecBlocks(stream);
    }
  }

  recordSessionIngestSample(session, {
    at: now,
    bytes: raw.byteLength,
    fecRecovered: fecRecoveredSeq !== null,
    crcError: false,
    gapEstimated: fecRecoveredSeq !== null ? 0 : gapEstimated,
  });

  if (fecRecoveredSeq !== null || gapEstimated > 0) {
    broadcastSessionTelemetry(session, false);
  }

  return {
    ok: true,
    cid: session.cid,
    streamId: frame.streamId,
    globalSeq: frame.globalSeq,
    pathSlot,
    duplicate,
    fecRecoveredSeq,
    streamChunksReceived: stream.chunks.size,
    streamFecRecoveredShards: stream.fecRecoveredShards,
    streamDuplicatesIgnored: stream.duplicatesIgnored,
    sessionTotalFecRecovered: session.totalFecRecovered,
    sessionTotalDuplicatesDeduped: session.totalDuplicatesDeduped,
    clientIp,
    serverTimeMs: now,
  };
}

function attemptBlockRecovery(
  session: BondingSession,
  stream: StreamAssembler,
  block: FecBlockState,
  pathSlot: number,
  clientIp: string,
  now: number
): number | null {
  if (block.reconstructed) return null;
  const recovered = tryReconstructMissingShard(block.k, block.dataShards, block.parity);
  if (!recovered) return null;

  const missingSeq = block.baseSeq + recovered.shardIndex;
  block.reconstructed = true;
  block.dataShards.set(recovered.shardIndex, {
    originalLen: recovered.data.byteLength,
    data: recovered.data,
  });

  if (!stream.chunks.has(missingSeq)) {
    stream.fecRecoveredShards += 1;
    session.totalFecRecovered += 1;

    if (stream.kind === 'semantic-stream') {
      storeSemanticFrame(
        session,
        stream,
        missingSeq,
        recovered.data,
        pathSlot,
        true,
        now,
        0
      );
      return missingSeq;
    }

    stream.chunks.set(missingSeq, recovered.data);

    if (stream.kind === 'datagram') {
      const text = Buffer.from(recovered.data).toString('utf8').slice(0, 512);
      const ev: BondedDatagramEvent = {
        seq: missingSeq,
        streamId: stream.streamId,
        pathSlot,
        bytes: recovered.data.byteLength,
        text,
        recoveredByFec: true,
        clientIp,
        receivedAt: now,
      };
      session.datagrams.unshift(ev);
      if (session.datagrams.length > 40) session.datagrams.pop();
      broadcastJsonToSessionSockets(session, { kind: 'datagram', event: ev });
    }
    return missingSeq;
  }
  return null;
}

function serializeSessionState(session: BondingSession) {
  const telemetry = computeSessionTelemetry(session);
  return {
    cid: session.cid,
    network: {
      ...session.tunnelLease,
      leaseExpiresAt: session.lastActivityAt + SESSION_TTL_MS,
    },
    contractVersion: CONTRACT_VERSION,
    createdAt: session.createdAt,
    lastActivityAt: session.lastActivityAt,
    totalFrames: session.totalFrames,
    totalBytes: session.totalBytes,
    totalFecRecovered: session.totalFecRecovered,
    totalDuplicatesDeduped: session.totalDuplicatesDeduped,
    totalReplaysRejected: session.totalReplaysRejected,
    telemetry,
    recommendedQuantizationBits: telemetry.recommendedQuantizationBits,
    observedIps: Array.from(session.observedIps.values()),
    pathStats: session.pathStats,
    datagrams: session.datagrams.slice(0, 25),
    streams: Array.from(session.streams.values())
      .filter((s) => s.kind !== 'datagram')
      .map((s) => ({
        streamId: s.streamId,
        kind: s.kind,
        fileName: s.fileName,
        mimeType: s.mimeType,
        expectedChunks: s.expectedChunks,
        expectedBytes: s.expectedBytes,
        chunksReceived: s.chunks.size,
        framesReceived: s.framesReceived,
        duplicatesIgnored: s.duplicatesIgnored,
        fecRecoveredShards: s.fecRecoveredShards,
        pathDistribution: s.pathDistribution,
        clientSha256: s.clientSha256,
        serverSha256: s.serverSha256,
        verified: s.verified,
        downloadReady: s.finalizedBuffer !== null,
        windowBytes: s.kind === 'semantic-stream' ? s.semanticBytesInWindow : undefined,
        pinnedKeyframeSeq: s.latestKeyframe?.seq ?? null,
        fecBlocksActive: s.fecBlocks.size,
        pliCount: s.pliCount,
      })),
  };
}

export interface StartServerOptions {
  port?: number;
  udpPort?: number;
  enableVite?: boolean;
}

export interface StartServerHandle {
  server: http.Server;
  udpServer: dgram.Socket;
  port: number;
  udpPort: number;
  close: () => Promise<void>;
}

export async function startServer(options: StartServerOptions = {}): Promise<StartServerHandle> {
  const bindPort = options.port !== undefined ? options.port : PORT;
  const bindUdpPort = options.udpPort !== undefined ? options.udpPort : UDP_PORT;
  const enableVite = options.enableVite !== undefined ? options.enableVite : true;
  let gatewayIpc: GatewayIpcClient | null = null;

  const app = express();
  app.set('trust proxy', 1);

  // Optional strict CORS allowlist (STRATA_CORS_ORIGIN=https://app1.example,https://app2.example)
  // Never emits wildcard `*` on authenticated endpoints.
  const allowedCorsOrigins = new Set(
    String(process.env.STRATA_CORS_ORIGIN || '')
      .split(',')
      .map((s) => s.trim())
      .filter((s) => s.length > 0 && s !== '*')
  );
  if (allowedCorsOrigins.size > 0) {
    app.use((req, res, next) => {
      const origin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
      if (origin && allowedCorsOrigins.has(origin)) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Vary', 'Origin');
        res.setHeader(
          'Access-Control-Allow-Headers',
          'Content-Type, Authorization, x-strata-cid, x-strata-device-key, x-strata-fleet-admin-token'
        );
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
        if (req.method === 'OPTIONS') {
          res.status(204).end();
          return;
        }
      }
      next();
    });
  }

  // ASD Essential Eight / ISM Security Headers (iframe-compatible: omits X-Frame-Options)
  app.use((req, res, next) => {
    const isProd = process.env.NODE_ENV === 'production';
    const scriptSrc = isProd ? "'self'" : "'self' 'unsafe-inline' 'unsafe-eval'";
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'self'; script-src ${scriptSrc} https://apis.google.com https://www.gstatic.com; frame-src 'self' https://*.firebaseapp.com https://accounts.google.com; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob: https://lh3.googleusercontent.com; connect-src 'self' ws: wss: https:; object-src 'none'; base-uri 'self'; form-action 'self'`
    );
    res.setHeader(
      'Permissions-Policy',
      'camera=(), geolocation=(), payment=(), usb=(), publickey-credentials-create=(self), publickey-credentials-get=(self)'
    );
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (req.secure || req.headers['x-forwarded-proto'] === 'https') {
      res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    }
    next();
  });

  const server = http.createServer(app);
  const wss = new WebSocketServer({ noServer: true, maxPayload: 128 * 1024 });

  // Handle real WebSocket upgrades exclusively on /ws/strata (auth occurs in-band as first frame)
  server.on('upgrade', (req, socket, head) => {
    try {
      const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
      if (url.pathname !== '/ws/strata') {
        socket.destroy();
        return;
      }

      wss.handleUpgrade(req, socket, head, (ws) => {
        wss.emit('connection', ws, req);
      });
    } catch {
      socket.destroy();
    }
  });

  wss.on('connection', (ws: WebSocket, req: http.IncomingMessage) => {
    const clientIp = getClientIp(req);
    let boundSession: BondingSession | null = null;
    let boundPathSlot: number = PathSlot.WS_PRIMARY;

    // Close unauthenticated sockets quickly
    const authTimeout = setTimeout(() => {
      if (!boundSession && ws.readyState === WebSocket.OPEN) {
        ws.close(4001, 'Auth timeout');
      }
    }, 5000);

    ws.on('message', (data, isBinary) => {
      if (!boundSession) {
        if (isBinary) {
          ws.close(4001, 'Authenticate first');
          return;
        }
        try {
          const msg = JSON.parse(data.toString('utf8'));
          const cid = String(msg?.cid || '').toLowerCase();
          const token = String(msg?.token || '');
          const rawRole = msg?.role;
          const role: 'sender' | 'receiver' | 'duplex' =
            rawRole === 'sender' || rawRole === 'receiver' ? rawRole : 'duplex';
          const pathSlot =
            msg?.pathSlot === undefined && role === 'receiver'
              ? PathSlot.WS_PRIMARY
              : Number(msg?.pathSlot);
          if (
            (msg?.kind !== 'auth' && msg?.type !== 'auth') ||
            !/^[0-9a-f]{16}$/.test(cid) ||
            (pathSlot !== PathSlot.WS_PRIMARY && pathSlot !== PathSlot.WS_SECONDARY)
          ) {
            ws.close(4000, 'Invalid auth payload');
            return;
          }
          const session = sessions.get(cid);
          if (!session || !safeTokenEquals(token, session.token)) {
            ws.close(4003, 'Unauthorized');
            return;
          }

          let subscribeStreams: Set<number> | null = null;
          if (Array.isArray(msg?.subscribeStreams)) {
            const validIds = msg.subscribeStreams
              .map((v: unknown) => Number(v))
              .filter((id: number) => isReservedSemanticStreamId(id));
            subscribeStreams = new Set(validIds);
          }

          clearTimeout(authTimeout);
          boundSession = session;
          boundPathSlot = pathSlot;
          const slotSet = session.sockets.get(pathSlot) ?? new Set<WebSocket>();
          slotSet.add(ws);
          session.sockets.set(pathSlot, slotSet);
          session.socketMeta.set(ws, { pathSlot, role, subscribeStreams });
          session.pathStats[pathSlot].wsConnected = true;
          session.pathStats[pathSlot].lastSeenAt = Date.now();
          recordIpObservation(session, clientIp, pathSlot);

          ws.send(
            JSON.stringify({
              kind: 'connected',
              type: 'connected',
              contractVersion: CONTRACT_VERSION,
              cid: session.cid,
              pathSlot,
              role,
              clientIp,
              serverTimeMs: Date.now(),
            })
          );

          // Immediately bootstrap subscribed receivers with any cached pinned keyframe (0-RTT scene init)
          if (role === 'receiver' || subscribeStreams !== null) {
            for (const stream of session.streams.values()) {
              if (stream.kind !== 'semantic-stream' || !stream.latestKeyframe) continue;
              if (subscribeStreams && !subscribeStreams.has(stream.streamId)) continue;
              const kfMsg = buildSemanticFrameBroadcast(
                stream.streamId,
                stream.latestKeyframe.seq,
                stream.latestKeyframe.bytes,
                stream.latestKeyframe.magic,
                stream.latestKeyframe.pathSlot,
                stream.latestKeyframe.fecRecovered,
                stream.latestKeyframe.receivedAtMs,
                true
              );
              if (ws.readyState === WebSocket.OPEN) {
                ws.send(JSON.stringify(kfMsg));
              }
            }
          }

          ensureSessionTelemetryTimer(session);
          broadcastSessionTelemetry(session, true);
        } catch {
          ws.close(4000, 'Malformed auth frame');
        }
        return;
      }

      if (!isBinary) {
        // Post-auth JSON control plane (strictly validated; currently handles PLI & subscription updates)
        try {
          const msg = JSON.parse(data.toString('utf8'));
          const msgKind = msg?.type ?? msg?.kind;
          if (msgKind === 'pli') {
            // Enforce strict CID session isolation if a cid field is supplied
            if (typeof msg?.cid === 'string' && msg.cid.toLowerCase() !== boundSession.cid) {
              if (ws.readyState === WebSocket.OPEN) {
                ws.send(
                  JSON.stringify({
                    type: 'pli-ack',
                    kind: 'pli-ack',
                    contractVersion: CONTRACT_VERSION,
                    ok: false,
                    status: 403,
                    error: 'CID session isolation violation',
                  })
                );
              }
              return;
            }
            const streamId = Number(msg?.streamId);
            const outcome = handleAuthorizedPli(
              boundSession,
              streamId,
              msg?.reason,
              msg?.requestedAtMs,
              ws,
              {
                missingBaseSeq:
                  typeof msg?.missingBaseSeq === 'number' ? msg.missingBaseSeq : undefined,
                lastGoodSeq: typeof msg?.lastGoodSeq === 'number' ? msg.lastGoodSeq : undefined,
              }
            );
            if (ws.readyState === WebSocket.OPEN) {
              ws.send(
                JSON.stringify({
                  type: 'pli-ack',
                  kind: 'pli-ack',
                  contractVersion: CONTRACT_VERSION,
                  ok: outcome.ok,
                  status: outcome.status,
                  streamId,
                  error: outcome.error,
                  retryAfterMs: outcome.retryAfterMs,
                  forwardedCount: outcome.forwardedCount ?? 0,
                  replayedPinnedKeyframe: Boolean(outcome.pinnedKeyframe),
                })
              );
            }
          } else if (msgKind === 'subscribe' && Array.isArray(msg?.subscribeStreams)) {
            const validIds = msg.subscribeStreams
              .map((v: unknown) => Number(v))
              .filter((id: number) => isReservedSemanticStreamId(id));
            const existingMeta = boundSession.socketMeta.get(ws);
            if (existingMeta) {
              existingMeta.subscribeStreams = new Set(validIds);
            }
            for (const sid of validIds) {
              const stream = boundSession.streams.get(sid);
              if (stream?.kind === 'semantic-stream' && stream.latestKeyframe && ws.readyState === WebSocket.OPEN) {
                ws.send(
                  JSON.stringify(
                    buildSemanticFrameBroadcast(
                      stream.streamId,
                      stream.latestKeyframe.seq,
                      stream.latestKeyframe.bytes,
                      stream.latestKeyframe.magic,
                      stream.latestKeyframe.pathSlot,
                      stream.latestKeyframe.fecRecovered,
                      stream.latestKeyframe.receivedAtMs,
                      true
                    )
                  )
                );
              }
            }
          }
        } catch {
          // Ignore malformed post-auth control JSON
        }
        return;
      }

      const buf = Buffer.isBuffer(data)
        ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
        : new Uint8Array(data as ArrayBuffer);

      const res = ingestBinaryFrame(boundSession, buf, boundPathSlot, clientIp);
      if (ws.readyState === WebSocket.OPEN) {
        ws.send(JSON.stringify({ kind: 'ack', ...res }));
      }
    });

    ws.on('close', () => {
      clearTimeout(authTimeout);
      if (boundSession) {
        const slotSet = boundSession.sockets.get(boundPathSlot);
        slotSet?.delete(ws);
        boundSession.socketMeta.delete(ws);
        boundSession.pathStats[boundPathSlot].wsConnected = (slotSet?.size ?? 0) > 0;
        broadcastSessionTelemetry(boundSession, false);
      }
    });
  });

  // JSON parser for control-plane API routes
  const jsonParser = express.json({ limit: '64kb' });
  const rawBinaryParser = express.raw({ type: 'application/octet-stream', limit: '128kb' });

  // 1. Create a new live multi-path bonding session
  app.post('/api/strata/session', jsonParser, (req, res) => {
    const clientIp = getClientIp(req);
    const presentedKey =
      typeof req.headers['x-strata-device-key'] === 'string'
        ? req.headers['x-strata-device-key'].trim()
        : '';

    let authenticatedDevice: { deviceName: string; platform: string; keyPrefix: string } | null = null;
    if (deviceKeyRegistry.isEnforcementRequired() || presentedKey.length > 0) {
      const check = deviceKeyRegistry.verifyPresentedSecret(presentedKey);
      if (!check.valid || !check.entry) {
        auditLedger.append('DEVICE_KEY_REJECTED', clientIp, null, {
          reason: check.reason || 'Missing or invalid device key',
          enforcementRequired: deviceKeyRegistry.isEnforcementRequired(),
        });
        res.status(403).json({
          error: check.reason || 'Valid Strata device key required (X-Strata-Device-Key)',
        });
        return;
      }
      authenticatedDevice = {
        deviceName: check.entry.deviceName,
        platform: check.entry.platform,
        keyPrefix: check.entry.keyPrefix,
      };
      auditLedger.append('DEVICE_KEY_VERIFIED', clientIp, null, authenticatedDevice);
    }

    let session: BondingSession;
    try {
      session = createSession(clientIp);
    } catch (err) {
      res.status(503).json({
        error: err instanceof Error ? err.message : 'Unable to allocate tunnel IPv4 address',
      });
      return;
    }
    auditLedger.append('SESSION_CREATED', clientIp, session.cid, {
      activeSessions: sessions.size,
      authenticatedDevice: authenticatedDevice?.keyPrefix ?? 'anonymous',
    });
    res.json({
      cid: session.cid,
      token: session.token,
      clientIp,
      network: {
        ...session.tunnelLease,
        leaseExpiresAt: session.lastActivityAt + SESSION_TTL_MS,
        gatewayReady: gatewayIpc?.isConnected ?? false,
      },
      serverTimeMs: Date.now(),
      authenticatedDevice,
    });
  });

  // 2. Join an existing session (for real multi-device / Wi-Fi-to-5G phone handoff testing)
  app.post('/api/strata/session/join', jsonParser, (req, res) => {
    const cid = String(req.body?.cid || '').trim().toLowerCase();
    const token = String(req.body?.token || '').trim();
    if (!/^[0-9a-f]{16}$/.test(cid) || !token) {
      res.status(400).json({ error: 'Valid 16-hex CID and token required' });
      return;
    }
    const session = sessions.get(cid);
    if (!session || !safeTokenEquals(token, session.token)) {
      res.status(401).json({ error: 'Invalid session credentials' });
      return;
    }
    if (Date.now() - session.lastActivityAt > SESSION_TTL_MS) {
      cleanupSessionTimers(session);
      tunnelLeaseAllocator.release(cid);
      sessions.delete(cid);
      res.status(401).json({ error: 'Session expired; create a new session' });
      return;
    }
    const clientIp = getClientIp(req);
    session.lastActivityAt = Date.now();
    recordIpObservation(session, clientIp, PathSlot.HTTP_FETCH);
    res.json({
      cid: session.cid,
      clientIp,
      network: {
        ...session.tunnelLease,
        leaseExpiresAt: session.lastActivityAt + SESSION_TTL_MS,
        gatewayReady: gatewayIpc?.isConnected ?? false,
      },
      state: serializeSessionState(session),
    });
  });

  // 3. Gateway health is explicit; no synthetic success when the sidecar is absent.
  app.get('/api/strata/gateway/status', (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      connected: gatewayIpc?.isConnected ?? false,
      queuedPacketDrops: gatewayIpc?.droppedPackets ?? 0,
      tunnelIpv4: session.tunnelLease.tunnelIpv4,
      mtu: session.tunnelLease.mtu,
    });
  });

  // 4. Real RTT & Jitter Probe endpoint (no caching)
  app.get('/api/strata/probe/:pathSlot', (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const pathSlot = Number(req.params.pathSlot);
    if (![0, 1, 2].includes(pathSlot)) {
      res.status(400).json({ error: 'Invalid path slot' });
      return;
    }
    const clientIp = getClientIp(req);
    recordIpObservation(session, clientIp, pathSlot);
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.json({
      ok: true,
      pathSlot,
      clientIp,
      serverTimeMs: Date.now(),
    });
  });

  // 4. Real HTTP Binary Subflow Ingest
  app.post('/api/strata/ingest/:pathSlot', rawBinaryParser, (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const pathSlot = Number(req.params.pathSlot);
    if (![0, 1, 2].includes(pathSlot)) {
      res.status(400).json({ error: 'Invalid path slot' });
      return;
    }
    if (!Buffer.isBuffer(req.body)) {
      res.status(400).json({ error: 'Expected application/octet-stream binary STRATA frame' });
      return;
    }

    const clientIp = getClientIp(req);
    const bytes = new Uint8Array(req.body.buffer, req.body.byteOffset, req.body.byteLength);
    const result = ingestBinaryFrame(session, bytes, pathSlot, clientIp);
    if (!result.ok) {
      res.status(result.replayed ? 409 : 400).json(result);
      return;
    }
    res.json(result);
  });

  // 5. Initialize a real bonded file, audio, or persistent semantic stream (Contract v1.1.0)
  app.post('/api/strata/stream/init', jsonParser, (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }

    const streamId = Number(req.body?.streamId);
    const requestedKind = req.body?.kind;
    const isSemantic = requestedKind === 'semantic-stream';
    const expectedChunks = req.body?.expectedChunks === undefined ? 0 : Number(req.body?.expectedChunks);
    const expectedBytes = req.body?.expectedBytes === undefined ? 0 : Number(req.body?.expectedBytes);
    const fileName = sanitizeFileName(
      String(req.body?.fileName || (isSemantic ? `semantic-${streamId}.sl` : 'payload.bin'))
    );
    const mimeType = String(req.body?.mimeType || 'application/octet-stream').slice(0, 80);
    const clientSha256 = String(req.body?.clientSha256 || '').toLowerCase();

    if (isSemantic) {
      if (
        !isReservedSemanticStreamId(streamId) ||
        !Number.isInteger(expectedChunks) ||
        expectedChunks !== 0 ||
        !Number.isFinite(expectedBytes) ||
        expectedBytes !== 0
      ) {
        res.status(400).json({
          error:
            'semantic-stream requires reserved streamId in 2..9 with expectedChunks=0 and expectedBytes=0',
        });
        return;
      }

      const stream = getOrCreateStream(session, streamId);
      stream.kind = 'semantic-stream';
      stream.fileName = fileName;
      stream.mimeType = mimeType;
      stream.expectedChunks = 0;
      stream.expectedBytes = 0;
      stream.clientSha256 = '';
      stream.chunks.clear();
      stream.semanticMeta.clear();
      stream.semanticBytesInWindow = 0;
      stream.latestKeyframe = null;
      stream.fecBlocks.clear();
      stream.finalizedBuffer = null;
      stream.serverSha256 = null;
      stream.verified = null;

      res.json({
        ok: true,
        contractVersion: CONTRACT_VERSION,
        kind: 'semantic-stream',
        streamId,
        fileName,
        expectedChunks: 0,
        expectedBytes: 0,
        maxWindowFrames: SEMANTIC_WINDOW_MAX_FRAMES,
        maxWindowBytes: SEMANTIC_WINDOW_MAX_BYTES,
      });
      return;
    }

    const kind: 'audio' | 'file' = requestedKind === 'audio' ? 'audio' : 'file';

    if (
      !Number.isInteger(streamId) ||
      streamId < BULK_STREAM_ID_MIN ||
      !Number.isInteger(expectedChunks) ||
      expectedChunks < 1 ||
      expectedChunks > MAX_CHUNKS_PER_STREAM ||
      !Number.isFinite(expectedBytes) ||
      expectedBytes < 1 ||
      expectedBytes > MAX_TRANSFER_BYTES
    ) {
      res.status(400).json({
        error:
          'Invalid stream metadata: file/audio requires streamId >= 10 (streams 2..9 are reserved for semantic-stream) and <= 12 MB / 1200 chunks',
      });
      return;
    }

    const stream = getOrCreateStream(session, streamId);
    stream.kind = kind;
    stream.fileName = fileName;
    stream.mimeType = mimeType;
    stream.expectedChunks = expectedChunks;
    stream.expectedBytes = expectedBytes;
    stream.clientSha256 = /^[0-9a-f]{64}$/.test(clientSha256) ? clientSha256 : '';
    stream.chunks.clear();
    stream.fecBlocks.clear();
    stream.framesReceived = 0;
    stream.duplicatesIgnored = 0;
    stream.fecRecoveredShards = 0;
    stream.pathDistribution = { 0: 0, 1: 0, 2: 0 };
    stream.finalizedBuffer = null;
    stream.serverSha256 = null;
    stream.verified = null;

    res.json({ ok: true, kind, streamId, fileName, expectedChunks, expectedBytes });
  });

  // 5b. Authenticated cursor pull fallback for persistent semantic streams (Contract v1.1.0)
  app.get('/api/strata/stream/:streamId/frames', (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const streamId = Number(req.params.streamId);
    if (!isReservedSemanticStreamId(streamId)) {
      res.status(400).json({ error: 'streamId must be in reserved semantic range 2..9' });
      return;
    }
    const afterSeqRaw = req.query.afterSeq;
    const afterSeq =
      afterSeqRaw !== undefined && afterSeqRaw !== '' ? Number(afterSeqRaw) : -1;
    if (!Number.isFinite(afterSeq)) {
      res.status(400).json({ error: 'Invalid afterSeq cursor' });
      return;
    }

    const stream = session.streams.get(streamId);
    if (!stream || stream.kind !== 'semantic-stream') {
      res.status(404).json({ error: 'Semantic stream not initialized' });
      return;
    }

    const frames: SemanticFrameBroadcast[] = [];
    for (const [seq, bytes] of stream.chunks.entries()) {
      if (seq <= afterSeq) continue;
      const meta = stream.semanticMeta.get(seq);
      frames.push(
        buildSemanticFrameBroadcast(
          streamId,
          seq,
          bytes,
          meta?.magic ?? detectSemanticMagic(bytes) ?? 'RAW',
          meta?.pathSlot ?? 0,
          meta?.fecRecovered ?? false,
          meta?.receivedAtMs ?? stream.createdAt,
          false
        )
      );
    }

    const pinnedKeyframe = stream.latestKeyframe
      ? buildSemanticFrameBroadcast(
          streamId,
          stream.latestKeyframe.seq,
          stream.latestKeyframe.bytes,
          stream.latestKeyframe.magic,
          stream.latestKeyframe.pathSlot,
          stream.latestKeyframe.fecRecovered,
          stream.latestKeyframe.receivedAtMs,
          true
        )
      : null;

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      ok: true,
      contractVersion: CONTRACT_VERSION,
      streamId,
      windowSize: stream.chunks.size,
      windowBytes: stream.semanticBytesInWindow,
      fecBlocksActive: stream.fecBlocks.size,
      pinnedKeyframe,
      frames,
    });
  });

  // 5c. Authenticated HTTP PLI (Picture Loss Indication) request with 500 ms rate limiting
  app.post('/api/strata/stream/:streamId/pli', jsonParser, (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const streamId = Number(req.params.streamId);
    const outcome = handleAuthorizedPli(
      session,
      streamId,
      req.body?.reason,
      req.body?.requestedAtMs,
      null,
      {
        missingBaseSeq:
          typeof req.body?.missingBaseSeq === 'number' ? req.body.missingBaseSeq : undefined,
        lastGoodSeq: typeof req.body?.lastGoodSeq === 'number' ? req.body.lastGoodSeq : undefined,
      }
    );
    if (!outcome.ok) {
      res.status(outcome.status).json({
        ok: false,
        contractVersion: CONTRACT_VERSION,
        error: outcome.error,
        retryAfterMs: outcome.retryAfterMs,
      });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      ok: true,
      contractVersion: CONTRACT_VERSION,
      streamId,
      forwardedCount: outcome.forwardedCount ?? 0,
      pinnedKeyframe: outcome.pinnedKeyframe ?? null,
    });
  });

  // 6. Finalize & cryptographically verify real reassembled payload on server
  app.post('/api/strata/stream/:streamId/finalize', jsonParser, (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const streamId = Number(req.params.streamId);
    const stream = session.streams.get(streamId);
    if (!stream) {
      res.status(404).json({ error: 'Stream not found' });
      return;
    }

    const missingSeqs: number[] = [];
    const orderedBuffers: Buffer[] = [];
    for (let seq = 0; seq < stream.expectedChunks; seq++) {
      const chunk = stream.chunks.get(seq);
      if (!chunk) {
        missingSeqs.push(seq);
      } else {
        orderedBuffers.push(Buffer.from(chunk));
      }
    }

    if (missingSeqs.length > 0) {
      stream.verified = false;
      res.json({
        ok: false,
        verified: false,
        streamId,
        fileName: stream.fileName,
        chunksReceived: stream.chunks.size,
        expectedChunks: stream.expectedChunks,
        fecRecoveredShards: stream.fecRecoveredShards,
        duplicatesIgnored: stream.duplicatesIgnored,
        missingSeqs: missingSeqs.slice(0, 32),
        pathDistribution: stream.pathDistribution,
      });
      return;
    }

    const combined = Buffer.concat(orderedBuffers);
    const serverSha256 = crypto.createHash('sha256').update(combined).digest('hex');
    const bytesMatch = stream.expectedBytes > 0 ? combined.byteLength === stream.expectedBytes : true;
    const hashMatch = stream.clientSha256 ? serverSha256 === stream.clientSha256 : true;
    const verified = bytesMatch && hashMatch;

    stream.finalizedBuffer = combined;
    stream.serverSha256 = serverSha256;
    stream.verified = verified;

    res.json({
      ok: true,
      verified,
      streamId,
      fileName: stream.fileName,
      expectedBytes: stream.expectedBytes,
      reconstructedBytes: combined.byteLength,
      totalBytes: combined.byteLength,
      chunksReceived: stream.chunks.size,
      expectedChunks: stream.expectedChunks,
      fecRecoveredShards: stream.fecRecoveredShards,
      duplicatesIgnored: stream.duplicatesIgnored,
      clientSha256: stream.clientSha256,
      serverSha256,
      pathDistribution: stream.pathDistribution,
    });
  });

  // 7. Download the actual server-reconstructed file to prove bit-exact delivery
  app.get('/api/strata/stream/:streamId/download', (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const streamId = Number(req.params.streamId);
    const stream = session.streams.get(streamId);
    if (!stream || !stream.finalizedBuffer) {
      res.status(404).json({ error: 'Reconstructed file not ready' });
      return;
    }

    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${sanitizeFileName(stream.fileName)}"`);
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.send(stream.finalizedBuffer);
  });

  // 8. Fetch real server-authoritative session state
  app.get('/api/strata/session/state', (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json(serializeSessionState(session));
  });

  // 9. Real Server Runtime Self-Introspection (authenticated, safe non-secret host & transport state)
  app.get('/api/strata/introspect', (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }

    const mem = process.memoryUsage();
    const rawIfaces = os.networkInterfaces();
    const networkInterfaces: Array<{ name: string; family: string; internal: boolean }> = [];
    for (const [name, entries] of Object.entries(rawIfaces)) {
      if (!entries) continue;
      for (const entry of entries) {
        networkInterfaces.push({
          name,
          family: String(entry.family),
          internal: Boolean(entry.internal),
        });
      }
    }

    let totalOpenWsSockets = 0;
    for (const s of sessions.values()) {
      for (const set of s.sockets.values()) {
        for (const ws of set) {
          if (ws.readyState === WebSocket.OPEN) totalOpenWsSockets += 1;
        }
      }
    }

    const telemetry = computeSessionTelemetry(session);

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      contractVersion: CONTRACT_VERSION,
      nodeVersion: process.version,
      platform: process.platform,
      arch: process.arch,
      uptimeSec: Math.round(process.uptime()),
      memoryRssMb: Math.round((mem.rss / (1024 * 1024)) * 10) / 10,
      heapUsedMb: Math.round((mem.heapUsed / (1024 * 1024)) * 10) / 10,
      activeSessions: sessions.size,
      maxSessions: MAX_SESSIONS,
      sessionTtlMinutes: Math.round(SESSION_TTL_MS / 60000),
      maxTransferBytes: MAX_TRANSFER_BYTES,
      maxChunksPerStream: MAX_CHUNKS_PER_STREAM,
      wireHeaderBytes: STRATA_HEADER_SIZE,
      wireVersion: 1,
      totalOpenWsSockets,
      udpIngressPort: activeUdpPort,
      udpActive,
      aeadCipher: 'AES-256-GCM (ECDH P-384 + ECDSA P-384 + HKDF-SHA-384)',
      mode: telemetry.mode,
      estimatedLossPct: telemetry.estimatedLossPct,
      rttMs: telemetry.rttMs,
      throughputKbps: telemetry.throughputKbps,
      activePaths: telemetry.activePaths,
      recommendedQuantizationBits: telemetry.recommendedQuantizationBits,
      networkInterfaces,
      registeredTransports: [
        'WebSocket Binary /ws/strata (Path 0 & Path 2)',
        'HTTP Binary Ingest /api/strata/ingest/:pathSlot (Path 1)',
        'Timing Probe /api/strata/probe/:pathSlot',
        udpActive
          ? `Authenticated UDP Dual-Link Ingress udp://0.0.0.0:${UDP_PORT} (HMAC-SHA-256 + STRA v1)`
          : `Authenticated UDP Ingress configured on port ${UDP_PORT} (standby)`,
      ],
      limitations: [
        {
          id: 'single-erasure-xor',
          scope: 'FEC Codec (src/protocol/fec.ts)',
          constraint: 'Systematic XOR parity recovers at most 1 lost shard per k-shard block.',
          impact: 'If 2+ shards vanish inside the same block, finalization reports missing sequences.',
          mitigation: 'Lower k (e.g. k=2) or switch to Mirror 2x on unstable paths; upgrade to GF(2^8) Reed-Solomon for multi-erasure bursts.',
        },
        {
          id: 'cloud-http-proxy-udp',
          scope: 'Concentrator Runtime (server.ts)',
          constraint: `Local OS UDP ingress runs live on port ${UDP_PORT}, while public browser preview ingress proxies HTTP/WS on port ${PORT}.`,
          impact: 'Browser tabs use WebSockets/HTTP; native Rust/Linux & Android agents connect directly to UDP port 3001 on direct-routed hosts/VPS.',
          mitigation: 'Deploy server.ts or the standalone Rust UDP concentrator on a public UDP-enabled Linux gateway for multi-radio field tunnels.',
        },
        {
          id: 'volatile-ram-buffer',
          scope: 'Session & Reassembly Store (server.ts)',
          constraint: `In-memory session store capped at ${MAX_SESSIONS} sessions, ${Math.round(MAX_TRANSFER_BYTES / (1024 * 1024))} MB per stream, and ${Math.round(SESSION_TTL_MS / 60000)}m idle TTL.`,
          impact: 'Server restart clears active CID buffers and reassembled files.',
          mitigation: 'Bounded RAM protects server stability; pair with object storage or stateless edge relays for multi-gigabyte streams.',
        },
      ],
    });
  });

  // 10. Authenticated Native Prototype File Tree (real source files from /native/)
  app.get('/api/strata/native-files', async (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const files = await listNativeProjectFiles();
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      udpIngressPort: activeUdpPort,
      udpActive,
      aeadCipher: 'AES-256-GCM (HKDF-SHA-384)',
      totalFiles: files.length,
      files,
    });
  });

  // 11. Authenticated Native Prototype Bundle Export (.tar.gz of /native/)
  app.get('/api/strata/native-bundle', (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const nativeRoot = path.resolve(__dirname, 'native');
    execFile(
      'tar',
      ['-czf', '-', '-C', nativeRoot, '.'],
      { encoding: 'buffer', maxBuffer: 10 * 1024 * 1024 },
      (err, stdout) => {
        if (err) {
          res.status(500).json({ error: 'Failed to package native prototype archive' });
          return;
        }
        res.setHeader('Content-Type', 'application/gzip');
        res.setHeader('Content-Disposition', 'attachment; filename="strata-native-dual-link.tar.gz"');
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('Cache-Control', 'no-store');
        res.send(stdout);
      }
    );
  });

  // 11b. Authenticated Standard .ZIP Bundle Export (native phone / Windows / Mac & 1-file GitHub upload)
  app.get('/api/strata/native-bundle.zip', async (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    try {
      const files = await listNativeProjectFiles();
      const crcTable = new Uint32Array(256);
      for (let i = 0; i < 256; i++) {
        let c = i;
        for (let k = 0; k < 8; k++) {
          c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
        }
        crcTable[i] = c >>> 0;
      }
      const crc32 = (buf: Buffer): number => {
        let c = 0xffffffff;
        for (let i = 0; i < buf.length; i++) {
          c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
        }
        return (c ^ 0xffffffff) >>> 0;
      };

      const zipEntries: Array<{ name: string; data: Buffer }> = files.map((f) => ({
        name: f.path.replace(/^\/+/, ''),
        data: Buffer.from(f.content, 'utf8'),
      }));
      const ciFile = files.find((f) => f.path === 'ci/build-native-artifacts.yml');
      if (ciFile) {
        zipEntries.push({
          name: '.github/workflows/build-native-artifacts.yml',
          data: Buffer.from(ciFile.content, 'utf8'),
        });
      }

      const localParts: Buffer[] = [];
      const centralParts: Buffer[] = [];
      let offset = 0;

      for (const entry of zipEntries) {
        const nameBuf = Buffer.from(entry.name, 'utf8');
        const compressed = zlib.deflateRawSync(entry.data, { level: 6 });
        const crc = crc32(entry.data);

        const localHeader = Buffer.alloc(30);
        localHeader.writeUInt32LE(0x04034b50, 0);
        localHeader.writeUInt16LE(20, 4);
        localHeader.writeUInt16LE(0x0800, 6);
        localHeader.writeUInt16LE(8, 8);
        localHeader.writeUInt16LE(0, 10);
        localHeader.writeUInt16LE(0x5421, 12);
        localHeader.writeUInt32LE(crc, 14);
        localHeader.writeUInt32LE(compressed.length, 18);
        localHeader.writeUInt32LE(entry.data.length, 22);
        localHeader.writeUInt16LE(nameBuf.length, 26);
        localHeader.writeUInt16LE(0, 28);

        localParts.push(localHeader, nameBuf, compressed);

        const centralHeader = Buffer.alloc(46);
        centralHeader.writeUInt32LE(0x02014b50, 0);
        centralHeader.writeUInt16LE(0x0314, 4);
        centralHeader.writeUInt16LE(20, 6);
        centralHeader.writeUInt16LE(0x0800, 8);
        centralHeader.writeUInt16LE(8, 10);
        centralHeader.writeUInt16LE(0, 12);
        centralHeader.writeUInt16LE(0x5421, 14);
        centralHeader.writeUInt32LE(crc, 16);
        centralHeader.writeUInt32LE(compressed.length, 20);
        centralHeader.writeUInt32LE(entry.data.length, 24);
        centralHeader.writeUInt16LE(nameBuf.length, 28);
        centralHeader.writeUInt16LE(0, 30);
        centralHeader.writeUInt16LE(0, 32);
        centralHeader.writeUInt16LE(0, 34);
        centralHeader.writeUInt16LE(0, 36);
        centralHeader.writeUInt32LE(0x81a40000, 38);
        centralHeader.writeUInt32LE(offset, 42);

        centralParts.push(centralHeader, nameBuf);
        offset += localHeader.length + nameBuf.length + compressed.length;
      }

      const centralDir = Buffer.concat(centralParts);
      const endRecord = Buffer.alloc(22);
      endRecord.writeUInt32LE(0x06054b50, 0);
      endRecord.writeUInt16LE(0, 4);
      endRecord.writeUInt16LE(0, 6);
      endRecord.writeUInt16LE(zipEntries.length, 8);
      endRecord.writeUInt16LE(zipEntries.length, 10);
      endRecord.writeUInt32LE(centralDir.length, 12);
      endRecord.writeUInt32LE(offset, 16);
      endRecord.writeUInt16LE(0, 20);

      const zipBuffer = Buffer.concat([...localParts, centralDir, endRecord]);
      res.setHeader('Content-Type', 'application/zip');
      res.setHeader('Content-Disposition', 'attachment; filename="strata-native-dual-link.zip"');
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Cache-Control', 'no-store');
      res.send(zipBuffer);
    } catch {
      res.status(500).json({ error: 'Failed to package ZIP archive' });
    }
  });

  // 12. Real Live Multi-Socket UDP Failover, SATCOM+5G Handoff & RF Jamming Stress Test
  app.post('/api/strata/udp-failover-test', jsonParser, async (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    if (!udpActive) {
      res.status(503).json({ error: `UDP dual-link ingress is not active on port ${UDP_PORT}` });
      return;
    }

    const rawScenario = String(req.body?.scenario || 'rf-jamming-blackout');
    const validScenarios = new Set([
      'satcom-handoff',
      'burst-loss-fec',
      'rf-jamming-blackout',
      'semantlink-tactical',
    ]);
    const scenario = validScenarios.has(rawScenario) ? rawScenario : 'rf-jamming-blackout';

    const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

    const sendUdpAndAwaitAck = (
      sock: dgram.Socket,
      packet: Buffer,
      timeoutMs = 500
    ): Promise<{ acked: boolean; rttMs: number; fecRecoveredSeq: number | null; quantBits: number | null }> =>
      new Promise((resolve) => {
        const started = performance.now();
        let done = false;
        const finish = (resObj: {
          acked: boolean;
          rttMs: number;
          fecRecoveredSeq: number | null;
          quantBits: number | null;
        }) => {
          if (done) return;
          done = true;
          sock.off('message', onMsg);
          clearTimeout(timer);
          resolve(resObj);
        };
        const onMsg = (msg: Buffer) => {
          const verified = verifyUdpDatagram(msg, session.token);
          if (!verified) return;
          const decoded = decodeStrataFrame(verified);
          if (!decoded || !decoded.crcValid || decoded.frame.type !== FrameType.ACK) return;
          const payload = decoded.frame.payload;
          let fecRecoveredSeq: number | null = null;
          let quantBits: number | null = null;
          if (payload.byteLength >= 4) {
            const view = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
            const val = view.getUint32(0, false);
            if (val !== 0xffffffff) fecRecoveredSeq = val;
          }
          if (payload.byteLength >= 5) {
            quantBits = payload[4];
          }
          finish({
            acked: true,
            rttMs: Math.round((performance.now() - started) * 10) / 10,
            fecRecoveredSeq,
            quantBits,
          });
        };
        const timer = setTimeout(() => {
          finish({ acked: false, rttMs: timeoutMs, fecRecoveredSeq: null, quantBits: null });
        }, timeoutMs);

        sock.on('message', onMsg);
        sock.send(packet, activeUdpPort, '127.0.0.1');
      });

    const sock5g = dgram.createSocket('udp4');
    const sockSatcom = dgram.createSocket('udp4');
    const sockRadio = dgram.createSocket('udp4');

    const closeAll = () => {
      try { sock5g.close(); } catch { /* ignore */ }
      try { sockSatcom.close(); } catch { /* ignore */ }
      try { sockRadio.close(); } catch { /* ignore */ }
    };

    try {
      await Promise.all([
        new Promise<void>((r) => sock5g.bind(0, '127.0.0.1', r)),
        new Promise<void>((r) => sockSatcom.bind(0, '127.0.0.1', r)),
        new Promise<void>((r) => sockRadio.bind(0, '127.0.0.1', r)),
      ]);

      const streamId = 700 + Math.floor(Math.random() * 200);
      const events: Array<{
        tMs: number;
        phase: string;
        link: string;
        detail: string;
        status: 'ok' | 'degraded' | 'recovered' | 'blocked';
      }> = [];
      const testStart = performance.now();
      const logEvent = (
        phase: string,
        link: string,
        detail: string,
        status: 'ok' | 'degraded' | 'recovered' | 'blocked'
      ) => {
        events.push({
          tMs: Math.round(performance.now() - testStart),
          phase,
          link,
          detail,
          status,
        });
      };

      // 1. Verify forged-HMAC rejection on live UDP ingress
      const forgedProbe = encodeStrataFrame({
        version: STRATA_VERSION,
        type: FrameType.PROBE,
        pathSlot: PathSlot.WS_PRIMARY,
        flags: 0,
        cidHex: session.cid,
        streamId,
        globalSeq: 999999,
        blockId: 0,
        fecK: 0,
        shardIndex: 0,
        originalLen: 4,
        payload: new Uint8Array([1, 2, 3, 4]),
      });
      const forgedPacket = signUdpDatagram(forgedProbe, 'wrong-adversary-token');
      const authBefore = udpAuthFailures;
      const forgedResp = await sendUdpAndAwaitAck(sock5g, forgedPacket, 120);
      const forgedRejected = !forgedResp.acked && udpAuthFailures > authBefore;
      logEvent(
        'UDP Auth Guard',
        '5G NR (Slot 0)',
        forgedRejected
          ? 'Forged HMAC-SHA-256 datagram dropped in constant time before framing'
          : 'Unexpected response to forged datagram',
        forgedRejected ? 'ok' : 'blocked'
      );

      // 2. Verify ASD ISM-aligned AES-256-GCM + HKDF-SHA-384 round-trip & tamper rejection
      const aesKey = deriveAes256GcmKey(session.token, session.cid);
      const semantLinkHeader = Buffer.from([0x53, 0x4c, 0x02, 0x0c]); // "SL" v2, 12-bit
      const semantLinkBody = crypto.randomBytes(388);
      const semantLinkPlain = Buffer.concat([semantLinkHeader, semantLinkBody]);
      const encryptedSl = encryptAes256Gcm(
        aesKey,
        session.cid,
        streamId,
        0,
        FrameType.DATA,
        PathSlot.WS_PRIMARY,
        semantLinkPlain
      );
      const decryptedSl = decryptAes256Gcm(
        aesKey,
        session.cid,
        streamId,
        0,
        FrameType.DATA,
        PathSlot.WS_PRIMARY,
        encryptedSl
      );
      let tamperRejected = false;
      try {
        const tampered = Buffer.from(encryptedSl);
        tampered[4] ^= 0xff;
        decryptAes256Gcm(
          aesKey,
          session.cid,
          streamId,
          0,
          FrameType.DATA,
          PathSlot.WS_PRIMARY,
          tampered
        );
      } catch {
        tamperRejected = true;
      }
      const aeadVerified = Buffer.compare(semantLinkPlain, decryptedSl) === 0 && tamperRejected;
      logEvent(
        'ASD ISM Crypto',
        'E2E AEAD',
        aeadVerified
          ? 'AES-256-GCM (HKDF-SHA-384) verified + 1-bit ciphertext tamper rejected'
          : 'AEAD verification failed',
        aeadVerified ? 'ok' : 'blocked'
      );

      // 3. Construct real payload (SemantLink tactical burst or 9-chunk mission payload)
      const isSemantLinkScenario = scenario === 'semantlink-tactical';
      const totalChunks = isSemantLinkScenario ? 6 : 9;
      const chunkBytes = isSemantLinkScenario ? 392 : 1024;
      const chunks: Uint8Array[] = [];
      for (let i = 0; i < totalChunks; i++) {
        if (isSemantLinkScenario) {
          const magic = i % 3 === 0 ? [0x53, 0x4c] : i % 3 === 1 ? [0x53, 0x44] : [0x53, 0x41];
          const buf = crypto.randomBytes(chunkBytes);
          buf[0] = magic[0];
          buf[1] = magic[1];
          buf[2] = 2; // SemantLink v2
          buf[3] = i >= 3 ? 8 : 12; // 12-bit -> 8-bit after jamming
          chunks.push(new Uint8Array(buf));
        } else {
          chunks.push(new Uint8Array(crypto.randomBytes(chunkBytes)));
        }
      }
      const originalCombined = Buffer.concat(chunks.map((c) => Buffer.from(c)));
      const expectedSha256 = crypto.createHash('sha256').update(originalCombined).digest('hex');

      // Initialize real server stream assembler so we prove exact server-side reassembly + SHA-256
      const stream = getOrCreateStream(session, streamId);
      stream.kind = 'file';
      stream.fileName = `udp-${scenario}.bin`;
      stream.expectedChunks = totalChunks;
      stream.expectedBytes = originalCombined.byteLength;
      stream.clientSha256 = expectedSha256;
      stream.chunks.clear();
      stream.fecBlocks.clear();
      stream.finalizedBuffer = null;

      const fecK = 3;
      const linkStats = {
        slot0_5g: { label: '5G NR (Slot 0)', sent: 0, acked: 0, dropped: 0, rttMs: 22, jammed: false },
        slot1_satcom: { label: 'LEO SATCOM (Slot 1)', sent: 0, acked: 0, dropped: 0, rttMs: 145, jammed: false },
        slot2_radio: { label: 'Tactical Radio (Slot 2)', sent: 0, acked: 0, dropped: 0, rttMs: 78, jammed: false },
      };

      let fecRecoveredCount = 0;
      let quantBefore: CanonicalQuantBits = 16;
      let quantAfter: CanonicalQuantBits = 16;
      let globalSeq = 0;

      for (let blockId = 0; blockId < Math.ceil(totalChunks / fecK); blockId++) {
        const blockSlice = chunks.slice(blockId * fecK, (blockId + 1) * fecK);
        const encoded = encodeFecBlock(blockId, blockSlice);

        // Scenario transitions at Block 1
        if (blockId === 1 && (scenario === 'rf-jamming-blackout' || scenario === 'semantlink-tactical')) {
          linkStats.slot0_5g.jammed = true;
          quantAfter = 8;
          logEvent(
            'RF Jamming',
            '5G NR (Slot 0)',
            'Simulated RF blackout on 5G Link 0 — zero-FEC-buffering-delay failover onto LEO SATCOM + Tactical Radio; SemantLink drops 16-bit → 8-bit',
            'degraded'
          );
        } else if (blockId === 1 && scenario === 'satcom-handoff') {
          linkStats.slot0_5g.jammed = true;
          quantAfter = 12;
          logEvent(
            '5G → SATCOM Handoff',
            'LEO SATCOM (Slot 1)',
            '5G coverage lost mid-transfer; 64-bit CID migrated onto high-latency LEO SATCOM (145 ms RTT); SemantLink adapts 16-bit → 12-bit',
            'degraded'
          );
        }

        for (const shard of encoded.dataShards) {
          const seq = globalSeq++;
          const isDropFault =
            (scenario === 'burst-loss-fec' && shard.shardIndex === 0) ||
            (scenario === 'rf-jamming-blackout' && blockId === 0 && shard.shardIndex === 0);

          if (isDropFault) {
            linkStats.slot0_5g.dropped += 1;
            logEvent(
              'Packet Loss',
              '5G NR (Slot 0)',
              `Dropped seq #${seq} (block ${blockId} shard ${shard.shardIndex}) in transit — awaiting XOR-FEC parity`,
              'degraded'
            );
            continue;
          }

          // Choose active UDP sockets (mirror SemantLink across all live links)
          const useMirror = isSemantLinkScenario;
          const liveChoices: Array<{
            slot: PathSlot;
            sock: dgram.Socket;
            stat: typeof linkStats.slot0_5g;
            simDelayMs: number;
          }> = [];
          if (!linkStats.slot0_5g.jammed) {
            liveChoices.push({ slot: PathSlot.WS_PRIMARY, sock: sock5g, stat: linkStats.slot0_5g, simDelayMs: 12 });
          }
          liveChoices.push({ slot: PathSlot.HTTP_FETCH, sock: sockSatcom, stat: linkStats.slot1_satcom, simDelayMs: 55 });
          if (scenario !== 'satcom-handoff') {
            liveChoices.push({ slot: PathSlot.WS_SECONDARY, sock: sockRadio, stat: linkStats.slot2_radio, simDelayMs: 28 });
          }

          const targets = useMirror ? liveChoices : [liveChoices[seq % liveChoices.length]];
          for (let copyIdx = 0; copyIdx < targets.length; copyIdx++) {
            const t = targets[copyIdx];
            if (t.simDelayMs > 0) await sleep(t.simDelayMs);
            const fType = copyIdx === 0 ? FrameType.DATA : FrameType.MIRROR_DUP;
            const frame = encodeStrataFrame({
              version: STRATA_VERSION,
              type: fType,
              pathSlot: t.slot,
              flags: 0x02 | (seq === totalChunks - 1 ? 0x01 : 0),
              cidHex: session.cid,
              streamId,
              globalSeq: seq,
              blockId,
              fecK: encoded.k,
              shardIndex: shard.shardIndex,
              originalLen: shard.originalLen,
              payload: shard.data,
            });
            const signed = signUdpDatagram(frame, session.token);
            t.stat.sent += 1;
            const ack = await sendUdpAndAwaitAck(t.sock, signed, 400);
            if (ack.acked) {
              t.stat.acked += 1;
              if (ack.fecRecoveredSeq !== null) fecRecoveredCount += 1;
            }
          }
        }

        // Transmit XOR-FEC Parity shard over SATCOM / backup UDP socket
        const parityFrame = encodeStrataFrame({
          version: STRATA_VERSION,
          type: FrameType.FEC_PARITY,
          pathSlot: PathSlot.HTTP_FETCH,
          flags: 0x02,
          cidHex: session.cid,
          streamId,
          globalSeq: blockId * encoded.k,
          blockId,
          fecK: encoded.k,
          shardIndex: encoded.k,
          originalLen: encoded.parityShard.byteLength,
          payload: encoded.parityShard,
        });
        const signedParity = signUdpDatagram(parityFrame, session.token);
        linkStats.slot1_satcom.sent += 1;
        await sleep(35);
        const parityAck = await sendUdpAndAwaitAck(sockSatcom, signedParity, 400);
        if (parityAck.acked) {
          linkStats.slot1_satcom.acked += 1;
          if (parityAck.fecRecoveredSeq !== null) {
            fecRecoveredCount += 1;
            logEvent(
              'XOR-FEC 0-RTT Recovery',
              'LEO SATCOM (Slot 1)',
              `Reconstructed missing seq #${parityAck.fecRecoveredSeq} mathematically from XOR parity — zero retransmission`,
              'recovered'
            );
          }
        }
      }

      // Finalize and compute cryptographic SHA-256 on server-reassembled buffer
      const ordered: Buffer[] = [];
      let missing = 0;
      for (let s = 0; s < totalChunks; s++) {
        const ch = stream.chunks.get(s);
        if (!ch) missing += 1;
        else ordered.push(Buffer.from(ch));
      }
      const reassembled = Buffer.concat(ordered);
      const serverSha256 = crypto.createHash('sha256').update(reassembled).digest('hex');
      const sha256Verified = missing === 0 && serverSha256 === expectedSha256;

      logEvent(
        'Integrity Verified',
        'Concentrator',
        sha256Verified
          ? `Bit-exact SHA-256 verified (${reassembled.byteLength} B, ${fecRecoveredCount} XOR-FEC recoveries, 0 dropped payload bytes)`
          : `Verification mismatch (missing=${missing})`,
        sha256Verified ? 'ok' : 'blocked'
      );

      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: sha256Verified && forgedRejected && aeadVerified,
        scenario,
        udpPort: activeUdpPort,
        streamId,
        totalBytes: originalCombined.byteLength,
        totalChunks,
        missingChunks: missing,
        fecRecoveredShards: fecRecoveredCount,
        forgedHmacRejected: forgedRejected,
        aeadCipher: 'AES-256-GCM (HKDF-SHA-384)',
        aeadVerified,
        sha256Verified,
        serverSha256,
        expectedSha256,
        semantLinkQuantization: { beforeBits: quantBefore, afterBits: quantAfter },
        durationMs: Math.round(performance.now() - testStart),
        links: Object.values(linkStats),
        events,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'UDP failover stress test failed',
      });
    } finally {
      closeAll();
    }
  });

  // 13. Concentrator Dual Public Identity (ECDSA P-384 + Post-Quantum ML-DSA-65) & FIPS Status
  app.get('/api/strata/identity', (_req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      curve: 'secp384r1 (NIST P-384)',
      signatureAlgorithm: 'ECDSA-SHA-384 + ML-DSA-65 (NIST FIPS 204)',
      keyAgreement: 'ECDH P-384 + ML-KEM-768 (NIST FIPS 203) + HKDF-SHA-384',
      aeadCipher: 'AES-256-GCM',
      serverIdentityPubPem: SERVER_IDENTITY_PUB_PEM,
      serverIdentityFingerprint: SERVER_IDENTITY_FINGERPRINT,
      serverMlDsa65PubB64: SERVER_DUAL_IDENTITY.mlDsaPublicB64,
      serverMlDsa65Fingerprint: SERVER_DUAL_IDENTITY.mlDsaFingerprint,
      cryptoAgility: ACTIVE_PQ_HYBRID_SUITE,
      fipsBoundary: FIPS_STATUS,
      rotationPolicy: KEY_ROTATION_POLICY,
    });
  });

  // 14. Automated Mutual ECDSA P-384 + Ephemeral ECDH P-384 Handshake (Epoch 1)
  app.post('/api/strata/handshake', jsonParser, (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }

    const deviceId = String(req.body?.deviceId || 'strata-field-node')
      .replace(/[^a-zA-Z0-9._-]/g, '_')
      .slice(0, 64);
    const clientIdentityPubPem = String(req.body?.clientIdentityPubPem || '');
    const clientEphemeralPubPem = String(req.body?.clientEphemeralPubPem || '');
    const clientNonceHex = String(req.body?.clientNonceHex || '').toLowerCase();
    const signatureB64 = String(req.body?.signatureB64 || '');

    if (
      !clientIdentityPubPem.includes('BEGIN PUBLIC KEY') ||
      !clientEphemeralPubPem.includes('BEGIN PUBLIC KEY') ||
      !/^[0-9a-f]{32}$/.test(clientNonceHex) ||
      signatureB64.length < 16
    ) {
      res.status(400).json({ error: 'Invalid P-384 handshake parameters' });
      return;
    }

    try {
      const clientIdKey = crypto.createPublicKey(clientIdentityPubPem);
      const clientEphKey = crypto.createPublicKey(clientEphemeralPubPem);
      if (
        clientIdKey.asymmetricKeyType !== 'ec' ||
        clientEphKey.asymmetricKeyType !== 'ec' ||
        clientIdKey.asymmetricKeyDetails?.namedCurve !== 'secp384r1' ||
        clientEphKey.asymmetricKeyDetails?.namedCurve !== 'secp384r1'
      ) {
        res.status(400).json({ error: 'Both identity and ephemeral keys must use NIST P-384 (secp384r1)' });
        return;
      }

      const epoch = 1;
      const clientTranscript = buildClientHelloTranscript(
        session.cid,
        epoch,
        clientNonceHex,
        clientEphemeralPubPem
      );
      const sigValid = crypto.verify(
        'sha384',
        clientTranscript,
        clientIdKey,
        Buffer.from(signatureB64, 'base64')
      );
      if (!sigValid) {
        res.status(403).json({ error: 'Client ECDSA P-384 identity signature verification failed' });
        return;
      }

      // Ephemeral server ECDH P-384 keypair & shared secret
      const serverEph = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
      const serverEphPubPem = serverEph.publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const serverNonceHex = crypto.randomBytes(16).toString('hex');

      const sharedSecret = crypto.diffieHellman({
        privateKey: serverEph.privateKey,
        publicKey: clientEphKey,
      });

      const epochKeys = deriveP384EpochKeys(
        sharedSecret,
        session.cid,
        epoch,
        clientNonceHex,
        serverNonceHex
      );

      const clientIdentityFingerprint = crypto
        .createHash('sha256')
        .update(clientIdentityPubPem.trim())
        .digest('hex')
        .slice(0, 32);

      session.p384 = {
        deviceId,
        clientIdentityPubPem: clientIdentityPubPem.trim(),
        clientIdentityFingerprint,
        currentKeys: epochKeys,
        previousKeys: null,
        previousKeysExpireAt: 0,
        rotationsCompleted: 0,
        returnSeq: 0,
      };

      const serverTranscript = buildServerHelloTranscript(
        session.cid,
        epoch,
        clientNonceHex,
        serverNonceHex,
        serverEphPubPem,
        clientEphemeralPubPem
      );
      const serverSignatureB64 = crypto
        .sign('sha384', serverTranscript, SERVER_IDENTITY_P384.privateKey)
        .toString('base64');

      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        cid: session.cid,
        deviceId,
        epoch,
        serverNonceHex,
        serverEphemeralPubPem: serverEphPubPem,
        serverIdentityPubPem: SERVER_IDENTITY_PUB_PEM,
        serverIdentityFingerprint: SERVER_IDENTITY_FINGERPRINT,
        serverSignatureB64,
        keyFingerprint: epochKeys.keyFingerprint,
        rotationPolicy: KEY_ROTATION_POLICY,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'P-384 handshake failed',
      });
    }
  });

  // 15. Zero-Drop Automatic Ephemeral ECDH P-384 Key Rotation (Epoch N -> N+1 with 30s grace window)
  app.post('/api/strata/handshake/rotate', jsonParser, (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    if (!session.p384) {
      res.status(409).json({ error: 'Complete initial /api/strata/handshake before rotating keys' });
      return;
    }

    const clientEphemeralPubPem = String(req.body?.clientEphemeralPubPem || '');
    const clientNonceHex = String(req.body?.clientNonceHex || '').toLowerCase();
    const signatureB64 = String(req.body?.signatureB64 || '');

    if (
      !clientEphemeralPubPem.includes('BEGIN PUBLIC KEY') ||
      !/^[0-9a-f]{32}$/.test(clientNonceHex) ||
      signatureB64.length < 16
    ) {
      res.status(400).json({ error: 'Invalid P-384 rotation parameters' });
      return;
    }

    try {
      const pinnedIdKey = crypto.createPublicKey(session.p384.clientIdentityPubPem);
      const clientEphKey = crypto.createPublicKey(clientEphemeralPubPem);
      if (
        clientEphKey.asymmetricKeyType !== 'ec' ||
        clientEphKey.asymmetricKeyDetails?.namedCurve !== 'secp384r1'
      ) {
        res.status(400).json({ error: 'Rotation ephemeral key must use NIST P-384 (secp384r1)' });
        return;
      }

      const nextEpoch = session.p384.currentKeys.epoch + 1;
      const clientTranscript = buildClientHelloTranscript(
        session.cid,
        nextEpoch,
        clientNonceHex,
        clientEphemeralPubPem
      );
      const sigValid = crypto.verify(
        'sha384',
        clientTranscript,
        pinnedIdKey,
        Buffer.from(signatureB64, 'base64')
      );
      if (!sigValid) {
        res.status(403).json({ error: 'Pinned client ECDSA P-384 signature check failed during rotation' });
        return;
      }

      const serverEph = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
      const serverEphPubPem = serverEph.publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const serverNonceHex = crypto.randomBytes(16).toString('hex');

      const sharedSecret = crypto.diffieHellman({
        privateKey: serverEph.privateKey,
        publicKey: clientEphKey,
      });

      const nextKeys = deriveP384EpochKeys(
        sharedSecret,
        session.cid,
        nextEpoch,
        clientNonceHex,
        serverNonceHex
      );

      // Preserve previous epoch keys for 30s grace window so in-flight UDP packets never drop
      session.p384.previousKeys = session.p384.currentKeys;
      session.p384.previousKeysExpireAt = Date.now() + KEY_ROTATION_GRACE_MS;
      session.p384.currentKeys = nextKeys;
      session.p384.rotationsCompleted += 1;

      const serverTranscript = buildServerHelloTranscript(
        session.cid,
        nextEpoch,
        clientNonceHex,
        serverNonceHex,
        serverEphPubPem,
        clientEphemeralPubPem
      );
      const serverSignatureB64 = crypto
        .sign('sha384', serverTranscript, SERVER_IDENTITY_P384.privateKey)
        .toString('base64');

      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        cid: session.cid,
        epoch: nextEpoch,
        previousEpoch: nextEpoch - 1,
        graceWindowMs: KEY_ROTATION_GRACE_MS,
        serverNonceHex,
        serverEphemeralPubPem: serverEphPubPem,
        serverSignatureB64,
        keyFingerprint: nextKeys.keyFingerprint,
        rotationsCompleted: session.p384.rotationsCompleted,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'P-384 key rotation failed',
      });
    }
  });

  // 16. Authenticated Two-Way Return-Path Bonded Dispatch (Concentrator -> Client Live NAT Peers)
  app.post('/api/strata/return-dispatch', jsonParser, (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    if (!udpActive || !activeUdpSocketRef) {
      res.status(503).json({ error: 'UDP dual-link ingress is not active' });
      return;
    }
    const payloadB64 = String(req.body?.payloadBase64 || '');
    const streamId = Number(req.body?.streamId || TWO_WAY_TUN_STREAM_ID);
    const mirror = req.body?.mirror !== false;
    const rawPayload = Buffer.from(payloadB64, 'base64');
    if (rawPayload.byteLength === 0 || rawPayload.byteLength > 1400) {
      res.status(400).json({ error: 'Return payload must be 1..1400 bytes' });
      return;
    }
    const dispatched = dispatchReturnPacketToPeers(
      activeUdpSocketRef,
      session,
      streamId,
      new Uint8Array(rawPayload),
      mirror
    );
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      ok: dispatched.dispatchedSlots.length > 0,
      ...dispatched,
      trackedPeers: Array.from(session.udpPeers.values()),
    });
  });

  // 17. Live End-to-End Two-Way Bonded TUN + NAT Rebind + ECDH/ECDSA P-384 Key Rotation Proof
  app.post('/api/strata/two-way-p384-test', jsonParser, async (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    if (!udpActive || !activeUdpSocketRef) {
      res.status(503).json({ error: `UDP dual-link ingress not active on port ${activeUdpPort}` });
      return;
    }

    const startedAt = performance.now();
    const checks: Array<{
      id: string;
      phase: string;
      passed: boolean;
      tMs: number;
      detail: string;
    }> = [];
    const recordCheck = (id: string, phase: string, passed: boolean, detail: string) => {
      checks.push({
        id,
        phase,
        passed,
        tMs: Math.round(performance.now() - startedAt),
        detail,
      });
    };

    // Build a minimal valid 20-byte IPv4 + payload packet (10.88.0.2 -> 10.88.0.1)
    const buildIpv4TunPacket = (seqNum: number, payloadText: string): Buffer => {
      const body = Buffer.from(payloadText, 'utf8');
      const totalLen = 20 + body.byteLength;
      const ip = Buffer.alloc(totalLen);
      ip[0] = 0x45; // IPv4, IHL=5 (20B)
      ip.writeUInt16BE(totalLen, 2);
      ip.writeUInt16BE(seqNum & 0xffff, 4);
      ip[8] = 64; // TTL
      ip[9] = 17; // UDP
      // Src: session-specific leased tunnel address
      ip.set(session.tunnelLease.tunnelIpv4.split('.').map(Number), 12);
      // Dst: 10.88.0.1
      ip[16] = 10; ip[17] = 88; ip[18] = 0; ip[19] = 1;
      body.copy(ip, 20);
      return ip;
    };

    let sock5g = dgram.createSocket('udp4');
    const sockSatcom = dgram.createSocket('udp4');
    const closeSockets = () => {
      try { sock5g.close(); } catch { /* ignore */ }
      try { sockSatcom.close(); } catch { /* ignore */ }
    };

    const awaitSignedUdpMessage = (
      sock: dgram.Socket,
      macKey: Buffer,
      expectedType: FrameType,
      timeoutMs = 700
    ): Promise<{ frame: ReturnType<typeof decodeStrataFrame>; rawLen: number } | null> =>
      new Promise((resolve) => {
        let done = false;
        const finish = (val: { frame: ReturnType<typeof decodeStrataFrame>; rawLen: number } | null) => {
          if (done) return;
          done = true;
          sock.off('message', onMsg);
          clearTimeout(timer);
          resolve(val);
        };
        const onMsg = (msg: Buffer) => {
          const verified = verifyUdpDatagramWithKey(msg, macKey);
          if (!verified) return;
          const decoded = decodeStrataFrame(verified);
          if (!decoded || !decoded.crcValid || decoded.frame.type !== expectedType) return;
          finish({ frame: decoded, rawLen: msg.byteLength });
        };
        const timer = setTimeout(() => finish(null), timeoutMs);
        sock.on('message', onMsg);
      });

    try {
      await Promise.all([
        new Promise<void>((r) => sock5g.bind(0, '127.0.0.1', r)),
        new Promise<void>((r) => sockSatcom.bind(0, '127.0.0.1', r)),
      ]);

      // STEP 1: Client ECDSA P-384 long-term identity keypair + forged-signature rejection check
      const clientIdentity = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
      const clientIdPubPem = clientIdentity.publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const rogueKey = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });

      const clientEph1 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
      const clientEph1PubPem = clientEph1.publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const clientNonce1 = crypto.randomBytes(16).toString('hex');
      const clientTranscript1 = buildClientHelloTranscript(session.cid, 1, clientNonce1, clientEph1PubPem);

      const forgedSig = crypto.sign('sha384', clientTranscript1, rogueKey.privateKey);
      const forgedVerified = crypto.verify('sha384', clientTranscript1, clientIdentity.publicKey, forgedSig);
      recordCheck(
        'forged-ecdsa',
        'Mutual Identity Guard',
        !forgedVerified,
        'Forged rogue ECDSA P-384 client signature rejected before ECDH key agreement'
      );

      // STEP 2: Real Mutual ECDSA P-384 + Ephemeral ECDH P-384 Handshake (Epoch 1)
      const validSig1 = crypto.sign('sha384', clientTranscript1, clientIdentity.privateKey);
      const serverVerifiedClient1 = crypto.verify(
        'sha384',
        clientTranscript1,
        clientIdentity.publicKey,
        validSig1
      );
      const serverEph1 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
      const serverEph1PubPem = serverEph1.publicKey.export({ type: 'spki', format: 'pem' }).toString();
      const serverNonce1 = crypto.randomBytes(16).toString('hex');

      const serverShared1 = crypto.diffieHellman({
        privateKey: serverEph1.privateKey,
        publicKey: clientEph1.publicKey,
      });
      const clientShared1 = crypto.diffieHellman({
        privateKey: clientEph1.privateKey,
        publicKey: serverEph1.publicKey,
      });
      const serverKeys1 = deriveP384EpochKeys(serverShared1, session.cid, 1, clientNonce1, serverNonce1);
      const clientKeys1 = deriveP384EpochKeys(clientShared1, session.cid, 1, clientNonce1, serverNonce1);

      const serverTranscript1 = buildServerHelloTranscript(
        session.cid,
        1,
        clientNonce1,
        serverNonce1,
        serverEph1PubPem,
        clientEph1PubPem
      );
      const serverSig1 = crypto.sign('sha384', serverTranscript1, SERVER_IDENTITY_P384.privateKey);
      const clientVerifiedServer1 = crypto.verify(
        'sha384',
        serverTranscript1,
        SERVER_IDENTITY_P384.publicKey,
        serverSig1
      );

      const keysMatch1 =
        serverVerifiedClient1 &&
        clientVerifiedServer1 &&
        crypto.timingSafeEqual(serverKeys1.aeadKey, clientKeys1.aeadKey) &&
        crypto.timingSafeEqual(serverKeys1.udpMacKey, clientKeys1.udpMacKey);

      session.p384 = {
        deviceId: 'strata-live-proof-node',
        clientIdentityPubPem: clientIdPubPem.trim(),
        clientIdentityFingerprint: crypto
          .createHash('sha256')
          .update(clientIdPubPem.trim())
          .digest('hex')
          .slice(0, 32),
        currentKeys: serverKeys1,
        previousKeys: null,
        previousKeysExpireAt: 0,
        rotationsCompleted: 0,
        returnSeq: 0,
      };
      session.udpPeers.clear();

      recordCheck(
        'p384-handshake',
        'ECDH + ECDSA P-384 Handshake',
        keysMatch1,
        `Epoch 1 mutual P-384 handshake verified (48-byte ECDH secret -> HKDF-SHA-384 keyfp ${serverKeys1.keyFingerprint}; zero secret bytes transmitted)`
      );

      // STEP 3: Dual-Link NAT Keepalive Registration across 5G (Slot 0) + LEO SATCOM (Slot 1)
      const sendKeepalive = async (sock: dgram.Socket, slot: PathSlot, seq: number, macKey: Buffer) => {
        const probeFrame = encodeStrataFrame({
          version: STRATA_VERSION,
          type: FrameType.PROBE,
          pathSlot: slot,
          flags: 0,
          cidHex: session.cid,
          streamId: 0,
          globalSeq: seq,
          blockId: 1,
          fecK: 0,
          shardIndex: 0,
          originalLen: 4,
          payload: new Uint8Array([0x4b, 0x41, slot, seq & 0xff]), // "KA" NAT keepalive
        });
        const signed = signUdpDatagramWithKey(probeFrame, macKey);
        const ackPromise = awaitSignedUdpMessage(sock, macKey, FrameType.ACK, 600);
        sock.send(signed, activeUdpPort, '127.0.0.1');
        return Boolean(await ackPromise);
      };

      const ka0 = await sendKeepalive(sock5g, PathSlot.WS_PRIMARY, 101, clientKeys1.udpMacKey);
      const ka1 = await sendKeepalive(sockSatcom, PathSlot.HTTP_FETCH, 102, clientKeys1.udpMacKey);
      const initial5gPort = sock5g.address().port;
      const satcomPort = sockSatcom.address().port;
      recordCheck(
        'nat-keepalives',
        'Dual-Link NAT Keepalives',
        ka0 && ka1 && session.udpPeers.size === 2,
        `Tracked 2 live NAT endpoints via P-384 HMAC keepalives: 5G :${initial5gPort} (Slot 0) + SATCOM :${satcomPort} (Slot 1)`
      );

      // STEP 4: Real Two-Way Encrypted IPv4 TUN Packet Exchange (Client -> Concentrator -> Bonded Return -> Client)
      const outIp1 = buildIpv4TunPacket(1, 'STRATA-TUN-ECHO-EPOCH-1');
      const encOut1 = encryptAes256Gcm(
        clientKeys1.aeadKey,
        session.cid,
        TWO_WAY_TUN_STREAM_ID,
        1,
        FrameType.DATA,
        PathSlot.WS_PRIMARY,
        new Uint8Array(outIp1)
      );
      const outFrame1 = encodeStrataFrame({
        version: STRATA_VERSION,
        type: FrameType.DATA,
        pathSlot: PathSlot.WS_PRIMARY,
        flags: (1 & 0x3f) << 2,
        cidHex: session.cid,
        streamId: TWO_WAY_TUN_STREAM_ID,
        globalSeq: 1,
        blockId: 1,
        fecK: 1,
        shardIndex: 0,
        originalLen: encOut1.byteLength,
        payload: new Uint8Array(encOut1),
      });
      const retPromise5g = awaitSignedUdpMessage(sock5g, clientKeys1.udpMacKey, FrameType.DATA, 700);
      const retPromiseSat = awaitSignedUdpMessage(sockSatcom, clientKeys1.udpMacKey, FrameType.MIRROR_DUP, 700);
      sock5g.send(signUdpDatagramWithKey(outFrame1, clientKeys1.udpMacKey), activeUdpPort, '127.0.0.1');
      const [ret5g, retSat] = await Promise.all([retPromise5g, retPromiseSat]);

      let twoWayDecryptedOk = false;
      if (ret5g?.frame && retSat?.frame) {
        const f = ret5g.frame.frame;
        const plainRet = decryptAes256Gcm(
          clientKeys1.aeadKey,
          session.cid,
          f.streamId,
          f.globalSeq,
          f.type,
          f.pathSlot,
          f.payload
        );
        // Verify Concentrator swapped IPv4 10.88.0.2 -> 10.88.0.1 to 10.88.0.1 -> 10.88.0.2 and preserved payload
        const swappedIps =
          plainRet[12] === 10 && plainRet[13] === 88 && plainRet[14] === 0 && plainRet[15] === 1 &&
          plainRet[16] === 10 && plainRet[17] === 88 && plainRet[18] === 0 && plainRet[19] === 2;
        const bodyMatch = plainRet.subarray(20).toString('utf8') === 'STRATA-TUN-ECHO-EPOCH-1';
        twoWayDecryptedOk = swappedIps && bodyMatch;
      }
      recordCheck(
        'two-way-tun-epoch1',
        'Two-Way Bonded TUN (Epoch 1)',
        twoWayDecryptedOk,
        'Outbound IPv4 (10.88.0.2 -> 10.88.0.1) decrypted on concentrator, swapped to return IPv4 (10.88.0.1 -> 10.88.0.2), re-encrypted with Epoch 1 AES-256-GCM, and bonded back across both 5G + SATCOM'
      );

      // STEP 5: Live Carrier CGNAT Port Rebinding on Link 0
      sock5g.close();
      sock5g = dgram.createSocket('udp4');
      await new Promise<void>((r) => sock5g.bind(0, '127.0.0.1', r));
      const rebound5gPort = sock5g.address().port;
      const kaRebound = await sendKeepalive(sock5g, PathSlot.WS_PRIMARY, 103, clientKeys1.udpMacKey);
      const trackedPeer0 = session.udpPeers.get(PathSlot.WS_PRIMARY);
      const natRebindOk =
        kaRebound &&
        rebound5gPort !== initial5gPort &&
        trackedPeer0?.port === rebound5gPort &&
        (trackedPeer0?.natChanges ?? 0) >= 1;
      recordCheck(
        'nat-rebind',
        'Carrier CGNAT Port Rebind',
        natRebindOk,
        `5G UDP source port changed :${initial5gPort} -> :${rebound5gPort}; concentrator re-pinned return route dynamically with 0 ms CID drop`
      );

      // STEP 6: Live Zero-Drop Ephemeral ECDH P-384 Key Rotation (Epoch 1 -> Epoch 2)
      const clientEph2 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
      const clientNonce2 = crypto.randomBytes(16).toString('hex');
      const serverEph2 = crypto.generateKeyPairSync('ec', { namedCurve: 'secp384r1' });
      const serverNonce2 = crypto.randomBytes(16).toString('hex');

      const serverShared2 = crypto.diffieHellman({
        privateKey: serverEph2.privateKey,
        publicKey: clientEph2.publicKey,
      });
      const clientShared2 = crypto.diffieHellman({
        privateKey: clientEph2.privateKey,
        publicKey: serverEph2.publicKey,
      });
      const serverKeys2 = deriveP384EpochKeys(serverShared2, session.cid, 2, clientNonce2, serverNonce2);
      const clientKeys2 = deriveP384EpochKeys(clientShared2, session.cid, 2, clientNonce2, serverNonce2);

      // Rotate on server while retaining Epoch 1 in 30s grace window
      session.p384.previousKeys = session.p384.currentKeys;
      session.p384.previousKeysExpireAt = Date.now() + KEY_ROTATION_GRACE_MS;
      session.p384.currentKeys = serverKeys2;
      session.p384.rotationsCompleted += 1;

      // 6a: In-flight Epoch 1 packet still accepted during 30s grace window
      const inFlightEpoch1Ok = await sendKeepalive(sock5g, PathSlot.WS_PRIMARY, 104, clientKeys1.udpMacKey);
      // 6b: New Epoch 2 traffic verified under brand-new ECDH P-384 keys
      const epoch2KeepaliveOk = await sendKeepalive(sock5g, PathSlot.WS_PRIMARY, 105, clientKeys2.udpMacKey);
      const keysRotatedDistinct =
        !crypto.timingSafeEqual(clientKeys1.aeadKey, clientKeys2.aeadKey) &&
        crypto.timingSafeEqual(serverKeys2.aeadKey, clientKeys2.aeadKey);

      recordCheck(
        'p384-rotation',
        'Zero-Drop P-384 Key Rotation',
        inFlightEpoch1Ok && epoch2KeepaliveOk && keysRotatedDistinct,
        `Rotated Epoch 1 (${clientKeys1.keyFingerprint}) -> Epoch 2 (${clientKeys2.keyFingerprint}) live; in-flight Epoch 1 grace packet accepted + Epoch 2 active`
      );

      // STEP 7: Link-0 RF Blackout during Return-Path Bonded Delivery under Epoch 2 Keys
      sock5g.close(); // 5G link goes completely dark!
      const satcomRetPromise = awaitSignedUdpMessage(
        sockSatcom,
        clientKeys2.udpMacKey,
        FrameType.MIRROR_DUP,
        700
      );
      const returnBlackoutPayload = buildIpv4TunPacket(2, 'RETURN-SURVIVES-5G-BLACKOUT-EPOCH-2');
      dispatchReturnPacketToPeers(
        activeUdpSocketRef,
        session,
        TWO_WAY_TUN_STREAM_ID,
        new Uint8Array(returnBlackoutPayload),
        true
      );
      const satcomRet = await satcomRetPromise;
      let blackoutReturnOk = false;
      if (satcomRet?.frame) {
        const rf = satcomRet.frame.frame;
        const plain = decryptAes256Gcm(
          clientKeys2.aeadKey,
          session.cid,
          rf.streamId,
          rf.globalSeq,
          rf.type,
          rf.pathSlot,
          rf.payload
        );
        blackoutReturnOk = plain.subarray(20).toString('utf8') === 'RETURN-SURVIVES-5G-BLACKOUT-EPOCH-2';
      }
      recordCheck(
        'return-blackout-failover',
        'Return-Path Blackout Failover',
        blackoutReturnOk,
        '5G Link 0 killed completely; Epoch 2 AES-256-GCM return TUN packet survived cleanly on LEO SATCOM Slot 1'
      );

      const allPassed = checks.every((c) => c.passed);
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: allPassed,
        curve: 'NIST P-384 (secp384r1)',
        aeadCipher: 'AES-256-GCM (HKDF-SHA-384)',
        udpPort: activeUdpPort,
        serverIdentityFingerprint: SERVER_IDENTITY_FINGERPRINT,
        clientIdentityFingerprint: session.p384.clientIdentityFingerprint,
        epochBefore: 1,
        epochAfter: session.p384.currentKeys.epoch,
        epoch1KeyFingerprint: clientKeys1.keyFingerprint,
        epoch2KeyFingerprint: clientKeys2.keyFingerprint,
        natRebound: { fromPort: initial5gPort, toPort: rebound5gPort },
        durationMs: Math.round(performance.now() - startedAt),
        trackedPeers: Array.from(session.udpPeers.values()),
        checks,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Two-way P-384 proof failed',
      });
    } finally {
      closeSockets();
    }
  });

  // 18. Post-Quantum Hybrid Mutual Handshake (ECDH P-384 + ML-KEM-768 | Dual ECDSA P-384 + ML-DSA-65)
  app.post('/api/strata/pq-handshake', jsonParser, (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }

    const deviceId = String(req.body?.deviceId || 'strata-pq-node')
      .replace(/[^a-zA-Z0-9._-]/g, '_')
      .slice(0, 64);
    const clientEcdsaPubPem = String(req.body?.clientEcdsaPubPem || '');
    const clientMlDsaPubB64 = String(req.body?.clientMlDsaPubB64 || '');
    const clientEcdhPubPem = String(req.body?.clientEcdhPubPem || '');
    const clientMlKemPubB64 = String(req.body?.clientMlKemPubB64 || '');
    const clientNonceHex = String(req.body?.clientNonceHex || '').toLowerCase();
    const ecdsaP384SigB64 = String(req.body?.ecdsaP384SigB64 || '');
    const mlDsa65SigB64 = String(req.body?.mlDsa65SigB64 || '');

    if (
      !clientEcdsaPubPem.includes('BEGIN PUBLIC KEY') ||
      !clientEcdhPubPem.includes('BEGIN PUBLIC KEY') ||
      !/^[0-9a-f]{32}$/.test(clientNonceHex) ||
      Buffer.from(clientMlDsaPubB64, 'base64').length !== ML_DSA_65_PK_BYTES ||
      Buffer.from(clientMlKemPubB64, 'base64').length !== ML_KEM_768_PK_BYTES
    ) {
      res.status(400).json({ error: 'Invalid Post-Quantum Hybrid handshake parameters' });
      return;
    }

    try {
      const epoch = 1;
      const clientKemFp = fingerprintBytes(Buffer.from(clientMlKemPubB64, 'base64'));
      const clientTranscript = `STRATA-PQ-CLIENT-HELLO|${session.cid}|${epoch}|${clientNonceHex}|${clientEcdhPubPem.trim()}|${clientKemFp}`;
      const verify = dualVerifyPayload(clientEcdsaPubPem, clientMlDsaPubB64, clientTranscript, {
        ecdsaP384SigB64,
        mlDsa65SigB64,
      });
      if (!verify.valid) {
        auditLedger.append('AUTH_REJECTED', deviceId, session.cid, {
          reason: 'pq_dual_sig_failed',
          ecdsaValid: verify.ecdsaValid,
          mlDsaValid: verify.mlDsaValid,
        });
        res.status(403).json({
          error: 'Mutual dual signature verification failed (ECDSA P-384 + ML-DSA-65 required)',
          ecdsaValid: verify.ecdsaValid,
          mlDsaValid: verify.mlDsaValid,
        });
        return;
      }

      const encap = hybridServerEncapsulate(clientEcdhPubPem, clientMlKemPubB64);
      const serverNonceHex = crypto.randomBytes(16).toString('hex');
      const epochKeys = deriveHybridEpochKeys(
        encap.ecdhShared,
        encap.kemShared,
        session.cid,
        epoch,
        clientNonceHex,
        serverNonceHex
      );

      const ctFp = fingerprintBytes(Buffer.from(encap.mlKemCipherTextB64, 'base64'));
      const serverTranscript = `STRATA-PQ-SERVER-HELLO|${session.cid}|${epoch}|${clientNonceHex}|${serverNonceHex}|${encap.serverEcdhPublicPem.trim()}|${ctFp}|${clientEcdhPubPem.trim()}`;
      const serverSigs = dualSignPayload(SERVER_DUAL_IDENTITY, serverTranscript);

      const clientEcdsaFp = fingerprintBytes(clientEcdsaPubPem);
      const clientMlDsaFp = fingerprintBytes(Buffer.from(clientMlDsaPubB64, 'base64'));

      session.p384 = {
        deviceId,
        suiteId: ACTIVE_PQ_HYBRID_SUITE.suiteId,
        clientIdentityPubPem: clientEcdsaPubPem,
        clientIdentityFingerprint: clientEcdsaFp,
        clientMlDsaPubB64,
        clientMlDsaFingerprint: clientMlDsaFp,
        currentKeys: epochKeys,
        previousKeys: null,
        previousKeysExpireAt: 0,
        rotationsCompleted: 0,
        returnSeq: 1,
      };

      auditLedger.append('PQ_HYBRID_HANDSHAKE', deviceId, session.cid, {
        epoch,
        suiteId: ACTIVE_PQ_HYBRID_SUITE.suiteId,
        keyFingerprint: epochKeys.keyFingerprint,
        clientEcdsaFp,
        clientMlDsaFp,
      });

      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        epoch,
        suiteId: ACTIVE_PQ_HYBRID_SUITE.suiteId,
        serverNonceHex,
        serverEcdhPubPem: encap.serverEcdhPublicPem,
        mlKemCipherTextB64: encap.mlKemCipherTextB64,
        serverEcdsaPubPem: SERVER_DUAL_IDENTITY.ecdsaPublicPem,
        serverMlDsaPubB64: SERVER_DUAL_IDENTITY.mlDsaPublicB64,
        serverEcdsaFingerprint: SERVER_DUAL_IDENTITY.ecdsaFingerprint,
        serverMlDsaFingerprint: SERVER_DUAL_IDENTITY.mlDsaFingerprint,
        serverSignatures: serverSigs,
        keyFingerprint: epochKeys.keyFingerprint,
        rotationPolicy: KEY_ROTATION_POLICY,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Post-Quantum Hybrid handshake failed',
      });
    }
  });

  // 19. Zero-Drop Post-Quantum Hybrid Key Rotation (Epoch N -> N+1 with 30s grace window)
  app.post('/api/strata/pq-handshake/rotate', jsonParser, (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    if (!session.p384 || !session.p384.clientMlDsaPubB64) {
      res.status(409).json({ error: 'Complete initial /api/strata/pq-handshake before rotating' });
      return;
    }

    const clientEcdhPubPem = String(req.body?.clientEcdhPubPem || '');
    const clientMlKemPubB64 = String(req.body?.clientMlKemPubB64 || '');
    const clientNonceHex = String(req.body?.clientNonceHex || '').toLowerCase();
    const ecdsaP384SigB64 = String(req.body?.ecdsaP384SigB64 || '');
    const mlDsa65SigB64 = String(req.body?.mlDsa65SigB64 || '');

    if (
      !clientEcdhPubPem.includes('BEGIN PUBLIC KEY') ||
      !/^[0-9a-f]{32}$/.test(clientNonceHex) ||
      Buffer.from(clientMlKemPubB64, 'base64').length !== ML_KEM_768_PK_BYTES
    ) {
      res.status(400).json({ error: 'Invalid PQ-Hybrid rotation parameters' });
      return;
    }

    try {
      const nextEpoch = session.p384.currentKeys.epoch + 1;
      const clientKemFp = fingerprintBytes(Buffer.from(clientMlKemPubB64, 'base64'));
      const clientTranscript = `STRATA-PQ-CLIENT-HELLO|${session.cid}|${nextEpoch}|${clientNonceHex}|${clientEcdhPubPem.trim()}|${clientKemFp}`;
      const verify = dualVerifyPayload(
        session.p384.clientIdentityPubPem,
        session.p384.clientMlDsaPubB64,
        clientTranscript,
        { ecdsaP384SigB64, mlDsa65SigB64 }
      );
      if (!verify.valid) {
        auditLedger.append('AUTH_REJECTED', session.p384.deviceId, session.cid, {
          reason: 'pq_rotation_dual_sig_failed',
          attemptedEpoch: nextEpoch,
        });
        res.status(403).json({ error: 'Pinned dual identity signature failed during rotation' });
        return;
      }

      const encap = hybridServerEncapsulate(clientEcdhPubPem, clientMlKemPubB64);
      const serverNonceHex = crypto.randomBytes(16).toString('hex');
      const nextKeys = deriveHybridEpochKeys(
        encap.ecdhShared,
        encap.kemShared,
        session.cid,
        nextEpoch,
        clientNonceHex,
        serverNonceHex
      );

      session.p384.previousKeys = session.p384.currentKeys;
      session.p384.previousKeysExpireAt = Date.now() + KEY_ROTATION_GRACE_MS;
      session.p384.currentKeys = nextKeys;
      session.p384.rotationsCompleted += 1;

      const ctFp = fingerprintBytes(Buffer.from(encap.mlKemCipherTextB64, 'base64'));
      const serverTranscript = `STRATA-PQ-SERVER-HELLO|${session.cid}|${nextEpoch}|${clientNonceHex}|${serverNonceHex}|${encap.serverEcdhPublicPem.trim()}|${ctFp}|${clientEcdhPubPem.trim()}`;
      const serverSigs = dualSignPayload(SERVER_DUAL_IDENTITY, serverTranscript);

      auditLedger.append('KEY_ROTATION', session.p384.deviceId, session.cid, {
        suiteId: ACTIVE_PQ_HYBRID_SUITE.suiteId,
        previousEpoch: session.p384.previousKeys.epoch,
        newEpoch: nextEpoch,
        keyFingerprint: nextKeys.keyFingerprint,
      });

      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok: true,
        epoch: nextEpoch,
        previousEpoch: session.p384.previousKeys.epoch,
        graceWindowMs: KEY_ROTATION_GRACE_MS,
        serverNonceHex,
        serverEcdhPubPem: encap.serverEcdhPublicPem,
        mlKemCipherTextB64: encap.mlKemCipherTextB64,
        serverSignatures: serverSigs,
        keyFingerprint: nextKeys.keyFingerprint,
      });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'PQ-Hybrid rotation failed',
      });
    }
  });

  // 20. Authenticated Tamper-Evident SHA-384 Hash-Chained Audit Ledger & Dual-Signed Checkpoint
  app.get('/api/strata/audit-log', (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const verification = auditLedger.verifyChain();
    const checkpoint = auditLedger.issueDualSignedCheckpoint(SERVER_DUAL_IDENTITY);
    const checkpointVerified = auditLedger.verifyCheckpoint(
      checkpoint,
      SERVER_DUAL_IDENTITY.ecdsaPublicPem,
      SERVER_DUAL_IDENTITY.mlDsaPublicB64
    );

    res.setHeader('Cache-Control', 'no-store');
    res.json({
      fipsBoundary: FIPS_STATUS,
      cryptoAgility: ACTIVE_PQ_HYBRID_SUITE,
      verification,
      checkpoint,
      checkpointVerified,
      entries: auditLedger.getRecent(40).reverse(),
    });
  });

  // 21. Live 6-Check Post-Quantum Hybrid (ML-KEM-768 + P-384 / ML-DSA-65 + P-384) & Audit Chain Proof
  app.post('/api/strata/pq-hybrid-test', jsonParser, async (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    if (!udpActive) {
      res.status(503).json({ error: `UDP dual-link ingress is not active on port ${activeUdpPort}` });
      return;
    }

    const startedAt = performance.now();
    const checks: Array<{ id: string; phase: string; passed: boolean; tMs: number; detail: string }> = [];
    const elapsed = () => Math.round(performance.now() - startedAt);
    const sock = dgram.createSocket('udp4');

    try {
      await new Promise<void>((resolve, reject) => {
        sock.once('error', reject);
        sock.bind(0, '127.0.0.1', () => resolve());
      });

      // Check 1: OpenSSL FIPS Boundary & Crypto-Agility Audit
      checks.push({
        id: 'fips-boundary',
        phase: 'FIPS 140-3 & Crypto-Agility',
        passed: Boolean(FIPS_STATUS.opensslVersion && ACTIVE_PQ_HYBRID_SUITE.suiteId),
        tMs: elapsed(),
        detail: `Suite ${ACTIVE_PQ_HYBRID_SUITE.suiteId} active · OpenSSL ${FIPS_STATUS.opensslVersion} · Mode ${FIPS_STATUS.mode}`,
      });

      // Generate ephemeral client dual identity (ECDSA P-384 + ML-DSA-65)
      const clientId = generateDualIdentity();
      const clientEph1 = generateHybridClientEphemeral();
      const clientNonce1 = crypto.randomBytes(16).toString('hex');
      const kemFp1 = fingerprintBytes(clientEph1.mlKemPublicKey);
      const clientTranscript1 = `STRATA-PQ-CLIENT-HELLO|${session.cid}|1|${clientNonce1}|${clientEph1.ecdhPublicPem.trim()}|${kemFp1}`;

      // Check 2: Dual Signature Tamper Rejection (corrupt ML-DSA-65 byte while ECDSA remains valid -> MUST REJECT)
      const validSigs1 = dualSignPayload(clientId, clientTranscript1);
      const forgedMlDsa = Buffer.from(validSigs1.mlDsa65SigB64, 'base64');
      forgedMlDsa[0] ^= 0xff;
      const tamperResult = dualVerifyPayload(clientId.ecdsaPublicPem, clientId.mlDsaPublicB64, clientTranscript1, {
        ecdsaP384SigB64: validSigs1.ecdsaP384SigB64,
        mlDsa65SigB64: forgedMlDsa.toString('base64'),
      });
      checks.push({
        id: 'dual-sig-guard',
        phase: 'Dual Sig Guard (ECDSA + ML-DSA-65)',
        passed: tamperResult.ecdsaValid && !tamperResult.mlDsaValid && !tamperResult.valid,
        tMs: elapsed(),
        detail:
          'Corrupted 1 byte of 3,309B ML-DSA-65 signature while ECDSA P-384 stayed valid — hybrid verifier rejected handshake as required',
      });

      // Check 3: Real Hybrid ECDH P-384 + ML-KEM-768 Handshake (Epoch 1)
      const verifyClient1 = dualVerifyPayload(
        clientId.ecdsaPublicPem,
        clientId.mlDsaPublicB64,
        clientTranscript1,
        validSigs1
      );
      const encap1 = hybridServerEncapsulate(clientEph1.ecdhPublicPem, clientEph1.mlKemPublicB64);
      const serverNonce1 = crypto.randomBytes(16).toString('hex');
      const serverKeys1 = deriveHybridEpochKeys(
        encap1.ecdhShared,
        encap1.kemShared,
        session.cid,
        1,
        clientNonce1,
        serverNonce1
      );
      const decap1 = hybridClientDecapsulate(
        clientEph1.ecdhPrivateKey,
        clientEph1.mlKemSecretKey,
        encap1.serverEcdhPublicPem,
        encap1.mlKemCipherTextB64
      );
      const clientKeys1 = deriveHybridEpochKeys(
        decap1.ecdhShared,
        decap1.kemShared,
        session.cid,
        1,
        clientNonce1,
        serverNonce1
      );
      const serverCtFp1 = fingerprintBytes(Buffer.from(encap1.mlKemCipherTextB64, 'base64'));
      const serverTranscript1 = `STRATA-PQ-SERVER-HELLO|${session.cid}|1|${clientNonce1}|${serverNonce1}|${encap1.serverEcdhPublicPem.trim()}|${serverCtFp1}|${clientEph1.ecdhPublicPem.trim()}`;
      const serverSigs1 = dualSignPayload(SERVER_DUAL_IDENTITY, serverTranscript1);
      const verifyServer1 = dualVerifyPayload(
        SERVER_DUAL_IDENTITY.ecdsaPublicPem,
        SERVER_DUAL_IDENTITY.mlDsaPublicB64,
        serverTranscript1,
        serverSigs1
      );

      session.p384 = {
        deviceId: 'strata-pq-hybrid-proof',
        suiteId: ACTIVE_PQ_HYBRID_SUITE.suiteId,
        clientIdentityPubPem: clientId.ecdsaPublicPem,
        clientIdentityFingerprint: clientId.ecdsaFingerprint,
        clientMlDsaPubB64: clientId.mlDsaPublicB64,
        clientMlDsaFingerprint: clientId.mlDsaFingerprint,
        currentKeys: serverKeys1,
        previousKeys: null,
        previousKeysExpireAt: 0,
        rotationsCompleted: 0,
        returnSeq: 1,
      };

      const epoch1Matched =
        verifyClient1.valid &&
        verifyServer1.valid &&
        serverKeys1.keyFingerprint === clientKeys1.keyFingerprint &&
        serverKeys1.aeadKey.equals(clientKeys1.aeadKey);
      checks.push({
        id: 'pq-hybrid-kem-epoch1',
        phase: 'Hybrid ECDH P-384 + ML-KEM-768 (E1)',
        passed: epoch1Matched,
        tMs: elapsed(),
        detail: `1,184B ML-KEM-768 pk + 1,088B ct + 48B P-384 ECDH -> matching 256-bit AES-GCM key (fp=${clientKeys1.keyFingerprint})`,
      });

      // Check 4: Live OS-Socket UDP Two-Way TUN Packet Encrypted Under PQ-Hybrid Epoch 1 Key
      const ipPkt = Buffer.alloc(44);
      ipPkt[0] = 0x45;
      ipPkt.writeUInt16BE(44, 2);
      ipPkt[8] = 64;
      ipPkt[9] = 17;
      ipPkt.set([10, 88, 0, 2], 12);
      ipPkt.set([10, 88, 0, 1], 16);
      Buffer.from('STRATA-PQ-MLKEM768-ECHO!').copy(ipPkt, 20);

      const waitReturn = (macKey: Buffer, aeadKey: Buffer) =>
        new Promise<{ ok: boolean; seq: number }>((resolve) => {
          const timer = setTimeout(() => {
            sock.removeListener('message', onMsg);
            resolve({ ok: false, seq: -1 });
          }, 1200);
          const onMsg = (buf: Buffer) => {
            const raw = verifyUdpDatagramWithKey(buf, macKey);
            if (!raw) return;
            const dec = decodeStrataFrame(raw);
            if (!dec || !dec.crcValid) return;
            if (dec.frame.type !== FrameType.DATA && dec.frame.type !== FrameType.MIRROR_DUP) return;
            try {
              const clear = decryptAes256Gcm(
                aeadKey,
                session.cid,
                dec.frame.streamId,
                dec.frame.globalSeq,
                dec.frame.type,
                dec.frame.pathSlot,
                dec.frame.payload
              );
              if (clear.byteLength >= 44 && clear[12] === 10 && clear[15] === 1 && clear[16] === 10 && clear[19] === 2) {
                clearTimeout(timer);
                sock.removeListener('message', onMsg);
                resolve({ ok: true, seq: dec.frame.globalSeq });
              }
            } catch {
              // ignore non-matching frames
            }
          };
          sock.on('message', onMsg);
        });

      const ct1 = encryptAes256Gcm(
        clientKeys1.aeadKey,
        session.cid,
        TWO_WAY_TUN_STREAM_ID,
        901,
        FrameType.DATA,
        0,
        ipPkt
      );
      const frame1 = encodeStrataFrame({
        version: STRATA_VERSION,
        type: FrameType.DATA,
        pathSlot: PathSlot.WS_PRIMARY,
        flags: (1 << 2) & 0xfc,
        cidHex: session.cid,
        streamId: TWO_WAY_TUN_STREAM_ID,
        globalSeq: 901,
        blockId: 1,
        fecK: 1,
        shardIndex: 0,
        originalLen: ct1.byteLength,
        payload: ct1,
      });
      const retP1 = waitReturn(clientKeys1.udpMacKey, clientKeys1.aeadKey);
      sock.send(signUdpDatagramWithKey(frame1, clientKeys1.udpMacKey), activeUdpPort, '127.0.0.1');
      const ret1 = await retP1;
      checks.push({
        id: 'pq-udp-live',
        phase: 'Live PQ-Encrypted UDP Two-Way TUN',
        passed: ret1.ok,
        tMs: elapsed(),
        detail: ret1.ok
          ? `Sent & decrypted two-way IPv4 TUN packet over udp://127.0.0.1:${activeUdpPort} under ML-KEM-768 + P-384 Epoch 1 key`
          : 'PQ-encrypted UDP return packet timed out',
      });

      // Check 5: Zero-Drop PQ-Hybrid Rotation (Epoch 1 -> Epoch 2)
      const clientEph2 = generateHybridClientEphemeral();
      const clientNonce2 = crypto.randomBytes(16).toString('hex');
      const encap2 = hybridServerEncapsulate(clientEph2.ecdhPublicPem, clientEph2.mlKemPublicB64);
      const serverNonce2 = crypto.randomBytes(16).toString('hex');
      const serverKeys2 = deriveHybridEpochKeys(
        encap2.ecdhShared,
        encap2.kemShared,
        session.cid,
        2,
        clientNonce2,
        serverNonce2
      );
      const decap2 = hybridClientDecapsulate(
        clientEph2.ecdhPrivateKey,
        clientEph2.mlKemSecretKey,
        encap2.serverEcdhPublicPem,
        encap2.mlKemCipherTextB64
      );
      const clientKeys2 = deriveHybridEpochKeys(
        decap2.ecdhShared,
        decap2.kemShared,
        session.cid,
        2,
        clientNonce2,
        serverNonce2
      );
      session.p384.previousKeys = session.p384.currentKeys;
      session.p384.previousKeysExpireAt = Date.now() + KEY_ROTATION_GRACE_MS;
      session.p384.currentKeys = serverKeys2;
      session.p384.rotationsCompleted += 1;

      const ct2 = encryptAes256Gcm(
        clientKeys2.aeadKey,
        session.cid,
        TWO_WAY_TUN_STREAM_ID,
        902,
        FrameType.DATA,
        0,
        ipPkt
      );
      const frame2 = encodeStrataFrame({
        version: STRATA_VERSION,
        type: FrameType.DATA,
        pathSlot: PathSlot.WS_PRIMARY,
        flags: (2 << 2) & 0xfc,
        cidHex: session.cid,
        streamId: TWO_WAY_TUN_STREAM_ID,
        globalSeq: 902,
        blockId: 2,
        fecK: 1,
        shardIndex: 0,
        originalLen: ct2.byteLength,
        payload: ct2,
      });
      const retP2 = waitReturn(clientKeys2.udpMacKey, clientKeys2.aeadKey);
      sock.send(signUdpDatagramWithKey(frame2, clientKeys2.udpMacKey), activeUdpPort, '127.0.0.1');
      const ret2 = await retP2;
      checks.push({
        id: 'pq-rotation',
        phase: 'Zero-Drop PQ Rotation (E1 -> E2)',
        passed:
          ret2.ok &&
          serverKeys2.keyFingerprint === clientKeys2.keyFingerprint &&
          clientKeys2.keyFingerprint !== clientKeys1.keyFingerprint,
        tMs: elapsed(),
        detail: `Rotated live ML-KEM-768 + P-384 Epoch 1 (${clientKeys1.keyFingerprint}) -> Epoch 2 (${clientKeys2.keyFingerprint}) with 30s grace window`,
      });

      // Check 6: Tamper-Evident SHA-384 Audit Chain + Dual-Signed Checkpoint Verification
      auditLedger.append('PQ_SELF_TEST', 'strata-pq-hybrid-proof', session.cid, {
        epoch1Fp: clientKeys1.keyFingerprint,
        epoch2Fp: clientKeys2.keyFingerprint,
        udpVerified: ret1.ok && ret2.ok,
      });
      const chainCheck = auditLedger.verifyChain();
      const checkpoint = auditLedger.issueDualSignedCheckpoint(SERVER_DUAL_IDENTITY);
      const cpCheck = auditLedger.verifyCheckpoint(
        checkpoint,
        SERVER_DUAL_IDENTITY.ecdsaPublicPem,
        SERVER_DUAL_IDENTITY.mlDsaPublicB64
      );
      checks.push({
        id: 'worm-audit-chain',
        phase: 'SHA-384 WORM Audit Chain & Dual Sig',
        passed: chainCheck.valid && cpCheck.valid,
        tMs: elapsed(),
        detail: `Verified ${chainCheck.checkedEntries} SHA-384 chained entries (head ${chainCheck.headHash.slice(0, 12)}…) · Dual ECDSA+ML-DSA checkpoint valid`,
      });

      res.json({
        ok: checks.every((c) => c.passed),
        suite: ACTIVE_PQ_HYBRID_SUITE,
        fipsBoundary: FIPS_STATUS,
        serverEcdsaFingerprint: SERVER_DUAL_IDENTITY.ecdsaFingerprint,
        serverMlDsaFingerprint: SERVER_DUAL_IDENTITY.mlDsaFingerprint,
        epoch1KeyFingerprint: clientKeys1.keyFingerprint,
        epoch2KeyFingerprint: clientKeys2.keyFingerprint,
        auditHeadHash: chainCheck.headHash,
        auditEntriesVerified: chainCheck.checkedEntries,
        durationMs: elapsed(),
        checks,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Post-Quantum Hybrid proof failed',
      });
    } finally {
      try {
        sock.close();
      } catch {
        // ignore
      }
    }
  });

  // Helper to safely derive WebAuthn RP ID & Expected Origin from request headers
  const resolveWebAuthnOriginAndRp = (req: express.Request): { rpID: string; origin: string } => {
    const rawOrigin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';
    if (rawOrigin) {
      try {
        const parsed = new URL(rawOrigin);
        if (parsed.protocol === 'https:' || parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1') {
          return { rpID: parsed.hostname, origin: parsed.origin };
        }
      } catch {
        // fall through to host derivation
      }
    }
    const proto =
      req.headers['x-forwarded-proto'] === 'https' || req.secure ? 'https' : 'http';
    const hostHeader = String(req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3000').split(',')[0].trim();
    const parsed = new URL(`${proto}://${hostHeader}`);
    return { rpID: parsed.hostname, origin: parsed.origin };
  };

  // 22. FIDO2 / WebAuthn Operator MFA Status
  app.get('/api/strata/webauthn/status', (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const { rpID, origin } = resolveWebAuthnOriginAndRp(req);
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      rpID,
      origin,
      ...webauthnMfa.getStatus(session.cid),
    });
  });

  // 23. FIDO2 / WebAuthn Begin Hardware Passkey Enrollment
  app.post('/api/strata/webauthn/register/options', jsonParser, async (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    try {
      const operatorId = String(req.body?.operatorId || 'strata-operator');
      const { rpID, origin } = resolveWebAuthnOriginAndRp(req);
      const options = await webauthnMfa.beginRegistration(session.cid, operatorId, rpID, origin);
      res.setHeader('Cache-Control', 'no-store');
      res.json(options);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to start passkey enrollment' });
    }
  });

  // 24. FIDO2 / WebAuthn Verify Hardware Passkey Attestation
  app.post('/api/strata/webauthn/register/verify', jsonParser, async (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const clientIp = getClientIp(req);
    const result = await webauthnMfa.finishRegistration(
      session.cid,
      req.body?.response,
      req.body?.label
    );
    if (!result.verified || !result.passkey) {
      auditLedger.append('WEBAUTHN_REJECTED', clientIp, session.cid, {
        phase: 'register',
        reason: result.error || 'Attestation failed',
      });
      res.status(403).json({ error: result.error || 'Passkey enrollment rejected' });
      return;
    }
    auditLedger.append('WEBAUTHN_ENROLLED', result.passkey.operatorId, session.cid, {
      credentialIdPrefix: result.passkey.id.slice(0, 12),
      deviceType: result.passkey.deviceType,
      backedUp: result.passkey.backedUp,
    });
    res.json({ ok: true, passkey: result.passkey });
  });

  // 25. FIDO2 / WebAuthn Begin Hardware Assertion
  app.post('/api/strata/webauthn/authenticate/options', jsonParser, async (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    try {
      const { rpID, origin } = resolveWebAuthnOriginAndRp(req);
      const options = await webauthnMfa.beginAuthentication(session.cid, rpID, origin);
      res.setHeader('Cache-Control', 'no-store');
      res.json(options);
    } catch (err) {
      res.status(400).json({ error: err instanceof Error ? err.message : 'Unable to start passkey sign-in' });
    }
  });

  // 26. FIDO2 / WebAuthn Verify Hardware Assertion
  app.post('/api/strata/webauthn/authenticate/verify', jsonParser, async (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const clientIp = getClientIp(req);
    const result = await webauthnMfa.finishAuthentication(session.cid, req.body?.response);
    if (!result.verified) {
      auditLedger.append('WEBAUTHN_REJECTED', clientIp, session.cid, {
        phase: 'authenticate',
        reason: result.error || 'Assertion invalid',
      });
      res.status(403).json({ error: result.error || 'Passkey verification failed' });
      return;
    }
    auditLedger.append('WEBAUTHN_VERIFIED', result.operatorId || clientIp, session.cid, {
      credentialIdPrefix: (result.credentialId || '').slice(0, 12),
      newCounter: result.newCounter ?? 0,
    });
    res.json({ ok: true, ...result });
  });

  // 27. FIDO2 / WebAuthn Real Cryptographic Server-Side Verification Proof
  app.post('/api/strata/webauthn/self-test', jsonParser, async (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const clientIp = getClientIp(req);
    try {
      const { rpID, origin } = resolveWebAuthnOriginAndRp(req);
      const report = await webauthnMfa.runCryptographicSelfTest(rpID, origin);
      auditLedger.append('WEBAUTHN_SELF_TEST', clientIp, session.cid, {
        ok: report.ok,
        checksPassed: report.checks.filter((c) => c.passed).length,
        rpID,
      });
      res.json(report);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'FIDO2 cryptographic self-test failed',
      });
    }
  });

  // 28. Multi-Erasure Reed-Solomon GF(2^8) FEC Live Verification Proof
  app.post('/api/strata/rs-fec-test', jsonParser, (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const clientIp = getClientIp(req);
    const startedAt = Date.now();
    const checks: Array<{ name: string; passed: boolean; detail: string; durationMs: number }> = [];

    try {
      // Check 1: RS(4, 2) over 16 KB random data — simultaneously drop 2 data shards (#0 & #2)
      const t1 = Date.now();
      const payload1 = crypto.randomBytes(16_384);
      const sha1 = crypto.createHash('sha256').update(payload1).digest('hex');
      const block1 = encodeReedSolomon(payload1, 4, 2);
      const rx1 = new Map<number, Uint8Array>();
      for (let i = 0; i < block1.shards.length; i++) {
        if (i !== 0 && i !== 2) rx1.set(i, block1.shards[i]);
      }
      const dec1 = decodeReedSolomon(block1.k, block1.m, block1.originalByteLength, rx1);
      const decSha1 = crypto.createHash('sha256').update(dec1.payload).digest('hex');
      const pass1 = decSha1 === sha1 && dec1.recoveredIndices.join(',') === '0,2';
      checks.push({
        name: 'RS(4, 2) Dual-Erasure Recovery',
        passed: pass1,
        detail: `16 KB split into 4 data + 2 Cauchy parity shards; dropped shards #0 & #2 simultaneously -> bit-exact SHA-256 ${decSha1.slice(0, 12)}...`,
        durationMs: Date.now() - t1,
      });

      // Check 2: RS(6, 3) over 24 KB random data — simultaneously drop 3 shards (#1, #3, #5)
      const t2 = Date.now();
      const payload2 = crypto.randomBytes(24_576);
      const sha2 = crypto.createHash('sha256').update(payload2).digest('hex');
      const block2 = encodeReedSolomon(payload2, 6, 3);
      const rx2 = new Map<number, Uint8Array>();
      for (let i = 0; i < block2.shards.length; i++) {
        if (i !== 1 && i !== 3 && i !== 5) rx2.set(i, block2.shards[i]);
      }
      const dec2 = decodeReedSolomon(block2.k, block2.m, block2.originalByteLength, rx2);
      const decSha2 = crypto.createHash('sha256').update(dec2.payload).digest('hex');
      const pass2 = decSha2 === sha2 && dec2.recoveredIndices.join(',') === '1,3,5';
      checks.push({
        name: 'RS(6, 3) Triple-Erasure Burst Recovery',
        passed: pass2,
        detail: `24 KB split into 6 data + 3 Cauchy parity shards; dropped 3 shards (#1, #3, #5) in one burst -> bit-exact SHA-256 ${decSha2.slice(0, 12)}...`,
        durationMs: Date.now() - t2,
      });

      // Check 3: Insufficient-shard safety guard — drop 4 shards in RS(6, 3) and prove clean rejection
      const t3 = Date.now();
      const rx3 = new Map<number, Uint8Array>();
      for (let i = 4; i < block2.shards.length; i++) {
        rx3.set(i, block2.shards[i]);
      }
      let rejectedCleanly = false;
      try {
        decodeReedSolomon(block2.k, block2.m, block2.originalByteLength, rx3);
      } catch {
        rejectedCleanly = true;
      }
      checks.push({
        name: 'Insufficient-Shard Corruption Guard',
        passed: rejectedCleanly,
        detail: 'Dropped 4 of 9 shards in RS(6, 3) (below MDS k=6 threshold) -> cleanly rejected instead of emitting corrupted bytes',
        durationMs: Date.now() - t3,
      });

      const ok = checks.every((c) => c.passed);
      auditLedger.append('RS_FEC_SELF_TEST', clientIp, session.cid, {
        ok,
        checksPassed: checks.filter((c) => c.passed).length,
        totalMs: Date.now() - startedAt,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.json({
        ok,
        field: 'GF(2^8) poly 0x11d (Systematic Cauchy)',
        rustParityModule: 'native/rust-linux/src/reed_solomon.rs',
        totalMs: Date.now() - startedAt,
        checks,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Reed-Solomon FEC self-test failed',
      });
    }
  });

  // 29. Fleet Device-Key Registry Status
  app.get('/api/strata/fleet/status', (req, res) => {
    if (!authenticateFleetAdmin(req, res, 'fleet-status')) return;
    res.setHeader('Cache-Control', 'no-store');
    res.json(deviceKeyRegistry.getSummary());
  });

  // 30. Sync Fleet Device-Key SHA-256 Digests to Concentrator (never sends raw secrets)
  app.post('/api/strata/fleet/keys/sync', jsonParser, (req, res) => {
    if (!authenticateFleetAdmin(req, res, 'fleet-key-sync')) return;
    const rawKeys = req.body?.keys;
    if (!Array.isArray(rawKeys) || rawKeys.length > 50) {
      res.status(400).json({ error: 'Expected keys array (max 50 entries)' });
      return;
    }

    const clientIp = getClientIp(req);
    let syncedCount = 0;
    try {
      for (const item of rawKeys) {
        if (!item || typeof item !== 'object') continue;
        const hash = typeof item.keyHashSha256 === 'string' ? item.keyHashSha256.trim().toLowerCase() : '';
        if (!/^[0-9a-f]{64}$/.test(hash)) continue;
        const platform =
          item.platform === 'android' || item.platform === 'rust-linux' || item.platform === 'browser'
            ? item.platform
            : 'android';
        const status = item.status === 'revoked' ? 'revoked' : 'active';
        deviceKeyRegistry.syncKey({
          keyHashSha256: hash,
          keyPrefix: typeof item.keyPrefix === 'string' ? item.keyPrefix : 'sk_strata_live_',
          deviceName: typeof item.deviceName === 'string' ? item.deviceName : 'Field Device',
          platform,
          accountId: typeof item.accountId === 'string' ? item.accountId : 'fleet',
          status,
        });
        syncedCount++;
      }

      const summary = deviceKeyRegistry.getSummary();
      auditLedger.append('DEVICE_KEY_SYNCED', clientIp, null, {
        syncedCount,
        activeCount: summary.activeCount,
        revokedCount: summary.revokedCount,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.json({ ok: true, syncedCount, ...summary });
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Failed to sync device keys',
      });
    }
  });

  // 31. Verify a Presented Device Key Against the Live Concentrator Guard (Constant-Time SHA-256)
  app.post('/api/strata/fleet/verify-key', jsonParser, (req, res) => {
    if (!authenticateFleetAdmin(req, res, 'fleet-key-verify')) return;
    const deviceKey = typeof req.body?.deviceKey === 'string' ? req.body.deviceKey : '';
    const clientIp = getClientIp(req);
    const result = deviceKeyRegistry.verifyPresentedSecret(deviceKey);

    if (!result.valid || !result.entry) {
      auditLedger.append('DEVICE_KEY_REJECTED', clientIp, null, {
        reason: result.reason || 'Key rejected',
      });
      res.status(403).json({
        ok: false,
        error: result.reason || 'Device key rejected by concentrator',
      });
      return;
    }

    auditLedger.append('DEVICE_KEY_VERIFIED', clientIp, null, {
      deviceName: result.entry.deviceName,
      platform: result.entry.platform,
      keyPrefix: result.entry.keyPrefix,
    });
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      ok: true,
      entry: {
        deviceName: result.entry.deviceName,
        platform: result.entry.platform,
        keyPrefix: result.entry.keyPrefix,
        status: result.entry.status,
      },
    });
  });

  // 32. Commercial Stripe Billing Status & Tier Config (no secrets exposed)
  app.get('/api/strata/billing/config', (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json(getStripeBillingConfig());
  });

  // 33. Create Real Stripe Subscription Checkout Session
  app.post('/api/strata/billing/checkout-session', jsonParser, async (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const rawPlan = String(req.body?.planId || '').trim().toLowerCase();
    if (rawPlan !== 'starter' && rawPlan !== 'pro' && rawPlan !== 'enterprise') {
      res.status(400).json({ error: 'planId must be starter, pro, or enterprise' });
      return;
    }
    const accountId = String(req.body?.accountId || '').trim().slice(0, 128);
    if (!accountId) {
      res.status(400).json({ error: 'accountId is required' });
      return;
    }
    const customerEmail =
      typeof req.body?.customerEmail === 'string' ? req.body.customerEmail.trim().slice(0, 128) : undefined;

    const cfg = getStripeBillingConfig();
    if (!cfg.configured) {
      res.status(503).json({
        error: 'Stripe checkout is ready in code, but STRIPE_SECRET_KEY is not yet set in your production server environment.',
        requiredEnvVars: cfg.requiredEnvVars,
      });
      return;
    }

    try {
      const { origin } = resolveWebAuthnOriginAndRp(req);
      const checkout = await createStripeCheckoutSession({
        planId: rawPlan as BillingPlanId,
        accountId,
        customerEmail,
        successUrl: `${origin}/?billing=success&plan=${rawPlan}`,
        cancelUrl: `${origin}/?billing=cancelled`,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.json(checkout);
    } catch (err) {
      res.status(502).json({
        error: err instanceof Error ? err.message : 'Failed to create Stripe Checkout session',
      });
    }
  });

  // 34. Production Stripe Webhook Endpoint (Raw-Body Constant-Time HMAC-SHA-256)
  const rawWebhookParser = express.raw({ type: 'application/json', limit: '128kb' });
  app.post('/api/strata/billing/webhook', rawWebhookParser, (req, res) => {
    const clientIp = getClientIp(req);
    const sigHeader = typeof req.headers['stripe-signature'] === 'string' ? req.headers['stripe-signature'] : '';
    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);

    const verification = verifyStripeWebhookSignature(rawBody, sigHeader);
    if (!verification.valid) {
      auditLedger.append('BILLING_WEBHOOK_REJECTED', clientIp, null, {
        reason: verification.reason || 'Invalid signature',
      });
      res.status(400).json({ received: false, error: verification.reason || 'Invalid Stripe signature' });
      return;
    }

    let eventType = 'unknown';
    let eventId = 'unknown';
    try {
      const parsed = JSON.parse(rawBody.toString('utf8')) as { id?: string; type?: string };
      eventId = String(parsed.id || 'unknown').slice(0, 64);
      eventType = String(parsed.type || 'unknown').slice(0, 64);
    } catch {
      res.status(400).json({ received: false, error: 'Malformed JSON payload' });
      return;
    }

    auditLedger.append('BILLING_WEBHOOK_VERIFIED', clientIp, null, {
      eventId,
      eventType,
      timestamp: verification.timestamp ?? 0,
    });
    res.json({ received: true, eventId, eventType });
  });

  // 35. Live Stripe Webhook HMAC-SHA-256 & Replay-Window Self-Test Proof
  app.post('/api/strata/billing/webhook-self-test', jsonParser, (req, res) => {
    const session = authenticateRequest(req);
    if (!session) {
      res.status(401).json({ error: 'Unauthorized session' });
      return;
    }
    const clientIp = getClientIp(req);
    const ephemeralSecret = `whsec_test_${crypto.randomBytes(24).toString('hex')}`;
    const nowSec = Math.floor(Date.now() / 1000);
    const samplePayload = Buffer.from(
      JSON.stringify({
        id: `evt_strata_proof_${crypto.randomBytes(6).toString('hex')}`,
        type: 'checkout.session.completed',
        data: { object: { metadata: { strata_plan_tier: 'pro' } } },
      }),
      'utf8'
    );

    const sign = (ts: number, body: Buffer) => {
      const mac = crypto
        .createHmac('sha256', ephemeralSecret)
        .update(Buffer.concat([Buffer.from(`${ts}.`, 'utf8'), body]))
        .digest('hex');
      return `t=${ts},v1=${mac}`;
    };

    // 1. Valid signature
    const validCheck = verifyStripeWebhookSignature(samplePayload, sign(nowSec, samplePayload), ephemeralSecret);

    // 2. Tampered body (1-byte modification)
    const tamperedBody = Buffer.from(samplePayload);
    tamperedBody[tamperedBody.length - 3] ^= 0x01;
    const tamperedCheck = verifyStripeWebhookSignature(tamperedBody, sign(nowSec, samplePayload), ephemeralSecret);

    // 3. Replay attack (timestamp 600s old > 300s tolerance)
    const staleTs = nowSec - 600;
    const replayCheck = verifyStripeWebhookSignature(samplePayload, sign(staleTs, samplePayload), ephemeralSecret);

    const checks = [
      {
        name: 'HMAC-SHA-256 Raw-Body Signature Verification',
        passed: validCheck.valid,
        detail: 'Valid Stripe-Signature over exact raw JSON bytes accepted via crypto.timingSafeEqual',
      },
      {
        name: '1-Byte Payload Tamper Guard',
        passed: !tamperedCheck.valid,
        detail: `Tampered payload rejected (${tamperedCheck.reason || 'signature mismatch'})`,
      },
      {
        name: '5-Minute Replay Attack Guard',
        passed: !replayCheck.valid,
        detail: `600s-old replayed event rejected (${replayCheck.reason || 'timestamp outside window'})`,
      },
    ];

    const ok = checks.every((c) => c.passed);
    auditLedger.append('BILLING_WEBHOOK_VERIFIED', clientIp, session.cid, {
      mode: 'self-test',
      ok,
      checksPassed: checks.filter((c) => c.passed).length,
    });
    res.setHeader('Cache-Control', 'no-store');
    res.json({ ok, checks });
  });

  // Mount Vite dev middleware in development or serve built dist/ in production
  if (enableVite) {
    if (process.env.NODE_ENV !== 'production') {
      const { createServer: createViteServer } = await import('vite');
      const vite = await createViteServer({
        server: { middlewareMode: true },
        appType: 'spa',
      });
      app.use(vite.middlewares);
    } else {
      const distDir = path.resolve(__dirname, 'dist');
      app.use(express.static(distDir));
      app.get('*', (_req, res) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  // Real Authenticated UDP4 Dual-Link Bonding Ingress (Native Rust/Linux + Android)
  const udpServer = dgram.createSocket('udp4');
  gatewayIpc = new GatewayIpcClient(
    process.env.STRATA_GATEWAY_SOCKET || '/run/strata/gateway.sock',
    (cid, destinationIpv4, packet) => {
      const session = sessions.get(cid);
      if (!session || session.tunnelLease.tunnelIpv4 !== destinationIpv4 || packet.byteLength > session.tunnelLease.mtu) return;
      if (!isValidGatewayReturnPacket(packet, session.tunnelLease.tunnelIpv4)) return;
      dispatchReturnPacketToPeers(udpServer, session, TWO_WAY_TUN_STREAM_ID, packet, true);
    }
  );
  gatewayIpc.connect();
  activeUdpSocketRef = udpServer;
  udpServer.on('error', (err) => {
    udpActive = false;
    activeUdpSocketRef = null;
    console.warn(`[Strata UDP] Port ${UDP_PORT} unavailable (${err.message}); HTTP/WS :${PORT} remains active.`);
    try {
      udpServer.close();
    } catch {
      // ignore close errors
    }
  });

  udpServer.on('message', (msg, rinfo) => {
    if (msg.byteLength <= STRATA_HEADER_SIZE + UDP_HMAC_TAG_LEN) {
      udpAuthFailures += 1;
      return;
    }
    const cidHex = bytes8ToHex(new Uint8Array(msg.buffer, msg.byteOffset, msg.byteLength), 8);
    const session = sessions.get(cidHex);
    if (!session) {
      udpAuthFailures += 1;
      return;
    }
    const verified = verifyUdpDatagramForSession(msg, session);
    if (!verified) {
      udpAuthFailures += 1;
      return;
    }
    const decodedPre = decodeStrataFrame(verified.frame);
    if (!decodedPre || !decodedPre.crcValid) {
      udpAuthFailures += 1;
      return;
    }

    // Update dynamic NAT peer table (supports CGNAT IP/port rebinding + keepalives)
    trackUdpPeerEndpoint(
      session,
      decodedPre.frame.pathSlot,
      rinfo.address,
      rinfo.port,
      decodedPre.frame.type === FrameType.PROBE
    );

    // Bidirectional Two-Way TUN Echo/Gateway Route (streamId === 8800)
    if (
      decodedPre.frame.streamId === TWO_WAY_TUN_STREAM_ID &&
      (decodedPre.frame.type === FrameType.DATA || decodedPre.frame.type === FrameType.MIRROR_DUP) &&
      verified.aeadKey
    ) {
      try {
        const clearIp = decryptAes256Gcm(
          verified.aeadKey,
          session.cid,
          decodedPre.frame.streamId,
          decodedPre.frame.globalSeq,
          decodedPre.frame.type,
          decodedPre.frame.pathSlot,
          decodedPre.frame.payload
        );
        // Only accept a well-formed, unfragmented IPv4 packet sourced from this session's lease.
        if (clearIp.byteLength > session.tunnelLease.mtu || !isValidTunnelIpv4Packet(clearIp, session.tunnelLease.tunnelIpv4)) {
          udpAuthFailures += 1;
          return;
        }
        session.lastActivityAt = Date.now();
        // Mirrored copies can arrive on different path slots; inject each logical packet once.
        const tunnelPacketKey = `${verified.epoch}:${decodedPre.frame.globalSeq}`;
        if (session.seenTunnelPacketKeys.has(tunnelPacketKey)) return;
        while (session.seenTunnelPacketKeys.size >= 8192) {
          const oldestKey = session.seenTunnelPacketKeys.values().next().value;
          if (oldestKey === undefined) break;
          session.seenTunnelPacketKeys.delete(oldestKey);
        }
        session.seenTunnelPacketKeys.add(tunnelPacketKey);

        // Forward only through the privileged, lease-aware Linux gateway sidecar. No echo fallback.
        if (!gatewayIpc?.sendPacket(session.cid, session.tunnelLease.tunnelIpv4, clearIp)) {
          gatewayIpc?.connect();
        }
      } catch {
        udpAuthFailures += 1;
        return;
      }
    }

    const result = ingestBinaryFrame(session, verified.frame, null, rinfo.address);
    if (!result.ok) return;

    const telemetry = computeSessionTelemetry(session);
    const recQuantBits = telemetry.recommendedQuantizationBits;

    const ackPayload = new Uint8Array(5);
    const ackView = new DataView(ackPayload.buffer);
    ackView.setUint32(
      0,
      result.fecRecoveredSeq !== null && result.fecRecoveredSeq !== undefined
        ? result.fecRecoveredSeq >>> 0
        : 0xffffffff,
      false
    );
    ackPayload[4] = recQuantBits;

    const ackFrame = encodeStrataFrame({
      version: STRATA_VERSION,
      type: FrameType.ACK,
      pathSlot: (result.pathSlot ?? PathSlot.WS_PRIMARY) as PathSlot,
      flags: (verified.epoch & 0x3f) << 2,
      cidHex: session.cid,
      streamId: result.streamId ?? 0,
      globalSeq: result.globalSeq ?? 0,
      blockId: verified.epoch,
      fecK: 0,
      shardIndex: 0,
      originalLen: ackPayload.byteLength,
      payload: ackPayload,
    });
    const signedAck = signUdpDatagramWithKey(ackFrame, verified.macKey);
    udpServer.send(signedAck, rinfo.port, rinfo.address);
  });

  await new Promise<void>((resolve) => {
    let settled = false;
    const done = () => {
      if (!settled) {
        settled = true;
        resolve();
      }
    };
    udpServer.once('listening', () => {
      udpActive = true;
      activeUdpPort = udpServer.address().port;
      console.log(`Strata Authenticated UDP Dual-Link Ingress listening on udp://0.0.0.0:${activeUdpPort}`);
      done();
    });
    udpServer.once('error', () => {
      done();
    });
    udpServer.bind(bindUdpPort, '0.0.0.0');
  });

  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(bindPort, '0.0.0.0', () => {
      const addr = server.address();
      const actualPort = typeof addr === 'object' && addr ? addr.port : bindPort;
      console.log(`Strata Edge Bonding Concentrator listening on http://0.0.0.0:${actualPort}`);
      resolve();
    });
  });

  const actualAddr = server.address();
  const actualPort = typeof actualAddr === 'object' && actualAddr ? actualAddr.port : bindPort;

  const close = async () => {
    for (const s of sessions.values()) {
      cleanupSessionTimers(s);
      tunnelLeaseAllocator.release(s.cid);
      for (const set of s.sockets.values()) {
        for (const ws of set) {
          try {
            ws.close(1001, 'Server shutdown');
          } catch {
            // ignore
          }
        }
      }
    }
    gatewayIpc?.close();
    await new Promise<void>((resolve) => wss.close(() => resolve()));
    await new Promise<void>((resolve) => server.close(() => resolve()));
    try {
      udpServer.close();
    } catch {
      // ignore
    }
    activeUdpSocketRef = null;
    udpActive = false;
  };

  return {
    server,
    udpServer,
    port: actualPort,
    udpPort: activeUdpPort,
    close,
  };
}

const isMainEntry =
  process.env.STRATA_NO_AUTOSTART !== '1' &&
  typeof process.argv[1] === 'string' &&
  path.resolve(process.argv[1]) === __filename;

if (isMainEntry) {
  startServer().catch((err) => {
    console.error('Failed to start Strata Edge Bonding Concentrator:', err);
    process.exit(1);
  });
}
