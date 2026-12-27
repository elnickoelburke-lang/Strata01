#!/usr/bin/env node
/**
 * Strata Device 1 -> Strata Transport -> SemantLink Device 2 Verification Receiver.
 *
 * Joins an active Strata session created by Device 1, subscribes to the reserved semantic
 * stream (default streamId=2) over authenticated `/ws/strata`, verifies live `SL`/`SD`/`SA`/`SE v1`
 * binary frames and telemetry, validates pinned keyframe recovery over HTTP, and verifies
 * receiver-to-sender PLI acceptance (200) + 500 ms rate-limiting (429).
 *
 * Security:
 * - Never writes Bearer tokens to stdout or to the generated `Device2ReceiverEvidence` JSON.
 * - Strictly preserves provenance tagging (`physical_device` | `ci_emulator` | `ci_unit` | `simulated`).
 *
 * Usage:
 *   node scripts/verification/two-device-receiver.ts \
 *     --pairing-file /path/to/strata-two-device-pairing.json \
 *     [--expected-digests-file /path/to/strata-physical-verify-report.json] \
 *     [--provenance physical_device] \
 *     [--timeout-ms 12000] \
 *     [--out verification-artifacts/device2-receiver-report.json]
 *
 * Or with explicit credentials:
 *   node scripts/verification/two-device-receiver.ts \
 *     --url https://... --cid <16-hex> --token <session-token> [--stream-id 2]
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import WebSocket from 'ws';

import {
  CONTRACT_VERSION,
  DEFAULT_SEMANTIC_STREAM_ID,
  detectSemanticMagic,
  isReservedSemanticStreamId,
  normalizeQuantBits,
  parseSeV1Header,
} from '../../src/protocol/semanticContract.ts';
import {
  VERIFICATION_SCHEMA_VERSION,
  type Device1SenderEvidence,
  type Device2ReceiverEvidence,
  type EvidenceProvenance,
} from '../../src/verification/verificationSchema.ts';

export interface TwoDeviceReceiverOptions {
  concentratorUrl: string;
  cid: string;
  token: string;
  streamId?: number;
  timeoutMs?: number;
  provenance?: EvidenceProvenance;
  receiverKind?: Device2ReceiverEvidence['receiverKind'];
  expectedDigestsSha256?: string[];
  waitForMinFrames?: number;
}

interface FrameRecord {
  seq: number;
  magic: string;
  bytes: Uint8Array;
  sha256: string;
  seV1Valid: boolean;
}

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function normalizeHttpBaseUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl.trim());
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error(`Unsupported protocol "${parsed.protocol}"; expected http: or https:`);
  }
  return parsed.toString().replace(/\/+$/, '');
}

function httpToWsUrl(httpBaseUrl: string): string {
  if (httpBaseUrl.startsWith('https://')) {
    return `wss://${httpBaseUrl.slice('https://'.length)}/ws/strata`;
  }
  return `ws://${httpBaseUrl.slice('http://'.length)}/ws/strata`;
}

function inspectSemanticPayload(seq: number, payloadBase64: string): FrameRecord | null {
  if (!payloadBase64) return null;
  const bytes = new Uint8Array(Buffer.from(payloadBase64, 'base64'));
  const detected = detectSemanticMagic(bytes);
  const seHeader = detected === 'SE' ? parseSeV1Header(bytes) : null;
  return {
    seq,
    magic: detected ?? 'RAW',
    bytes,
    sha256: sha256Hex(bytes),
    seV1Valid: Boolean(seHeader),
  };
}

export async function runTwoDeviceReceiver(
  options: TwoDeviceReceiverOptions
): Promise<Device2ReceiverEvidence> {
  const concentratorUrl = normalizeHttpBaseUrl(options.concentratorUrl);
  const cid = options.cid.trim().toLowerCase();
  const token = options.token.trim();
  const streamId = options.streamId ?? DEFAULT_SEMANTIC_STREAM_ID;
  const timeoutMs = Math.max(1500, options.timeoutMs ?? 12_000);
  const provenance: EvidenceProvenance = options.provenance ?? 'physical_device';
  const receiverKind: Device2ReceiverEvidence['receiverKind'] =
    options.receiverKind ?? 'strata_two_device_cli';
  const waitForMinFrames = options.waitForMinFrames ?? 4;

  if (!/^[0-9a-f]{16}$/.test(cid)) {
    throw new Error(`Invalid CID "${cid}": expected 16 lowercase hex characters`);
  }
  if (!token) {
    throw new Error('Session token is required to join Strata session');
  }
  if (!isReservedSemanticStreamId(streamId)) {
    throw new Error(`Invalid semantic streamId ${streamId}: must be in reserved range 2..9`);
  }

  const authHeaders = {
    'Content-Type': 'application/json',
    'x-strata-cid': cid,
    Authorization: `Bearer ${token}`,
  };

  // 1. Join Device 1's existing session
  const joinRes = await fetch(`${concentratorUrl}/api/strata/session/join`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ cid, token }),
  });
  const joinedExistingSession = joinRes.status === 200;
  if (!joinedExistingSession) {
    throw new Error(`Failed to join Device 1 session (HTTP ${joinRes.status})`);
  }

  const seenFrames = new Map<string, FrameRecord>();
  const observedQuantBits = new Set<number>();
  let wsConnected = false;
  let telemetryReceived = false;

  const recordFrame = (seq: number, payloadBase64: string) => {
    const rec = inspectSemanticPayload(seq, payloadBase64);
    if (!rec) return;
    // Key by seq + sha256 so pinned replays and live frames don't double-count
    const key = `${rec.seq}:${rec.sha256}`;
    if (!seenFrames.has(key)) {
      seenFrames.set(key, rec);
    }
  };

  // 2. Open authenticated /ws/strata receiver socket and subscribe to streamId
  const wsUrl = httpToWsUrl(concentratorUrl);
  const ws = new WebSocket(wsUrl);

  const wsReady = new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Timed out waiting for WS auth confirmation')), 5000);
    ws.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    ws.on('open', () => {
      ws.send(
        JSON.stringify({
          kind: 'auth',
          cid,
          token,
          pathSlot: 2,
          role: 'receiver',
          subscribeStreams: [streamId],
        })
      );
    });
    ws.on('message', (data, isBinary) => {
      if (isBinary) return;
      try {
        const msg = JSON.parse(data.toString('utf8')) as Record<string, unknown>;
        const msgType = String(msg.type ?? msg.kind ?? '');
        if (msgType === 'connected') {
          wsConnected = true;
          clearTimeout(timer);
          resolve();
        } else if (msgType === 'telemetry') {
          telemetryReceived = true;
          const q = Number(msg.recommendedQuantizationBits);
          if (Number.isFinite(q)) observedQuantBits.add(normalizeQuantBits(q));
        } else if (msgType === 'semantic-frame' && Number(msg.streamId) === streamId) {
          const seq = Number(msg.seq ?? msg.chunkIdx ?? 0);
          recordFrame(seq, String(msg.payloadBase64 ?? ''));
        }
      } catch {
        // Ignore malformed non-JSON messages
      }
    });
  });

  try {
    await wsReady;

    // 3. Query HTTP sliding-window & pinned keyframe immediately (covers Device 1 bursts sent before join)
    let pinnedKeyframeRecoveredViaHttp = false;
    const pollHttpWindow = async () => {
      const framesRes = await fetch(
        `${concentratorUrl}/api/strata/stream/${streamId}/frames?afterSeq=-1`,
        { headers: authHeaders }
      );
      if (framesRes.status === 200) {
        const body = (await framesRes.json()) as {
          pinnedKeyframe?: { seq?: number; chunkIdx?: number; payloadBase64?: string } | null;
          frames?: Array<{ seq?: number; chunkIdx?: number; payloadBase64?: string }>;
        };
        if (body.pinnedKeyframe?.payloadBase64) {
          pinnedKeyframeRecoveredViaHttp = true;
          recordFrame(
            Number(body.pinnedKeyframe.seq ?? body.pinnedKeyframe.chunkIdx ?? 0),
            body.pinnedKeyframe.payloadBase64
          );
        }
        if (Array.isArray(body.frames)) {
          for (const f of body.frames) {
            if (f.payloadBase64) {
              recordFrame(Number(f.seq ?? f.chunkIdx ?? 0), f.payloadBase64);
            }
          }
        }
      }
    };

    await pollHttpWindow();

    // Wait up to timeoutMs for live frames & telemetry if not all 4 canonical frame types arrived yet
    const deadline = Date.now() + timeoutMs;
    const hasAllFourMagics = () => {
      const magics = new Set(Array.from(seenFrames.values()).map((f) => f.magic));
      return (
        seenFrames.size >= waitForMinFrames &&
        magics.has('SL') &&
        magics.has('SD') &&
        magics.has('SA') &&
        magics.has('SE') &&
        telemetryReceived
      );
    };

    while (!hasAllFourMagics() && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 250));
      if (!pinnedKeyframeRecoveredViaHttp) {
        await pollHttpWindow();
      }
    }

    // Final HTTP snapshot sync
    await pollHttpWindow();

    // 4. Query /api/strata/introspect to record canonical quantization telemetry
    const introRes = await fetch(`${concentratorUrl}/api/strata/introspect`, {
      headers: authHeaders,
    });
    if (introRes.status === 200) {
      const intro = (await introRes.json()) as { recommendedQuantizationBits?: number };
      if (Number.isFinite(Number(intro.recommendedQuantizationBits))) {
        observedQuantBits.add(normalizeQuantBits(Number(intro.recommendedQuantizationBits)));
      }
    }

    // 5. Exercise receiver-to-sender PLI (200 OK) + immediate 500 ms rate-limit burst (429)
    const pli1 = await fetch(`${concentratorUrl}/api/strata/stream/${streamId}/pli`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        reason: 'two-device-verification-pli',
        requestedAtMs: Date.now(),
      }),
    });
    const pliSent = true;
    const pliAccepted = pli1.status === 200;

    const pli2 = await fetch(`${concentratorUrl}/api/strata/stream/${streamId}/pli`, {
      method: 'POST',
      headers: authHeaders,
      body: JSON.stringify({
        reason: 'two-device-verification-rate-limit-check',
        requestedAtMs: Date.now(),
      }),
    });
    const pliRateLimitVerified = pli2.status === 429;

    // 6. Aggregate frame metrics & cross-check Device 1 SHA-256 digests if provided
    const frames = Array.from(seenFrames.values());
    const slCount = frames.filter((f) => f.magic === 'SL').length;
    const sdCount = frames.filter((f) => f.magic === 'SD').length;
    const saCount = frames.filter((f) => f.magic === 'SA').length;
    const seCount = frames.filter((f) => f.magic === 'SE').length;
    const seV1HeadersValid = frames.filter((f) => f.seV1Valid).length;

    let matchedDigestsCount: number | undefined;
    if (options.expectedDigestsSha256 && options.expectedDigestsSha256.length > 0) {
      const rxSet = new Set(frames.map((f) => f.sha256));
      matchedDigestsCount = options.expectedDigestsSha256.filter((d) => rxSet.has(d)).length;
    }

    return {
      schemaVersion: VERIFICATION_SCHEMA_VERSION,
      contractVersion: CONTRACT_VERSION,
      receiverKind,
      provenance,
      capturedAtIso: new Date().toISOString(),
      concentratorUrl,
      cid,
      streamId,
      joinedExistingSession,
      wsConnected,
      framesReceived: {
        total: frames.length,
        slCount,
        sdCount,
        saCount,
        seCount,
        seV1HeadersValid,
        ...(matchedDigestsCount !== undefined ? { matchedDigestsCount } : {}),
      },
      pinnedKeyframeRecoveredViaHttp,
      pliSent,
      pliAccepted,
      pliRateLimitVerified,
      telemetryReceived,
      observedQuantBits: Array.from(observedQuantBits),
      notes: `Joined CID ${cid} on streamId=${streamId}; observed ${frames.length} unique semantic frames`,
    };
  } finally {
    if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
      ws.close();
    }
  }
}

function parseCliArgs(argv: string[]): Record<string, string> {
  const args: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (key.startsWith('--')) {
      const val = argv[i + 1];
      if (val && !val.startsWith('--')) {
        args[key.slice(2)] = val;
        i += 1;
      } else {
        args[key.slice(2)] = 'true';
      }
    }
  }
  return args;
}

async function main() {
  const args = parseCliArgs(process.argv.slice(2));

  let concentratorUrl = args.url || '';
  let cid = args.cid || '';
  let token = args.token || '';
  let streamId = args['stream-id'] ? Number(args['stream-id']) : DEFAULT_SEMANTIC_STREAM_ID;

  if (args['pairing-file']) {
    const pairingRaw = JSON.parse(fs.readFileSync(args['pairing-file'], 'utf8')) as {
      concentratorUrl?: string;
      cid?: string;
      token?: string;
      streamId?: number;
    };
    concentratorUrl = concentratorUrl || pairingRaw.concentratorUrl || '';
    cid = cid || pairingRaw.cid || '';
    token = token || pairingRaw.token || '';
    if (!args['stream-id'] && pairingRaw.streamId) {
      streamId = Number(pairingRaw.streamId);
    }
  }

  let expectedDigestsSha256: string[] | undefined;
  if (args['expected-digests-file'] && fs.existsSync(args['expected-digests-file'])) {
    const d1 = JSON.parse(fs.readFileSync(args['expected-digests-file'], 'utf8')) as Partial<Device1SenderEvidence>;
    if (Array.isArray(d1.semanticFramesSent?.frameDigestsSha256)) {
      expectedDigestsSha256 = d1.semanticFramesSent.frameDigestsSha256;
    }
  }

  const provenance = (args.provenance as EvidenceProvenance) || 'physical_device';
  const timeoutMs = args['timeout-ms'] ? Number(args['timeout-ms']) : 12_000;
  const outPath = args.out || 'verification-artifacts/device2-receiver-report.json';

  const evidence = await runTwoDeviceReceiver({
    concentratorUrl,
    cid,
    token,
    streamId,
    timeoutMs,
    provenance,
    receiverKind: args['receiver-kind'] as Device2ReceiverEvidence['receiverKind'] | undefined,
    expectedDigestsSha256,
  });

  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(evidence, null, 2) + '\n', 'utf8');
  console.log(`Device 2 receiver report written: ${outPath}`);
  console.log(
    `Summary: CID=${evidence.cid} stream=${evidence.streamId} frames=${evidence.framesReceived.total} (SL=${evidence.framesReceived.slCount}, SD=${evidence.framesReceived.sdCount}, SA=${evidence.framesReceived.saCount}, SE=${evidence.framesReceived.seCount}) pinnedKF=${evidence.pinnedKeyframeRecoveredViaHttp} pli=${evidence.pliAccepted}/${evidence.pliRateLimitVerified}`
  );
}

const isEntrypoint =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntrypoint) {
  main().catch((err) => {
    console.error(`Two-device receiver error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
