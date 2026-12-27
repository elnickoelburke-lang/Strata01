/**
 * Zero-Cost Physical Verification Pipeline Automated Test Suite.
 *
 * Verifies:
 *   1. Strict 4-tier provenance separation (simulated | ci_unit | ci_emulator | physical_device)
 *   2. Anti-emulator spoofing guard (rejects QEMU / Ranchu / sdk_gphone claiming physical_device)
 *   3. Honest AWAITING_HARDWARE baseline when only CI / simulated / emulator checks exist
 *   4. Live Two-Device Verification Mode (Device 1 -> Strata Server -> two-device-receiver.ts)
 *      with Contract v1.1.0 SL/SD/SA/SE v1 frames, pinned keyframe recovery, PLI 200/429,
 *      SHA-256 digest matching, and zero Bearer token leakage
 *   5. Full PHYSICAL_VERIFIED vs PARTIAL_PHYSICAL evaluation rules & Markdown summary output
 *
 * Run with:
 *   STRATA_NO_AUTOSTART=1 node --test tests/verification-pipeline.test.ts
 */

import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, describe, it } from 'node:test';

import {
  CONTRACT_VERSION,
  FLAG_SEMANTIC_KEYFRAME,
  SE_V1_HEADER_BYTES,
} from '../src/protocol/semanticContract.ts';
import { FrameType, PathSlot, STRATA_VERSION, encodeStrataFrame } from '../src/protocol/wire.ts';
import {
  VERIFICATION_SCHEMA_VERSION,
  auditPhysicalDeviceIdentity,
  buildVerificationReport,
  renderHumanSummaryMarkdown,
  type AdbDeviceIdentity,
  type Device1SenderEvidence,
  type Device2ReceiverEvidence,
  type VerificationCheckRecord,
} from '../src/verification/verificationSchema.ts';
import { runTwoDeviceReceiver } from '../scripts/verification/two-device-receiver.ts';
import { startServer, type StartServerHandle } from '../server.ts';

process.env.STRATA_NO_AUTOSTART = '1';

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function makeSampleSl(): Uint8Array {
  const buf = new Uint8Array(64);
  buf[0] = 0x53; // S
  buf[1] = 0x4c; // L
  buf[2] = 0x02;
  buf[3] = 16;
  for (let i = 4; i < buf.length; i++) buf[i] = (i * 7) & 0xff;
  return buf;
}

function makeSampleSd(): Uint8Array {
  const buf = new Uint8Array(40);
  buf[0] = 0x53; // S
  buf[1] = 0x44; // D
  buf[2] = 0x02;
  buf[3] = 12;
  for (let i = 4; i < buf.length; i++) buf[i] = (i * 11) & 0xff;
  return buf;
}

function makeSampleSa(): Uint8Array {
  const buf = new Uint8Array(48);
  buf[0] = 0x53; // S
  buf[1] = 0x41; // A
  buf[2] = 0x02;
  buf[3] = 8;
  for (let i = 4; i < buf.length; i++) buf[i] = (i * 5) & 0xff;
  return buf;
}

function makeSampleSeV1(): Uint8Array {
  const buf = new Uint8Array(SE_V1_HEADER_BYTES + 48);
  buf[0] = 0x53; // S
  buf[1] = 0x45; // E
  buf[2] = 0x01; // v1
  buf[3] = 0x01; // AES-256-GCM
  for (let i = 4; i < buf.length; i++) buf[i] = (i * 17 + 3) & 0xff;
  return buf;
}

const GENUINE_PIXEL_DEVICE: AdbDeviceIdentity = {
  serial: '3A141FDH200999',
  manufacturer: 'Google',
  model: 'Pixel 8 Pro',
  brand: 'google',
  device: 'husky',
  hardware: 'husky',
  product: 'husky',
  fingerprint: 'google/husky/husky:15/AP3A.241105.007/12470370:user/release-keys',
  characteristics: 'nosdcard',
  kernelQemu: '0',
  androidRelease: '15',
  apiLevel: 35,
};

const EMULATOR_AVD_DEVICE: AdbDeviceIdentity = {
  serial: 'emulator-5554',
  manufacturer: 'Google',
  model: 'sdk_gphone64_x86_64',
  brand: 'google',
  device: 'emu64x',
  hardware: 'ranchu',
  product: 'sdk_gphone64_x86_64',
  fingerprint: 'google/sdk_gphone64_x86_64/emu64x:14/UE1A.230829.036/11228894:userdebug/dev-keys',
  characteristics: 'emulator',
  kernelQemu: '1',
  androidRelease: '14',
  apiLevel: 34,
};

function makeDevice1Fixture(overrides?: Partial<Device1SenderEvidence>): Device1SenderEvidence {
  return {
    schemaVersion: VERIFICATION_SCHEMA_VERSION,
    contractVersion: CONTRACT_VERSION,
    appId: 'io.strata.duallink.verify',
    appVersion: '0.5.0-verify',
    claimedProvenance: 'physical_device',
    capturedAtIso: '2026-12-27T12:00:00.000Z',
    concentratorUrl: 'https://example.strata.test',
    cid: 'a1b2c3d4e5f60718',
    p384Epoch: 1,
    p384KeyFp: 'ab12cd34ef56',
    device: GENUINE_PIXEL_DEVICE,
    radios: [
      { slot: 0, label: 'Wi-Fi', available: true, rttMs: 18.4, observedIp: '203.0.113.10' },
      { slot: 1, label: 'Cellular 5G/LTE', available: true, rttMs: 39.2, observedIp: '198.51.100.42' },
      { slot: 2, label: 'Satellite NTN', available: false, rttMs: null, observedIp: null },
    ],
    distinctObservedIps: ['203.0.113.10', '198.51.100.42'],
    handoffCount: 2,
    quantBitsObserved: [16, 8, 16],
    semanticFramesSent: {
      streamId: 2,
      slCount: 2,
      sdCount: 1,
      saCount: 3,
      seCount: 1,
      ackedCount: 7,
    },
    failoverDrill: {
      executed: true,
      wifiDroppedMidStream: true,
      survivedOnCellular: true,
      recoveredWhenWifiReturned: true,
      detail: 'Survived Wi-Fi drop on 5G/LTE and restored dual-radio',
    },
    vpnCheck: {
      attempted: true,
      consentOutcome: 'granted',
      tunEstablished: true,
      safeFallbackVerified: false,
      detail: 'TUN 10.88.0.2/24 established',
    },
    ...overrides,
  };
}

describe('Zero-Cost Physical Verification Pipeline', () => {
  let srv: StartServerHandle;
  let baseUrl = '';

  before(async () => {
    srv = await startServer({ port: 0, udpPort: 0, enableVite: false });
    baseUrl = `http://127.0.0.1:${srv.port}`;
  });

  after(async () => {
    await srv.close();
  });

  it('rejects Android Emulator / QEMU devices claiming physical_device and flags spoof warnings', () => {
    const auditEmu = auditPhysicalDeviceIdentity(EMULATOR_AVD_DEVICE);
    assert.equal(auditEmu.isLikelyEmulator, true);
    assert.equal(auditEmu.resolvedProvenance, 'ci_emulator');
    assert.ok(auditEmu.reasons.length >= 2);

    const auditReal = auditPhysicalDeviceIdentity(GENUINE_PIXEL_DEVICE);
    assert.equal(auditReal.isLikelyEmulator, false);
    assert.equal(auditReal.resolvedProvenance, 'physical_device');

    const spoofedReport = buildVerificationReport({
      automatedChecks: [],
      device1Evidence: makeDevice1Fixture({
        claimedProvenance: 'physical_device',
        device: EMULATOR_AVD_DEVICE,
      }),
    });

    assert.equal(spoofedReport.physicalVerificationStatus, 'AWAITING_HARDWARE');
    assert.equal(spoofedReport.summary.passedByProvenance.physical_device, 0);
    assert.ok(spoofedReport.summary.emulatorSpoofWarnings.length === 1);
    const ph1 = spoofedReport.checks.find((c) => c.id === 'PH-1');
    assert.equal(ph1?.status, 'failed');
    assert.equal(ph1?.provenance, 'ci_emulator');
  });

  it('keeps physicalVerificationStatus at AWAITING_HARDWARE when only ci_unit, simulated, and ci_emulator checks pass', () => {
    const ciChecks: VerificationCheckRecord[] = [
      {
        id: 'CI-WEB-1',
        name: 'Vite build',
        category: 'web_build',
        provenance: 'ci_unit',
        status: 'passed',
        detail: 'ok',
      },
      {
        id: 'SIM-1',
        name: 'Simulated WebView bridge',
        category: 'native_bridge',
        provenance: 'simulated',
        status: 'passed',
        detail: 'ok',
      },
      {
        id: 'CI-EMU-1',
        name: 'AVD API 34 launch',
        category: 'emulator_smoke',
        provenance: 'ci_emulator',
        status: 'passed',
        detail: 'ok',
      },
    ];

    const report = buildVerificationReport({ automatedChecks: ciChecks });
    assert.equal(report.physicalVerificationStatus, 'AWAITING_HARDWARE');
    assert.equal(report.summary.passedByProvenance.ci_unit, 1);
    assert.equal(report.summary.passedByProvenance.simulated, 1);
    assert.equal(report.summary.passedByProvenance.ci_emulator, 1);
    assert.equal(report.summary.passedByProvenance.physical_device, 0);
    assert.equal(report.awaitingExternalHardware.length, 8);

    const md = renderHumanSummaryMarkdown(report);
    assert.match(md, /AWAITING_HARDWARE/);
    assert.match(md, /PH-1/);
    assert.match(md, /PH-7/);
    assert.match(md, /PH-8/);
  });

  it('runs live Two-Device Verification Mode (Device 1 -> Strata Server -> two-device-receiver.ts) with zero token leakage', async () => {
    // 1. Device 1 creates a live Strata session and streams genuine SL, SD, SA, SE v1 frames on streamId=2
    const sessRes = await fetch(`${baseUrl}/api/strata/session`, { method: 'POST' });
    assert.equal(sessRes.status, 200);
    const { cid, token } = (await sessRes.json()) as { cid: string; token: string };

    const sl = makeSampleSl();
    const sd = makeSampleSd();
    const sa = makeSampleSa();
    const se = makeSampleSeV1();
    const payloads = [
      { bytes: sl, isKf: true },
      { bytes: sd, isKf: false },
      { bytes: sa, isKf: false },
      { bytes: se, isKf: true },
    ];
    const expectedDigests = payloads.map((p) => sha256Hex(p.bytes));

    for (let i = 0; i < payloads.length; i++) {
      const frame = encodeStrataFrame({
        version: STRATA_VERSION,
        type: FrameType.DATA,
        pathSlot: PathSlot.HTTP_FETCH,
        flags: payloads[i].isKf ? FLAG_SEMANTIC_KEYFRAME : 0,
        cidHex: cid,
        streamId: 2,
        globalSeq: i,
        blockId: 0,
        fecK: 0,
        shardIndex: 0,
        originalLen: payloads[i].bytes.byteLength,
        payload: payloads[i].bytes,
      });
      const ingRes = await fetch(`${baseUrl}/api/strata/ingest/1`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/octet-stream',
          'x-strata-cid': cid,
          Authorization: `Bearer ${token}`,
        },
        body: Buffer.from(frame),
      });
      assert.equal(ingRes.status, 200);
    }

    // 2. Device 2 joins the live session via runTwoDeviceReceiver() (tagged ci_unit here because it runs on localhost)
    const d2Evidence = await runTwoDeviceReceiver({
      concentratorUrl: baseUrl,
      cid,
      token,
      streamId: 2,
      timeoutMs: 4000,
      provenance: 'ci_unit',
      expectedDigestsSha256: expectedDigests,
    });

    assert.equal(d2Evidence.joinedExistingSession, true);
    assert.equal(d2Evidence.wsConnected, true);
    assert.equal(d2Evidence.telemetryReceived, true);
    assert.equal(d2Evidence.pinnedKeyframeRecoveredViaHttp, true);
    assert.equal(d2Evidence.pliSent, true);
    assert.equal(d2Evidence.pliAccepted, true);
    assert.equal(d2Evidence.pliRateLimitVerified, true);
    assert.equal(d2Evidence.framesReceived.slCount, 1);
    assert.equal(d2Evidence.framesReceived.sdCount, 1);
    assert.equal(d2Evidence.framesReceived.saCount, 1);
    assert.equal(d2Evidence.framesReceived.seCount, 1);
    assert.equal(d2Evidence.framesReceived.seV1HeadersValid, 1);
    assert.equal(d2Evidence.framesReceived.matchedDigestsCount, 4);
    for (const q of d2Evidence.observedQuantBits) {
      assert.ok([16, 12, 8].includes(q), `Unexpected quantization bit depth ${q}`);
    }

    // Security check: Bearer session token must NEVER appear anywhere in serialized Device 2 JSON
    const serialized = JSON.stringify(d2Evidence);
    assert.equal(serialized.includes(token), false, 'Session token leaked into Device 2 evidence JSON!');
  });

  it('distinguishes PARTIAL_PHYSICAL from PHYSICAL_VERIFIED based on mandatory PH-1..PH-7 criteria', () => {
    const d1 = makeDevice1Fixture();
    const d2: Device2ReceiverEvidence = {
      schemaVersion: VERIFICATION_SCHEMA_VERSION,
      contractVersion: CONTRACT_VERSION,
      receiverKind: 'semantlink_v2_device',
      provenance: 'physical_device',
      capturedAtIso: '2026-12-27T12:01:00.000Z',
      concentratorUrl: 'https://example.strata.test',
      cid: d1.cid!,
      streamId: 2,
      joinedExistingSession: true,
      wsConnected: true,
      framesReceived: {
        total: 7,
        slCount: 2,
        sdCount: 1,
        saCount: 3,
        seCount: 1,
        seV1HeadersValid: 1,
      },
      pinnedKeyframeRecoveredViaHttp: true,
      pliSent: true,
      pliAccepted: true,
      pliRateLimitVerified: true,
      telemetryReceived: true,
      observedQuantBits: [16, 8],
    };

    // Missing Device 2 -> PARTIAL_PHYSICAL (PH-7 still awaiting)
    const partial = buildVerificationReport({
      automatedChecks: [],
      device1Evidence: d1,
      device2Evidence: null,
    });
    assert.equal(partial.physicalVerificationStatus, 'PARTIAL_PHYSICAL');
    assert.ok(partial.awaitingExternalHardware.some((a) => a.id === 'PH-7'));

    // Single observed IP -> PARTIAL_PHYSICAL (PH-2 fails)
    const singleIp = buildVerificationReport({
      automatedChecks: [],
      device1Evidence: makeDevice1Fixture({ distinctObservedIps: ['203.0.113.10'] }),
      device2Evidence: d2,
    });
    assert.equal(singleIp.physicalVerificationStatus, 'PARTIAL_PHYSICAL');
    assert.equal(singleIp.checks.find((c) => c.id === 'PH-2')?.status, 'failed');

    // Full genuine physical Device 1 + matching Device 2 -> PHYSICAL_VERIFIED (PH-8 optional remains awaiting)
    const verified = buildVerificationReport({
      automatedChecks: [],
      device1Evidence: d1,
      device2Evidence: d2,
    });
    assert.equal(verified.physicalVerificationStatus, 'PHYSICAL_VERIFIED');
    assert.equal(verified.summary.passedByProvenance.physical_device, 7);
    assert.deepEqual(
      verified.awaitingExternalHardware.map((a) => a.id),
      ['PH-8']
    );
  });
});
