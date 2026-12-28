/**
 * Strata01 + SemantLink v2 Zero-Cost Physical Verification Schema & Evaluator.
 *
 * Strictly separates test provenance across four non-overlapping tiers:
 *   - `simulated`       : In-memory mocks / unit-level host doubles
 *   - `ci_unit`         : Automated protocol, server, Rust, and Android JVM tests
 *   - `ci_emulator`     : Android Emulator (AVD) smoke/ADB runs on CI or local host
 *   - `physical_device` : Genuine non-emulator physical Android hardware with verified
 *                         anti-spoofing device properties and observed radio telemetry
 *
 * Zero external dependencies. Compatible with Node 22 native TypeScript strip-types and Vite.
 */

import { CONTRACT_VERSION } from '../protocol/semanticContract.ts';

export const VERIFICATION_SCHEMA_VERSION = '1.0.0' as const;

export type EvidenceProvenance = 'simulated' | 'ci_unit' | 'ci_emulator' | 'physical_device';
export type CheckStatus = 'passed' | 'failed' | 'skipped' | 'awaiting_hardware';
export type PhysicalVerificationStatus = 'AWAITING_HARDWARE' | 'PARTIAL_PHYSICAL' | 'PHYSICAL_VERIFIED';

export interface VerificationCheckRecord {
  id: string;
  name: string;
  category:
    | 'web_build'
    | 'contract_v110'
    | 'native_bridge'
    | 'rust_core'
    | 'android_jvm'
    | 'android_apk'
    | 'emulator_smoke'
    | 'physical_radio'
    | 'physical_failover'
    | 'physical_vpn'
    | 'two_device_e2e'
    | 'security';
  provenance: EvidenceProvenance;
  status: CheckStatus;
  durationMs?: number;
  detail: string;
  observedAtIso?: string;
}

export interface AdbDeviceIdentity {
  serial?: string;
  manufacturer: string;
  model: string;
  brand?: string;
  device?: string;
  hardware: string;
  product?: string;
  fingerprint: string;
  characteristics?: string;
  kernelQemu?: string;
  androidRelease: string;
  apiLevel: number;
}

export interface RadioObservation {
  slot: number;
  label: string;
  available: boolean;
  rttMs: number | null;
  observedIp: string | null;
}

export interface Device1SenderEvidence {
  schemaVersion: string;
  contractVersion: string;
  appId: string;
  appVersion: string;
  claimedProvenance: 'physical_device' | 'emulator';
  capturedAtIso: string;
  concentratorUrl: string;
  cid: string | null;
  p384Epoch: number | null;
  p384KeyFp: string | null;
  device: AdbDeviceIdentity;
  radios: RadioObservation[];
  distinctObservedIps: string[];
  handoffCount: number;
  quantBitsObserved: number[];
  semanticFramesSent: {
    streamId: number;
    slCount: number;
    sdCount: number;
    saCount: number;
    seCount: number;
    ackedCount: number;
    frameDigestsSha256?: string[];
  };
  failoverDrill: {
    executed: boolean;
    wifiDroppedMidStream: boolean;
    survivedOnCellular: boolean;
    recoveredWhenWifiReturned: boolean;
    detail?: string;
  };
  vpnCheck: {
    attempted: boolean;
    consentOutcome: 'granted' | 'denied' | 'not_attempted' | 'error';
    tunEstablished: boolean;
    safeFallbackVerified: boolean;
    detail?: string;
  };
}

export interface Device2ReceiverEvidence {
  schemaVersion: string;
  contractVersion: string;
  receiverKind: 'semantlink_v2_device' | 'strata_two_device_cli' | 'browser_receiver';
  provenance: EvidenceProvenance;
  capturedAtIso: string;
  concentratorUrl: string;
  cid: string;
  streamId: number;
  joinedExistingSession: boolean;
  wsConnected: boolean;
  framesReceived: {
    total: number;
    slCount: number;
    sdCount: number;
    saCount: number;
    seCount: number;
    seV1HeadersValid: number;
    matchedDigestsCount?: number;
  };
  pinnedKeyframeRecoveredViaHttp: boolean;
  pliSent: boolean;
  pliAccepted: boolean;
  pliRateLimitVerified: boolean;
  telemetryReceived: boolean;
  observedQuantBits: number[];
  notes?: string;
}

export interface EmulatorSpoofAudit {
  isLikelyEmulator: boolean;
  reasons: string[];
  resolvedProvenance: 'physical_device' | 'ci_emulator';
}

export interface VerificationReport {
  schemaVersion: typeof VERIFICATION_SCHEMA_VERSION;
  contractVersion: typeof CONTRACT_VERSION;
  generatedAtIso: string;
  physicalVerificationStatus: PhysicalVerificationStatus;
  summary: {
    totalChecks: number;
    passedByProvenance: Record<EvidenceProvenance, number>;
    failedByProvenance: Record<EvidenceProvenance, number>;
    awaitingHardwareCount: number;
    emulatorSpoofWarnings: string[];
  };
  hardwareAudit: EmulatorSpoofAudit | null;
  device1Evidence: Device1SenderEvidence | null;
  device2Evidence: Device2ReceiverEvidence | null;
  checks: VerificationCheckRecord[];
  awaitingExternalHardware: Array<{
    id: string;
    requirement: string;
    reason: string;
  }>;
}

export const REQUIRED_PHYSICAL_HARDWARE_CHECKS: Array<{
  id: string;
  name: string;
  category: VerificationCheckRecord['category'];
  requirement: string;
}> = [
  {
    id: 'PH-1',
    name: 'Genuine Non-Emulator Android Hardware Identity',
    category: 'physical_radio',
    requirement: 'Physical Android handset (API 28-35) with verified non-emulator hardware/build properties.',
  },
  {
    id: 'PH-2',
    name: 'Simultaneous Physical Wi-Fi (Slot 0) + Cellular 5G/LTE (Slot 1) Pinning',
    category: 'physical_radio',
    requirement: 'Both Wi-Fi and 5G/LTE radios online concurrently with at least 2 distinct observed public ISP/carrier IPs.',
  },
  {
    id: 'PH-3',
    name: 'Mutual P-384 Handshake Over Pinned Physical Radio',
    category: 'physical_radio',
    requirement: 'Completed ECDH/ECDSA P-384 epoch handshake with matching server key fingerprint on physical device.',
  },
  {
    id: 'PH-4',
    name: 'SemantLink v2 Contract v1.1.0 Genuine Frame Burst (SL/SD/SA/SE v1)',
    category: 'physical_radio',
    requirement: 'Dispatched SL, SD, SA, and 32-byte E2EE SE v1 frames on reserved streamId 2..9 across pinned radios with server ACKs.',
  },
  {
    id: 'PH-5',
    name: 'Live Mid-Stream Physical Wi-Fi Drop -> Cellular Survival & Recovery',
    category: 'physical_failover',
    requirement: 'Wi-Fi toggled OFF mid-stream on physical handset; session survived on 5G/LTE without CID reset and restored dual-radio when Wi-Fi returned.',
  },
  {
    id: 'PH-6',
    name: 'Android VpnService Consent & Safe Fallback / TUN Verification',
    category: 'physical_vpn',
    requirement: 'Live Android OS VpnService consent dialog verified; grant passes only after StrataVpnService reports an established lease-backed TUN, while denial passes only when an established HTTPS Dual-Radio session remains available.',
  },
  {
    id: 'PH-7',
    name: 'Two-Device End-to-End (Strata Device 1 -> Strata Transport -> SemantLink Device 2)',
    category: 'two_device_e2e',
    requirement: 'Independent Device 2 joined Device 1 CID, received real-time SL/SD/SA/SE frames + telemetry, recovered pinned keyframe, and validated PLI.',
  },
  {
    id: 'PH-8',
    name: 'Android 15+ Direct-to-Phone Satellite NTN Slot 2 Detection (Optional Hardware)',
    category: 'physical_radio',
    requirement: 'Verified on an Android 15 (API 35+) handset with carrier NTN satellite support (optional for baseline dual-link sign-off).',
  },
];

const EMULATOR_MARKERS = [
  'goldfish',
  'ranchu',
  'sdk_gphone',
  'emulator',
  'generic_x86',
  'generic_arm',
  'android sdk built for',
  'genymotion',
  'vbox',
  'cuttlefish',
];

/**
 * Inspects Android device build/ADB properties to reject emulator spoofing.
 * Never allows an Android Emulator (AVD / Cuttlefish / Genymotion) to pass as `physical_device`.
 */
export function auditPhysicalDeviceIdentity(device: AdbDeviceIdentity): EmulatorSpoofAudit {
  const reasons: string[] = [];
  const combined = [
    device.manufacturer,
    device.model,
    device.brand ?? '',
    device.device ?? '',
    device.hardware,
    device.product ?? '',
    device.fingerprint,
    device.characteristics ?? '',
  ]
    .join(' ')
    .toLowerCase();

  if (device.kernelQemu === '1') {
    reasons.push('ro.kernel.qemu=1 indicates QEMU/Android Emulator');
  }
  if ((device.characteristics ?? '').toLowerCase().includes('emulator')) {
    reasons.push('ro.build.characteristics contains emulator');
  }
  for (const marker of EMULATOR_MARKERS) {
    if (combined.includes(marker)) {
      reasons.push(`Device properties contain emulator marker "${marker}"`);
    }
  }
  if (!device.manufacturer || device.manufacturer.toLowerCase() === 'unknown') {
    reasons.push('Device manufacturer is missing or unknown');
  }
  if (!device.model || device.model.toLowerCase() === 'unknown') {
    reasons.push('Device model is missing or unknown');
  }
  if (!Number.isInteger(device.apiLevel) || device.apiLevel < 28) {
    reasons.push(`Android API level (${device.apiLevel}) below minimum supported API 28`);
  }

  const isLikelyEmulator = reasons.length > 0;
  return {
    isLikelyEmulator,
    reasons,
    resolvedProvenance: isLikelyEmulator ? 'ci_emulator' : 'physical_device',
  };
}

export function buildVerificationReport(input: {
  automatedChecks: VerificationCheckRecord[];
  device1Evidence?: Device1SenderEvidence | null;
  device2Evidence?: Device2ReceiverEvidence | null;
  generatedAtIso?: string;
}): VerificationReport {
  const generatedAtIso = input.generatedAtIso ?? new Date().toISOString();
  const device1 = input.device1Evidence ?? null;
  const device2 = input.device2Evidence ?? null;
  const checks: VerificationCheckRecord[] = [...input.automatedChecks];
  const emulatorSpoofWarnings: string[] = [];

  let hardwareAudit: EmulatorSpoofAudit | null = null;
  if (device1) {
    hardwareAudit = auditPhysicalDeviceIdentity(device1.device);
    if (device1.claimedProvenance === 'physical_device' && hardwareAudit.isLikelyEmulator) {
      emulatorSpoofWarnings.push(
        `Device 1 claimed physical_device but failed anti-emulator audit: ${hardwareAudit.reasons.join('; ')}`
      );
    }
  }

  const prov: EvidenceProvenance = hardwareAudit?.resolvedProvenance ?? 'physical_device';
  const isGenuinePhysical = Boolean(device1 && hardwareAudit && !hardwareAudit.isLikelyEmulator);

  const pushHardwareCheck = (
    id: string,
    status: CheckStatus,
    detail: string,
    provenanceOverride?: EvidenceProvenance
  ) => {
    const meta = REQUIRED_PHYSICAL_HARDWARE_CHECKS.find((c) => c.id === id)!;
    checks.push({
      id: meta.id,
      name: meta.name,
      category: meta.category,
      provenance: provenanceOverride ?? (device1 ? prov : 'physical_device'),
      status,
      detail,
      observedAtIso: device1?.capturedAtIso,
    });
  };

  if (!device1) {
    for (const req of REQUIRED_PHYSICAL_HARDWARE_CHECKS) {
      pushHardwareCheck(req.id, 'awaiting_hardware', `Awaiting physical Android hardware run: ${req.requirement}`, 'physical_device');
    }
  } else {
    // PH-1: Non-emulator hardware identity
    pushHardwareCheck(
      'PH-1',
      isGenuinePhysical ? 'passed' : 'failed',
      isGenuinePhysical
        ? `Verified physical handset: ${device1.device.manufacturer} ${device1.device.model} (Android ${device1.device.androidRelease}, API ${device1.device.apiLevel})`
        : `Rejected as non-physical/emulator: ${hardwareAudit!.reasons.join('; ')}`
    );

    // PH-2: Dual physical radios + distinct observed IPs
    const wifiUp = device1.radios.some((r) => r.slot === 0 && r.available);
    const cellUp = device1.radios.some((r) => r.slot === 1 && r.available);
    const distinctIps = Array.from(new Set(device1.distinctObservedIps.filter(Boolean)));
    const ph2Pass = isGenuinePhysical && wifiUp && cellUp && distinctIps.length >= 2;
    pushHardwareCheck(
      'PH-2',
      !isGenuinePhysical ? 'failed' : ph2Pass ? 'passed' : 'failed',
      ph2Pass
        ? `Wi-Fi (Slot 0) + 5G/LTE (Slot 1) active simultaneously with ${distinctIps.length} distinct observed IPs`
        : `Requires genuine physical Wi-Fi + Cellular with >=2 distinct observed IPs (wifi=${wifiUp}, cell=${cellUp}, distinctIps=${distinctIps.length})`
    );

    // PH-3: P-384 handshake
    const ph3Pass = Boolean(device1.p384Epoch && device1.p384Epoch >= 1 && device1.p384KeyFp);
    pushHardwareCheck(
      'PH-3',
      !isGenuinePhysical && ph3Pass ? 'passed' : ph3Pass ? 'passed' : 'failed',
      ph3Pass
        ? `Mutual P-384 Epoch ${device1.p384Epoch} verified (fp=${device1.p384KeyFp})`
        : 'P-384 handshake did not complete on device'
    );

    // PH-4: Contract v1.1.0 SL/SD/SA/SE burst
    const sf = device1.semanticFramesSent;
    const ph4Pass =
      sf.streamId >= 2 &&
      sf.streamId <= 9 &&
      sf.slCount >= 1 &&
      sf.sdCount >= 1 &&
      sf.saCount >= 1 &&
      sf.seCount >= 1 &&
      sf.ackedCount >= 4;
    pushHardwareCheck(
      'PH-4',
      ph4Pass ? 'passed' : 'failed',
      ph4Pass
        ? `streamId=${sf.streamId}: sent SL=${sf.slCount}, SD=${sf.sdCount}, SA=${sf.saCount}, SE=${sf.seCount} (acked=${sf.ackedCount})`
        : `Incomplete semantic burst on streamId=${sf.streamId} (SL=${sf.slCount}, SD=${sf.sdCount}, SA=${sf.saCount}, SE=${sf.seCount}, acked=${sf.ackedCount})`
    );

    // PH-5: Mid-stream Wi-Fi drop failover & recovery
    const fd = device1.failoverDrill;
    const ph5Pass =
      isGenuinePhysical &&
      fd.executed &&
      fd.wifiDroppedMidStream &&
      fd.survivedOnCellular &&
      fd.recoveredWhenWifiReturned;
    pushHardwareCheck(
      'PH-5',
      !fd.executed ? 'awaiting_hardware' : ph5Pass ? 'passed' : 'failed',
      !fd.executed
        ? 'Physical Wi-Fi toggle failover drill was not executed during this session'
        : ph5Pass
        ? `Survived physical Wi-Fi drop on 5G/LTE and restored dual-radio (handoffs=${device1.handoffCount})`
        : fd.detail || 'Mid-stream physical failover/recovery criteria not met'
    );

    // PH-6: VPN consent / safe fallback
    const vc = device1.vpnCheck;
    const ph6Pass =
      vc.attempted &&
      ((vc.consentOutcome === 'granted' && vc.tunEstablished) ||
        (vc.consentOutcome === 'denied' && vc.safeFallbackVerified));
    pushHardwareCheck(
      'PH-6',
      !vc.attempted ? 'awaiting_hardware' : ph6Pass ? 'passed' : 'failed',
      !vc.attempted
        ? 'Android VpnService consent check was not attempted'
        : ph6Pass
        ? `VPN consent outcome=${vc.consentOutcome} (tunEstablished=${vc.tunEstablished}, safeFallback=${vc.safeFallbackVerified})`
        : vc.detail || `VPN check failed (outcome=${vc.consentOutcome})`
    );

    // PH-7: Two-device Strata Device 1 -> SemantLink Device 2
    if (!device2) {
      pushHardwareCheck(
        'PH-7',
        'awaiting_hardware',
        'Awaiting Device 2 (SemantLink v2 / two-device-receiver.ts) evidence report matching Device 1 CID',
        'physical_device'
      );
    } else {
      const sameCid = Boolean(device1.cid && device2.cid && device1.cid.toLowerCase() === device2.cid.toLowerCase());
      const rx = device2.framesReceived;
      const ph7Pass =
        sameCid &&
        device2.joinedExistingSession &&
        device2.wsConnected &&
        rx.slCount >= 1 &&
        rx.sdCount >= 1 &&
        rx.saCount >= 1 &&
        rx.seCount >= 1 &&
        rx.seV1HeadersValid >= 1 &&
        device2.pinnedKeyframeRecoveredViaHttp &&
        device2.pliSent &&
        device2.pliAccepted &&
        device2.telemetryReceived;
      pushHardwareCheck(
        'PH-7',
        ph7Pass ? 'passed' : 'failed',
        ph7Pass
          ? `Device 2 (${device2.receiverKind}) joined CID ${device2.cid.slice(0, 8)}…, received SL=${rx.slCount}/SD=${rx.sdCount}/SA=${rx.saCount}/SE=${rx.seCount}, recovered pinned keyframe, and validated PLI`
          : `Two-device verification incomplete (sameCid=${sameCid}, ws=${device2.wsConnected}, rxTotal=${rx.total}, pliAccepted=${device2.pliAccepted})`,
        isGenuinePhysical ? 'physical_device' : device2.provenance
      );
    }

    // PH-8: Optional Android 15+ Satellite NTN
    const satUp = device1.radios.some((r) => r.slot === 2 && r.available);
    pushHardwareCheck(
      'PH-8',
      satUp && isGenuinePhysical ? 'passed' : 'awaiting_hardware',
      satUp && isGenuinePhysical
        ? 'Android 15+ Satellite NTN (Slot 2) observed active on physical handset'
        : 'Optional: requires Android 15 (API 35+) handset with carrier Direct-to-Phone Satellite NTN active'
    );
  }

  const passedByProvenance: Record<EvidenceProvenance, number> = {
    simulated: 0,
    ci_unit: 0,
    ci_emulator: 0,
    physical_device: 0,
  };
  const failedByProvenance: Record<EvidenceProvenance, number> = {
    simulated: 0,
    ci_unit: 0,
    ci_emulator: 0,
    physical_device: 0,
  };
  let awaitingHardwareCount = 0;

  for (const c of checks) {
    if (c.status === 'passed') passedByProvenance[c.provenance] += 1;
    else if (c.status === 'failed') failedByProvenance[c.provenance] += 1;
    else if (c.status === 'awaiting_hardware') awaitingHardwareCount += 1;
  }

  const mandatoryPhysicalIds = ['PH-1', 'PH-2', 'PH-3', 'PH-4', 'PH-5', 'PH-6', 'PH-7'];
  const mandatoryPhysicalChecks = mandatoryPhysicalIds
    .map((id) => checks.find((c) => c.id === id))
    .filter((c): c is VerificationCheckRecord => Boolean(c));

  const passedMandatoryPhysical = mandatoryPhysicalChecks.filter(
    (c) => c.status === 'passed' && c.provenance === 'physical_device'
  ).length;

  let physicalVerificationStatus: PhysicalVerificationStatus = 'AWAITING_HARDWARE';
  if (isGenuinePhysical && passedMandatoryPhysical === mandatoryPhysicalIds.length) {
    physicalVerificationStatus = 'PHYSICAL_VERIFIED';
  } else if (isGenuinePhysical && passedMandatoryPhysical > 0) {
    physicalVerificationStatus = 'PARTIAL_PHYSICAL';
  }

  const awaitingExternalHardware = REQUIRED_PHYSICAL_HARDWARE_CHECKS.filter((meta) => {
    const rec = checks.find((c) => c.id === meta.id);
    return !rec || rec.status !== 'passed' || rec.provenance !== 'physical_device';
  }).map((meta) => {
    const rec = checks.find((c) => c.id === meta.id);
    return {
      id: meta.id,
      requirement: meta.name,
      reason: rec?.detail ?? meta.requirement,
    };
  });

  return {
    schemaVersion: VERIFICATION_SCHEMA_VERSION,
    contractVersion: CONTRACT_VERSION,
    generatedAtIso,
    physicalVerificationStatus,
    summary: {
      totalChecks: checks.length,
      passedByProvenance,
      failedByProvenance,
      awaitingHardwareCount,
      emulatorSpoofWarnings,
    },
    hardwareAudit,
    device1Evidence: device1,
    device2Evidence: device2,
    checks,
    awaitingExternalHardware,
  };
}

export function renderHumanSummaryMarkdown(report: VerificationReport): string {
  const lines: string[] = [];
  lines.push('# Strata01 + SemantLink v2 — Zero-Cost Verification Summary');
  lines.push('');
  lines.push(`- **Generated**: \`${report.generatedAtIso}\``);
  lines.push(`- **Contract Version**: \`${report.contractVersion}\``);
  lines.push(`- **Physical Verification Status**: **\`${report.physicalVerificationStatus}\`**`);
  lines.push('');

  if (report.summary.emulatorSpoofWarnings.length > 0) {
    lines.push('> **Anti-Emulator Guard Triggered**:');
    for (const w of report.summary.emulatorSpoofWarnings) {
      lines.push(`> - ${w}`);
    }
    lines.push('');
  }

  lines.push('## Provenance Breakdown');
  lines.push('');
  lines.push('| Provenance Tier | Passed | Failed |');
  lines.push('| --- | ---: | ---: |');
  for (const tier of ['ci_unit', 'simulated', 'ci_emulator', 'physical_device'] as EvidenceProvenance[]) {
    lines.push(
      `| \`${tier}\` | ${report.summary.passedByProvenance[tier]} | ${report.summary.failedByProvenance[tier]} |`
    );
  }
  lines.push('');

  lines.push('## Detailed Check Matrix');
  lines.push('');
  lines.push('| ID | Provenance | Status | Check | Detail |');
  lines.push('| --- | --- | --- | --- | --- |');
  for (const c of report.checks) {
    const safeDetail = c.detail.replace(/\|/g, '\\|');
    lines.push(`| \`${c.id}\` | \`${c.provenance}\` | **${c.status.toUpperCase()}** | ${c.name} | ${safeDetail} |`);
  }
  lines.push('');

  lines.push('## Physical Hardware Tests Still Awaiting External Hardware');
  lines.push('');
  if (report.awaitingExternalHardware.length === 0) {
    lines.push('All mandatory and optional physical hardware checks have genuine validated hardware evidence.');
  } else {
    for (const item of report.awaitingExternalHardware) {
      lines.push(`- **${item.id} — ${item.requirement}**: ${item.reason}`);
    }
  }
  lines.push('');

  return lines.join('\n');
}
