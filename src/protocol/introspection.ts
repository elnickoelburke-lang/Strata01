/**
 * Strata Architectural Self-Model Types.
 * Every capability, component status, connection edge, and limitation is derived
 * directly from live browser feature detection, live socket telemetry, and live
 * server runtime introspection (/api/strata/introspect).
 */

export type RuntimeSide = 'client' | 'transport' | 'server';

export type ComponentHealth = 'operational' | 'constrained' | 'degraded' | 'unavailable';

export interface ServerIntrospection {
  nodeVersion: string;
  platform: string;
  arch: string;
  uptimeSec: number;
  memoryRssMb: number;
  heapUsedMb: number;
  activeSessions: number;
  maxSessions: number;
  sessionTtlMinutes: number;
  maxTransferBytes: number;
  maxChunksPerStream: number;
  wireHeaderBytes: number;
  wireVersion: number;
  totalOpenWsSockets: number;
  networkInterfaces: Array<{
    name: string;
    family: string;
    internal: boolean;
  }>;
  registeredTransports: string[];
  udpIngressPort?: number;
  udpActive?: boolean;
  aeadCipher?: string;
  contractVersion?: string;
  recommendedQuantizationBits?: 16 | 12 | 8;
  estimatedLossPct?: number;
  rttMs?: number;
  throughputKbps?: number;
  activePaths?: number;
  mode?: 'normal' | 'congested' | 'degraded' | 'survival';
  limitations: Array<{
    id: string;
    scope: string;
    constraint: string;
    impact: string;
    mitigation: string;
  }>;
}

export interface BrowserCapabilityAudit {
  webSocketBinary: boolean;
  webCryptoSha256: boolean;
  networkInfoApi: boolean;
  mediaRecorderAudio: boolean;
  webTransportQuic: boolean;
  webRtcIce: boolean;
  rawSocketNicPinning: boolean; // True when hosted inside Strata Android Native Dual-Link bridge; false in browser sandbox
}

export interface ArchitectureComponentNode {
  id: string;
  name: string;
  side: RuntimeSide;
  moduleRef: string;
  health: ComponentHealth;
  healthReason: string;
  liveMetric: string;
  connectsTo: string[];
  capabilities: string[];
  limitations: string[];
}

export interface AutopilotDecision {
  id: number;
  at: number;
  trigger: string;
  constraintEvaluated: string;
  actionTaken: string;
  schedulerBefore: string;
  schedulerAfter: string;
  fecKBefore: number;
  fecKAfter: number;
}

export interface SelfTestCheckResult {
  id: string;
  name: string;
  componentId: string;
  passed: boolean;
  durationMs: number;
  detail: string;
}

export interface SystemSelfModel {
  capturedAt: number;
  browserCapabilities: BrowserCapabilityAudit;
  serverIntrospection: ServerIntrospection | null;
  components: ArchitectureComponentNode[];
  activeConstraints: Array<{
    id: string;
    severity: 'info' | 'warning' | 'boundary';
    title: string;
    reason: string;
    enforcedBehavior: string;
  }>;
  autopilotEnabled: boolean;
  queuedOutboxCount: number;
  decisions: AutopilotDecision[];
}
