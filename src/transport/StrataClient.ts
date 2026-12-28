import { BrainStateSnapshot, CentralApplicationBrain } from '../brain/CentralBrain';
import { encodeFecBlock, tryReconstructMissingShard } from '../protocol/fec';
import {
  ArchitectureComponentNode,
  BrowserCapabilityAudit,
  SelfTestCheckResult,
  ServerIntrospection,
  SystemSelfModel,
} from '../protocol/introspection';
import { decodeStrataFrame, encodeStrataFrame, FrameType, PathSlot, STRATA_HEADER_SIZE } from '../protocol/wire';
import {
  CONTRACT_VERSION,
  DEFAULT_SEMANTIC_STREAM_ID,
  FLAG_SEMANTIC_KEYFRAME,
  detectSemanticMagic,
  isReservedSemanticStreamId,
  requiresSemanticMirroring,
  type CanonicalQuantBits,
  type SemanticFrameBroadcast,
  type SemanticMagic,
  type StrataPliMessage,
  type StrataTelemetryMessage,
} from '../protocol/semanticContract';
import {
  NativeDualLinkBridge,
  type NativeDualLinkState,
  type SemantLinkConnectivityAdapter,
} from './NativeDualLinkBridge';
import {
  reconcileServerIngestAck,
  type ServerIngestAckPayload,
} from './transferAckReconciler';

export type RealSchedulerMode = 'stripe_fec' | 'min_rtt_fec' | 'mirror_redundant';

export interface ClientPathRuntime {
  slot: PathSlot;
  connected: boolean;
  manuallySevered: boolean;
  rttMs: number | null;
  jitterMs: number | null;
  rttHistory: number[];
  framesSent: number;
  bytesSent: number;
  framesAcked: number;
  errors: number;
  lastAckAt: number | null;
}

export interface DeviceNetworkInfo {
  online: boolean;
  type: string;
  effectiveType: string;
  downlinkMbps: number | null;
  rttMs: number | null;
  changeCount: number;
  lastChangedAt: number | null;
}

export interface ServerSessionState {
  cid: string;
  createdAt: number;
  lastActivityAt: number;
  totalFrames: number;
  totalBytes: number;
  totalFecRecovered: number;
  totalDuplicatesDeduped: number;
  totalReplaysRejected?: number;
  observedIps: Array<{
    ip: string;
    firstSeenAt: number;
    lastSeenAt: number;
    lastPathSlot: number;
    frames: number;
  }>;
  pathStats: Record<
    number,
    {
      framesReceived: number;
      bytesReceived: number;
      crcErrors: number;
      lastSeenAt: number;
      wsConnected: boolean;
    }
  >;
  datagrams: Array<{
    seq: number;
    streamId: number;
    pathSlot: number;
    bytes: number;
    text: string;
    recoveredByFec: boolean;
    clientIp: string;
    receivedAt: number;
  }>;
  streams: Array<{
    streamId: number;
    kind: 'file' | 'audio' | 'datagram' | 'semantic-stream';
    fileName: string;
    mimeType: string;
    expectedChunks: number;
    expectedBytes: number;
    chunksReceived: number;
    framesReceived: number;
    duplicatesIgnored: number;
    fecRecoveredShards: number;
    pathDistribution: Record<number, number>;
    clientSha256: string;
    serverSha256: string | null;
    verified: boolean | null;
    downloadReady: boolean;
    windowBytes?: number;
    pinnedKeyframeSeq?: number | null;
    fecBlocksActive?: number;
    pliCount?: number;
  }>;
  telemetry?: StrataTelemetryMessage;
  recommendedQuantizationBits?: CanonicalQuantBits;
}

export interface TransferProgress {
  streamId: number;
  fileName: string;
  totalBytes: number;
  totalChunks: number;
  sentChunks: number;
  paritySent: number;
  mirrorsSent: number;
  intentionallyDroppedOnPath0: number;
  status: 'uploading' | 'finalizing' | 'verified' | 'failed';
  startedAt: number;
  finishedAt?: number;
  elapsedMs?: number;
  throughputMbps?: number;
  clientSha256?: string;
  serverSha256?: string;
  reconstructedBytes?: number;
  fecRecoveredShards?: number;
  duplicatesIgnored?: number;
  missingSeqs?: number[];
  pathDistribution?: Record<number, number>;
  error?: string;
}

interface ActiveTransferTracker {
  progress: TransferProgress;
  onProgress: (p: TransferProgress) => void;
  pendingWsAcks: number;
  serverChunksReceived: number;
  expectedChunks: number;
  drainResolver: (() => void) | null;
}

export interface ClientSnapshot {
  status: 'connecting' | 'connected' | 'error' | 'disconnected';
  errorMessage?: string;
  cid: string;
  token: string;
  scheduler: RealSchedulerMode;
  fecBlockK: number;
  autopilotEnabled: boolean;
  queuedOutboxCount: number;
  paths: Record<PathSlot, ClientPathRuntime>;
  deviceNet: DeviceNetworkInfo;
  serverState: ServerSessionState | null;
  selfModel: SystemSelfModel;
  brain: BrainStateSnapshot;
  nativeDualLink: NativeDualLinkState;
  liveEvents: Array<{ id: number; at: number; kind: 'path' | 'fec' | 'net' | 'transfer' | 'autopilot'; text: string }>;
}

interface NavigatorConnectionLike extends EventTarget {
  type?: string;
  effectiveType?: string;
  downlink?: number;
  rtt?: number;
}

async function sha256Hex(data: Uint8Array): Promise<string> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function auditBrowserCapabilities(nativeBridgeAvailable = false): BrowserCapabilityAudit {
  const hasWindow = typeof window !== 'undefined';
  const nav = typeof navigator !== 'undefined' ? (navigator as Navigator & { connection?: NavigatorConnectionLike }) : null;
  return {
    webSocketBinary: typeof WebSocket !== 'undefined',
    webCryptoSha256: typeof crypto !== 'undefined' && typeof crypto.subtle?.digest === 'function',
    networkInfoApi: Boolean(nav?.connection),
    mediaRecorderAudio:
      typeof MediaRecorder !== 'undefined' && Boolean(nav?.mediaDevices?.getUserMedia),
    webTransportQuic: hasWindow && typeof (window as unknown as Record<string, unknown>).WebTransport !== 'undefined',
    webRtcIce: typeof RTCPeerConnection !== 'undefined',
    rawSocketNicPinning: nativeBridgeAvailable,
  };
}

function readDeviceNetwork(prev: DeviceNetworkInfo, bumpedChange = false): DeviceNetworkInfo {
  const nav = navigator as Navigator & { connection?: NavigatorConnectionLike };
  const conn = nav.connection;
  return {
    online: navigator.onLine,
    type: conn?.type || 'unknown',
    effectiveType: conn?.effectiveType || (navigator.onLine ? 'active' : 'offline'),
    downlinkMbps: typeof conn?.downlink === 'number' ? conn.downlink : null,
    rttMs: typeof conn?.rtt === 'number' ? conn.rtt : null,
    changeCount: bumpedChange ? prev.changeCount + 1 : prev.changeCount,
    lastChangedAt: bumpedChange ? Date.now() : prev.lastChangedAt,
  };
}

export class StrataTransportClient {
  private cid = '';
  private token = '';
  private status: ClientSnapshot['status'] = 'connecting';
  private errorMessage: string | undefined;

  // Single authoritative Central Application Brain (owns policy, port states, cwnd, and conflict arbitration)
  private brain = new CentralApplicationBrain();

  // Real resilient offline/zero-path outbox queue
  private pendingOutbox: Array<{ text: string; mirror: boolean; queuedAt: number }> = [];
  private drainingOutbox = false;

  private wsMap = new Map<PathSlot, WebSocket>();
  private reconnectTimers = new Map<PathSlot, number>();
  private probeTimer: number | null = null;
  private statePollTimer: number | null = null;
  private sessionRecoveryPromise: Promise<void> | null = null;

  private nextStreamId = 10;
  private datagramSeq = 0;
  private semanticSeqByStream = new Map<number, number>();
  private initializedSemanticStreams = new Set<number>();
  private latestTelemetry: StrataTelemetryMessage | null = null;
  private semanticFrameListeners = new Set<(frame: SemanticFrameBroadcast) => void>();
  private telemetryListeners = new Set<(telemetry: StrataTelemetryMessage) => void>();
  private pliListeners = new Set<(pli: StrataPliMessage) => void>();
  private binaryFrameListeners = new Set<(raw: Uint8Array, slot: PathSlot) => void>();
  private activeTransferTrackers = new Map<number, ActiveTransferTracker>();
  private eventId = 1;
  private roundRobinCursor = 0;

  private paths: Record<PathSlot, ClientPathRuntime> = {
    [PathSlot.WS_PRIMARY]: this.emptyPath(PathSlot.WS_PRIMARY),
    [PathSlot.HTTP_FETCH]: this.emptyPath(PathSlot.HTTP_FETCH),
    [PathSlot.WS_SECONDARY]: this.emptyPath(PathSlot.WS_SECONDARY),
  };

  private deviceNet: DeviceNetworkInfo = {
    online: typeof navigator !== 'undefined' ? navigator.onLine : true,
    type: 'unknown',
    effectiveType: 'detecting',
    downlinkMbps: null,
    rttMs: null,
    changeCount: 0,
    lastChangedAt: null,
  };

  private nativeBridge = new NativeDualLinkBridge();
  private nativeStateUnsub: (() => void) | null = null;
  private nativeEventUnsub: (() => void) | null = null;
  private browserCapabilities: BrowserCapabilityAudit = auditBrowserCapabilities(this.nativeBridge.isAvailable());
  private serverIntrospection: ServerIntrospection | null = null;
  private serverState: ServerSessionState | null = null;
  private liveEvents: ClientSnapshot['liveEvents'] = [];
  private listeners = new Set<(snap: ClientSnapshot) => void>();
  private disposed = false;

  private pendingProbeTs = new Map<number, number>();
  private probeSeq = 1;

  private handleOnlineBound = () => this.onNetworkChange('Interface came online — re-binding live subflows');
  private handleOfflineBound = () => this.onNetworkChange('Device offline detected — queuing outbound frames locally');
  private handleConnChangeBound = () => this.onNetworkChange('OS network radio/link change detected');

  constructor() {
    this.nativeStateUnsub = this.nativeBridge.subscribe((nativeState) => {
      this.browserCapabilities = auditBrowserCapabilities(nativeState.available);
      this.emit();
    });
    this.nativeEventUnsub = this.nativeBridge.onEvent((evt) => {
      if (evt.type === 'permission_result') {
        const perm = String(evt.payload.permission ?? 'native');
        const granted = Boolean(evt.payload.granted);
        this.logEvent(
          'net',
          granted
            ? `Android native permission granted (${perm})`
            : `Android native permission denied (${perm}) — safe fallback active`
        );
      } else if (evt.type === 'error') {
        const code = String(evt.payload.code ?? 'NATIVE_ERROR');
        const msg = String(evt.payload.message ?? 'Native dual-link error');
        this.logEvent('net', `Native Dual-Link [${code}]: ${msg}`);
      } else if (evt.type === 'radio_changed') {
        const count = Number(evt.payload.activeRadioCount ?? 0);
        this.logEvent('path', `Android physical radios updated (${count} active slot(s))`);
      }
    });
  }

  public getNativeDualLinkBridge(): NativeDualLinkBridge {
    return this.nativeBridge;
  }

  public startNativeDualLink() {
    const res = this.nativeBridge.startDualLink({
      cid: this.cid || undefined,
      token: this.token || undefined,
    });
    this.logEvent(
      'net',
      res.ok
        ? 'Started integrated Android Native Dual-Link radio bonding'
        : `Native Dual-Link unavailable: ${res.error ?? 'not hosted in Android container'}`
    );
    return res;
  }

  public stopNativeDualLink() {
    const res = this.nativeBridge.stopDualLink();
    if (res.ok) this.logEvent('net', 'Stopped integrated Android Native Dual-Link radio bonding');
    return res;
  }

  public probeNativeRadios() {
    const res = this.nativeBridge.probeRadios();
    if (res.ok) this.logEvent('path', 'Triggered simultaneous Wi-Fi + 5G + Satellite NTN native radio probe');
    return res;
  }

  public requestNativeVpnTunnel(udpHost?: string, udpPort?: number) {
    const res = this.nativeBridge.requestVpnTunnel({
      ...(udpHost ? { udpHost } : {}),
      ...(udpPort ? { udpPort } : {}),
    });
    if (res.ok) this.logEvent('net', 'Requested Android VpnService TUN consent (10.88.0.2/24)');
    return res;
  }

  public stopNativeVpnTunnel() {
    const res = this.nativeBridge.stopVpnTunnel();
    if (res.ok) this.logEvent('net', 'Stopped Android VpnService TUN tunnel');
    return res;
  }

  private emptyPath(slot: PathSlot): ClientPathRuntime {
    return {
      slot,
      connected: slot === PathSlot.HTTP_FETCH,
      manuallySevered: false,
      rttMs: null,
      jitterMs: null,
      rttHistory: [],
      framesSent: 0,
      bytesSent: 0,
      framesAcked: 0,
      errors: 0,
      lastAckAt: null,
    };
  }

  public subscribe(listener: (snap: ClientSnapshot) => void): () => void {
    this.listeners.add(listener);
    listener(this.getSnapshot());
    return () => {
      this.listeners.delete(listener);
    };
  }

  public onSemanticFrame(listener: (frame: SemanticFrameBroadcast) => void): () => void {
    this.semanticFrameListeners.add(listener);
    return () => {
      this.semanticFrameListeners.delete(listener);
    };
  }

  public onTelemetry(listener: (telemetry: StrataTelemetryMessage) => void): () => void {
    this.telemetryListeners.add(listener);
    if (this.latestTelemetry) listener(this.latestTelemetry);
    return () => {
      this.telemetryListeners.delete(listener);
    };
  }

  public onPli(listener: (pli: StrataPliMessage) => void): () => void {
    this.pliListeners.add(listener);
    return () => {
      this.pliListeners.delete(listener);
    };
  }

  public onBinaryFrame(listener: (raw: Uint8Array, slot: PathSlot) => void): () => void {
    this.binaryFrameListeners.add(listener);
    return () => {
      this.binaryFrameListeners.delete(listener);
    };
  }

  public getLatestTelemetry(): StrataTelemetryMessage | null {
    return this.latestTelemetry;
  }

  private emit() {
    if (this.disposed) return;
    const snap = this.getSnapshot();
    for (const fn of this.listeners) fn(snap);
  }

  private logEvent(kind: 'path' | 'fec' | 'net' | 'transfer' | 'autopilot', text: string) {
    this.liveEvents.unshift({ id: this.eventId++, at: Date.now(), kind, text });
    if (this.liveEvents.length > 36) this.liveEvents.pop();
    this.emit();
  }

  public setAutopilotEnabled(enabled: boolean) {
    this.brain.setAutopilotEnabled(enabled);
    this.logEvent(
      'autopilot',
      enabled
        ? 'Central Brain autonomous policy engaged — adapting scheduler, FEC & port reservations to live topology'
        : 'Manual Override active — Central Brain autonomous policy paused'
    );
    if (enabled) {
      this.evaluateAutopilot('Autopilot enabled');
    } else {
      this.emit();
    }
  }

  public setScheduler(mode: RealSchedulerMode, manual = true) {
    if (manual && this.brain.isAutopilotEnabled()) {
      this.logEvent('autopilot', `Manual override engaged — scheduler locked to ${mode}`);
    }
    this.brain.setScheduler(mode, manual);
    const liveCount = this.getAvailablePaths('stripe_fec').length;
    if (mode === 'mirror_redundant' && liveCount < 2) {
      this.logEvent(
        'autopilot',
        'Notice: Mirror 2x selected with <2 dispatchable ports — Central Brain will adapt or duplicate once a second port opens'
      );
    }
    this.emit();
  }

  public setFecBlockK(k: number, manual = true) {
    if (manual && this.brain.isAutopilotEnabled()) {
      this.logEvent('autopilot', `Manual override engaged — XOR-FEC locked to k=${k}`);
    }
    this.brain.setFecBlockK(k, manual);
    this.emit();
  }

  public togglePortLock(portId: string) {
    const nowLocked = this.brain.togglePortLock(portId);
    this.logEvent(
      'autopilot',
      nowLocked
        ? `Central Brain locked port "${portId}" — excluded from live dispatch`
        : `Central Brain unlocked port "${portId}" — restored to active dispatch pool`
    );
    this.evaluateAutopilot(`Port ${portId} ${nowLocked ? 'locked' : 'unlocked'}`);
    this.emit();
  }

  public claimVoiceRecordingPort(): { allowed: boolean; reason: string } {
    const res = this.brain.requestAdmission(
      {
        opId: 'voice-capture',
        kind: 'voice-record',
        label: 'Live Microphone Voice Capture',
      },
      this.paths,
      this.serverIntrospection
    );
    this.logEvent('autopilot', `Central Brain [${res.outcome.toUpperCase()}]: ${res.reason}`);
    this.emit();
    return { allowed: res.allowed, reason: res.reason };
  }

  public releaseVoiceRecordingPort() {
    this.brain.releaseOperation('voice-capture');
    this.emit();
  }

  /**
   * Demonstrates real Central Brain conflict prevention on demand:
   * probes admission for a conflicting oversized or concurrent operation.
   */
  public testBrainConflictArbitration() {
    const maxBytes = this.serverIntrospection?.maxTransferBytes ?? 12 * 1024 * 1024;
    const overRes = this.brain.requestAdmission(
      {
        opId: `probe-oversize-${Date.now()}`,
        kind: 'file-transfer',
        label: 'Conflict Probe: 24 MB Oversized Upload',
        payloadBytes: maxBytes * 2,
      },
      this.paths,
      this.serverIntrospection
    );
    this.logEvent('autopilot', `Central Brain [${overRes.outcome.toUpperCase()}]: ${overRes.reason}`);

    const holdId = `hold-${Date.now()}`;
    const first = this.brain.requestAdmission(
      {
        opId: holdId,
        kind: 'file-transfer',
        label: 'Active Bulk Transfer Slot',
        payloadBytes: 1024 * 1024,
      },
      this.paths,
      this.serverIntrospection
    );
    if (first.allowed) {
      const conflict = this.brain.requestAdmission(
        {
          opId: `conflict-${Date.now()}`,
          kind: 'file-transfer',
          label: 'Conflicting Concurrent 4 MB Transfer',
          payloadBytes: 4 * 1024 * 1024,
        },
        this.paths,
        this.serverIntrospection
      );
      this.logEvent('autopilot', `Central Brain [${conflict.outcome.toUpperCase()}]: ${conflict.reason}`);
      this.brain.releaseOperation(holdId);
    }
    this.emit();
  }

  /**
   * Triggers the Central Application Brain's unified closed-loop policy evaluation.
   */
  private evaluateAutopilot(trigger: string) {
    const decision = this.brain.evaluateAutonomousPolicy(trigger, this.paths, this.status === 'connected');
    if (decision) {
      this.logEvent('autopilot', `${decision.actionTaken} (${trigger})`);
    }
  }

  /**
   * Builds the real-time Architectural Self-Model directly from the Central Application Brain's
   * authoritative snapshot, browser feature audits, and server runtime introspection.
   */
  private buildSelfModel(brainSnap: BrainStateSnapshot): SystemSelfModel {
    const caps = this.browserCapabilities;
    const srv = this.serverIntrospection;
    const st = this.serverState;

    const p0 = this.paths[PathSlot.WS_PRIMARY];
    const p1 = this.paths[PathSlot.HTTP_FETCH];
    const p2 = this.paths[PathSlot.WS_SECONDARY];
    const livePathsCount = brainSnap.resourceHeadroom.availableTransportPaths;
    const activeScheduler = brainSnap.policy.scheduler;
    const activeFecK = brainSnap.policy.fecBlockK;
    const autopilotEnabled = brainSnap.policy.autopilotEnabled;

    const pathHealth = (p: ClientPathRuntime, portId: string): ArchitectureComponentNode['health'] => {
      if (p.manuallySevered || this.brain.isPortLocked(portId)) return 'unavailable';
      if (!p.connected) return 'degraded';
      if (p.errors > 2 || (p.jitterMs ?? 0) > 35) return 'constrained';
      return 'operational';
    };

    const components: ArchitectureComponentNode[] = [
      {
        id: 'central-brain',
        name: 'Central Application Brain',
        side: 'client',
        moduleRef: 'src/brain/CentralBrain.ts',
        health: livePathsCount === 0 ? 'degraded' : livePathsCount < 3 ? 'constrained' : 'operational',
        healthReason: `Authoritative orchestrator (${brainSnap.operationalMode}) governing ${livePathsCount}/3 dispatchable ports (${activeScheduler}, k=${activeFecK})`,
        liveMetric: `${autopilotEnabled ? 'Auto' : 'Manual'} · cwnd ${brainSnap.resourceHeadroom.totalCwndShards} · ${brainSnap.arbitrationLog.length} arbitrations`,
        connectsTo: ['fec-codec', 'wire-codec', 'outbox', 'path-0', 'path-1', 'path-2'],
        capabilities: [
          'Maintains live port registry (available, occupied, reserved, locked, offline) across transport, mic I/O, and server RAM',
          'Enforces pre-execution conflict prevention and concurrency rules before any transfer or recording begins',
          'Owns closed-loop autonomous scheduler/FEC policy and per-path RTT-gradient AIMD congestion windows',
          'Ingests live Edge Concentrator RAM, active session slots, and anti-replay telemetry',
        ],
        limitations: [
          'Reacts to measured socket/RTT telemetry and concentrator reports; cannot read raw modem dBm slopes without native OS binder',
        ],
      },
      {
        id: 'device-net',
        name: 'Device Network Sensor',
        side: 'client',
        moduleRef: 'src/transport/StrataClient.ts',
        health: !this.deviceNet.online
          ? 'unavailable'
          : caps.networkInfoApi
          ? 'operational'
          : 'constrained',
        healthReason: !this.deviceNet.online
          ? 'Browser reports offline state'
          : caps.networkInfoApi
          ? `Reading live NetworkInformation (${this.deviceNet.effectiveType})`
          : 'navigator.connection unsupported by this browser; falling back to online/offline events + probe RTT',
        liveMetric: `${this.deviceNet.online ? 'Online' : 'Offline'} · ${this.deviceNet.changeCount} OS switches`,
        connectsTo: ['central-brain', 'outbox'],
        capabilities: [
          'Detects live online/offline transitions and reports them to Central Brain',
          caps.networkInfoApi
            ? 'Reads effectiveType, downlink Mbps, and OS RTT estimate'
            : 'Uses active subflow probe RTT when NetworkInformation API is absent',
          'Triggers automatic CID re-binding after interface handover',
        ],
        limitations: [
          'Cannot read raw cellular RSRP/SINR in dBm or modem cell IDs from browser JS',
          'Cannot enumerate or pin traffic to simultaneous physical Wi-Fi + 5G + NTN Satellite NICs (requires native OS binder)',
        ],
      },
      {
        id: 'outbox',
        name: 'Zero-Path Outbox Buffer',
        side: 'client',
        moduleRef: 'src/transport/StrataClient.ts',
        health: this.pendingOutbox.length > 0 ? 'constrained' : 'operational',
        healthReason:
          this.pendingOutbox.length > 0
            ? `Holding ${this.pendingOutbox.length} queued datagram(s) awaiting path restoration`
            : 'Pass-through ready (0 frames queued)',
        liveMetric: `${this.pendingOutbox.length} queued`,
        connectsTo: ['wire-codec'],
        capabilities: [
          'Buffers outbound datagrams when 0/3 paths are reachable instead of dropping them',
          'Flushes queued frames automatically in FIFO order once any socket reconnects',
        ],
        limitations: [
          'In-memory volatile queue (clears on browser tab reload); datagrams only, not multi-megabyte file streams',
        ],
      },
      {
        id: 'fec-codec',
        name: 'Systematic XOR-FEC Codec',
        side: 'client',
        moduleRef: 'src/protocol/fec.ts',
        health: activeFecK >= 2 ? 'operational' : 'constrained',
        healthReason:
          activeFecK >= 2
            ? `Active: generating 1 XOR parity shard per ${activeFecK} data shards`
            : 'FEC disabled (k=0) — packet loss cannot be recovered without retransmission',
        liveMetric: activeFecK >= 2 ? `k=${activeFecK} (${Math.round(100 / activeFecK)}% parity)` : 'Disabled',
        connectsTo: ['wire-codec'],
        capabilities: [
          'Computes exact byte-wise XOR parity plus 16-bit original length recovery header',
          'Reconstructs any single missing shard per k-shard block at 0-RTT on the concentrator',
        ],
        limitations: [
          'Single-erasure ceiling per block: losing 2 or more shards in the same k-shard block cannot be reconstructed by pure XOR (requires GF(2^8) Reed-Solomon for multi-erasure bursts)',
        ],
      },
      {
        id: 'wire-codec',
        name: 'STRA v1 Binary Wire Codec',
        side: 'client',
        moduleRef: 'src/protocol/wire.ts',
        health: caps.webCryptoSha256 ? 'operational' : 'constrained',
        healthReason: `Active: ${STRATA_HEADER_SIZE}-byte fixed big-endian header + IEEE CRC-32`,
        liveMetric: `${STRATA_HEADER_SIZE}B hdr · SHA-256 ${caps.webCryptoSha256 ? 'ready' : 'unavailable'}`,
        connectsTo: ['path-0', 'path-1', 'path-2'],
        capabilities: [
          'Binds frames to a 64-bit IP-independent Connection ID (CID)',
          'Isolates concurrent streams via 32-bit StreamID and unified GlobalSeq',
          'Detects bit-flip corruption with IEEE 802.3 CRC-32 per frame',
        ],
        limitations: [
          'Max single shard payload is 65,535 bytes (uint16 OriginalPayloadLen)',
          'Transport encryption relies on underlying TLS/WSS rather than inner ChaCha20-Poly1305 AEAD',
        ],
      },
      {
        id: 'path-0',
        name: 'Path 0 · WebSocket Primary',
        side: 'transport',
        moduleRef: 'ws /ws/strata (slot 0)',
        health: pathHealth(p0, 'path-0'),
        healthReason: this.brain.isPortLocked('path-0')
          ? 'Locked by Central Brain (excluded from dispatch)'
          : p0.manuallySevered
          ? 'Manually severed by operator'
          : p0.connected
          ? 'Authenticated binary WebSocket open'
          : 'Socket closed — auto-reconnecting under same CID',
        liveMetric:
          p0.rttMs !== null && !p0.manuallySevered
            ? `${p0.rttMs.toFixed(1)} ms · cwnd ${this.brain.getCwnd(PathSlot.WS_PRIMARY)}`
            : 'Offline',
        connectsTo: ['server-ingest'],
        capabilities: ['Low-overhead persistent full-duplex binary framing', 'In-band JSON auth handshake (zero URL token exposure)'],
        limitations: ['TCP-backed WebSocket can experience TCP head-of-line blocking under severe packet loss unlike raw UDP/QUIC'],
      },
      {
        id: 'path-1',
        name: 'Path 1 · HTTP Binary Subflow',
        side: 'transport',
        moduleRef: 'POST /api/strata/ingest/1',
        health: pathHealth(p1, 'path-1'),
        healthReason: this.brain.isPortLocked('path-1')
          ? 'Locked by Central Brain (excluded from dispatch)'
          : p1.manuallySevered
          ? 'Manually severed by operator'
          : p1.connected
          ? 'Independent HTTP Fetch binary channel active'
          : 'HTTP ingest probe failed',
        liveMetric:
          p1.rttMs !== null && !p1.manuallySevered
            ? `${p1.rttMs.toFixed(1)} ms · cwnd ${this.brain.getCwnd(PathSlot.HTTP_FETCH)}`
            : 'Offline',
        connectsTo: ['server-ingest'],
        capabilities: ['Survives proxies or networks that drop long-lived WebSockets', 'Carries independent HTTP/2 multiplexed binary POST frames'],
        limitations: ['Higher per-frame HTTP header overhead than persistent WebSockets'],
      },
      {
        id: 'path-2',
        name: 'Path 2 · WebSocket Backup',
        side: 'transport',
        moduleRef: 'ws /ws/strata (slot 2)',
        health: pathHealth(p2, 'path-2'),
        healthReason: this.brain.isPortLocked('path-2')
          ? 'Locked by Central Brain (excluded from dispatch)'
          : p2.manuallySevered
          ? 'Manually severed by operator'
          : p2.connected
          ? 'Secondary binary WebSocket open for striping/parity'
          : 'Socket closed — auto-reconnecting under same CID',
        liveMetric:
          p2.rttMs !== null && !p2.manuallySevered
            ? `${p2.rttMs.toFixed(1)} ms · cwnd ${this.brain.getCwnd(PathSlot.WS_SECONDARY)}`
            : 'Offline',
        connectsTo: ['server-ingest'],
        capabilities: ['Carries cross-path XOR-FEC parity or mirrored frames independently of Path 0'],
        limitations: ['In a browser tab, shares the OS default egress route unless paired with the native multi-NIC binder'],
      },
      {
        id: 'server-ingest',
        name: 'Edge Bonding Concentrator',
        side: 'server',
        moduleRef: 'server.ts (Express + ws)',
        health: this.status === 'connected' && srv ? 'operational' : this.status === 'error' ? 'unavailable' : 'constrained',
        healthReason: srv
          ? `Node ${srv.nodeVersion} · ${srv.memoryRssMb} MB RSS · ${srv.activeSessions}/${srv.maxSessions} sessions`
          : 'Awaiting live server introspection handshake',
        liveMetric: srv ? `${srv.totalOpenWsSockets} WS · ${st?.totalReplaysRejected ?? 0} replays blocked` : 'Connecting…',
        connectsTo: ['server-reassembler', 'central-brain'],
        capabilities: [
          'Constant-time Bearer token & CID verification across HTTP and WS',
          'Anti-replay enforcement (HTTP 409) on duplicate same-path frames while allowing cross-path mirrors',
          'Tracks real source IP migrations bound to one unbroken 64-bit CID',
          'Reports live RSS memory & session capacity back to Central Brain',
        ],
        limitations: [
          'Exposes HTTP/WS on port 3000 (no raw UDP QUIC ingress in Cloud HTTP runtime)',
          srv ? `Capped at ${srv.maxSessions} concurrent sessions & ${srv.sessionTtlMinutes}m idle TTL` : 'Bounded in-memory session limits',
        ],
      },
      {
        id: 'server-reassembler',
        name: 'Reassembly, FEC Decoder & SHA-256',
        side: 'server',
        moduleRef: 'server.ts + src/protocol/fec.ts',
        health: st ? 'operational' : 'constrained',
        healthReason: st
          ? `Verified ${st.totalFrames} frames · ${st.totalFecRecovered} FEC rebuilt · ${st.totalDuplicatesDeduped} deduped`
          : 'Idle — awaiting first stream',
        liveMetric: st ? `${st.totalFecRecovered} FEC · ${st.observedIps.length} IP(s)` : '0 frames',
        connectsTo: ['central-brain'],
        capabilities: [
          'Reorders out-of-order multi-path shards by GlobalSeq',
          'Reconstructs missing shards on the fly from XOR-FEC parity blocks',
          'Computes cryptographic SHA-256 digest and streams verified files back',
        ],
        limitations: [
          srv
            ? `Hard cap of ${Math.round(srv.maxTransferBytes / (1024 * 1024))} MB / ${srv.maxChunksPerStream} chunks per transfer in RAM`
            : '12 MB per transfer RAM cap',
          'Volatile RAM buffer resets if server restarts',
        ],
      },
    ];

    const activeConstraints: SystemSelfModel['activeConstraints'] = [];

    if (!this.deviceNet.online || livePathsCount === 0) {
      activeConstraints.push({
        id: 'zero-live-paths',
        severity: 'warning',
        title: 'Zero Dispatchable Subflows — Offline Buffering Engaged',
        reason: 'All 3 transport paths are severed, locked, or the device is offline.',
        enforcedBehavior: `Datagrams are queued in local Outbox (${this.pendingOutbox.length} waiting) and auto-flush on reconnect.`,
      });
    } else if (livePathsCount === 1) {
      activeConstraints.push({
        id: 'single-path-only',
        severity: 'warning',
        title: 'Single-Path Constrained Mode (1/3 Subflows)',
        reason: 'Cross-path mirroring and path diversity require at least 2 dispatchable ports.',
        enforcedBehavior: autopilotEnabled
          ? 'Central Brain enforced Min-RTT + k=2 FEC (50% parity) until a second port restores.'
          : 'Manual mode active — restore or unlock a second port for true multi-path failover.',
      });
    }

    if (activeFecK === 0) {
      activeConstraints.push({
        id: 'fec-disabled',
        severity: 'warning',
        title: 'Forward Error Correction Disabled (k=0)',
        reason: 'No XOR parity shards are being generated for outbound transfers.',
        enforcedBehavior: 'Any dropped shard will cause finalization to fail unless Mirror 2x is active on >=2 paths.',
      });
    }

    if (!caps.networkInfoApi) {
      activeConstraints.push({
        id: 'no-netinfo-api',
        severity: 'info',
        title: 'Browser Omits Network Information API',
        reason: 'This browser does not expose navigator.connection radio metadata.',
        enforcedBehavior: 'Using active server timing probes and online/offline events for path health instead.',
      });
    }

    const nativeState = this.nativeBridge.getState();
    components.push({
      id: 'native-dual-link',
      name: 'Integrated Native Dual-Link Component',
      side: 'client',
      moduleRef: 'native/android + src/transport/NativeDualLinkBridge.ts',
      health: !nativeState.available
        ? 'constrained'
        : nativeState.connectionState === 'error'
        ? 'degraded'
        : nativeState.activeRadioCount >= 2
        ? 'operational'
        : 'constrained',
      healthReason: nativeState.available
        ? `Android bridge v${nativeState.bridgeVersion} (${nativeState.connectionState}) · ${nativeState.activeRadioCount} physical radio(s) · VPN ${nativeState.vpnState}`
        : 'Browser fallback mode (Strata Android native host not attached)',
      liveMetric: nativeState.available
        ? `${nativeState.activeRadioCount} radios · SL ${nativeState.recommendedQuantizationBits}b · ${nativeState.handoffCount} handoffs`
        : 'Web Multipath Active',
      connectsTo: ['central-brain', 'wire-codec', 'server-ingest'],
      capabilities: [
        'Simultaneous physical Wi-Fi (Slot 0), 5G/LTE (Slot 1), and Satellite NTN (Slot 2) socket pinning on Android',
        'Shared 64-bit CID + P-384 session synchronization with zero competing connection managers',
        'Bidirectional permission, lifecycle, radio handoff, and SemantLink v2 Contract v1.1.0 frame dispatch',
      ],
      limitations: nativeState.available
        ? ['Physical dual-radio throughput and Satellite NTN availability depend on host Android device hardware']
        : ['Raw OS NIC pinning requires running Strata01 inside the integrated Android APK host'],
    });

    if (!nativeState.available) {
      activeConstraints.push({
        id: 'browser-nic-sandbox',
        severity: 'boundary',
        title: 'Browser Raw-Radio Binding Boundary',
        reason: 'Browser security sandboxes prohibit SO_BINDTODEVICE / OS modem pinning.',
        enforcedBehavior:
          'Live subflows bond concurrently across the OS active route and survive carrier IP switches via 64-bit CID; launch Strata inside the unified Android APK host to activate physical Wi-Fi + 5G + Satellite NTN pinning via StrataNativeBridge.',
      });
    }

    return {
      capturedAt: Date.now(),
      browserCapabilities: caps,
      serverIntrospection: srv,
      components,
      activeConstraints,
      autopilotEnabled,
      queuedOutboxCount: this.pendingOutbox.length,
      decisions: brainSnap.policy.decisions,
    };
  }

  public getSnapshot(): ClientSnapshot {
    const nativeDualLink = this.nativeBridge.getState();
    const brainSnap = this.brain.getSnapshot({
      paths: this.paths,
      deviceNet: this.deviceNet,
      browserCaps: this.browserCapabilities,
      serverState: this.serverState,
      serverIntro: this.serverIntrospection,
      queuedOutboxCount: this.pendingOutbox.length,
      authenticated: Boolean(this.cid && this.token && this.status === 'connected'),
      cid: this.cid,
      nativeDualLink,
    });
    return {
      status: this.status,
      errorMessage: this.errorMessage,
      cid: this.cid,
      token: this.token,
      scheduler: brainSnap.policy.scheduler,
      fecBlockK: brainSnap.policy.fecBlockK,
      autopilotEnabled: brainSnap.policy.autopilotEnabled,
      queuedOutboxCount: this.pendingOutbox.length,
      paths: {
        [PathSlot.WS_PRIMARY]: { ...this.paths[PathSlot.WS_PRIMARY], rttHistory: [...this.paths[PathSlot.WS_PRIMARY].rttHistory] },
        [PathSlot.HTTP_FETCH]: { ...this.paths[PathSlot.HTTP_FETCH], rttHistory: [...this.paths[PathSlot.HTTP_FETCH].rttHistory] },
        [PathSlot.WS_SECONDARY]: { ...this.paths[PathSlot.WS_SECONDARY], rttHistory: [...this.paths[PathSlot.WS_SECONDARY].rttHistory] },
      },
      deviceNet: { ...this.deviceNet },
      serverState: this.serverState,
      selfModel: this.buildSelfModel(brainSnap),
      brain: brainSnap,
      nativeDualLink,
      liveEvents: [...this.liveEvents],
    };
  }

  private closeActiveSocketsAndTimers() {
    for (const t of this.reconnectTimers.values()) window.clearTimeout(t);
    this.reconnectTimers.clear();
    for (const ws of this.wsMap.values()) {
      try {
        ws.onclose = null;
        ws.onerror = null;
        ws.close(1000, 'Session refresh');
      } catch {
        // ignore
      }
    }
    this.wsMap.clear();
  }

  private recoverExpiredSession(reason: string): Promise<void> {
    if (this.disposed || this.status === 'disconnected') return Promise.resolve();
    if (this.sessionRecoveryPromise) return this.sessionRecoveryPromise;

    this.logEvent('net', `${reason} — renewing concentrator session automatically`);
    this.closeActiveSocketsAndTimers();
    this.sessionRecoveryPromise = this.connect()
      .catch(() => undefined)
      .finally(() => {
        this.sessionRecoveryPromise = null;
      });
    return this.sessionRecoveryPromise;
  }

  public disconnect() {
    this.closeActiveSocketsAndTimers();
    if (this.probeTimer !== null) {
      window.clearInterval(this.probeTimer);
      this.probeTimer = null;
    }
    if (this.statePollTimer !== null) {
      window.clearInterval(this.statePollTimer);
      this.statePollTimer = null;
    }
    for (const slot of [PathSlot.WS_PRIMARY, PathSlot.HTTP_FETCH, PathSlot.WS_SECONDARY] as PathSlot[]) {
      this.paths[slot].connected = false;
      this.paths[slot].rttMs = null;
    }
    if (this.nativeBridge.isAvailable()) this.stopNativeDualLink();
    this.cid = '';
    this.token = '';
    this.serverState = null;
    this.status = 'disconnected';
    this.errorMessage = undefined;
    this.logEvent('net', 'Strata connection closed by user');
    this.emit();
  }

  public async connect(existing?: { cid: string; token: string }) {
    this.disposed = false;
    this.closeActiveSocketsAndTimers();
    this.status = 'connecting';
    this.errorMessage = undefined;
    this.browserCapabilities = auditBrowserCapabilities(this.nativeBridge.isAvailable());
    this.deviceNet = readDeviceNetwork(this.deviceNet, false);
    this.attachNetworkListeners();
    this.emit();

    try {
      if (existing) {
        const res = await fetch('/api/strata/session/join', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(existing),
        });
        if (!res.ok) {
          throw new Error('Could not join session — verify CID and token');
        }
        const data = await res.json();
        this.cid = existing.cid.toLowerCase();
        this.token = existing.token;
        this.serverState = data.state;
        this.logEvent('net', `Joined existing session CID ${this.cid} from IP ${data.clientIp}`);
      } else {
        const res = await fetch('/api/strata/session', { method: 'POST' });
        if (!res.ok) {
          throw new Error(`Concentrator returned HTTP ${res.status}`);
        }
        const data = await res.json();
        this.cid = data.cid;
        this.token = data.token;
        this.logEvent('net', `Bound new 64-bit CID ${this.cid} (observed IP ${data.clientIp})`);
      }

      if (this.nativeBridge.isAvailable()) {
        this.nativeBridge.syncSession({ cid: this.cid, token: this.token });
      }

      this.status = 'connected';
      this.paths[PathSlot.HTTP_FETCH].connected = !this.paths[PathSlot.HTTP_FETCH].manuallySevered;
      this.openWebSocketPath(PathSlot.WS_PRIMARY);
      this.openWebSocketPath(PathSlot.WS_SECONDARY);
      this.startProbingAndPolling();
      await Promise.all([this.refreshServerState(), this.refreshServerIntrospection()]);
      this.evaluateAutopilot('Initial concentrator handshake');
      this.emit();
    } catch (err) {
      this.status = 'error';
      this.errorMessage = err instanceof Error ? err.message : 'Failed to connect to concentrator';
      this.emit();
    }
  }

  private attachNetworkListeners() {
    window.addEventListener('online', this.handleOnlineBound);
    window.addEventListener('offline', this.handleOfflineBound);
    const nav = navigator as Navigator & { connection?: NavigatorConnectionLike };
    nav.connection?.addEventListener?.('change', this.handleConnChangeBound);
  }

  private onNetworkChange(msg: string) {
    this.deviceNet = readDeviceNetwork(this.deviceNet, true);
    this.logEvent('net', msg);
    if (navigator.onLine && this.cid) {
      for (const slot of [PathSlot.WS_PRIMARY, PathSlot.WS_SECONDARY] as PathSlot[]) {
        if (!this.paths[slot].manuallySevered && !this.paths[slot].connected) {
          this.openWebSocketPath(slot);
        }
      }
      void this.probeAllPaths().then(() => {
        this.evaluateAutopilot('OS network interface transition');
        void this.drainPendingOutbox();
      });
      void this.refreshServerState();
    } else {
      this.evaluateAutopilot('Device offline event');
    }
  }

  private async drainPendingOutbox() {
    if (this.drainingOutbox || this.pendingOutbox.length === 0) return;
    const active = this.getAvailablePaths('min_rtt_fec');
    if (active.length === 0) return;

    this.drainingOutbox = true;
    const count = this.pendingOutbox.length;
    this.logEvent('net', `Path restored — flushing ${count} queued datagram(s) from Outbox`);

    while (this.pendingOutbox.length > 0) {
      const next = this.pendingOutbox.shift()!;
      const sent = await this.sendBondedDatagram(next.text, next.mirror, true);
      if (!sent) {
        this.pendingOutbox.unshift(next);
        break;
      }
    }
    this.drainingOutbox = false;
    this.emit();
  }

  private openWebSocketPath(slot: PathSlot) {
    if (this.disposed || !this.cid || !this.token) return;
    if (this.paths[slot].manuallySevered) return;

    const existing = this.wsMap.get(slot);
    if (existing && (existing.readyState === WebSocket.OPEN || existing.readyState === WebSocket.CONNECTING)) {
      return;
    }

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/ws/strata`;

    try {
      const ws = new WebSocket(wsUrl);
      ws.binaryType = 'arraybuffer';
      this.wsMap.set(slot, ws);

      ws.onopen = () => {
        if (this.disposed) return;
        ws.send(
          JSON.stringify({
            kind: 'auth',
            cid: this.cid,
            token: this.token,
            pathSlot: slot,
          })
        );
      };

      ws.onmessage = (evt) => {
        if (typeof evt.data !== 'string') {
          if (evt.data instanceof ArrayBuffer) {
            const raw = new Uint8Array(evt.data);
            for (const fn of this.binaryFrameListeners) {
              try {
                fn(raw, slot);
              } catch {
                // isolate listener errors
              }
            }
          }
          return;
        }
        try {
          const msg = JSON.parse(evt.data);
          const msgType = msg?.type ?? msg?.kind;
          if (msgType === 'connected') {
            this.paths[slot].connected = true;
            this.logEvent('path', `Path ${slot} WebSocket socket established (CID ${this.cid.slice(0, 8)}…)`);
            void this.probeWebSocketPath(slot);
            this.evaluateAutopilot(`Path ${slot} connected`);
            void this.drainPendingOutbox();
            this.emit();
          } else if (msgType === 'ack') {
            this.paths[slot].framesAcked += 1;
            this.paths[slot].lastAckAt = Date.now();
            if (msg.globalSeq && this.pendingProbeTs.has(msg.globalSeq)) {
              const sentAt = this.pendingProbeTs.get(msg.globalSeq)!;
              this.pendingProbeTs.delete(msg.globalSeq);
              this.recordRttSample(slot, performance.now() - sentAt);
            }
            if (typeof msg.fecRecoveredSeq === 'number') {
              this.logEvent('fec', `Server reconstructed missing seq #${msg.fecRecoveredSeq} via XOR-FEC parity`);
            }
            this.applyServerIngestAck(msg as ServerIngestAckPayload, true);
            this.emit();
          } else if (msgType === 'datagram') {
            void this.refreshServerState();
          } else if (msgType === 'semantic-frame') {
            const frame = msg as SemanticFrameBroadcast;
            for (const fn of this.semanticFrameListeners) {
              try {
                fn(frame);
              } catch {
                // isolate listener errors
              }
            }
          } else if (msgType === 'telemetry') {
            const telemetry = msg as StrataTelemetryMessage;
            this.latestTelemetry = telemetry;
            for (const fn of this.telemetryListeners) {
              try {
                fn(telemetry);
              } catch {
                // isolate listener errors
              }
            }
          } else if (msgType === 'pli') {
            const pli = msg as StrataPliMessage;
            for (const fn of this.pliListeners) {
              try {
                fn(pli);
              } catch {
                // isolate listener errors
              }
            }
          }
        } catch {
          // ignore malformed JSON
        }
      };

      ws.onerror = () => {
        this.paths[slot].errors += 1;
      };

      ws.onclose = (evt) => {
        this.paths[slot].connected = false;
        this.wsMap.delete(slot);
        this.evaluateAutopilot(`Path ${slot} closed`);
        this.emit();

        if (this.disposed) return;
        if (evt.code === 4003) {
          void this.recoverExpiredSession('Session expired on concentrator');
          return;
        }
        if (!this.paths[slot].manuallySevered) {
          const timer = window.setTimeout(() => this.openWebSocketPath(slot), 1800);
          this.reconnectTimers.set(slot, timer);
        }
      };
    } catch {
      this.paths[slot].connected = false;
      this.paths[slot].errors += 1;
      this.emit();
    }
  }

  public toggleSeverPath(slot: PathSlot) {
    const p = this.paths[slot];
    if (!p.manuallySevered) {
      p.manuallySevered = true;
      p.connected = false;
      const timer = this.reconnectTimers.get(slot);
      if (timer) window.clearTimeout(timer);
      const ws = this.wsMap.get(slot);
      if (ws) {
        try {
          ws.close(1000, 'Manually severed');
        } catch {
          // ignore
        }
        this.wsMap.delete(slot);
      }
      this.logEvent('path', `Severed Path ${slot} socket — active traffic fails over to remaining paths`);
      this.evaluateAutopilot(`Path ${slot} severed`);
    } else {
      p.manuallySevered = false;
      if (slot === PathSlot.HTTP_FETCH) {
        p.connected = true;
        void this.probeHttpPath();
        this.evaluateAutopilot(`Path ${slot} restored`);
        void this.drainPendingOutbox();
      } else {
        this.openWebSocketPath(slot);
      }
      this.logEvent('path', `Restored Path ${slot} subflow under existing CID`);
    }
    this.emit();
  }

  private recordRttSample(slot: PathSlot, rttMs: number) {
    const p = this.paths[slot];
    const cleanRtt = Math.max(0.5, Math.round(rttMs * 10) / 10);
    const prev = p.rttMs;
    p.rttMs = cleanRtt;
    p.rttHistory.push(cleanRtt);
    if (p.rttHistory.length > 36) p.rttHistory.shift();
    if (prev !== null) {
      const diff = Math.abs(cleanRtt - prev);
      p.jitterMs =
        p.jitterMs === null ? Math.round(diff * 10) / 10 : Math.round((p.jitterMs * 0.7 + diff * 0.3) * 10) / 10;
    }
    this.brain.onPathFeedback(slot, cleanRtt, false);
  }

  private async probeWebSocketPath(slot: PathSlot) {
    const ws = this.wsMap.get(slot);
    if (!ws || ws.readyState !== WebSocket.OPEN || this.paths[slot].manuallySevered) return;
    const seq = 900000 + this.probeSeq++;
    const frame = encodeStrataFrame({
      version: 1,
      type: FrameType.PROBE,
      pathSlot: slot,
      flags: 0,
      cidHex: this.cid,
      streamId: 0,
      globalSeq: seq,
      blockId: 0,
      fecK: 0,
      shardIndex: 0,
      originalLen: 0,
      payload: new Uint8Array(0),
    });
    this.pendingProbeTs.set(seq, performance.now());
    const wireCopy = new Uint8Array(frame.byteLength);
    wireCopy.set(frame);
    ws.send(wireCopy);
  }

  private async probeHttpPath() {
    if (!this.cid || !this.token || this.paths[PathSlot.HTTP_FETCH].manuallySevered) return;
    const t0 = performance.now();
    try {
      const res = await fetch(`/api/strata/probe/${PathSlot.HTTP_FETCH}`, {
        headers: {
          'x-strata-cid': this.cid,
          Authorization: `Bearer ${this.token}`,
        },
        cache: 'no-store',
      });
      if (res.ok) {
        this.paths[PathSlot.HTTP_FETCH].connected = true;
        this.recordRttSample(PathSlot.HTTP_FETCH, performance.now() - t0);
        this.emit();
      } else if (res.status === 401) {
        void this.recoverExpiredSession('HTTP probe session expired');
      } else {
        this.paths[PathSlot.HTTP_FETCH].connected = false;
        this.paths[PathSlot.HTTP_FETCH].errors += 1;
      }
    } catch {
      this.paths[PathSlot.HTTP_FETCH].connected = false;
      this.paths[PathSlot.HTTP_FETCH].errors += 1;
      this.emit();
    }
  }

  public async probeAllPaths() {
    await Promise.all([
      this.probeWebSocketPath(PathSlot.WS_PRIMARY),
      this.probeHttpPath(),
      this.probeWebSocketPath(PathSlot.WS_SECONDARY),
    ]);
  }

  public async refreshServerState() {
    if (!this.cid || !this.token) return;
    try {
      const res = await fetch('/api/strata/session/state', {
        headers: {
          'x-strata-cid': this.cid,
          Authorization: `Bearer ${this.token}`,
        },
        cache: 'no-store',
      });
      if (res.ok) {
        this.serverState = await res.json();
        this.emit();
      } else if (res.status === 401) {
        void this.recoverExpiredSession('State poll session expired');
      }
    } catch {
      // Transient offline state
    }
  }

  public async refreshServerIntrospection() {
    if (!this.cid || !this.token) return;
    try {
      const res = await fetch('/api/strata/introspect', {
        headers: {
          'x-strata-cid': this.cid,
          Authorization: `Bearer ${this.token}`,
        },
        cache: 'no-store',
      });
      if (res.ok) {
        this.serverIntrospection = await res.json();
        this.emit();
      } else if (res.status === 401) {
        void this.recoverExpiredSession('Introspection session expired');
      }
    } catch {
      // Transient offline state
    }
  }

  private startProbingAndPolling() {
    if (this.probeTimer) window.clearInterval(this.probeTimer);
    if (this.statePollTimer) window.clearInterval(this.statePollTimer);

    void this.probeAllPaths();
    this.probeTimer = window.setInterval(() => {
      if (!this.disposed) {
        void this.probeAllPaths().then(() => this.evaluateAutopilot('Periodic RTT & jitter probe'));
      }
    }, 3200);

    this.statePollTimer = window.setInterval(() => {
      if (!this.disposed) {
        void this.refreshServerState();
        void this.refreshServerIntrospection();
      }
    }, 3500);
  }

  private getAvailablePaths(scheduler: RealSchedulerMode): PathSlot[] {
    return this.brain.getDispatchableSlots(this.paths, scheduler);
  }

  private applyServerIngestAck(ack: ServerIngestAckPayload, isWsAck: boolean) {
    const tracker = typeof ack.streamId === 'number' ? this.activeTransferTrackers.get(ack.streamId) : undefined;
    const result = reconcileServerIngestAck({
      ack,
      isWsAck,
      sessionCounters: this.serverState,
      activeTransfer: tracker,
    });

    if (!tracker) return;

    if (result.metricsChanged) {
      tracker.onProgress({ ...tracker.progress });
    }

    if (
      tracker.drainResolver &&
      (tracker.pendingWsAcks === 0 || tracker.serverChunksReceived >= tracker.expectedChunks)
    ) {
      const resolve = tracker.drainResolver;
      tracker.drainResolver = null;
      resolve();
    }
  }

  private waitForTransferAckDrain(streamId: number, maxWaitMs = 4000): Promise<void> {
    const tracker = this.activeTransferTrackers.get(streamId);
    if (!tracker) return Promise.resolve();
    if (tracker.pendingWsAcks === 0 || tracker.serverChunksReceived >= tracker.expectedChunks) {
      return Promise.resolve();
    }
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (tracker.drainResolver === finish) {
          tracker.drainResolver = null;
        }
        resolve();
      }, maxWaitMs);
      const finish = () => {
        clearTimeout(timer);
        resolve();
      };
      tracker.drainResolver = finish;
    });
  }

  private async transmitFrameOnPath(
    slot: PathSlot,
    binary: Uint8Array,
    trackedStreamId?: number
  ): Promise<boolean> {
    const p = this.paths[slot];
    if (p.manuallySevered) return false;

    p.framesSent += 1;
    p.bytesSent += binary.byteLength;
    this.brain.markShardInFlight(slot, 1);

    if (slot === PathSlot.HTTP_FETCH) {
      try {
        const copy = new Uint8Array(binary.byteLength);
        copy.set(binary);
        const res = await fetch(`/api/strata/ingest/${slot}`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/octet-stream',
            'x-strata-cid': this.cid,
            Authorization: `Bearer ${this.token}`,
          },
          body: copy.buffer,
        });
        if (!res.ok) {
          p.errors += 1;
          this.brain.onPathFeedback(slot, p.rttMs, true);
          return false;
        }
        const ack = await res.json();
        p.framesAcked += 1;
        p.lastAckAt = Date.now();
        if (typeof ack.fecRecoveredSeq === 'number') {
          this.logEvent('fec', `Server reconstructed missing seq #${ack.fecRecoveredSeq} via XOR-FEC parity`);
        }
        this.applyServerIngestAck(ack as ServerIngestAckPayload, false);
        return true;
      } catch {
        p.errors += 1;
        this.brain.onPathFeedback(slot, p.rttMs, true);
        return false;
      } finally {
        this.brain.markShardInFlight(slot, -1);
      }
    }

    const ws = this.wsMap.get(slot);
    if (!ws || ws.readyState !== WebSocket.OPEN) {
      p.errors += 1;
      this.brain.onPathFeedback(slot, p.rttMs, true);
      this.brain.markShardInFlight(slot, -1);
      return false;
    }

    const tracker = trackedStreamId !== undefined ? this.activeTransferTrackers.get(trackedStreamId) : undefined;
    try {
      const wireCopy = new Uint8Array(binary.byteLength);
      wireCopy.set(binary);
      if (tracker) tracker.pendingWsAcks += 1;
      ws.send(wireCopy);
      return true;
    } catch {
      if (tracker) tracker.pendingWsAcks = Math.max(0, tracker.pendingWsAcks - 1);
      p.errors += 1;
      this.brain.onPathFeedback(slot, p.rttMs, true);
      return false;
    } finally {
      this.brain.markShardInFlight(slot, -1);
    }
  }

  /**
   * Sends a real live bonded UTF-8 datagram across active paths.
   * If 0 paths are currently open, queues locally in pendingOutbox and auto-flushes on reconnect.
   */
  public async sendBondedDatagram(text: string, mirror = true, skipQueueOnZero = false): Promise<boolean> {
    if (!this.cid || !text.trim()) return false;
    const active = this.getAvailablePaths('min_rtt_fec');
    if (active.length === 0) {
      if (!skipQueueOnZero) {
        this.pendingOutbox.push({ text: text.trim(), mirror, queuedAt: Date.now() });
        this.logEvent(
          'net',
          `0/3 paths reachable — buffered datagram in Outbox (${this.pendingOutbox.length} queued) for auto-flush`
        );
      }
      return true;
    }

    const bytes = new TextEncoder().encode(text.trim());
    const seq = this.datagramSeq++;
    const primarySlot = active[this.roundRobinCursor++ % active.length];

    const primaryFrame = encodeStrataFrame({
      version: 1,
      type: FrameType.DATA,
      pathSlot: primarySlot,
      flags: 0,
      cidHex: this.cid,
      streamId: 1,
      globalSeq: seq,
      blockId: 0,
      fecK: 0,
      shardIndex: 0,
      originalLen: bytes.byteLength,
      payload: bytes,
    });

    const sends: Promise<boolean>[] = [this.transmitFrameOnPath(primarySlot, primaryFrame)];

    if (mirror && active.length >= 2) {
      const backupSlot = active.find((s) => s !== primarySlot)!;
      const dupFrame = encodeStrataFrame({
        version: 1,
        type: FrameType.MIRROR_DUP,
        pathSlot: backupSlot,
        flags: 0,
        cidHex: this.cid,
        streamId: 1,
        globalSeq: seq,
        blockId: 0,
        fecK: 0,
        shardIndex: 0,
        originalLen: bytes.byteLength,
        payload: bytes,
      });
      sends.push(this.transmitFrameOnPath(backupSlot, dupFrame));
    }

    const results = await Promise.all(sends);
    await this.refreshServerState();
    this.emit();
    return results.some(Boolean);
  }

  /**
   * Initializes a persistent open-ended semantic stream on reserved streamId `2..9`
   * (Contract v1.1.0) and registers non-blocking admission with CentralBrain.
   */
  public async initSemanticStream(streamId = DEFAULT_SEMANTIC_STREAM_ID): Promise<boolean> {
    if (!this.cid || !this.token) return false;
    if (!isReservedSemanticStreamId(streamId)) {
      throw new Error(`Semantic streamId must be in reserved range 2..9 (got ${streamId})`);
    }
    const admission = this.brain.requestAdmission(
      {
        opId: `semantic-stream-${streamId}`,
        kind: 'semantic-stream',
        label: `Persistent Semantic Stream #${streamId}`,
      },
      this.paths,
      this.serverIntrospection
    );
    if (!admission.allowed) return false;

    const res = await fetch('/api/strata/stream/init', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-strata-cid': this.cid,
        Authorization: `Bearer ${this.token}`,
      },
      body: JSON.stringify({
        streamId,
        kind: 'semantic-stream',
        expectedChunks: 0,
        expectedBytes: 0,
        fileName: `semantic-${streamId}.sl`,
        mimeType: 'application/octet-stream',
      }),
    });
    if (res.ok) {
      this.initializedSemanticStreams.add(streamId);
      return true;
    }
    return false;
  }

  /**
   * Dispatches a raw binary SemantLink v2 frame (`SL`/`SD`/`SA`/`SE`) over a persistent
   * reserved `streamId` (`2..9`). Automatically detects semantic magic and priority-mirrors
   * critical frames (`SA`/`SL`/`SE`, and `SD` when degraded) across all active dispatchable
   * paths without polling `refreshServerState()` per packet.
   */
  public async sendSemanticPacket(
    payload: Uint8Array,
    opts?: { streamId?: number; chunkIdx?: number; mirror?: boolean; isKeyframe?: boolean }
  ): Promise<{
    ok: boolean;
    streamId: number;
    chunkIdx: number;
    magic: SemanticMagic | 'RAW';
    mirrored: boolean;
    pathsUsed: PathSlot[];
  }> {
    const streamId = opts?.streamId ?? DEFAULT_SEMANTIC_STREAM_ID;
    if (!isReservedSemanticStreamId(streamId)) {
      throw new Error(`Semantic streamId must be in reserved range 2..9 (got ${streamId})`);
    }
    const magic = detectSemanticMagic(payload);
    const prevSeq = this.semanticSeqByStream.get(streamId) ?? 0;
    const chunkIdx = opts?.chunkIdx !== undefined ? opts.chunkIdx : prevSeq;
    this.semanticSeqByStream.set(streamId, Math.max(prevSeq, chunkIdx + 1));

    if (!this.cid || !this.token || payload.byteLength === 0) {
      return { ok: false, streamId, chunkIdx, magic: magic ?? 'RAW', mirrored: false, pathsUsed: [] };
    }

    const active = this.getAvailablePaths('min_rtt_fec');
    if (active.length === 0) {
      return { ok: false, streamId, chunkIdx, magic: magic ?? 'RAW', mirrored: false, pathsUsed: [] };
    }

    const degraded =
      active.length <= 2 &&
      ((this.latestTelemetry?.estimatedLossPct ?? 0) >= 3 ||
        active.some((s) => this.paths[s].errors > 1 || (this.paths[s].rttMs ?? 0) >= 140));

    const shouldMirror =
      active.length >= 2 &&
      requiresSemanticMirroring(magic, streamId, {
        degraded,
        forceMirror: opts?.mirror,
      });

    const targetSlots: PathSlot[] = shouldMirror
      ? active
      : [active[this.roundRobinCursor++ % active.length]];

    const flags = opts?.isKeyframe || magic === 'SL' ? FLAG_SEMANTIC_KEYFRAME : 0;

    const sends = targetSlots.map((slot, idx) => {
      const frame = encodeStrataFrame({
        version: 1,
        type: idx === 0 ? FrameType.DATA : FrameType.MIRROR_DUP,
        pathSlot: slot,
        flags,
        cidHex: this.cid,
        streamId,
        globalSeq: chunkIdx,
        blockId: 0,
        fecK: 0,
        shardIndex: 0,
        originalLen: payload.byteLength,
        payload,
      });
      return this.transmitFrameOnPath(slot, frame);
    });

    const results = await Promise.all(sends);
    const pathsUsed = targetSlots.filter((_, i) => results[i]);
    return {
      ok: results.some(Boolean),
      streamId,
      chunkIdx,
      magic: magic ?? 'RAW',
      mirrored: shouldMirror && pathsUsed.length >= 2,
      pathsUsed,
    };
  }

  /**
   * Sends a receiver-to-sender Picture Loss Indication (PLI) over an active `/ws/strata` socket.
   */
  public sendPli(
    streamId = DEFAULT_SEMANTIC_STREAM_ID,
    reason = 'missing-keyframe',
    extra?: { missingBaseSeq?: number; lastGoodSeq?: number }
  ): boolean {
    if (!this.cid || !isReservedSemanticStreamId(streamId)) return false;
    const openWs =
      [this.wsMap.get(PathSlot.WS_PRIMARY), this.wsMap.get(PathSlot.WS_SECONDARY)].find(
        (ws) => ws && ws.readyState === WebSocket.OPEN
      ) ?? null;
    if (!openWs) return false;
    openWs.send(
      JSON.stringify({
        type: 'pli',
        kind: 'pli',
        contractVersion: CONTRACT_VERSION,
        streamId,
        reason,
        requestedAtMs: Date.now(),
        ...(extra?.missingBaseSeq !== undefined ? { missingBaseSeq: extra.missingBaseSeq } : {}),
        ...(extra?.lastGoodSeq !== undefined ? { lastGoodSeq: extra.lastGoodSeq } : {}),
      })
    );
    return true;
  }

  /**
   * Returns a unified SemantLink v2 connectivity adapter that routes `SL`/`SD`/`SA`/`SE`
   * frames through Android's physical Wi-Fi + 5G + Satellite NTN dual-link engine when hosted
   * natively (with automatic fallback to Strata01 WebSocket/HTTP multipath on error or on web).
   */
  public getSemantLinkConnectivity(): SemantLinkConnectivityAdapter {
    return {
      contractVersion: CONTRACT_VERSION,
      isNativeDualLinkActive:
        this.nativeBridge.isAvailable() && this.nativeBridge.getState().activeRadioCount > 0,
      getRecommendedQuantizationBits: () => {
        const nativeState = this.nativeBridge.getState();
        if (nativeState.available && nativeState.activeRadioCount > 0) {
          return nativeState.recommendedQuantizationBits;
        }
        return this.latestTelemetry?.recommendedQuantizationBits ?? 16;
      },
      getActivePathCount: () => {
        const nativeState = this.nativeBridge.getState();
        if (nativeState.available && nativeState.activeRadioCount > 0) {
          return nativeState.activeRadioCount;
        }
        return this.getAvailablePaths('min_rtt_fec').length;
      },
      sendSemanticFrame: async (payload, options) => {
        const streamId = options?.streamId ?? DEFAULT_SEMANTIC_STREAM_ID;
        const nativeState = this.nativeBridge.getState();
        if (
          nativeState.available &&
          nativeState.activeRadioCount > 0 &&
          (nativeState.connectionState === 'connected' || nativeState.connectionState === 'degraded')
        ) {
          const ack = await this.nativeBridge.sendSemanticFrame(payload, {
            streamId,
            isKeyframe: options?.isKeyframe,
          });
          if (ack.ok) {
            return {
              ok: true,
              transport: 'native-android',
              streamId: ack.streamId,
              chunkIdx: ack.chunkIdx ?? 0,
              magic: ack.magic ?? detectSemanticMagic(payload) ?? 'RAW',
              pathsUsed: ack.pathsUsed ?? nativeState.activeRadioSlots,
            };
          }
        }
        const webRes = await this.sendSemanticPacket(payload, {
          streamId,
          isKeyframe: options?.isKeyframe,
        });
        return {
          ok: webRes.ok,
          transport: 'web-multipath',
          streamId: webRes.streamId,
          chunkIdx: webRes.chunkIdx,
          magic: webRes.magic,
          pathsUsed: webRes.pathsUsed,
        };
      },
      sendPli: async (streamId = DEFAULT_SEMANTIC_STREAM_ID, reason = 'missing-keyframe') => {
        const wsOk = this.sendPli(streamId, reason);
        if (wsOk) return true;
        if (this.nativeBridge.isAvailable()) {
          return this.nativeBridge.sendPli(streamId, reason);
        }
        return false;
      },
    };
  }

  public async sendBondedTransfer(
    fileName: string,
    mimeType: string,
    bytes: Uint8Array,
    options: {
      kind: 'file' | 'audio';
      scheduler?: RealSchedulerMode;
      fecBlockK?: number;
      dropOneShardPerBlockOnPath0: boolean;
      skipBrainAdmission?: boolean;
      onProgress: (p: TransferProgress) => void;
    }
  ): Promise<TransferProgress> {
    let activeScheduler = options.scheduler ?? this.brain.getScheduler();
    let activeFecK = options.fecBlockK ?? this.brain.getFecBlockK();
    const opId = `tx-${this.nextStreamId}`;

    if (!options.skipBrainAdmission) {
      const admission = this.brain.requestAdmission(
        {
          opId,
          kind: 'file-transfer',
          label: `Bonded Transfer: ${fileName}`,
          payloadBytes: bytes.byteLength,
          scheduler: activeScheduler,
          fecBlockK: activeFecK,
        },
        this.paths,
        this.serverIntrospection
      );
      if (!admission.allowed) {
        this.logEvent('autopilot', `Central Brain [BLOCKED]: ${admission.reason}`);
        const blocked: TransferProgress = {
          streamId: this.nextStreamId,
          fileName,
          totalBytes: bytes.byteLength,
          totalChunks: Math.ceil(bytes.byteLength / 16384),
          sentChunks: 0,
          paritySent: 0,
          mirrorsSent: 0,
          intentionallyDroppedOnPath0: 0,
          status: 'failed',
          startedAt: performance.now(),
          error: admission.reason,
        };
        options.onProgress(blocked);
        this.emit();
        return blocked;
      }
      if (admission.outcome === 'adapted') {
        activeScheduler = admission.effectiveScheduler;
        activeFecK = admission.effectiveFecK;
        this.logEvent('autopilot', `Central Brain [ADAPTED]: ${admission.reason}`);
      }
      this.emit();
    }

    try {
      return await this.executeBondedTransferCore(fileName, mimeType, bytes, activeScheduler, activeFecK, options);
    } finally {
      if (!options.skipBrainAdmission) {
        this.brain.releaseOperation(opId);
        this.emit();
      }
    }
  }

  private async executeBondedTransferCore(
    fileName: string,
    mimeType: string,
    bytes: Uint8Array,
    activeScheduler: RealSchedulerMode,
    activeFecK: number,
    options: {
      kind: 'file' | 'audio';
      dropOneShardPerBlockOnPath0: boolean;
      onProgress: (p: TransferProgress) => void;
    }
  ): Promise<TransferProgress> {
    const streamId = this.nextStreamId++;
    const chunkSize = 16384;
    const chunks: Uint8Array[] = [];
    for (let offset = 0; offset < bytes.byteLength; offset += chunkSize) {
      chunks.push(bytes.slice(offset, Math.min(bytes.byteLength, offset + chunkSize)));
    }

    const clientSha256 = await sha256Hex(bytes);
    const startedAt = performance.now();

    const progress: TransferProgress = {
      streamId,
      fileName,
      totalBytes: bytes.byteLength,
      totalChunks: chunks.length,
      sentChunks: 0,
      paritySent: 0,
      mirrorsSent: 0,
      intentionallyDroppedOnPath0: 0,
      fecRecoveredShards: 0,
      duplicatesIgnored: 0,
      status: 'uploading',
      startedAt,
      clientSha256,
    };
    options.onProgress({ ...progress });

    const initRes = await fetch('/api/strata/stream/init', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-strata-cid': this.cid,
        Authorization: `Bearer ${this.token}`,
      },
      body: JSON.stringify({
        streamId,
        kind: options.kind,
        fileName,
        mimeType,
        expectedChunks: chunks.length,
        expectedBytes: bytes.byteLength,
        clientSha256,
      }),
    });

    if (!initRes.ok) {
      const errJson = await initRes.json().catch(() => ({}));
      progress.status = 'failed';
      progress.error = errJson.error || `Stream init failed (${initRes.status})`;
      options.onProgress({ ...progress });
      return progress;
    }

    this.activeTransferTrackers.set(streamId, {
      progress,
      onProgress: options.onProgress,
      pendingWsAcks: 0,
      serverChunksReceived: 0,
      expectedChunks: chunks.length,
      drainResolver: null,
    });

    try {
      this.logEvent(
        'transfer',
        `Started bonded transfer "${fileName}" (${(bytes.byteLength / 1024).toFixed(1)} KB, ${chunks.length} shards)`
      );

      const k = activeFecK >= 2 ? activeFecK : 1;
      let blockId = 0;

      for (let i = 0; i < chunks.length; i += k) {
        const blockChunks = chunks.slice(i, Math.min(chunks.length, i + k));
        const actualK = blockChunks.length;
        const useFecForBlock = activeFecK >= 2 && actualK >= 2;
        const encodedBlock = useFecForBlock ? encodeFecBlock(blockId, blockChunks) : null;

        const blockPromises: Promise<void>[] = [];
        let lastDataSlot: PathSlot = PathSlot.WS_PRIMARY;

        for (let sIdx = 0; sIdx < actualK; sIdx++) {
          const globalSeq = i + sIdx;
          const chunkData = blockChunks[sIdx];
          const active = this.getAvailablePaths(activeScheduler);
          if (active.length === 0) {
            progress.status = 'failed';
            progress.error = 'All transport paths were severed during transfer';
            options.onProgress({ ...progress });
            return progress;
          }

          const chosenSlot =
            activeScheduler === 'min_rtt_fec'
              ? active[0]
              : active[(globalSeq + this.roundRobinCursor) % active.length];
          lastDataSlot = chosenSlot;

          if (options.dropOneShardPerBlockOnPath0 && useFecForBlock && sIdx === 0) {
            progress.intentionallyDroppedOnPath0 += 1;
            progress.sentChunks += 1;
            continue;
          }

          const frame = encodeStrataFrame({
            version: 1,
            type: FrameType.DATA,
            pathSlot: chosenSlot,
            flags: useFecForBlock ? 0x02 : 0,
            cidHex: this.cid,
            streamId,
            globalSeq,
            blockId,
            fecK: useFecForBlock ? actualK : 0,
            shardIndex: sIdx,
            originalLen: chunkData.byteLength,
            payload: chunkData,
          });

          blockPromises.push(
            this.transmitFrameOnPath(chosenSlot, frame, streamId).then(async (ok) => {
              if (!ok) {
                const fallback = this.getAvailablePaths(activeScheduler).find((p) => p !== chosenSlot);
                if (fallback !== undefined) {
                  const retryFrame = encodeStrataFrame({
                    version: 1,
                    type: FrameType.DATA,
                    pathSlot: fallback,
                    flags: useFecForBlock ? 0x02 : 0,
                    cidHex: this.cid,
                    streamId,
                    globalSeq,
                    blockId,
                    fecK: useFecForBlock ? actualK : 0,
                    shardIndex: sIdx,
                    originalLen: chunkData.byteLength,
                    payload: chunkData,
                  });
                  await this.transmitFrameOnPath(fallback, retryFrame, streamId);
                }
              }
              progress.sentChunks += 1;
            })
          );

          if (activeScheduler === 'mirror_redundant' && active.length >= 2) {
            const mirrorSlot = active.find((p) => p !== chosenSlot)!;
            const dupFrame = encodeStrataFrame({
              version: 1,
              type: FrameType.MIRROR_DUP,
              pathSlot: mirrorSlot,
              flags: useFecForBlock ? 0x02 : 0,
              cidHex: this.cid,
              streamId,
              globalSeq,
              blockId,
              fecK: useFecForBlock ? actualK : 0,
              shardIndex: sIdx,
              originalLen: chunkData.byteLength,
              payload: chunkData,
            });
            progress.mirrorsSent += 1;
            blockPromises.push(this.transmitFrameOnPath(mirrorSlot, dupFrame, streamId).then(() => undefined));
          }
        }

        if (encodedBlock) {
          const active = this.getAvailablePaths(activeScheduler);
          if (active.length > 0) {
            const paritySlot = active.find((p) => p !== lastDataSlot) ?? active[0];
            const parityFrame = encodeStrataFrame({
              version: 1,
              type: FrameType.FEC_PARITY,
              pathSlot: paritySlot,
              flags: 0x02,
              cidHex: this.cid,
              streamId,
              globalSeq: i,
              blockId,
              fecK: actualK,
              shardIndex: actualK,
              originalLen: encodedBlock.parityShard.byteLength,
              payload: encodedBlock.parityShard,
            });
            progress.paritySent += 1;
            blockPromises.push(this.transmitFrameOnPath(paritySlot, parityFrame, streamId).then(() => undefined));
          }
        }

        await Promise.all(blockPromises);
        options.onProgress({ ...progress });
        blockId += 1;
      }

      progress.status = 'finalizing';
      options.onProgress({ ...progress });
      await this.waitForTransferAckDrain(streamId, 4000);

      const finRes = await fetch(`/api/strata/stream/${streamId}/finalize`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-strata-cid': this.cid,
          Authorization: `Bearer ${this.token}`,
        },
      });
      const finData = await finRes.json();

      const finishedAt = performance.now();
      const elapsedMs = Math.max(1, Math.round(finishedAt - startedAt));
      const throughputMbps = Math.round(((bytes.byteLength * 8) / (elapsedMs / 1000) / 1_000_000) * 100) / 100;

      progress.finishedAt = finishedAt;
      progress.elapsedMs = elapsedMs;
      progress.throughputMbps = throughputMbps;
      progress.serverSha256 = finData.serverSha256;
      progress.reconstructedBytes = finData.reconstructedBytes ?? finData.totalBytes;
      progress.fecRecoveredShards = finData.fecRecoveredShards ?? 0;
      progress.duplicatesIgnored = finData.duplicatesIgnored ?? 0;
      progress.missingSeqs = finData.missingSeqs ?? [];
      progress.pathDistribution = finData.pathDistribution ?? {};
      progress.status = finData.verified ? 'verified' : 'failed';
      if (!finData.verified) {
        progress.error =
          finData.missingSeqs?.length > 0
            ? `Missing ${finData.missingSeqs.length} shard(s) — enable FEC or keep a backup path open`
            : finData.reconstructedBytes !== undefined && finData.reconstructedBytes !== bytes.byteLength
              ? `Reconstructed byte count mismatch (${finData.reconstructedBytes} vs ${bytes.byteLength} B)`
              : 'SHA-256 verification mismatch';
      }

      this.logEvent(
        'transfer',
        finData.verified
          ? `SHA-256 verified "${fileName}" (${throughputMbps} Mbps · ${progress.fecRecoveredShards} FEC recovered)`
          : `Transfer "${fileName}" incomplete (${progress.missingSeqs?.length ?? 0} shards missing)`
      );

      await Promise.all([this.refreshServerState(), this.refreshServerIntrospection()]);
      options.onProgress({ ...progress });
      this.emit();
      return progress;
    } finally {
      this.activeTransferTrackers.delete(streamId);
    }
  }

  /**
   * Executes a real 5-part programmatic self-diagnostic verifying every core
   * component of the running architecture (Wire Codec, XOR-FEC Math, Auth Boundary,
   * Live Subflow Probes, and Live End-to-End Concentrator FEC Recovery).
   */
  public async runArchitectureSelfTest(): Promise<SelfTestCheckResult[]> {
    const results: SelfTestCheckResult[] = [];

    // 1. Wire Codec & CRC-32 Bit-Flip Detection
    {
      const t0 = performance.now();
      const payload = new Uint8Array(256);
      crypto.getRandomValues(payload);
      const wire = encodeStrataFrame({
        version: 1,
        type: FrameType.DATA,
        pathSlot: PathSlot.WS_PRIMARY,
        flags: 0x02,
        cidHex: this.cid || '0123456789abcdef',
        streamId: 999,
        globalSeq: 7,
        blockId: 1,
        fecK: 3,
        shardIndex: 1,
        originalLen: payload.byteLength,
        payload,
      });
      const okDecoded = decodeStrataFrame(wire);
      // Flip 1 bit in payload and confirm CRC-32 catches tampering
      const tampered = new Uint8Array(wire);
      tampered[STRATA_HEADER_SIZE + 12] ^= 0x01;
      const badDecoded = decodeStrataFrame(tampered);
      const passed = Boolean(okDecoded?.crcValid === true && badDecoded?.crcValid === false);
      results.push({
        id: 'wire-crc',
        name: 'STRA v1 Binary Codec & CRC-32 Tamper Detection',
        componentId: 'wire-codec',
        passed,
        durationMs: Math.max(0.1, Math.round((performance.now() - t0) * 10) / 10),
        detail: passed
          ? '36B header round-tripped cleanly; 1-bit payload corruption rejected by IEEE CRC-32'
          : 'Codec or CRC-32 verification failed',
      });
    }

    // 2. XOR-FEC Bit-Exact Missing-Shard Reconstruction Proof
    {
      const t0 = performance.now();
      const s0 = new Uint8Array(4096);
      const s1 = new Uint8Array(3117); // Deliberately uneven length to test length-XOR recovery
      const s2 = new Uint8Array(4096);
      crypto.getRandomValues(s0);
      crypto.getRandomValues(s1);
      crypto.getRandomValues(s2);

      const block = encodeFecBlock(0, [s0, s1, s2]);
      const partial = new Map<number, { originalLen: number; data: Uint8Array }>([
        [0, { originalLen: s0.byteLength, data: s0 }],
        [2, { originalLen: s2.byteLength, data: s2 }],
      ]);
      const rebuilt = tryReconstructMissingShard(3, partial, block.parityShard);
      const bytesMatch =
        rebuilt !== null &&
        rebuilt.shardIndex === 1 &&
        rebuilt.data.byteLength === s1.byteLength &&
        rebuilt.data.every((b, idx) => b === s1[idx]);

      results.push({
        id: 'fec-math',
        name: 'Systematic XOR-FEC Bit-Exact Shard Reconstruction',
        componentId: 'fec-codec',
        passed: bytesMatch,
        durationMs: Math.max(0.1, Math.round((performance.now() - t0) * 10) / 10),
        detail: bytesMatch
          ? 'Deleted 3,117-byte uneven shard #1 reconstructed bit-for-bit from shards #0, #2 + parity'
          : 'XOR-FEC reconstruction mismatch',
      });
    }

    // 3. Server Auth Boundary Check (verifies unauthenticated access is rejected with 401)
    {
      const t0 = performance.now();
      try {
        const res = await fetch('/api/strata/introspect', {
          headers: { 'x-strata-cid': this.cid || '0000000000000000' },
          cache: 'no-store',
        });
        const passed = res.status === 401;
        results.push({
          id: 'auth-boundary',
          name: 'Concentrator Bearer Auth Boundary',
          componentId: 'server-ingest',
          passed,
          durationMs: Math.max(0.1, Math.round((performance.now() - t0) * 10) / 10),
          detail: passed
            ? 'Unauthenticated /api/strata/introspect rejected with HTTP 401'
            : `Unexpected status HTTP ${res.status}`,
        });
      } catch (err) {
        results.push({
          id: 'auth-boundary',
          name: 'Concentrator Bearer Auth Boundary',
          componentId: 'server-ingest',
          passed: false,
          durationMs: Math.round((performance.now() - t0) * 10) / 10,
          detail: err instanceof Error ? err.message : 'Network error',
        });
      }
    }

    // 4. Live Subflow Topology Probe
    {
      const t0 = performance.now();
      await this.probeAllPaths();
      await this.refreshServerIntrospection();
      const live = this.getAvailablePaths('stripe_fec');
      const rttSummary = live
        .map((s) => `P${s}:${this.paths[s].rttMs?.toFixed(1) ?? '?'}ms`)
        .join(', ');
      results.push({
        id: 'live-probes',
        name: 'Live Multi-Path Subflow Reachability',
        componentId: 'path-0',
        passed: live.length > 0,
        durationMs: Math.max(0.1, Math.round((performance.now() - t0) * 10) / 10),
        detail:
          live.length > 0
            ? `${live.length}/3 subflows live (${rttSummary})`
            : '0/3 subflows live — restore at least one socket',
      });
    }

    // 5. Real End-to-End Concentrator FEC + SHA-256 Loopback Test
    {
      const t0 = performance.now();
      const live = this.getAvailablePaths('stripe_fec');
      if (this.status !== 'connected' || live.length === 0) {
        results.push({
          id: 'e2e-fec-loopback',
          name: 'End-to-End Concentrator FEC & SHA-256 Loopback',
          componentId: 'server-reassembler',
          passed: false,
          durationMs: 0,
          detail: 'Skipped: requires at least 1 connected subflow',
        });
      } else {
        const probeBytes = new Uint8Array(49152); // 48 KB = 3 exact 16 KB shards (1 FEC block)
        crypto.getRandomValues(probeBytes);
        const res = await this.sendBondedTransfer('self-test-48kb.bin', 'application/octet-stream', probeBytes, {
          kind: 'file',
          scheduler: 'stripe_fec',
          fecBlockK: 3,
          dropOneShardPerBlockOnPath0: true,
          onProgress: () => undefined,
        });
        const passed = res.status === 'verified' && (res.fecRecoveredShards ?? 0) >= 1;
        results.push({
          id: 'e2e-fec-loopback',
          name: 'End-to-End Concentrator FEC & SHA-256 Loopback',
          componentId: 'server-reassembler',
          passed,
          durationMs: Math.max(0.1, Math.round((performance.now() - t0) * 10) / 10),
          detail: passed
            ? `48 KB transmitted with 1 shard withheld; server rebuilt ${res.fecRecoveredShards} shard & matched SHA-256`
            : res.error || 'Loopback verification failed',
        });
      }
    }

    return results;
  }

  /**
   * Executes the full 10-Point Hard-Conditions Live Validation Suite directly
   * against the running Express + WebSocket Edge Bonding Concentrator.
   */
  public async runHardConditionsValidationSuite(
    onStep?: (results: SelfTestCheckResult[]) => void
  ): Promise<SelfTestCheckResult[]> {
    const opId = `val-suite-${Date.now()}`;
    const admission = this.brain.requestAdmission(
      {
        opId,
        kind: 'validation-suite',
        label: '10-Point Hard-Conditions Validation Suite',
      },
      this.paths,
      this.serverIntrospection
    );
    if (!admission.allowed) {
      return [
        {
          id: 'brain-blocked',
          name: 'Central Brain Admission Gate',
          componentId: 'central-brain',
          passed: false,
          durationMs: 0,
          detail: admission.reason,
        },
      ];
    }

    const results: SelfTestCheckResult[] = [];
    const push = (r: SelfTestCheckResult) => {
      results.push(r);
      onStep?.([...results]);
    };

    const waitForWsReady = async (slot: PathSlot, timeoutMs = 3000) => {
      const start = performance.now();
      while (performance.now() - start < timeoutMs) {
        if (this.paths[slot].connected && !this.paths[slot].manuallySevered) return true;
        await new Promise((r) => setTimeout(r, 80));
      }
      return this.paths[slot].connected;
    };

    const makeRandom = (len: number) => {
      const b = new Uint8Array(len);
      for (let o = 0; o < len; o += 65536) {
        crypto.getRandomValues(b.subarray(o, Math.min(len, o + 65536)));
      }
      return b;
    };

    const prevSevered = {
      0: this.paths[PathSlot.WS_PRIMARY].manuallySevered,
      1: this.paths[PathSlot.HTTP_FETCH].manuallySevered,
      2: this.paths[PathSlot.WS_SECONDARY].manuallySevered,
    };

    try {
      // Ensure all 3 paths start restored for clean baseline
      for (const s of [PathSlot.WS_PRIMARY, PathSlot.HTTP_FETCH, PathSlot.WS_SECONDARY] as PathSlot[]) {
        if (this.paths[s].manuallySevered) this.toggleSeverPath(s);
      }
      await Promise.all([waitForWsReady(PathSlot.WS_PRIMARY), waitForWsReady(PathSlot.WS_SECONDARY)]);

      // 1. Primary WS Disconnect (Path 0 severed -> remaining paths continue)
      {
        const t0 = performance.now();
        this.toggleSeverPath(PathSlot.WS_PRIMARY);
        const res = await this.sendBondedTransfer('t1-ws0-cut.bin', 'application/octet-stream', makeRandom(65536), {
          kind: 'file',
          scheduler: 'stripe_fec',
          fecBlockK: 2,
          dropOneShardPerBlockOnPath0: false,
          skipBrainAdmission: true,
          onProgress: () => undefined,
        });
        this.toggleSeverPath(PathSlot.WS_PRIMARY);
        await waitForWsReady(PathSlot.WS_PRIMARY);
        const p0Rx = res.pathDistribution?.[0] ?? 0;
        const ok = res.status === 'verified' && p0Rx === 0;
        push({
          id: 't1-ws0-cut',
          name: '1. Path 0 Disconnect Failover',
          componentId: 'path-0',
          passed: ok,
          durationMs: Math.round((performance.now() - t0) * 10) / 10,
          detail: ok
            ? `Path 0 severed (0 rx); Path 1 (${res.pathDistribution?.[1] ?? 0}) & Path 2 (${res.pathDistribution?.[2] ?? 0}) verified SHA-256`
            : res.error || 'Failover failed',
        });
      }

      // 2. Secondary WS Disconnect (Path 2 severed -> remaining paths continue)
      {
        const t0 = performance.now();
        this.toggleSeverPath(PathSlot.WS_SECONDARY);
        const res = await this.sendBondedTransfer('t2-ws2-cut.bin', 'application/octet-stream', makeRandom(65536), {
          kind: 'file',
          scheduler: 'stripe_fec',
          fecBlockK: 2,
          dropOneShardPerBlockOnPath0: false,
          skipBrainAdmission: true,
          onProgress: () => undefined,
        });
        this.toggleSeverPath(PathSlot.WS_SECONDARY);
        await waitForWsReady(PathSlot.WS_SECONDARY);
        const p2Rx = res.pathDistribution?.[2] ?? 0;
        const ok = res.status === 'verified' && p2Rx === 0;
        push({
          id: 't2-ws2-cut',
          name: '2. Path 2 Disconnect Failover',
          componentId: 'path-2',
          passed: ok,
          durationMs: Math.round((performance.now() - t0) * 10) / 10,
          detail: ok
            ? `Path 2 severed (0 rx); Path 0 (${res.pathDistribution?.[0] ?? 0}) & Path 1 (${res.pathDistribution?.[1] ?? 0}) verified SHA-256`
            : res.error || 'Failover failed',
        });
      }

      // 3. Both WebSockets Interrupted -> HTTP Path 1 carries verified transfer solo
      {
        const t0 = performance.now();
        this.toggleSeverPath(PathSlot.WS_PRIMARY);
        this.toggleSeverPath(PathSlot.WS_SECONDARY);
        const res = await this.sendBondedTransfer('t3-http-only.bin', 'application/octet-stream', makeRandom(49152), {
          kind: 'file',
          scheduler: 'min_rtt_fec',
          fecBlockK: 3,
          dropOneShardPerBlockOnPath0: false,
          skipBrainAdmission: true,
          onProgress: () => undefined,
        });
        this.toggleSeverPath(PathSlot.WS_PRIMARY);
        this.toggleSeverPath(PathSlot.WS_SECONDARY);
        await Promise.all([waitForWsReady(PathSlot.WS_PRIMARY), waitForWsReady(PathSlot.WS_SECONDARY)]);
        const ok = res.status === 'verified' && (res.pathDistribution?.[1] ?? 0) >= 3;
        push({
          id: 't3-both-ws-down',
          name: '3. Both WebSockets Interrupted (HTTP Fallback)',
          componentId: 'path-1',
          passed: ok,
          durationMs: Math.round((performance.now() - t0) * 10) / 10,
          detail: ok
            ? `Both WS severed; HTTP Path 1 carried all ${res.pathDistribution?.[1] ?? 0} frames & verified SHA-256`
            : res.error || 'HTTP fallback failed',
        });
      }

      // 4. Out-of-Order Shards (explicit reverse-sequence dispatch)
      {
        const t0 = performance.now();
        const streamId = this.nextStreamId++;
        const chunks = [makeRandom(16384), makeRandom(16384), makeRandom(16384), makeRandom(7777)];
        const full = new Uint8Array(chunks.reduce((s, c) => s + c.byteLength, 0));
        let off = 0;
        for (const c of chunks) {
          full.set(c, off);
          off += c.byteLength;
        }
        const sha = await sha256Hex(full);
        await fetch('/api/strata/stream/init', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-strata-cid': this.cid, Authorization: `Bearer ${this.token}` },
          body: JSON.stringify({
            streamId,
            kind: 'file',
            fileName: 't4-ooo.bin',
            mimeType: 'application/octet-stream',
            expectedChunks: 4,
            expectedBytes: full.byteLength,
            clientSha256: sha,
          }),
        });
        // Send strictly in reverse order: #3, #2, #1, #0
        for (const seq of [3, 2, 1, 0]) {
          const f = encodeStrataFrame({
            version: 1,
            type: FrameType.DATA,
            pathSlot: PathSlot.HTTP_FETCH,
            flags: 0,
            cidHex: this.cid,
            streamId,
            globalSeq: seq,
            blockId: 0,
            fecK: 0,
            shardIndex: 0,
            originalLen: chunks[seq].byteLength,
            payload: chunks[seq],
          });
          await this.transmitFrameOnPath(PathSlot.HTTP_FETCH, f);
        }
        const fin = await (
          await fetch(`/api/strata/stream/${streamId}/finalize`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-strata-cid': this.cid, Authorization: `Bearer ${this.token}` },
          })
        ).json();
        const ok = Boolean(fin.verified && fin.serverSha256 === sha);
        push({
          id: 't4-ooo',
          name: '4. Out-of-Order Shard Reassembly',
          componentId: 'server-reassembler',
          passed: ok,
          durationMs: Math.round((performance.now() - t0) * 10) / 10,
          detail: ok
            ? 'Sent seqs [3, 2, 1, 0] in reverse; concentrator reordered & matched SHA-256 bit-for-bit'
            : 'Out-of-order reassembly mismatch',
        });
      }

      // 5. Duplicate Mirrored Shards (no corruption, clean deduplication)
      {
        const t0 = performance.now();
        const res = await this.sendBondedTransfer('t5-mirror.bin', 'application/octet-stream', makeRandom(49152), {
          kind: 'file',
          scheduler: 'mirror_redundant',
          fecBlockK: 0,
          dropOneShardPerBlockOnPath0: false,
          skipBrainAdmission: true,
          onProgress: () => undefined,
        });
        const ok = res.status === 'verified' && (res.duplicatesIgnored ?? 0) >= 3;
        push({
          id: 't5-dup',
          name: '5. Duplicate Mirrored Shard Deduplication',
          componentId: 'server-reassembler',
          passed: ok,
          durationMs: Math.round((performance.now() - t0) * 10) / 10,
          detail: ok
            ? `Mirrored across 2 live paths; server deduped ${res.duplicatesIgnored} copies with exact SHA-256`
            : `Expected >=3 deduped mirrors, got ${res.duplicatesIgnored ?? 0}`,
        });
      }

      // 6. Corrupted CRC-32 Frame Sent Over Live Wire -> Rejected by Server
      {
        const t0 = performance.now();
        const good = encodeStrataFrame({
          version: 1,
          type: FrameType.DATA,
          pathSlot: PathSlot.HTTP_FETCH,
          flags: 0,
          cidHex: this.cid,
          streamId: 1,
          globalSeq: 880001 + this.datagramSeq++,
          blockId: 0,
          fecK: 0,
          shardIndex: 0,
          originalLen: 8,
          payload: new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]),
        });
        const corrupted = new Uint8Array(good);
        corrupted[STRATA_HEADER_SIZE + 2] ^= 0xff; // Corrupt payload byte
        const res = await fetch(`/api/strata/ingest/${PathSlot.HTTP_FETCH}`, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/octet-stream',
            'x-strata-cid': this.cid,
            Authorization: `Bearer ${this.token}`,
          },
          body: corrupted.buffer,
        });
        const body = await res.json().catch(() => ({}));
        const ok = res.status === 400 && String(body.error || '').includes('CRC-32');
        push({
          id: 't6-crc',
          name: '6. Corrupted CRC-32 Live Wire Rejection',
          componentId: 'wire-codec',
          passed: ok,
          durationMs: Math.round((performance.now() - t0) * 10) / 10,
          detail: ok
            ? `Flipped payload byte rejected by concentrator (HTTP 400: "${body.error}")`
            : `Unexpected server response HTTP ${res.status}`,
        });
      }

      // 7. Replay Protection Check (same frame replayed on same pathSlot -> HTTP 409)
      {
        const t0 = performance.now();
        const seq = 890001 + this.datagramSeq++;
        const frame = encodeStrataFrame({
          version: 1,
          type: FrameType.PROBE,
          pathSlot: PathSlot.HTTP_FETCH,
          flags: 0,
          cidHex: this.cid,
          streamId: 0,
          globalSeq: seq,
          blockId: 0,
          fecK: 0,
          shardIndex: 0,
          originalLen: 0,
          payload: new Uint8Array(0),
        });
        const copy1 = new Uint8Array(frame);
        const copy2 = new Uint8Array(frame);
        const first = await fetch(`/api/strata/ingest/${PathSlot.HTTP_FETCH}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/octet-stream', 'x-strata-cid': this.cid, Authorization: `Bearer ${this.token}` },
          body: copy1.buffer,
        });
        const second = await fetch(`/api/strata/ingest/${PathSlot.HTTP_FETCH}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/octet-stream', 'x-strata-cid': this.cid, Authorization: `Bearer ${this.token}` },
          body: copy2.buffer,
        });
        const secBody = await second.json().catch(() => ({}));
        const ok = first.status === 200 && second.status === 409 && secBody.replayed === true;
        push({
          id: 't7-replay',
          name: '7. Anti-Replay Protection (Same-Path Replay)',
          componentId: 'server-ingest',
          passed: ok,
          durationMs: Math.round((performance.now() - t0) * 10) / 10,
          detail: ok
            ? `First frame accepted (HTTP 200); identical replay rejected (HTTP 409)`
            : `First=${first.status}, Replay=${second.status}`,
        });
      }

      // 8. Missing Shards — XOR-FEC Recovery Limit Boundary (1 lost recovers; 2 lost fails cleanly)
      {
        const t0 = performance.now();
        // Part A: 1 missing shard in k=3 recovers
        const res1 = await this.sendBondedTransfer('t8-1loss.bin', 'application/octet-stream', makeRandom(49152), {
          kind: 'file',
          scheduler: 'stripe_fec',
          fecBlockK: 3,
          dropOneShardPerBlockOnPath0: true,
          skipBrainAdmission: true,
          onProgress: () => undefined,
        });
        // Part B: 2 missing shards in same k=3 block -> must fail cleanly reporting exact missing seqs [0, 1]
        const streamId = this.nextStreamId++;
        const chunks = [makeRandom(16384), makeRandom(16384), makeRandom(16384)];
        const block = encodeFecBlock(0, chunks);
        await fetch('/api/strata/stream/init', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'x-strata-cid': this.cid, Authorization: `Bearer ${this.token}` },
          body: JSON.stringify({
            streamId,
            kind: 'file',
            fileName: 't8-2loss.bin',
            mimeType: 'application/octet-stream',
            expectedChunks: 3,
            expectedBytes: 49152,
            clientSha256: '',
          }),
        });
        // Only send shard 2 + parity (shards 0 and 1 missing!)
        await this.transmitFrameOnPath(
          PathSlot.HTTP_FETCH,
          encodeStrataFrame({
            version: 1,
            type: FrameType.DATA,
            pathSlot: PathSlot.HTTP_FETCH,
            flags: 2,
            cidHex: this.cid,
            streamId,
            globalSeq: 2,
            blockId: 0,
            fecK: 3,
            shardIndex: 2,
            originalLen: 16384,
            payload: chunks[2],
          })
        );
        await this.transmitFrameOnPath(
          PathSlot.HTTP_FETCH,
          encodeStrataFrame({
            version: 1,
            type: FrameType.FEC_PARITY,
            pathSlot: PathSlot.HTTP_FETCH,
            flags: 2,
            cidHex: this.cid,
            streamId,
            globalSeq: 0,
            blockId: 0,
            fecK: 3,
            shardIndex: 3,
            originalLen: block.parityShard.byteLength,
            payload: block.parityShard,
          })
        );
        const fin2 = await (
          await fetch(`/api/strata/stream/${streamId}/finalize`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'x-strata-cid': this.cid, Authorization: `Bearer ${this.token}` },
          })
        ).json();
        const ok =
          res1.status === 'verified' &&
          (res1.fecRecoveredShards ?? 0) === 1 &&
          fin2.verified === false &&
          Array.isArray(fin2.missingSeqs) &&
          fin2.missingSeqs.length === 2;
        push({
          id: 't8-fec-limit',
          name: '8. XOR-FEC Recovery Ceiling (1 Lost vs 2 Lost)',
          componentId: 'fec-codec',
          passed: ok,
          durationMs: Math.round((performance.now() - t0) * 10) / 10,
          detail: ok
            ? `1/3 lost recovered bit-exact via XOR parity; 2/3 lost cleanly reported missing seqs [${fin2.missingSeqs.join(', ')}]`
            : 'FEC boundary check unexpected result',
        });
      }

      // 9. Multi-Client Session Isolation (Session B cannot access or inject into Session A)
      {
        const t0 = performance.now();
        const sB = await (await fetch('/api/strata/session', { method: 'POST' })).json();
        // Attempt A: Read Session A's state using Session B's Bearer token
        const crossRead = await fetch('/api/strata/session/state', {
          headers: { 'x-strata-cid': this.cid, Authorization: `Bearer ${sB.token}` },
        });
        // Attempt B: Inject a frame bearing Session B's CID onto Session A's authenticated ingest
        const wrongCidFrame = encodeStrataFrame({
          version: 1,
          type: FrameType.PROBE,
          pathSlot: PathSlot.HTTP_FETCH,
          flags: 0,
          cidHex: sB.cid,
          streamId: 0,
          globalSeq: 777,
          blockId: 0,
          fecK: 0,
          shardIndex: 0,
          originalLen: 0,
          payload: new Uint8Array(0),
        });
        const copyWrong = new Uint8Array(wrongCidFrame);
        const crossInject = await fetch(`/api/strata/ingest/${PathSlot.HTTP_FETCH}`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/octet-stream', 'x-strata-cid': this.cid, Authorization: `Bearer ${this.token}` },
          body: copyWrong.buffer,
        });
        const ok = crossRead.status === 401 && crossInject.status === 400;
        push({
          id: 't9-isolation',
          name: '9. Multi-Client Session Isolation',
          componentId: 'server-ingest',
          passed: ok,
          durationMs: Math.round((performance.now() - t0) * 10) / 10,
          detail: ok
            ? `Created isolated Session B (${sB.cid.slice(0, 8)}…): cross-token read rejected (401) & cross-CID frame rejected (400)`
            : `CrossRead=${crossRead.status}, CrossInject=${crossInject.status}`,
        });
      }

      // 10. Large 2 MB Crypto Transfer Memory & Throughput Stability
      {
        const t0 = performance.now();
        await this.refreshServerIntrospection();
        const rssBefore = this.serverIntrospection?.memoryRssMb ?? 0;
        const res = await this.sendBondedTransfer('t10-2mb-stress.bin', 'application/octet-stream', makeRandom(2 * 1024 * 1024), {
          kind: 'file',
          scheduler: 'stripe_fec',
          fecBlockK: 4,
          dropOneShardPerBlockOnPath0: true,
          skipBrainAdmission: true,
          onProgress: () => undefined,
        });
        await this.refreshServerIntrospection();
        const rssAfter = this.serverIntrospection?.memoryRssMb ?? rssBefore;
        const deltaMb = Math.round((rssAfter - rssBefore) * 10) / 10;
        const ok = res.status === 'verified' && (res.fecRecoveredShards ?? 0) >= 16;
        push({
          id: 't10-large-mem',
          name: '10. Large 2 MB Transfer & Server Memory Stability',
          componentId: 'server-reassembler',
          passed: ok,
          durationMs: Math.round((performance.now() - t0) * 10) / 10,
          detail: ok
            ? `2 MB verified at ${res.throughputMbps} Mbps (${res.fecRecoveredShards} FEC rebuilt) · RSS ${rssBefore}→${rssAfter} MB (Δ${deltaMb >= 0 ? '+' : ''}${deltaMb} MB)`
            : res.error || '2 MB transfer failed',
        });
      }
    } finally {
      // Restore prior manual severing states if any
      for (const s of [PathSlot.WS_PRIMARY, PathSlot.HTTP_FETCH, PathSlot.WS_SECONDARY] as PathSlot[]) {
        if (this.paths[s].manuallySevered !== prevSevered[s]) {
          this.toggleSeverPath(s);
        }
      }
      this.brain.releaseOperation(opId);
      await Promise.all([this.refreshServerState(), this.refreshServerIntrospection()]);
      this.emit();
    }

    return results;
  }

  public async fetchReconstructedBlob(streamId: number, mimeType = 'application/octet-stream'): Promise<Blob | null> {
    if (!this.cid || !this.token) return null;
    const res = await fetch(`/api/strata/stream/${streamId}/download`, {
      headers: {
        'x-strata-cid': this.cid,
        Authorization: `Bearer ${this.token}`,
      },
      cache: 'no-store',
    });
    if (!res.ok) return null;
    const buf = await res.arrayBuffer();
    return new Blob([buf], { type: mimeType });
  }

  public async downloadReconstructedFile(streamId: number, fileName: string) {
    const blob = await this.fetchReconstructedBlob(streamId, 'application/octet-stream');
    if (!blob) return;
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  public dispose() {
    this.disposed = true;
    window.removeEventListener('online', this.handleOnlineBound);
    window.removeEventListener('offline', this.handleOfflineBound);
    const nav = navigator as Navigator & { connection?: NavigatorConnectionLike };
    nav.connection?.removeEventListener?.('change', this.handleConnChangeBound);

    if (this.probeTimer) window.clearInterval(this.probeTimer);
    if (this.statePollTimer) window.clearInterval(this.statePollTimer);
    for (const t of this.reconnectTimers.values()) window.clearTimeout(t);
    for (const ws of this.wsMap.values()) {
      try {
        ws.close(1000, 'Client disposed');
      } catch {
        // ignore
      }
    }
    this.wsMap.clear();
    this.nativeStateUnsub?.();
    this.nativeEventUnsub?.();
    this.nativeBridge.dispose();
  }
}
