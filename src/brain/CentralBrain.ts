/**
 * Central Application Brain & Unified Resource Orchestrator.
 *
 * Single authoritative control plane for Strata. Every subsystem (live transport
 * sockets, browser/physical interface probes, Edge Bonding Concentrator telemetry,
 * XOR-FEC failure recovery, outbox buffering, and security/permissions) reports its
 * real runtime state here so there are zero conflicting versions of reality.
 *
 * Coordinates all 8 operational domains:
 *   1. Transport paths & per-path RTT-gradient AIMD congestion control (cwnd)
 *   2. Physical & logical port registry (available | occupied | reserved | locked | offline)
 *   3. Feature assignments per port & operator port lock/reservation enforcement
 *   4. Resource availability (live paths, server RSS, session headroom, in-flight shards)
 *   5. Autonomous scheduling policy (unified closed-loop scheduler & XOR-FEC density)
 *   6. Failure recovery state (FEC reconstructions, outbox queue, CID IP handovers)
 *   7. Security & permissions posture (Bearer/WS auth, anti-replay rejections, mic/crypto)
 *   8. Concurrency & conflict-prevention admission arbiter
 */

import type {
  AutopilotDecision,
  BrowserCapabilityAudit,
  ServerIntrospection,
} from '../protocol/introspection.ts';
import { PathSlot } from '../protocol/wire.ts';
import type {
  ClientPathRuntime,
  DeviceNetworkInfo,
  RealSchedulerMode,
  ServerSessionState,
} from '../transport/StrataClient.ts';
import type { NativeDualLinkState } from '../transport/NativeDualLinkBridge.ts';

export type PortKind = 'transport-socket' | 'hardware-io' | 'server-slot';
export type PortLifecycleState = 'available' | 'occupied' | 'reserved' | 'locked' | 'offline';
export type OperationKind =
  | 'file-transfer'
  | 'voice-record'
  | 'datagram-burst'
  | 'validation-suite'
  | 'semantic-stream';

export interface OccupiedPortRecord {
  portId: string;
  label: string;
  kind: PortKind;
  state: PortLifecycleState;
  occupied: boolean;
  reservedFor: string | null;
  assignedCapability: string;
  activeOperation: string | null;
  dependsOn: string[];
  cwndShards: number;
  inFlightShards: number;
  health: 'ready' | 'busy' | 'degraded' | 'offline';
  detail: string;
}

export interface ConcurrencyRule {
  pair: string;
  mode: 'concurrent' | 'adapted' | 'conflict';
  rule: string;
}

export interface ArbitrationDecision {
  id: number;
  at: number;
  requestedOp: string;
  outcome: 'granted' | 'adapted' | 'blocked';
  reason: string;
  portsInvolved: string[];
}

export interface SubsystemReports {
  paths: Record<PathSlot, ClientPathRuntime>;
  deviceNet: DeviceNetworkInfo;
  browserCaps: BrowserCapabilityAudit;
  serverState: ServerSessionState | null;
  serverIntro: ServerIntrospection | null;
  queuedOutboxCount: number;
  authenticated: boolean;
  cid: string;
  nativeDualLink?: NativeDualLinkState;
}

export interface BrainStateSnapshot {
  syncedWithConcentrator: boolean;
  lastSyncAt: number | null;
  operationalMode: 'nominal' | 'degraded-multi-path' | 'single-path-constrained' | 'offline-buffering';
  policy: {
    autopilotEnabled: boolean;
    scheduler: RealSchedulerMode;
    fecBlockK: number;
    decisions: AutopilotDecision[];
  };
  ports: OccupiedPortRecord[];
  activeOperations: Array<{ opId: string; kind: OperationKind; startedAt: number; claimedPorts: string[] }>;
  concurrencyMatrix: ConcurrencyRule[];
  resourceHeadroom: {
    liveTransportPaths: number;
    availableTransportPaths: number;
    totalTransportPaths: number;
    totalCwndShards: number;
    serverMemoryRssMb: number | null;
    serverSessionUtilization: string;
    replaysBlockedByServer: number;
    fecRecoveredTotal: number;
    observedIpsCount: number;
    queuedOutboxCount: number;
    nativePhysicalRadiosOnline?: number;
  };
  securityPosture: {
    sessionAuthenticated: boolean;
    inBandWsAuth: boolean;
    webCryptoSha256: boolean;
    replaysBlocked: number;
    micHardwareAvailable: boolean;
    nativeDualLinkAttached?: boolean;
  };
  arbitrationLog: ArbitrationDecision[];
}

export interface AdmissionRequest {
  opId: string;
  kind: OperationKind;
  label: string;
  payloadBytes?: number;
  scheduler?: RealSchedulerMode;
  fecBlockK?: number;
}

export interface AdmissionResult {
  allowed: boolean;
  outcome: 'granted' | 'adapted' | 'blocked';
  reason: string;
  effectiveScheduler: RealSchedulerMode;
  effectiveFecK: number;
  claimedPorts: string[];
}

export const CONCURRENCY_MATRIX: ConcurrencyRule[] = [
  {
    pair: 'Datagram Stream + Bonded File Transfer',
    mode: 'concurrent',
    rule: 'Allowed concurrently on shared subflows via isolated 32-bit StreamIDs',
  },
  {
    pair: 'Voice Capture + Bonded File Transfer',
    mode: 'adapted',
    rule: 'Allowed concurrently; if only 1 path survives, Brain tightens FEC to k=2',
  },
  {
    pair: 'File Transfer + File Transfer',
    mode: 'conflict',
    rule: 'Blocked: prevents RAM buffer contention and cwnd starvation',
  },
  {
    pair: 'Voice Capture + Voice Capture',
    mode: 'conflict',
    rule: 'Blocked: exclusive lock enforced on Hardware Microphone I/O port',
  },
  {
    pair: 'Semantic Stream (2..9) + Control Telemetry / File / Voice',
    mode: 'concurrent',
    rule: 'Allowed concurrently on reserved StreamIDs 2..9; SA/SL/SE frames take mirror priority without blocking telemetry or bulk ops',
  },
  {
    pair: '10-Point Validation Suite + Any Bulk Op',
    mode: 'conflict',
    rule: 'Blocked: validation suite holds an exclusive reservation over all 3 subflows',
  },
];

export class CentralApplicationBrain {
  // Single authoritative scheduling & FEC policy (no separate shadow state in client)
  private scheduler: RealSchedulerMode = 'stripe_fec';
  private fecBlockK = 3;
  private autopilotEnabled = true;
  private policyDecisions: AutopilotDecision[] = [];
  private policyDecisionId = 1;

  // Port reservations & operator/brain locks
  private reservedPorts = new Map<string, string>();
  private lockedPorts = new Set<string>();

  // Active operations & arbitration history
  private activeOps = new Map<
    string,
    { opId: string; kind: OperationKind; startedAt: number; claimedPorts: string[] }
  >();
  private arbitrationLog: ArbitrationDecision[] = [];
  private decisionCounter = 1;

  // Real per-path congestion pacing window (AIMD cwnd in concurrent shards)
  private pathCwnd: Record<PathSlot, number> = {
    [PathSlot.WS_PRIMARY]: 6,
    [PathSlot.HTTP_FETCH]: 4,
    [PathSlot.WS_SECONDARY]: 6,
  };
  private pathInFlight: Record<PathSlot, number> = {
    [PathSlot.WS_PRIMARY]: 0,
    [PathSlot.HTTP_FETCH]: 0,
    [PathSlot.WS_SECONDARY]: 0,
  };
  private pathMinRtt: Record<PathSlot, number | null> = {
    [PathSlot.WS_PRIMARY]: null,
    [PathSlot.HTTP_FETCH]: null,
    [PathSlot.WS_SECONDARY]: null,
  };

  public getScheduler(): RealSchedulerMode {
    return this.scheduler;
  }

  public getFecBlockK(): number {
    return this.fecBlockK;
  }

  public isAutopilotEnabled(): boolean {
    return this.autopilotEnabled;
  }

  public getPolicyDecisions(): AutopilotDecision[] {
    return [...this.policyDecisions];
  }

  public isPortLocked(portId: string): boolean {
    return this.lockedPorts.has(portId);
  }

  public togglePortLock(portId: string): boolean {
    if (this.lockedPorts.has(portId)) {
      this.lockedPorts.delete(portId);
      this.recordDecision(`Unlock ${portId}`, 'granted', `Port ${portId} unlocked and returned to scheduler pool`, [
        portId,
      ]);
      return false;
    }
    this.lockedPorts.add(portId);
    this.recordDecision(
      `Lock ${portId}`,
      'adapted',
      `Port ${portId} administratively locked — excluded from new shard dispatch`,
      [portId]
    );
    return true;
  }

  public setPortReservation(portId: string, capability: string | null) {
    if (!capability) {
      this.reservedPorts.delete(portId);
    } else {
      this.reservedPorts.set(portId, capability);
    }
  }

  public setAutopilotEnabled(enabled: boolean) {
    this.autopilotEnabled = enabled;
  }

  public setScheduler(mode: RealSchedulerMode, manual: boolean) {
    if (manual && this.autopilotEnabled) {
      this.autopilotEnabled = false;
    }
    this.scheduler = mode;
  }

  public setFecBlockK(k: number, manual: boolean) {
    if (manual && this.autopilotEnabled) {
      this.autopilotEnabled = false;
    }
    this.fecBlockK = k;
  }

  public getCwnd(slot: PathSlot): number {
    return this.pathCwnd[slot];
  }

  public markShardInFlight(slot: PathSlot, delta: 1 | -1) {
    this.pathInFlight[slot] = Math.max(0, this.pathInFlight[slot] + delta);
  }

  /**
   * Returns transport slots that are connected, not severed, AND not locked by the Brain.
   */
  public getDispatchableSlots(
    paths: Record<PathSlot, ClientPathRuntime>,
    scheduler: RealSchedulerMode
  ): PathSlot[] {
    const all: PathSlot[] = [PathSlot.WS_PRIMARY, PathSlot.HTTP_FETCH, PathSlot.WS_SECONDARY];
    const healthy = all.filter(
      (s) => !paths[s].manuallySevered && paths[s].connected && !this.lockedPorts.has(`path-${s}`)
    );
    if (scheduler === 'min_rtt_fec') {
      return [...healthy].sort((a, b) => (paths[a].rttMs ?? 999) - (paths[b].rttMs ?? 999));
    }
    return healthy;
  }

  /**
   * Real RTT-gradient AIMD congestion control update per transport path.
   */
  public onPathFeedback(slot: PathSlot, rttMs: number | null, hadError: boolean) {
    if (hadError) {
      this.pathCwnd[slot] = Math.max(1, Math.floor(this.pathCwnd[slot] / 2));
      return;
    }
    if (rttMs === null) return;
    const prevMin = this.pathMinRtt[slot];
    if (prevMin === null || rttMs < prevMin) {
      this.pathMinRtt[slot] = rttMs;
    }
    const baseRtt = this.pathMinRtt[slot] ?? rttMs;
    if (rttMs > Math.max(35, baseRtt * 2.2)) {
      this.pathCwnd[slot] = Math.max(2, this.pathCwnd[slot] - 1);
    } else {
      const cap = slot === PathSlot.HTTP_FETCH ? 8 : 12;
      this.pathCwnd[slot] = Math.min(cap, this.pathCwnd[slot] + 1);
    }
  }

  /**
   * Unified Closed-Loop Autonomous Policy Controller inside the Central Brain.
   * Evaluates real socket topology, RTT asymmetry, jitter, and port locks to adapt
   * scheduler mode, XOR-FEC parity density, and port reservations atomically.
   */
  public evaluateAutonomousPolicy(
    trigger: string,
    paths: Record<PathSlot, ClientPathRuntime>,
    connected: boolean
  ): AutopilotDecision | null {
    if (!this.autopilotEnabled || !connected) return null;

    const liveSlots = this.getDispatchableSlots(paths, 'stripe_fec');
    const liveCount = liveSlots.length;

    let targetScheduler: RealSchedulerMode = this.scheduler;
    let targetK = this.fecBlockK;
    let constraint = '';
    let action = '';

    // Automatically reserve Path 2 for cross-path XOR-FEC parity when all 3 paths are open
    if (liveCount === 3) {
      this.setPortReservation('path-2', 'Cross-path XOR-FEC parity & mirrors');
    } else {
      this.setPortReservation('path-2', null);
    }

    if (liveCount === 0) {
      return null;
    } else if (liveCount === 1) {
      constraint = '1/3 dispatchable subflows alive — cross-path mirroring impossible & single-point failure risk high';
      if (this.scheduler !== 'min_rtt_fec' || this.fecBlockK !== 2) {
        targetScheduler = 'min_rtt_fec';
        targetK = 2;
        action = 'Switched to Min-RTT and tightened XOR-FEC to k=2 (50% parity density)';
      }
    } else if (liveCount === 2) {
      const rtts = liveSlots.map((s) => paths[s].rttMs).filter((r): r is number => r !== null);
      const asymmetric = rtts.length === 2 && Math.max(...rtts) > Math.min(...rtts) * 2.4 && Math.max(...rtts) > 45;
      if (asymmetric) {
        constraint = `2/3 subflows alive with >2.4x RTT spread (${Math.min(...rtts).toFixed(0)}ms vs ${Math.max(...rtts).toFixed(0)}ms)`;
        if (this.scheduler !== 'min_rtt_fec' || this.fecBlockK !== 2) {
          targetScheduler = 'min_rtt_fec';
          targetK = 2;
          action = 'Pinned primary shards to fastest path and offloaded k=2 parity onto backup path';
        }
      } else {
        constraint = '2/3 subflows alive (1 path severed or locked) — reduced path diversity';
        if (this.scheduler !== 'stripe_fec' || this.fecBlockK !== 2) {
          targetScheduler = 'stripe_fec';
          targetK = 2;
          action = 'Set Stripe + k=2 XOR-FEC so parity travels on the independent surviving socket';
        }
      }
    } else {
      const anyHighJitter = liveSlots.some((s) => (paths[s].jitterMs ?? 0) > 25);
      if (anyHighJitter) {
        constraint = '3/3 subflows alive, elevated RTT jitter (>25ms) measured';
        if (this.scheduler !== 'mirror_redundant' || this.fecBlockK !== 3) {
          targetScheduler = 'mirror_redundant';
          targetK = 3;
          action = 'Engaged Mirror 2x + k=3 FEC to absorb real link jitter';
        }
      } else {
        constraint = '3/3 subflows healthy with low jitter — full multi-path diversity available';
        if (this.scheduler !== 'stripe_fec' || this.fecBlockK !== 4) {
          targetScheduler = 'stripe_fec';
          targetK = 4;
          action = 'Optimized to Stripe + k=4 FEC (25% parity) for higher net throughput';
        }
      }
    }

    if (targetScheduler !== this.scheduler || targetK !== this.fecBlockK) {
      const decision: AutopilotDecision = {
        id: this.policyDecisionId++,
        at: Date.now(),
        trigger,
        constraintEvaluated: constraint,
        actionTaken: action,
        schedulerBefore: this.scheduler,
        schedulerAfter: targetScheduler,
        fecKBefore: this.fecBlockK,
        fecKAfter: targetK,
      };
      this.scheduler = targetScheduler;
      this.fecBlockK = targetK;
      this.policyDecisions.unshift(decision);
      if (this.policyDecisions.length > 25) this.policyDecisions.pop();
      return decision;
    }
    return null;
  }

  private recordDecision(
    requestedOp: string,
    outcome: ArbitrationDecision['outcome'],
    reason: string,
    portsInvolved: string[]
  ) {
    this.arbitrationLog.unshift({
      id: this.decisionCounter++,
      at: Date.now(),
      requestedOp,
      outcome,
      reason,
      portsInvolved,
    });
    if (this.arbitrationLog.length > 24) this.arbitrationLog.pop();
  }

  /**
   * Admission & Conflict Prevention Gate.
   * Evaluates live port states, locks, concentrator RAM limits, and concurrency rules
   * before granting, adapting, or blocking an operation.
   */
  public requestAdmission(
    req: AdmissionRequest,
    paths: Record<PathSlot, ClientPathRuntime>,
    serverIntro: ServerIntrospection | null
  ): AdmissionResult {
    const requestedScheduler = req.scheduler ?? this.scheduler;
    const requestedFecK = req.fecBlockK ?? this.fecBlockK;
    const liveSlots = this.getDispatchableSlots(paths, requestedScheduler);
    const livePortIds = liveSlots.map((s) => `path-${s}`);

    // 1. Exclusive lock check if validation suite is running (datagrams & persistent semantic streams remain exempt)
    const runningValidation = Array.from(this.activeOps.values()).find((o) => o.kind === 'validation-suite');
    if (runningValidation && req.kind !== 'datagram-burst' && req.kind !== 'semantic-stream') {
      const reason = `Blocked conflict: Validation suite (${runningValidation.opId}) holds exclusive reservation over transport ports`;
      this.recordDecision(req.label, 'blocked', reason, runningValidation.claimedPorts);
      return {
        allowed: false,
        outcome: 'blocked',
        reason,
        effectiveScheduler: requestedScheduler,
        effectiveFecK: requestedFecK,
        claimedPorts: [],
      };
    }

    // 2. Prevent duplicate / conflicting bulk transfers or validation runs
    if (req.kind === 'file-transfer' || req.kind === 'validation-suite') {
      const existingTransfer = Array.from(this.activeOps.values()).find(
        (o) => o.kind === 'file-transfer' || o.kind === 'validation-suite'
      );
      if (existingTransfer) {
        const reason = `Blocked conflict: "${existingTransfer.kind}" (${existingTransfer.opId}) already occupies bulk transport slots`;
        this.recordDecision(req.label, 'blocked', reason, existingTransfer.claimedPorts);
        return {
          allowed: false,
          outcome: 'blocked',
          reason,
          effectiveScheduler: requestedScheduler,
          effectiveFecK: requestedFecK,
          claimedPorts: [],
        };
      }
    }

    // 3. Prevent conflicting voice recording if mic port is locked or occupied
    if (req.kind === 'voice-record') {
      if (this.lockedPorts.has('mic-io')) {
        const reason = 'Blocked: Hardware Microphone I/O port is locked by operator';
        this.recordDecision(req.label, 'blocked', reason, ['mic-io']);
        return {
          allowed: false,
          outcome: 'blocked',
          reason,
          effectiveScheduler: requestedScheduler,
          effectiveFecK: requestedFecK,
          claimedPorts: [],
        };
      }
      const micBusy = Array.from(this.activeOps.values()).find((o) => o.claimedPorts.includes('mic-io'));
      if (micBusy) {
        const reason = 'Blocked conflict: Microphone I/O port is already occupied by an active recording';
        this.recordDecision(req.label, 'blocked', reason, ['mic-io']);
        return {
          allowed: false,
          outcome: 'blocked',
          reason,
          effectiveScheduler: requestedScheduler,
          effectiveFecK: requestedFecK,
          claimedPorts: [],
        };
      }
    }

    // 4. Enforce concentrator RAM transfer ceiling before wasting bandwidth
    const maxBytes = serverIntro?.maxTransferBytes ?? 12 * 1024 * 1024;
    if (req.payloadBytes && req.payloadBytes > maxBytes) {
      const reason = `Blocked by concentrator limit: ${(req.payloadBytes / (1024 * 1024)).toFixed(1)} MB exceeds ${Math.round(
        maxBytes / (1024 * 1024)
      )} MB server buffer cap`;
      this.recordDecision(req.label, 'blocked', reason, ['server-ram']);
      return {
        allowed: false,
        outcome: 'blocked',
        reason,
        effectiveScheduler: requestedScheduler,
        effectiveFecK: requestedFecK,
        claimedPorts: [],
      };
    }

    // 5. Require at least 1 dispatchable transport path for bulk transfers
    if (req.kind === 'file-transfer' && liveSlots.length === 0) {
      const reason =
        'Blocked: 0/3 dispatchable transport ports available (severed or locked). Restore/unlock at least one subflow.';
      this.recordDecision(req.label, 'blocked', reason, []);
      return {
        allowed: false,
        outcome: 'blocked',
        reason,
        effectiveScheduler: requestedScheduler,
        effectiveFecK: requestedFecK,
        claimedPorts: [],
      };
    }

    // 6. Adapt conflicting policy on single surviving path or concurrent voice+bulk
    let effectiveScheduler = requestedScheduler;
    let effectiveFecK = requestedFecK;
    let outcome: 'granted' | 'adapted' = 'granted';
    let reason = `Admitted across ${liveSlots.length}/3 dispatchable transport port(s)`;

    if (req.kind === 'file-transfer' && requestedScheduler === 'mirror_redundant' && liveSlots.length < 2) {
      outcome = 'adapted';
      effectiveScheduler = 'min_rtt_fec';
      effectiveFecK = requestedFecK >= 2 ? requestedFecK : 2;
      reason = `Adapted conflict: Mirror 2x requires >=2 open ports (only ${liveSlots.length} available) — downgraded to Min-RTT + k=${effectiveFecK} FEC`;
    } else if (
      req.kind === 'file-transfer' &&
      Array.from(this.activeOps.values()).some((o) => o.kind === 'voice-record') &&
      liveSlots.length === 1
    ) {
      outcome = 'adapted';
      effectiveFecK = 2;
    } else if (req.kind === 'semantic-stream' && liveSlots.length >= 2) {
      effectiveScheduler = 'mirror_redundant';
      effectiveFecK = requestedFecK >= 2 ? requestedFecK : 2;
      reason = `Admitted persistent semantic-stream across ${liveSlots.length}/3 ports (critical SL/SA/SE mirroring + XOR-FEC k=${effectiveFecK})`;
    } else if (req.kind === 'semantic-stream' && liveSlots.length <= 1) {
      outcome = 'adapted';
      effectiveScheduler = 'min_rtt_fec';
      effectiveFecK = 2;
      reason = `Adapted persistent semantic-stream for ${liveSlots.length}/3 surviving port(s) — tightened XOR-FEC k=2 and 8-bit survival floor`;
    }

    const claimedPorts =
      req.kind === 'voice-record'
        ? ['mic-io', ...livePortIds]
        : req.kind === 'validation-suite'
        ? ['path-0', 'path-1', 'path-2', 'server-ram']
        : req.kind === 'semantic-stream'
        ? [...livePortIds]
        : [...livePortIds, 'server-ram'];

    this.activeOps.set(req.opId, {
      opId: req.opId,
      kind: req.kind,
      startedAt: Date.now(),
      claimedPorts,
    });
    this.recordDecision(req.label, outcome, reason, claimedPorts);

    return {
      allowed: true,
      outcome,
      reason,
      effectiveScheduler,
      effectiveFecK,
      claimedPorts,
    };
  }

  public releaseOperation(opId: string) {
    this.activeOps.delete(opId);
  }

  /**
   * Produces the single authoritative system-wide operational snapshot synthesized
   * from every subsystem's live telemetry.
   */
  public getSnapshot(reports: SubsystemReports): BrainStateSnapshot {
    const { paths, deviceNet, browserCaps, serverState, serverIntro, queuedOutboxCount, authenticated, nativeDualLink } =
      reports;
    const activeOpsList = Array.from(this.activeOps.values());
    const ownerForPort = (portId: string): string | null => {
      const found = activeOpsList.find((o) => o.claimedPorts.includes(portId));
      return found ? `${found.kind} (${found.opId})` : null;
    };

    const makeTransportPort = (slot: PathSlot, label: string, capability: string): OccupiedPortRecord => {
      const p = paths[slot];
      const portId = `path-${slot}`;
      const op = ownerForPort(portId);
      const isUp = p.connected && !p.manuallySevered;
      const isLocked = this.lockedPorts.has(portId);
      const reservedFor = this.reservedPorts.get(portId) ?? null;

      let state: PortLifecycleState = 'available';
      if (!isUp) state = 'offline';
      else if (isLocked) state = 'locked';
      else if (op) state = 'occupied';
      else if (reservedFor) state = 'reserved';

      return {
        portId,
        label,
        kind: 'transport-socket',
        state,
        occupied: state === 'occupied' || state === 'reserved' || state === 'locked',
        reservedFor,
        assignedCapability: capability,
        activeOperation: op,
        dependsOn: ['device-net', 'wire-codec', 'server-ingest'],
        cwndShards: this.pathCwnd[slot],
        inFlightShards: this.pathInFlight[slot],
        health: !isUp || isLocked ? 'offline' : op ? 'busy' : p.errors > 2 ? 'degraded' : 'ready',
        detail: isLocked
          ? 'Locked by Central Brain (excluded from dispatch)'
          : isUp
          ? `RTT ${p.rttMs !== null ? `${p.rttMs.toFixed(1)}ms` : 'probing'} · cwnd ${this.pathCwnd[slot]}`
          : p.manuallySevered
          ? 'Severed by operator'
          : 'Reconnecting',
      };
    };

    const micOwner = ownerForPort('mic-io');
    const micLocked = this.lockedPorts.has('mic-io');
    const ramOwner = ownerForPort('server-ram');

    const ports: OccupiedPortRecord[] = [
      makeTransportPort(PathSlot.WS_PRIMARY, 'Port 0 · WS Primary', 'Full-duplex binary data + RTT probes'),
      makeTransportPort(PathSlot.HTTP_FETCH, 'Port 1 · HTTP Binary', 'Proxy-resilient Fetch/H2 subflow'),
      makeTransportPort(PathSlot.WS_SECONDARY, 'Port 2 · WS Backup', 'Cross-path XOR-FEC parity & mirrors'),
      {
        portId: 'mic-io',
        label: 'Hardware · Microphone I/O',
        kind: 'hardware-io',
        state: !browserCaps.mediaRecorderAudio
          ? 'offline'
          : micLocked
          ? 'locked'
          : micOwner
          ? 'occupied'
          : 'available',
        occupied: Boolean(micOwner || micLocked),
        reservedFor: null,
        assignedCapability: 'MediaRecorder live voice capture',
        activeOperation: micOwner,
        dependsOn: ['central-brain'],
        cwndShards: 1,
        inFlightShards: micOwner ? 1 : 0,
        health: !browserCaps.mediaRecorderAudio || micLocked ? 'offline' : micOwner ? 'busy' : 'ready',
        detail: !browserCaps.mediaRecorderAudio
          ? 'Unavailable in browser'
          : micLocked
          ? 'Locked by Central Brain'
          : micOwner
          ? 'Exclusive capture lock held'
          : 'Idle & available',
      },
      {
        portId: 'server-ram',
        label: 'Concentrator · Reassembly RAM',
        kind: 'server-slot',
        state: !serverIntro ? 'offline' : ramOwner ? 'occupied' : 'available',
        occupied: Boolean(ramOwner),
        reservedFor: null,
        assignedCapability: 'XOR-FEC decoder & SHA-256 verification',
        activeOperation: ramOwner,
        dependsOn: ['server-ingest'],
        cwndShards: serverIntro?.maxSessions ?? 64,
        inFlightShards: serverIntro?.activeSessions ?? 0,
        health: !serverIntro ? 'offline' : ramOwner ? 'busy' : 'ready',
        detail: serverIntro
          ? `${serverIntro.memoryRssMb} MB RSS · ${serverIntro.activeSessions}/${serverIntro.maxSessions} sessions`
          : 'Awaiting concentrator sync',
      },
    ];

    if (nativeDualLink?.available) {
      for (const radio of nativeDualLink.radios) {
        const portId = `native-radio-${radio.slot}`;
        ports.push({
          portId,
          label: `Native · Slot ${radio.slot} (${radio.label})`,
          kind: 'hardware-io',
          state: !radio.available ? 'offline' : nativeDualLink.vpnState === 'active' ? 'occupied' : 'available',
          occupied: radio.available && nativeDualLink.vpnState === 'active',
          reservedFor: nativeDualLink.vpnState === 'active' ? 'Android VpnService TUN' : 'Pinned Physical Dual-Link',
          assignedCapability: `Android ConnectivityManager physical ${radio.label} binding`,
          activeOperation: nativeDualLink.vpnState === 'active' ? 'vpn-tun (8800)' : null,
          dependsOn: ['central-brain'],
          cwndShards: radio.available ? 8 : 0,
          inFlightShards: 0,
          health: !radio.available ? 'offline' : nativeDualLink.connectionState === 'error' ? 'degraded' : 'ready',
          detail: radio.available
            ? `RTT ${radio.rttMs !== null ? `${radio.rttMs.toFixed(1)}ms` : 'ready'}${radio.observedIp ? ` · ${radio.observedIp}` : ''}`
            : 'Physical radio offline',
        });
      }
    }

    const liveTransportPaths = ([PathSlot.WS_PRIMARY, PathSlot.HTTP_FETCH, PathSlot.WS_SECONDARY] as PathSlot[]).filter(
      (s) => paths[s].connected && !paths[s].manuallySevered
    ).length;

    const availableTransportPaths = this.getDispatchableSlots(paths, 'stripe_fec').length;

    const totalCwndShards = ([PathSlot.WS_PRIMARY, PathSlot.HTTP_FETCH, PathSlot.WS_SECONDARY] as PathSlot[]).reduce<number>(
      (sum, s) =>
        sum + (paths[s].connected && !paths[s].manuallySevered && !this.lockedPorts.has(`path-${s}`) ? this.pathCwnd[s] : 0),
      0
    );

    const operationalMode: BrainStateSnapshot['operationalMode'] =
      !deviceNet.online || availableTransportPaths === 0
        ? 'offline-buffering'
        : availableTransportPaths === 1
        ? 'single-path-constrained'
        : availableTransportPaths === 2
        ? 'degraded-multi-path'
        : 'nominal';

    return {
      syncedWithConcentrator: Boolean(serverIntro && serverState),
      lastSyncAt: serverState?.lastActivityAt ?? null,
      operationalMode,
      policy: {
        autopilotEnabled: this.autopilotEnabled,
        scheduler: this.scheduler,
        fecBlockK: this.fecBlockK,
        decisions: [...this.policyDecisions],
      },
      ports,
      activeOperations: activeOpsList,
      concurrencyMatrix: CONCURRENCY_MATRIX,
      resourceHeadroom: {
        liveTransportPaths,
        availableTransportPaths,
        totalTransportPaths: 3,
        totalCwndShards,
        serverMemoryRssMb: serverIntro?.memoryRssMb ?? null,
        serverSessionUtilization: serverIntro
          ? `${serverIntro.activeSessions}/${serverIntro.maxSessions}`
          : '---',
        replaysBlockedByServer: serverState?.totalReplaysRejected ?? 0,
        fecRecoveredTotal: serverState?.totalFecRecovered ?? 0,
        observedIpsCount: serverState?.observedIps.length ?? 0,
        queuedOutboxCount,
        nativePhysicalRadiosOnline: nativeDualLink?.available ? nativeDualLink.activeRadioCount : 0,
      },
      securityPosture: {
        sessionAuthenticated: authenticated,
        inBandWsAuth: true,
        webCryptoSha256: browserCaps.webCryptoSha256,
        replaysBlocked: serverState?.totalReplaysRejected ?? 0,
        micHardwareAvailable: browserCaps.mediaRecorderAudio,
        nativeDualLinkAttached: Boolean(nativeDualLink?.available),
      },
      arbitrationLog: [...this.arbitrationLog],
    };
  }
}
