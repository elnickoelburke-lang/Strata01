/**
 * Strata01 <-> Android Native Dual-Link Bridge Adapter.
 *
 * Connects Strata01's TypeScript transport client, Central Application Brain, and
 * SemantLink v2 Contract v1.1.0 streaming interface to the unified native Android
 * component (`window.StrataNativeBridge` + `window.__STRATA_NATIVE_EVENT__`).
 *
 * When running in a standard desktop/mobile browser (outside the Strata Android host),
 * gracefully operates in `browser-fallback` mode without throwing or altering browser
 * multipath behavior.
 */

import {
  CONTRACT_VERSION,
  DEFAULT_SEMANTIC_STREAM_ID,
  isReservedSemanticStreamId,
  normalizeQuantBits,
  type CanonicalQuantBits,
} from '../protocol/semanticContract.ts';

export type NativeTransportMode = 'https_dual_radio' | 'udp_direct' | 'vpn_tun' | 'browser_fallback';
export type NativeConnectionState = 'unavailable' | 'idle' | 'connecting' | 'connected' | 'degraded' | 'error';
export type NativeVpnState = 'inactive' | 'requesting_permission' | 'active' | 'permission_denied' | 'error';
export type NativeLifecycleState = 'foreground' | 'background' | 'destroyed';

export interface NativeRadioSlotStatus {
  slot: number;
  label: string;
  available: boolean;
  rttMs: number | null;
  observedIp: string | null;
}

export interface NativePermissionsState {
  internet: boolean;
  networkState: boolean;
  changeNetworkState: boolean;
  vpnConsent: boolean;
  notifications: boolean;
}

export interface NativeBridgeError {
  code: string;
  message: string;
  recoverable: boolean;
  atMs: number;
}

export interface NativeBridgeCapabilities {
  bridgeVersion: string;
  contractVersion: string;
  platform: 'android' | 'web';
  apiLevel: number | null;
  rawSocketNicPinning: boolean;
  satelliteNtnSupported: boolean;
  vpnTunSupported: boolean;
  supportedTransports: NativeTransportMode[];
}

export interface NativeDualLinkState {
  available: boolean;
  bridgeVersion: string;
  contractVersion: string;
  platform: 'android' | 'web';
  connectionState: NativeConnectionState;
  transportMode: NativeTransportMode;
  vpnState: NativeVpnState;
  lifecycleState: NativeLifecycleState;
  httpBaseUrl: string | null;
  cid: string | null;
  p384Epoch: number | null;
  p384KeyFp: string | null;
  activeRadioCount: number;
  activeRadioSlots: number[];
  handoffCount: number;
  recommendedQuantizationBits: CanonicalQuantBits;
  radios: NativeRadioSlotStatus[];
  permissions: NativePermissionsState;
  lastError: NativeBridgeError | null;
  capabilities: NativeBridgeCapabilities;
}

export interface NativeSemanticAckEvent {
  requestId: string;
  ok: boolean;
  streamId: number;
  chunkIdx?: number;
  magic?: string;
  framesSent?: number;
  acksReceived?: number;
  pathsUsed?: number[];
  recommendedQuantBits?: CanonicalQuantBits;
  transport?: string;
  error?: string;
}

export interface NativePermissionResultEvent {
  permission: 'vpn' | 'notifications' | 'change_network_state' | string;
  granted: boolean;
  detail?: string;
}

export interface NativeBridgeEventEnvelope {
  type:
    | 'state_changed'
    | 'radio_changed'
    | 'vpn_changed'
    | 'permission_result'
    | 'lifecycle_changed'
    | 'error'
    | 'semantic_ack';
  atMs: number;
  payload: Record<string, unknown>;
}

/**
 * Raw Android `@JavascriptInterface` contract exposed on `window.StrataNativeBridge`.
 */
export interface RawAndroidStrataBridge {
  getCapabilitiesJson(): string;
  getStateJson(): string;
  syncSession(configJson: string): string;
  startDualLink(configJson?: string): string;
  stopDualLink(): string;
  probeRadios(): string;
  requestVpnTunnel(configJson?: string): string;
  stopVpnTunnel(): string;
  sendSemanticFrame(requestJson: string): string;
  sendPli(streamId: number, reason?: string): string;
}

/**
 * Unified connectivity interface consumed by SemantLink v2 (independent of whether
 * packets travel over native Android pinned Wi-Fi+5G+NTN or WebSocket/HTTP multipath).
 */
export interface SemantLinkConnectivityAdapter {
  readonly contractVersion: string;
  readonly isNativeDualLinkActive: boolean;
  getRecommendedQuantizationBits(): CanonicalQuantBits;
  getActivePathCount(): number;
  sendSemanticFrame(
    payload: Uint8Array,
    options?: { streamId?: number; isKeyframe?: boolean }
  ): Promise<{
    ok: boolean;
    transport: 'native-android' | 'web-multipath';
    streamId: number;
    chunkIdx: number;
    magic: string;
    pathsUsed: number[];
    error?: string;
  }>;
  sendPli(streamId?: number, reason?: string): Promise<boolean>;
}

interface BridgeHostGlobal {
  StrataNativeBridge?: RawAndroidStrataBridge;
  __STRATA_NATIVE_EVENT__?: (envelope: NativeBridgeEventEnvelope) => void;
  location?: { origin?: string };
}

function uint8ToBase64(bytes: Uint8Array): string {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function defaultWebFallbackState(): NativeDualLinkState {
  return {
    available: false,
    bridgeVersion: '1.0.0',
    contractVersion: CONTRACT_VERSION,
    platform: 'web',
    connectionState: 'unavailable',
    transportMode: 'browser_fallback',
    vpnState: 'inactive',
    lifecycleState: 'foreground',
    httpBaseUrl: null,
    cid: null,
    p384Epoch: null,
    p384KeyFp: null,
    activeRadioCount: 0,
    activeRadioSlots: [],
    handoffCount: 0,
    recommendedQuantizationBits: 16,
    radios: [
      { slot: 0, label: 'Wi-Fi', available: false, rttMs: null, observedIp: null },
      { slot: 1, label: '5G / LTE', available: false, rttMs: null, observedIp: null },
      { slot: 2, label: 'Satellite NTN', available: false, rttMs: null, observedIp: null },
    ],
    permissions: {
      internet: true,
      networkState: true,
      changeNetworkState: false,
      vpnConsent: false,
      notifications: false,
    },
    lastError: null,
    capabilities: {
      bridgeVersion: '1.0.0',
      contractVersion: CONTRACT_VERSION,
      platform: 'web',
      apiLevel: null,
      rawSocketNicPinning: false,
      satelliteNtnSupported: false,
      vpnTunSupported: false,
      supportedTransports: ['browser_fallback'],
    },
  };
}

export class NativeDualLinkBridge {
  private host: BridgeHostGlobal;
  private state: NativeDualLinkState = defaultWebFallbackState();
  private stateListeners = new Set<(state: NativeDualLinkState) => void>();
  private eventListeners = new Set<(event: NativeBridgeEventEnvelope) => void>();
  private pendingSemanticAcks = new Map<
    string,
    { resolve: (ack: NativeSemanticAckEvent) => void; timer: ReturnType<typeof setTimeout> }
  >();
  private requestCounter = 1;
  private boundEventHandler: (envelope: NativeBridgeEventEnvelope) => void;
  private disposed = false;

  constructor(hostOverride?: BridgeHostGlobal) {
    this.host = hostOverride ?? (typeof window !== 'undefined' ? (window as unknown as BridgeHostGlobal) : {});
    this.boundEventHandler = (envelope: NativeBridgeEventEnvelope) => this.handleIncomingNativeEvent(envelope);
    this.attach();
  }

  private get rawBridge(): RawAndroidStrataBridge | null {
    return this.host.StrataNativeBridge ?? null;
  }

  public isAvailable(): boolean {
    return Boolean(this.rawBridge && this.state.available);
  }

  public attach(): boolean {
    const raw = this.rawBridge;
    if (!raw) {
      this.state = defaultWebFallbackState();
      return false;
    }

    this.host.__STRATA_NATIVE_EVENT__ = this.boundEventHandler;

    let caps: NativeBridgeCapabilities = {
      bridgeVersion: '1.0.0',
      contractVersion: CONTRACT_VERSION,
      platform: 'android',
      apiLevel: null,
      rawSocketNicPinning: true,
      satelliteNtnSupported: false,
      vpnTunSupported: true,
      supportedTransports: ['https_dual_radio', 'udp_direct', 'vpn_tun'],
    };

    try {
      const parsedCaps = JSON.parse(raw.getCapabilitiesJson()) as Partial<NativeBridgeCapabilities>;
      caps = {
        ...caps,
        ...parsedCaps,
        platform: parsedCaps.platform === 'android' ? 'android' : 'android',
        rawSocketNicPinning: Boolean(parsedCaps.rawSocketNicPinning ?? true),
      };
    } catch {
      // keep safe android defaults
    }

    try {
      const parsedState = JSON.parse(raw.getStateJson()) as Record<string, unknown>;
      this.state = this.mergeStatePayload(parsedState, caps);
    } catch {
      this.state = {
        ...defaultWebFallbackState(),
        available: true,
        platform: 'android',
        connectionState: 'idle',
        transportMode: 'https_dual_radio',
        capabilities: caps,
      };
    }

    this.emitState();
    return true;
  }

  public getState(): NativeDualLinkState {
    return {
      ...this.state,
      activeRadioSlots: [...this.state.activeRadioSlots],
      radios: this.state.radios.map((r) => ({ ...r })),
      permissions: { ...this.state.permissions },
      lastError: this.state.lastError ? { ...this.state.lastError } : null,
      capabilities: {
        ...this.state.capabilities,
        supportedTransports: [...this.state.capabilities.supportedTransports],
      },
    };
  }

  public subscribe(listener: (state: NativeDualLinkState) => void): () => void {
    this.stateListeners.add(listener);
    listener(this.getState());
    return () => {
      this.stateListeners.delete(listener);
    };
  }

  public onEvent(listener: (event: NativeBridgeEventEnvelope) => void): () => void {
    this.eventListeners.add(listener);
    return () => {
      this.eventListeners.delete(listener);
    };
  }

  public syncSession(config: {
    httpBaseUrl?: string;
    cid?: string;
    token?: string;
    udpHost?: string;
    udpPort?: number;
    transportMode?: 'https_dual_radio' | 'udp_direct' | 'vpn_tun';
  }): { ok: boolean; error?: string } {
    const raw = this.rawBridge;
    if (!raw) {
      return { ok: false, error: 'Native Android Dual-Link bridge unavailable (browser fallback mode)' };
    }
    try {
      const httpBaseUrl =
        config.httpBaseUrl ||
        (this.host.location?.origin && this.host.location.origin.startsWith('http')
          ? this.host.location.origin
          : undefined);
      const res = JSON.parse(
        raw.syncSession(
          JSON.stringify({
            ...config,
            ...(httpBaseUrl ? { httpBaseUrl } : {}),
          })
        )
      ) as { ok?: boolean; state?: Record<string, unknown>; error?: string };
      if (res.state) {
        this.state = this.mergeStatePayload(res.state, this.state.capabilities);
        this.emitState();
      }
      return { ok: Boolean(res.ok), error: res.error };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Native session sync failed' };
    }
  }

  public startDualLink(config?: {
    httpBaseUrl?: string;
    cid?: string;
    token?: string;
  }): { ok: boolean; error?: string } {
    const raw = this.rawBridge;
    if (!raw) {
      return { ok: false, error: 'Native Android Dual-Link bridge unavailable' };
    }
    try {
      const res = JSON.parse(raw.startDualLink(JSON.stringify(config ?? {}))) as {
        ok?: boolean;
        state?: Record<string, unknown>;
        error?: string;
      };
      if (res.state) {
        this.state = this.mergeStatePayload(res.state, this.state.capabilities);
        this.emitState();
      }
      return { ok: Boolean(res.ok), error: res.error };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Failed to start native dual-link' };
    }
  }

  public stopDualLink(): { ok: boolean; error?: string } {
    const raw = this.rawBridge;
    if (!raw) return { ok: false, error: 'Native Android Dual-Link bridge unavailable' };
    try {
      const res = JSON.parse(raw.stopDualLink()) as {
        ok?: boolean;
        state?: Record<string, unknown>;
        error?: string;
      };
      if (res.state) {
        this.state = this.mergeStatePayload(res.state, this.state.capabilities);
        this.emitState();
      }
      return { ok: Boolean(res.ok), error: res.error };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Failed to stop native dual-link' };
    }
  }

  public probeRadios(): { ok: boolean; error?: string } {
    const raw = this.rawBridge;
    if (!raw) return { ok: false, error: 'Native Android Dual-Link bridge unavailable' };
    try {
      const res = JSON.parse(raw.probeRadios()) as {
        ok?: boolean;
        state?: Record<string, unknown>;
        error?: string;
      };
      if (res.state) {
        this.state = this.mergeStatePayload(res.state, this.state.capabilities);
        this.emitState();
      }
      return { ok: Boolean(res.ok), error: res.error };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'Native radio probe failed' };
    }
  }

  public requestVpnTunnel(config?: {
    httpBaseUrl?: string;
    udpHost?: string;
    udpPort?: number;
  }): { ok: boolean; error?: string } {
    const raw = this.rawBridge;
    if (!raw) return { ok: false, error: 'Native Android Dual-Link bridge unavailable' };
    try {
      const res = JSON.parse(raw.requestVpnTunnel(JSON.stringify(config ?? {}))) as {
        ok?: boolean;
        state?: Record<string, unknown>;
        error?: string;
      };
      if (res.state) {
        this.state = this.mergeStatePayload(res.state, this.state.capabilities);
        this.emitState();
      }
      return { ok: Boolean(res.ok), error: res.error };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'VPN request failed' };
    }
  }

  public stopVpnTunnel(): { ok: boolean; error?: string } {
    const raw = this.rawBridge;
    if (!raw) return { ok: false, error: 'Native Android Dual-Link bridge unavailable' };
    try {
      const res = JSON.parse(raw.stopVpnTunnel()) as {
        ok?: boolean;
        state?: Record<string, unknown>;
        error?: string;
      };
      if (res.state) {
        this.state = this.mergeStatePayload(res.state, this.state.capabilities);
        this.emitState();
      }
      return { ok: Boolean(res.ok), error: res.error };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : 'VPN stop failed' };
    }
  }

  public async sendSemanticFrame(
    payload: Uint8Array,
    options?: { streamId?: number; isKeyframe?: boolean; timeoutMs?: number }
  ): Promise<NativeSemanticAckEvent> {
    const streamId = options?.streamId ?? DEFAULT_SEMANTIC_STREAM_ID;
    if (!isReservedSemanticStreamId(streamId)) {
      return {
        requestId: 'invalid-stream',
        ok: false,
        streamId,
        error: `Semantic streamId ${streamId} must be in reserved range 2..9`,
      };
    }
    const raw = this.rawBridge;
    if (!raw) {
      return {
        requestId: 'unavailable',
        ok: false,
        streamId,
        error: 'Native Android Dual-Link bridge unavailable',
      };
    }

    const requestId = `sl-native-${this.requestCounter++}-${Date.now()}`;
    const timeoutMs = options?.timeoutMs ?? 8000;

    return new Promise<NativeSemanticAckEvent>((resolve) => {
      const timer = setTimeout(() => {
        this.pendingSemanticAcks.delete(requestId);
        resolve({
          requestId,
          ok: false,
          streamId,
          error: 'Native semantic frame dispatch timed out',
        });
      }, timeoutMs);

      this.pendingSemanticAcks.set(requestId, { resolve, timer });

      try {
        const queued = JSON.parse(
          raw.sendSemanticFrame(
            JSON.stringify({
              requestId,
              streamId,
              payloadB64: uint8ToBase64(payload),
              isKeyframe: Boolean(options?.isKeyframe),
            })
          )
        ) as { ok?: boolean; error?: string };

        if (!queued.ok) {
          clearTimeout(timer);
          this.pendingSemanticAcks.delete(requestId);
          resolve({
            requestId,
            ok: false,
            streamId,
            error: queued.error || 'Native bridge rejected semantic frame',
          });
        }
      } catch (err) {
        clearTimeout(timer);
        this.pendingSemanticAcks.delete(requestId);
        resolve({
          requestId,
          ok: false,
          streamId,
          error: err instanceof Error ? err.message : 'Native semantic dispatch error',
        });
      }
    });
  }

  public sendPli(streamId = DEFAULT_SEMANTIC_STREAM_ID, reason = 'missing-keyframe'): boolean {
    const raw = this.rawBridge;
    if (!raw || !isReservedSemanticStreamId(streamId)) return false;
    try {
      const res = JSON.parse(raw.sendPli(streamId, reason)) as { ok?: boolean };
      return Boolean(res.ok);
    } catch {
      return false;
    }
  }

  public handleIncomingNativeEvent(envelope: NativeBridgeEventEnvelope) {
    if (this.disposed || !envelope || typeof envelope.type !== 'string') return;
    const payload = envelope.payload ?? {};

    switch (envelope.type) {
      case 'state_changed':
      case 'radio_changed':
      case 'vpn_changed': {
        this.state = this.mergeStatePayload(payload, this.state.capabilities);
        this.emitState();
        break;
      }
      case 'lifecycle_changed': {
        const lc = payload.lifecycle;
        if (lc === 'foreground' || lc === 'background' || lc === 'destroyed') {
          this.state = { ...this.state, lifecycleState: lc };
          this.emitState();
        }
        break;
      }
      case 'permission_result': {
        const perm = payload as unknown as NativePermissionResultEvent;
        const nextPerms = { ...this.state.permissions };
        if (perm.permission === 'vpn') nextPerms.vpnConsent = Boolean(perm.granted);
        if (perm.permission === 'notifications') nextPerms.notifications = Boolean(perm.granted);
        if (perm.permission === 'change_network_state') nextPerms.changeNetworkState = Boolean(perm.granted);
        this.state = {
          ...this.state,
          permissions: nextPerms,
          vpnState: perm.permission === 'vpn' && !perm.granted ? 'permission_denied' : this.state.vpnState,
        };
        this.emitState();
        break;
      }
      case 'error': {
        this.state = {
          ...this.state,
          lastError: {
            code: String(payload.code ?? 'NATIVE_ERROR'),
            message: String(payload.message ?? 'Unknown native dual-link error'),
            recoverable: Boolean(payload.recoverable ?? true),
            atMs: Number(payload.atMs ?? envelope.atMs ?? Date.now()),
          },
        };
        this.emitState();
        break;
      }
      case 'semantic_ack': {
        const ack: NativeSemanticAckEvent = {
          requestId: String(payload.requestId ?? ''),
          ok: Boolean(payload.ok),
          streamId: Number(payload.streamId ?? DEFAULT_SEMANTIC_STREAM_ID),
          chunkIdx: typeof payload.chunkIdx === 'number' ? payload.chunkIdx : undefined,
          magic: typeof payload.magic === 'string' ? payload.magic : undefined,
          framesSent: typeof payload.framesSent === 'number' ? payload.framesSent : undefined,
          acksReceived: typeof payload.acksReceived === 'number' ? payload.acksReceived : undefined,
          pathsUsed: Array.isArray(payload.pathsUsed) ? payload.pathsUsed.map(Number) : undefined,
          recommendedQuantBits:
            typeof payload.recommendedQuantBits === 'number'
              ? normalizeQuantBits(payload.recommendedQuantBits)
              : undefined,
          transport: typeof payload.transport === 'string' ? payload.transport : undefined,
          error: typeof payload.error === 'string' ? payload.error : undefined,
        };
        const pending = this.pendingSemanticAcks.get(ack.requestId);
        if (pending) {
          clearTimeout(pending.timer);
          this.pendingSemanticAcks.delete(ack.requestId);
          pending.resolve(ack);
        }
        break;
      }
    }

    for (const listener of this.eventListeners) {
      try {
        listener(envelope);
      } catch {
        // isolate subscriber errors
      }
    }
  }

  private mergeStatePayload(
    payload: Record<string, unknown>,
    caps: NativeBridgeCapabilities
  ): NativeDualLinkState {
    const rawRadios = Array.isArray(payload.radios) ? payload.radios : this.state.radios;
    const radios: NativeRadioSlotStatus[] = rawRadios.map((r, idx) => {
      const rec = (r ?? {}) as Record<string, unknown>;
      return {
        slot: typeof rec.slot === 'number' ? rec.slot : idx,
        label: typeof rec.label === 'string' ? rec.label : `Slot ${idx}`,
        available: Boolean(rec.available),
        rttMs: typeof rec.rttMs === 'number' ? rec.rttMs : null,
        observedIp: typeof rec.observedIp === 'string' ? rec.observedIp : null,
      };
    });

    const rawPerms = (payload.permissions ?? {}) as Record<string, unknown>;
    const rawErr = payload.lastError as Record<string, unknown> | null | undefined;
    const activeSlots = Array.isArray(payload.activeRadioSlots)
      ? payload.activeRadioSlots.map(Number)
      : radios.filter((r) => r.available).map((r) => r.slot);

    return {
      available: payload.available !== undefined ? Boolean(payload.available) : true,
      bridgeVersion: typeof payload.bridgeVersion === 'string' ? payload.bridgeVersion : caps.bridgeVersion,
      contractVersion: typeof payload.contractVersion === 'string' ? payload.contractVersion : CONTRACT_VERSION,
      platform: payload.platform === 'web' ? 'web' : 'android',
      connectionState: (payload.connectionState as NativeConnectionState) ?? this.state.connectionState,
      transportMode: (payload.transportMode as NativeTransportMode) ?? this.state.transportMode,
      vpnState: (payload.vpnState as NativeVpnState) ?? this.state.vpnState,
      lifecycleState: (payload.lifecycleState as NativeLifecycleState) ?? this.state.lifecycleState,
      httpBaseUrl: typeof payload.httpBaseUrl === 'string' ? payload.httpBaseUrl : null,
      cid: typeof payload.cid === 'string' ? payload.cid : null,
      p384Epoch: typeof payload.p384Epoch === 'number' ? payload.p384Epoch : null,
      p384KeyFp: typeof payload.p384KeyFp === 'string' ? payload.p384KeyFp : null,
      activeRadioCount: typeof payload.activeRadioCount === 'number' ? payload.activeRadioCount : activeSlots.length,
      activeRadioSlots: activeSlots,
      handoffCount: typeof payload.handoffCount === 'number' ? payload.handoffCount : this.state.handoffCount,
      recommendedQuantizationBits:
        typeof payload.recommendedQuantizationBits === 'number'
          ? normalizeQuantBits(payload.recommendedQuantizationBits)
          : this.state.recommendedQuantizationBits,
      radios,
      permissions: {
        internet: rawPerms.internet !== undefined ? Boolean(rawPerms.internet) : this.state.permissions.internet,
        networkState:
          rawPerms.networkState !== undefined ? Boolean(rawPerms.networkState) : this.state.permissions.networkState,
        changeNetworkState:
          rawPerms.changeNetworkState !== undefined
            ? Boolean(rawPerms.changeNetworkState)
            : this.state.permissions.changeNetworkState,
        vpnConsent:
          rawPerms.vpnConsent !== undefined ? Boolean(rawPerms.vpnConsent) : this.state.permissions.vpnConsent,
        notifications:
          rawPerms.notifications !== undefined ? Boolean(rawPerms.notifications) : this.state.permissions.notifications,
      },
      lastError:
        rawErr && typeof rawErr === 'object'
          ? {
              code: String(rawErr.code ?? 'NATIVE_ERROR'),
              message: String(rawErr.message ?? ''),
              recoverable: Boolean(rawErr.recoverable ?? true),
              atMs: Number(rawErr.atMs ?? Date.now()),
            }
          : null,
      capabilities: caps,
    };
  }

  private emitState() {
    if (this.disposed) return;
    const snap = this.getState();
    for (const fn of this.stateListeners) {
      try {
        fn(snap);
      } catch {
        // isolate subscriber errors
      }
    }
  }

  public dispose() {
    this.disposed = true;
    for (const pending of this.pendingSemanticAcks.values()) {
      clearTimeout(pending.timer);
    }
    this.pendingSemanticAcks.clear();
    if (this.host.__STRATA_NATIVE_EVENT__ === this.boundEventHandler) {
      delete this.host.__STRATA_NATIVE_EVENT__;
    }
    this.stateListeners.clear();
    this.eventListeners.clear();
  }
}
