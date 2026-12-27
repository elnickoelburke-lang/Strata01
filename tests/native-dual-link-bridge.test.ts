import assert from 'node:assert/strict';
import test from 'node:test';
import { CentralApplicationBrain } from '../src/brain/CentralBrain.ts';
import { PathSlot } from '../src/protocol/wire.ts';
import {
  NativeDualLinkBridge,
  type NativeBridgeEventEnvelope,
  type RawAndroidStrataBridge,
} from '../src/transport/NativeDualLinkBridge.ts';

function createMockAndroidBridgeHost() {
  let state: Record<string, unknown> = {
    available: true,
    bridgeVersion: '1.0.0',
    contractVersion: '1.1.0',
    platform: 'android',
    connectionState: 'idle',
    transportMode: 'https_dual_radio',
    vpnState: 'inactive',
    lifecycleState: 'foreground',
    httpBaseUrl: 'https://strata.example.test',
    cid: null,
    p384Epoch: null,
    p384KeyFp: null,
    activeRadioCount: 2,
    activeRadioSlots: [0, 1],
    handoffCount: 0,
    recommendedQuantizationBits: 16,
    radios: [
      { slot: 0, label: 'Wi-Fi', available: true, rttMs: 14.2, observedIp: '198.51.100.10' },
      { slot: 1, label: '5G / LTE', available: true, rttMs: 32.8, observedIp: '203.0.113.44' },
      { slot: 2, label: 'Satellite NTN', available: false, rttMs: null, observedIp: null },
    ],
    permissions: {
      internet: true,
      networkState: true,
      changeNetworkState: true,
      vpnConsent: false,
      notifications: true,
    },
    lastError: null,
  };

  const sentSemanticRequests: Array<{ requestId: string; streamId: number; payloadBytes: Uint8Array; isKeyframe: boolean }> = [];
  const sentPlis: Array<{ streamId: number; reason: string }> = [];

  const host: {
    StrataNativeBridge?: RawAndroidStrataBridge;
    __STRATA_NATIVE_EVENT__?: (envelope: NativeBridgeEventEnvelope) => void;
    location: { origin: string };
  } = {
    location: { origin: 'https://strata.example.test' },
  };

  const emit = (type: NativeBridgeEventEnvelope['type'], payload: Record<string, unknown>) => {
    host.__STRATA_NATIVE_EVENT__?.({ type, atMs: Date.now(), payload });
  };

  host.StrataNativeBridge = {
    getCapabilitiesJson: () =>
      JSON.stringify({
        bridgeVersion: '1.0.0',
        contractVersion: '1.1.0',
        platform: 'android',
        apiLevel: 35,
        rawSocketNicPinning: true,
        satelliteNtnSupported: true,
        vpnTunSupported: true,
        supportedTransports: ['https_dual_radio', 'udp_direct', 'vpn_tun'],
      }),
    getStateJson: () => JSON.stringify(state),
    syncSession: (configJson: string) => {
      const cfg = JSON.parse(configJson);
      state = {
        ...state,
        ...(cfg.httpBaseUrl ? { httpBaseUrl: cfg.httpBaseUrl } : {}),
        ...(cfg.cid ? { cid: cfg.cid } : {}),
      };
      return JSON.stringify({ ok: true, state });
    },
    startDualLink: (configJson?: string) => {
      const cfg = configJson ? JSON.parse(configJson) : {};
      state = {
        ...state,
        ...(cfg.cid ? { cid: cfg.cid } : {}),
        connectionState: 'connected',
        p384Epoch: 1,
        p384KeyFp: 'a1b2c3d4e5f60708',
      };
      return JSON.stringify({ ok: true, state });
    },
    stopDualLink: () => {
      state = { ...state, connectionState: 'idle' };
      return JSON.stringify({ ok: true, state });
    },
    probeRadios: () => JSON.stringify({ ok: true, state }),
    requestVpnTunnel: () => {
      state = { ...state, vpnState: 'requesting_permission' };
      return JSON.stringify({ ok: true, state });
    },
    stopVpnTunnel: () => {
      state = { ...state, vpnState: 'inactive', transportMode: 'https_dual_radio' };
      return JSON.stringify({ ok: true, state });
    },
    sendSemanticFrame: (requestJson: string) => {
      const req = JSON.parse(requestJson);
      const bytes = Uint8Array.from(Buffer.from(req.payloadB64, 'base64'));
      sentSemanticRequests.push({
        requestId: req.requestId,
        streamId: req.streamId,
        payloadBytes: bytes,
        isKeyframe: Boolean(req.isKeyframe),
      });
      queueMicrotask(() => {
        emit('semantic_ack', {
          requestId: req.requestId,
          ok: true,
          streamId: req.streamId,
          chunkIdx: sentSemanticRequests.length - 1,
          magic: String.fromCharCode(bytes[0], bytes[1]),
          framesSent: 2,
          acksReceived: 2,
          pathsUsed: [0, 1],
          recommendedQuantBits: 16,
          transport: 'HTTPS Dual-Radio Semantic',
        });
      });
      return JSON.stringify({ ok: true, queued: true, requestId: req.requestId, streamId: req.streamId });
    },
    sendPli: (streamId: number, reason?: string) => {
      sentPlis.push({ streamId, reason: reason ?? 'missing-keyframe' });
      return JSON.stringify({ ok: true, streamId });
    },
  };

  return { host, emit, getState: () => state, setState: (s: Record<string, unknown>) => { state = s; }, sentSemanticRequests, sentPlis };
}

test('1. NativeDualLinkBridge operates safely in browser fallback mode when Android host is absent', () => {
  const bridge = new NativeDualLinkBridge({});
  assert.equal(bridge.isAvailable(), false);
  const st = bridge.getState();
  assert.equal(st.platform, 'web');
  assert.equal(st.transportMode, 'browser_fallback');
  assert.equal(st.capabilities.rawSocketNicPinning, false);
  assert.equal(bridge.startDualLink().ok, false);
  assert.equal(bridge.sendPli(2), false);
  bridge.dispose();
});

test('2. NativeDualLinkBridge attaches Android host, syncs shared CID session, starts and stops cleanly', () => {
  const mock = createMockAndroidBridgeHost();
  const bridge = new NativeDualLinkBridge(mock.host);

  assert.equal(bridge.isAvailable(), true);
  assert.equal(bridge.getState().capabilities.rawSocketNicPinning, true);
  assert.equal(bridge.getState().capabilities.apiLevel, 35);

  const syncRes = bridge.syncSession({ cid: '0123456789abcdef', token: 'tok-secret-test' });
  assert.equal(syncRes.ok, true);
  assert.equal(bridge.getState().cid, '0123456789abcdef');

  const startRes = bridge.startDualLink({ cid: '0123456789abcdef', token: 'tok-secret-test' });
  assert.equal(startRes.ok, true);
  assert.equal(bridge.getState().connectionState, 'connected');
  assert.equal(bridge.getState().p384Epoch, 1);

  const stopRes = bridge.stopDualLink();
  assert.equal(stopRes.ok, true);
  assert.equal(bridge.getState().connectionState, 'idle');
  bridge.dispose();
});

test('3. NativeDualLinkBridge handles radio loss/degradation, recovery handoff, and lifecycle transitions', () => {
  const mock = createMockAndroidBridgeHost();
  const bridge = new NativeDualLinkBridge(mock.host);
  bridge.startDualLink();

  // Wi-Fi drops -> degrades to 1 active radio (5G/LTE) & 8-bit survival floor
  mock.emit('radio_changed', {
    ...mock.getState(),
    connectionState: 'degraded',
    activeRadioCount: 1,
    activeRadioSlots: [1],
    handoffCount: 1,
    recommendedQuantizationBits: 8,
    radios: [
      { slot: 0, label: 'Wi-Fi', available: false, rttMs: null, observedIp: null },
      { slot: 1, label: '5G / LTE', available: true, rttMs: 36.1, observedIp: '203.0.113.44' },
      { slot: 2, label: 'Satellite NTN', available: false, rttMs: null, observedIp: null },
    ],
  });
  assert.equal(bridge.getState().connectionState, 'degraded');
  assert.equal(bridge.getState().activeRadioCount, 1);
  assert.equal(bridge.getState().recommendedQuantizationBits, 8);
  assert.equal(bridge.getState().handoffCount, 1);

  // Wi-Fi recovers -> back to dual-radio 16-bit
  mock.emit('radio_changed', {
    ...mock.getState(),
    connectionState: 'connected',
    activeRadioCount: 2,
    activeRadioSlots: [0, 1],
    handoffCount: 2,
    recommendedQuantizationBits: 16,
  });
  assert.equal(bridge.getState().connectionState, 'connected');
  assert.equal(bridge.getState().activeRadioCount, 2);
  assert.equal(bridge.getState().recommendedQuantizationBits, 16);

  // Activity lifecycle transitions
  mock.emit('lifecycle_changed', { lifecycle: 'background', atMs: Date.now() });
  assert.equal(bridge.getState().lifecycleState, 'background');
  mock.emit('lifecycle_changed', { lifecycle: 'foreground', atMs: Date.now() });
  assert.equal(bridge.getState().lifecycleState, 'foreground');

  bridge.dispose();
});

test('4. NativeDualLinkBridge handles VPN permission denial safely without crashing HTTPS Dual-Radio', () => {
  const mock = createMockAndroidBridgeHost();
  const bridge = new NativeDualLinkBridge(mock.host);
  bridge.startDualLink();

  const req = bridge.requestVpnTunnel({ udpHost: '198.51.100.2', udpPort: 3001 });
  assert.equal(req.ok, true);
  assert.equal(bridge.getState().vpnState, 'requesting_permission');

  mock.emit('permission_result', {
    permission: 'vpn',
    granted: false,
    detail: 'User declined VpnService consent dialog',
  });
  mock.emit('error', {
    code: 'VPN_PERMISSION_DENIED',
    message: 'Android VPN permission was denied by the user. HTTPS Dual-Radio bonding remains available.',
    recoverable: true,
    atMs: Date.now(),
  });

  const st = bridge.getState();
  assert.equal(st.vpnState, 'permission_denied');
  assert.equal(st.permissions.vpnConsent, false);
  assert.equal(st.lastError?.code, 'VPN_PERMISSION_DENIED');
  assert.equal(st.lastError?.recoverable, true);
  assert.equal(st.transportMode, 'https_dual_radio');
  bridge.dispose();
});

test('5. SemantLink v2 binary frames (SL & SE v1) and PLI route cleanly across NativeDualLinkBridge', async () => {
  const mock = createMockAndroidBridgeHost();
  const bridge = new NativeDualLinkBridge(mock.host);
  bridge.startDualLink({ cid: '0123456789abcdef', token: 'tok-secret-test' });

  // Reserved streamId bounds check
  const invalid = await bridge.sendSemanticFrame(new Uint8Array([0x53, 0x4c, 2]), { streamId: 1 });
  assert.equal(invalid.ok, false);
  assert.match(invalid.error ?? '', /reserved range 2\.\.9/);

  // Genuine SL keyframe on streamId 2
  const slPayload = new Uint8Array([0x53, 0x4c, 2, 16, 0xaa, 0xbb, 0xcc, 0xdd]);
  const slAck = await bridge.sendSemanticFrame(slPayload, { streamId: 2, isKeyframe: true });
  assert.equal(slAck.ok, true);
  assert.equal(slAck.magic, 'SL');
  assert.deepEqual(slAck.pathsUsed, [0, 1]);
  assert.equal(slAck.recommendedQuantBits, 16);
  assert.deepEqual(mock.sentSemanticRequests[0].payloadBytes, slPayload);

  // Genuine 32-byte SE v1 header + ciphertext
  const sePayload = new Uint8Array(48);
  sePayload[0] = 0x53; // 'S'
  sePayload[1] = 0x45; // 'E'
  sePayload[2] = 0x01;
  sePayload[3] = 0x01;
  const seAck = await bridge.sendSemanticFrame(sePayload, { streamId: 3 });
  assert.equal(seAck.ok, true);
  assert.equal(seAck.magic, 'SE');
  assert.deepEqual(mock.sentSemanticRequests[1].payloadBytes, sePayload);

  // PLI forwarding
  assert.equal(bridge.sendPli(2, 'missing-keyframe'), true);
  assert.equal(mock.sentPlis.length, 1);
  assert.equal(mock.sentPlis[0].streamId, 2);

  bridge.dispose();
});

test('6. CentralApplicationBrain surfaces native physical radio ports cleanly without competing schedulers', () => {
  const mock = createMockAndroidBridgeHost();
  const bridge = new NativeDualLinkBridge(mock.host);
  bridge.startDualLink({ cid: '0123456789abcdef', token: 'tok-secret-test' });

  const brain = new CentralApplicationBrain();
  const emptyPath = (slot: PathSlot) => ({
    slot,
    connected: true,
    manuallySevered: false,
    rttMs: 18,
    jitterMs: 2,
    rttHistory: [18],
    framesSent: 0,
    bytesSent: 0,
    framesAcked: 0,
    errors: 0,
    lastAckAt: null,
  });

  const snap = brain.getSnapshot({
    paths: {
      [PathSlot.WS_PRIMARY]: emptyPath(PathSlot.WS_PRIMARY),
      [PathSlot.HTTP_FETCH]: emptyPath(PathSlot.HTTP_FETCH),
      [PathSlot.WS_SECONDARY]: emptyPath(PathSlot.WS_SECONDARY),
    },
    deviceNet: {
      online: true,
      type: 'wifi',
      effectiveType: '4g',
      downlinkMbps: 100,
      rttMs: 20,
      changeCount: 0,
      lastChangedAt: null,
    },
    browserCaps: {
      webSocketBinary: true,
      webCryptoSha256: true,
      networkInfoApi: true,
      mediaRecorderAudio: true,
      webTransportQuic: false,
      webRtcIce: true,
      rawSocketNicPinning: true,
    },
    serverState: null,
    serverIntro: null,
    queuedOutboxCount: 0,
    authenticated: true,
    cid: '0123456789abcdef',
    nativeDualLink: bridge.getState(),
  });

  assert.equal(snap.securityPosture.nativeDualLinkAttached, true);
  assert.equal(snap.resourceHeadroom.nativePhysicalRadiosOnline, 2);
  const nativePorts = snap.ports.filter((p) => p.portId.startsWith('native-radio-'));
  assert.equal(nativePorts.length, 3);
  assert.equal(nativePorts[0].state, 'available');
  assert.equal(nativePorts[1].state, 'available');
  assert.equal(nativePorts[2].state, 'offline');
  bridge.dispose();
});
