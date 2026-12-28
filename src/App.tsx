/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useRef, useState } from 'react';
import { SelfTestCheckResult } from './protocol/introspection';
import {
  ClientSnapshot,
  RealSchedulerMode,
  StrataTransportClient,
  TransferProgress,
} from './transport/StrataClient';
import {
  executeOverviewDataTransfer,
  type OverviewTransmissionState,
} from './transport/overviewTransfer';
import { LiveTunnelView } from './components/LiveTunnelView';
import { PhoneHandoffView } from './components/PhoneHandoffView';
import { NativeKitView } from './components/NativeKitView';
import { SystemSelfModelView } from './components/SystemSelfModelView';
import { FleetBillingView } from './components/FleetBillingView';

type AppTab = 'home' | 'tunnel' | 'self-model' | 'handoff' | 'native' | 'fleet';

const TABS: Array<{ id: AppTab; label: string }> = [
  { id: 'home', label: 'Overview' },
  { id: 'tunnel', label: 'Live Tunnel' },
  { id: 'self-model', label: 'Self-Model' },
  { id: 'handoff', label: 'Phone Handoff' },
  { id: 'native', label: 'Native Kit' },
  { id: 'fleet', label: 'Fleet & Billing' },
];

export default function App() {
  const clientRef = useRef<StrataTransportClient | null>(null);
  if (!clientRef.current) {
    clientRef.current = new StrataTransportClient();
  }

  const [tab, setTab] = useState<AppTab>('home');
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [snapshot, setSnapshot] = useState<ClientSnapshot>(() => clientRef.current!.getSnapshot());
  const [dropFaultTest, setDropFaultTest] = useState<boolean>(true);
  const [activeTransfer, setActiveTransfer] = useState<TransferProgress | null>(null);
  const [overviewTransfer, setOverviewTransfer] = useState<OverviewTransmissionState>({
    status: 'idle',
  });
  const overviewTransferInFlightRef = useRef<boolean>(false);
  const [selfTestResults, setSelfTestResults] = useState<SelfTestCheckResult[]>([]);
  const [runningSelfTest, setRunningSelfTest] = useState<boolean>(false);
  const [hardValidationResults, setHardValidationResults] = useState<SelfTestCheckResult[]>([]);
  const [runningHardValidation, setRunningHardValidation] = useState<boolean>(false);

  useEffect(() => {
    const client = clientRef.current!;
    const unsub = client.subscribe(setSnapshot);
    void client.connect();
    return () => {
      unsub();
      client.dispose();
    };
  }, []);

  const handleSchedulerChange = (mode: RealSchedulerMode) => {
    clientRef.current?.setScheduler(mode, true);
  };

  const handleFecBlockKChange = (k: number) => {
    clientRef.current?.setFecBlockK(k, true);
  };

  const handleRunTransfer = async (
    fileName: string,
    mimeType: string,
    bytes: Uint8Array,
    kind: 'file' | 'audio'
  ) => {
    const client = clientRef.current;
    if (!client) return;
    await client.sendBondedTransfer(fileName, mimeType, bytes, {
      kind,
      dropOneShardPerBlockOnPath0: dropFaultTest && snapshot.fecBlockK >= 2,
      onProgress: (p) => setActiveTransfer({ ...p }),
    });
  };

  const handleOverviewSendData = async () => {
    const client = clientRef.current;
    const liveSnapshot = client ? client.getSnapshot() : snapshot;
    await executeOverviewDataTransfer({
      client,
      snapshot: liveSnapshot,
      inFlightRef: overviewTransferInFlightRef,
      onStateChange: setOverviewTransfer,
      onActiveTransferProgress: setActiveTransfer,
    });
  };

  const handleRunSelfTest = async () => {
    const client = clientRef.current;
    if (!client || runningSelfTest || runningHardValidation) return;
    setRunningSelfTest(true);
    try {
      const results = await client.runArchitectureSelfTest();
      setSelfTestResults(results);
    } finally {
      setRunningSelfTest(false);
    }
  };

  const handleRunHardValidation = async () => {
    const client = clientRef.current;
    if (!client || runningHardValidation || runningSelfTest) return;
    setRunningHardValidation(true);
    setHardValidationResults([]);
    try {
      const results = await client.runHardConditionsValidationSuite((partial) => {
        setHardValidationResults(partial);
      });
      setHardValidationResults(results);
    } finally {
      setRunningHardValidation(false);
    }
  };

  const isHome = tab === 'home';

  const connectedPathCount = Object.values(snapshot.paths).filter((p) => p.connected).length;
  const measuredRtts = Object.values(snapshot.paths)
    .filter((p) => p.connected && p.rttMs !== null)
    .map((p) => p.rttMs as number);
  const lowestMeasuredRtt = measuredRtts.length > 0 ? Math.min(...measuredRtts) : null;
  const displayedRtt = lowestMeasuredRtt ?? snapshot.deviceNet.rttMs;
  const latencySource =
    lowestMeasuredRtt !== null
      ? 'Measured active transport RTT'
      : snapshot.deviceNet.rttMs !== null
        ? 'Browser network estimate'
        : 'Awaiting live RTT sample';

  const statusHeading =
    snapshot.status === 'connected'
      ? 'Connected'
      : snapshot.status === 'connecting'
        ? 'Connecting'
        : snapshot.status === 'disconnected'
          ? 'Disconnected'
          : 'Connection needs attention';

  const statusDetail =
    snapshot.status === 'connected'
      ? 'Live session established with the Strata edge concentrator.'
      : snapshot.status === 'connecting'
        ? 'Establishing session and probing eligible transport paths…'
        : snapshot.status === 'disconnected'
          ? 'Disconnected by user. Select Connect when ready.'
          : snapshot.errorMessage || 'Check network connectivity and try again.';

  const statusBadgeText =
    snapshot.status === 'connected'
      ? 'Online'
      : snapshot.status === 'connecting'
        ? 'Connecting'
        : snapshot.status === 'error'
          ? 'Attention'
          : 'Offline';

  return (
    <div
      className={`min-h-screen flex flex-col ${
        isHome ? 'bg-[#F8FAFC] text-slate-900' : 'bg-[#07090E] text-slate-100'
      }`}
    >
      {/* Top Bar — 3-Zone Instrument Header (White + Cobalt Blue + Subtle Violet Hairline) */}
      <header className="sticky top-0 z-30 bg-white/95 backdrop-blur-sm border-b border-slate-200 text-slate-900">
        <div className="h-0.5 w-full bg-gradient-to-r from-[#2563EB] via-[#6D28D9] to-[#2563EB]/60" />
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between gap-4 sm:gap-8 px-4 sm:px-6">
          <button
            type="button"
            onClick={() => {
              setTab('home');
              setAdvancedOpen(false);
            }}
            className="text-xl font-display font-bold tracking-tight text-slate-950 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#2563EB]"
          >
            Strata
          </button>

          <nav
            aria-label="Primary workspaces"
            className="hidden md:flex items-center gap-6 text-sm font-medium"
          >
            <button
              type="button"
              onClick={() => {
                setTab('home');
                setAdvancedOpen(false);
              }}
              className={`py-1.5 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                tab === 'home'
                  ? 'border-[#2563EB] text-[#2563EB]'
                  : 'border-transparent text-slate-600 hover:text-slate-950'
              }`}
            >
              Overview
            </button>
            <button
              type="button"
              onClick={() => setAdvancedOpen((open) => !open)}
              aria-expanded={advancedOpen}
              aria-controls="strata-advanced-nav"
              className={`py-1.5 border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                !isHome || advancedOpen
                  ? 'border-[#6D28D9] text-[#5B21B6]'
                  : 'border-transparent text-slate-600 hover:text-slate-950'
              }`}
            >
              {advancedOpen ? 'Close Advanced' : 'Advanced'}
            </button>
          </nav>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setAdvancedOpen((open) => !open)}
              aria-expanded={advancedOpen}
              aria-controls="strata-advanced-nav"
              className="md:hidden min-h-[44px] px-3.5 py-2 rounded-lg border border-slate-200 text-sm font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {advancedOpen ? 'Close' : 'Advanced'}
            </button>
            <button
              type="button"
              onClick={() =>
                snapshot.status === 'connected'
                  ? clientRef.current?.disconnect()
                  : void clientRef.current?.connect()
              }
              disabled={snapshot.status === 'connecting'}
              className={`min-h-[44px] sm:min-h-[40px] rounded-lg px-5 py-2 text-sm font-semibold text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-wait disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#2563EB] ${
                snapshot.status === 'connected'
                  ? 'bg-slate-900 hover:bg-slate-800'
                  : 'bg-[#2563EB] hover:bg-[#1D4ED8]'
              }`}
            >
              {snapshot.status === 'connected'
                ? 'Disconnect'
                : snapshot.status === 'connecting'
                  ? 'Connecting…'
                  : 'Connect'}
            </button>
          </div>
        </div>

        {advancedOpen && (
          <nav
            id="strata-advanced-nav"
            aria-label="Advanced Strata workspaces"
            className="border-t border-slate-200 bg-[#F8FAFC]"
          >
            <div className="mx-auto flex max-w-6xl flex-wrap items-center gap-2 px-4 py-3 sm:px-6">
              {TABS.map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setTab(item.id);
                    setAdvancedOpen(false);
                  }}
                  className={`min-h-[40px] rounded-lg px-3.5 py-2 text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    tab === item.id
                      ? 'bg-[#2563EB] text-white'
                      : 'bg-white border border-slate-200 text-slate-700 hover:border-[#6D28D9]/40 hover:text-[#5B21B6]'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>
          </nav>
        )}
      </header>

      {!isHome && snapshot.status === 'error' && (
        <div className="max-w-[1440px] w-full mx-auto px-6 pt-4">
          <div className="p-3 rounded bg-rose-950/40 border border-rose-500/50 text-xs text-rose-200 flex items-center justify-between gap-3">
            <span>Concentrator connection error: {snapshot.errorMessage}</span>
            <button
              type="button"
              onClick={() => void clientRef.current?.connect()}
              className="px-3 py-1 bg-rose-500/20 border border-rose-400/50 rounded text-rose-100 hover:bg-rose-500/30 cursor-pointer"
            >
              Retry
            </button>
          </div>
        </div>
      )}

      <main className="flex-1">
        {tab === 'home' && (
          <section className="mx-auto w-full max-w-5xl px-4 py-8 sm:px-6 sm:py-12 space-y-8">
            {/* Editorial Instrument Header */}
            <div className="max-w-2xl space-y-2.5">
              <p className="text-xs font-semibold tracking-wider text-[#2563EB]">
                Strata Connectivity
              </p>
              <h1 className="text-3xl sm:text-4xl font-display font-bold tracking-tight text-slate-950">
                Your connection, made simple.
              </h1>
              <p className="text-base leading-relaxed text-slate-600">
                Connect devices and keep data moving cleanly across available paths while Strata
                coordinates multipath transport in the background.
              </p>
            </div>

            {/* Primary White Instrument Panel */}
            <div className="rounded-2xl border border-slate-200 bg-white p-6 sm:p-8">
              <div className="flex flex-col sm:flex-row sm:items-start sm:justify-between gap-4 pb-6 border-b border-slate-200/80">
                <div className="space-y-1">
                  <p className="text-xs font-medium text-slate-500">Connection state</p>
                  <h2 className="text-2xl font-display font-bold text-slate-950">
                    {statusHeading}
                  </h2>
                  <p className="text-sm text-slate-600">{statusDetail}</p>
                </div>

                <div className="flex flex-col sm:items-end gap-1 shrink-0">
                  <span
                    className={`inline-flex items-center gap-2 text-sm font-semibold ${
                      snapshot.status === 'connected'
                        ? 'text-emerald-700'
                        : snapshot.status === 'connecting'
                          ? 'text-amber-700'
                          : snapshot.status === 'error'
                            ? 'text-rose-700'
                            : 'text-slate-600'
                    }`}
                  >
                    <span aria-hidden="true">
                      {snapshot.status === 'connected'
                        ? '●'
                        : snapshot.status === 'connecting'
                          ? '▲'
                          : snapshot.status === 'error'
                            ? '✖'
                            : '○'}
                    </span>
                    <span>{statusBadgeText}</span>
                  </span>
                  <div className="flex items-center gap-2 text-xs text-slate-500 font-mono tabular-nums">
                    <span>CID {snapshot.cid ? `${snapshot.cid.slice(0, 8)}…` : 'none'}</span>
                    <span aria-hidden="true">·</span>
                    <span>
                      {snapshot.nativeDualLink.available ? 'Native Android' : 'Browser client'}
                    </span>
                  </div>
                </div>
              </div>

              {/* Instrument Readout Strip — Real System Data Only */}
              <div className="grid grid-cols-1 sm:grid-cols-3 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 py-6">
                <div className="pb-5 sm:pb-0 sm:pr-6">
                  <p className="text-xs font-medium text-slate-500">Device network</p>
                  <p className="mt-1.5 text-2xl font-mono font-semibold tabular-nums text-slate-950">
                    {snapshot.deviceNet.online ? 'Online' : 'Offline'}
                  </p>
                  <p className="mt-1 text-xs text-slate-500">
                    Link profile: {snapshot.deviceNet.effectiveType}
                  </p>
                </div>

                <div className="py-5 sm:py-0 sm:px-6">
                  <p className="text-xs font-medium text-slate-500">Transport paths</p>
                  <p className="mt-1.5 text-2xl font-mono font-semibold tabular-nums text-slate-950">
                    {snapshot.brain.resourceHeadroom.availableTransportPaths}
                    <span className="ml-1.5 text-xs font-sans font-medium text-[#5B21B6]">
                      eligible
                    </span>
                  </p>
                  <p className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
                    {connectedPathCount} of 3 browser slots active
                  </p>
                </div>

                <div className="pt-5 sm:pt-0 sm:pl-6">
                  <p className="text-xs font-medium text-slate-500">Round-trip latency</p>
                  <p className="mt-1.5 text-2xl font-mono font-semibold tabular-nums text-slate-950">
                    {displayedRtt == null ? '—' : `${Math.round(displayedRtt)}`}
                    {displayedRtt != null && (
                      <span className="ml-1 text-xs font-mono font-normal text-slate-500">ms</span>
                    )}
                  </p>
                  <p className="mt-1 text-xs text-slate-500">{latencySource}</p>
                </div>
              </div>

              {/* Primary Instrument Actions */}
              <div className="pt-6 border-t border-slate-200/80 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
                <div className="flex flex-col sm:flex-row gap-3">
                  <button
                    type="button"
                    onClick={() => void handleOverviewSendData()}
                    disabled={overviewTransfer.status === 'sending'}
                    aria-busy={overviewTransfer.status === 'sending'}
                    className="min-h-[44px] rounded-xl bg-[#2563EB] px-5 py-2.5 text-sm font-semibold text-white hover:bg-[#1D4ED8] transition-colors whitespace-nowrap cursor-pointer disabled:cursor-wait disabled:opacity-60"
                  >
                    {overviewTransfer.status === 'sending' ? 'Sending data…' : 'Send data'}
                  </button>
                  <button
                    type="button"
                    onClick={() => setTab('handoff')}
                    className="min-h-[44px] rounded-xl border border-slate-300 bg-white px-5 py-2.5 text-sm font-semibold text-slate-800 hover:border-[#6D28D9]/50 hover:text-[#5B21B6] transition-colors whitespace-nowrap cursor-pointer"
                  >
                    Connect another device
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500">
                  <span>Mode: {snapshot.brain.operationalMode}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">FEC k={snapshot.fecBlockK}</span>
                  <span aria-hidden="true">·</span>
                  <span>
                    {snapshot.nativeDualLink.available
                      ? `${snapshot.nativeDualLink.activeRadioCount} physical radio(s)`
                      : 'Browser multipath'}
                  </span>
                </div>
              </div>

              {overviewTransfer.status !== 'idle' && (
                <div
                  role={overviewTransfer.status === 'failed' ? 'alert' : 'status'}
                  aria-live="polite"
                  className={`mt-5 rounded-xl border px-4 py-3 text-sm ${
                    overviewTransfer.status === 'verified'
                      ? 'border-emerald-200 bg-emerald-50/70 text-emerald-900'
                      : overviewTransfer.status === 'failed'
                        ? 'border-rose-200 bg-rose-50 text-rose-900'
                        : 'border-[#2563EB]/25 bg-blue-50/60 text-slate-800'
                  }`}
                >
                  {overviewTransfer.status === 'sending' && (
                    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1">
                      <span className="font-medium">
                        Transmitting {(overviewTransfer.totalBytes / 1024).toFixed(0)} KB via Strata
                        transport…
                      </span>
                      <span className="text-xs font-mono tabular-nums text-slate-600">
                        {overviewTransfer.sentChunks}/{overviewTransfer.totalChunks} chunks
                      </span>
                    </div>
                  )}

                  {overviewTransfer.status === 'verified' && (
                    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1.5">
                      <span className="font-medium">
                        ● Transmission verified (Stream #{overviewTransfer.streamId} ·{' '}
                        {(overviewTransfer.totalBytes / 1024).toFixed(0)} KB)
                      </span>
                      <span className="text-xs font-mono tabular-nums text-emerald-800">
                        {Math.round(overviewTransfer.durationMs)} ms ·{' '}
                        {overviewTransfer.throughputMbps.toFixed(2)} Mbps · SHA-256{' '}
                        {overviewTransfer.serverSha256.slice(0, 10)}…
                      </span>
                    </div>
                  )}

                  {overviewTransfer.status === 'failed' && (
                    <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-1">
                      <span className="font-medium">✖ Transmission failed</span>
                      <span className="text-xs text-rose-800">{overviewTransfer.error}</span>
                    </div>
                  )}
                </div>
              )}
            </div>

            {snapshot.status === 'error' && (
              <div
                role="alert"
                className="rounded-xl border border-rose-200 bg-rose-50 px-5 py-4 text-sm text-rose-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3"
              >
                <span>{snapshot.errorMessage || 'Connection failed. Please try again.'}</span>
                <button
                  type="button"
                  onClick={() => void clientRef.current?.connect()}
                  className="min-h-[40px] px-4 py-2 rounded-lg bg-rose-700 text-white text-xs font-semibold hover:bg-rose-800 whitespace-nowrap self-start sm:self-auto cursor-pointer"
                >
                  Retry connection
                </button>
              </div>
            )}

            <p className="text-xs text-slate-500">
              Full tunnel controls, architecture self-model, device handoff, native Android kit, and
              fleet management remain available under Advanced.
            </p>
          </section>
        )}

        {tab === 'tunnel' && (
          <LiveTunnelView
            client={clientRef.current}
            snapshot={snapshot}
            scheduler={snapshot.scheduler}
            onSchedulerChange={handleSchedulerChange}
            fecBlockK={snapshot.fecBlockK}
            onFecBlockKChange={handleFecBlockKChange}
            dropFaultTest={dropFaultTest}
            onDropFaultTestChange={setDropFaultTest}
            activeTransfer={activeTransfer}
            onRunTransfer={handleRunTransfer}
          />
        )}

        {tab === 'self-model' && (
          <SystemSelfModelView
            client={clientRef.current}
            snapshot={snapshot}
            selfTestResults={selfTestResults}
            runningSelfTest={runningSelfTest}
            onRunSelfTest={() => void handleRunSelfTest()}
            hardValidationResults={hardValidationResults}
            runningHardValidation={runningHardValidation}
            onRunHardValidation={() => void handleRunHardValidation()}
          />
        )}

        {tab === 'handoff' && (
          <PhoneHandoffView client={clientRef.current} snapshot={snapshot} />
        )}

        {tab === 'native' && <NativeKitView client={clientRef.current} snapshot={snapshot} />}

        {tab === 'fleet' && <FleetBillingView snapshot={snapshot} />}
      </main>

      <footer
        className={`mt-8 py-4 px-6 border-t ${
          isHome
            ? 'border-slate-200 bg-white text-slate-500'
            : 'border-slate-800/80 text-slate-500'
        }`}
      >
        <div className="max-w-6xl mx-auto flex flex-col sm:flex-row items-center justify-between gap-2 text-xs">
          <span>Strata Universal Multi-Path Transport</span>
          <span>Live Edge Bonding Concentrator · 36-Byte STRA v1 Binary Framing · XOR-FEC</span>
        </div>
      </footer>
    </div>
  );
}
