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
  const [snapshot, setSnapshot] = useState<ClientSnapshot>(() => clientRef.current!.getSnapshot());
  const [dropFaultTest, setDropFaultTest] = useState<boolean>(true);
  const [activeTransfer, setActiveTransfer] = useState<TransferProgress | null>(null);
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

  const handleQuickTransferCta = () => {
    setTab('tunnel');
    if (snapshot.status !== 'connected' || activeTransfer?.status === 'uploading') return;
    const totalBytes = 1024 * 1024;
    const bytes = new Uint8Array(totalBytes);
    for (let offset = 0; offset < totalBytes; offset += 65536) {
      crypto.getRandomValues(bytes.subarray(offset, Math.min(totalBytes, offset + 65536)));
    }
    void handleRunTransfer('strata-live-1mb.bin', 'application/octet-stream', bytes, 'file');
  };

  return (
    <div className="min-h-screen bg-[#07090E] text-slate-100 flex flex-col">
      {/* Top Bar — Strict 3-Zone Contract */}
      <header className="sticky top-0 z-30 bg-[#07090E]/95 backdrop-blur-sm border-b border-slate-800/90">
        <div className="max-w-[1440px] mx-auto h-14 px-6 flex items-center justify-between gap-8">
          <button
            type="button"
            onClick={() => setTab('tunnel')}
            className="text-lg font-display font-bold tracking-tight text-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
          >
            Strata
          </button>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium">
            {TABS.map((t) => (
              <button
                key={t.id}
                type="button"
                onClick={() => setTab(t.id)}
                className={`py-1 transition-colors whitespace-nowrap shrink-0 cursor-pointer border-b-2 ${
                  tab === t.id
                    ? 'text-slate-50 border-cyan-400'
                    : 'text-slate-400 border-transparent hover:text-slate-200'
                }`}
              >
                {t.label}
              </button>
            ))}
          </nav>

          <div className="flex items-center shrink-0">
            <button
              type="button"
              onClick={handleQuickTransferCta}
              disabled={snapshot.status !== 'connected' || activeTransfer?.status === 'uploading'}
              className="px-4 py-2 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Send 1 MB Bonded
            </button>
          </div>
        </div>

        {/* Compact mobile navigation row */}
        <div className="md:hidden flex items-center gap-4 px-6 py-2 border-t border-slate-800/70 overflow-x-auto">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setTab(t.id)}
              className={`text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer ${
                tab === t.id ? 'text-cyan-400' : 'text-slate-400'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </header>

      {snapshot.status === 'error' && (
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
          <section className="max-w-5xl mx-auto w-full px-4 sm:px-6 py-8 space-y-6">
            <div className="space-y-2">
              <p className="text-xs font-semibold tracking-[0.18em] uppercase text-cyan-700">Strata · Connectivity</p>
              <h1 className="text-3xl sm:text-4xl font-display font-semibold tracking-tight text-slate-50">Your connection, made simple.</h1>
              <p className="max-w-2xl text-sm text-slate-400">Strata manages available transport paths and helps keep data moving. Detailed engineering controls remain available in Advanced.</p>
            </div>
            <div className="rounded-2xl border border-slate-800 bg-[#0B1019] p-5 sm:p-7 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <p className="text-xs text-slate-500">Connection status</p>
                  <p className="mt-1 text-2xl font-semibold text-slate-50">{snapshot.status === 'connected' ? 'Connected' : snapshot.status === 'error' ? 'Connection needs attention' : 'Connecting…'}</p>
                  <p className="mt-1 text-sm text-slate-400">{snapshot.status === 'connected' ? 'Strata is ready to transfer data.' : snapshot.status === 'error' ? 'Check the connection and retry.' : 'Checking available connection paths.'}</p>
                </div>
                <span className={`rounded-full px-3 py-1.5 text-xs font-semibold ${snapshot.status === 'connected' ? 'bg-emerald-400/10 text-emerald-300' : snapshot.status === 'error' ? 'bg-rose-400/10 text-rose-300' : 'bg-amber-400/10 text-amber-300'}`}>{snapshot.status === 'connected' ? '● Ready' : snapshot.status === 'error' ? '● Attention' : '● Checking'}</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div className="rounded-xl bg-slate-900/80 p-4"><p className="text-xs text-slate-500">Available paths</p><p className="mt-1 text-2xl font-semibold text-slate-100">{snapshot.brain.resourceHeadroom.availableTransportPaths}/3</p></div>
                <div className="rounded-xl bg-slate-900/80 p-4"><p className="text-xs text-slate-500">Network</p><p className="mt-1 text-2xl font-semibold text-slate-100">{snapshot.deviceNet.online ? 'Online' : 'Offline'}</p></div>
                <div className="rounded-xl bg-slate-900/80 p-4"><p className="text-xs text-slate-500">Data transferred</p><p className="mt-1 text-2xl font-semibold text-slate-100">{(snapshot.serverState?.totalBytes ?? 0) < 1048576 ? `${((snapshot.serverState?.totalBytes ?? 0) / 1024).toFixed(1)} KB` : `${((snapshot.serverState?.totalBytes ?? 0) / 1048576).toFixed(2)} MB`}</p></div>
              </div>
              <div className="flex flex-wrap gap-3">
                <button type="button" onClick={() => setTab('tunnel')} className="rounded-xl bg-cyan-400 px-5 py-3 text-sm font-semibold text-slate-950 hover:bg-cyan-300">Send data</button>
                <button type="button" onClick={() => setTab('handoff')} className="rounded-xl border border-slate-700 px-5 py-3 text-sm font-semibold text-slate-100 hover:bg-slate-800">Connect another device</button>
                {snapshot.status === 'error' && <button type="button" onClick={() => void clientRef.current?.connect()} className="rounded-xl border border-rose-500/50 px-5 py-3 text-sm font-semibold text-rose-200 hover:bg-rose-950/40">Retry connection</button>}
              </div>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <button type="button" onClick={() => setTab('self-model')} className="rounded-xl border border-slate-800 bg-[#0B1019] p-5 text-left hover:border-cyan-500/50"><p className="font-semibold text-slate-100">Advanced diagnostics</p><p className="mt-1 text-sm text-slate-400">Run system checks and inspect connection health.</p></button>
              <button type="button" onClick={() => setTab('native')} className="rounded-xl border border-slate-800 bg-[#0B1019] p-5 text-left hover:border-cyan-500/50"><p className="font-semibold text-slate-100">Native integration</p><p className="mt-1 text-sm text-slate-400">Developer and device-level integration options.</p></button>
            </div>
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

      <footer className="border-t border-slate-800/80 mt-8 py-4 px-6">
        <div className="max-w-[1440px] mx-auto flex flex-col sm:flex-row items-center justify-between gap-2 text-xs text-slate-500">
          <span>Strata Universal Multi-Path Transport</span>
          <span>Live Edge Bonding Concentrator · 36-Byte STRA v1 Binary Framing · XOR-FEC</span>
        </div>
      </footer>
    </div>
  );
}
