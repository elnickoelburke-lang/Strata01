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

type AppTab = 'home' | 'tunnel' | 'self-model' | 'handoff' | 'native' | 'fleet' | 'test';

const TABS: Array<{ id: AppTab; label: string }> = [
  { id: 'home', label: 'Overview' },
  { id: 'tunnel', label: 'Live Tunnel' },
  { id: 'self-model', label: 'Self-Model' },
  { id: 'handoff', label: 'Phone Handoff' },
  { id: 'native', label: 'Native Kit' },
  { id: 'fleet', label: 'Fleet & Billing' },
  { id: 'test', label: 'Physical Test' },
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

  const handleRunPhysicalTestPack = async () => {
    if (runningSelfTest || runningHardValidation) return;
    await handleRunSelfTest();
    await handleRunHardValidation();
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
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-5xl items-center justify-between gap-3 px-4 sm:px-6">
          <button type="button" onClick={() => { setTab('home'); setAdvancedOpen(false); }} className="text-xl font-bold tracking-tight text-slate-950">Strata</button>
          <div className="flex items-center gap-2">
            <button type="button" onClick={() => setAdvancedOpen((open) => !open)} aria-expanded={advancedOpen} aria-controls="strata-advanced-nav" className="rounded-full border border-slate-200 px-4 py-2 text-sm font-semibold text-slate-700 hover:bg-slate-50">
              {advancedOpen ? 'Close Advanced' : 'Advanced'}
            </button>
            <button type="button" onClick={() => snapshot.status === 'connected' ? clientRef.current?.disconnect() : void clientRef.current?.connect()} disabled={snapshot.status === 'connecting'} className={`rounded-full px-5 py-2.5 text-sm font-semibold text-white shadow-sm transition disabled:cursor-wait disabled:opacity-60 ${snapshot.status === 'connected' ? 'bg-slate-800 hover:bg-slate-700' : 'bg-blue-600 hover:bg-blue-700'}`}>
              {snapshot.status === 'connected' ? 'Disconnect' : snapshot.status === 'connecting' ? 'Connecting…' : 'Connect'}
            </button>
          </div>
        </div>
        {advancedOpen && <nav id="strata-advanced-nav" aria-label="Advanced Strata workspaces" className="border-t border-slate-100 bg-white">
          <div className="mx-auto flex max-w-5xl flex-wrap gap-2 px-4 py-3 sm:px-6">
            {TABS.filter((item) => item.id !== 'home').map((item) => <button key={item.id} type="button" onClick={() => { setTab(item.id); setAdvancedOpen(false); }} className={`rounded-full px-3 py-2 text-sm font-medium ${tab === item.id ? 'bg-blue-50 text-blue-700' : 'text-slate-600 hover:bg-slate-50'}`}>{item.label}</button>)}
          </div>
        </nav>}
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
          <section className="mx-auto w-full max-w-3xl space-y-6 px-4 py-8 sm:px-6 sm:py-12">
            <div className="space-y-2">
              <p className="text-sm font-semibold tracking-wide text-blue-700">STRATA · CONNECTIVITY</p>
              <h1 className="text-3xl font-bold tracking-tight text-slate-950 sm:text-4xl">Your connection, made simple.</h1>
              <p className="max-w-xl text-base leading-relaxed text-slate-600">Connect devices and keep information moving. Strata manages the available transport paths in the background.</p>
            </div>
            <div className="rounded-3xl border border-slate-200 bg-white p-5 shadow-sm sm:p-7">
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div>
                  <p className="text-sm font-medium text-slate-500">Connection status</p>
                  <h2 className="mt-1 text-2xl font-bold text-slate-950">{snapshot.status === 'connected' ? 'Connected' : snapshot.status === 'connecting' ? 'Connecting' : snapshot.status === 'disconnected' ? 'Disconnected' : 'Connection needs attention'}</h2>
                  <p className="mt-1 text-sm text-slate-500">{snapshot.status === 'connected' ? 'Strata is connected to the service.' : snapshot.status === 'connecting' ? 'Checking the connection…' : snapshot.status === 'disconnected' ? 'Connect when you are ready.' : snapshot.errorMessage || 'Check your network and try again.'}</p>
                </div>
                <span className={`rounded-full px-3 py-1.5 text-xs font-semibold ${snapshot.status === 'connected' ? 'bg-emerald-50 text-emerald-700' : snapshot.status === 'connecting' ? 'bg-amber-50 text-amber-700' : 'bg-slate-100 text-slate-600'}`}>{snapshot.status === 'connected' ? '● Online' : snapshot.status === 'connecting' ? '● Connecting' : '● Offline'}</span>
              </div>
              <div className="mt-6 grid grid-cols-1 gap-3 sm:grid-cols-3">
                <div className="rounded-2xl bg-slate-50 p-4"><p className="text-xs font-medium text-slate-500">Network health</p><p className="mt-1 text-lg font-semibold text-slate-900">{snapshot.deviceNet.online ? 'Online' : 'Offline'}</p><p className="mt-1 text-xs text-slate-500">{snapshot.deviceNet.effectiveType}</p></div>
                <div className="rounded-2xl bg-slate-50 p-4"><p className="text-xs font-medium text-slate-500">Available paths</p><p className="mt-1 text-lg font-semibold text-slate-900">{snapshot.brain.resourceHeadroom.availableTransportPaths} available</p><p className="mt-1 text-xs text-slate-500">Transport paths currently eligible</p></div>
                <div className="rounded-2xl bg-slate-50 p-4"><p className="text-xs font-medium text-slate-500">Network latency</p><p className="mt-1 text-lg font-semibold text-slate-900">{snapshot.deviceNet.rttMs == null ? '—' : `${snapshot.deviceNet.rttMs} ms`}</p><p className="mt-1 text-xs text-slate-500">Browser network estimate</p></div>
              </div>
              <div className="mt-6 flex flex-col gap-3 sm:flex-row">
                <button type="button" onClick={() => setTab('tunnel')} disabled={snapshot.status !== 'connected'} className="rounded-xl bg-blue-600 px-5 py-3 text-sm font-semibold text-white hover:bg-blue-700 disabled:cursor-not-allowed disabled:opacity-50">Send data</button>
                <button type="button" onClick={() => setTab('handoff')} className="rounded-xl border border-slate-200 px-5 py-3 text-sm font-semibold text-slate-700 hover:bg-slate-50">Connect another device</button>
              </div>
            </div>
            {snapshot.status === 'error' && <p role="alert" className="rounded-xl border border-rose-200 bg-rose-50 p-4 text-sm text-rose-800">{snapshot.errorMessage || 'Connection failed. Please try again.'}</p>}
            <p className="text-center text-xs text-slate-500">Advanced controls, tunnel details, device handoff and fleet tools remain available under Advanced.</p>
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

        {tab === 'test' && (
          <section className="max-w-5xl mx-auto w-full px-4 sm:px-6 py-8 space-y-6">
            <div>
              <p className="text-xs font-semibold tracking-[0.18em] uppercase text-cyan-500">Temporary verification workspace</p>
              <h1 className="mt-2 text-3xl font-semibold text-slate-50">Strata physical test centre</h1>
              <p className="mt-2 max-w-3xl text-sm text-slate-400">Run the automated software-side checks here, then use the guided physical checks on two real Android devices. Browser tests cannot prove radio bonding, Android VPN/TUN behaviour or real-device failover.</p>
            </div>
            <div className="rounded-2xl border border-slate-800 bg-[#0B1019] p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div><p className="font-semibold text-slate-100">Automated test pack</p><p className="mt-1 text-xs text-slate-400">Architecture self-test followed by hard-condition validation.</p></div>
                <button type="button" disabled={runningSelfTest || runningHardValidation} onClick={() => void handleRunPhysicalTestPack()} className="rounded-xl bg-cyan-400 px-5 py-3 text-sm font-semibold text-slate-950 disabled:opacity-50">{runningSelfTest || runningHardValidation ? 'Running tests…' : 'Run all automated tests'}</button>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="rounded-xl bg-slate-900 p-4"><p className="text-sm font-semibold text-slate-200">Architecture self-test</p><p className="mt-1 text-xs text-slate-400">{runningSelfTest ? 'Running' : selfTestResults.length ? `${selfTestResults.filter(x => x.passed).length}/${selfTestResults.length} passed` : 'Not run yet'}</p></div>
                <div className="rounded-xl bg-slate-900 p-4"><p className="text-sm font-semibold text-slate-200">Hard-condition validation</p><p className="mt-1 text-xs text-slate-400">{runningHardValidation ? 'Running' : hardValidationResults.length ? `${hardValidationResults.filter(x => x.passed).length}/${hardValidationResults.length} passed` : 'Not run yet'}</p></div>
              </div>
              {[...selfTestResults, ...hardValidationResults].length > 0 && <div className="space-y-2">{[...selfTestResults, ...hardValidationResults].map((r, i) => <div key={i} className="flex items-start justify-between gap-3 rounded-lg border border-slate-800 px-3 py-2 text-xs"><span className="text-slate-300">{r.name}</span><span className={r.passed ? 'text-emerald-400' : 'text-rose-400'}>{r.passed ? 'PASS' : 'FAIL'}{r.detail ? ` · ${r.detail}` : ''}</span></div>)}</div>}
            </div>
            <div className="rounded-2xl border border-amber-500/30 bg-amber-950/20 p-5 space-y-3">
              <h2 className="font-semibold text-amber-100">Physical checks — two real Android devices</h2>
              <p className="text-xs text-amber-200/70">These are manual evidence checkpoints. Mark them only after the stated behaviour is observed on hardware.</p>
              {['Device 1 and Device 2 identified; Android versions and build IDs recorded','Both devices discover and establish the intended Strata session','Real Wi-Fi and cellular path availability confirmed on Device 1','Transport continues after Wi-Fi interruption with cellular path retained','SemantLink receiver on Device 2 receives and validates the transmitted frames','Android VPN permission and TUN path confirmed where applicable','Recovery, final receiver acknowledgement and logs captured'].map((item) => <label key={item} className="flex items-start gap-3 text-sm text-slate-200"><input type="checkbox" className="mt-1 accent-cyan-400" /><span>{item}</span></label>)}
            </div>
            <div className="rounded-xl border border-slate-800 p-4 text-xs text-slate-400">Evidence rule: automated PASS results are software checks only. Physical verification remains pending until device logs and observed outcomes are recorded. No test here silently changes system permissions or radio settings.</div>
          </section>
        )}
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
