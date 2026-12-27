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

type AppTab = 'tunnel' | 'self-model' | 'handoff' | 'native' | 'fleet';

const TABS: Array<{ id: AppTab; label: string }> = [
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

  const [tab, setTab] = useState<AppTab>('tunnel');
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
