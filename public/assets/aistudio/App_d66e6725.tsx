import React, { useCallback, useEffect, useState } from 'react';
import type { BenchmarkRun, RFChannelConfig } from './types/codec';
import type {
  StrataBridgeMode,
  StrataBridgeStatus,
  StrataDispatchPolicy,
  StrataSelfTestResult,
} from './lib/strataBridgeTypes';
import { REFERENCE_BENCHMARKS, formatBytes } from './lib/rfPhysics';
import { VisualCodecLab } from './components/VisualCodecLab';
import { AudioCodecLab } from './components/AudioCodecLab';
import { SpectrumLab } from './components/SpectrumLab';
import { BenchmarkLog } from './components/BenchmarkLog';
import { StrataTransportPanel } from './components/StrataTransportPanel';

type ActiveSection = 'visual' | 'audio' | 'strata' | 'spectrum' | 'benchmarks';

const STORAGE_KEY = 'semantlink_benchmarks_v1';

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveSection>('visual');
  const [triggerNonce, setTriggerNonce] = useState<number>(0);

  const [rfConfig, setRfConfig] = useState<RFChannelConfig>({
    bandwidthKbps: 128,
    snrDb: 5,
    activeTowerUsers: 95,
    spectrumSliceMhz: 20,
    quantizationBits: 12,
  });

  const [liveSummary, setLiveSummary] = useState({
    rawBytes: 2764800,
    conventionalBytes: 152064,
    semanticBytes: 392,
    capacityMultiplier: 12.8,
    convLatencyMs: 9640,
    semLatencyMs: 33,
    label: 'Visual State Vector',
  });

  const [strataStatus, setStrataStatus] = useState<StrataBridgeStatus | null>(null);
  const [autoTransmitStrata, setAutoTransmitStrata] = useState<boolean>(true);
  const [adaptiveQuantSync, setAdaptiveQuantSync] = useState<boolean>(true);
  const [dispatchPolicy, setDispatchPolicy] = useState<StrataDispatchPolicy>('mirror');
  const [strataBusy, setStrataBusy] = useState<boolean>(false);
  const [strataError, setStrataError] = useState<string | null>(null);

  const [benchmarks, setBenchmarks] = useState<BenchmarkRun[]>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved) as BenchmarkRun[];
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // Ignore storage read errors
    }
    return REFERENCE_BENCHMARKS;
  });

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(benchmarks));
    } catch {
      // Ignore quota errors
    }
  }, [benchmarks]);

  const refreshStrataStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/strata-bridge/status');
      if (res.ok) {
        const data = (await res.json()) as StrataBridgeStatus;
        setStrataStatus(data);
      }
    } catch {
      // Ignore transient poll errors
    }
  }, []);

  useEffect(() => {
    refreshStrataStatus();
  }, [refreshStrataStatus]);

  // Adaptive quantization sync: when Strata Brain degrades (<=1 path), drop coordinate bits automatically
  useEffect(() => {
    if (!adaptiveQuantSync || !strataStatus?.connected) return;
    const recBits = strataStatus.recommendedQuantizationBits;
    setRfConfig((prev) =>
      prev.quantizationBits === recBits ? prev : { ...prev, quantizationBits: recBits }
    );
  }, [adaptiveQuantSync, strataStatus?.connected, strataStatus?.recommendedQuantizationBits]);

  const handleStrataConnect = useCallback(
    async (options: { mode: StrataBridgeMode; strataUrl?: string; cid?: string; token?: string }) => {
      setStrataBusy(true);
      setStrataError(null);
      try {
        const res = await fetch('/api/strata-bridge/connect', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(options),
        });
        const data = await res.json();
        if (!res.ok) {
          if (data.status) setStrataStatus(data.status as StrataBridgeStatus);
          throw new Error(data.error || `Connection failed (${res.status})`);
        }
        setStrataStatus(data as StrataBridgeStatus);
      } catch (err) {
        setStrataError(err instanceof Error ? err.message : 'Failed to connect to Strata.');
      } finally {
        setStrataBusy(false);
      }
    },
    []
  );

  const handleStrataDisconnect = useCallback(async () => {
    setStrataBusy(true);
    setStrataError(null);
    try {
      const res = await fetch('/api/strata-bridge/disconnect', { method: 'POST' });
      if (res.ok) {
        setStrataStatus((await res.json()) as StrataBridgeStatus);
      }
    } finally {
      setStrataBusy(false);
    }
  }, []);

  const handleToggleStrataPath = useCallback(async (slot: 0 | 1 | 2) => {
    setStrataBusy(true);
    setStrataError(null);
    try {
      const res = await fetch('/api/strata-bridge/path-toggle', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ slot }),
      });
      if (res.ok) {
        setStrataStatus((await res.json()) as StrataBridgeStatus);
      }
    } finally {
      setStrataBusy(false);
    }
  }, []);

  const handleRunStrataSelfTest = useCallback(async (): Promise<StrataSelfTestResult | null> => {
    setStrataBusy(true);
    setStrataError(null);
    try {
      const res = await fetch('/api/strata-bridge/self-test', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) {
        if (data.status) setStrataStatus(data.status as StrataBridgeStatus);
        throw new Error(data.error || `Self-test failed (${res.status})`);
      }
      const typed = data as StrataSelfTestResult;
      setStrataStatus(typed.status);
      return typed;
    } catch (err) {
      setStrataError(err instanceof Error ? err.message : 'Strata self-test failed.');
      return null;
    } finally {
      setStrataBusy(false);
    }
  }, []);

  // Automatically ship every real SL / SD / SA binary frame over Strata when auto-transmit is enabled
  const handleSemanticFrameEncoded = useCallback(
    async (payload: { binaryBase64: string; magic: 'SL' | 'SD' | 'SA'; streamSeq?: number }) => {
      if (!autoTransmitStrata || !strataStatus?.connected || strataStatus.activePathCount === 0) {
        return;
      }
      try {
        const res = await fetch('/api/strata-bridge/transmit', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            binaryBase64: payload.binaryBase64,
            envelope: 'crc32',
            policy: dispatchPolicy,
            streamSeq: payload.streamSeq,
          }),
        });
        const data = await res.json();
        if (res.ok && data.status) {
          setStrataStatus(data.status as StrataBridgeStatus);
          setStrataError(null);
        } else if (data.error) {
          setStrataError(String(data.error));
        }
      } catch {
        // Keep codec UI responsive even if remote Strata peer drops transiently
      }
    },
    [autoTransmitStrata, strataStatus?.connected, strataStatus?.activePathCount, dispatchPolicy]
  );

  const handleRecordBenchmark = useCallback(
    (entry: Omit<BenchmarkRun, 'id' | 'timestamp'>) => {
      const run: BenchmarkRun = {
        ...entry,
        id: `RUN-${Date.now().toString(36).toUpperCase().slice(-5)}`,
        timestamp: new Date().toLocaleTimeString([], {
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        }),
      };
      setBenchmarks((prev) => [run, ...prev]);
    },
    []
  );

  const handleClearCustom = useCallback(() => {
    setBenchmarks(REFERENCE_BENCHMARKS);
  }, []);

  const handlePrimaryAction = () => {
    if (activeTab === 'strata') {
      handleRunStrataSelfTest();
    } else if (activeTab === 'spectrum' || activeTab === 'benchmarks') {
      setActiveTab('visual');
      setTimeout(() => setTriggerNonce((n) => n + 1), 60);
    } else {
      setTriggerNonce((n) => n + 1);
    }
  };

  const navItems: { id: ActiveSection; label: string }[] = [
    { id: 'visual', label: 'Visual Codec' },
    { id: 'audio', label: 'Audio Codec' },
    { id: 'strata', label: 'Strata Link' },
    { id: 'spectrum', label: 'Spectrum Lab' },
    { id: 'benchmarks', label: 'Benchmarks' },
  ];

  const latestStrataFrame = strataStatus?.recentFrames?.[0];

  return (
    <div className="min-h-screen flex flex-col bg-[#f8fafc] text-slate-900">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-30 bg-white border-b border-slate-200">
        <div className="max-w-[1440px] mx-auto px-6 lg:px-8 h-14 flex items-center justify-between gap-8">
          {/* Zone 1: Single-line brand wordmark */}
          <a
            href="#top"
            onClick={(e) => {
              e.preventDefault();
              setActiveTab('visual');
            }}
            className="text-lg font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0"
          >
            SemantLink
          </a>

          {/* Zone 2: Clean single-line text nav links */}
          <nav
            aria-label="Primary workspace navigation"
            className="flex items-center gap-6 overflow-x-auto"
          >
            {navItems.map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`py-4 text-sm font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 ${
                    active
                      ? 'border-sky-700 text-slate-900'
                      : 'border-transparent text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {item.label}
                </button>
              );
            })}
          </nav>

          {/* Zone 3: 1 primary action */}
          <div className="flex items-center shrink-0">
            <button
              type="button"
              onClick={handlePrimaryAction}
              className="px-4 py-2 text-xs font-semibold text-white bg-sky-700 hover:bg-sky-800 rounded transition-colors whitespace-nowrap shrink-0"
            >
              {activeTab === 'strata' ? 'Run Strata E2E' : 'Run Transmission'}
            </button>
          </div>
        </div>
      </header>

      <main id="top" className="flex-1 max-w-[1440px] w-full mx-auto px-6 lg:px-8 py-6 space-y-6">
        {/* Focused Editorial Context & Quantitative Telemetry Strip */}
        <section className="space-y-5">
          <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
            <div className="space-y-1.5 max-w-2xl">
              <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 [text-wrap:balance]">
                Send meaning instead of raw bits.
              </h1>
              <p className="text-sm text-slate-600 leading-relaxed">
                Compress optical frames, temporal deltas, and field voice into sub-kilobyte mathematical descriptors
                over congested radio spectrum—then bond and deliver them over Strata multipath transport.
              </p>
            </div>
            <div className="text-xs font-mono text-slate-500 tabular-nums whitespace-nowrap">
              Active Slice: {rfConfig.spectrumSliceMhz} MHz · SNR {rfConfig.snrDb} dB · Strata{' '}
              {strataStatus?.connected ? `${strataStatus.activePathCount}/3 paths` : 'offline'}
            </div>
          </div>

          {/* Full-Width 4-Column Quantitative Telemetry Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 bg-white border border-slate-200 rounded-md divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
            <div className="p-4">
              <div className="text-xs text-slate-500">Wire Payload Reduction</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-2xl font-mono font-semibold tabular-nums text-slate-900">
                  {formatBytes(liveSummary.semanticBytes)}
                </span>
                <span className="text-xs font-mono text-slate-400">
                  from {formatBytes(liveSummary.rawBytes)}
                </span>
              </div>
              <div className="mt-1 text-xs font-mono text-teal-700 tabular-nums">
                {Math.round(liveSummary.conventionalBytes / Math.max(1, liveSummary.semanticBytes))}× smaller than
                conventional bitstream
              </div>
            </div>

            <div className="p-4">
              <div className="text-xs text-slate-500">Wireless Capacity Multiplier</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-2xl font-mono font-semibold tabular-nums text-sky-700">
                  {liveSummary.capacityMultiplier}×
                </span>
                <span className="text-xs font-mono text-slate-400">
                  in {rfConfig.spectrumSliceMhz} MHz
                </span>
              </div>
              <div className="mt-1 text-xs font-mono text-slate-500">
                Zero additional spectrum required
              </div>
            </div>

            <div className="p-4">
              <div className="text-xs text-slate-500">Radio Link Delivery Latency</div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-2xl font-mono font-semibold tabular-nums text-slate-900">
                  {liveSummary.semLatencyMs}
                </span>
                <span className="text-xs font-mono text-slate-400">ms</span>
              </div>
              <div className="mt-1 text-xs font-mono text-amber-700 tabular-nums">
                vs {liveSummary.convLatencyMs} ms conventional RF
              </div>
            </div>

            <div className="p-4">
              <div className="text-xs text-slate-500 flex items-center justify-between gap-2">
                <span>Codec &amp; Strata Transport</span>
                <button
                  type="button"
                  onClick={() => setActiveTab('strata')}
                  className="text-[11px] font-mono text-sky-700 hover:underline"
                >
                  {strataStatus?.connected
                    ? `${strataStatus.mode === 'remote' ? 'REMOTE' : 'LOCAL'} ${strataStatus.activePathCount}/3`
                    : 'CONFIGURE'}
                </button>
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-lg font-semibold text-slate-900 truncate">
                  {liveSummary.label}
                </span>
              </div>
              <div className="mt-1 text-xs font-mono text-slate-500 truncate">
                {latestStrataFrame
                  ? `Last STRA: ${latestStrataFrame.magic} ${latestStrataFrame.strataTotalWireBytes}B · ${latestStrataFrame.pathsUsed.length}p`
                  : `SL/SD/SA v2 · STRA 36B · ${rfConfig.quantizationBits}-bit`}
              </div>
            </div>
          </div>
        </section>

        {/* Active Workspace Module */}
        {activeTab === 'visual' && (
          <VisualCodecLab
            rfConfig={rfConfig}
            onChangeRf={setRfConfig}
            triggerNonce={triggerNonce}
            onRecordBenchmark={handleRecordBenchmark}
            onLiveMetricsChange={setLiveSummary}
            onSemanticFrameEncoded={handleSemanticFrameEncoded}
          />
        )}

        {activeTab === 'audio' && (
          <AudioCodecLab
            rfConfig={rfConfig}
            onChangeRf={setRfConfig}
            triggerNonce={triggerNonce}
            onRecordBenchmark={handleRecordBenchmark}
            onLiveMetricsChange={setLiveSummary}
            onSemanticFrameEncoded={handleSemanticFrameEncoded}
          />
        )}

        {activeTab === 'strata' && (
          <StrataTransportPanel
            status={strataStatus}
            autoTransmit={autoTransmitStrata}
            onChangeAutoTransmit={setAutoTransmitStrata}
            adaptiveQuantSync={adaptiveQuantSync}
            onChangeAdaptiveQuantSync={setAdaptiveQuantSync}
            dispatchPolicy={dispatchPolicy}
            onChangeDispatchPolicy={setDispatchPolicy}
            onRefreshStatus={refreshStrataStatus}
            onConnect={handleStrataConnect}
            onDisconnect={handleStrataDisconnect}
            onTogglePath={handleToggleStrataPath}
            onRunSelfTest={handleRunStrataSelfTest}
            busy={strataBusy}
            errorMsg={strataError}
          />
        )}

        {activeTab === 'spectrum' && (
          <SpectrumLab rfConfig={rfConfig} onChangeRf={setRfConfig} />
        )}

        {activeTab === 'benchmarks' && (
          <BenchmarkLog runs={benchmarks} onClearCustom={handleClearCustom} />
        )}
      </main>

      <footer className="border-t border-slate-200 bg-white mt-10">
        <div className="max-w-[1440px] mx-auto px-6 lg:px-8 py-4 flex flex-wrap items-center justify-between gap-4 text-xs text-slate-500">
          <span>SemantLink · Semantic &amp; AI-Native Wireless Compression Workbench</span>
          <div className="flex items-center gap-4">
            <button
              type="button"
              onClick={() => setActiveTab('visual')}
              className="hover:text-slate-900"
            >
              Visual Codec
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('audio')}
              className="hover:text-slate-900"
            >
              Audio Codec
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('strata')}
              className="hover:text-slate-900"
            >
              Strata Link
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('spectrum')}
              className="hover:text-slate-900"
            >
              Spectrum Lab
            </button>
            <button
              type="button"
              onClick={() => setActiveTab('benchmarks')}
              className="hover:text-slate-900"
            >
              Benchmarks
            </button>
          </div>
        </div>
      </footer>
    </div>
  );
}
