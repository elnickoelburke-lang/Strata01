import React, { useState } from 'react';
import { Lock, Play, Power, RefreshCw, ShieldAlert, Unlock } from 'lucide-react';
import { PortLifecycleState } from '../brain/CentralBrain';
import {
  ArchitectureComponentNode,
  ComponentHealth,
  SelfTestCheckResult,
} from '../protocol/introspection';
import { PathSlot } from '../protocol/wire';
import { ClientSnapshot, StrataTransportClient } from '../transport/StrataClient';

interface SystemSelfModelViewProps {
  client: StrataTransportClient;
  snapshot: ClientSnapshot;
  selfTestResults: SelfTestCheckResult[];
  runningSelfTest: boolean;
  onRunSelfTest: () => void;
  hardValidationResults: SelfTestCheckResult[];
  runningHardValidation: boolean;
  onRunHardValidation: () => void;
}

function healthStyle(h: ComponentHealth): { label: string; tone: string; border: string } {
  if (h === 'operational') {
    return { label: '● Operational', tone: 'text-emerald-400', border: 'border-slate-800' };
  }
  if (h === 'constrained') {
    return { label: '▲ Constrained', tone: 'text-amber-400', border: 'border-amber-500/40' };
  }
  if (h === 'degraded') {
    return { label: '▲ Degraded', tone: 'text-amber-400', border: 'border-amber-500/50' };
  }
  return { label: '✖ Unavailable', tone: 'text-rose-400', border: 'border-rose-500/50' };
}

function portStateStyle(s: PortLifecycleState): { label: string; tone: string } {
  if (s === 'available') return { label: '● Available', tone: 'text-emerald-400' };
  if (s === 'occupied') return { label: '● Occupied', tone: 'text-cyan-400' };
  if (s === 'reserved') return { label: '■ Reserved', tone: 'text-sky-400' };
  if (s === 'locked') return { label: '✖ Locked', tone: 'text-amber-400' };
  return { label: '✖ Offline', tone: 'text-rose-400' };
}

export const SystemSelfModelView: React.FC<SystemSelfModelViewProps> = ({
  client,
  snapshot,
  selfTestResults,
  runningSelfTest,
  onRunSelfTest,
  hardValidationResults,
  runningHardValidation,
  onRunHardValidation,
}) => {
  const model = snapshot.selfModel;
  const brain = snapshot.brain;
  const [selectedId, setSelectedId] = useState<string>('central-brain');

  const selected: ArchitectureComponentNode =
    model.components.find((c) => c.id === selectedId) ?? model.components[0];

  const clientNodes = model.components.filter((c) => c.side === 'client');
  const transportNodes = model.components.filter((c) => c.side === 'transport');
  const serverNodes = model.components.filter((c) => c.side === 'server');

  const upstreamNodes = model.components.filter((c) => c.connectsTo.includes(selected.id));
  const downstreamNodes = model.components.filter((c) => selected.connectsTo.includes(c.id));

  const caps = model.browserCapabilities;
  const srv = model.serverIntrospection;

  const pathSlotForComponent = (id: string): PathSlot | null => {
    if (id === 'path-0') return PathSlot.WS_PRIMARY;
    if (id === 'path-1') return PathSlot.HTTP_FETCH;
    if (id === 'path-2') return PathSlot.WS_SECONDARY;
    return null;
  };

  const renderColumn = (title: string, subtitle: string, nodes: ArchitectureComponentNode[]) => (
    <div className="space-y-2.5">
      <div>
        <div className="text-xs font-display font-semibold text-slate-200">{title}</div>
        <div className="text-[11px] font-mono text-slate-500">{subtitle}</div>
      </div>
      <div className="space-y-2">
        {nodes.map((node) => {
          const hs = healthStyle(node.health);
          const isSelected = node.id === selected.id;
          const isLinked =
            selected.connectsTo.includes(node.id) || node.connectsTo.includes(selected.id);
          return (
            <button
              key={node.id}
              type="button"
              onClick={() => setSelectedId(node.id)}
              className={`w-full text-left p-3 rounded border transition-colors cursor-pointer ${
                isSelected
                  ? 'bg-[#101A29] border-cyan-400'
                  : isLinked
                  ? 'bg-[#0D1420] border-cyan-500/40 hover:border-cyan-400/70'
                  : `bg-[#080C12] ${hs.border} hover:border-slate-600`
              }`}
            >
              <div className="flex items-center justify-between gap-2 mb-1">
                <span className="text-xs font-medium text-slate-100 truncate">{node.name}</span>
                <span className={`font-mono text-[10px] whitespace-nowrap shrink-0 ${hs.tone}`}>
                  {hs.label}
                </span>
              </div>
              <div className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-slate-400">
                <span className="truncate">{node.liveMetric}</span>
                {isLinked && !isSelected && (
                  <span className="text-cyan-400 text-[10px] shrink-0">
                    {selected.connectsTo.includes(node.id) ? '→ downstream' : '← upstream'}
                  </span>
                )}
              </div>
            </button>
          );
        })}
      </div>
    </div>
  );

  const selectedPathSlot = pathSlotForComponent(selected.id);

  return (
    <div className="max-w-[1440px] mx-auto px-4 sm:px-6 py-6 space-y-6">
      {/* Header & Verification Triggers */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div className="max-w-3xl">
          <p className="text-xs font-mono text-cyan-400 mb-1">Central Application Brain &amp; Live Self-Model</p>
          <h1 className="text-2xl sm:text-3xl font-display font-semibold text-slate-50 tracking-tight">
            Unified Resource Orchestration &amp; 10-Point Proof Suite
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Single authoritative control plane coordinating transport sockets, port locks, capability assignments,
            congestion windows, concentrator RAM headroom, and conflict prevention — backed by live tests against the running server.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={() => client.setAutopilotEnabled(!snapshot.autopilotEnabled)}
            className={`px-3 py-2 text-xs font-medium rounded border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              snapshot.autopilotEnabled
                ? 'bg-emerald-500/15 border-emerald-500/50 text-emerald-300'
                : 'bg-[#0B1019] border-slate-700 text-slate-300 hover:border-slate-500'
            }`}
          >
            {snapshot.autopilotEnabled ? '● Auto Policy: On' : '▲ Auto Policy: Manual'}
          </button>

          <button
            type="button"
            onClick={() => void client.refreshServerIntrospection()}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#0B1019] border border-slate-700 text-slate-300 rounded hover:border-slate-500 transition-colors cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Sync
          </button>

          <button
            type="button"
            onClick={onRunSelfTest}
            disabled={runningSelfTest || runningHardValidation}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#0B1019] border border-slate-700 text-slate-200 rounded hover:border-cyan-500/60 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            {runningSelfTest ? 'Checking…' : '5-Part Quick Check'}
          </button>

          <button
            type="button"
            onClick={onRunHardValidation}
            disabled={runningHardValidation || runningSelfTest || snapshot.status !== 'connected'}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="w-3.5 h-3.5 fill-current" />
            {runningHardValidation
              ? `Proving (${hardValidationResults.length}/10)…`
              : 'Run 10-Point Proof Suite'}
          </button>
        </div>
      </div>

      {/* 10-Point Hard-Conditions Live Validation Suite Results */}
      {hardValidationResults.length > 0 && (
        <div className="bg-[#0B1019] border border-cyan-500/40 rounded-md overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-display font-semibold text-slate-100">
                10-Point Hard-Conditions Live Transport Proof
              </h2>
              <p className="text-[11px] font-mono text-slate-400">
                Executed live over real WebSocket &amp; HTTP sockets against server.ts (failover, out-of-order, mirror dedup, CRC-32, anti-replay 409, FEC ceiling, session isolation, 2 MB RSS)
              </p>
            </div>
            <span className="text-xs font-mono tabular-nums text-emerald-400">
              {hardValidationResults.filter((r) => r.passed).length}/{hardValidationResults.length} passed
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                  <th className="py-2 px-4 font-medium">Hard-Condition Test</th>
                  <th className="py-2 px-3 font-medium">Result</th>
                  <th className="py-2 px-3 font-medium text-right">Duration</th>
                  <th className="py-2 px-4 font-medium">Empirical Server Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {hardValidationResults.map((r) => (
                  <tr key={r.id}>
                    <td className="py-2.5 px-4 font-medium text-slate-100 whitespace-nowrap">{r.name}</td>
                    <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                      {r.passed ? (
                        <span className="text-emerald-400">● Pass</span>
                      ) : (
                        <span className="text-rose-400">✖ Fail</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right text-slate-400 whitespace-nowrap">
                      {r.durationMs.toFixed(1)} ms
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-300">{r.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Central Application Brain: Live Port Occupancy, Concurrency Rules & Conflict Arbiter */}
      <div className="bg-[#0B1019] border border-slate-800 rounded-md overflow-hidden">
        <div className="px-4 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400 mb-0.5">
              <span className={brain.syncedWithConcentrator ? 'text-emerald-400' : 'text-amber-400'}>
                {brain.syncedWithConcentrator ? '● Bi-Directional Concentrator Sync' : '▲ Syncing Concentrator'}
              </span>
              <span aria-hidden="true">·</span>
              <span>Mode: <strong className="text-slate-100">{brain.operationalMode}</strong></span>
              <span aria-hidden="true">·</span>
              <span>Total cwnd: <strong className="text-cyan-400">{brain.resourceHeadroom.totalCwndShards} shards</strong></span>
              <span aria-hidden="true">·</span>
              <span>Replays Blocked: <strong className="text-emerald-400">{brain.resourceHeadroom.replaysBlockedByServer}</strong></span>
            </div>
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Central Brain · Port Occupancy, Capability Assignment &amp; Conflict Prevention
            </h2>
          </div>

          <button
            type="button"
            onClick={() => client.testBrainConflictArbitration()}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono bg-[#080C12] border border-slate-700 text-slate-200 rounded hover:border-amber-500/60 hover:text-amber-200 transition-colors cursor-pointer"
          >
            <ShieldAlert className="w-3.5 h-3.5" />
            Test Conflict Prevention
          </button>
        </div>

        {/* Live Port Registry Table */}
        <div className="overflow-x-auto border-b border-slate-800">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400 bg-[#080C12]">
                <th className="py-2 px-4 font-medium">Logical / Hardware Port</th>
                <th className="py-2 px-3 font-medium">Port State</th>
                <th className="py-2 px-3 font-medium">Assigned Capability</th>
                <th className="py-2 px-3 font-medium">Active Operation / Telemetry</th>
                <th className="py-2 px-3 font-medium text-right">cwnd / Load</th>
                <th className="py-2 px-4 font-medium text-right">Brain Lock</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 text-xs">
              {brain.ports.map((port) => {
                const st = portStateStyle(port.state);
                const canLock = port.kind === 'transport-socket' || port.kind === 'hardware-io';
                const isLocked = port.state === 'locked';
                return (
                  <tr key={port.portId} className="hover:bg-[#0D131F]/70">
                    <td className="py-2.5 px-4 font-medium text-slate-100 whitespace-nowrap">
                      {port.label}
                    </td>
                    <td className={`py-2.5 px-3 font-mono whitespace-nowrap ${st.tone}`}>
                      {st.label}
                    </td>
                    <td className="py-2.5 px-3 text-slate-300">
                      {port.reservedFor ? `${port.assignedCapability} (Reserved)` : port.assignedCapability}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] text-slate-400">
                      {port.activeOperation ? (
                        <span className="text-cyan-300">{port.activeOperation}</span>
                      ) : (
                        port.detail
                      )}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right text-slate-300 whitespace-nowrap">
                      {port.inFlightShards}/{port.cwndShards}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      {canLock ? (
                        <button
                          type="button"
                          onClick={() => client.togglePortLock(port.portId)}
                          className={`inline-flex items-center gap-1 px-2 py-1 text-[11px] font-mono rounded border transition-colors cursor-pointer ${
                            isLocked
                              ? 'bg-amber-500/15 border-amber-500/50 text-amber-300'
                              : 'bg-[#080C12] border-slate-700 text-slate-300 hover:border-amber-500/50'
                          }`}
                        >
                          {isLocked ? <Unlock className="w-3 h-3" /> : <Lock className="w-3 h-3" />}
                          {isLocked ? 'Unlock' : 'Lock'}
                        </button>
                      ) : (
                        <span className="font-mono text-[11px] text-slate-600">Server-bound</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Concurrency Rules + Live Arbitration Log */}
        <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
          <div className="lg:col-span-6 p-4 space-y-2.5">
            <div className="text-xs font-display font-semibold text-slate-200">
              Enforced Concurrency &amp; Conflict Matrix
            </div>
            <div className="space-y-2">
              {brain.concurrencyMatrix.map((c) => (
                <div key={c.pair} className="p-2.5 rounded bg-[#080C12] border border-slate-800/80 text-xs">
                  <div className="flex items-center justify-between gap-2 mb-0.5">
                    <span className="font-medium text-slate-200">{c.pair}</span>
                    <span
                      className={`font-mono text-[10px] whitespace-nowrap ${
                        c.mode === 'concurrent'
                          ? 'text-emerald-400'
                          : c.mode === 'adapted'
                          ? 'text-cyan-400'
                          : 'text-rose-400'
                      }`}
                    >
                      {c.mode === 'concurrent'
                        ? '● Concurrent'
                        : c.mode === 'adapted'
                        ? '▲ Adapted'
                        : '✖ Conflict Blocked'}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">{c.rule}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="lg:col-span-6 p-4 space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-xs font-display font-semibold text-slate-200">
                Live Admission &amp; Conflict Arbitration Log
              </span>
              <span className="text-[11px] font-mono tabular-nums text-slate-500">
                {brain.arbitrationLog.length} decisions
              </span>
            </div>
            {brain.arbitrationLog.length === 0 ? (
              <div className="p-3 rounded bg-[#080C12] border border-slate-800/80 text-xs text-slate-400">
                No admission decisions logged yet. Click <strong className="text-slate-200">Test Conflict Prevention</strong> above,
                lock a port, or launch a bonded transfer to observe live pre-execution arbitration.
              </div>
            ) : (
              <div className="space-y-2 max-h-60 overflow-y-auto">
                {brain.arbitrationLog.map((d) => (
                  <div key={d.id} className="p-2.5 rounded bg-[#080C12] border border-slate-800/80 text-xs space-y-0.5">
                    <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                      <span
                        className={
                          d.outcome === 'blocked'
                            ? 'text-rose-400'
                            : d.outcome === 'adapted'
                            ? 'text-amber-400'
                            : 'text-emerald-400'
                        }
                      >
                        {d.outcome === 'blocked'
                          ? '✖ BLOCKED'
                          : d.outcome === 'adapted'
                          ? '▲ ADAPTED'
                          : '● GRANTED'}{' '}
                        · {d.requestedOp}
                      </span>
                      <span className="text-slate-500 shrink-0">
                        {new Date(d.at).toLocaleTimeString([], { hour12: false })}
                      </span>
                    </div>
                    <div className="text-slate-300">{d.reason}</div>
                    {d.portsInvolved.length > 0 && (
                      <div className="text-[10px] font-mono text-slate-500">
                        Ports: {d.portsInvolved.join(', ')}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Live 3-Tier Interactive Component Topology + Component Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-7 bg-[#0B1019] border border-slate-800 rounded-md p-4">
          <div className="flex items-center justify-between mb-4 pb-2.5 border-b border-slate-800/80">
            <span className="text-xs font-display font-semibold text-slate-200">
              Live Component Dependency Graph
            </span>
            <span className="text-[11px] font-mono text-slate-500">
              Click any node to inspect upstream/downstream links &amp; boundaries
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {renderColumn('01. Brain & Client Runtime', 'CentralBrain + WebCrypto', clientNodes)}
            {renderColumn('02. Live Subflows', 'WS & HTTP/2 Sockets', transportNodes)}
            {renderColumn('03. Edge Concentrator', srv ? `Node ${srv.nodeVersion}` : 'server.ts', serverNodes)}
          </div>
        </div>

        <div className="xl:col-span-5 bg-[#0B1019] border border-slate-800 rounded-md p-5 space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div>
              <div className="flex items-center gap-2 text-[11px] font-mono text-slate-400 mb-1">
                <span className="text-cyan-400">{selected.moduleRef}</span>
                <span aria-hidden="true">·</span>
                <span className={healthStyle(selected.health).tone}>
                  {healthStyle(selected.health).label}
                </span>
              </div>
              <h2 className="text-lg font-display font-semibold text-slate-50">{selected.name}</h2>
              <p className="text-xs text-slate-300 mt-1">{selected.healthReason}</p>
            </div>

            {selectedPathSlot !== null && (
              <button
                type="button"
                onClick={() => client.toggleSeverPath(selectedPathSlot)}
                className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-mono rounded border shrink-0 cursor-pointer ${
                  snapshot.paths[selectedPathSlot].manuallySevered
                    ? 'bg-emerald-500/15 border-emerald-500/50 text-emerald-300'
                    : 'bg-slate-900 border-slate-700 text-slate-200 hover:border-rose-500/60'
                }`}
              >
                <Power className="w-3.5 h-3.5" />
                {snapshot.paths[selectedPathSlot].manuallySevered ? 'Restore' : 'Sever'}
              </button>
            )}
          </div>

          <div className="grid grid-cols-2 gap-3 pt-3 border-t border-slate-800/80 text-xs">
            <div>
              <div className="text-[11px] font-mono text-slate-500 mb-1.5">Upstream Inputs</div>
              {upstreamNodes.length === 0 ? (
                <div className="text-slate-500 font-mono text-[11px]">Entry point</div>
              ) : (
                <div className="space-y-1">
                  {upstreamNodes.map((u) => (
                    <button
                      key={u.id}
                      type="button"
                      onClick={() => setSelectedId(u.id)}
                      className="block text-left text-cyan-300 hover:text-cyan-200 font-mono text-[11px] cursor-pointer"
                    >
                      ← {u.name}
                    </button>
                  ))}
                </div>
              )}
            </div>
            <div>
              <div className="text-[11px] font-mono text-slate-500 mb-1.5">Downstream Outputs</div>
              {downstreamNodes.length === 0 ? (
                <div className="text-slate-500 font-mono text-[11px]">Terminal sink</div>
              ) : (
                <div className="space-y-1">
                  {downstreamNodes.map((d) => (
                    <button
                      key={d.id}
                      type="button"
                      onClick={() => setSelectedId(d.id)}
                      className="block text-left text-cyan-300 hover:text-cyan-200 font-mono text-[11px] cursor-pointer"
                    >
                      → {d.name}
                    </button>
                  ))}
                </div>
              )}
            </div>
          </div>

          <div className="pt-3 border-t border-slate-800/80">
            <div className="text-[11px] font-mono text-emerald-400 mb-1.5">Verified Capabilities</div>
            <ul className="space-y-1.5 text-xs text-slate-300">
              {selected.capabilities.map((cap) => (
                <li key={cap} className="leading-snug">
                  • {cap}
                </li>
              ))}
            </ul>
          </div>

          <div className="pt-3 border-t border-slate-800/80">
            <div className="text-[11px] font-mono text-amber-400 mb-1.5">Explicit Architectural Limitations</div>
            <ul className="space-y-1.5 text-xs text-slate-300">
              {selected.limitations.map((lim) => (
                <li key={lim} className="leading-snug">
                  • {lim}
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>

      {/* Live 5-Part Quick Self-Test Results */}
      {selfTestResults.length > 0 && (
        <div className="bg-[#0B1019] border border-slate-800 rounded-md overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-display font-semibold text-slate-100">
              5-Part Quick Architecture Self-Test
            </h2>
            <span className="text-xs font-mono tabular-nums text-emerald-400">
              {selfTestResults.filter((r) => r.passed).length}/{selfTestResults.length} checks passed
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                  <th className="py-2 px-4 font-medium">Diagnostic Check</th>
                  <th className="py-2 px-3 font-medium">Outcome</th>
                  <th className="py-2 px-3 font-medium text-right">Time</th>
                  <th className="py-2 px-4 font-medium">Empirical Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {selfTestResults.map((r) => (
                  <tr key={r.id}>
                    <td className="py-2.5 px-4 font-medium text-slate-200">{r.name}</td>
                    <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                      {r.passed ? (
                        <span className="text-emerald-400">● Pass</span>
                      ) : (
                        <span className="text-rose-400">✖ Fail</span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right text-slate-400">
                      {r.durationMs.toFixed(1)} ms
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-300">{r.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Bottom 2-Column Row: Active Constraints + Autonomous Policy Adaptation Log */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-6 space-y-4">
          <div className="bg-[#0B1019] border border-slate-800 rounded-md p-4 space-y-3">
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Active Constraints &amp; Known Boundaries
            </h2>
            <div className="space-y-2.5">
              {model.activeConstraints.map((c) => (
                <div key={c.id} className="p-3 rounded bg-[#080C12] border border-slate-800/90 space-y-1">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-100">{c.title}</span>
                    <span
                      className={`font-mono text-[10px] whitespace-nowrap ${
                        c.severity === 'warning'
                          ? 'text-amber-400'
                          : c.severity === 'boundary'
                          ? 'text-cyan-400'
                          : 'text-slate-400'
                      }`}
                    >
                      {c.severity === 'warning'
                        ? '▲ Runtime Constraint'
                        : c.severity === 'boundary'
                        ? '■ Platform Boundary'
                        : '● Info'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400">{c.reason}</p>
                  <p className="text-[11px] font-mono text-slate-300 pt-0.5">
                    Enforced: {c.enforcedBehavior}
                  </p>
                </div>
              ))}
            </div>
          </div>

          <div className="bg-[#0B1019] border border-slate-800 rounded-md p-4 space-y-3">
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Security Posture &amp; Live Host Audit
            </h2>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs font-mono tabular-nums">
              <div className="bg-[#080C12] border border-slate-800/90 rounded p-3 space-y-1.5">
                <div className="text-[11px] text-slate-400 font-sans font-medium mb-1">Security &amp; Permissions</div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Session Bearer Auth</span>
                  <span className={brain.securityPosture.sessionAuthenticated ? 'text-emerald-400' : 'text-amber-400'}>
                    {brain.securityPosture.sessionAuthenticated ? 'Verified' : 'Pending'}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">WS Auth Handshake</span>
                  <span className="text-emerald-400">In-Band JSON</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Anti-Replay Guard</span>
                  <span className="text-emerald-400">HTTP 409 Active</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">WebCrypto SHA-256</span>
                  <span className={caps.webCryptoSha256 ? 'text-emerald-400' : 'text-rose-400'}>
                    {caps.webCryptoSha256 ? 'Yes' : 'No'}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">OS Raw NIC Pinning</span>
                  <span className="text-amber-400">Blocked (Sandbox)</span>
                </div>
              </div>

              <div className="bg-[#080C12] border border-slate-800/90 rounded p-3 space-y-1.5">
                <div className="text-[11px] text-slate-400 font-sans font-medium mb-1">Edge Concentrator Host</div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Runtime</span>
                  <span className="text-slate-200">{srv ? `${srv.nodeVersion} (${srv.arch})` : '---'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Memory (RSS / Heap)</span>
                  <span className="text-slate-200">
                    {srv ? `${srv.memoryRssMb} / ${srv.heapUsedMb} MB` : '---'}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Host NIC Entries</span>
                  <span className="text-slate-200">{srv ? srv.networkInterfaces.length : '---'}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Transfer Cap</span>
                  <span className="text-slate-200">
                    {srv ? `${Math.round(srv.maxTransferBytes / (1024 * 1024))} MB RAM` : '---'}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Active Sessions</span>
                  <span className="text-cyan-400">
                    {srv ? `${srv.activeSessions} / ${srv.maxSessions}` : '---'}
                  </span>
                </div>
              </div>
            </div>
          </div>
        </div>

        <div className="lg:col-span-6 space-y-4">
          <div className="bg-[#0B1019] border border-slate-800 rounded-md p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-display font-semibold text-slate-100">
                Central Brain · Autonomous Policy Log
              </h2>
              <span className="text-[11px] font-mono text-slate-400">
                Active: {snapshot.scheduler} · k={snapshot.fecBlockK}
              </span>
            </div>

            {model.decisions.length === 0 ? (
              <div className="p-3 rounded bg-[#080C12] border border-slate-800/80 text-xs text-slate-400">
                All 3 subflows are nominal. Lock or sever any port above to watch the Central Brain
                detect the topological shift and rewrite scheduler/FEC settings in real time.
              </div>
            ) : (
              <div className="space-y-2 max-h-72 overflow-y-auto">
                {model.decisions.map((d) => (
                  <div
                    key={d.id}
                    className="p-3 rounded bg-[#080C12] border border-slate-800/90 space-y-1 text-xs"
                  >
                    <div className="flex items-center justify-between gap-2 font-mono text-[11px]">
                      <span className="text-cyan-400">{d.trigger}</span>
                      <span className="text-slate-500">
                        {new Date(d.at).toLocaleTimeString([], { hour12: false })}
                      </span>
                    </div>
                    <div className="text-slate-300">{d.actionTaken}</div>
                    <div className="text-[11px] font-mono text-slate-500">
                      Constraint: {d.constraintEvaluated}
                    </div>
                    <div className="text-[11px] font-mono text-emerald-400">
                      {d.schedulerBefore} (k={d.fecKBefore}) → {d.schedulerAfter} (k={d.fecKAfter})
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {srv && (
            <div className="bg-[#0B1019] border border-slate-800 rounded-md p-4 space-y-2.5">
              <h2 className="text-sm font-display font-semibold text-slate-100">
                Server-Reported Protocol &amp; Host Limitations
              </h2>
              <div className="space-y-2">
                {srv.limitations.map((lim) => (
                  <div key={lim.id} className="p-3 rounded bg-[#080C12] border border-slate-800/90 text-xs space-y-1">
                    <div className="font-mono text-[11px] text-amber-400">{lim.scope}</div>
                    <div className="text-slate-200">{lim.constraint}</div>
                    <div className="text-slate-400">Mitigation: {lim.mitigation}</div>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
