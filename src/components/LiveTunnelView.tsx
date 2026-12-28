import React, { useRef, useState } from 'react';
import {
  Download,
  FileUp,
  Mic,
  Power,
  RefreshCw,
  Send,
  Square,
  Upload,
} from 'lucide-react';
import { PATH_LABELS, PathSlot } from '../protocol/wire';
import {
  ClientSnapshot,
  RealSchedulerMode,
  StrataTransportClient,
  TransferProgress,
} from '../transport/StrataClient';

interface LiveTunnelViewProps {
  client: StrataTransportClient;
  snapshot: ClientSnapshot;
  scheduler: RealSchedulerMode;
  onSchedulerChange: (m: RealSchedulerMode) => void;
  fecBlockK: number;
  onFecBlockKChange: (k: number) => void;
  dropFaultTest: boolean;
  onDropFaultTestChange: (v: boolean) => void;
  activeTransfer: TransferProgress | null;
  onRunTransfer: (fileName: string, mimeType: string, bytes: Uint8Array, kind: 'file' | 'audio') => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatTime(ts: number): string {
  const d = new Date(ts);
  return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

export const LiveTunnelView: React.FC<LiveTunnelViewProps> = ({
  client,
  snapshot,
  scheduler,
  onSchedulerChange,
  fecBlockK,
  onFecBlockKChange,
  dropFaultTest,
  onDropFaultTestChange,
  activeTransfer,
  onRunTransfer,
}) => {
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const mediaRecorderRef = useRef<MediaRecorder | null>(null);
  const recordedChunksRef = useRef<Blob[]>([]);

  const [datagramInput, setDatagramInput] = useState('');
  const [mirrorDatagrams, setMirrorDatagrams] = useState(true);
  const [isRecording, setIsRecording] = useState(false);
  const [micError, setMicError] = useState<string | null>(null);
  const [audioPlaybackUrl, setAudioPlaybackUrl] = useState<string | null>(null);

  const slots: PathSlot[] = [PathSlot.WS_PRIMARY, PathSlot.HTTP_FETCH, PathSlot.WS_SECONDARY];

  const handleFileSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 12 * 1024 * 1024) {
      return;
    }
    const buf = new Uint8Array(await file.arrayBuffer());
    onRunTransfer(file.name, file.type || 'application/octet-stream', buf, 'file');
    e.target.value = '';
  };

  const handleGenerateCryptoPayload = (sizeMb: number) => {
    const totalBytes = sizeMb * 1024 * 1024;
    const bytes = new Uint8Array(totalBytes);
    // crypto.getRandomValues accepts max 65536 bytes per call
    for (let offset = 0; offset < totalBytes; offset += 65536) {
      const slice = bytes.subarray(offset, Math.min(totalBytes, offset + 65536));
      crypto.getRandomValues(slice);
    }
    onRunTransfer(`strata-payload-${sizeMb}mb.bin`, 'application/octet-stream', bytes, 'file');
  };

  const handleSendDatagram = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!datagramInput.trim()) return;
    const ok = await client.sendBondedDatagram(datagramInput, mirrorDatagrams);
    if (ok) setDatagramInput('');
  };

  const handleToggleRecording = async () => {
    setMicError(null);
    if (isRecording && mediaRecorderRef.current) {
      mediaRecorderRef.current.stop();
      setIsRecording(false);
      return;
    }

    const claim = client.claimVoiceRecordingPort();
    if (!claim.allowed) {
      setMicError(claim.reason);
      return;
    }

    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
      recordedChunksRef.current = [];
      const recorder = new MediaRecorder(stream);
      mediaRecorderRef.current = recorder;

      recorder.ondataavailable = (ev) => {
        if (ev.data.size > 0) recordedChunksRef.current.push(ev.data);
      };

      recorder.onstop = async () => {
        stream.getTracks().forEach((t) => t.stop());
        client.releaseVoiceRecordingPort();
        const blob = new Blob(recordedChunksRef.current, { type: recorder.mimeType || 'audio/webm' });
        if (blob.size === 0) return;
        const bytes = new Uint8Array(await blob.arrayBuffer());
        const ext = blob.type.includes('mp4') ? 'm4a' : 'webm';
        const fileName = `voice-clip-${Date.now()}.${ext}`;
        onRunTransfer(fileName, blob.type || 'audio/webm', bytes, 'audio');
      };

      recorder.start();
      setIsRecording(true);
    } catch {
      client.releaseVoiceRecordingPort();
      setMicError('Microphone access denied or unavailable in this browser context.');
    }
  };

  const serverStreams = snapshot.serverState?.streams ?? [];
  const latestAudioStream = serverStreams.find((s) => s.kind === 'audio' && s.downloadReady);

  const loadAudioPlayback = async (streamId: number, mimeType: string) => {
    try {
      const blob = await client.fetchReconstructedBlob(streamId, mimeType || 'audio/webm');
      if (!blob) return;
      if (audioPlaybackUrl) URL.revokeObjectURL(audioPlaybackUrl);
      setAudioPlaybackUrl(URL.createObjectURL(blob));
    } catch {
      // ignore
    }
  };

  const renderSparkline = (values: number[], color: string) => {
    if (values.length < 2) {
      return <div className="h-8 flex items-center text-[10px] font-mono text-slate-600">Probing RTT…</div>;
    }
    const maxV = Math.max(20, ...values);
    const minV = Math.min(...values);
    const span = Math.max(4, maxV - minV);
    const w = 180;
    const h = 32;
    const pts = values
      .map((v, i) => {
        const x = (i / (values.length - 1)) * w;
        const y = h - 4 - ((v - minV) / span) * (h - 8);
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
    return (
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-8 block">
        <polyline fill="none" stroke={color} strokeWidth="1.6" points={pts} />
      </svg>
    );
  };

  return (
    <div className="max-w-[1440px] mx-auto px-4 sm:px-6 py-5 space-y-5">
      {/* Real Session & Device Network Telemetry Bar */}
      <div className="bg-[#0B1019] border border-slate-800 rounded-md p-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400 mb-1">
              <span className={snapshot.status === 'connected' ? 'text-emerald-400' : 'text-amber-400'}>
                {snapshot.status === 'connected' ? '● Live Edge Concentrator' : '▲ Connecting…'}
              </span>
              <span aria-hidden="true">·</span>
              <span>64-bit CID: <strong className="text-cyan-400">{snapshot.cid || 'initializing'}</strong></span>
              <span aria-hidden="true">·</span>
              <span>
                Brain: <strong className="text-slate-100">{snapshot.brain.resourceHeadroom.availableTransportPaths}/3</strong> dispatchable (cwnd {snapshot.brain.resourceHeadroom.totalCwndShards})
              </span>
            </div>
            <h1 className="text-xl sm:text-2xl font-display font-semibold text-slate-50 tracking-tight">
              Real Multi-Path Transport Tunnel
            </h1>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs font-mono tabular-nums border-t lg:border-t-0 pt-3 lg:pt-0 border-slate-800">
            <div>
              <div className="text-slate-500 text-[11px]">Device Radio</div>
              <div className="text-slate-100 font-medium">
                {snapshot.deviceNet.online
                  ? `${snapshot.deviceNet.effectiveType.toUpperCase()}${
                      snapshot.deviceNet.downlinkMbps ? ` · ${snapshot.deviceNet.downlinkMbps} Mbps` : ''
                    }`
                  : '✖ Offline'}
              </div>
            </div>
            <div>
              <div className="text-slate-500 text-[11px]">Observed IPs</div>
              <div className="text-slate-100 font-medium">
                {snapshot.serverState?.observedIps.length ?? 1} bound to CID
              </div>
            </div>
            <div>
              <div className="text-slate-500 text-[11px]">FEC / Replays</div>
              <div className="text-emerald-400 font-medium">
                {snapshot.serverState?.totalFecRecovered ?? 0} rebuilt · {snapshot.brain.resourceHeadroom.replaysBlockedByServer} blocked
              </div>
            </div>
            <div>
              <div className="text-slate-500 text-[11px]">Total Bonded</div>
              <div className="text-cyan-400 font-medium">
                {formatBytes(snapshot.serverState?.totalBytes ?? 0)}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* 3 Real Concurrent Subflow Channels */}
      <div>
        <div className="flex items-center justify-between mb-2.5">
          <div className="flex items-center gap-2 text-xs">
            <h2 className="font-display font-semibold text-slate-200">Live Multi-Path Subflows</h2>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="text-slate-400">Real sockets bound to CID {snapshot.cid.slice(0, 8)} — sever any socket to test live failover</span>
          </div>
          <button
            type="button"
            onClick={() => void client.probeAllPaths()}
            className="inline-flex items-center gap-1.5 text-xs font-mono text-slate-400 hover:text-cyan-400 transition-colors cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Probe RTT
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {slots.map((slot) => {
            const p = snapshot.paths[slot];
            const meta = PATH_LABELS[slot];
            const srv = snapshot.serverState?.pathStats[slot];
            const accent = slot === 0 ? '#06B6D4' : slot === 1 ? '#3B82F6' : '#F59E0B';
            const stateLabel = p.manuallySevered
              ? '✖ Severed'
              : p.connected
              ? '● Connected'
              : '▲ Reconnecting';
            const stateTone = p.manuallySevered
              ? 'text-rose-400'
              : p.connected
              ? 'text-emerald-400'
              : 'text-amber-400';

            return (
              <div
                key={slot}
                className={`bg-[#0B1019] border rounded-md p-4 flex flex-col justify-between gap-3 ${
                  p.manuallySevered ? 'border-rose-500/40' : 'border-slate-800'
                }`}
              >
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="text-sm font-display font-semibold text-slate-100">{meta.name}</div>
                    <div className="flex items-center gap-2 text-[11px] font-mono text-slate-400 mt-0.5">
                      <span>{meta.transport}</span>
                      <span aria-hidden="true">·</span>
                      <span className={stateTone}>{stateLabel}</span>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => client.toggleSeverPath(slot)}
                    className={`inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-mono rounded border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      p.manuallySevered
                        ? 'bg-emerald-500/15 border-emerald-500/50 text-emerald-300 hover:bg-emerald-500/25'
                        : 'bg-slate-900 border-slate-700 text-slate-300 hover:border-rose-500/60 hover:text-rose-200'
                    }`}
                  >
                    <Power className="w-3.5 h-3.5" />
                    {p.manuallySevered ? 'Restore' : 'Sever Socket'}
                  </button>
                </div>

                {/* Real measured RTT & Jitter */}
                <div className="grid grid-cols-3 gap-2 font-mono tabular-nums pt-1">
                  <div>
                    <div className="text-[10px] text-slate-500">Measured RTT</div>
                    <div className="text-lg font-semibold text-slate-100">
                      {p.manuallySevered || p.rttMs === null ? '---' : `${p.rttMs.toFixed(1)}`}
                      <span className="text-[10px] text-slate-500 ml-0.5">ms</span>
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-500">Jitter</div>
                    <div className="text-lg font-semibold text-slate-200">
                      {p.manuallySevered || p.jitterMs === null ? '---' : `${p.jitterMs.toFixed(1)}`}
                      <span className="text-[10px] text-slate-500 ml-0.5">ms</span>
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-500">Rx Bytes</div>
                    <div className="text-sm font-semibold text-slate-200 pt-1">
                      {formatBytes(srv?.bytesReceived ?? p.bytesSent)}
                    </div>
                  </div>
                </div>

                {/* Real measured RTT sparkline */}
                <div className="bg-[#070A10] border border-slate-800/80 rounded px-2 py-1">
                  {renderSparkline(p.rttHistory, accent)}
                </div>

                <div className="flex items-center justify-between text-[11px] font-mono tabular-nums text-slate-500">
                  <span>
                    Frames: {srv?.framesReceived ?? p.framesSent} rx · cwnd{' '}
                    {snapshot.brain.ports.find((bp) => bp.portId === `path-${slot}`)?.cwndShards ?? 0}
                  </span>
                  <span>
                    {snapshot.brain.ports.find((bp) => bp.portId === `path-${slot}`)?.state === 'locked'
                      ? '✖ Brain Locked'
                      : `CRC Errors: ${srv?.crcErrors ?? 0}`}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Main Two-Column Real Operations Area: Bonded File/FEC Transfer + Live Datagrams/Voice */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        {/* Left 7 cols: Real Bonded File & Binary Payload Transfer */}
        <section className="lg:col-span-7 bg-[#0B1019] border border-slate-800 rounded-md p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-display font-semibold text-slate-100">
                Real Bonded File & Binary Transfer
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Splits real bytes into 16 KB STRA binary shards, computes real XOR-FEC parity, transmits across active sockets, and verifies bit-exact SHA-256 on the server.
              </p>
            </div>
            <button
              type="button"
              onClick={() => client.setAutopilotEnabled(!snapshot.autopilotEnabled)}
              className={`px-3 py-1.5 text-xs font-mono rounded border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                snapshot.autopilotEnabled
                  ? 'bg-emerald-500/15 border-emerald-500/50 text-emerald-300'
                  : 'bg-[#080C12] border-slate-700 text-slate-300 hover:border-slate-500'
              }`}
            >
              {snapshot.autopilotEnabled ? '● Auto Policy' : '▲ Manual Policy'}
            </button>
          </div>

          {/* Scheduler & Real FEC Policy Controls */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
            <div>
              <div className="text-xs text-slate-400 mb-1.5">Real Path Scheduler</div>
              <div className="grid grid-cols-3 gap-1 p-1 bg-[#070A10] border border-slate-800 rounded">
                {(
                  [
                    { id: 'stripe_fec', label: 'Stripe' },
                    { id: 'min_rtt_fec', label: 'Min-RTT' },
                    { id: 'mirror_redundant', label: 'Mirror 2x' },
                  ] as Array<{ id: RealSchedulerMode; label: string }>
                ).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => onSchedulerChange(item.id)}
                    className={`py-1.5 px-2 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer ${
                      scheduler === item.id
                        ? 'bg-cyan-500 text-slate-950 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {item.label}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <div className="text-xs text-slate-400 mb-1.5">XOR-FEC Block Size (k shards + 1 parity)</div>
              <div className="grid grid-cols-4 gap-1 p-1 bg-[#070A10] border border-slate-800 rounded">
                {[
                  { k: 0, label: 'Off' },
                  { k: 2, label: 'k=2' },
                  { k: 3, label: 'k=3' },
                  { k: 4, label: 'k=4' },
                ].map((opt) => (
                  <button
                    key={opt.k}
                    type="button"
                    onClick={() => onFecBlockKChange(opt.k)}
                    className={`py-1.5 px-2 text-xs font-mono rounded transition-colors whitespace-nowrap cursor-pointer ${
                      fecBlockK === opt.k
                        ? 'bg-slate-800 text-cyan-300 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Real Fault-Injection Proof Switch */}
          <label className="flex items-start justify-between gap-3 p-3 rounded bg-[#080C12] border border-slate-800/90 cursor-pointer">
            <div>
              <div className="text-xs font-medium text-slate-200">
                Real Packet-Loss Proof: Drop 1 real data shard per FEC block before TX
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                Withholds actual bytes from transmission. With FEC enabled, the server mathematically reconstructs every missing byte via XOR parity and still passes SHA-256 verification.
              </div>
            </div>
            <input
              type="checkbox"
              checked={dropFaultTest}
              onChange={(e) => onDropFaultTestChange(e.target.checked)}
              className="w-4 h-4 mt-0.5 accent-cyan-500 shrink-0 cursor-pointer"
            />
          </label>

          {/* Action Buttons */}
          <div className="flex flex-wrap items-center gap-2.5">
            <input
              ref={fileInputRef}
              type="file"
              onChange={handleFileSelected}
              className="hidden"
            />
            <button
              type="button"
              onClick={() => fileInputRef.current?.click()}
              disabled={activeTransfer?.status === 'uploading' || snapshot.status !== 'connected'}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <FileUp className="w-4 h-4" />
              Select File (up to 12 MB)
            </button>
            <button
              type="button"
              onClick={() => handleGenerateCryptoPayload(1)}
              disabled={activeTransfer?.status === 'uploading' || snapshot.status !== 'connected'}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-200 rounded hover:border-cyan-500/60 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              Send 1 MB Crypto Payload
            </button>
            <button
              type="button"
              onClick={() => handleGenerateCryptoPayload(4)}
              disabled={activeTransfer?.status === 'uploading' || snapshot.status !== 'connected'}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-200 rounded hover:border-cyan-500/60 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <Upload className="w-3.5 h-3.5" />
              Send 4 MB Crypto Payload
            </button>
          </div>

          {/* Active / Latest Transfer Verification Receipt */}
          {activeTransfer && (
            <div className="bg-[#080C12] border border-slate-800 rounded p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="text-sm font-medium text-slate-100 truncate">
                    {activeTransfer.fileName}{' '}
                    <span className="font-mono text-xs text-slate-400">
                      ({formatBytes(activeTransfer.totalBytes)})
                    </span>
                  </div>
                </div>
                <div className="font-mono text-xs">
                  {activeTransfer.status === 'uploading' && (
                    <span className="text-cyan-400">
                      Transmitting {activeTransfer.sentChunks}/{activeTransfer.totalChunks} shards…
                    </span>
                  )}
                  {activeTransfer.status === 'finalizing' && (
                    <span className="text-amber-400">Computing server SHA-256…</span>
                  )}
                  {activeTransfer.status === 'verified' && (
                    <span className="text-emerald-400 font-semibold">● SHA-256 Bit-Exact Verified</span>
                  )}
                  {activeTransfer.status === 'failed' && (
                    <span className="text-rose-400 font-semibold">✖ {activeTransfer.error || 'Transfer Failed'}</span>
                  )}
                </div>
              </div>

              {/* Progress Bar */}
              <div className="w-full h-1.5 bg-slate-900 rounded overflow-hidden">
                <div
                  className={`h-full transition-all duration-150 ${
                    activeTransfer.status === 'failed'
                      ? 'bg-rose-500'
                      : activeTransfer.status === 'verified'
                      ? 'bg-emerald-400'
                      : 'bg-cyan-400'
                  }`}
                  style={{
                    width: `${Math.round(
                      (activeTransfer.sentChunks / Math.max(1, activeTransfer.totalChunks)) * 100
                    )}%`,
                  }}
                />
              </div>

              {/* Cryptographic & Path Metrics */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono tabular-nums pt-1">
                <div>
                  <div className="text-[10px] text-slate-500">Real Throughput</div>
                  <div className="text-slate-100">
                    {activeTransfer.throughputMbps ? `${activeTransfer.throughputMbps} Mbps` : '---'}
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">Shards Withheld</div>
                  <div className="text-amber-400">{activeTransfer.intentionallyDroppedOnPath0}</div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">Server FEC Rebuilt</div>
                  <div className="text-emerald-400">{activeTransfer.fecRecoveredShards ?? 0}</div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500">Mirrors Deduped</div>
                  <div className="text-cyan-400">{activeTransfer.duplicatesIgnored ?? 0}</div>
                </div>
              </div>

              {activeTransfer.pathDistribution && (
                <div className="text-[11px] font-mono tabular-nums text-slate-400 pt-1 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2">
                  <span>
                    Server Rx Split: Path 0 ({activeTransfer.pathDistribution[0] || 0}) · Path 1 (
                    {activeTransfer.pathDistribution[1] || 0}) · Path 2 ({activeTransfer.pathDistribution[2] || 0})
                  </span>
                  <span className="flex items-center gap-3">
                    {activeTransfer.reconstructedBytes !== undefined && (
                      <span>
                        Reconstructed: {activeTransfer.reconstructedBytes.toLocaleString()} / {activeTransfer.totalBytes.toLocaleString()} B
                      </span>
                    )}
                    {activeTransfer.elapsedMs && <span>Elapsed: {activeTransfer.elapsedMs} ms</span>}
                  </span>
                </div>
              )}

              {activeTransfer.clientSha256 && (
                <div className="space-y-1 text-[11px] font-mono text-slate-400 bg-[#05070B] p-2.5 rounded border border-slate-800/70 overflow-x-auto">
                  <div>
                    <span className="text-slate-500">Client SHA-256: </span>
                    <span className="text-slate-200">{activeTransfer.clientSha256}</span>
                  </div>
                  {activeTransfer.serverSha256 && (
                    <div>
                      <span className="text-slate-500">Server SHA-256: </span>
                      <span
                        className={
                          activeTransfer.serverSha256 === activeTransfer.clientSha256
                            ? 'text-emerald-400'
                            : 'text-rose-400'
                        }
                      >
                        {activeTransfer.serverSha256}
                      </span>
                    </div>
                  )}
                </div>
              )}

              {activeTransfer.status === 'verified' && (
                <div className="flex items-center justify-end">
                  <button
                    type="button"
                    onClick={() => void client.downloadReconstructedFile(activeTransfer.streamId, activeTransfer.fileName)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-emerald-500/15 border border-emerald-500/50 text-emerald-300 rounded hover:bg-emerald-500/25 transition-colors cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download Server-Reconstructed File
                  </button>
                </div>
              )}
            </div>
          )}
        </section>

        {/* Right 5 cols: Real Bonded Live Datagrams, Real Voice Clip, & Event Log */}
        <section className="lg:col-span-5 space-y-4">
          {/* Real Bonded Datagrams & Voice Clip */}
          <div className="bg-[#0B1019] border border-slate-800 rounded-md p-4 space-y-3.5">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-display font-semibold text-slate-100">
                Real-Time Bonded Stream & Voice Test
              </h2>
              <label className="flex items-center gap-1.5 text-[11px] font-mono text-slate-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={mirrorDatagrams}
                  onChange={(e) => setMirrorDatagrams(e.target.checked)}
                  className="accent-cyan-500 cursor-pointer"
                />
                Mirror 2x paths
              </label>
            </div>

            <form onSubmit={handleSendDatagram} className="flex items-center gap-2">
              <input
                type="text"
                value={datagramInput}
                onChange={(e) => setDatagramInput(e.target.value)}
                placeholder="Send a live bonded binary datagram…"
                className="flex-1 min-w-0 bg-[#070A10] border border-slate-700 rounded px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
              <button
                type="submit"
                disabled={snapshot.status !== 'connected' || !datagramInput.trim()}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 transition-colors shrink-0 cursor-pointer"
              >
                <Send className="w-3.5 h-3.5" />
                Send
              </button>
            </form>

            {snapshot.queuedOutboxCount > 0 && (
              <div className="px-3 py-2 rounded bg-amber-500/10 border border-amber-500/40 text-xs font-mono text-amber-300">
                ▲ Outbox Queue: {snapshot.queuedOutboxCount} datagram(s) buffered locally — will auto-flush when any path reconnects.
              </div>
            )}

            {/* Real Mic Voice Clip over Bonded Transport */}
            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80">
              <button
                type="button"
                onClick={handleToggleRecording}
                disabled={snapshot.status !== 'connected'}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded border transition-colors cursor-pointer ${
                  isRecording
                    ? 'bg-rose-500/20 border-rose-500 text-rose-200'
                    : 'bg-[#080C12] border-slate-700 text-slate-200 hover:border-cyan-500/60'
                }`}
              >
                {isRecording ? <Square className="w-3.5 h-3.5 fill-current" /> : <Mic className="w-3.5 h-3.5" />}
                {isRecording ? 'Stop & Send Voice Clip via Bonded FEC' : 'Record Real Voice Clip'}
              </button>

              {latestAudioStream && (
                <button
                  type="button"
                  onClick={() => void loadAudioPlayback(latestAudioStream.streamId, latestAudioStream.mimeType)}
                  className="text-xs font-mono text-emerald-400 hover:text-emerald-300 cursor-pointer"
                >
                  Load Server-Rebuilt Audio
                </button>
              )}
            </div>

            {micError && <p className="text-[11px] text-rose-400">{micError}</p>}

            {audioPlaybackUrl && (
              <audio controls src={audioPlaybackUrl} className="w-full h-9" />
            )}

            {/* Received Bonded Datagrams from Concentrator */}
            <div className="bg-[#070A10] border border-slate-800/80 rounded p-2.5 max-h-40 overflow-y-auto space-y-1.5">
              {(snapshot.serverState?.datagrams.length ?? 0) === 0 ? (
                <div className="text-[11px] font-mono text-slate-500">
                  No datagrams yet. Send a message above or join this CID from your phone to exchange live frames.
                </div>
              ) : (
                snapshot.serverState!.datagrams.slice(0, 12).map((d) => (
                  <div
                    key={`${d.streamId}-${d.seq}`}
                    className="flex items-baseline justify-between gap-2 text-xs border-b border-slate-800/50 pb-1 last:border-0 last:pb-0"
                  >
                    <div className="min-w-0">
                      <span className="font-mono text-[10px] text-cyan-400 mr-2">#{d.seq}</span>
                      <span className="text-slate-200 break-words">{d.text}</span>
                    </div>
                    <span className="font-mono text-[10px] text-slate-500 whitespace-nowrap shrink-0">
                      P{d.pathSlot} · {d.clientIp}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Real Concentrator Event Trace */}
          <div className="bg-[#0B1019] border border-slate-800 rounded-md p-4">
            <div className="flex items-center justify-between mb-2">
              <h3 className="text-xs font-display font-semibold text-slate-200">
                Real Socket & Transport Log
              </h3>
              <span className="text-[11px] font-mono text-slate-500">Live events</span>
            </div>
            <div className="space-y-1.5 max-h-48 overflow-y-auto font-mono text-[11px] tabular-nums">
              {snapshot.liveEvents.map((ev) => (
                <div key={ev.id} className="flex items-baseline gap-2">
                  <span className="text-slate-600 shrink-0">{formatTime(ev.at)}</span>
                  <span
                    className={
                      ev.kind === 'fec'
                        ? 'text-emerald-400'
                        : ev.kind === 'transfer'
                        ? 'text-cyan-300'
                        : ev.kind === 'autopilot'
                        ? 'text-sky-300'
                        : ev.kind === 'net'
                        ? 'text-amber-300'
                        : 'text-slate-300'
                    }
                  >
                    {ev.text}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </section>
      </div>
    </div>
  );
};
