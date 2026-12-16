import React, { useState } from 'react';
import { Check, Copy, Link2 } from 'lucide-react';
import { ClientSnapshot, StrataTransportClient } from '../transport/StrataClient';

interface PhoneHandoffViewProps {
  client: StrataTransportClient;
  snapshot: ClientSnapshot;
}

export const PhoneHandoffView: React.FC<PhoneHandoffViewProps> = ({ client, snapshot }) => {
  const [joinCid, setJoinCid] = useState('');
  const [joinToken, setJoinToken] = useState('');
  const [joinError, setJoinError] = useState<string | null>(null);
  const [joining, setJoining] = useState(false);
  const [copiedField, setCopiedField] = useState<'cid' | 'token' | null>(null);

  const copyText = async (text: string, field: 'cid' | 'token') => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedField(field);
      setTimeout(() => setCopiedField(null), 1600);
    } catch {
      // ignore
    }
  };

  const handleJoin = async (e: React.FormEvent) => {
    e.preventDefault();
    setJoinError(null);
    if (!joinCid.trim() || !joinToken.trim()) return;
    setJoining(true);
    try {
      await client.connect({ cid: joinCid.trim(), token: joinToken.trim() });
      setJoinCid('');
      setJoinToken('');
    } catch (err) {
      setJoinError(err instanceof Error ? err.message : 'Failed to join session');
    } finally {
      setJoining(false);
    }
  };

  const observedIps = snapshot.serverState?.observedIps ?? [];

  return (
    <div className="max-w-[1280px] mx-auto px-4 sm:px-6 py-8 space-y-6">
      <div className="max-w-3xl">
        <p className="text-xs font-mono text-cyan-400 mb-1.5">Real IP-Independent Connection Mobility</p>
        <h1 className="text-2xl sm:text-3xl font-display font-semibold text-slate-50 tracking-tight mb-2">
          Live Phone Carrier Handoff & Multi-Device Bonding
        </h1>
        <p className="text-sm text-slate-400 leading-relaxed">
          Because Strata authenticates every binary frame by its 64-bit Connection ID rather than source IP address,
          you can switch your actual phone between Wi-Fi and 5G mid-session—or bond a laptop on Wi-Fi and a phone on 5G into the exact same session simultaneously.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Current Session Credentials & Join Form */}
        <div className="lg:col-span-6 space-y-4">
          <div className="bg-[#0B1019] border border-slate-800 rounded-md p-5 space-y-4">
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Active Session Credentials
            </h2>

            <div className="space-y-3">
              <div>
                <div className="text-[11px] font-mono text-slate-400 mb-1">64-bit Connection ID (CID)</div>
                <div className="flex items-center gap-2">
                  <code className="flex-1 bg-[#070A10] border border-slate-800 rounded px-3 py-2 text-xs font-mono text-cyan-400 truncate">
                    {snapshot.cid || '---'}
                  </code>
                  <button
                    type="button"
                    onClick={() => void copyText(snapshot.cid, 'cid')}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-mono bg-slate-900 border border-slate-700 text-slate-200 rounded hover:border-slate-500 cursor-pointer shrink-0"
                  >
                    {copiedField === 'cid' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedField === 'cid' ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </div>

              <div>
                <div className="text-[11px] font-mono text-slate-400 mb-1">Session Bearer Token</div>
                <div className="flex items-center gap-2">
                  <code className="flex-1 bg-[#070A10] border border-slate-800 rounded px-3 py-2 text-xs font-mono text-slate-300 truncate">
                    {snapshot.token || '---'}
                  </code>
                  <button
                    type="button"
                    onClick={() => void copyText(snapshot.token, 'token')}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-mono bg-slate-900 border border-slate-700 text-slate-200 rounded hover:border-slate-500 cursor-pointer shrink-0"
                  >
                    {copiedField === 'token' ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    {copiedField === 'token' ? 'Copied' : 'Copy'}
                  </button>
                </div>
              </div>
            </div>

            <ol className="pt-3 border-t border-slate-800/80 space-y-2 text-xs text-slate-400">
              <li>
                <span className="text-slate-200 font-medium">1. Test on your phone:</span> Open this URL on your phone over Wi-Fi, join with the CID &amp; token above, then toggle Wi-Fi off so your phone moves to 5G/LTE.
              </li>
              <li>
                <span className="text-slate-200 font-medium">2. Watch IP migration live:</span> Every frame sent after switching to cellular binds seamlessly to the same CID—both IPs appear in the server table on the right without dropping the session.
              </li>
            </ol>
          </div>

          {/* Join Existing Session */}
          <form onSubmit={handleJoin} className="bg-[#0B1019] border border-slate-800 rounded-md p-5 space-y-3">
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Join Another Device&apos;s Bonding Session
            </h2>
            <div className="space-y-2.5">
              <input
                type="text"
                value={joinCid}
                onChange={(e) => setJoinCid(e.target.value)}
                placeholder="Paste 16-char hex Connection ID"
                className="w-full bg-[#070A10] border border-slate-700 rounded px-3 py-2 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
              <input
                type="password"
                value={joinToken}
                onChange={(e) => setJoinToken(e.target.value)}
                placeholder="Paste Session Bearer Token"
                className="w-full bg-[#070A10] border border-slate-700 rounded px-3 py-2 text-xs font-mono text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
            {joinError && <p className="text-xs text-rose-400">{joinError}</p>}
            <button
              type="submit"
              disabled={joining || !joinCid.trim() || !joinToken.trim()}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <Link2 className="w-3.5 h-3.5" />
              {joining ? 'Binding Sockets…' : 'Join Session'}
            </button>
          </form>
        </div>

        {/* Right: Server-Observed IP Mobility Table */}
        <div className="lg:col-span-6 bg-[#0B1019] border border-slate-800 rounded-md overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-sm font-display font-semibold text-slate-100">
              Server-Observed IP Mobility Table
            </h2>
            <span className="text-xs font-mono text-slate-400">
              {observedIps.length} network endpoint{observedIps.length === 1 ? '' : 's'}
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Observed Source IP</th>
                  <th className="py-2.5 px-3 font-medium">Last Path</th>
                  <th className="py-2.5 px-3 font-medium text-right">Frames Rx</th>
                  <th className="py-2.5 px-4 font-medium text-right">Last Seen</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs font-mono tabular-nums">
                {observedIps.map((rec) => (
                  <tr key={rec.ip}>
                    <td className="py-3 px-4 text-cyan-300">{rec.ip}</td>
                    <td className="py-3 px-3 text-slate-300">Path {rec.lastPathSlot}</td>
                    <td className="py-3 px-3 text-right text-slate-200">{rec.frames}</td>
                    <td className="py-3 px-4 text-right text-slate-400">
                      {new Date(rec.lastSeenAt).toLocaleTimeString([], { hour12: false })}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="p-4 border-t border-slate-800/80 text-xs text-slate-400 space-y-1.5">
            <div className="font-medium text-slate-200">Device Network Interface Listener</div>
            <div className="font-mono tabular-nums text-[11px]">
              Status: {snapshot.deviceNet.online ? '● Online' : '✖ Offline'} · Interface switches detected:{' '}
              {snapshot.deviceNet.changeCount}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
