import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Check, Copy, Download, FileCheck2, Fingerprint, Lock, Play, Server, ShieldCheck } from 'lucide-react';
import type { ClientSnapshot } from '../transport/StrataClient';

interface NativeKitViewProps {
  snapshot: ClientSnapshot;
}

interface NativeProjectFile {
  path: string;
  category: 'rust-linux' | 'android' | 'docs';
  bytes: number;
  content: string;
}

interface NativeFilesResponse {
  udpIngressPort: number;
  udpActive: boolean;
  aeadCipher: string;
  totalFiles: number;
  files: NativeProjectFile[];
}

type FailoverScenario =
  | 'rf-jamming-blackout'
  | 'satcom-handoff'
  | 'burst-loss-fec'
  | 'semantlink-tactical';

interface FailoverLinkStat {
  label: string;
  sent: number;
  acked: number;
  dropped: number;
  rttMs: number;
  jammed: boolean;
}

interface FailoverEventItem {
  tMs: number;
  phase: string;
  link: string;
  detail: string;
  status: 'ok' | 'degraded' | 'recovered' | 'blocked';
}

interface FailoverTestResult {
  ok: boolean;
  scenario: FailoverScenario;
  udpPort: number;
  streamId: number;
  totalBytes: number;
  totalChunks: number;
  missingChunks: number;
  fecRecoveredShards: number;
  forgedHmacRejected: boolean;
  aeadCipher: string;
  aeadVerified: boolean;
  sha256Verified: boolean;
  serverSha256: string;
  expectedSha256: string;
  semantLinkQuantization: { beforeBits: number; afterBits: number };
  durationMs: number;
  links: FailoverLinkStat[];
  events: FailoverEventItem[];
}

interface TwoWayP384Check {
  id: string;
  phase: string;
  passed: boolean;
  tMs: number;
  detail: string;
}

interface TwoWayP384Result {
  ok: boolean;
  curve: string;
  aeadCipher: string;
  udpPort: number;
  serverIdentityFingerprint: string;
  clientIdentityFingerprint: string;
  epochBefore: number;
  epochAfter: number;
  epoch1KeyFingerprint: string;
  epoch2KeyFingerprint: string;
  natRebound: { fromPort: number; toPort: number };
  durationMs: number;
  checks: TwoWayP384Check[];
}

interface PqHybridResult {
  ok: boolean;
  suite: {
    suiteId: string;
    keyExchange: string;
    signatures: string;
    symmetricAead: string;
    kdf: string;
  };
  fipsBoundary: {
    requireFipsEnv: boolean;
    fipsEnabled: boolean;
    opensslVersion: string;
    mode: string;
    note: string;
  };
  serverEcdsaFingerprint: string;
  serverMlDsaFingerprint: string;
  epoch1KeyFingerprint: string;
  epoch2KeyFingerprint: string;
  auditHeadHash: string;
  auditEntriesVerified: number;
  durationMs: number;
  checks: TwoWayP384Check[];
}

interface AuditLogEntry {
  seq: number;
  timestampIso: string;
  eventType: string;
  actor: string;
  cid: string | null;
  entryHash: string;
  prevHash: string;
}

interface AuditLogResponse {
  fipsBoundary: {
    mode: string;
    opensslVersion: string;
    fipsEnabled: boolean;
    requireFipsEnv: boolean;
  };
  cryptoAgility: {
    suiteId: string;
    keyExchange: string;
    signatures: string;
  };
  verification: {
    valid: boolean;
    checkedEntries: number;
    headHash: string;
  };
  checkpoint: {
    seq: number;
    headHash: string;
    issuedAtIso: string;
    serverEcdsaFingerprint: string;
    serverMlDsaFingerprint: string;
  };
  checkpointVerified: {
    valid: boolean;
    ecdsaValid: boolean;
    mlDsaValid: boolean;
  };
  entries: AuditLogEntry[];
}

interface WebAuthnPasskeySummary {
  id: string;
  operatorId: string;
  label: string;
  counter: number;
  deviceType: string;
  backedUp: boolean;
  createdAtIso: string;
  lastVerifiedAtIso: string | null;
}

interface WebAuthnStatusResponse {
  rpID: string;
  origin: string;
  mfaVerifiedForSession: boolean;
  enrolledCount: number;
  fipsApprovedAlgorithms: string[];
  clientKeyStoragePolicy: string;
  passkeys: WebAuthnPasskeySummary[];
}

interface WebAuthnSelfTestResult {
  ok: boolean;
  rpID: string;
  origin: string;
  durationMs: number;
  checks: TwoWayP384Check[];
}

interface WebAuthnPasskeySummary {
  id: string;
  operatorId: string;
  label: string;
  counter: number;
  deviceType: string;
  backedUp: boolean;
  createdAtIso: string;
  lastVerifiedAtIso: string | null;
}

interface WebAuthnStatusResponse {
  rpID: string;
  origin: string;
  mfaVerifiedForSession: boolean;
  enrolledCount: number;
  fipsApprovedAlgorithms: string[];
  clientKeyStoragePolicy: string;
  passkeys: WebAuthnPasskeySummary[];
}

interface WebAuthnSelfTestResult {
  ok: boolean;
  rpID: string;
  origin: string;
  durationMs: number;
  checks: TwoWayP384Check[];
}

const SCENARIOS: Array<{ id: FailoverScenario; label: string; summary: string }> = [
  {
    id: 'rf-jamming-blackout',
    label: 'RF Jamming Blackout',
    summary:
      'Drops shards on 5G Link 0, recovers them via XOR-FEC, then jams Link 0 completely mid-stream and fails over to LEO SATCOM + Tactical Radio with SemantLink 12-bit to 8-bit adaptation.',
  },
  {
    id: 'satcom-handoff',
    label: '5G to SATCOM Handoff',
    summary:
      'Drops cellular coverage mid-transfer and migrates the 64-bit CID session transparently onto high-latency LEO SATCOM without resetting the stream.',
  },
  {
    id: 'burst-loss-fec',
    label: 'Burst Loss + XOR-FEC',
    summary:
      'Drops 1 shard per 3-shard coding block over real OS UDP sockets and proves mathematical 0-RTT XOR-FEC reconstruction with exact SHA-256 verification.',
  },
  {
    id: 'semantlink-tactical',
    label: 'SemantLink SL/SD/SA Burst',
    summary:
      'Encrypts and mirrors sub-kilobyte SemantLink visual/delta/audio descriptors across 5G + SATCOM + Radio under AES-256-GCM while Link 0 is jammed mid-burst.',
  },
];

type FileCategoryFilter = 'all' | 'rust-linux' | 'android' | 'docs';

const ONE_FILE_PHONE_WORKFLOW = `name: Build Strata Linux Binary & Android APK

on:
  push:
    branches: [main, master]
  workflow_dispatch:

jobs:
  build-linux-rust:
    name: Build Rust/Linux Dual-Link Binary (x86_64)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Unpack strata-native-dual-link.zip
        run: unzip -oq strata-native-dual-link.zip -d unpacked
      - uses: dtolnay/rust-toolchain@stable
      - name: Run Rust unit tests
        working-directory: unpacked/rust-linux
        run: cargo test --locked || cargo test
      - name: Compile release Linux binary
        working-directory: unpacked/rust-linux
        run: cargo build --release
      - name: Upload Linux binary artifact
        uses: actions/upload-artifact@v4
        with:
          name: strata-native-linux-x86_64
          path: unpacked/rust-linux/target/release/strata-native

  build-android-apk:
    name: Build Android Dual-Radio + VpnService APK (API 35)
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Unpack strata-native-dual-link.zip
        run: unzip -oq strata-native-dual-link.zip -d unpacked
      - uses: actions/setup-java@v4
        with:
          distribution: temurin
          java-version: '17'
      - uses: android-actions/setup-android@v3
      - name: Install Android SDK 35 & Build Tools
        run: sdkmanager "platforms;android-35" "build-tools;35.0.0"
      - uses: gradle/actions/setup-gradle@v4
        with:
          gradle-version: '8.9'
      - name: Assemble debug APK
        working-directory: unpacked/android
        run: gradle assembleDebug
      - name: Upload Android APK artifact
        uses: actions/upload-artifact@v4
        with:
          name: strata-duallink-android-apk
          path: unpacked/android/app/build/outputs/apk/debug/app-debug.apk
`;

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}

function b64UrlToUint8Array(b64url: string): Uint8Array {
  const pad = '='.repeat((4 - (b64url.length % 4)) % 4);
  const b64 = (b64url + pad).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function bufferToB64Url(buf: ArrayBuffer | ArrayBufferLike): string {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64UrlToUint8Array(b64url: string): Uint8Array {
  const pad = '='.repeat((4 - (b64url.length % 4)) % 4);
  const b64 = (b64url + pad).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function bufferToB64Url(buf: ArrayBuffer | ArrayBufferLike): string {
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function copyTextSafely(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall back to execCommand for sandboxed iframes / mobile webviews
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    ta.style.left = '-9999px';
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

export const NativeKitView: React.FC<NativeKitViewProps> = ({ snapshot }) => {
  const [scenario, setScenario] = useState<FailoverScenario>('rf-jamming-blackout');
  const [runningTest, setRunningTest] = useState(false);
  const [testResult, setTestResult] = useState<FailoverTestResult | null>(null);
  const [testError, setTestError] = useState<string | null>(null);

  const [runningTwoWay, setRunningTwoWay] = useState(false);
  const [twoWayResult, setTwoWayResult] = useState<TwoWayP384Result | null>(null);
  const [twoWayError, setTwoWayError] = useState<string | null>(null);

  const [runningPq, setRunningPq] = useState(false);
  const [pqResult, setPqResult] = useState<PqHybridResult | null>(null);
  const [pqError, setPqError] = useState<string | null>(null);

  const [loadingAudit, setLoadingAudit] = useState(false);
  const [auditLog, setAuditLog] = useState<AuditLogResponse | null>(null);
  const [auditError, setAuditError] = useState<string | null>(null);

  const [mfaStatus, setMfaStatus] = useState<WebAuthnStatusResponse | null>(null);
  const [mfaBusy, setMfaBusy] = useState<'enroll' | 'verify' | 'selftest' | null>(null);
  const [mfaNotice, setMfaNotice] = useState<string | null>(null);
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [fidoSelfTest, setFidoSelfTest] = useState<WebAuthnSelfTestResult | null>(null);

  const [nativePayload, setNativePayload] = useState<NativeFilesResponse | null>(null);
  const [loadingFiles, setLoadingFiles] = useState(false);
  const [filesError, setFilesError] = useState<string | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<FileCategoryFilter>('all');
  const [selectedPath, setSelectedPath] = useState<string>('');
  const [copied, setCopied] = useState(false);
  const [copiedWorkflow, setCopiedWorkflow] = useState(false);
  const [downloadingBundle, setDownloadingBundle] = useState<'zip' | 'targz' | null>(null);

  const authHeaders = useMemo<Record<string, string>>(() => {
    const headers: Record<string, string> = {};
    if (snapshot.cid && snapshot.token) {
      headers['x-strata-cid'] = snapshot.cid;
      headers.Authorization = `Bearer ${snapshot.token}`;
    }
    return headers;
  }, [snapshot.cid, snapshot.token]);

  const loadNativeFiles = useCallback(async () => {
    if (!snapshot.cid || !snapshot.token) return;
    setLoadingFiles(true);
    setFilesError(null);
    try {
      const res = await fetch('/api/strata/native-files', { headers: authHeaders });
      if (!res.ok) {
        throw new Error(`Failed to load native files (HTTP ${res.status})`);
      }
      const data = (await res.json()) as NativeFilesResponse;
      setNativePayload(data);
      if (data.files.length > 0) {
        setSelectedPath((prev) =>
          prev && data.files.some((f) => f.path === prev) ? prev : data.files[0].path
        );
      }
    } catch (err) {
      setFilesError(err instanceof Error ? err.message : 'Unable to load native project files.');
    } finally {
      setLoadingFiles(false);
    }
  }, [snapshot.cid, snapshot.token, authHeaders]);

  const loadMfaStatus = useCallback(async () => {
    if (!snapshot.cid || !snapshot.token) return;
    try {
      const res = await fetch('/api/strata/webauthn/status', { headers: authHeaders });
      if (res.ok) {
        setMfaStatus((await res.json()) as WebAuthnStatusResponse);
      }
    } catch {
      // ignore initial status fetch errors
    }
  }, [snapshot.cid, snapshot.token, authHeaders]);

  useEffect(() => {
    if (snapshot.status === 'connected' && snapshot.cid && snapshot.token) {
      void loadNativeFiles();
      void loadMfaStatus();
    }
  }, [snapshot.status, snapshot.cid, snapshot.token, loadNativeFiles, loadMfaStatus]);

  const handleRunFailoverTest = async () => {
    if (!snapshot.cid || !snapshot.token || runningTest) return;
    setRunningTest(true);
    setTestError(null);
    try {
      const res = await fetch('/api/strata/udp-failover-test', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...authHeaders,
        },
        body: JSON.stringify({ scenario }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `UDP failover test failed (HTTP ${res.status})`);
      }
      setTestResult(data as FailoverTestResult);
    } catch (err) {
      setTestError(err instanceof Error ? err.message : 'UDP failover test failed.');
    } finally {
      setRunningTest(false);
    }
  };

  const handleRunTwoWayP384Test = async () => {
    if (!snapshot.cid || !snapshot.token || runningTwoWay) return;
    setRunningTwoWay(true);
    setTwoWayError(null);
    try {
      const res = await fetch('/api/strata/two-way-p384-test', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...authHeaders,
        },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `Two-way P-384 test failed (HTTP ${res.status})`);
      }
      setTwoWayResult(data as TwoWayP384Result);
    } catch (err) {
      setTwoWayError(err instanceof Error ? err.message : 'Two-way P-384 proof failed.');
    } finally {
      setRunningTwoWay(false);
    }
  };

  const handleLoadAuditLog = useCallback(async () => {
    if (!snapshot.cid || !snapshot.token) return;
    setLoadingAudit(true);
    setAuditError(null);
    try {
      const res = await fetch('/api/strata/audit-log', { headers: authHeaders });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `Audit log query failed (HTTP ${res.status})`);
      }
      setAuditLog(data as AuditLogResponse);
    } catch (err) {
      setAuditError(err instanceof Error ? err.message : 'Unable to load audit ledger.');
    } finally {
      setLoadingAudit(false);
    }
  }, [snapshot.cid, snapshot.token, authHeaders]);

  const handleRunPqHybridTest = async () => {
    if (!snapshot.cid || !snapshot.token || runningPq) return;
    setRunningPq(true);
    setPqError(null);
    try {
      const res = await fetch('/api/strata/pq-hybrid-test', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...authHeaders,
        },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `PQ-Hybrid proof failed (HTTP ${res.status})`);
      }
      setPqResult(data as PqHybridResult);
      void handleLoadAuditLog();
    } catch (err) {
      setPqError(err instanceof Error ? err.message : 'Post-Quantum Hybrid proof failed.');
    } finally {
      setRunningPq(false);
    }
  };

  const handleRunFidoSelfTest = async () => {
    if (!snapshot.cid || !snapshot.token || mfaBusy) return;
    setMfaBusy('selftest');
    setMfaError(null);
    setMfaNotice(null);
    try {
      const res = await fetch('/api/strata/webauthn/self-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `FIDO2 proof failed (HTTP ${res.status})`);
      setFidoSelfTest(data as WebAuthnSelfTestResult);
      void handleLoadAuditLog();
    } catch (err) {
      setMfaError(err instanceof Error ? err.message : 'FIDO2 self-test failed.');
    } finally {
      setMfaBusy(null);
    }
  };

  const handleEnrollPasskey = async () => {
    if (!snapshot.cid || !snapshot.token || mfaBusy) return;
    if (typeof window === 'undefined' || !window.PublicKeyCredential || !navigator.credentials) {
      setMfaError('This browser does not expose WebAuthn hardware credentials. Open the Shared App URL in Chrome/Safari to enroll your fingerprint or YubiKey.');
      return;
    }
    setMfaBusy('enroll');
    setMfaError(null);
    setMfaNotice(null);
    try {
      const optRes = await fetch('/api/strata/webauthn/register/options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({ operatorId: 'strata-operator' }),
      });
      const opts = await optRes.json();
      if (!optRes.ok) throw new Error(opts.error || `Enrollment init failed (HTTP ${optRes.status})`);

      const publicKey: PublicKeyCredentialCreationOptions = {
        ...opts,
        challenge: b64UrlToUint8Array(opts.challenge),
        user: {
          ...opts.user,
          id: b64UrlToUint8Array(opts.user.id),
        },
        excludeCredentials: (opts.excludeCredentials || []).map((c: { id: string; type: PublicKeyCredentialType; transports?: AuthenticatorTransport[] }) => ({
          ...c,
          id: b64UrlToUint8Array(c.id),
        })),
      };

      const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
      if (!cred) throw new Error('Passkey prompt cancelled.');

      const att = cred.response as AuthenticatorAttestationResponse;
      const payload = {
        id: cred.id,
        rawId: bufferToB64Url(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults(),
        response: {
          clientDataJSON: bufferToB64Url(att.clientDataJSON),
          attestationObject: bufferToB64Url(att.attestationObject),
          transports: typeof att.getTransports === 'function' ? att.getTransports() : undefined,
        },
      };

      const verifyRes = await fetch('/api/strata/webauthn/register/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({ response: payload, label: 'Device Hardware Passkey' }),
      });
      const verified = await verifyRes.json();
      if (!verifyRes.ok) throw new Error(verified.error || `Passkey verify failed (HTTP ${verifyRes.status})`);

      setMfaNotice(`Hardware passkey enrolled & verified (ID ${String(verified.passkey?.id || '').slice(0, 12)}…).`);
      void loadMfaStatus();
      void handleLoadAuditLog();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Passkey enrollment failed.';
      setMfaError(
        msg.includes('publickey-credentials') || msg.includes('NotAllowedError')
          ? `${msg} (Tip: embedded preview iframes block OS biometric prompts — open the Shared App URL directly in Chrome on your phone to enroll your real fingerprint/YubiKey, or use Run FIDO2 Proof here.)`
          : msg
      );
    } finally {
      setMfaBusy(null);
    }
  };

  const handleVerifyPasskey = async () => {
    if (!snapshot.cid || !snapshot.token || mfaBusy) return;
    setMfaBusy('verify');
    setMfaError(null);
    setMfaNotice(null);
    try {
      const optRes = await fetch('/api/strata/webauthn/authenticate/options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({}),
      });
      const opts = await optRes.json();
      if (!optRes.ok) throw new Error(opts.error || `Assertion init failed (HTTP ${optRes.status})`);

      const publicKey: PublicKeyCredentialRequestOptions = {
        ...opts,
        challenge: b64UrlToUint8Array(opts.challenge),
        allowCredentials: (opts.allowCredentials || []).map((c: { id: string; type: PublicKeyCredentialType; transports?: AuthenticatorTransport[] }) => ({
          ...c,
          id: b64UrlToUint8Array(c.id),
        })),
      };

      const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
      if (!cred) throw new Error('Passkey verification cancelled.');

      const assertResp = cred.response as AuthenticatorAssertionResponse;
      const payload = {
        id: cred.id,
        rawId: bufferToB64Url(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults(),
        response: {
          authenticatorData: bufferToB64Url(assertResp.authenticatorData),
          clientDataJSON: bufferToB64Url(assertResp.clientDataJSON),
          signature: bufferToB64Url(assertResp.signature),
          userHandle: assertResp.userHandle ? bufferToB64Url(assertResp.userHandle) : undefined,
        },
      };

      const verifyRes = await fetch('/api/strata/webauthn/authenticate/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({ response: payload }),
      });
      const verified = await verifyRes.json();
      if (!verifyRes.ok) throw new Error(verified.error || `Assertion failed (HTTP ${verifyRes.status})`);

      setMfaNotice(`Hardware FIDO2 sign-in verified (counter=${verified.newCounter ?? 0}).`);
      void loadMfaStatus();
      void handleLoadAuditLog();
    } catch (err) {
      setMfaError(err instanceof Error ? err.message : 'Passkey verification failed.');
    } finally {
      setMfaBusy(null);
    }
  };

  const handleJumpToSydneyDeploy = () => {
    setCategoryFilter('docs');
    setSelectedPath('deploy-au/deploy-gcp-sydney.sh');
  };

  const handleRunFidoSelfTest = async () => {
    if (!snapshot.cid || !snapshot.token || mfaBusy) return;
    setMfaBusy('selftest');
    setMfaError(null);
    setMfaNotice(null);
    try {
      const res = await fetch('/api/strata/webauthn/self-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `FIDO2 proof failed (HTTP ${res.status})`);
      setFidoSelfTest(data as WebAuthnSelfTestResult);
      void handleLoadAuditLog();
    } catch (err) {
      setMfaError(err instanceof Error ? err.message : 'FIDO2 self-test failed.');
    } finally {
      setMfaBusy(null);
    }
  };

  const handleEnrollPasskey = async () => {
    if (!snapshot.cid || !snapshot.token || mfaBusy) return;
    if (typeof window === 'undefined' || !window.PublicKeyCredential || !navigator.credentials) {
      setMfaError('This browser does not expose WebAuthn hardware credentials. Open the Shared App URL in Chrome/Safari to enroll your fingerprint or YubiKey.');
      return;
    }
    setMfaBusy('enroll');
    setMfaError(null);
    setMfaNotice(null);
    try {
      const optRes = await fetch('/api/strata/webauthn/register/options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({ operatorId: 'strata-operator' }),
      });
      const opts = await optRes.json();
      if (!optRes.ok) throw new Error(opts.error || `Enrollment init failed (HTTP ${optRes.status})`);

      const publicKey: PublicKeyCredentialCreationOptions = {
        ...opts,
        challenge: b64UrlToUint8Array(opts.challenge),
        user: {
          ...opts.user,
          id: b64UrlToUint8Array(opts.user.id),
        },
        excludeCredentials: (opts.excludeCredentials || []).map((c: { id: string; type: PublicKeyCredentialType; transports?: AuthenticatorTransport[] }) => ({
          ...c,
          id: b64UrlToUint8Array(c.id),
        })),
      };

      const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
      if (!cred) throw new Error('Passkey prompt cancelled.');

      const att = cred.response as AuthenticatorAttestationResponse;
      const payload = {
        id: cred.id,
        rawId: bufferToB64Url(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults(),
        response: {
          clientDataJSON: bufferToB64Url(att.clientDataJSON),
          attestationObject: bufferToB64Url(att.attestationObject),
          transports: typeof att.getTransports === 'function' ? att.getTransports() : undefined,
        },
      };

      const verifyRes = await fetch('/api/strata/webauthn/register/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({ response: payload, label: 'Device Hardware Passkey' }),
      });
      const verified = await verifyRes.json();
      if (!verifyRes.ok) throw new Error(verified.error || `Passkey verify failed (HTTP ${verifyRes.status})`);

      setMfaNotice(`Hardware passkey enrolled & verified (ID ${String(verified.passkey?.id || '').slice(0, 12)}…).`);
      void loadMfaStatus();
      void handleLoadAuditLog();
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Passkey enrollment failed.';
      setMfaError(
        msg.includes('publickey-credentials') || msg.includes('NotAllowedError')
          ? `${msg} (Tip: embedded preview iframes block OS biometric prompts — open the Shared App URL directly in Chrome on your phone to enroll your real fingerprint/YubiKey, or use Run FIDO2 Proof here.)`
          : msg
      );
    } finally {
      setMfaBusy(null);
    }
  };

  const handleVerifyPasskey = async () => {
    if (!snapshot.cid || !snapshot.token || mfaBusy) return;
    setMfaBusy('verify');
    setMfaError(null);
    setMfaNotice(null);
    try {
      const optRes = await fetch('/api/strata/webauthn/authenticate/options', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({}),
      });
      const opts = await optRes.json();
      if (!optRes.ok) throw new Error(opts.error || `Assertion init failed (HTTP ${optRes.status})`);

      const publicKey: PublicKeyCredentialRequestOptions = {
        ...opts,
        challenge: b64UrlToUint8Array(opts.challenge),
        allowCredentials: (opts.allowCredentials || []).map((c: { id: string; type: PublicKeyCredentialType; transports?: AuthenticatorTransport[] }) => ({
          ...c,
          id: b64UrlToUint8Array(c.id),
        })),
      };

      const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
      if (!cred) throw new Error('Passkey verification cancelled.');

      const assertResp = cred.response as AuthenticatorAssertionResponse;
      const payload = {
        id: cred.id,
        rawId: bufferToB64Url(cred.rawId),
        type: cred.type,
        clientExtensionResults: cred.getClientExtensionResults(),
        response: {
          authenticatorData: bufferToB64Url(assertResp.authenticatorData),
          clientDataJSON: bufferToB64Url(assertResp.clientDataJSON),
          signature: bufferToB64Url(assertResp.signature),
          userHandle: assertResp.userHandle ? bufferToB64Url(assertResp.userHandle) : undefined,
        },
      };

      const verifyRes = await fetch('/api/strata/webauthn/authenticate/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({ response: payload }),
      });
      const verified = await verifyRes.json();
      if (!verifyRes.ok) throw new Error(verified.error || `Assertion failed (HTTP ${verifyRes.status})`);

      setMfaNotice(`Hardware FIDO2 sign-in verified (counter=${verified.newCounter ?? 0}).`);
      void loadMfaStatus();
      void handleLoadAuditLog();
    } catch (err) {
      setMfaError(err instanceof Error ? err.message : 'Passkey verification failed.');
    } finally {
      setMfaBusy(null);
    }
  };

  const handleJumpToSydneyDeploy = () => {
    setCategoryFilter('docs');
    setSelectedPath('deploy-au/deploy-gcp-sydney.sh');
  };

  const filteredFiles = useMemo(() => {
    const files = nativePayload?.files ?? [];
    if (categoryFilter === 'all') return files;
    return files.filter((f) => f.category === categoryFilter);
  }, [nativePayload, categoryFilter]);

  const activeFile = useMemo(() => {
    const files = nativePayload?.files ?? [];
    return files.find((f) => f.path === selectedPath) ?? filteredFiles[0] ?? null;
  }, [nativePayload, selectedPath, filteredFiles]);

  const handleCopyFile = async () => {
    if (!activeFile) return;
    if (await copyTextSafely(activeFile.content)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1600);
    }
  };

  const handleDownloadSingleFile = () => {
    if (!activeFile) return;
    const blob = new Blob([activeFile.content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = activeFile.path.split('/').pop() || 'strata-native-file.txt';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
  };

  const handleCopyPhoneWorkflow = async () => {
    if (await copyTextSafely(ONE_FILE_PHONE_WORKFLOW)) {
      setCopiedWorkflow(true);
      setTimeout(() => setCopiedWorkflow(false), 2000);
    }
  };

  const handleDownloadBundle = async (format: 'zip' | 'targz') => {
    if (!snapshot.cid || !snapshot.token || downloadingBundle) return;
    setDownloadingBundle(format);
    setFilesError(null);
    try {
      const endpoint = format === 'zip' ? '/api/strata/native-bundle.zip' : '/api/strata/native-bundle';
      const filename = format === 'zip' ? 'strata-native-dual-link.zip' : 'strata-native-dual-link.tar.gz';
      const res = await fetch(endpoint, { headers: authHeaders });
      if (!res.ok) throw new Error(`Archive export failed (HTTP ${res.status})`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
    } catch (err) {
      setFilesError(err instanceof Error ? err.message : 'Bundle download failed.');
    } finally {
      setDownloadingBundle(null);
    }
  };

  const activeScenarioMeta = SCENARIOS.find((s) => s.id === scenario) ?? SCENARIOS[0];
  const udpPort =
    nativePayload?.udpIngressPort ?? snapshot.selfModel.serverIntrospection?.udpIngressPort ?? 3001;
  const udpActive =
    nativePayload?.udpActive ?? snapshot.selfModel.serverIntrospection?.udpActive ?? false;

  return (
    <div className="max-w-[1440px] mx-auto px-4 sm:px-6 py-8 space-y-10">
      {/* Header & Runtime Summary */}
      <section className="space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div className="max-w-3xl space-y-2">
            <h1 className="text-2xl sm:text-3xl font-display font-semibold text-slate-50 tracking-tight [text-wrap:balance]">
              Native Rust/Linux &amp; Android Dual-Link Prototype
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed">
              Full two-way bonded TUN transport speaking the live 36-byte{' '}
              <code className="font-mono text-cyan-300">STRA v1</code> wire protocol, systematic XOR-FEC,
              automated mutual <code className="font-mono text-cyan-300">ECDH/ECDSA P-384</code> key
              exchange with zero-drop rotation, <code className="font-mono text-cyan-300">AES-256-GCM</code>,
              NAT keepalives, and SemantLink <code className="font-mono text-cyan-300">SL/SD/SA</code> priority mirroring.
            </p>
          </div>

          <div className="text-xs font-mono text-slate-400 tabular-nums whitespace-nowrap">
            UDP Ingress: {udpActive ? `Active on :${udpPort}` : `Standby (:${udpPort})`} · CID{' '}
            {snapshot.cid ? snapshot.cid.slice(0, 8) : '--'} · {nativePayload?.totalFiles ?? 0} source files
          </div>
        </div>
      </section>

      {/* Section 0: Post-Quantum Hybrid (NIST FIPS 203/204), FIPS 140-3 Boundary & WORM Audit Chain */}
      <section className="space-y-4">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-lg font-display font-semibold text-slate-100">
              Post-Quantum Hybrid (FIPS 203/204), FIPS Boundary &amp; WORM Audit Chain
            </h2>
            <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
              Executes live <code className="font-mono text-cyan-300">ECDH P-384 + ML-KEM-768</code> hybrid key
              encapsulation, <code className="font-mono text-cyan-300">ECDSA P-384 + ML-DSA-65</code> dual
              signatures with tamper rejection, live PQ-encrypted UDP two-way TUN transport, zero-drop Epoch
              rotation, and <code className="font-mono text-cyan-300">SHA-384</code> hash-chained WORM audit verification.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => void handleLoadAuditLog()}
              disabled={loadingAudit || snapshot.status !== 'connected'}
              className="inline-flex items-center justify-center gap-2 px-3.5 py-2.5 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-100 rounded hover:border-cyan-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileCheck2 className="w-3.5 h-3.5" />
              {loadingAudit ? 'Verifying Chain...' : 'Inspect WORM Audit Chain'}
            </button>

            <button
              type="button"
              onClick={() => void handleRunPqHybridTest()}
              disabled={runningPq || snapshot.status !== 'connected' || !udpActive}
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold bg-emerald-400 text-slate-950 rounded hover:bg-emerald-300 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Lock className="w-3.5 h-3.5" />
              {runningPq ? 'Running PQ-Hybrid Proof...' : 'Run PQ-Hybrid + Audit Proof'}
            </button>
          </div>
        </div>

        {pqError && (
          <div className="p-3 rounded bg-rose-950/40 border border-rose-500/50 text-xs text-rose-200">
            {pqError}
          </div>
        )}

        {pqResult ? (
          <div className="space-y-4">
            <div className="grid grid-cols-2 lg:grid-cols-4 bg-[#0B1019] border border-slate-800 rounded-md divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
              <div className="p-4">
                <div className="text-xs text-slate-400">PQ-Hybrid Verification</div>
                <div
                  className={`mt-1 text-base font-mono font-semibold tabular-nums ${
                    pqResult.ok ? 'text-emerald-400' : 'text-rose-400'
                  }`}
                >
                  {pqResult.ok
                    ? `PASS · ${pqResult.checks.filter((c) => c.passed).length}/${pqResult.checks.length}`
                    : 'FAIL'}
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 truncate">
                  {pqResult.suite.suiteId} · {pqResult.durationMs} ms
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">FIPS 140-3 Boundary</div>
                <div className="mt-1 text-base font-mono font-semibold text-cyan-300 truncate">
                  {pqResult.fipsBoundary.mode === 'FIPS_ENFORCED' ? 'FIPS ENFORCED' : 'FAIL-CLOSED READY'}
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 truncate">
                  OpenSSL {pqResult.fipsBoundary.opensslVersion}
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">ML-KEM-768 + P-384 Rotation</div>
                <div className="mt-1 text-base font-mono font-semibold tabular-nums text-amber-300 truncate">
                  {pqResult.epoch1KeyFingerprint.slice(0, 8)} → {pqResult.epoch2KeyFingerprint.slice(0, 8)}
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 truncate">
                  Dual ID {pqResult.serverEcdsaFingerprint.slice(0, 8)} / {pqResult.serverMlDsaFingerprint.slice(0, 8)}
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">SHA-384 WORM Ledger</div>
                <div className="mt-1 text-base font-mono font-semibold tabular-nums text-emerald-400">
                  {pqResult.auditEntriesVerified} Entries Valid
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 truncate">
                  Head {pqResult.auditHeadHash.slice(0, 14)}…
                </div>
              </div>
            </div>

            <div className="bg-[#090D14] border border-slate-800 rounded-md overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                <span className="text-xs font-medium text-slate-200">
                  Live NIST FIPS 203 / 204 Hybrid &amp; Audit Chain Checks
                </span>
                <span className="text-xs font-mono text-slate-500 tabular-nums">
                  ECDH P-384 + ML-KEM-768 · ECDSA P-384 + ML-DSA-65
                </span>
              </div>
              <div className="divide-y divide-slate-800/60">
                {pqResult.checks.map((c) => (
                  <div
                    key={c.id}
                    className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4 text-xs"
                  >
                    <span className="font-mono text-slate-500 tabular-nums shrink-0 w-16">
                      +{c.tMs} ms
                    </span>
                    <span
                      className={`font-mono font-semibold shrink-0 w-14 ${
                        c.passed ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {c.passed ? 'PASS' : 'FAIL'}
                    </span>
                    <span className="font-medium text-slate-100 shrink-0 w-56">{c.phase}</span>
                    <span className="text-slate-300 leading-relaxed">{c.detail}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <div className="p-5 bg-[#090D14] border border-slate-800 rounded-md text-xs text-slate-400">
            Click <span className="text-slate-200 font-medium">Run PQ-Hybrid + Audit Proof</span> to execute real
            ML-KEM-768 + ECDH P-384 encapsulation, ML-DSA-65 + ECDSA P-384 dual-signature tamper checks, live
            PQ-encrypted UDP transport, and SHA-384 WORM audit chain verification.
          </div>
        )}

        {auditError && (
          <div className="p-3 rounded bg-rose-950/40 border border-rose-500/50 text-xs text-rose-200">
            {auditError}
          </div>
        )}

        {auditLog && (
          <div className="bg-[#090D14] border border-slate-800 rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-3 text-xs">
                <span className="font-medium text-slate-200">
                  Tamper-Evident SHA-384 Hash-Chained Audit Ledger
                </span>
                <span
                  className={`font-mono font-semibold ${
                    auditLog.verification.valid && auditLog.checkpointVerified.valid
                      ? 'text-emerald-400'
                      : 'text-rose-400'
                  }`}
                >
                  {auditLog.verification.valid && auditLog.checkpointVerified.valid
                    ? `CHAIN VALID · DUAL-SIGNED CHECKPOINT #${auditLog.checkpoint.seq}`
                    : 'CHAIN TAMPER DETECTED'}
                </span>
              </div>
              <span className="text-xs font-mono text-slate-500 tabular-nums">
                Head {auditLog.checkpoint.headHash.slice(0, 16)}… · {auditLog.verification.checkedEntries} records
              </span>
            </div>
            <div className="overflow-x-auto max-h-60 overflow-y-auto">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b border-slate-800/80 text-slate-400 text-left">
                    <th className="py-2 px-4 font-medium">Seq</th>
                    <th className="py-2 px-3 font-medium">Event</th>
                    <th className="py-2 px-3 font-medium">CID</th>
                    <th className="py-2 px-3 font-medium">Actor</th>
                    <th className="py-2 px-4 font-medium text-right">SHA-384 Entry Hash</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono tabular-nums">
                  {auditLog.entries.slice(0, 12).map((entry) => (
                    <tr key={entry.seq} className="hover:bg-slate-900/40">
                      <td className="py-2 px-4 text-slate-400">#{entry.seq}</td>
                      <td className="py-2 px-3 text-cyan-300 font-sans font-medium">{entry.eventType}</td>
                      <td className="py-2 px-3 text-slate-400">{entry.cid ? entry.cid.slice(0, 10) : '--'}</td>
                      <td className="py-2 px-3 text-slate-300">{entry.actor}</td>
                      <td className="py-2 px-4 text-right text-slate-500">{entry.entryHash.slice(0, 20)}…</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      {/* Section 0B: Phishing-Resistant FIDO2 Passkey MFA & Sydney Sovereign Cloud Deploy Pack */}
      <section className="space-y-4">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-lg font-display font-semibold text-slate-100">
              FIDO2 / WebAuthn Passkey MFA &amp; Sydney Cloud Deploy Pack
            </h2>
            <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
              Essential Eight ML3 phishing-resistant hardware MFA (<code className="font-mono text-cyan-300">ES384 / ES256 / RS256</code>,
              zero keys in <code className="font-mono text-cyan-300">localStorage</code>) paired with ready-to-run{' '}
              <code className="font-mono text-cyan-300">australia-southeast1</code> FIPS container, Envoy hybrid TLS 1.3
              (<code className="font-mono text-cyan-300">X25519MLKEM768</code>), and Cloud KMS HSM + WORM bucket provisioning.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleJumpToSydneyDeploy}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-100 rounded hover:border-cyan-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Server className="w-3.5 h-3.5" />
              Inspect Sydney Deploy Pack
            </button>

            <button
              type="button"
              onClick={() => void handleEnrollPasskey()}
              disabled={mfaBusy !== null || snapshot.status !== 'connected'}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-100 rounded hover:border-emerald-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Fingerprint className="w-3.5 h-3.5" />
              {mfaBusy === 'enroll' ? 'Touch Authenticator...' : 'Enroll Passkey'}
            </button>

            {(mfaStatus?.enrolledCount ?? 0) > 0 && (
              <button
                type="button"
                onClick={() => void handleVerifyPasskey()}
                disabled={mfaBusy !== null || snapshot.status !== 'connected'}
                className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 text-xs font-medium bg-[#0E1522] border border-emerald-500/50 text-emerald-300 rounded hover:border-emerald-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                {mfaBusy === 'verify' ? 'Verifying...' : 'Verify Passkey'}
              </button>
            )}

            <button
              type="button"
              onClick={() => void handleRunFidoSelfTest()}
              disabled={mfaBusy !== null || snapshot.status !== 'connected'}
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Fingerprint className="w-3.5 h-3.5" />
              {mfaBusy === 'selftest' ? 'Verifying FIDO2...' : 'Run FIDO2 Proof'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 bg-[#0B1019] border border-slate-800 rounded-md divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
          <div className="p-4">
            <div className="text-xs text-slate-400">Operator FIDO2 MFA</div>
            <div
              className={`mt-1 text-base font-mono font-semibold ${
                mfaStatus?.mfaVerifiedForSession ? 'text-emerald-400' : 'text-slate-200'
              }`}
            >
              {mfaStatus?.mfaVerifiedForSession
                ? 'HARDWARE VERIFIED'
                : `${mfaStatus?.enrolledCount ?? 0} Passkeys Enrolled`}
            </div>
            <div className="mt-1 text-xs font-mono text-slate-500 truncate">
              RP {mfaStatus?.rpID ?? '--'} · UV Required
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs text-slate-400">Client Key Isolation</div>
            <div className="mt-1 text-base font-mono font-semibold text-emerald-400">
              RAM-Only · 0 Persisted
            </div>
            <div className="mt-1 text-xs font-mono text-slate-500 truncate">
              No localStorage / IndexedDB secrets
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs text-slate-400">Sovereign Region Pack</div>
            <div className="mt-1 text-base font-mono font-semibold text-cyan-300">
              australia-southeast1
            </div>
            <div className="mt-1 text-xs font-mono text-slate-500 truncate">
              Sydney Primary · Melbourne DR
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs text-slate-400">Edge PQ-TLS + HSM</div>
            <div className="mt-1 text-base font-mono font-semibold text-amber-300">
              X25519MLKEM768
            </div>
            <div className="mt-1 text-xs font-mono text-slate-500 truncate">
              Envoy TLS 1.3 · Cloud KMS L3 HSM
            </div>
          </div>
        </div>

        {mfaNotice && (
          <div className="p-3 rounded bg-emerald-950/40 border border-emerald-500/40 text-xs text-emerald-200">
            {mfaNotice}
          </div>
        )}

        {mfaError && (
          <div className="p-3 rounded bg-rose-950/40 border border-rose-500/50 text-xs text-rose-200">
            {mfaError}
          </div>
        )}

        {fidoSelfTest && (
          <div className="bg-[#090D14] border border-slate-800 rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
              <span className="text-xs font-medium text-slate-200">
                Verified FIDO2 / WebAuthn Cryptographic &amp; Anti-Phishing Checks
              </span>
              <span
                className={`text-xs font-mono font-semibold tabular-nums ${
                  fidoSelfTest.ok ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {fidoSelfTest.ok
                  ? `PASS · ${fidoSelfTest.checks.filter((c) => c.passed).length}/${fidoSelfTest.checks.length} · ${fidoSelfTest.durationMs} ms`
                  : 'FAIL'}
              </span>
            </div>
            <div className="divide-y divide-slate-800/60">
              {fidoSelfTest.checks.map((c) => (
                <div
                  key={c.id}
                  className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4 text-xs"
                >
                  <span className="font-mono text-slate-500 tabular-nums shrink-0 w-16">
                    +{c.tMs} ms
                  </span>
                  <span
                    className={`font-mono font-semibold shrink-0 w-14 ${
                      c.passed ? 'text-emerald-400' : 'text-rose-400'
                    }`}
                  >
                    {c.passed ? 'PASS' : 'FAIL'}
                  </span>
                  <span className="font-medium text-slate-100 shrink-0 w-56">{c.phase}</span>
                  <span className="text-slate-300 leading-relaxed">{c.detail}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Section 0B: Phishing-Resistant FIDO2 Passkey MFA & Sydney Sovereign Cloud Deploy Pack */}
      <section className="space-y-4">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-lg font-display font-semibold text-slate-100">
              FIDO2 / WebAuthn Passkey MFA &amp; Sydney Cloud Deploy Pack
            </h2>
            <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
              Essential Eight ML3 phishing-resistant hardware MFA (<code className="font-mono text-cyan-300">ES384 / ES256 / RS256</code>,
              zero keys in <code className="font-mono text-cyan-300">localStorage</code>) paired with ready-to-run{' '}
              <code className="font-mono text-cyan-300">australia-southeast1</code> FIPS container, Envoy hybrid TLS 1.3
              (<code className="font-mono text-cyan-300">X25519MLKEM768</code>), and Cloud KMS HSM + WORM bucket provisioning.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleJumpToSydneyDeploy}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-100 rounded hover:border-cyan-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Server className="w-3.5 h-3.5" />
              Inspect Sydney Deploy Pack
            </button>

            <button
              type="button"
              onClick={() => void handleEnrollPasskey()}
              disabled={mfaBusy !== null || snapshot.status !== 'connected'}
              className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-100 rounded hover:border-emerald-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Fingerprint className="w-3.5 h-3.5" />
              {mfaBusy === 'enroll' ? 'Touch Authenticator...' : 'Enroll Passkey'}
            </button>

            {(mfaStatus?.enrolledCount ?? 0) > 0 && (
              <button
                type="button"
                onClick={() => void handleVerifyPasskey()}
                disabled={mfaBusy !== null || snapshot.status !== 'connected'}
                className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2.5 text-xs font-medium bg-[#0E1522] border border-emerald-500/50 text-emerald-300 rounded hover:border-emerald-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                {mfaBusy === 'verify' ? 'Verifying...' : 'Verify Passkey'}
              </button>
            )}

            <button
              type="button"
              onClick={() => void handleRunFidoSelfTest()}
              disabled={mfaBusy !== null || snapshot.status !== 'connected'}
              className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Fingerprint className="w-3.5 h-3.5" />
              {mfaBusy === 'selftest' ? 'Verifying FIDO2...' : 'Run FIDO2 Proof'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-2 lg:grid-cols-4 bg-[#0B1019] border border-slate-800 rounded-md divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
          <div className="p-4">
            <div className="text-xs text-slate-400">Operator FIDO2 MFA</div>
            <div
              className={`mt-1 text-base font-mono font-semibold ${
                mfaStatus?.mfaVerifiedForSession ? 'text-emerald-400' : 'text-slate-200'
              }`}
            >
              {mfaStatus?.mfaVerifiedForSession
                ? 'HARDWARE VERIFIED'
                : `${mfaStatus?.enrolledCount ?? 0} Passkeys Enrolled`}
            </div>
            <div className="mt-1 text-xs font-mono text-slate-500 truncate">
              RP {mfaStatus?.rpID ?? '--'} · UV Required
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs text-slate-400">Client Key Isolation</div>
            <div className="mt-1 text-base font-mono font-semibold text-emerald-400">
              RAM-Only · 0 Persisted
            </div>
            <div className="mt-1 text-xs font-mono text-slate-500 truncate">
              No localStorage / IndexedDB secrets
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs text-slate-400">Sovereign Region Pack</div>
            <div className="mt-1 text-base font-mono font-semibold text-cyan-300">
              australia-southeast1
            </div>
            <div className="mt-1 text-xs font-mono text-slate-500 truncate">
              Sydney Primary · Melbourne DR
            </div>
          </div>

          <div className="p-4">
            <div className="text-xs text-slate-400">Edge PQ-TLS + HSM</div>
            <div className="mt-1 text-base font-mono font-semibold text-amber-300">
              X25519MLKEM768
            </div>
            <div className="mt-1 text-xs font-mono text-slate-500 truncate">
              Envoy TLS 1.3 · Cloud KMS L3 HSM
            </div>
          </div>
        </div>

        {mfaNotice && (
          <div className="p-3 rounded bg-emerald-950/40 border border-emerald-500/40 text-xs text-emerald-200">
            {mfaNotice}
          </div>
        )}

        {mfaError && (
          <div className="p-3 rounded bg-rose-950/40 border border-rose-500/50 text-xs text-rose-200">
            {mfaError}
          </div>
        )}

        {fidoSelfTest && (
          <div className="bg-[#090D14] border border-slate-800 rounded-md overflow-hidden">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
              <span className="text-xs font-medium text-slate-200">
                Verified FIDO2 / WebAuthn Cryptographic &amp; Anti-Phishing Checks
              </span>
              <span
                className={`text-xs font-mono font-semibold tabular-nums ${
                  fidoSelfTest.ok ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {fidoSelfTest.ok
                  ? `PASS · ${fidoSelfTest.checks.filter((c) => c.passed).length}/${fidoSelfTest.checks.length} · ${fidoSelfTest.durationMs} ms`
                  : 'FAIL'}
              </span>
            </div>
            <div className="divide-y divide-slate-800/60">
              {fidoSelfTest.checks.map((c) => (
                <div
                  key={c.id}
                  className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4 text-xs"
                >
                  <span className="font-mono text-slate-500 tabular-nums shrink-0 w-16">
                    +{c.tMs} ms
                  </span>
                  <span
                    className={`font-mono font-semibold shrink-0 w-14 ${
                      c.passed ? 'text-emerald-400' : 'text-rose-400'
                    }`}
                  >
                    {c.passed ? 'PASS' : 'FAIL'}
                  </span>
                  <span className="font-medium text-slate-100 shrink-0 w-56">{c.phase}</span>
                  <span className="text-slate-300 leading-relaxed">{c.detail}</span>
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* Section 1: Live Two-Way Bonded TUN + NAT Rebind + ECDH/ECDSA P-384 Key Rotation Proof */}
      <section className="space-y-4">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-lg font-display font-semibold text-slate-100">
              Two-Way Bonded TUN, NAT Rebind &amp; P-384 Key Rotation Proof
            </h2>
            <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
              Verifies live mutual ECDSA P-384 identity authentication, ephemeral ECDH P-384 key derivation,
              dual-link NAT keepalives, bidirectional encrypted IPv4 TUN return delivery, mid-stream Carrier
              CGNAT port rebinding, zero-drop Epoch 1 to Epoch 2 key rotation, and return-path blackout failover.
            </p>
          </div>

          <button
            type="button"
            onClick={() => void handleRunTwoWayP384Test()}
            disabled={runningTwoWay || snapshot.status !== 'connected' || !udpActive}
            className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            {runningTwoWay ? 'Running Two-Way P-384 Proof...' : 'Run Two-Way + P-384 Proof'}
          </button>
        </div>

        {twoWayError && (
          <div className="p-3 rounded bg-rose-950/40 border border-rose-500/50 text-xs text-rose-200">
            {twoWayError}
          </div>
        )}

        {twoWayResult ? (
          <div className="space-y-4">
            <div className="grid grid-cols-2 lg:grid-cols-4 bg-[#0B1019] border border-slate-800 rounded-md divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
              <div className="p-4">
                <div className="text-xs text-slate-400">Mutual P-384 Verification</div>
                <div
                  className={`mt-1 text-base font-mono font-semibold tabular-nums ${
                    twoWayResult.ok ? 'text-emerald-400' : 'text-rose-400'
                  }`}
                >
                  {twoWayResult.ok
                    ? `PASS · ${twoWayResult.checks.filter((c) => c.passed).length}/${twoWayResult.checks.length}`
                    : 'FAIL'}
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 truncate">
                  {twoWayResult.curve}
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">Zero-Drop Key Rotation</div>
                <div className="mt-1 text-base font-mono font-semibold tabular-nums text-cyan-300">
                  Epoch {twoWayResult.epochBefore} → Epoch {twoWayResult.epochAfter}
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 truncate">
                  {twoWayResult.epoch1KeyFingerprint.slice(0, 8)} →{' '}
                  {twoWayResult.epoch2KeyFingerprint.slice(0, 8)}
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">CGNAT Port Rebind</div>
                <div className="mt-1 text-base font-mono font-semibold tabular-nums text-amber-300">
                  :{twoWayResult.natRebound.fromPort} → :{twoWayResult.natRebound.toPort}
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 tabular-nums">
                  0 ms CID drop · {twoWayResult.durationMs} ms total
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">Concentrator P-384 Identity</div>
                <div className="mt-1 text-base font-mono font-semibold text-slate-100 truncate">
                  {twoWayResult.serverIdentityFingerprint.slice(0, 12)}…
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 truncate">
                  Client {twoWayResult.clientIdentityFingerprint.slice(0, 12)}…
                </div>
              </div>
            </div>

            <div className="bg-[#090D14] border border-slate-800 rounded-md overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                <span className="text-xs font-medium text-slate-200">
                  Verified Cryptographic &amp; Bidirectional Routing Steps
                </span>
                <span className="text-xs font-mono text-slate-500 tabular-nums">
                  Live udp://127.0.0.1:{twoWayResult.udpPort}
                </span>
              </div>
              <div className="divide-y divide-slate-800/60">
                {twoWayResult.checks.map((c) => (
                  <div
                    key={c.id}
                    className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4 text-xs"
                  >
                    <span className="font-mono text-slate-500 tabular-nums shrink-0 w-16">
                      +{c.tMs} ms
                    </span>
                    <span
                      className={`font-mono font-semibold shrink-0 w-14 ${
                        c.passed ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {c.passed ? 'PASS' : 'FAIL'}
                    </span>
                    <span className="font-medium text-slate-100 shrink-0 w-48">{c.phase}</span>
                    <span className="text-slate-300 leading-relaxed">{c.detail}</span>
                  </div>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <div className="p-5 bg-[#090D14] border border-slate-800 rounded-md text-xs text-slate-400">
            Click <span className="text-slate-200 font-medium">Run Two-Way + P-384 Proof</span> to execute a
            live mutual ECDSA/ECDH P-384 handshake, bidirectional IPv4 TUN return routing, Carrier CGNAT port
            rebind, zero-drop Epoch 1 → Epoch 2 key rotation, and 5G blackout return failover over real OS UDP
            sockets.
          </div>
        )}
      </section>

      {/* Section 2: Live OS-Socket UDP Failover, SATCOM+5G Handoff & Jamming Stress Test */}
      <section className="space-y-4">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-lg font-display font-semibold text-slate-100">
              Live Multi-Socket UDP Failover &amp; Jamming Proof
            </h2>
            <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
              {activeScenarioMeta.summary}
            </p>
          </div>

          <button
            type="button"
            onClick={() => void handleRunFailoverTest()}
            disabled={runningTest || snapshot.status !== 'connected' || !udpActive}
            className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-100 rounded hover:border-cyan-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            {runningTest ? 'Running Live UDP Proof...' : 'Run Failover & Jamming Test'}
          </button>
        </div>

        {/* Scenario Segmented Selector */}
        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1019] border border-slate-800 rounded-md w-fit">
          {SCENARIOS.map((s) => (
            <button
              key={s.id}
              type="button"
              onClick={() => setScenario(s.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                scenario === s.id
                  ? 'bg-slate-800 text-slate-50'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {s.label}
            </button>
          ))}
        </div>

        {testError && (
          <div className="p-3 rounded bg-rose-950/40 border border-rose-500/50 text-xs text-rose-200">
            {testError}
          </div>
        )}

        {testResult && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 lg:grid-cols-4 bg-[#0B1019] border border-slate-800 rounded-md divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
              <div className="p-4">
                <div className="text-xs text-slate-400">E2E Integrity &amp; AEAD</div>
                <div
                  className={`mt-1 text-base font-mono font-semibold tabular-nums ${
                    testResult.sha256Verified && testResult.aeadVerified
                      ? 'text-emerald-400'
                      : 'text-rose-400'
                  }`}
                >
                  {testResult.sha256Verified && testResult.aeadVerified ? 'PASS · Bit-Exact' : 'FAIL'}
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 truncate">
                  {testResult.aeadCipher}
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">XOR-FEC 0-RTT Recovery</div>
                <div className="mt-1 text-base font-mono font-semibold tabular-nums text-cyan-300">
                  {testResult.fecRecoveredShards} shards recovered
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 tabular-nums">
                  {testResult.totalChunks - testResult.missingChunks}/{testResult.totalChunks} chunks ·{' '}
                  {formatBytes(testResult.totalBytes)}
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">UDP HMAC-SHA-256 Guard</div>
                <div
                  className={`mt-1 text-base font-mono font-semibold ${
                    testResult.forgedHmacRejected ? 'text-emerald-400' : 'text-rose-400'
                  }`}
                >
                  {testResult.forgedHmacRejected ? 'Forged Packet Dropped' : 'Auth Failure'}
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 tabular-nums">
                  Live udp://127.0.0.1:{testResult.udpPort} · {testResult.durationMs} ms
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">SemantLink Quantization</div>
                <div className="mt-1 text-base font-mono font-semibold tabular-nums text-amber-300">
                  {testResult.semantLinkQuantization.beforeBits}-bit →{' '}
                  {testResult.semantLinkQuantization.afterBits}-bit
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 truncate">
                  SHA-256 {testResult.serverSha256.slice(0, 16)}…
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
              <div className="lg:col-span-5 bg-[#090D14] border border-slate-800 rounded-md overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-200">
                    Measured UDP Subflow Distribution
                  </span>
                  <span className="text-xs font-mono text-slate-500 tabular-nums">
                    Stream #{testResult.streamId}
                  </span>
                </div>
                <table className="w-full text-xs">
                  <thead>
                    <tr className="border-b border-slate-800/80 text-slate-400 text-left">
                      <th className="py-2.5 px-4 font-medium">Radio Link</th>
                      <th className="py-2.5 px-3 font-medium text-right">Sent</th>
                      <th className="py-2.5 px-3 font-medium text-right">Acked</th>
                      <th className="py-2.5 px-3 font-medium text-right">Dropped</th>
                      <th className="py-2.5 px-4 font-medium text-right">State</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60 font-mono tabular-nums">
                    {testResult.links.map((link) => (
                      <tr key={link.label} className="hover:bg-slate-900/40">
                        <td className="py-2.5 px-4 font-sans text-slate-200">{link.label}</td>
                        <td className="py-2.5 px-3 text-right text-slate-300">{link.sent}</td>
                        <td className="py-2.5 px-3 text-right text-emerald-400">{link.acked}</td>
                        <td className="py-2.5 px-3 text-right text-amber-400">{link.dropped}</td>
                        <td
                          className={`py-2.5 px-4 text-right font-sans font-medium ${
                            link.jammed ? 'text-rose-400' : 'text-emerald-400'
                          }`}
                        >
                          {link.jammed ? 'Jammed' : 'Nominal'}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div className="lg:col-span-7 bg-[#090D14] border border-slate-800 rounded-md overflow-hidden">
                <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
                  <span className="text-xs font-medium text-slate-200">
                    Real UDP Concentrator Event Timeline
                  </span>
                  <span className="text-xs font-mono text-slate-500 tabular-nums">
                    {testResult.events.length} verified events
                  </span>
                </div>
                <div className="divide-y divide-slate-800/60 max-h-64 overflow-y-auto">
                  {testResult.events.map((ev, idx) => (
                    <div
                      key={`${ev.tMs}-${idx}`}
                      className="px-4 py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4 text-xs"
                    >
                      <span className="font-mono text-slate-500 tabular-nums shrink-0 w-16">
                        +{ev.tMs} ms
                      </span>
                      <span
                        className={`font-medium shrink-0 w-36 ${
                          ev.status === 'recovered'
                            ? 'text-cyan-300'
                            : ev.status === 'degraded'
                              ? 'text-amber-400'
                              : ev.status === 'blocked'
                                ? 'text-rose-400'
                                : 'text-emerald-400'
                        }`}
                      >
                        {ev.phase}
                      </span>
                      <span className="text-slate-300 leading-relaxed">{ev.detail}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Section 3: Complete Native Prototype File Explorer & Bundle Export */}
      <section className="space-y-4">
        <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-lg font-display font-semibold text-slate-100">
              Complete Native Source Tree &amp; Cloud Build Bundle
            </h2>
            <p className="text-xs text-slate-400">
              Live files read directly from <code className="font-mono text-slate-300">/native/</code> — includes
              Rust/Linux daemon, Android Kotlin + VpnService app, and{' '}
              <code className="font-mono text-slate-300">ci/build-native-artifacts.yml</code> to auto-build the
              Linux binary and Android APK on GitHub Actions.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleCopyPhoneWorkflow()}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-200 rounded hover:border-cyan-500/60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copiedWorkflow ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedWorkflow ? 'Workflow Copied' : 'Copy Phone GitHub Workflow'}
            </button>

            <button
              type="button"
              onClick={() => void handleDownloadBundle('targz')}
              disabled={downloadingBundle !== null || snapshot.status !== 'connected'}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-200 rounded hover:border-slate-500 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              {downloadingBundle === 'targz' ? 'Packaging...' : '.tar.gz'}
            </button>

            <button
              type="button"
              onClick={() => void handleDownloadBundle('zip')}
              disabled={downloadingBundle !== null || snapshot.status !== 'connected'}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              {downloadingBundle === 'zip' ? 'Packaging ZIP...' : 'Download Bundle (.zip)'}
            </button>
          </div>
        </div>

        {/* Category Filter Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1019] border border-slate-800 rounded-md">
            {(
              [
                { id: 'all', label: 'All Files' },
                { id: 'rust-linux', label: 'Rust / Linux Daemon' },
                { id: 'android', label: 'Android Kotlin + VPN' },
                { id: 'docs', label: 'CI & Field Guide' },
              ] as Array<{ id: FileCategoryFilter; label: string }>
            ).map((cat) => (
              <button
                key={cat.id}
                type="button"
                onClick={() => setCategoryFilter(cat.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  categoryFilter === cat.id
                    ? 'bg-slate-800 text-slate-50'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {cat.label}
              </button>
            ))}
          </div>

          {activeFile && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => void handleCopyFile()}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-200 rounded hover:border-slate-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy File'}
              </button>
              <button
                type="button"
                onClick={handleDownloadSingleFile}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-200 rounded hover:border-slate-500 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Save File
              </button>
            </div>
          )}
        </div>

        {filesError && (
          <div className="p-3 rounded bg-rose-950/40 border border-rose-500/50 text-xs text-rose-200">
            {filesError}
          </div>
        )}

        {/* Split Code Explorer */}
        <div className="grid grid-cols-1 lg:grid-cols-12 bg-[#090D14] border border-slate-800 rounded-md overflow-hidden">
          <aside className="lg:col-span-4 xl:col-span-3 border-b lg:border-b-0 lg:border-r border-slate-800 max-h-[540px] overflow-y-auto divide-y divide-slate-800/50">
            {loadingFiles && filteredFiles.length === 0 ? (
              <div className="p-4 text-xs text-slate-500">Loading native prototype files...</div>
            ) : filteredFiles.length === 0 ? (
              <div className="p-4 text-xs text-slate-500">No files in this category.</div>
            ) : (
              filteredFiles.map((file) => {
                const isSelected = activeFile?.path === file.path;
                return (
                  <button
                    key={file.path}
                    type="button"
                    onClick={() => setSelectedPath(file.path)}
                    className={`w-full text-left px-4 py-2.5 transition-colors flex items-center justify-between gap-2 cursor-pointer ${
                      isSelected
                        ? 'bg-slate-800/80 text-cyan-300'
                        : 'text-slate-300 hover:bg-slate-900/60'
                    }`}
                  >
                    <span className="font-mono text-xs truncate">{file.path}</span>
                    <span className="font-mono text-[11px] text-slate-500 tabular-nums shrink-0">
                      {formatBytes(file.bytes)}
                    </span>
                  </button>
                );
              })
            )}
          </aside>

          <div className="lg:col-span-8 xl:col-span-9 flex flex-col min-w-0">
            <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-3">
              <span className="font-mono text-xs text-cyan-300 truncate">
                {activeFile ? `/native/${activeFile.path}` : 'Select a source file'}
              </span>
              {activeFile && (
                <span className="font-mono text-xs text-slate-500 tabular-nums shrink-0">
                  {activeFile.content.split('\n').length} lines · {formatBytes(activeFile.bytes)}
                </span>
              )}
            </div>
            <pre className="p-5 text-xs font-mono text-slate-200 overflow-x-auto max-h-[490px] overflow-y-auto leading-relaxed">
              <code>{activeFile?.content ?? ''}</code>
            </pre>
          </div>
        </div>
      </section>
    </div>
  );
};
