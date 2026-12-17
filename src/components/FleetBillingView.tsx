import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  onAuthStateChanged,
  signInWithPopup,
  signOut,
  type User,
} from 'firebase/auth';
import {
  collection,
  doc,
  getDoc,
  getDocs,
  increment,
  limit,
  query,
  serverTimestamp,
  setDoc,
  Timestamp,
  updateDoc,
  where,
  writeBatch,
} from 'firebase/firestore';
import {
  Activity,
  Ban,
  Building2,
  Check,
  Copy,
  CreditCard,
  KeyRound,
  LogIn,
  LogOut,
  Plus,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import {
  auth,
  db,
  googleProvider,
  handleFirestoreError,
  OperationType,
} from '../firebase';
import type { ClientSnapshot } from '../transport/StrataClient';

interface FleetBillingViewProps {
  snapshot: ClientSnapshot;
}

type PlanTier = 'starter' | 'pro' | 'enterprise';
type AuRegion = 'australia-southeast1' | 'australia-southeast2';
type DevicePlatform = 'android' | 'rust-linux' | 'browser';

interface CustomerAccountDoc {
  ownerId: string;
  companyName: string;
  planTier: PlanTier;
  region: AuRegion;
  monthlyQuotaGb: number;
  usedBytes: number;
  activeDeviceCount: number;
  createdAt?: Timestamp;
  updatedAt?: Timestamp;
}

interface DeviceFleetKeyDoc {
  id: string;
  ownerId: string;
  deviceName: string;
  platform: DevicePlatform;
  keyPrefix: string;
  keyHashSha256: string;
  status: 'active' | 'revoked';
  bondedBytes: number;
  createdAt?: Timestamp;
  updatedAt?: Timestamp;
}

interface UsageRecordDoc {
  id: string;
  ownerId: string;
  deviceKeyId: string;
  sessionCid: string;
  bytesBonded: number;
  fecRecoveredShards: number;
  estimatedCostAud: number;
  recordedAt?: Timestamp;
}

const PLAN_CATALOG: Record<
  PlanTier,
  { label: string; quotaGb: number; monthlyAud: number; overageAudPerGb: number }
> = {
  starter: { label: 'Starter Fleet', quotaGb: 100, monthlyAud: 49, overageAudPerGb: 0.25 },
  pro: { label: 'Pro Field Ops', quotaGb: 1000, monthlyAud: 199, overageAudPerGb: 0.18 },
  enterprise: { label: 'Enterprise / Gov', quotaGb: 10000, monthlyAud: 799, overageAudPerGb: 0.12 },
};

function formatDataSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(3)} GB`;
}

async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function generateSecureId(prefix: string): string {
  const rand = new Uint8Array(10);
  crypto.getRandomValues(rand);
  const hex = Array.from(rand)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `${prefix}_${hex}`;
}

async function copySafely(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // iframe fallback below
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

export const FleetBillingView: React.FC<FleetBillingViewProps> = ({ snapshot }) => {
  const [authReady, setAuthReady] = useState(false);
  const [user, setUser] = useState<User | null>(null);
  const [authBusy, setAuthBusy] = useState(false);
  const [uiError, setUiError] = useState<string | null>(null);
  const [uiNotice, setUiNotice] = useState<string | null>(null);

  const [account, setAccount] = useState<CustomerAccountDoc | null>(null);
  const [deviceKeys, setDeviceKeys] = useState<DeviceFleetKeyDoc[]>([]);
  const [usageRecords, setUsageRecords] = useState<UsageRecordDoc[]>([]);
  const [loadingWorkspace, setLoadingWorkspace] = useState(false);

  // Workspace setup/edit form
  const [companyInput, setCompanyInput] = useState('Strata Field Ops Pty Ltd');
  const [planInput, setPlanInput] = useState<PlanTier>('pro');
  const [regionInput, setRegionInput] = useState<AuRegion>('australia-southeast1');
  const [savingAccount, setSavingAccount] = useState(false);

  // Mint device key form
  const [deviceNameInput, setDeviceNameInput] = useState('');
  const [platformInput, setPlatformInput] = useState<DevicePlatform>('android');
  const [mintingKey, setMintingKey] = useState(false);
  const [oneTimeSecret, setOneTimeSecret] = useState<{
    deviceName: string;
    platform: DevicePlatform;
    secret: string;
  } | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);

  // Metering sync
  const [selectedMeterKeyId, setSelectedMeterKeyId] = useState('');
  const [syncingUsage, setSyncingUsage] = useState(false);
  const [revokingKeyId, setRevokingKeyId] = useState<string | null>(null);

  // Live concentrator key enforcement sync & verification
  const [guardSummary, setGuardSummary] = useState<{
    enforcementRequired: boolean;
    activeCount: number;
    revokedCount: number;
    totalSynced: number;
  } | null>(null);
  const [verifyKeyInput, setVerifyKeyInput] = useState('');
  const [verifyingKey, setVerifyingKey] = useState(false);
  const [verifyResult, setVerifyResult] = useState<{ ok: boolean; message: string } | null>(null);

  // Commercial Stripe Checkout & Signed Webhook verification
  const [billingConfig, setBillingConfig] = useState<{
    configured: boolean;
    webhookConfigured: boolean;
    currency: string;
    requiredEnvVars: string[];
  } | null>(null);
  const [startingCheckout, setStartingCheckout] = useState(false);
  const [checkoutNotice, setCheckoutNotice] = useState<string | null>(null);
  const [runningWebhookProof, setRunningWebhookProof] = useState(false);
  const [webhookProof, setWebhookProof] = useState<{
    ok: boolean;
    checks: Array<{ name: string; passed: boolean; detail: string }>;
  } | null>(null);

  const authHeaders = useMemo<Record<string, string>>(() => {
    const h: Record<string, string> = {};
    if (snapshot.cid && snapshot.token) {
      h['x-strata-cid'] = snapshot.cid;
      h.Authorization = `Bearer ${snapshot.token}`;
    }
    return h;
  }, [snapshot.cid, snapshot.token]);

  useEffect(() => {
    const unsub = onAuthStateChanged(auth, (u) => {
      setUser(u);
      setAuthReady(true);
    });
    return unsub;
  }, []);

  // Load concentrator Stripe billing status & device-key guard summary when session is connected
  useEffect(() => {
    if (snapshot.status !== 'connected' || !snapshot.cid || !snapshot.token) return;
    let cancelled = false;
    (async () => {
      try {
        const [billRes, fleetRes] = await Promise.all([
          fetch('/api/strata/billing/config', { headers: authHeaders }),
          fetch('/api/strata/fleet/status', { headers: authHeaders }),
        ]);
        if (!cancelled && billRes.ok) {
          setBillingConfig(await billRes.json());
        }
        if (!cancelled && fleetRes.ok) {
          setGuardSummary(await fleetRes.json());
        }
      } catch {
        // ignore transient startup fetches
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [snapshot.status, snapshot.cid, snapshot.token, authHeaders]);

  // Automatically sync SHA-256 device key digests (never raw secrets) to the live concentrator guard
  useEffect(() => {
    if (snapshot.status !== 'connected' || !snapshot.cid || !snapshot.token || !user || deviceKeys.length === 0) {
      return;
    }
    let cancelled = false;
    (async () => {
      try {
        const res = await fetch('/api/strata/fleet/keys/sync', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', ...authHeaders },
          body: JSON.stringify({
            keys: deviceKeys.map((k) => ({
              keyHashSha256: k.keyHashSha256,
              keyPrefix: k.keyPrefix,
              deviceName: k.deviceName,
              platform: k.platform,
              accountId: user.uid,
              status: k.status,
            })),
          }),
        });
        if (!cancelled && res.ok) {
          const data = await res.json();
          setGuardSummary({
            enforcementRequired: Boolean(data.enforcementRequired),
            activeCount: Number(data.activeCount ?? 0),
            revokedCount: Number(data.revokedCount ?? 0),
            totalSynced: Number(data.totalSynced ?? 0),
          });
        }
      } catch {
        // ignore background sync error
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [snapshot.status, snapshot.cid, snapshot.token, authHeaders, user, deviceKeys]);

  const loadWorkspaceData = useCallback(async (uid: string) => {
    setLoadingWorkspace(true);
    setUiError(null);
    const accountPath = `accounts/${uid}`;
    try {
      const accountSnap = await getDoc(doc(db, 'accounts', uid));
      if (!accountSnap.exists()) {
        setAccount(null);
        setDeviceKeys([]);
        setUsageRecords([]);
        return;
      }
      const acc = accountSnap.data() as CustomerAccountDoc;
      setAccount(acc);
      setCompanyInput(acc.companyName);
      setPlanInput(acc.planTier);
      setRegionInput(acc.region);

      const keysPath = `accounts/${uid}/deviceKeys`;
      let keysList: DeviceFleetKeyDoc[] = [];
      try {
        const keysQ = query(
          collection(db, 'accounts', uid, 'deviceKeys'),
          where('ownerId', '==', uid),
          limit(50)
        );
        const keysSnap = await getDocs(keysQ);
        keysList = keysSnap.docs
          .map((d) => ({
            id: d.id,
            ...(d.data() as Omit<DeviceFleetKeyDoc, 'id'>),
          }))
          .sort((a, b) => (b.createdAt?.toMillis() ?? 0) - (a.createdAt?.toMillis() ?? 0));
      } catch (err) {
        handleFirestoreError(err, OperationType.LIST, keysPath);
      }
      setDeviceKeys(keysList);
      const firstActive = keysList.find((k) => k.status === 'active');
      setSelectedMeterKeyId((prev) =>
        prev && keysList.some((k) => k.id === prev && k.status === 'active')
          ? prev
          : (firstActive?.id ?? '')
      );

      const usagePath = `accounts/${uid}/usageRecords`;
      try {
        const usageQ = query(
          collection(db, 'accounts', uid, 'usageRecords'),
          where('ownerId', '==', uid),
          limit(25)
        );
        const usageSnap = await getDocs(usageQ);
        setUsageRecords(
          usageSnap.docs
            .map((d) => ({
              id: d.id,
              ...(d.data() as Omit<UsageRecordDoc, 'id'>),
            }))
            .sort((a, b) => (b.recordedAt?.toMillis() ?? 0) - (a.recordedAt?.toMillis() ?? 0))
        );
      } catch (err) {
        handleFirestoreError(err, OperationType.LIST, usagePath);
      }
    } catch (err) {
      if (err instanceof Error && err.message.startsWith('{"error":')) {
        setUiError('Unable to load workspace permissions. Check your account sign-in status.');
      } else {
        handleFirestoreError(err, OperationType.GET, accountPath);
      }
    } finally {
      setLoadingWorkspace(false);
    }
  }, []);

  useEffect(() => {
    if (authReady && user) {
      void loadWorkspaceData(user.uid);
    } else if (authReady && !user) {
      setAccount(null);
      setDeviceKeys([]);
      setUsageRecords([]);
    }
  }, [authReady, user, loadWorkspaceData]);

  const handleSignIn = async () => {
    setAuthBusy(true);
    setUiError(null);
    try {
      await signInWithPopup(auth, googleProvider);
    } catch (err) {
      setUiError(err instanceof Error ? err.message : 'Google Sign-In failed.');
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSignOut = async () => {
    setAuthBusy(true);
    setOneTimeSecret(null);
    try {
      await signOut(auth);
    } finally {
      setAuthBusy(false);
    }
  };

  const handleSaveWorkspace = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || savingAccount) return;
    const cleanCompany = companyInput.trim().slice(0, 80);
    if (!cleanCompany) {
      setUiError('Company or fleet name is required (1–80 characters).');
      return;
    }

    const plan = PLAN_CATALOG[planInput];
    setSavingAccount(true);
    setUiError(null);
    setUiNotice(null);
    const path = `accounts/${user.uid}`;
    try {
      const ref = doc(db, 'accounts', user.uid);
      if (!account) {
        await setDoc(ref, {
          ownerId: user.uid,
          companyName: cleanCompany,
          planTier: planInput,
          region: regionInput,
          monthlyQuotaGb: plan.quotaGb,
          usedBytes: 0,
          activeDeviceCount: 0,
          createdAt: serverTimestamp(),
          updatedAt: serverTimestamp(),
        });
        setUiNotice(`Customer workspace "${cleanCompany}" created in ${regionInput}.`);
      } else {
        await updateDoc(ref, {
          companyName: cleanCompany,
          planTier: planInput,
          region: regionInput,
          monthlyQuotaGb: plan.quotaGb,
          updatedAt: serverTimestamp(),
        });
        setUiNotice(`Workspace settings updated (${plan.label} · ${regionInput}).`);
      }
      await loadWorkspaceData(user.uid);
    } catch (err) {
      handleFirestoreError(err, account ? OperationType.UPDATE : OperationType.CREATE, path);
    } finally {
      setSavingAccount(false);
    }
  };

  const handleMintDeviceKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !account || mintingKey) return;
    const cleanDevice = deviceNameInput.trim().slice(0, 64);
    if (!cleanDevice) {
      setUiError('Enter a device label (e.g. Samsung S24 Field Unit 1).');
      return;
    }

    setMintingKey(true);
    setUiError(null);
    setUiNotice(null);
    const keyId = generateSecureId('dev');
    const rawBytes = new Uint8Array(24);
    crypto.getRandomValues(rawBytes);
    const randomHex = Array.from(rawBytes)
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const fullSecret = `sk_strata_live_${randomHex}`;
    const keyPrefix = fullSecret.slice(0, 23);
    const keyHashSha256 = await sha256Hex(fullSecret);

    const keyPath = `accounts/${user.uid}/deviceKeys/${keyId}`;
    try {
      const batch = writeBatch(db);
      batch.set(doc(db, 'accounts', user.uid, 'deviceKeys', keyId), {
        ownerId: user.uid,
        deviceName: cleanDevice,
        platform: platformInput,
        keyPrefix,
        keyHashSha256,
        status: 'active',
        bondedBytes: 0,
        createdAt: serverTimestamp(),
        updatedAt: serverTimestamp(),
      });
      batch.update(doc(db, 'accounts', user.uid), {
        activeDeviceCount: increment(1),
        updatedAt: serverTimestamp(),
      });
      await batch.commit();

      setOneTimeSecret({ deviceName: cleanDevice, platform: platformInput, secret: fullSecret });
      setVerifyKeyInput(fullSecret);
      setDeviceNameInput('');
      setUiNotice(`Minted device fleet key "${cleanDevice}". Copy the secret now — only its SHA-256 hash is stored and synced to the concentrator guard.`);
      await loadWorkspaceData(user.uid);
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, keyPath);
    } finally {
      setMintingKey(false);
    }
  };

  const handleRevokeDeviceKey = async (keyDoc: DeviceFleetKeyDoc) => {
    if (!user || !account || keyDoc.status !== 'active' || revokingKeyId) return;
    setRevokingKeyId(keyDoc.id);
    setUiError(null);
    setUiNotice(null);
    const keyPath = `accounts/${user.uid}/deviceKeys/${keyDoc.id}`;
    try {
      const activeRemaining = Math.max(
        0,
        deviceKeys.filter((k) => k.status === 'active').length - 1
      );
      const batch = writeBatch(db);
      batch.update(doc(db, 'accounts', user.uid, 'deviceKeys', keyDoc.id), {
        status: 'revoked',
        updatedAt: serverTimestamp(),
      });
      batch.update(doc(db, 'accounts', user.uid), {
        activeDeviceCount: activeRemaining,
        updatedAt: serverTimestamp(),
      });
      await batch.commit();
      setUiNotice(`Revoked device key "${keyDoc.deviceName}" permanently.`);
      await loadWorkspaceData(user.uid);
    } catch (err) {
      handleFirestoreError(err, OperationType.UPDATE, keyPath);
    } finally {
      setRevokingKeyId(null);
    }
  };

  const handleRecordLiveUsage = async () => {
    if (!user || !account || !selectedMeterKeyId || syncingUsage) return;
    const rawCid = (snapshot.cid || '').toLowerCase();
    const safeCid = /^[0-9a-f]{16}$/.test(rawCid) ? rawCid : '0000000000000000';
    const liveBytes = Math.max(
      1024,
      Math.min(10737418240, Math.round(snapshot.serverState?.totalBytes || 65536))
    );
    const fecRecovered = Math.max(
      0,
      Math.min(100000, Math.round(snapshot.serverState?.totalFecRecovered || 0))
    );
    const plan = PLAN_CATALOG[account.planTier];
    const gb = liveBytes / (1024 * 1024 * 1024);
    const estimatedCostAud = Number((gb * plan.overageAudPerGb).toFixed(4));

    const recordId = generateSecureId('use');
    const usagePath = `accounts/${user.uid}/usageRecords/${recordId}`;
    setSyncingUsage(true);
    setUiError(null);
    setUiNotice(null);
    try {
      const batch = writeBatch(db);
      batch.set(doc(db, 'accounts', user.uid, 'usageRecords', recordId), {
        ownerId: user.uid,
        deviceKeyId: selectedMeterKeyId,
        sessionCid: safeCid,
        bytesBonded: liveBytes,
        fecRecoveredShards: fecRecovered,
        estimatedCostAud,
        recordedAt: serverTimestamp(),
      });
      batch.update(doc(db, 'accounts', user.uid), {
        usedBytes: increment(liveBytes),
        updatedAt: serverTimestamp(),
      });
      batch.update(doc(db, 'accounts', user.uid, 'deviceKeys', selectedMeterKeyId), {
        bondedBytes: increment(liveBytes),
        updatedAt: serverTimestamp(),
      });
      await batch.commit();
      setUiNotice(
        `Metered ${formatDataSize(liveBytes)} (CID ${safeCid.slice(0, 8)}…) to immutable billing ledger.`
      );
      await loadWorkspaceData(user.uid);
    } catch (err) {
      handleFirestoreError(err, OperationType.CREATE, usagePath);
    } finally {
      setSyncingUsage(false);
    }
  };

  const activeKeys = useMemo(
    () => deviceKeys.filter((k) => k.status === 'active'),
    [deviceKeys]
  );

  const billingSummary = useMemo(() => {
    if (!account) return null;
    const plan = PLAN_CATALOG[account.planTier];
    const usedGb = account.usedBytes / (1024 * 1024 * 1024);
    const overageGb = Math.max(0, usedGb - account.monthlyQuotaGb);
    const totalEstimatedAud = plan.monthlyAud + overageGb * plan.overageAudPerGb;
    const pct = Math.min(100, (usedGb / Math.max(1, account.monthlyQuotaGb)) * 100);
    return { plan, usedGb, overageGb, totalEstimatedAud, pct };
  }, [account]);

  const handleCopyOneTimeSecret = async () => {
    if (!oneTimeSecret) return;
    if (await copySafely(oneTimeSecret.secret)) {
      setCopiedSecret(true);
      setTimeout(() => setCopiedSecret(false), 1800);
    }
  };

  const handleVerifyKeyAgainstConcentrator = async () => {
    if (!snapshot.cid || !snapshot.token || verifyingKey) return;
    const candidate = verifyKeyInput.trim();
    if (!candidate) {
      setVerifyResult({ ok: false, message: 'Paste a minted sk_strata_live_... device key to verify.' });
      return;
    }
    setVerifyingKey(true);
    setVerifyResult(null);
    try {
      const res = await fetch('/api/strata/fleet/verify-key', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({ deviceKey: candidate }),
      });
      const data = await res.json();
      if (res.ok && data.ok) {
        setVerifyResult({
          ok: true,
          message: `ACCEPTED (HTTP 200) · Authorized "${data.entry.deviceName}" (${data.entry.platform}) via constant-time SHA-256.`,
        });
      } else {
        setVerifyResult({
          ok: false,
          message: `BLOCKED (HTTP ${res.status}) · ${data.error || 'Key rejected by concentrator.'}`,
        });
      }
    } catch (err) {
      setVerifyResult({
        ok: false,
        message: err instanceof Error ? err.message : 'Concentrator verification request failed.',
      });
    } finally {
      setVerifyingKey(false);
    }
  };

  const handleStartStripeCheckout = async () => {
    if (!user || !account || !snapshot.cid || !snapshot.token || startingCheckout) return;
    setStartingCheckout(true);
    setCheckoutNotice(null);
    try {
      const res = await fetch('/api/strata/billing/checkout-session', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({
          planId: account.planTier,
          accountId: user.uid,
          customerEmail: user.email || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        setCheckoutNotice(
          data.error || `Stripe Checkout unavailable (HTTP ${res.status}).`
        );
        return;
      }
      if (typeof data.url === 'string' && data.url.startsWith('https://')) {
        window.location.assign(data.url);
      }
    } catch (err) {
      setCheckoutNotice(err instanceof Error ? err.message : 'Unable to start Stripe Checkout.');
    } finally {
      setStartingCheckout(false);
    }
  };

  const handleRunWebhookSelfTest = async () => {
    if (!snapshot.cid || !snapshot.token || runningWebhookProof) return;
    setRunningWebhookProof(true);
    setCheckoutNotice(null);
    try {
      const res = await fetch('/api/strata/billing/webhook-self-test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...authHeaders },
        body: JSON.stringify({}),
      });
      const data = await res.json();
      if (!res.ok) {
        setCheckoutNotice(data.error || `Webhook proof failed (HTTP ${res.status}).`);
        return;
      }
      setWebhookProof(data);
    } catch (err) {
      setCheckoutNotice(err instanceof Error ? err.message : 'Signed webhook self-test failed.');
    } finally {
      setRunningWebhookProof(false);
    }
  };

  return (
    <div className="max-w-[1440px] mx-auto px-4 sm:px-6 py-8 space-y-8">
      {/* Header */}
      <section className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="max-w-3xl space-y-2">
          <h1 className="text-2xl sm:text-3xl font-display font-semibold text-slate-50 tracking-tight [text-wrap:balance]">
            Customer Accounts, Device Fleet Keys &amp; Usage Metering
          </h1>
          <p className="text-sm text-slate-400 leading-relaxed">
            Multi-tenant commercial workspace backed by Firebase Authentication and hardened Firestore security
            rules. Mint revocable SHA-256 device keys for Android and Rust/Linux field agents and meter live
            bonded traffic into an immutable billing ledger.
          </p>
        </div>

        <div className="flex items-center gap-3 shrink-0">
          {!authReady ? (
            <span className="text-xs font-mono text-slate-500">Checking auth...</span>
          ) : user ? (
            <>
              <div className="text-right">
                <div className="text-xs font-medium text-slate-200">{user.displayName || 'Customer Admin'}</div>
                <div className="text-[11px] font-mono text-slate-500">{user.email}</div>
              </div>
              <button
                type="button"
                onClick={() => void handleSignOut()}
                disabled={authBusy}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-200 rounded hover:border-slate-500 disabled:opacity-50 cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                Sign Out
              </button>
            </>
          ) : (
            <button
              type="button"
              onClick={() => void handleSignIn()}
              disabled={authBusy}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 transition-colors cursor-pointer"
            >
              <LogIn className="w-3.5 h-3.5" />
              {authBusy ? 'Signing in...' : 'Sign In with Google'}
            </button>
          )}
        </div>
      </section>

      {uiNotice && (
        <div className="p-3 rounded bg-emerald-950/40 border border-emerald-500/40 text-xs text-emerald-200">
          {uiNotice}
        </div>
      )}

      {uiError && (
        <div className="p-3 rounded bg-rose-950/40 border border-rose-500/50 text-xs text-rose-200">
          {uiError}
        </div>
      )}

      {/* Unauthenticated Gate */}
      {authReady && !user && (
        <section className="p-6 bg-[#0B1019] border border-slate-800 rounded-md space-y-4">
          <div className="flex items-start gap-3">
            <Building2 className="w-5 h-5 text-cyan-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <h2 className="text-base font-display font-semibold text-slate-100">
                Sign in to manage your commercial fleet &amp; billing
              </h2>
              <p className="text-xs text-slate-400 max-w-2xl leading-relaxed">
                Each customer workspace is cryptographically isolated to your verified Google account UID.
                Once signed in, you can provision your Australian region plan, generate revocable device API
                keys (only SHA-256 digests are persisted), and record live bonded GB usage.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => void handleSignIn()}
            disabled={authBusy}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 cursor-pointer"
          >
            <LogIn className="w-3.5 h-3.5" />
            Continue with Google Account
          </button>
        </section>
      )}

      {/* Authenticated SaaS Workspace */}
      {user && (
        <div className="space-y-8">
          {/* KPI Strip */}
          {account && billingSummary && (
            <div className="grid grid-cols-2 lg:grid-cols-4 bg-[#0B1019] border border-slate-800 rounded-md divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
              <div className="p-4">
                <div className="text-xs text-slate-400">Active Subscription</div>
                <div className="mt-1 text-base font-mono font-semibold text-slate-100">
                  {billingSummary.plan.label}
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500">
                  AUD ${billingSummary.plan.monthlyAud}/mo · {account.region}
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">Metered Bonded Traffic</div>
                <div className="mt-1 text-base font-mono font-semibold text-cyan-300 tabular-nums">
                  {formatDataSize(account.usedBytes)}
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 tabular-nums">
                  {billingSummary.pct.toFixed(2)}% of {account.monthlyQuotaGb.toLocaleString()} GB quota
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">Active Device Fleet Keys</div>
                <div className="mt-1 text-base font-mono font-semibold text-emerald-400 tabular-nums">
                  {activeKeys.length} Active / {deviceKeys.length} Total
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500">
                  SHA-256 hashed · Terminal revoke
                </div>
              </div>

              <div className="p-4">
                <div className="text-xs text-slate-400">Estimated Cycle Invoice</div>
                <div className="mt-1 text-base font-mono font-semibold text-amber-300 tabular-nums">
                  AUD ${billingSummary.totalEstimatedAud.toFixed(2)}
                </div>
                <div className="mt-1 text-xs font-mono text-slate-500 tabular-nums">
                  Overage AUD ${billingSummary.plan.overageAudPerGb.toFixed(2)}/GB
                </div>
              </div>
            </div>
          )}

          {/* Row 1: Workspace Configuration + Mint Device Fleet Key */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            <form
              onSubmit={(e) => void handleSaveWorkspace(e)}
              className="lg:col-span-5 bg-[#090D14] border border-slate-800 rounded-md p-5 space-y-4"
            >
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-display font-semibold text-slate-100">
                  {account ? 'Customer Workspace & Plan' : '1. Create Customer Workspace'}
                </h2>
                {loadingWorkspace && (
                  <span className="text-[11px] font-mono text-slate-500">Syncing...</span>
                )}
              </div>

              <div className="space-y-3">
                <label className="block space-y-1">
                  <span className="text-xs text-slate-400">Organization / Fleet Name</span>
                  <input
                    type="text"
                    value={companyInput}
                    onChange={(e) => setCompanyInput(e.target.value)}
                    maxLength={80}
                    required
                    className="w-full px-3 py-2 text-xs font-mono bg-[#0B1019] border border-slate-700 rounded text-slate-100 focus:outline-none focus:border-cyan-400"
                    placeholder="Acme Field Operations Pty Ltd"
                  />
                </label>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <label className="block space-y-1">
                    <span className="text-xs text-slate-400">Billing Tier</span>
                    <select
                      value={planInput}
                      onChange={(e) => setPlanInput(e.target.value as PlanTier)}
                      className="w-full px-3 py-2 text-xs font-mono bg-[#0B1019] border border-slate-700 rounded text-slate-100 focus:outline-none focus:border-cyan-400"
                    >
                      <option value="starter">Starter · 100 GB · $49 AUD</option>
                      <option value="pro">Pro · 1,000 GB · $199 AUD</option>
                      <option value="enterprise">Enterprise · 10 TB · $799 AUD</option>
                    </select>
                  </label>

                  <label className="block space-y-1">
                    <span className="text-xs text-slate-400">Australian Cloud Region</span>
                    <select
                      value={regionInput}
                      onChange={(e) => setRegionInput(e.target.value as AuRegion)}
                      className="w-full px-3 py-2 text-xs font-mono bg-[#0B1019] border border-slate-700 rounded text-slate-100 focus:outline-none focus:border-cyan-400"
                    >
                      <option value="australia-southeast1">Sydney (australia-southeast1)</option>
                      <option value="australia-southeast2">Melbourne (australia-southeast2)</option>
                    </select>
                  </label>
                </div>
              </div>

              <button
                type="submit"
                disabled={savingAccount}
                className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
              >
                <Building2 className="w-3.5 h-3.5" />
                {savingAccount
                  ? 'Saving...'
                  : account
                    ? 'Update Workspace & Plan'
                    : 'Create Customer Workspace'}
              </button>
            </form>

            {/* Mint Revocable Device Key */}
            <form
              onSubmit={(e) => void handleMintDeviceKey(e)}
              className="lg:col-span-7 bg-[#090D14] border border-slate-800 rounded-md p-5 space-y-4"
            >
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-sm font-display font-semibold text-slate-100">
                  Mint Revocable Device Fleet Key
                </h2>
                <span className="text-[11px] font-mono text-slate-500">
                  SHA-256 Digest Only · Zero Raw Secrets Stored
                </span>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-12 gap-3">
                <label className="sm:col-span-7 block space-y-1">
                  <span className="text-xs text-slate-400">Device Label</span>
                  <input
                    type="text"
                    value={deviceNameInput}
                    onChange={(e) => setDeviceNameInput(e.target.value)}
                    maxLength={64}
                    disabled={!account}
                    placeholder="Samsung 5G Field Phone #1"
                    className="w-full px-3 py-2 text-xs font-mono bg-[#0B1019] border border-slate-700 rounded text-slate-100 disabled:opacity-50 focus:outline-none focus:border-cyan-400"
                  />
                </label>

                <label className="sm:col-span-5 block space-y-1">
                  <span className="text-xs text-slate-400">Agent Platform</span>
                  <select
                    value={platformInput}
                    onChange={(e) => setPlatformInput(e.target.value as DevicePlatform)}
                    disabled={!account}
                    className="w-full px-3 py-2 text-xs font-mono bg-[#0B1019] border border-slate-700 rounded text-slate-100 disabled:opacity-50 focus:outline-none focus:border-cyan-400"
                  >
                    <option value="android">Android Dual-Radio APK</option>
                    <option value="rust-linux">Rust / Linux Field Gateway</option>
                    <option value="browser">Browser Operator Console</option>
                  </select>
                </label>
              </div>

              <button
                type="submit"
                disabled={!account || mintingKey}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold bg-emerald-400 text-slate-950 rounded hover:bg-emerald-300 disabled:opacity-50 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                {mintingKey ? 'Minting SHA-256 Key...' : 'Mint Device Fleet Key'}
              </button>

              {oneTimeSecret && (
                <div className="p-3.5 rounded bg-amber-950/30 border border-amber-500/50 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-amber-200">
                      One-Time Device Secret ({oneTimeSecret.deviceName}) — Copy Now
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopyOneTimeSecret()}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium bg-amber-400/20 border border-amber-400/50 text-amber-100 rounded hover:bg-amber-400/30 cursor-pointer"
                    >
                      {copiedSecret ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                      {copiedSecret ? 'Copied' : 'Copy Secret'}
                    </button>
                  </div>
                  <div className="font-mono text-xs text-amber-100 break-all bg-[#07090E] p-2.5 rounded border border-slate-800">
                    {oneTimeSecret.secret}
                  </div>
                  <div className="text-[11px] text-amber-300/80">
                    This secret is shown once in volatile memory and never persisted to Firestore or browser storage.
                  </div>
                </div>
              )}
            </form>
          </div>

          {/* Row 2: Active & Revoked Device Fleet Keys Table */}
          {account && (
            <section className="bg-[#090D14] border border-slate-800 rounded-md overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-3">
                <div className="flex items-center gap-2 text-xs font-medium text-slate-200">
                  <KeyRound className="w-4 h-4 text-cyan-400" />
                  <span>Enrolled Device Fleet Keys ({deviceKeys.length})</span>
                </div>
                <button
                  type="button"
                  onClick={() => void loadWorkspaceData(user.uid)}
                  className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-slate-200 cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  Refresh
                </button>
              </div>

              {deviceKeys.length === 0 ? (
                <div className="p-5 text-xs text-slate-500">
                  No device fleet keys minted yet. Create your first Android or Rust/Linux device key above.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-slate-800/80 text-slate-400 text-left">
                        <th className="py-2.5 px-4 font-medium">Device</th>
                        <th className="py-2.5 px-3 font-medium">Platform</th>
                        <th className="py-2.5 px-3 font-medium">Key Prefix</th>
                        <th className="py-2.5 px-3 font-medium text-right">Metered</th>
                        <th className="py-2.5 px-3 font-medium">Status</th>
                        <th className="py-2.5 px-4 font-medium text-right">Action</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60 font-mono tabular-nums">
                      {deviceKeys.map((k) => (
                        <tr key={k.id} className="hover:bg-slate-900/40">
                          <td className="py-2.5 px-4 font-sans text-slate-100 font-medium">
                            {k.deviceName}
                          </td>
                          <td className="py-2.5 px-3 text-slate-400">{k.platform}</td>
                          <td className="py-2.5 px-3 text-cyan-300">{k.keyPrefix}…</td>
                          <td className="py-2.5 px-3 text-right text-slate-300">
                            {formatDataSize(k.bondedBytes)}
                          </td>
                          <td
                            className={`py-2.5 px-3 font-sans font-medium ${
                              k.status === 'active' ? 'text-emerald-400' : 'text-rose-400'
                            }`}
                          >
                            {k.status === 'active' ? 'Active' : 'Revoked (Locked)'}
                          </td>
                          <td className="py-2.5 px-4 text-right">
                            {k.status === 'active' ? (
                              <button
                                type="button"
                                onClick={() => void handleRevokeDeviceKey(k)}
                                disabled={revokingKeyId === k.id}
                                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-sans font-medium bg-rose-950/40 border border-rose-500/40 text-rose-200 rounded hover:bg-rose-900/50 disabled:opacity-50 cursor-pointer"
                              >
                                <Ban className="w-3 h-3" />
                                {revokingKeyId === k.id ? 'Revoking...' : 'Revoke'}
                              </button>
                            ) : (
                              <span className="text-[11px] text-slate-600">Terminated</span>
                            )}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}

              {/* Live Concentrator Key Guard Verification Bar */}
              <div className="p-4 border-t border-slate-800 bg-[#070B12] space-y-2.5">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2 font-medium text-slate-200">
                    <ShieldCheck className="w-4 h-4 text-emerald-400" />
                    <span>Live Concentrator Key Guard (Constant-Time SHA-256)</span>
                  </div>
                  <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                    {guardSummary
                      ? `Synced: ${guardSummary.activeCount} active · ${guardSummary.revokedCount} revoked · Policy: ${
                          guardSummary.enforcementRequired ? 'FAIL-CLOSED REQUIRED' : 'OPTIONAL / READY'
                        }`
                      : 'Waiting for concentrator session...'}
                  </span>
                </div>
                <div className="flex flex-col sm:flex-row gap-2">
                  <input
                    type="text"
                    value={verifyKeyInput}
                    onChange={(e) => setVerifyKeyInput(e.target.value)}
                    placeholder="Paste sk_strata_live_... key to test live allow / revoke block"
                    className="flex-1 px-3 py-2 text-xs font-mono bg-[#0B1019] border border-slate-700 rounded text-slate-100 focus:outline-none focus:border-cyan-400"
                  />
                  <button
                    type="button"
                    onClick={() => void handleVerifyKeyAgainstConcentrator()}
                    disabled={verifyingKey || snapshot.status !== 'connected'}
                    className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 whitespace-nowrap cursor-pointer"
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    {verifyingKey ? 'Checking...' : 'Test Live Key Guard'}
                  </button>
                </div>
                {verifyResult && (
                  <div
                    className={`p-2.5 rounded text-xs font-mono border ${
                      verifyResult.ok
                        ? 'bg-emerald-950/40 border-emerald-500/40 text-emerald-200'
                        : 'bg-rose-950/40 border-rose-500/40 text-rose-200'
                    }`}
                  >
                    {verifyResult.message}
                  </div>
                )}
              </div>
            </section>
          )}

          {/* Row 3: Live Session Metering Sync & Immutable Usage Ledger */}
          {account && (
            <section className="bg-[#090D14] border border-slate-800 rounded-md overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div className="flex items-center gap-2 text-xs font-medium text-slate-200">
                  <Activity className="w-4 h-4 text-emerald-400" />
                  <span>Immutable Bonded Usage &amp; Billing Ledger ({usageRecords.length})</span>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    value={selectedMeterKeyId}
                    onChange={(e) => setSelectedMeterKeyId(e.target.value)}
                    disabled={activeKeys.length === 0}
                    className="px-3 py-1.5 text-xs font-mono bg-[#0B1019] border border-slate-700 rounded text-slate-100 disabled:opacity-50"
                  >
                    {activeKeys.length === 0 ? (
                      <option value="">Mint an active key first</option>
                    ) : (
                      activeKeys.map((k) => (
                        <option key={k.id} value={k.id}>
                          {k.deviceName} ({k.platform})
                        </option>
                      ))
                    )}
                  </select>

                  <button
                    type="button"
                    onClick={() => void handleRecordLiveUsage()}
                    disabled={!selectedMeterKeyId || syncingUsage}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold bg-cyan-500 text-slate-950 rounded hover:bg-cyan-400 disabled:opacity-50 cursor-pointer"
                  >
                    <Activity className="w-3.5 h-3.5" />
                    {syncingUsage
                      ? 'Recording...'
                      : `Meter Live Session (${formatDataSize(
                          Math.max(1024, snapshot.serverState?.totalBytes || 65536)
                        )})`}
                  </button>
                </div>
              </div>

              {usageRecords.length === 0 ? (
                <div className="p-5 text-xs text-slate-500">
                  No metered billing records yet. Run a bonded transfer or click{' '}
                  <span className="text-slate-300 font-medium">Meter Live Session</span> to commit an
                  immutable usage entry.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-slate-800/80 text-slate-400 text-left">
                        <th className="py-2.5 px-4 font-medium">Record ID</th>
                        <th className="py-2.5 px-3 font-medium">Session CID</th>
                        <th className="py-2.5 px-3 font-medium text-right">Bytes Bonded</th>
                        <th className="py-2.5 px-3 font-medium text-right">FEC Recovered</th>
                        <th className="py-2.5 px-4 font-medium text-right">Est. Charge (AUD)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/60 font-mono tabular-nums">
                      {usageRecords.map((rec) => (
                        <tr key={rec.id} className="hover:bg-slate-900/40">
                          <td className="py-2.5 px-4 text-slate-400">{rec.id}</td>
                          <td className="py-2.5 px-3 text-cyan-300">{rec.sessionCid}</td>
                          <td className="py-2.5 px-3 text-right text-slate-100">
                            {formatDataSize(rec.bytesBonded)}
                          </td>
                          <td className="py-2.5 px-3 text-right text-emerald-400">
                            {rec.fecRecoveredShards} shards
                          </td>
                          <td className="py-2.5 px-4 text-right text-amber-300">
                            ${rec.estimatedCostAud.toFixed(4)}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          )}

          {/* Row 4: Commercial Stripe Subscriptions & Signed Webhook Verification */}
          {account && (
            <section className="bg-[#090D14] border border-slate-800 rounded-md overflow-hidden">
              <div className="px-4 py-3 border-b border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div className="space-y-0.5">
                  <div className="flex items-center gap-2 text-xs font-medium text-slate-200">
                    <CreditCard className="w-4 h-4 text-cyan-400" />
                    <span>Stripe Commercial Subscriptions &amp; Raw-Body Signed Webhooks</span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-500">
                    Checkout API: {billingConfig?.configured ? 'LIVE CONFIGURED' : 'READY (SET STRIPE_SECRET_KEY IN PROD)'}{' '}
                    · Webhook Endpoint: POST /api/strata/billing/webhook (HMAC-SHA-256)
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => void handleRunWebhookSelfTest()}
                    disabled={runningWebhookProof || snapshot.status !== 'connected'}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium bg-[#0E1522] border border-slate-700 text-slate-100 rounded hover:border-cyan-400 disabled:opacity-50 cursor-pointer"
                  >
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                    {runningWebhookProof ? 'Verifying...' : 'Run Signed Webhook Proof'}
                  </button>

                  <button
                    type="button"
                    onClick={() => void handleStartStripeCheckout()}
                    disabled={startingCheckout || snapshot.status !== 'connected'}
                    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold bg-emerald-400 text-slate-950 rounded hover:bg-emerald-300 disabled:opacity-50 cursor-pointer"
                  >
                    <CreditCard className="w-3.5 h-3.5" />
                    {startingCheckout
                      ? 'Opening Stripe...'
                      : `Subscribe (${PLAN_CATALOG[account.planTier].label} · $${PLAN_CATALOG[account.planTier].monthlyAud} AUD/mo)`}
                  </button>
                </div>
              </div>

              <div className="p-4 space-y-3">
                {checkoutNotice && (
                  <div className="p-3 rounded bg-amber-950/30 border border-amber-500/40 text-xs text-amber-200">
                    {checkoutNotice}
                  </div>
                )}

                {webhookProof ? (
                  <div className="divide-y divide-slate-800/60 border border-slate-800 rounded bg-[#070B12]">
                    {webhookProof.checks.map((c) => (
                      <div
                        key={c.name}
                        className="px-3.5 py-2.5 flex flex-col sm:flex-row sm:items-baseline gap-1 sm:gap-4 text-xs"
                      >
                        <span
                          className={`font-mono font-semibold shrink-0 w-12 ${
                            c.passed ? 'text-emerald-400' : 'text-rose-400'
                          }`}
                        >
                          {c.passed ? 'PASS' : 'FAIL'}
                        </span>
                        <span className="font-medium text-slate-100 shrink-0 w-64">{c.name}</span>
                        <span className="text-slate-300">{c.detail}</span>
                      </div>
                    ))}
                  </div>
                ) : (
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Stripe subscription Checkout and raw-body HMAC-SHA-256 webhook verification are wired on the
                    server. Add <code className="font-mono text-cyan-300">STRIPE_SECRET_KEY</code> and{' '}
                    <code className="font-mono text-cyan-300">STRIPE_WEBHOOK_SECRET</code> to your Sydney Cloud
                    Run environment when you are ready to accept live AUD cards, or click{' '}
                    <span className="text-slate-200 font-medium">Run Signed Webhook Proof</span> right now to
                    verify constant-time HMAC signature and 5-minute replay protection.
                  </p>
                )}
              </div>
            </section>
          )}
        </div>
      )}
    </div>
  );
};
