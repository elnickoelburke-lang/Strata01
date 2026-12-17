/**
 * Strata Stripe Commercial Billing Integration (Checkout Sessions, Customer Portal & Signed Webhooks).
 *
 * Security model:
 * - Reads `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, and `STRIPE_PRICE_*` exclusively from server `process.env`.
 * - Never hardcodes or exposes secret keys to the client.
 * - Verifies `Stripe-Signature` webhooks using raw payload bytes, 5-minute replay tolerance,
 *   and constant-time `crypto.timingSafeEqual` over HMAC-SHA-256.
 */

import crypto from 'node:crypto';

export type BillingPlanId = 'starter' | 'pro' | 'enterprise';

export interface BillingPlanConfig {
  id: BillingPlanId;
  name: string;
  monthlyAud: number;
  quotaGb: number;
  overageAudPerGb: number;
  stripePriceEnvVar: string;
  stripePriceConfigured: boolean;
}

const STRIPE_API_BASE = 'https://api.stripe.com/v1';
const WEBHOOK_TOLERANCE_SEC = 300;

export function getStripeBillingConfig() {
  const secretConfigured = Boolean(process.env.STRIPE_SECRET_KEY?.trim());
  const webhookConfigured = Boolean(process.env.STRIPE_WEBHOOK_SECRET?.trim());
  const plans: BillingPlanConfig[] = [
    {
      id: 'starter',
      name: 'Starter Fleet',
      monthlyAud: 49,
      quotaGb: 100,
      overageAudPerGb: 0.25,
      stripePriceEnvVar: 'STRIPE_PRICE_STARTER',
      stripePriceConfigured: Boolean(process.env.STRIPE_PRICE_STARTER?.trim()),
    },
    {
      id: 'pro',
      name: 'Pro Field Ops',
      monthlyAud: 199,
      quotaGb: 1000,
      overageAudPerGb: 0.18,
      stripePriceEnvVar: 'STRIPE_PRICE_PRO',
      stripePriceConfigured: Boolean(process.env.STRIPE_PRICE_PRO?.trim()),
    },
    {
      id: 'enterprise',
      name: 'Enterprise / Gov',
      monthlyAud: 799,
      quotaGb: 10000,
      overageAudPerGb: 0.12,
      stripePriceEnvVar: 'STRIPE_PRICE_ENTERPRISE',
      stripePriceConfigured: Boolean(process.env.STRIPE_PRICE_ENTERPRISE?.trim()),
    },
  ];

  return {
    configured: secretConfigured,
    webhookConfigured,
    currency: 'AUD',
    plans,
    requiredEnvVars: [
      'STRIPE_SECRET_KEY',
      'STRIPE_WEBHOOK_SECRET',
      'STRIPE_PRICE_STARTER',
      'STRIPE_PRICE_PRO',
      'STRIPE_PRICE_ENTERPRISE',
    ],
  };
}

function getPriceIdForPlan(planId: BillingPlanId): string | null {
  if (planId === 'starter') return process.env.STRIPE_PRICE_STARTER?.trim() || null;
  if (planId === 'pro') return process.env.STRIPE_PRICE_PRO?.trim() || null;
  if (planId === 'enterprise') return process.env.STRIPE_PRICE_ENTERPRISE?.trim() || null;
  return null;
}

function assertSafeReturnUrl(urlStr: string): string {
  const parsed = new URL(urlStr);
  if (parsed.protocol !== 'https:' && parsed.hostname !== 'localhost' && parsed.hostname !== '127.0.0.1') {
    throw new Error('Checkout redirect URL must use https or localhost');
  }
  return parsed.toString();
}

export async function createStripeCheckoutSession(params: {
  planId: BillingPlanId;
  accountId: string;
  customerEmail?: string;
  successUrl: string;
  cancelUrl: string;
}): Promise<{ id: string; url: string }> {
  const secretKey = process.env.STRIPE_SECRET_KEY?.trim();
  if (!secretKey) {
    throw new Error('Stripe is not configured on this server (set STRIPE_SECRET_KEY in environment).');
  }

  const priceId = getPriceIdForPlan(params.planId);
  const safeSuccess = assertSafeReturnUrl(params.successUrl);
  const safeCancel = assertSafeReturnUrl(params.cancelUrl);

  const form = new URLSearchParams();
  form.set('mode', 'subscription');
  form.set('success_url', safeSuccess);
  form.set('cancel_url', safeCancel);
  form.set('client_reference_id', params.accountId.slice(0, 128));
  form.set('metadata[strata_account_id]', params.accountId.slice(0, 128));
  form.set('metadata[strata_plan_tier]', params.planId);
  if (params.customerEmail && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(params.customerEmail)) {
    form.set('customer_email', params.customerEmail);
  }

  if (priceId) {
    form.set('line_items[0][price]', priceId);
    form.set('line_items[0][quantity]', '1');
  } else {
    // Dynamic AUD subscription fallback when STRIPE_PRICE_* is not explicitly mapped
    const plan = getStripeBillingConfig().plans.find((p) => p.id === params.planId)!;
    form.set('line_items[0][price_data][currency]', 'aud');
    form.set('line_items[0][price_data][unit_amount]', String(plan.monthlyAud * 100));
    form.set('line_items[0][price_data][recurring][interval]', 'month');
    form.set('line_items[0][price_data][product_data][name]', `Strata ${plan.name} (${plan.quotaGb} GB/mo)`);
    form.set('line_items[0][quantity]', '1');
  }

  const res = await fetch(`${STRIPE_API_BASE}/checkout/sessions`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${secretKey}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: form.toString(),
  });
  const data = (await res.json()) as { id?: string; url?: string; error?: { message?: string } };
  if (!res.ok || !data.id || !data.url) {
    throw new Error(data.error?.message || `Stripe Checkout API failed (HTTP ${res.status})`);
  }
  return { id: data.id, url: data.url };
}

/**
 * Verifies a Stripe webhook signature (`Stripe-Signature: t=<unix>,v1=<hex>`)
 * over the exact raw request body using constant-time comparison and 5-minute replay tolerance.
 */
export function verifyStripeWebhookSignature(
  rawBody: Buffer,
  signatureHeader: string,
  webhookSecretOverride?: string
): { valid: boolean; timestamp?: number; reason?: string } {
  const secret = (webhookSecretOverride ?? process.env.STRIPE_WEBHOOK_SECRET ?? '').trim();
  if (!secret) {
    return { valid: false, reason: 'STRIPE_WEBHOOK_SECRET is not configured' };
  }
  if (!signatureHeader) {
    return { valid: false, reason: 'Missing Stripe-Signature header' };
  }

  const parts = signatureHeader.split(',');
  let timestampStr = '';
  const v1Sigs: string[] = [];
  for (const part of parts) {
    const [k, v] = part.trim().split('=');
    if (k === 't' && v) timestampStr = v;
    if (k === 'v1' && v && /^[0-9a-f]{64}$/i.test(v)) v1Sigs.push(v.toLowerCase());
  }

  const timestamp = Number(timestampStr);
  if (!Number.isInteger(timestamp) || v1Sigs.length === 0) {
    return { valid: false, reason: 'Malformed Stripe-Signature header' };
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (Math.abs(nowSec - timestamp) > WEBHOOK_TOLERANCE_SEC) {
    return { valid: false, reason: 'Stripe webhook timestamp outside replay window' };
  }

  const signedPayload = Buffer.concat([Buffer.from(`${timestamp}.`, 'utf8'), rawBody]);
  const expectedMac = crypto.createHmac('sha256', secret).update(signedPayload).digest();

  for (const candidateHex of v1Sigs) {
    const candidate = Buffer.from(candidateHex, 'hex');
    if (candidate.length === expectedMac.length && crypto.timingSafeEqual(candidate, expectedMac)) {
      return { valid: true, timestamp };
    }
  }

  return { valid: false, reason: 'Stripe webhook HMAC-SHA-256 signature mismatch' };
}
