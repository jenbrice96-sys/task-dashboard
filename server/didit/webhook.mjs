// Didit webhook verification and idempotent application.
// See https://docs.didit.me/integration/webhooks
import crypto from 'node:crypto';

const MAX_SKEW_S = 300;

export const VERIFICATION_EVENTS = ['status.updated', 'data.updated'];
export const TRANSACTION_EVENTS = ['transaction.created', 'transaction.status.updated'];
export const AUTH_EVENTS = [
  'auth.signup',
  'auth.login',
  'auth.login_failed',
  'auth.password_reset_requested',
  'auth.password_reset_completed',
  'auth.mfa_changed',
  'auth.new_device',
  'auth.account_locked',
];

function shortenFloats(data) {
  if (Array.isArray(data)) return data.map(shortenFloats);
  if (data !== null && typeof data === 'object') {
    return Object.fromEntries(Object.entries(data).map(([k, v]) => [k, shortenFloats(v)]));
  }
  if (typeof data === 'number' && data % 1 === 0) return Math.trunc(data);
  return data;
}

function sortKeys(obj) {
  if (Array.isArray(obj)) return obj.map(sortKeys);
  if (obj !== null && typeof obj === 'object') {
    return Object.keys(obj)
      .sort()
      .reduce((acc, k) => {
        acc[k] = sortKeys(obj[k]);
        return acc;
      }, {});
  }
  return obj;
}

/** Canonical JSON for X-Signature-V2: sorted keys, compact, Unicode kept, whole floats as ints. */
export function canonicalJson(parsed) {
  return JSON.stringify(sortKeys(shortenFloats(parsed)));
}

function safeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const ab = Buffer.from(a, 'utf8');
  const bb = Buffer.from(b, 'utf8');
  return ab.length === bb.length && crypto.timingSafeEqual(ab, bb);
}

function hmac(secret, data) {
  return crypto.createHmac('sha256', secret).update(data).digest('hex');
}

/** Returns the parsed body when the signature and timestamp check out, else null. */
export function verifyWebhook({ rawBody, headers, secret, now = Date.now() }) {
  if (!secret) return null;
  const ts = Number.parseInt(headers['x-timestamp'], 10);
  if (!Number.isFinite(ts) || Math.abs(Math.floor(now / 1000) - ts) > MAX_SKEW_S) return null;
  let parsed;
  try {
    parsed = JSON.parse(rawBody.toString('utf8'));
  } catch {
    return null;
  }
  const v2 = headers['x-signature-v2'];
  if (v2 && safeEqualHex(hmac(secret, canonicalJson(parsed)), v2)) return parsed;
  const v1 = headers['x-signature'];
  if (v1 && safeEqualHex(hmac(secret, rawBody), v1)) return parsed;
  return null;
}

function toSeconds(value) {
  if (typeof value === 'number') return value;
  const t = Date.parse(value);
  return Number.isFinite(t) ? Math.floor(t / 1000) : 0;
}

/** Applies a verified event to the store. Returns a short outcome string for logs and tests. */
export function applyEvent(event, { store, applicationId }) {
  if (!event || event.application_id !== applicationId) return 'ignored:application';
  const type = event.webhook_type;

  if (AUTH_EVENTS.includes(type)) {
    const authId = event.auth_event?.event_id;
    if (!authId || store.processedEvents.has(authId)) return 'duplicate';
    store.processedEvents.add(authId);
    store.authEvents.push({ type, vendorData: event.vendor_data ?? null, at: event.created_at });
    if (store.authEvents.length > 100) store.authEvents.shift();
    return 'recorded';
  }

  if (!event.event_id || store.processedEvents.has(event.event_id)) return 'duplicate';
  const createdAt = toSeconds(event.created_at);

  if (VERIFICATION_EVENTS.includes(type)) {
    const owner = store.sessionOwners.get(event.session_id);
    if (!owner) return 'ignored:unknown-session';
    if (event.vendor_data !== owner.userId) return 'ignored:owner';
    const key = `${owner.userId}:${owner.kind}`;
    const current = store.verifications.get(key);
    if (!current || current.sessionId !== event.session_id) return 'ignored:stale-session';
    if (createdAt < (current.updatedAt || 0)) return 'ignored:older';
    const statusKey = `${event.session_id}:${event.status}`;
    store.processedEvents.add(event.event_id);
    if (type === 'status.updated') {
      if (store.appliedStatuses.has(statusKey)) return 'duplicate';
      store.appliedStatuses.add(statusKey);
    }
    store.verifications.set(key, { ...current, status: event.status || current.status, updatedAt: createdAt });
    return 'applied';
  }

  if (TRANSACTION_EVENTS.includes(type)) {
    const txn = store.transactions.get(event.transaction_id);
    if (!txn) return 'ignored:unknown-transaction';
    if (createdAt < (txn.updatedAt || 0)) return 'ignored:older';
    store.processedEvents.add(event.event_id);
    store.transactions.set(event.transaction_id, {
      ...txn,
      status: event.status,
      actionRequired: event.action_required ?? null,
      updatedAt: createdAt,
    });
    return 'applied';
  }

  return 'ignored:type';
}
