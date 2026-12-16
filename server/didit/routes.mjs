// HTTP routes for the Didit integration, as connect-style middleware so the existing
// `npm start` (Vite) serves them. Never trusts a user id or session id from the client.
import crypto from 'node:crypto';
import { VERIFICATION_API } from './config.mjs';
import {
  buildSignInUrl,
  cookie,
  createJwks,
  exchangeCode,
  parseCookies,
  pkcePair,
  randomToken,
  signValue,
  unsignValue,
  verifyAccessToken,
} from './auth.mjs';
import { applyEvent, verifyWebhook } from './webhook.mjs';

const SESSION_COOKIE = 'td_session';
const LOGIN_COOKIE = 'td_login';
const APP_SESSION_TTL_S = 12 * 60 * 60;
const LOGIN_TTL_S = 10 * 60;
const MAX_BODY = 1024 * 1024;
const KINDS = ['kyc', 'kyb'];
const FINAL_STATUSES = ['Approved', 'Declined'];
const CURRENCY = /^[A-Z]{3}$/;
const AMOUNT = /^\d{1,12}(\.\d{1,2})?$/;

function send(res, status, body, headers = {}) {
  res.statusCode = status;
  for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
  if (body === undefined) return res.end();
  res.setHeader('Content-Type', 'application/json');
  res.setHeader('Cache-Control', 'no-store');
  res.end(JSON.stringify(body));
}

function redirect(res, location, cookies = []) {
  res.statusCode = 302;
  if (cookies.length) res.setHeader('Set-Cookie', cookies);
  res.setHeader('Location', location);
  res.end();
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > MAX_BODY) throw Object.assign(new Error('body too large'), { status: 413 });
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function readJson(req) {
  const raw = await readBody(req);
  if (!raw.length) return {};
  try {
    return JSON.parse(raw.toString('utf8'));
  } catch {
    throw Object.assign(new Error('invalid json'), { status: 400 });
  }
}

export function createDiditRoutes({ config, store, fetchImpl = fetch, now = () => Date.now() }) {
  const getKey = config.authIssuer ? createJwks(config.authIssuer, fetchImpl) : null;
  const redirectUri = `${config.appBaseUrl}/api/auth/callback`;

  async function didit(path, { method = 'GET', body } = {}) {
    const res = await fetchImpl(`${VERIFICATION_API}${path}`, {
      method,
      headers: { 'x-api-key': config.apiKey, 'Content-Type': 'application/json' },
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = null;
    }
    return { ok: res.ok, status: res.status, data };
  }

  function currentUser(req) {
    const sid = unsignValue(parseCookies(req.headers.cookie)[SESSION_COOKIE], config.sessionSecret);
    if (!sid) return null;
    const s = store.appSessions.get(sid);
    if (!s || s.expiresAt < now()) {
      store.appSessions.delete(sid);
      return null;
    }
    return { userId: s.userId, sid };
  }

  function sameOrigin(req) {
    const origin = req.headers.origin;
    return !origin || origin === config.appBaseUrl;
  }

  const handlers = {
    'GET /api/auth/login': async (req, res) => {
      if (!config.authIssuer || !config.sessionSecret) return send(res, 503, { error: 'sign-in not configured' });
      const state = randomToken(24);
      const { verifier, challenge } = pkcePair();
      const loginCookie = signValue(Buffer.from(JSON.stringify({ state, verifier })).toString('base64url'), config.sessionSecret);
      const url = buildSignInUrl({ issuer: config.authIssuer, applicationId: config.applicationId, redirectUri, state, challenge });
      redirect(res, url, [cookie(LOGIN_COOKIE, loginCookie, { maxAge: LOGIN_TTL_S, secure: config.secureCookies, path: '/api/auth' })]);
    },

    'GET /api/auth/callback': async (req, res, url) => {
      const clear = cookie(LOGIN_COOKIE, '', { maxAge: 0, secure: config.secureCookies, path: '/api/auth' });
      const packed = unsignValue(parseCookies(req.headers.cookie)[LOGIN_COOKIE], config.sessionSecret);
      if (!packed) return redirect(res, `${config.appBaseUrl}/?signin=failed`, [clear]);
      const { state, verifier } = JSON.parse(Buffer.from(packed, 'base64url').toString('utf8'));
      const code = url.searchParams.get('code');
      const gotState = url.searchParams.get('state') || '';
      const stateOk = gotState.length === state.length && crypto.timingSafeEqual(Buffer.from(gotState), Buffer.from(state));
      if (!code || !stateOk) return redirect(res, `${config.appBaseUrl}/?signin=failed`, [clear]);
      try {
        const tokens = await exchangeCode({ issuer: config.authIssuer, code, verifier, redirectUri, fetchImpl });
        const claims = await verifyAccessToken(tokens.access_token, {
          issuer: config.authIssuer,
          applicationId: config.applicationId,
          getKey,
          now: now(),
        });
        const sid = randomToken(32);
        store.appSessions.set(sid, { userId: claims.sub, expiresAt: now() + APP_SESSION_TTL_S * 1000 });
        const session = cookie(SESSION_COOKIE, signValue(sid, config.sessionSecret), {
          maxAge: APP_SESSION_TTL_S,
          secure: config.secureCookies,
        });
        return redirect(res, `${config.appBaseUrl}/`, [clear, session]);
      } catch {
        return redirect(res, `${config.appBaseUrl}/?signin=failed`, [clear]);
      }
    },

    'POST /api/auth/logout': async (req, res) => {
      const user = currentUser(req);
      if (user) store.appSessions.delete(user.sid);
      send(res, 200, { ok: true }, { 'Set-Cookie': cookie(SESSION_COOKIE, '', { maxAge: 0, secure: config.secureCookies }) });
    },

    'GET /api/auth/me': async (req, res) => {
      const user = currentUser(req);
      send(res, 200, { signedIn: Boolean(user), signInConfigured: Boolean(config.authIssuer) });
    },

    // Start route: creates a hosted verification session for the signed-in user.
    'POST /api/verification/start': async (req, res) => {
      const user = currentUser(req);
      if (!user) return send(res, 401, { error: 'sign in first' });
      if (!sameOrigin(req)) return send(res, 403, { error: 'bad origin' });
      const { kind = 'kyc' } = await readJson(req);
      if (!KINDS.includes(kind)) return send(res, 400, { error: 'kind must be kyc or kyb' });
      const workflowId = kind === 'kyc' ? config.kycWorkflowId : config.kybWorkflowId;
      if (!config.apiKey || !workflowId) return send(res, 503, { error: 'verification not configured' });
      const r = await didit('/v3/session/', {
        method: 'POST',
        body: { workflow_id: workflowId, vendor_data: user.userId, callback: `${config.appBaseUrl}/?verification=${kind}` },
      });
      if (!r.ok || !r.data?.session_id || !r.data?.url) return send(res, 502, { error: 'could not start verification' });
      // A KYB workflow creates a new session on every call: keep the latest.
      store.sessionOwners.set(r.data.session_id, { userId: user.userId, kind });
      store.verifications.set(`${user.userId}:${kind}`, {
        sessionId: r.data.session_id,
        status: r.data.status || 'Not Started',
        updatedAt: Math.floor(now() / 1000),
      });
      send(res, 200, { url: r.data.url, status: r.data.status || 'Not Started' });
    },

    // Status route: answers only for the owner, from the stored session.
    'GET /api/verification/status': async (req, res, url) => {
      const user = currentUser(req);
      if (!user) return send(res, 401, { error: 'sign in first' });
      const kind = url.searchParams.get('kind') || 'kyc';
      if (!KINDS.includes(kind)) return send(res, 400, { error: 'kind must be kyc or kyb' });
      const key = `${user.userId}:${kind}`;
      const stored = store.verifications.get(key);
      if (!stored) return send(res, 200, { kind, status: 'Not Started', verified: false });
      if (!FINAL_STATUSES.includes(stored.status) && config.apiKey) {
        const r = await didit(`/v3/session/${encodeURIComponent(stored.sessionId)}/decision/`);
        if (r.ok && r.data?.status && r.data.vendor_data === user.userId) {
          store.verifications.set(key, { ...stored, status: r.data.status });
        }
      }
      const status = store.verifications.get(key).status;
      send(res, 200, { kind, status, verified: status === 'Approved' });
    },

    // Transaction monitoring: submit before releasing a payment, hold until APPROVED.
    'POST /api/transactions': async (req, res) => {
      const user = currentUser(req);
      if (!user) return send(res, 401, { error: 'sign in first' });
      if (!sameOrigin(req)) return send(res, 403, { error: 'bad origin' });
      if (!config.apiKey) return send(res, 503, { error: 'transactions not configured' });
      const body = await readJson(req);
      const amount = String(body.amount ?? '');
      const currency = String(body.currency ?? '').toUpperCase();
      const direction = body.direction === 'inbound' ? 'inbound' : 'outbound';
      const counterpartyName = String(body.counterpartyName ?? '').slice(0, 200);
      if (!AMOUNT.test(amount) || !CURRENCY.test(currency) || !counterpartyName) {
        return send(res, 400, { error: 'amount, currency and counterpartyName are required' });
      }
      // Idempotency: a client retry with the same key maps to the same transaction_id.
      const clientKey = String(req.headers['idempotency-key'] || '').slice(0, 64);
      const transactionId = clientKey
        ? `td-${crypto.createHash('sha256').update(`${user.userId}:${clientKey}`).digest('hex').slice(0, 32)}`
        : `td-${crypto.randomUUID()}`;
      const r = await didit('/v3/transactions/', {
        method: 'POST',
        body: {
          transaction_id: transactionId,
          transaction_at: new Date(now()).toISOString(),
          transaction_category: 'finance',
          transaction_details: { direction, amount, currency },
          subject: { entity_type: 'person', vendor_data: user.userId },
          counterparty: { entity_type: 'company', full_name: counterpartyName },
        },
      });
      if (!r.ok || !r.data?.uuid) return send(res, 502, { error: 'could not submit transaction' });
      store.txnIds.set(transactionId, r.data.uuid);
      store.transactions.set(r.data.uuid, {
        userId: user.userId,
        txnId: transactionId,
        status: r.data.status,
        actionRequired: r.data.action_required ?? null,
        updatedAt: Math.floor(now() / 1000),
      });
      send(res, 200, {
        transactionId,
        status: r.data.status,
        hold: r.data.status !== 'APPROVED',
        actionRequired: r.data.action_required ?? null,
      });
    },

    // Reconcile one transaction (out-of-order webhooks or none in sandbox).
    'GET /api/transactions/status': async (req, res, url) => {
      const user = currentUser(req);
      if (!user) return send(res, 401, { error: 'sign in first' });
      const uuid = store.txnIds.get(url.searchParams.get('transactionId') || '');
      const txn = uuid && store.transactions.get(uuid);
      if (!txn || txn.userId !== user.userId) return send(res, 404, { error: 'not found' });
      const r = await didit(`/v3/transactions/${encodeURIComponent(uuid)}/`);
      if (r.ok && r.data?.status && r.data.vendor_data === user.userId) {
        store.transactions.set(uuid, { ...txn, status: r.data.status, actionRequired: r.data.action_required ?? null });
      }
      const fresh = store.transactions.get(uuid);
      send(res, 200, {
        transactionId: fresh.txnId,
        status: fresh.status,
        hold: fresh.status !== 'APPROVED',
        actionRequired: fresh.actionRequired,
      });
    },

    // Webhook handler: signature + timestamp first, then idempotent apply.
    'POST /api/webhooks/didit': async (req, res) => {
      const rawBody = await readBody(req);
      const event = verifyWebhook({ rawBody, headers: req.headers, secret: config.webhookSecret, now: now() });
      if (!event) return send(res, 401, { error: 'invalid signature' });
      const outcome = applyEvent(event, { store, applicationId: config.applicationId });
      send(res, 200, { received: true, outcome });
    },
  };

  return async function diditMiddleware(req, res, next) {
    const url = new URL(req.url, config.appBaseUrl);
    const handler = handlers[`${req.method} ${url.pathname}`];
    if (!handler) return next ? next() : send(res, 404, { error: 'not found' });
    try {
      await handler(req, res, url);
    } catch (err) {
      if (!res.headersSent) send(res, err.status || 500, { error: err.status ? err.message : 'internal error' });
    }
  };
}
