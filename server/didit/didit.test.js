// @vitest-environment node
import crypto from 'node:crypto';
import { describe, it, expect, beforeEach } from 'vitest';
import { createStore } from './store.mjs';
import { createDiditRoutes } from './routes.mjs';
import { canonicalJson, verifyWebhook, applyEvent } from './webhook.mjs';
import { verifyAccessToken, signValue } from './auth.mjs';
import { issuerFromPublishableKey } from './config.mjs';

// All secrets are generated per run; nothing secret is stored in this file.
const rnd = () => crypto.randomBytes(24).toString('hex');
const ISSUER = 'https://auth.example.test';
const APP_ID = crypto.randomUUID();
const NOW = 1_800_000_000_000;

const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const KID = 'test-kid';
const jwk = { ...publicKey.export({ format: 'jwk' }), kid: KID, alg: 'ES256', use: 'sig' };

function makeJwt(claims, header = {}) {
  const h = Buffer.from(JSON.stringify({ alg: 'ES256', typ: 'at+jwt', kid: KID, ...header })).toString('base64url');
  const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const sig = crypto.sign('sha256', Buffer.from(`${h}.${p}`), { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return `${h}.${p}.${sig.toString('base64url')}`;
}

const baseClaims = (over = {}) => ({
  iss: ISSUER,
  aud: APP_ID,
  sub: 'user-1',
  sid: 'sid-1',
  jti: 'jti-1',
  iat: Math.floor(NOW / 1000),
  exp: Math.floor(NOW / 1000) + 300,
  act: null,
  ...over,
});

function makeConfig() {
  return {
    apiKey: rnd(),
    applicationId: APP_ID,
    kycWorkflowId: crypto.randomUUID(),
    kybWorkflowId: crypto.randomUUID(),
    webhookSecret: rnd(),
    authIssuer: ISSUER,
    sessionSecret: rnd(),
    appBaseUrl: 'http://localhost:3000',
    secureCookies: false,
  };
}

function jsonResponse(status, body) {
  return { ok: status >= 200 && status < 300, status, json: async () => body, text: async () => JSON.stringify(body) };
}

function fakeReq({ method = 'GET', url, headers = {}, body }) {
  const chunks = body === undefined ? [] : [Buffer.from(typeof body === 'string' ? body : JSON.stringify(body))];
  return {
    method,
    url,
    headers,
    async *[Symbol.asyncIterator]() {
      yield* chunks;
    },
  };
}

function fakeRes() {
  const res = { statusCode: 200, headers: {}, body: '', headersSent: false };
  res.setHeader = (k, v) => {
    res.headers[k.toLowerCase()] = v;
  };
  res.end = (b = '') => {
    res.body = b;
    res.headersSent = true;
  };
  res.json = () => JSON.parse(res.body);
  return res;
}

function sign(secret, body, ts = Math.floor(NOW / 1000)) {
  const parsed = typeof body === 'string' ? JSON.parse(body) : body;
  const v2 = crypto.createHmac('sha256', secret).update(canonicalJson(parsed)).digest('hex');
  return { 'x-signature-v2': v2, 'x-timestamp': String(ts) };
}

describe('Didit webhook verification', () => {
  const secret = rnd();
  const event = { b: 1.0, a: 'José', url: 'https://media.example.test/x', nested: { z: 1, y: {} } };

  it('accepts a valid X-Signature-V2 over canonical JSON', () => {
    const raw = Buffer.from(JSON.stringify(event));
    expect(verifyWebhook({ rawBody: raw, headers: sign(secret, event), secret, now: NOW })).toEqual(event);
  });

  it('accepts X-Signature over the raw bytes', () => {
    const raw = Buffer.from(JSON.stringify(event));
    const sig = crypto.createHmac('sha256', secret).update(raw).digest('hex');
    const headers = { 'x-signature': sig, 'x-timestamp': String(Math.floor(NOW / 1000)) };
    expect(verifyWebhook({ rawBody: raw, headers, secret, now: NOW })).toEqual(event);
  });

  it('rejects a wrong signature, a missing timestamp and a stale timestamp', () => {
    const raw = Buffer.from(JSON.stringify(event));
    expect(verifyWebhook({ rawBody: raw, headers: sign(rnd(), event), secret, now: NOW })).toBeNull();
    const { 'x-signature-v2': v2 } = sign(secret, event);
    expect(verifyWebhook({ rawBody: raw, headers: { 'x-signature-v2': v2 }, secret, now: NOW })).toBeNull();
    const stale = sign(secret, event, Math.floor(NOW / 1000) - 301);
    expect(verifyWebhook({ rawBody: raw, headers: stale, secret, now: NOW })).toBeNull();
  });
});

describe('applyEvent', () => {
  let store;
  beforeEach(() => {
    store = createStore();
    store.sessionOwners.set('s-1', { userId: 'user-1', kind: 'kyc' });
    store.verifications.set('user-1:kyc', { sessionId: 's-1', status: 'Not Started', updatedAt: 100 });
  });
  const ev = (over = {}) => ({
    event_id: crypto.randomUUID(),
    webhook_type: 'status.updated',
    application_id: APP_ID,
    session_id: 's-1',
    vendor_data: 'user-1',
    status: 'Approved',
    created_at: 200,
    ...over,
  });

  it('applies once and deduplicates by event_id and session+status', () => {
    const e = ev();
    expect(applyEvent(e, { store, applicationId: APP_ID })).toBe('applied');
    expect(applyEvent(e, { store, applicationId: APP_ID })).toBe('duplicate');
    expect(applyEvent(ev(), { store, applicationId: APP_ID })).toBe('duplicate');
    expect(store.verifications.get('user-1:kyc').status).toBe('Approved');
  });

  it('ignores other applications, unknown sessions, wrong owners and older events', () => {
    expect(applyEvent(ev({ application_id: crypto.randomUUID() }), { store, applicationId: APP_ID })).toBe('ignored:application');
    expect(applyEvent(ev({ session_id: 's-x' }), { store, applicationId: APP_ID })).toBe('ignored:unknown-session');
    expect(applyEvent(ev({ vendor_data: 'user-2' }), { store, applicationId: APP_ID })).toBe('ignored:owner');
    expect(applyEvent(ev({ created_at: 50 }), { store, applicationId: APP_ID })).toBe('ignored:older');
    expect(store.verifications.get('user-1:kyc').status).toBe('Not Started');
    expect(store.sessionOwners.size).toBe(1);
  });

  it('records auth events once by auth_event.event_id', () => {
    const e = { webhook_type: 'auth.login', application_id: APP_ID, event_id: 'x', auth_event: { event_id: 'auth:1' } };
    expect(applyEvent(e, { store, applicationId: APP_ID })).toBe('recorded');
    expect(applyEvent({ ...e, event_id: 'y' }, { store, applicationId: APP_ID })).toBe('duplicate');
  });
});

describe('verifyAccessToken', () => {
  const getKey = async (kid) => (kid === KID ? jwk : null);
  const opts = { issuer: ISSUER, applicationId: APP_ID, getKey, now: NOW };

  it('accepts a valid token', async () => {
    expect((await verifyAccessToken(makeJwt(baseClaims()), opts)).sub).toBe('user-1');
  });

  it('rejects wrong alg/typ, issuer, audience, expiry, agent tokens and unknown keys', async () => {
    await expect(verifyAccessToken(makeJwt(baseClaims(), { alg: 'none' }), opts)).rejects.toThrow();
    await expect(verifyAccessToken(makeJwt(baseClaims(), { typ: 'JWT' }), opts)).rejects.toThrow();
    await expect(verifyAccessToken(makeJwt(baseClaims({ iss: 'https://evil.example.test' })), opts)).rejects.toThrow();
    await expect(verifyAccessToken(makeJwt(baseClaims({ aud: 'other' })), opts)).rejects.toThrow();
    await expect(verifyAccessToken(makeJwt(baseClaims({ exp: Math.floor(NOW / 1000) - 120 })), opts)).rejects.toThrow();
    await expect(verifyAccessToken(makeJwt(baseClaims({ act: { sub: 'agent' } })), opts)).rejects.toThrow();
    await expect(verifyAccessToken(makeJwt(baseClaims(), { kid: 'other' }), opts)).rejects.toThrow();
  });

  it('derives the issuer from a publishable key', () => {
    const pk = `pk_test_${Buffer.from(ISSUER).toString('base64url')}`;
    expect(issuerFromPublishableKey(pk)).toBe(ISSUER);
    expect(issuerFromPublishableKey('nope')).toBeNull();
  });
});

describe('routes', () => {
  let config, store, calls, routes, sessionCookie;

  beforeEach(() => {
    config = makeConfig();
    store = createStore();
    calls = [];
    const fetchImpl = async (url, init = {}) => {
      const u = String(url);
      calls.push({ url: u, init });
      if (u === `${ISSUER}/token/`) return jsonResponse(200, { access_token: makeJwt(baseClaims()) });
      if (u === `${ISSUER}/.well-known/jwks.json`) return jsonResponse(200, { keys: [jwk] });
      if (u.endsWith('/v3/session/')) {
        const b = JSON.parse(init.body);
        return jsonResponse(201, { session_id: 'sess-1', url: 'https://verify.example.test/session/abc', status: 'Not Started', vendor_data: b.vendor_data });
      }
      if (u.endsWith('/v3/session/sess-1/decision/')) return jsonResponse(200, { status: 'In Review', vendor_data: 'user-1' });
      if (u.endsWith('/v3/transactions/')) return jsonResponse(201, { uuid: 'tx-uuid-1', status: 'IN_REVIEW', action_required: null });
      if (u.endsWith('/v3/transactions/tx-uuid-1/')) return jsonResponse(200, { uuid: 'tx-uuid-1', status: 'APPROVED', vendor_data: 'user-1', action_required: null });
      return jsonResponse(404, {});
    };
    routes = createDiditRoutes({ config, store, fetchImpl, now: () => NOW });
    store.appSessions.set('app-sid', { userId: 'user-1', expiresAt: NOW + 60_000 });
    sessionCookie = `td_session=${encodeURIComponent(signValue('app-sid', config.sessionSecret))}`;
  });

  const call = async (opts) => {
    const res = fakeRes();
    await routes(fakeReq(opts), res, () => {
      res.statusCode = 404;
    });
    return res;
  };

  it('runs the PKCE sign-in and sets a session for the verified subject', async () => {
    const login = await call({ url: '/api/auth/login' });
    expect(login.statusCode).toBe(302);
    const loc = new URL(login.headers.location);
    expect(loc.origin + loc.pathname).toBe(`${ISSUER}/sign-in`);
    expect(loc.searchParams.get('code_challenge')).toHaveLength(43);
    const loginCookie = login.headers['set-cookie'][0].split(';')[0];
    const state = loc.searchParams.get('state');

    const bad = await call({ url: `/api/auth/callback?code=c&state=wrong`, headers: { cookie: loginCookie } });
    expect(bad.headers.location).toContain('signin=failed');

    const ok = await call({ url: `/api/auth/callback?code=c&state=${state}`, headers: { cookie: loginCookie } });
    expect(ok.headers.location).toBe('http://localhost:3000/');
    const tokenCall = calls.find((c) => c.url === `${ISSUER}/token/`);
    expect(JSON.parse(tokenCall.init.body).code_verifier).toBeTruthy();
    expect([...store.appSessions.values()].some((s) => s.userId === 'user-1')).toBe(true);
  });

  it('start requires sign-in and uses the session user as vendor_data, ignoring the body', async () => {
    expect((await call({ method: 'POST', url: '/api/verification/start', body: { kind: 'kyc' } })).statusCode).toBe(401);
    const res = await call({
      method: 'POST',
      url: '/api/verification/start',
      headers: { cookie: sessionCookie },
      body: { kind: 'kyc', userId: 'attacker', vendor_data: 'attacker' },
    });
    expect(res.statusCode).toBe(200);
    expect(res.json().url).toContain('https://verify.example.test');
    const create = calls.find((c) => c.url.endsWith('/v3/session/'));
    expect(create.init.headers['x-api-key']).toBe(config.apiKey);
    expect(create.init.headers.Authorization).toBeUndefined();
    expect(JSON.parse(create.init.body)).toMatchObject({ vendor_data: 'user-1', workflow_id: config.kycWorkflowId });
    expect(store.verifications.get('user-1:kyc').sessionId).toBe('sess-1');
  });

  it('status answers only for the owner from the stored session', async () => {
    expect((await call({ url: '/api/verification/status?kind=kyc' })).statusCode).toBe(401);
    expect((await call({ url: '/api/verification/status?kind=kyc', headers: { cookie: sessionCookie } })).json().status).toBe('Not Started');
    await call({ method: 'POST', url: '/api/verification/start', headers: { cookie: sessionCookie }, body: { kind: 'kyc' } });
    const res = await call({ url: '/api/verification/status?kind=kyc&session_id=other', headers: { cookie: sessionCookie } });
    expect(res.json()).toMatchObject({ status: 'In Review', verified: false });
    expect(calls.some((c) => c.url.includes('/other/'))).toBe(false);
  });

  it('webhook rejects unsigned calls and applies signed ones', async () => {
    await call({ method: 'POST', url: '/api/verification/start', headers: { cookie: sessionCookie }, body: { kind: 'kyc' } });
    const body = JSON.stringify({
      event_id: crypto.randomUUID(),
      webhook_type: 'status.updated',
      application_id: APP_ID,
      session_id: 'sess-1',
      vendor_data: 'user-1',
      status: 'Approved',
      created_at: Math.floor(NOW / 1000) + 1,
    });
    expect((await call({ method: 'POST', url: '/api/webhooks/didit', body })).statusCode).toBe(401);
    const res = await call({ method: 'POST', url: '/api/webhooks/didit', body, headers: sign(config.webhookSecret, body) });
    expect(res.json().outcome).toBe('applied');
    expect(store.verifications.get('user-1:kyc').status).toBe('Approved');
  });

  it('holds a transaction until approved and reconciles it', async () => {
    const res = await call({
      method: 'POST',
      url: '/api/transactions',
      headers: { cookie: sessionCookie, 'idempotency-key': 'k1' },
      body: { amount: '150.00', currency: 'eur', counterpartyName: 'Example Ltd' },
    });
    expect(res.json()).toMatchObject({ status: 'IN_REVIEW', hold: true });
    const { transactionId } = res.json();
    const sent = JSON.parse(calls.find((c) => c.url.endsWith('/v3/transactions/')).init.body);
    expect(sent.subject.vendor_data).toBe('user-1');
    expect(sent.transaction_id).toBe(transactionId);
    const rec = await call({ url: `/api/transactions/status?transactionId=${transactionId}`, headers: { cookie: sessionCookie } });
    expect(rec.json()).toMatchObject({ status: 'APPROVED', hold: false });
  });
});
