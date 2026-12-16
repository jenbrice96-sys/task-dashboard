// Sign-in with Didit Authentication: hosted page + PKCE (S256), server-side token verification
// against the issuer's JWKS. See https://docs.didit.me/authentication/tokens-and-jwks
import crypto from 'node:crypto';

const CLOCK_TOLERANCE_S = 60;
const JWKS_MAX_AGE_MS = 5 * 60 * 1000;
const JWKS_COOLDOWN_MS = 60 * 1000;

export function randomToken(bytes = 32) {
  return crypto.randomBytes(bytes).toString('base64url');
}

export function pkcePair() {
  const verifier = randomToken(48);
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

export function signValue(value, secret) {
  const mac = crypto.createHmac('sha256', secret).update(value).digest('base64url');
  return `${value}.${mac}`;
}

export function unsignValue(signed, secret) {
  if (typeof signed !== 'string') return null;
  const idx = signed.lastIndexOf('.');
  if (idx <= 0) return null;
  const value = signed.slice(0, idx);
  const expected = Buffer.from(signValue(value, secret));
  const given = Buffer.from(signed);
  if (expected.length !== given.length || !crypto.timingSafeEqual(expected, given)) return null;
  return value;
}

export function parseCookies(header = '') {
  const out = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}

export function cookie(name, value, { maxAge, secure, path = '/' } = {}) {
  let c = `${name}=${encodeURIComponent(value)}; Path=${path}; HttpOnly; SameSite=Lax`;
  if (maxAge !== undefined) c += `; Max-Age=${maxAge}`;
  if (secure) c += '; Secure';
  return c;
}

export function buildSignInUrl({ issuer, applicationId, redirectUri, state, challenge }) {
  const url = new URL('/sign-in', issuer);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('state', state);
  url.searchParams.set('code_challenge', challenge);
  url.searchParams.set('code_challenge_method', 'S256');
  if (applicationId) url.searchParams.set('client_id', applicationId);
  return url.toString();
}

export async function exchangeCode({ issuer, code, verifier, redirectUri, fetchImpl = fetch }) {
  const res = await fetchImpl(new URL('/token/', issuer), {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      grant_type: 'authorization_code',
      code,
      code_verifier: verifier,
      redirect_uri: redirectUri,
    }),
  });
  if (!res.ok) throw new Error(`token exchange failed (${res.status})`);
  return res.json();
}

/** Caches the issuer's signing keys; refetches an unknown kid at most once a minute. */
export function createJwks(issuer, fetchImpl = fetch) {
  let keys = new Map();
  let fetchedAt = 0;
  async function refresh() {
    const res = await fetchImpl(new URL('/.well-known/jwks.json', issuer));
    if (!res.ok) throw new Error(`jwks fetch failed (${res.status})`);
    const body = await res.json();
    keys = new Map((body.keys || []).filter((k) => k.kid).map((k) => [k.kid, k]));
    fetchedAt = Date.now();
  }
  return async function getKey(kid) {
    const age = Date.now() - fetchedAt;
    if (!fetchedAt || age > JWKS_MAX_AGE_MS || (!keys.has(kid) && age > JWKS_COOLDOWN_MS)) {
      await refresh();
    }
    return keys.get(kid) || null;
  };
}

function decodePart(part) {
  return JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
}

/**
 * Verifies a Didit access token: ES256 + at+jwt, known kid, signature, iss from config,
 * aud = application id, exp/iat with 60 s tolerance, sub/sid/jti present, act null.
 */
export async function verifyAccessToken(token, { issuer, applicationId, getKey, now = Date.now() }) {
  const parts = typeof token === 'string' ? token.split('.') : [];
  if (parts.length !== 3) throw new Error('malformed token');
  const header = decodePart(parts[0]);
  if (header.alg !== 'ES256' || header.typ !== 'at+jwt') throw new Error('unexpected token type');
  const jwk = await getKey(header.kid);
  if (!jwk) throw new Error('unknown signing key');
  const key = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const ok = crypto.verify(
    'sha256',
    Buffer.from(`${parts[0]}.${parts[1]}`),
    { key, dsaEncoding: 'ieee-p1363' },
    Buffer.from(parts[2], 'base64url'),
  );
  if (!ok) throw new Error('bad signature');
  const claims = decodePart(parts[1]);
  const nowS = Math.floor(now / 1000);
  if (claims.iss !== issuer) throw new Error('wrong issuer');
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(applicationId)) throw new Error('wrong audience');
  if (typeof claims.exp !== 'number' || claims.exp + CLOCK_TOLERANCE_S < nowS) throw new Error('expired');
  if (typeof claims.iat !== 'number' || claims.iat - CLOCK_TOLERANCE_S > nowS) throw new Error('issued in the future');
  if (!claims.sub || !claims.sid || !claims.jti) throw new Error('missing claims');
  if (claims.act != null) throw new Error('agent tokens are not accepted');
  return claims;
}
