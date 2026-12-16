// Didit configuration, read from the runtime environment only.
// Secrets (API key, webhook secret, session secret) are never hard-coded or logged.

export const VERIFICATION_API = 'https://verification.didit.me';

/** The publishable key is `pk_test_` or `pk_live_` followed by the base64url issuer URL. */
export function issuerFromPublishableKey(publishableKey) {
  if (!publishableKey) return null;
  const match = /^pk_(?:test|live)_([A-Za-z0-9_-]+)$/.exec(publishableKey);
  if (!match) return null;
  try {
    const issuer = Buffer.from(match[1], 'base64url').toString('utf8');
    const url = new URL(issuer);
    return url.protocol === 'https:' ? url.origin : null;
  } catch {
    return null;
  }
}

export function loadConfig(env = process.env) {
  const appBaseUrl = new URL(env.APP_BASE_URL || 'http://localhost:3000').origin;
  return {
    apiKey: env.DIDIT_API_KEY || '',
    applicationId: env.DIDIT_APPLICATION_ID || '',
    kycWorkflowId: env.DIDIT_KYC_WORKFLOW_ID || '',
    kybWorkflowId: env.DIDIT_KYB_WORKFLOW_ID || '',
    webhookSecret: env.DIDIT_WEBHOOK_SECRET || '',
    authIssuer:
      (env.DIDIT_AUTH_ISSUER && new URL(env.DIDIT_AUTH_ISSUER).origin) ||
      issuerFromPublishableKey(env.DIDIT_AUTH_PUBLISHABLE_KEY),
    sessionSecret: env.APP_SESSION_SECRET || '',
    appBaseUrl,
    secureCookies: appBaseUrl.startsWith('https://'),
  };
}
