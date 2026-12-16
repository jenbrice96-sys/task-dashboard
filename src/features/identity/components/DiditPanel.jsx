import React, { useEffect, useState } from 'react';

async function getJson(url, options) {
  const res = await fetch(url, { credentials: 'same-origin', ...options });
  return { ok: res.ok, data: await res.json().catch(() => ({})) };
}

/** Sign-in with Didit plus identity (KYC) and business (KYB) verification status. */
function DiditPanel() {
  const [me, setMe] = useState(null);
  const [statuses, setStatuses] = useState({});
  const [error, setError] = useState('');

  useEffect(() => {
    getJson('/api/auth/me').then(({ data }) => setMe(data)).catch(() => setMe({ signedIn: false }));
  }, []);

  useEffect(() => {
    if (!me?.signedIn) return;
    ['kyc', 'kyb'].forEach((kind) => {
      getJson(`/api/verification/status?kind=${kind}`).then(({ ok, data }) => {
        if (ok) setStatuses((s) => ({ ...s, [kind]: data.status }));
      });
    });
  }, [me]);

  const start = async (kind) => {
    setError('');
    const { ok, data } = await getJson('/api/verification/start', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ kind }),
    });
    if (ok && data.url) window.location.assign(data.url);
    else setError(data.error || 'Could not start verification');
  };

  const signOut = async () => {
    await getJson('/api/auth/logout', { method: 'POST' });
    setMe({ ...me, signedIn: false });
    setStatuses({});
  };

  if (!me) return null;

  return (
    <div className="mb-6 bg-white rounded-2xl shadow-soft p-4 flex flex-wrap items-center gap-3" data-testid="didit-panel">
      {me.signedIn ? (
        <>
          <span className="text-neutral-700">Identity: {statuses.kyc || '…'}</span>
          <button className="px-3 py-1 rounded-lg bg-primary-500 text-white" onClick={() => start('kyc')}>
            Verify identity
          </button>
          <span className="text-neutral-700">Business: {statuses.kyb || '…'}</span>
          <button className="px-3 py-1 rounded-lg bg-primary-500 text-white" onClick={() => start('kyb')}>
            Verify business
          </button>
          <button className="px-3 py-1 rounded-lg border" onClick={signOut}>
            Sign out
          </button>
        </>
      ) : (
        <a className="px-3 py-1 rounded-lg bg-primary-500 text-white" href="/api/auth/login">
          Sign in with Didit
        </a>
      )}
      {error && <span className="text-red-600">{error}</span>}
    </div>
  );
}

export default DiditPanel;
