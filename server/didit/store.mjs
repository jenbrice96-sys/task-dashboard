// In-memory store for the demo app. Replace with the app's database in production;
// keep the same unique constraints (event ids, session ids, transaction ids).

export function createStore() {
  return {
    appSessions: new Map(), // sid -> { userId, expiresAt }
    verifications: new Map(), // `${userId}:${kind}` -> { sessionId, status, updatedAt }
    sessionOwners: new Map(), // Didit session_id -> { userId, kind }
    transactions: new Map(), // Didit transaction uuid -> { userId, txnId, status, actionRequired, updatedAt }
    txnIds: new Map(), // our transaction_id -> Didit uuid
    processedEvents: new Set(), // webhook event_id and auth_event.event_id
    appliedStatuses: new Set(), // `${session_id}:${status}`
    authEvents: [], // last sign-in events, for audit display only
  };
}
