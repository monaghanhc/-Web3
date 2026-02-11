CREATE TABLE IF NOT EXISTS signed_events (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TEXT NOT NULL,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  key_id TEXT NOT NULL,
  nonce TEXT NOT NULL,
  canonical_payload TEXT NOT NULL,
  assertion_credential_id TEXT NOT NULL,
  assertion_signature TEXT NOT NULL,
  assertion_authenticator_data TEXT NOT NULL,
  assertion_client_data_json TEXT NOT NULL,
  verification_status TEXT NOT NULL,
  inserted_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_signed_events_nonce
  ON signed_events(issuer, subject, nonce);
CREATE INDEX IF NOT EXISTS idx_signed_events_created_at
  ON signed_events(created_at DESC);
