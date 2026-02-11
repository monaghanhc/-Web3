CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  oidc_sub TEXT NOT NULL UNIQUE,
  handle TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS public_keys (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  public_key TEXT NOT NULL,
  created_at TEXT NOT NULL,
  revoked_at TEXT,
  FOREIGN KEY (user_id) REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  actor_id TEXT NOT NULL,
  actor_handle TEXT NOT NULL,
  body TEXT NOT NULL,
  canonical_payload TEXT NOT NULL,
  signature TEXT NOT NULL,
  key_id TEXT NOT NULL,
  created_at TEXT NOT NULL,
  FOREIGN KEY (actor_id) REFERENCES users(id),
  FOREIGN KEY (key_id) REFERENCES public_keys(id)
);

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

CREATE TABLE IF NOT EXISTS webauthn_credentials (
  credential_id TEXT PRIMARY KEY,
  identity_issuer TEXT NOT NULL,
  identity_subject TEXT NOT NULL,
  public_key_jwk TEXT NOT NULL,
  public_key_cose TEXT NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  transports TEXT,
  created_at TEXT NOT NULL,
  last_seen TEXT
);

CREATE INDEX IF NOT EXISTS idx_webauthn_identity
  ON webauthn_credentials(identity_issuer, identity_subject);

CREATE TABLE IF NOT EXISTS revoked_webauthn_keys (
  credential_id TEXT PRIMARY KEY,
  identity_issuer TEXT NOT NULL,
  identity_subject TEXT NOT NULL,
  revoked_by_issuer TEXT NOT NULL,
  revoked_by_subject TEXT NOT NULL,
  reason TEXT,
  revoked_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_revoked_webauthn_identity
  ON revoked_webauthn_keys(identity_issuer, identity_subject);

CREATE TABLE IF NOT EXISTS banned_identities (
  identity_issuer TEXT NOT NULL,
  identity_subject TEXT NOT NULL,
  banned_by_issuer TEXT NOT NULL,
  banned_by_subject TEXT NOT NULL,
  reason TEXT,
  banned_at TEXT NOT NULL,
  PRIMARY KEY (identity_issuer, identity_subject)
);

CREATE TABLE IF NOT EXISTS event_reports (
  id TEXT PRIMARY KEY,
  event_id TEXT NOT NULL,
  reporter_issuer TEXT NOT NULL,
  reporter_subject TEXT NOT NULL,
  reason TEXT NOT NULL,
  details TEXT,
  created_at TEXT NOT NULL,
  FOREIGN KEY (event_id) REFERENCES signed_events(id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_event_reports_unique_reporter
  ON event_reports(event_id, reporter_issuer, reporter_subject);
CREATE INDEX IF NOT EXISTS idx_event_reports_created_at
  ON event_reports(created_at DESC);

CREATE TABLE IF NOT EXISTS admin_audit_log (
  id TEXT PRIMARY KEY,
  admin_issuer TEXT NOT NULL,
  admin_subject TEXT NOT NULL,
  action TEXT NOT NULL,
  target_issuer TEXT,
  target_subject TEXT,
  target_key_id TEXT,
  reason TEXT,
  metadata_json TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_admin_audit_created_at
  ON admin_audit_log(created_at DESC);
