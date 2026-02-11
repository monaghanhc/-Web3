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
