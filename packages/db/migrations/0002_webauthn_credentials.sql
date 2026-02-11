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
