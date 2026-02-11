export const TABLES = {
  users: 'users',
  publicKeys: 'public_keys',
  events: 'events',
  signedEvents: 'signed_events',
  webauthnCredentials: 'webauthn_credentials',
  revokedWebauthnKeys: 'revoked_webauthn_keys',
  bannedIdentities: 'banned_identities',
  eventReports: 'event_reports',
  adminAuditLog: 'admin_audit_log'
} as const;

export type TableName = (typeof TABLES)[keyof typeof TABLES];
