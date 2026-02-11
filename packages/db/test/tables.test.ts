import { describe, expect, it } from 'vitest';
import { TABLES } from '../src';

describe('@tier3net/db', () => {
  it('exports table names', () => {
    expect(TABLES.events).toBe('events');
    expect(TABLES.users).toBe('users');
    expect(TABLES.revokedWebauthnKeys).toBe('revoked_webauthn_keys');
    expect(TABLES.bannedIdentities).toBe('banned_identities');
    expect(TABLES.eventReports).toBe('event_reports');
    expect(TABLES.adminAuditLog).toBe('admin_audit_log');
  });
});
