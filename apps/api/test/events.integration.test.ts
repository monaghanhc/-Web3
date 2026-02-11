import { describe, expect, it } from 'vitest';
import { sha256Base64Url, toCanonicalSignedEventPayload } from '@tier3net/shared';
import app, { type Env } from '../src/index';
import { buildTestAssertionSignature } from '../src/mock';

interface FakeCredentialRow {
  credential_id: string;
  identity_issuer: string;
  identity_subject: string;
  public_key_jwk: string;
  public_key_cose: string;
  counter: number;
  transports: string | null;
  created_at: string;
  last_seen: string | null;
}

interface FakeSignedEventRow {
  id: string;
  type: string;
  body: string;
  created_at: string;
  issuer: string;
  subject: string;
  key_id: string;
  nonce: string;
  canonical_payload: string;
  assertion_credential_id: string;
  assertion_signature: string;
  assertion_authenticator_data: string;
  assertion_client_data_json: string;
  verification_status: string;
  inserted_at: string;
}

class InMemoryKv {
  private readonly store = new Map<string, string>();

  async get(key: string): Promise<string | null> {
    return this.store.get(key) ?? null;
  }

  async put(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.store.delete(key);
  }
}

class FakePreparedStatement {
  private args: unknown[] = [];

  constructor(
    private readonly db: FakeD1Database,
    private readonly sql: string
  ) {}

  bind(...values: unknown[]): this {
    this.args = values;
    return this;
  }

  async first<T>(): Promise<T | null> {
    return this.db.first<T>(this.sql, this.args);
  }

  async all<T>(): Promise<{ results: T[] }> {
    return {
      results: this.db.all<T>(this.sql, this.args)
    };
  }

  async run(): Promise<{ meta: { changes: number } }> {
    return {
      meta: {
        changes: this.db.run(this.sql, this.args)
      }
    };
  }
}

class FakeD1Database {
  private readonly credentials = new Map<string, FakeCredentialRow>();
  private readonly signedEvents = new Map<string, FakeSignedEventRow>();
  private readonly revokedKeys = new Set<string>();
  private readonly bannedIdentities = new Set<string>();

  prepare(sql: string): FakePreparedStatement {
    return new FakePreparedStatement(this, sql);
  }

  seedCredential(row: FakeCredentialRow): void {
    this.credentials.set(row.credential_id, row);
  }

  first<T>(sql: string, args: unknown[]): T | null {
    const normalized = normalizeSql(sql);

    if (normalized.includes('from revoked_webauthn_keys')) {
      const credentialId = String(args[0] ?? '');
      if (this.revokedKeys.has(credentialId)) {
        return { credential_id: credentialId } as T;
      }
      return null;
    }

    if (normalized.includes('from banned_identities')) {
      const issuer = String(args[0] ?? '');
      const subject = String(args[1] ?? '');
      const key = `${issuer}|${subject}`;
      if (this.bannedIdentities.has(key)) {
        return { identity_subject: subject } as T;
      }
      return null;
    }

    if (
      normalized.includes('from webauthn_credentials') &&
      normalized.includes('where credential_id = ? and identity_issuer = ? and identity_subject = ?')
    ) {
      const credentialId = String(args[0] ?? '');
      const issuer = String(args[1] ?? '');
      const subject = String(args[2] ?? '');
      const row = this.credentials.get(credentialId);
      if (!row || row.identity_issuer !== issuer || row.identity_subject !== subject) {
        return null;
      }
      return row as T;
    }

    if (normalized.includes('from signed_events') && normalized.includes('where id = ?')) {
      const eventId = String(args[0] ?? '');
      return (this.signedEvents.get(eventId) ?? null) as T | null;
    }

    throw new Error(`Unhandled first SQL: ${normalized}`);
  }

  all<T>(sql: string, args: unknown[]): T[] {
    void args;
    const normalized = normalizeSql(sql);
    if (normalized.includes('from signed_events') && normalized.includes('order by created_at desc')) {
      return Array.from(this.signedEvents.values())
        .sort((a, b) => b.created_at.localeCompare(a.created_at))
        .map((row) => ({ ...row })) as T[];
    }

    throw new Error(`Unhandled all SQL: ${normalized}`);
  }

  run(sql: string, args: unknown[]): number {
    const normalized = normalizeSql(sql);

    if (normalized.includes('insert into signed_events')) {
      const row: FakeSignedEventRow = {
        id: String(args[0]),
        type: String(args[1]),
        body: String(args[2]),
        created_at: String(args[3]),
        issuer: String(args[4]),
        subject: String(args[5]),
        key_id: String(args[6]),
        nonce: String(args[7]),
        canonical_payload: String(args[8]),
        assertion_credential_id: String(args[9]),
        assertion_signature: String(args[10]),
        assertion_authenticator_data: String(args[11]),
        assertion_client_data_json: String(args[12]),
        verification_status: String(args[13]),
        inserted_at: String(args[14])
      };
      this.signedEvents.set(row.id, row);
      return 1;
    }

    if (
      normalized.includes('update webauthn_credentials') &&
      normalized.includes('set counter = ?, last_seen = ?')
    ) {
      const counter = Number(args[0]);
      const lastSeen = String(args[1]);
      const credentialId = String(args[2]);
      const row = this.credentials.get(credentialId);
      if (!row) {
        return 0;
      }
      row.counter = counter;
      row.last_seen = lastSeen;
      this.credentials.set(credentialId, row);
      return 1;
    }

    throw new Error(`Unhandled run SQL: ${normalized}`);
  }
}

function normalizeSql(sql: string): string {
  return sql.replace(/\s+/g, ' ').trim().toLowerCase();
}

function createEnv(overrides?: Partial<Env>): Env {
  return {
    WEB_ORIGIN: 'http://localhost:3000',
    API_ORIGIN: 'http://localhost:8787',
    ENVIRONMENT: 'test',
    TEST_MODE: 'true',
    CACHE: new InMemoryKv() as unknown as KVNamespace,
    DB: new FakeD1Database() as unknown as D1Database,
    ...overrides
  };
}

async function seedSession(kv: InMemoryKv, identity: { issuer: string; subject: string }): Promise<string> {
  const sessionId = `session-${crypto.randomUUID()}`;
  await kv.put(
    `sess:${sessionId}`,
    JSON.stringify({
      issuer: identity.issuer,
      subject: identity.subject,
      provider: 'google',
      verified: true,
      createdAt: new Date().toISOString()
    })
  );
  return sessionId;
}

async function buildSignedEventRequest(input: {
  issuer: string;
  subject: string;
  keyId: string;
  nonce: string;
  body: string;
}): Promise<{
  payload: {
    type: 'post';
    body: string;
    created_at: string;
    issuer: string;
    subject: string;
    key_id: string;
    nonce: string;
  };
  assertion: {
    id: string;
    type: 'public-key';
    response: {
      clientDataJSON: string;
      authenticatorData: string;
      signature: string;
    };
  };
}> {
  const payload = {
    type: 'post' as const,
    body: input.body,
    created_at: '2026-02-11T12:00:00.000Z',
    issuer: input.issuer,
    subject: input.subject,
    key_id: input.keyId,
    nonce: input.nonce
  };
  const canonical = toCanonicalSignedEventPayload(payload);
  const expectedChallenge = await sha256Base64Url(canonical);

  return {
    payload,
    assertion: {
      id: input.keyId,
      type: 'public-key',
      response: {
        clientDataJSON: 'client_data_json_for_test_123456',
        authenticatorData: 'authenticator_data_for_test_123456',
        signature: buildTestAssertionSignature(expectedChallenge)
      }
    }
  };
}

describe('events integration', () => {
  it('accepts /events happy path and returns VERIFIED', async () => {
    const kv = new InMemoryKv();
    const db = new FakeD1Database();
    const issuer = 'https://accounts.google.com';
    const subject = 'subject-123';
    const keyId = 'credential-12345678';
    const sessionId = await seedSession(kv, { issuer, subject });

    db.seedCredential({
      credential_id: keyId,
      identity_issuer: issuer,
      identity_subject: subject,
      public_key_jwk: '{}',
      public_key_cose: 'test-public-key-cose',
      counter: 0,
      transports: null,
      created_at: '2026-02-11T00:00:00.000Z',
      last_seen: null
    });

    const requestBody = await buildSignedEventRequest({
      issuer,
      subject,
      keyId,
      nonce: 'nonce_1234567890',
      body: 'hello from integration test'
    });

    const response = await app.fetch(
      new Request('http://localhost/events', {
        method: 'POST',
        headers: {
          cookie: `tier3_session=${sessionId}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify(requestBody)
      }),
      createEnv({
        CACHE: kv as unknown as KVNamespace,
        DB: db as unknown as D1Database
      })
    );

    expect(response.status).toBe(200);
    const body = (await response.json()) as {
      ok: boolean;
      id: string;
      verification_status: string;
    };
    expect(body.ok).toBe(true);
    expect(body.id.length).toBeGreaterThan(0);
    expect(body.verification_status).toBe('VERIFIED');
  });

  it('rejects replay attempt with reused nonce', async () => {
    const kv = new InMemoryKv();
    const db = new FakeD1Database();
    const issuer = 'https://accounts.google.com';
    const subject = 'subject-123';
    const keyId = 'credential-12345678';
    const nonce = 'nonce_1234567890';
    const sessionId = await seedSession(kv, { issuer, subject });

    db.seedCredential({
      credential_id: keyId,
      identity_issuer: issuer,
      identity_subject: subject,
      public_key_jwk: '{}',
      public_key_cose: 'test-public-key-cose',
      counter: 0,
      transports: null,
      created_at: '2026-02-11T00:00:00.000Z',
      last_seen: null
    });

    const requestBody = await buildSignedEventRequest({
      issuer,
      subject,
      keyId,
      nonce,
      body: 'replay-test-event'
    });

    const firstResponse = await app.fetch(
      new Request('http://localhost/events', {
        method: 'POST',
        headers: {
          cookie: `tier3_session=${sessionId}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify(requestBody)
      }),
      createEnv({
        CACHE: kv as unknown as KVNamespace,
        DB: db as unknown as D1Database
      })
    );
    expect(firstResponse.status).toBe(200);

    const secondResponse = await app.fetch(
      new Request('http://localhost/events', {
        method: 'POST',
        headers: {
          cookie: `tier3_session=${sessionId}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify(requestBody)
      }),
      createEnv({
        CACHE: kv as unknown as KVNamespace,
        DB: db as unknown as D1Database
      })
    );

    expect(secondResponse.status).toBe(409);
    const secondBody = (await secondResponse.json()) as { ok: boolean; error: string };
    expect(secondBody.ok).toBe(false);
    expect(secondBody.error).toBe('nonce_reused');
  });

  it('returns stored events from /feed', async () => {
    const kv = new InMemoryKv();
    const db = new FakeD1Database();
    const issuer = 'https://accounts.google.com';
    const subject = 'subject-123';
    const keyId = 'credential-12345678';
    const sessionId = await seedSession(kv, { issuer, subject });

    db.seedCredential({
      credential_id: keyId,
      identity_issuer: issuer,
      identity_subject: subject,
      public_key_jwk: '{}',
      public_key_cose: 'test-public-key-cose',
      counter: 0,
      transports: null,
      created_at: '2026-02-11T00:00:00.000Z',
      last_seen: null
    });

    const requestBody = await buildSignedEventRequest({
      issuer,
      subject,
      keyId,
      nonce: 'nonce_abcdef123456',
      body: 'feed-visible-event'
    });

    const createResponse = await app.fetch(
      new Request('http://localhost/events', {
        method: 'POST',
        headers: {
          cookie: `tier3_session=${sessionId}`,
          'content-type': 'application/json'
        },
        body: JSON.stringify(requestBody)
      }),
      createEnv({
        CACHE: kv as unknown as KVNamespace,
        DB: db as unknown as D1Database
      })
    );
    expect(createResponse.status).toBe(200);

    const feedResponse = await app.fetch(
      new Request('http://localhost/feed', {
        method: 'GET'
      }),
      createEnv({
        CACHE: kv as unknown as KVNamespace,
        DB: db as unknown as D1Database
      })
    );

    expect(feedResponse.status).toBe(200);
    const feedBody = (await feedResponse.json()) as {
      ok: boolean;
      feed: Array<{
        payload: { body: string };
        verification_status: string;
      }>;
    };
    expect(feedBody.ok).toBe(true);
    expect(feedBody.feed).toHaveLength(1);
    expect(feedBody.feed[0]?.payload.body).toBe('feed-visible-event');
    expect(feedBody.feed[0]?.verification_status).toBe('VERIFIED');
  });
});
