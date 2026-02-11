import { describe, expect, it } from 'vitest';
import app, { type Env } from '../src/index';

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

function createEnv(overrides?: Partial<Env>): Env {
  return {
    WEB_ORIGIN: 'http://localhost:3000',
    API_ORIGIN: 'http://localhost:8787',
    ENVIRONMENT: 'test',
    CACHE: new InMemoryKv() as unknown as KVNamespace,
    DB: {
      prepare: () => {
        throw new Error('DB not expected in this test');
      }
    } as unknown as D1Database,
    ...overrides
  };
}

describe('api skeleton', () => {
  it('returns health response', async () => {
    const req = new Request('http://localhost/health');
    const res = await app.fetch(req, createEnv());

    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; service: string };
    expect(body.ok).toBe(true);
    expect(body.service).toBe('tier3net-api');
  });

  it('returns unauthenticated from /api/me when no session cookie is present', async () => {
    const req = new Request('http://localhost/api/me');
    const res = await app.fetch(req, createEnv());

    expect(res.status).toBe(200);
    const body = (await res.json()) as { authenticated: boolean; verified: boolean; is_admin: boolean };
    expect(body.authenticated).toBe(false);
    expect(body.verified).toBe(false);
    expect(body.is_admin).toBe(false);
  });

  it('returns identity tuple from /api/me when session is in KV', async () => {
    const kv = new InMemoryKv();
    const sessionId = 'session-token-1';
    await kv.put(
      `sess:${sessionId}`,
      JSON.stringify({
        issuer: 'https://accounts.google.com',
        subject: 'user-subject-123',
        provider: 'google',
        verified: true,
        createdAt: new Date().toISOString()
      })
    );

    const req = new Request('http://localhost/api/me', {
      headers: {
        cookie: `tier3_session=${sessionId}`
      }
    });
    const res = await app.fetch(
      req,
      createEnv({
        CACHE: kv as unknown as KVNamespace
      } as Partial<Env>)
    );

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      authenticated: boolean;
      verified: boolean;
      is_admin: boolean;
      identity: { issuer: string; subject: string };
      provider: string;
    };
    expect(body.authenticated).toBe(true);
    expect(body.verified).toBe(true);
    expect(body.identity.issuer).toBe('https://accounts.google.com');
    expect(body.identity.subject).toBe('user-subject-123');
    expect(body.provider).toBe('google');
    expect(body.is_admin).toBe(false);
  });

  it('marks /api/me session as admin when identity is configured in ADMIN_IDENTITIES', async () => {
    const kv = new InMemoryKv();
    const sessionId = 'session-token-2';
    const issuer = 'https://accounts.google.com';
    const subject = 'admin-user-42';
    await kv.put(
      `sess:${sessionId}`,
      JSON.stringify({
        issuer,
        subject,
        provider: 'google',
        verified: true,
        createdAt: new Date().toISOString()
      })
    );

    const req = new Request('http://localhost/api/me', {
      headers: {
        cookie: `tier3_session=${sessionId}`
      }
    });
    const res = await app.fetch(
      req,
      createEnv({
        CACHE: kv as unknown as KVNamespace,
        ADMIN_IDENTITIES: `${issuer}|${subject}`
      } as Partial<Env>)
    );

    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      authenticated: boolean;
      verified: boolean;
      is_admin: boolean;
    };
    expect(body.authenticated).toBe(true);
    expect(body.verified).toBe(true);
    expect(body.is_admin).toBe(true);
  });

  it('requires session for /webauthn/register/options', async () => {
    const req = new Request('http://localhost/webauthn/register/options', {
      method: 'POST'
    });
    const res = await app.fetch(req, createEnv());

    expect(res.status).toBe(401);
    const body = (await res.json()) as { ok: boolean; error: string };
    expect(body.ok).toBe(false);
    expect(body.error).toBe('unauthorized');
  });

  it('requires session for signed event creation', async () => {
    const req = new Request('http://localhost/events', {
      method: 'POST',
      headers: {
        'content-type': 'application/json'
      },
      body: JSON.stringify({})
    });
    const res = await app.fetch(req, createEnv());

    expect(res.status).toBe(401);
    const body = (await res.json()) as { ok: boolean; error: string };
    expect(body.ok).toBe(false);
    expect(body.error).toBe('unauthorized');
  });

  it('requires session for event report submission', async () => {
    const req = new Request('http://localhost/events/event-1/report', {
      method: 'POST',
      headers: {
        'content-type': 'application/json'
      },
      body: JSON.stringify({
        reason: 'spam'
      })
    });
    const res = await app.fetch(req, createEnv());

    expect(res.status).toBe(401);
    const body = (await res.json()) as { ok: boolean; error: string };
    expect(body.ok).toBe(false);
    expect(body.error).toBe('unauthorized');
  });

  it('requires session for key revocation endpoint', async () => {
    const req = new Request('http://localhost/admin/keys/revoke', {
      method: 'POST',
      headers: {
        'content-type': 'application/json'
      },
      body: JSON.stringify({
        credential_id: 'credential-12345678'
      })
    });
    const res = await app.fetch(req, createEnv());

    expect(res.status).toBe(401);
    const body = (await res.json()) as { ok: boolean; error: string };
    expect(body.ok).toBe(false);
    expect(body.error).toBe('unauthorized');
  });

  it('requires admin identity for key revocation endpoint', async () => {
    const kv = new InMemoryKv();
    const sessionId = 'session-non-admin';
    await kv.put(
      `sess:${sessionId}`,
      JSON.stringify({
        issuer: 'https://accounts.google.com',
        subject: 'regular-user',
        provider: 'google',
        verified: true,
        createdAt: new Date().toISOString()
      })
    );

    const req = new Request('http://localhost/admin/keys/revoke', {
      method: 'POST',
      headers: {
        cookie: `tier3_session=${sessionId}`,
        'content-type': 'application/json'
      },
      body: JSON.stringify({
        credential_id: 'credential-12345678'
      })
    });
    const res = await app.fetch(
      req,
      createEnv({
        CACHE: kv as unknown as KVNamespace
      })
    );

    expect(res.status).toBe(403);
    const body = (await res.json()) as { ok: boolean; error: string };
    expect(body.ok).toBe(false);
    expect(body.error).toBe('forbidden_admin_only');
  });

  it('requires session for user ban endpoint', async () => {
    const req = new Request('http://localhost/admin/users/ban', {
      method: 'POST',
      headers: {
        'content-type': 'application/json'
      },
      body: JSON.stringify({
        issuer: 'https://accounts.google.com',
        subject: 'user-sub'
      })
    });
    const res = await app.fetch(req, createEnv());

    expect(res.status).toBe(401);
    const body = (await res.json()) as { ok: boolean; error: string };
    expect(body.ok).toBe(false);
    expect(body.error).toBe('unauthorized');
  });

  it('requires admin identity for user ban endpoint', async () => {
    const kv = new InMemoryKv();
    const sessionId = 'session-non-admin-2';
    await kv.put(
      `sess:${sessionId}`,
      JSON.stringify({
        issuer: 'https://accounts.google.com',
        subject: 'regular-user-2',
        provider: 'google',
        verified: true,
        createdAt: new Date().toISOString()
      })
    );

    const req = new Request('http://localhost/admin/users/ban', {
      method: 'POST',
      headers: {
        cookie: `tier3_session=${sessionId}`,
        'content-type': 'application/json'
      },
      body: JSON.stringify({
        issuer: 'https://accounts.google.com',
        subject: 'another-user'
      })
    });
    const res = await app.fetch(
      req,
      createEnv({
        CACHE: kv as unknown as KVNamespace
      })
    );

    expect(res.status).toBe(403);
    const body = (await res.json()) as { ok: boolean; error: string };
    expect(body.ok).toBe(false);
    expect(body.error).toBe('forbidden_admin_only');
  });
});
