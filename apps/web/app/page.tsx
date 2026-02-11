'use client';

import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import Link from 'next/link';
import { useEffect, useMemo, useState } from 'react';
import { sha256Base64Url, toCanonicalSignedEventPayload } from '@tier3net/shared';

interface ProviderInfo {
  id: string;
  issuer: string;
}

interface SessionResponse {
  authenticated: boolean;
  verified: boolean;
  is_admin?: boolean;
  provider?: string;
  identity?: {
    issuer: string;
    subject: string;
  };
}

interface FeedItem {
  id: string;
  payload: {
    type: string;
    body: string;
    created_at: string;
    issuer: string;
    subject: string;
    key_id: string;
    nonce: string;
  };
  signer: {
    issuer: string;
    subject: string;
    display_name: string;
  };
  verification_status: string;
}

const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? 'http://localhost:8787';

declare global {
  interface Window {
    __TIER3NET_E2E_MOCK__?: boolean;
  }
}

function randomNonce(): string {
  const random = crypto.getRandomValues(new Uint8Array(18));
  let binary = '';
  for (const byte of random) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function isE2EMockMode(): boolean {
  if (typeof window === 'undefined') {
    return false;
  }

  return window.__TIER3NET_E2E_MOCK__ === true;
}

export default function HomePage() {
  const [providers, setProviders] = useState<ProviderInfo[]>([]);
  const [session, setSession] = useState<SessionResponse>({
    authenticated: false,
    verified: false,
    is_admin: false
  });
  const [feed, setFeed] = useState<FeedItem[]>([]);
  const [eventType, setEventType] = useState<'post' | 'comment' | 'reply' | 'reaction'>('post');
  const [body, setBody] = useState('');
  const [loading, setLoading] = useState(true);
  const [actionLoading, setActionLoading] = useState(false);
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [reportReason, setReportReason] = useState<'spam' | 'abuse' | 'harassment' | 'illegal' | 'other'>(
    'spam'
  );
  const [reportDetails, setReportDetails] = useState('');
  const [reportingEventId, setReportingEventId] = useState<string | null>(null);
  const [revokeKeyId, setRevokeKeyId] = useState('');
  const [revokeReason, setRevokeReason] = useState('');
  const [banIssuer, setBanIssuer] = useState('');
  const [banSubject, setBanSubject] = useState('');
  const [banReason, setBanReason] = useState('');

  const hasSession = useMemo(
    () => session.authenticated && session.verified && Boolean(session.identity),
    [session]
  );
  const isAdmin = Boolean(session.is_admin);

  async function loadAuthAndFeed() {
    setLoading(true);
    setError(null);

    try {
      const [providersRes, meRes, feedRes] = await Promise.all([
        fetch(`${API_BASE}/api/auth/providers`, {
          credentials: 'include'
        }),
        fetch(`${API_BASE}/api/me`, {
          credentials: 'include'
        }),
        fetch(`${API_BASE}/feed`, {
          credentials: 'include'
        })
      ]);

      if (!providersRes.ok) {
        throw new Error(`providers_failed:${providersRes.status}`);
      }
      if (!meRes.ok) {
        throw new Error(`session_failed:${meRes.status}`);
      }
      if (!feedRes.ok) {
        throw new Error(`feed_failed:${feedRes.status}`);
      }

      const providersBody = (await providersRes.json()) as {
        providers: ProviderInfo[];
      };
      const meBody = (await meRes.json()) as SessionResponse;
      const feedBody = (await feedRes.json()) as { feed: FeedItem[] };

      setProviders(providersBody.providers ?? []);
      setSession(meBody);
      setFeed(feedBody.feed ?? []);
    } catch (loadError) {
      setError(loadError instanceof Error ? loadError.message : 'auth_state_load_failed');
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadAuthAndFeed();
  }, []);

  function login(provider: string) {
    const returnTo = `${window.location.origin}/`;
    const loginUrl = new URL(`${API_BASE}/api/auth/login/${provider}`);
    loginUrl.searchParams.set('returnTo', returnTo);
    window.location.assign(loginUrl.toString());
  }

  async function logout() {
    setActionLoading(true);
    setStatus(null);
    await fetch(`${API_BASE}/api/logout`, {
      method: 'POST',
      credentials: 'include'
    });
    await loadAuthAndFeed();
    setActionLoading(false);
  }

  async function registerPasskey() {
    setActionLoading(true);
    setStatus('Creating passkey registration challenge...');
    setError(null);

    try {
      const optionsRes = await fetch(`${API_BASE}/webauthn/register/options`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'content-type': 'application/json'
        },
        body: '{}'
      });
      if (!optionsRes.ok) {
        throw new Error(`register_options_failed:${optionsRes.status}`);
      }

      const optionsBody = (await optionsRes.json()) as { options: unknown };
      const credential = await startRegistration({
        optionsJSON: optionsBody.options as any
      });

      const verifyRes = await fetch(`${API_BASE}/webauthn/register/verify`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({ credential })
      });
      if (!verifyRes.ok) {
        throw new Error(`register_verify_failed:${verifyRes.status}`);
      }

      setStatus('Passkey registered successfully.');
      await loadAuthAndFeed();
    } catch (registerError) {
      setError(registerError instanceof Error ? registerError.message : 'passkey_register_failed');
    } finally {
      setActionLoading(false);
    }
  }

  async function authenticateWithPasskey() {
    setActionLoading(true);
    setStatus('Creating passkey authentication challenge...');
    setError(null);

    try {
      const optionsRes = await fetch(`${API_BASE}/webauthn/auth/options`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'content-type': 'application/json'
        },
        body: '{}'
      });
      if (!optionsRes.ok) {
        throw new Error(`auth_options_failed:${optionsRes.status}`);
      }

      const optionsBody = (await optionsRes.json()) as { options: unknown };
      const credential = await startAuthentication({
        optionsJSON: optionsBody.options as any
      });

      const verifyRes = await fetch(`${API_BASE}/webauthn/auth/verify`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({ credential })
      });
      if (!verifyRes.ok) {
        throw new Error(`auth_verify_failed:${verifyRes.status}`);
      }

      setStatus('Passkey authentication verified.');
      await loadAuthAndFeed();
    } catch (authError) {
      setError(authError instanceof Error ? authError.message : 'passkey_auth_failed');
    } finally {
      setActionLoading(false);
    }
  }

  async function createSignedEvent() {
    if (!session.identity) {
      setError('login_required');
      return;
    }

    const trimmedBody = body.trim();
    if (trimmedBody.length === 0) {
      setError('event_body_required');
      return;
    }

    setActionLoading(true);
    setStatus('Creating assertion for signed event...');
    setError(null);

    try {
      if (isE2EMockMode()) {
        const payload = {
          type: eventType,
          body: trimmedBody,
          created_at: new Date().toISOString(),
          issuer: session.identity.issuer,
          subject: session.identity.subject,
          key_id: 'mock-credential-id-0001',
          nonce: randomNonce()
        };
        const mockCreateRes = await fetch(`${API_BASE}/events`, {
          method: 'POST',
          credentials: 'include',
          headers: {
            'content-type': 'application/json'
          },
          body: JSON.stringify({
            payload,
            assertion: {
              id: payload.key_id,
              type: 'public-key',
              response: {
                clientDataJSON: 'mock-client-data-json-1234567890',
                authenticatorData: 'mock-authenticator-data-1234567890',
                signature: 'mock-signature-1234567890'
              }
            }
          })
        });
        if (!mockCreateRes.ok) {
          throw new Error(`event_create_failed:${mockCreateRes.status}`);
        }

        setBody('');
        setStatus('Signed event created and verified.');
        await loadAuthAndFeed();
        return;
      }

      const optionsRes = await fetch(`${API_BASE}/webauthn/auth/options`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'content-type': 'application/json'
        },
        body: '{}'
      });
      if (!optionsRes.ok) {
        throw new Error(`event_auth_options_failed:${optionsRes.status}`);
      }

      const optionsBody = (await optionsRes.json()) as {
        options: {
          allowCredentials?: Array<{ id: string }>;
          [key: string]: unknown;
        };
      };
      const credentialOptions = optionsBody.options;
      const keyId = credentialOptions.allowCredentials?.[0]?.id;
      if (!keyId) {
        throw new Error('no_passkey_registered_for_identity');
      }

      const payload = {
        type: eventType,
        body: trimmedBody,
        created_at: new Date().toISOString(),
        issuer: session.identity.issuer,
        subject: session.identity.subject,
        key_id: keyId,
        nonce: randomNonce()
      };
      const canonical = toCanonicalSignedEventPayload(payload);
      const challenge = await sha256Base64Url(canonical);

      const assertion = await startAuthentication({
        optionsJSON: {
          ...(credentialOptions as any),
          challenge,
          allowCredentials: [{ id: keyId }]
        }
      });

      const createRes = await fetch(`${API_BASE}/events`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          payload,
          assertion
        })
      });
      if (!createRes.ok) {
        throw new Error(`event_create_failed:${createRes.status}`);
      }

      setBody('');
      setStatus('Signed event created and verified.');
      await loadAuthAndFeed();
    } catch (createError) {
      setError(createError instanceof Error ? createError.message : 'signed_event_create_failed');
    } finally {
      setActionLoading(false);
    }
  }

  async function reportEvent(eventId: string) {
    if (!hasSession) {
      setError('login_required');
      return;
    }

    setActionLoading(true);
    setReportingEventId(eventId);
    setStatus('Submitting report...');
    setError(null);

    try {
      const response = await fetch(`${API_BASE}/events/${eventId}/report`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          reason: reportReason,
          details: reportDetails.trim() || undefined
        })
      });
      if (!response.ok) {
        throw new Error(`report_failed:${response.status}`);
      }

      setReportDetails('');
      setStatus('Event reported.');
    } catch (reportError) {
      setError(reportError instanceof Error ? reportError.message : 'event_report_failed');
    } finally {
      setReportingEventId(null);
      setActionLoading(false);
    }
  }

  async function revokeCredentialKey() {
    if (!isAdmin || revokeKeyId.trim().length === 0) {
      return;
    }

    setActionLoading(true);
    setStatus('Revoking key...');
    setError(null);

    try {
      const response = await fetch(`${API_BASE}/admin/keys/revoke`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          credential_id: revokeKeyId.trim(),
          reason: revokeReason.trim() || undefined
        })
      });
      if (!response.ok) {
        throw new Error(`key_revoke_failed:${response.status}`);
      }

      setStatus('Key revocation recorded.');
      setRevokeKeyId('');
      setRevokeReason('');
      await loadAuthAndFeed();
    } catch (revokeError) {
      setError(revokeError instanceof Error ? revokeError.message : 'key_revoke_failed');
    } finally {
      setActionLoading(false);
    }
  }

  async function banUserIdentity() {
    if (!isAdmin || banIssuer.trim().length === 0 || banSubject.trim().length === 0) {
      return;
    }

    setActionLoading(true);
    setStatus('Banning identity...');
    setError(null);

    try {
      const response = await fetch(`${API_BASE}/admin/users/ban`, {
        method: 'POST',
        credentials: 'include',
        headers: {
          'content-type': 'application/json'
        },
        body: JSON.stringify({
          issuer: banIssuer.trim(),
          subject: banSubject.trim(),
          reason: banReason.trim() || undefined
        })
      });
      if (!response.ok) {
        throw new Error(`user_ban_failed:${response.status}`);
      }

      setStatus('User ban recorded.');
      setBanReason('');
      await loadAuthAndFeed();
    } catch (banError) {
      setError(banError instanceof Error ? banError.message : 'user_ban_failed');
    } finally {
      setActionLoading(false);
    }
  }

  return (
    <section className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 shadow-lg shadow-black/30">
        <p className="text-sm uppercase tracking-[0.2em] text-cyan-300">OIDC + WebAuthn</p>
        <h1 className="mt-2 text-3xl font-semibold">Tier3Net Signed Feed</h1>
        <p className="mt-3 text-slate-300">
          OIDC verifies identity. WebAuthn assertions verify each event payload through canonical
          challenge signing.
        </p>
      </div>

      <div className="grid gap-4 rounded-xl border border-slate-800 bg-slate-900 p-6 md:grid-cols-2">
        <div className="space-y-3">
          <h2 className="text-lg font-medium text-cyan-200">Identity Controls</h2>
          {loading && <p className="text-sm text-slate-400">Loading providers...</p>}
          {!loading && providers.length === 0 && (
            <p className="text-sm text-amber-300">No OIDC providers configured in Worker env.</p>
          )}
          <div className="flex flex-wrap gap-2">
            {providers.map((provider) => (
              <button
                className="rounded-md border border-cyan-500 bg-cyan-500/10 px-4 py-2 text-sm font-medium text-cyan-100 hover:bg-cyan-500/20 disabled:opacity-50"
                key={provider.id}
                disabled={actionLoading}
                onClick={() => login(provider.id)}
                type="button"
              >
                Continue with {provider.id}
              </button>
            ))}
            <button
              className="rounded-md border border-emerald-600 bg-emerald-500/10 px-4 py-2 text-sm font-medium text-emerald-100 hover:bg-emerald-500/20 disabled:opacity-50"
              disabled={actionLoading}
              onClick={() => void authenticateWithPasskey()}
              type="button"
            >
              Login with passkey
            </button>
            <button
              className="rounded-md border border-violet-600 bg-violet-500/10 px-4 py-2 text-sm font-medium text-violet-100 hover:bg-violet-500/20 disabled:opacity-50"
              disabled={actionLoading || !hasSession}
              onClick={() => void registerPasskey()}
              type="button"
            >
              Register passkey
            </button>
            {hasSession && (
              <button
                className="rounded-md border border-slate-600 px-4 py-2 text-sm font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
                disabled={actionLoading}
                onClick={() => void logout()}
                type="button"
              >
                Logout
              </button>
            )}
          </div>
        </div>

        <div className="space-y-3">
          <h2 className="text-lg font-medium text-cyan-200">Session</h2>
          {hasSession ? (
            <div className="space-y-1 text-sm text-slate-200">
              <p>
                <span className="text-slate-400">verified:</span> true
              </p>
              <p>
                <span className="text-slate-400">provider:</span> {session.provider}
              </p>
              <p>
                <span className="text-slate-400">admin:</span> {isAdmin ? 'true' : 'false'}
              </p>
              <p className="break-all">
                <span className="text-slate-400">issuer:</span> {session.identity?.issuer}
              </p>
              <p className="break-all">
                <span className="text-slate-400">subject:</span> {session.identity?.subject}
              </p>
            </div>
          ) : (
            <p className="text-sm text-slate-400">No active session.</p>
          )}
          {status && <p className="text-sm text-emerald-300">{status}</p>}
          {error && <p className="text-sm text-rose-300">{error}</p>}
        </div>
      </div>

      <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900 p-6">
        <h2 className="text-lg font-medium text-cyan-200">Create Signed Event</h2>
        <div className="flex flex-wrap gap-2">
          {(['post', 'comment', 'reply', 'reaction'] as const).map((value) => (
            <button
              className={`rounded-md border px-3 py-1.5 text-sm ${
                value === eventType
                  ? 'border-cyan-400 bg-cyan-500/20 text-cyan-100'
                  : 'border-slate-700 text-slate-300 hover:bg-slate-800'
              }`}
              key={value}
              onClick={() => setEventType(value)}
              type="button"
            >
              {value}
            </button>
          ))}
        </div>
        <textarea
          className="w-full rounded-md border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
          maxLength={5000}
          onChange={(event) => setBody(event.target.value)}
          placeholder="Write your signed event body..."
          rows={5}
          value={body}
        />
        <div className="flex items-center justify-between">
          <p className="text-xs text-slate-400">{body.length}/5000</p>
          <button
            className="rounded-md border border-cyan-500 bg-cyan-500/10 px-4 py-2 text-sm font-medium text-cyan-100 hover:bg-cyan-500/20 disabled:opacity-50"
            disabled={actionLoading || !hasSession || body.trim().length === 0}
            onClick={() => void createSignedEvent()}
            type="button"
          >
            Create Signed Event
          </button>
        </div>
      </div>

      <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900 p-6">
        <h2 className="text-lg font-medium text-cyan-200">Public Feed</h2>
        <div className="grid gap-3 rounded-lg border border-slate-800 bg-slate-950 p-3 md:grid-cols-[180px_1fr_auto]">
          <select
            className="rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100"
            onChange={(event) =>
              setReportReason(event.target.value as 'spam' | 'abuse' | 'harassment' | 'illegal' | 'other')
            }
            value={reportReason}
          >
            <option value="spam">Spam</option>
            <option value="abuse">Abuse</option>
            <option value="harassment">Harassment</option>
            <option value="illegal">Illegal content</option>
            <option value="other">Other</option>
          </select>
          <input
            className="rounded-md border border-slate-700 bg-slate-900 px-3 py-2 text-sm text-slate-100"
            maxLength={1000}
            onChange={(event) => setReportDetails(event.target.value)}
            placeholder="Optional report details"
            value={reportDetails}
          />
          <p className="self-center text-xs text-slate-400">Use Report on a feed item.</p>
        </div>
        <div className="space-y-3">
          {feed.length === 0 && <p className="text-sm text-slate-400">No events yet.</p>}
          {feed.map((item) => (
            <article className="rounded-lg border border-slate-800 bg-slate-950 p-4" key={item.id}>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="text-sm font-medium text-slate-100">{item.signer.display_name}</p>
                <p className="rounded-full border border-emerald-500/60 bg-emerald-500/10 px-3 py-1 text-xs font-semibold uppercase tracking-wider text-emerald-300">
                  Signed & Verified
                </p>
              </div>
              <p className="mt-2 text-sm text-slate-200">{item.payload.body}</p>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-2 text-xs text-slate-400">
                <span>{new Date(item.payload.created_at).toLocaleString()}</span>
                <div className="flex items-center gap-3">
                  {hasSession && (
                    <button
                      className="text-amber-300 hover:underline disabled:opacity-50"
                      disabled={actionLoading}
                      onClick={() => void reportEvent(item.id)}
                      type="button"
                    >
                      {reportingEventId === item.id ? 'Reporting...' : 'Report'}
                    </button>
                  )}
                  <Link className="text-cyan-300 hover:underline" href={`/events/${item.id}`}>
                    View details
                  </Link>
                </div>
              </div>
            </article>
          ))}
        </div>
      </div>

      {isAdmin && (
        <div className="space-y-4 rounded-xl border border-rose-900 bg-rose-950/30 p-6">
          <h2 className="text-lg font-medium text-rose-200">Admin Moderation</h2>

          <div className="grid gap-2">
            <p className="text-sm text-rose-100">Revoke credential key</p>
            <input
              className="rounded-md border border-rose-900 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              onChange={(event) => setRevokeKeyId(event.target.value)}
              placeholder="Credential ID (base64url)"
              value={revokeKeyId}
            />
            <input
              className="rounded-md border border-rose-900 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              onChange={(event) => setRevokeReason(event.target.value)}
              placeholder="Reason (optional)"
              value={revokeReason}
            />
            <button
              className="w-fit rounded-md border border-rose-500 bg-rose-600/20 px-4 py-2 text-sm font-medium text-rose-100 hover:bg-rose-600/30 disabled:opacity-50"
              disabled={actionLoading || revokeKeyId.trim().length === 0}
              onClick={() => void revokeCredentialKey()}
              type="button"
            >
              Revoke Key
            </button>
          </div>

          <div className="grid gap-2">
            <p className="text-sm text-rose-100">Ban user identity</p>
            <input
              className="rounded-md border border-rose-900 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              onChange={(event) => setBanIssuer(event.target.value)}
              placeholder="Issuer (e.g. https://accounts.google.com)"
              value={banIssuer}
            />
            <input
              className="rounded-md border border-rose-900 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              onChange={(event) => setBanSubject(event.target.value)}
              placeholder="Subject"
              value={banSubject}
            />
            <input
              className="rounded-md border border-rose-900 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              onChange={(event) => setBanReason(event.target.value)}
              placeholder="Reason (optional)"
              value={banReason}
            />
            <button
              className="w-fit rounded-md border border-rose-500 bg-rose-600/20 px-4 py-2 text-sm font-medium text-rose-100 hover:bg-rose-600/30 disabled:opacity-50"
              disabled={actionLoading || banIssuer.trim().length === 0 || banSubject.trim().length === 0}
              onClick={() => void banUserIdentity()}
              type="button"
            >
              Ban User
            </button>
          </div>
        </div>
      )}
    </section>
  );
}
