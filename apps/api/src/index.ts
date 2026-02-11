import { Hono, type Context } from 'hono';
import { cors } from 'hono/cors';
import { deleteCookie, getCookie, setCookie } from 'hono/cookie';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { z } from 'zod';
import {
  coerceAuthenticationResponse,
  coerceRegistrationResponse,
  createAuthenticationOptions,
  createRegistrationOptions,
  parseClientDataChallenge,
  type PasskeyAuthenticatorRecord,
  verifyAuthenticationAssertion,
  verifyRegistrationAttestation
} from '@tier3net/crypto';
import {
  CreateSignedEventRequestSchema,
  toCanonicalSignedEventPayload,
  sha256Base64Url,
  type WebAuthnAssertionProof
} from '@tier3net/shared';
import { validateOidcIdTokenClaims } from './oidc';
import { matchesTestAssertionSignature } from './mock';
import { buildEventNonceKey, isReplayNonce, rememberNonce } from './replay';

const SESSION_COOKIE_NAME = 'tier3_session';
const DEFAULT_SESSION_TTL_SECONDS = 900;
const LOGIN_RATE_LIMIT = 20;
const CALLBACK_RATE_LIMIT = 40;
const WEBAUTHN_REGISTER_RATE_LIMIT = 15;
const WEBAUTHN_AUTH_RATE_LIMIT = 20;
const EVENT_POST_RATE_LIMIT = 12;
const EVENT_COMMENT_RATE_LIMIT = 24;
const EVENT_REACTION_RATE_LIMIT = 48;
const EVENT_REPORT_RATE_LIMIT = 20;
const ADMIN_MUTATION_RATE_LIMIT = 20;
const RATE_LIMIT_WINDOW_SECONDS = 60;
const OIDC_TRANSACTION_TTL_SECONDS = 600;
const WEBAUTHN_CHALLENGE_TTL_SECONDS = 300;
const EVENT_NONCE_TTL_SECONDS = 60 * 60 * 24 * 7;
const DEFAULT_PROFANITY_WORDS = ['fuck', 'shit', 'bitch'];

export interface Env {
  DB: D1Database;
  CACHE: KVNamespace;
  WEB_ORIGIN: string;
  API_ORIGIN: string;
  ENVIRONMENT?: string;
  SESSION_TTL_SECONDS?: string;
  OIDC_GOOGLE_CLIENT_ID?: string;
  OIDC_GOOGLE_CLIENT_SECRET?: string;
  OIDC_GOOGLE_REDIRECT_URI?: string;
  OIDC_GOOGLE_SCOPE?: string;
  OIDC_GOOGLE_ISSUER?: string;
  OIDC_GOOGLE_AUTHORIZATION_ENDPOINT?: string;
  OIDC_GOOGLE_TOKEN_ENDPOINT?: string;
  OIDC_GOOGLE_JWKS_URI?: string;
  OIDC_GITHUB_CLIENT_ID?: string;
  OIDC_GITHUB_CLIENT_SECRET?: string;
  OIDC_GITHUB_REDIRECT_URI?: string;
  OIDC_GITHUB_SCOPE?: string;
  OIDC_GITHUB_ISSUER?: string;
  OIDC_GITHUB_AUTHORIZATION_ENDPOINT?: string;
  OIDC_GITHUB_TOKEN_ENDPOINT?: string;
  OIDC_GITHUB_JWKS_URI?: string;
  WEBAUTHN_RP_ID?: string;
  WEBAUTHN_RP_NAME?: string;
  ADMIN_IDENTITIES?: string;
  PROFANITY_FILTER_ENABLED?: string;
  PROFANITY_WORDS?: string;
  TEST_MODE?: string;
}

interface OidcProviderConfig {
  id: 'google' | 'github';
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  scope: string;
}

interface OidcTransaction {
  provider: string;
  nonce: string;
  codeVerifier: string;
  returnTo: string;
  createdAt: string;
}

interface OidcSession {
  issuer: string;
  subject: string;
  provider: string;
  verified: true;
  createdAt: string;
}

interface WebAuthnRegistrationTransaction {
  challenge: string;
  issuer: string;
  subject: string;
}

interface WebAuthnAuthenticationTransaction {
  challenge: string;
  issuer?: string;
  subject?: string;
}

interface WebAuthnCredentialRow {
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

interface SignedEventRow {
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

interface RateLimitState {
  count: number;
  resetAt: number;
}

const EventReportRequestSchema = z.object({
  reason: z.enum(['spam', 'abuse', 'harassment', 'illegal', 'other']),
  details: z.string().trim().max(1000).optional()
});

const RevokeKeyRequestSchema = z.object({
  credential_id: z.string().min(8).max(2048),
  reason: z.string().trim().min(3).max(500).optional()
});

const BanUserRequestSchema = z.object({
  issuer: z.string().url(),
  subject: z.string().min(1).max(256),
  reason: z.string().trim().min(3).max(500).optional()
});

const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

const app = new Hono<{ Bindings: Env }>();
type AppCtx = Context<{ Bindings: Env }>;

app.use(
  '*',
  cors({
    origin: (origin, c) => {
      const allowed = c.env.WEB_ORIGIN;
      if (!origin || origin === allowed) {
        return allowed;
      }
      return '';
    },
    credentials: true
  })
);

app.get('/health', (c) => {
  return c.json({
    ok: true,
    service: 'tier3net-api',
    now: new Date().toISOString()
  });
});

app.get('/api/auth/providers', (c) => {
  const providers = Object.values(resolveProviderConfigs(c.env)).map((provider) => ({
    id: provider.id,
    issuer: provider.issuer
  }));

  return c.json({
    ok: true,
    providers
  });
});

app.get('/api/auth/login/:provider', async (c) => {
  const rateLimitResponse = await enforceRateLimit(c, 'oidc-login', LOGIN_RATE_LIMIT);
  if (rateLimitResponse) {
    return rateLimitResponse;
  }

  const providerId = c.req.param('provider');
  const provider = resolveProviderConfigs(c.env)[providerId];
  if (!provider) {
    return c.json({ ok: false, error: 'provider_not_configured' }, 404);
  }

  const returnTo = sanitizeReturnTo(c.req.query('returnTo'), c.env.WEB_ORIGIN);
  const state = randomBase64Url(24);
  const nonce = randomBase64Url(24);
  const codeVerifier = randomBase64Url(48);
  const codeChallenge = await sha256Base64Url(codeVerifier);
  const transaction: OidcTransaction = {
    provider: provider.id,
    nonce,
    codeVerifier,
    returnTo,
    createdAt: new Date().toISOString()
  };

  await c.env.CACHE.put(`oidc:tx:${state}`, JSON.stringify(transaction), {
    expirationTtl: OIDC_TRANSACTION_TTL_SECONDS
  });

  const authUrl = new URL(provider.authorizationEndpoint);
  authUrl.searchParams.set('response_type', 'code');
  authUrl.searchParams.set('client_id', provider.clientId);
  authUrl.searchParams.set('redirect_uri', provider.redirectUri);
  authUrl.searchParams.set('scope', provider.scope);
  authUrl.searchParams.set('state', state);
  authUrl.searchParams.set('nonce', nonce);
  authUrl.searchParams.set('code_challenge', codeChallenge);
  authUrl.searchParams.set('code_challenge_method', 'S256');

  return c.redirect(authUrl.toString(), 302);
});

app.get('/api/auth/callback/:provider', async (c) => {
  const rateLimitResponse = await enforceRateLimit(c, 'oidc-callback', CALLBACK_RATE_LIMIT);
  if (rateLimitResponse) {
    return rateLimitResponse;
  }

  const providerId = c.req.param('provider');
  const provider = resolveProviderConfigs(c.env)[providerId];
  if (!provider) {
    return c.json({ ok: false, error: 'provider_not_configured' }, 404);
  }

  const oauthError = c.req.query('error');
  if (oauthError) {
    return c.json({ ok: false, error: 'oidc_error', detail: oauthError }, 400);
  }

  const code = c.req.query('code');
  const state = c.req.query('state');
  if (!code || !state) {
    return c.json({ ok: false, error: 'missing_code_or_state' }, 400);
  }

  const transactionRaw = await c.env.CACHE.get(`oidc:tx:${state}`);
  if (!transactionRaw) {
    return c.json({ ok: false, error: 'invalid_or_expired_state' }, 400);
  }

  await c.env.CACHE.delete(`oidc:tx:${state}`);

  const transaction = JSON.parse(transactionRaw) as OidcTransaction;
  if (transaction.provider !== provider.id) {
    return c.json({ ok: false, error: 'state_provider_mismatch' }, 400);
  }

  const tokenResponse = await exchangeAuthorizationCode({
    code,
    codeVerifier: transaction.codeVerifier,
    provider
  });

  if (!tokenResponse.id_token) {
    return c.json({ ok: false, error: 'id_token_missing' }, 400);
  }

  const verifiedIdentity = await verifyIdToken({
    idToken: tokenResponse.id_token,
    provider,
    nonce: transaction.nonce
  });

  const sessionId = randomBase64Url(32);
  const sessionTtlSeconds = parseSessionTtl(c.env.SESSION_TTL_SECONDS);
  const session: OidcSession = {
    issuer: verifiedIdentity.issuer,
    subject: verifiedIdentity.subject,
    provider: provider.id,
    verified: true,
    createdAt: new Date().toISOString()
  };

  await c.env.CACHE.put(`sess:${sessionId}`, JSON.stringify(session), {
    expirationTtl: sessionTtlSeconds
  });

  setCookie(c, SESSION_COOKIE_NAME, sessionId, {
    httpOnly: true,
    secure: shouldUseSecureCookie(c.env),
    sameSite: 'Strict',
    path: '/',
    maxAge: sessionTtlSeconds
  });

  return c.redirect(transaction.returnTo, 302);
});

app.post('/api/logout', async (c) => {
  const sessionId = getCookie(c, SESSION_COOKIE_NAME);
  if (sessionId) {
    await c.env.CACHE.delete(`sess:${sessionId}`);
  }

  deleteCookie(c, SESSION_COOKIE_NAME, {
    path: '/',
    httpOnly: true,
    sameSite: 'Strict',
    secure: shouldUseSecureCookie(c.env)
  });

  return c.json({ ok: true });
});

app.get('/api/me', async (c) => {
  const session = await getSessionFromCookie(c);
  if (!session) {
    return c.json({
      authenticated: false,
      verified: false,
      is_admin: false
    });
  }

  return c.json({
    authenticated: true,
    verified: session.verified,
    is_admin: isAdminIdentity(c.env, session.issuer, session.subject),
    identity: {
      issuer: session.issuer,
      subject: session.subject
    },
    provider: session.provider
  });
});

app.post('/webauthn/register/options', async (c) => {
  const rateLimitResponse = await enforceRateLimit(
    c,
    'webauthn-register-options',
    WEBAUTHN_REGISTER_RATE_LIMIT
  );
  if (rateLimitResponse) {
    return rateLimitResponse;
  }

  const session = await getSessionFromCookie(c);
  if (!session) {
    return c.json({ ok: false, error: 'unauthorized' }, 401);
  }

  const credentialRows = await c.env.DB.prepare(
    `
    SELECT credential_id
    FROM webauthn_credentials
    WHERE identity_issuer = ? AND identity_subject = ?
  `
  )
    .bind(session.issuer, session.subject)
    .all<{ credential_id: string }>();

  const options = await createRegistrationOptions({
    rpID: getWebAuthnRpId(c.env),
    rpName: getWebAuthnRpName(c.env),
    userId: `${session.issuer}|${session.subject}`,
    userName: session.subject,
    userDisplayName: `${session.provider}:${session.subject}`,
    excludeCredentialIds: (credentialRows.results ?? []).map((row) => row.credential_id)
  });

  const challengeRecord: WebAuthnRegistrationTransaction = {
    challenge: options.challenge,
    issuer: session.issuer,
    subject: session.subject
  };

  await c.env.CACHE.put(`webauthn:register:${options.challenge}`, JSON.stringify(challengeRecord), {
    expirationTtl: WEBAUTHN_CHALLENGE_TTL_SECONDS
  });

  return c.json({
    ok: true,
    options
  });
});

app.post('/webauthn/register/verify', async (c) => {
  const rateLimitResponse = await enforceRateLimit(
    c,
    'webauthn-register-verify',
    WEBAUTHN_REGISTER_RATE_LIMIT
  );
  if (rateLimitResponse) {
    return rateLimitResponse;
  }

  const session = await getSessionFromCookie(c);
  if (!session) {
    return c.json({ ok: false, error: 'unauthorized' }, 401);
  }

  const body = (await c.req.json().catch(() => null)) as { credential?: unknown } | null;
  if (!body?.credential) {
    return c.json({ ok: false, error: 'missing_credential' }, 400);
  }

  const credential = coerceRegistrationResponse(body.credential);
  let challenge: string;
  try {
    challenge = parseClientDataChallenge(credential.response.clientDataJSON);
  } catch {
    return c.json({ ok: false, error: 'invalid_client_data' }, 400);
  }
  const challengeRaw = await c.env.CACHE.get(`webauthn:register:${challenge}`);
  if (!challengeRaw) {
    return c.json({ ok: false, error: 'invalid_or_expired_challenge' }, 400);
  }

  await c.env.CACHE.delete(`webauthn:register:${challenge}`);
  const challengeRecord = JSON.parse(challengeRaw) as WebAuthnRegistrationTransaction;
  if (challengeRecord.issuer !== session.issuer || challengeRecord.subject !== session.subject) {
    return c.json({ ok: false, error: 'challenge_identity_mismatch' }, 400);
  }

  const verification = await (async () => {
    try {
      return await verifyRegistrationAttestation({
        response: credential,
        expectedChallenge: challengeRecord.challenge,
        expectedOrigin: c.env.WEB_ORIGIN,
        expectedRPID: getWebAuthnRpId(c.env)
      });
    } catch {
      return null;
    }
  })();

  if (!verification) {
    return c.json({ ok: false, error: 'registration_verification_failed' }, 400);
  }

  if (!verification.verified || !verification.credentialId || !verification.publicKeyCose) {
    return c.json({ ok: false, error: 'registration_verification_failed' }, 400);
  }

  const now = new Date().toISOString();
  const transports = Array.isArray(credential.response.transports)
    ? JSON.stringify(credential.response.transports)
    : null;

  try {
    await c.env.DB.prepare(
      `
      INSERT INTO webauthn_credentials (
        credential_id,
        identity_issuer,
        identity_subject,
        public_key_jwk,
        public_key_cose,
        counter,
        transports,
        created_at,
        last_seen
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `
    )
      .bind(
        verification.credentialId,
        session.issuer,
        session.subject,
        JSON.stringify(verification.publicKeyJwk ?? {}),
        verification.publicKeyCose,
        verification.counter ?? 0,
        transports,
        now,
        now
      )
      .run();
  } catch {
    return c.json({ ok: false, error: 'credential_already_registered' }, 409);
  }

  return c.json({
    ok: true,
    credentialId: verification.credentialId
  });
});

app.post('/webauthn/auth/options', async (c) => {
  const rateLimitResponse = await enforceRateLimit(c, 'webauthn-auth-options', WEBAUTHN_AUTH_RATE_LIMIT);
  if (rateLimitResponse) {
    return rateLimitResponse;
  }

  const session = await getSessionFromCookie(c);
  const challenge = randomBase64Url(32);

  let allowCredentialIds: string[] | undefined;
  if (session) {
    const rows = await c.env.DB.prepare(
      `
      SELECT credential_id
      FROM webauthn_credentials
      WHERE identity_issuer = ? AND identity_subject = ?
        AND credential_id NOT IN (
          SELECT credential_id
          FROM revoked_webauthn_keys
        )
    `
    )
      .bind(session.issuer, session.subject)
      .all<{ credential_id: string }>();
    allowCredentialIds = (rows.results ?? []).map((row) => row.credential_id);
  }

  const options = await createAuthenticationOptions({
    rpID: getWebAuthnRpId(c.env),
    challenge,
    allowCredentialIds
  });

  const challengeRecord: WebAuthnAuthenticationTransaction = {
    challenge,
    issuer: session?.issuer,
    subject: session?.subject
  };
  await c.env.CACHE.put(`webauthn:auth:${challenge}`, JSON.stringify(challengeRecord), {
    expirationTtl: WEBAUTHN_CHALLENGE_TTL_SECONDS
  });

  return c.json({
    ok: true,
    options
  });
});

app.post('/webauthn/auth/verify', async (c) => {
  const rateLimitResponse = await enforceRateLimit(c, 'webauthn-auth-verify', WEBAUTHN_AUTH_RATE_LIMIT);
  if (rateLimitResponse) {
    return rateLimitResponse;
  }

  const body = (await c.req.json().catch(() => null)) as { credential?: unknown } | null;
  if (!body?.credential) {
    return c.json({ ok: false, error: 'missing_credential' }, 400);
  }

  const credential = coerceAuthenticationResponse(body.credential);
  let challenge: string;
  try {
    challenge = parseClientDataChallenge(credential.response.clientDataJSON);
  } catch {
    return c.json({ ok: false, error: 'invalid_client_data' }, 400);
  }
  const challengeRaw = await c.env.CACHE.get(`webauthn:auth:${challenge}`);
  if (!challengeRaw) {
    return c.json({ ok: false, error: 'invalid_or_expired_challenge' }, 400);
  }
  await c.env.CACHE.delete(`webauthn:auth:${challenge}`);

  const challengeRecord = JSON.parse(challengeRaw) as WebAuthnAuthenticationTransaction;
  const credentialId = credential.id;

  const passkey = await c.env.DB.prepare(
    `
    SELECT
      credential_id,
      identity_issuer,
      identity_subject,
      public_key_jwk,
      public_key_cose,
      counter,
      transports,
      created_at,
      last_seen
    FROM webauthn_credentials
    WHERE credential_id = ?
  `
  )
    .bind(credentialId)
    .first<WebAuthnCredentialRow>();

  if (!passkey) {
    return c.json({ ok: false, error: 'credential_not_found' }, 404);
  }

  if (await isCredentialRevoked(c, passkey.credential_id)) {
    return c.json({ ok: false, error: 'credential_revoked' }, 403);
  }

  if (
    challengeRecord.issuer &&
    challengeRecord.subject &&
    (challengeRecord.issuer !== passkey.identity_issuer ||
      challengeRecord.subject !== passkey.identity_subject)
  ) {
    return c.json({ ok: false, error: 'challenge_identity_mismatch' }, 400);
  }

  const parsedTransports = passkey.transports
    ? (JSON.parse(passkey.transports) as AuthenticatorTransport[])
    : undefined;
  const authenticator: PasskeyAuthenticatorRecord = {
    credentialId: passkey.credential_id,
    publicKeyCose: passkey.public_key_cose,
    counter: passkey.counter,
    transports: parsedTransports
  };

  const verification = await (async () => {
    try {
      return await verifyAuthenticationAssertion({
        response: credential,
        expectedChallenge: challengeRecord.challenge,
        expectedOrigin: c.env.WEB_ORIGIN,
        expectedRPID: getWebAuthnRpId(c.env),
        authenticator
      });
    } catch {
      return null;
    }
  })();

  if (!verification) {
    return c.json({ ok: false, error: 'authentication_verification_failed' }, 401);
  }

  if (!verification.verified || typeof verification.newCounter !== 'number') {
    return c.json({ ok: false, error: 'authentication_verification_failed' }, 401);
  }

  const now = new Date().toISOString();
  await c.env.DB.prepare(
    `
    UPDATE webauthn_credentials
    SET counter = ?, last_seen = ?
    WHERE credential_id = ?
  `
  )
    .bind(verification.newCounter, now, passkey.credential_id)
    .run();

  const sessionId = randomBase64Url(32);
  const sessionTtlSeconds = parseSessionTtl(c.env.SESSION_TTL_SECONDS);
  const session: OidcSession = {
    issuer: passkey.identity_issuer,
    subject: passkey.identity_subject,
    provider: 'passkey',
    verified: true,
    createdAt: now
  };

  await c.env.CACHE.put(`sess:${sessionId}`, JSON.stringify(session), {
    expirationTtl: sessionTtlSeconds
  });

  setCookie(c, SESSION_COOKIE_NAME, sessionId, {
    httpOnly: true,
    secure: shouldUseSecureCookie(c.env),
    sameSite: 'Strict',
    path: '/',
    maxAge: sessionTtlSeconds
  });

  return c.json({
    ok: true,
    verified: true,
    identity: {
      issuer: passkey.identity_issuer,
      subject: passkey.identity_subject
    }
  });
});

app.post('/events', async (c) => {
  const session = await getSessionFromCookie(c);
  if (!session) {
    return c.json({ ok: false, error: 'unauthorized' }, 401);
  }

  if (await isIdentityBanned(c, session.issuer, session.subject)) {
    return c.json({ ok: false, error: 'identity_banned' }, 403);
  }

  const body = (await c.req.json().catch(() => null)) as unknown;
  const parsed = CreateSignedEventRequestSchema.safeParse(body);
  if (!parsed.success) {
    return c.json(
      {
        ok: false,
        error: 'invalid_payload',
        issues: parsed.error.issues
      },
      400
    );
  }

  const { payload, assertion } = parsed.data;
  const writerIdentityKey = toIdentityTuple(session.issuer, session.subject);
  const eventRateLimitResponse = await enforceEventWriteRateLimit(c, payload.type, writerIdentityKey);
  if (eventRateLimitResponse) {
    return eventRateLimitResponse;
  }

  if (payload.issuer !== session.issuer || payload.subject !== session.subject) {
    return c.json({ ok: false, error: 'identity_mismatch' }, 403);
  }

  if (assertion.id !== payload.key_id) {
    return c.json({ ok: false, error: 'key_id_mismatch' }, 400);
  }

  const profanityMatch = findProfanityMatch(c.env, payload.body);
  if (profanityMatch) {
    return c.json(
      {
        ok: false,
        error: 'content_blocked_profanity',
        match: profanityMatch
      },
      400
    );
  }

  const nonceKey = buildEventNonceKey({
    issuer: payload.issuer,
    subject: payload.subject,
    nonce: payload.nonce
  });
  if (await isReplayNonce(c.env.CACHE, nonceKey)) {
    return c.json({ ok: false, error: 'nonce_reused' }, 409);
  }

  const passkey = await c.env.DB.prepare(
    `
    SELECT
      credential_id,
      identity_issuer,
      identity_subject,
      public_key_jwk,
      public_key_cose,
      counter,
      transports,
      created_at,
      last_seen
    FROM webauthn_credentials
    WHERE credential_id = ? AND identity_issuer = ? AND identity_subject = ?
  `
  )
    .bind(payload.key_id, payload.issuer, payload.subject)
    .first<WebAuthnCredentialRow>();

  if (!passkey) {
    return c.json({ ok: false, error: 'credential_not_registered' }, 404);
  }

  if (await isCredentialRevoked(c, passkey.credential_id)) {
    return c.json({ ok: false, error: 'credential_revoked' }, 403);
  }

  const canonicalPayload = toCanonicalSignedEventPayload(payload);
  const expectedChallenge = await sha256Base64Url(canonicalPayload);
  const verification = await verifyEventAssertion({
    env: c.env,
    assertion,
    expectedChallenge,
    passkey,
    webOrigin: c.env.WEB_ORIGIN,
    rpId: getWebAuthnRpId(c.env)
  });

  if (!verification || !verification.verified || typeof verification.newCounter !== 'number') {
    return c.json({ ok: false, error: 'assertion_verification_failed' }, 401);
  }

  const now = new Date().toISOString();
  const eventId = crypto.randomUUID();

  try {
    await c.env.DB.prepare(
      `
      INSERT INTO signed_events (
        id,
        type,
        body,
        created_at,
        issuer,
        subject,
        key_id,
        nonce,
        canonical_payload,
        assertion_credential_id,
        assertion_signature,
        assertion_authenticator_data,
        assertion_client_data_json,
        verification_status,
        inserted_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `
    )
      .bind(
        eventId,
        payload.type,
        payload.body,
        payload.created_at,
        payload.issuer,
        payload.subject,
        payload.key_id,
        payload.nonce,
        canonicalPayload,
        assertion.id,
        assertion.response.signature,
        assertion.response.authenticatorData,
        assertion.response.clientDataJSON,
        'VERIFIED',
        now
      )
      .run();
  } catch {
    return c.json({ ok: false, error: 'duplicate_event_nonce' }, 409);
  }

  await c.env.DB.prepare(
    `
    UPDATE webauthn_credentials
    SET counter = ?, last_seen = ?
    WHERE credential_id = ?
  `
  )
    .bind(verification.newCounter, now, passkey.credential_id)
    .run();

  await rememberNonce(c.env.CACHE, {
    nonceKey,
    eventId,
    ttlSeconds: EVENT_NONCE_TTL_SECONDS
  });

  return c.json({
    ok: true,
    id: eventId,
    verification_status: 'VERIFIED'
  });
});

app.get('/feed', async (c) => {
  const result = await c.env.DB.prepare(
    `
    SELECT
      id,
      type,
      body,
      created_at,
      issuer,
      subject,
      key_id,
      nonce,
      canonical_payload,
      assertion_credential_id,
      assertion_signature,
      assertion_authenticator_data,
      assertion_client_data_json,
      verification_status,
      inserted_at
    FROM signed_events
    ORDER BY created_at DESC
    LIMIT 100
  `
  ).all<SignedEventRow>();

  const feed = (result.results ?? []).map((row) => ({
    id: row.id,
    payload: {
      type: row.type,
      body: row.body,
      created_at: row.created_at,
      issuer: row.issuer,
      subject: row.subject,
      key_id: row.key_id,
      nonce: row.nonce
    },
    signer: {
      issuer: row.issuer,
      subject: row.subject,
      display_name: toDisplayName(row.subject)
    },
    signature: {
      credential_id: row.assertion_credential_id,
      signature: row.assertion_signature,
      authenticator_data: row.assertion_authenticator_data,
      client_data_json: row.assertion_client_data_json
    },
    verification_status: row.verification_status
  }));

  return c.json({
    ok: true,
    feed
  });
});

app.get('/events/:id', async (c) => {
  const eventId = c.req.param('id');
  const row = await c.env.DB.prepare(
    `
    SELECT
      id,
      type,
      body,
      created_at,
      issuer,
      subject,
      key_id,
      nonce,
      canonical_payload,
      assertion_credential_id,
      assertion_signature,
      assertion_authenticator_data,
      assertion_client_data_json,
      verification_status,
      inserted_at
    FROM signed_events
    WHERE id = ?
  `
  )
    .bind(eventId)
    .first<SignedEventRow>();

  if (!row) {
    return c.json({ ok: false, error: 'event_not_found' }, 404);
  }

  const payload = {
    type: row.type,
    body: row.body,
    created_at: row.created_at,
    issuer: row.issuer,
    subject: row.subject,
    key_id: row.key_id,
    nonce: row.nonce
  };

  const verifierFriendly = {
    payload,
    canonical_payload: row.canonical_payload,
    assertion: {
      id: row.assertion_credential_id,
      type: 'public-key',
      response: {
        signature: row.assertion_signature,
        authenticatorData: row.assertion_authenticator_data,
        clientDataJSON: row.assertion_client_data_json
      }
    },
    verification_status: row.verification_status
  };

  return c.json({
    ok: true,
    id: row.id,
    signer: {
      issuer: row.issuer,
      subject: row.subject,
      display_name: toDisplayName(row.subject)
    },
    verifier_friendly: verifierFriendly,
    raw_json: JSON.stringify(verifierFriendly, null, 2)
  });
});

app.post('/events/:id/report', async (c) => {
  const session = await getSessionFromCookie(c);
  if (!session) {
    return c.json({ ok: false, error: 'unauthorized' }, 401);
  }

  const reportRateLimitResponse = await enforceRateLimit(
    c,
    'events-report',
    EVENT_REPORT_RATE_LIMIT,
    toIdentityTuple(session.issuer, session.subject)
  );
  if (reportRateLimitResponse) {
    return reportRateLimitResponse;
  }

  const eventId = c.req.param('id');
  const event = await c.env.DB.prepare('SELECT id FROM signed_events WHERE id = ?')
    .bind(eventId)
    .first<{ id: string }>();
  if (!event) {
    return c.json({ ok: false, error: 'event_not_found' }, 404);
  }

  const body = (await c.req.json().catch(() => null)) as unknown;
  const parsed = EventReportRequestSchema.safeParse(body);
  if (!parsed.success) {
    return c.json(
      {
        ok: false,
        error: 'invalid_report_payload',
        issues: parsed.error.issues
      },
      400
    );
  }

  const details = normalizeOptionalText(parsed.data.details);
  const now = new Date().toISOString();
  const reportId = crypto.randomUUID();
  const insertResult = await c.env.DB.prepare(
    `
    INSERT OR IGNORE INTO event_reports (
      id,
      event_id,
      reporter_issuer,
      reporter_subject,
      reason,
      details,
      created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
  `
  )
    .bind(reportId, eventId, session.issuer, session.subject, parsed.data.reason, details, now)
    .run();

  if ((insertResult.meta.changes ?? 0) === 0) {
    return c.json({ ok: false, error: 'report_already_exists' }, 409);
  }

  return c.json({
    ok: true,
    report_id: reportId
  });
});

app.post('/admin/keys/revoke', async (c) => {
  const adminSession = await requireAdminSession(c);
  if (adminSession instanceof Response) {
    return adminSession;
  }

  const adminRateLimitResponse = await enforceRateLimit(
    c,
    'admin-keys-revoke',
    ADMIN_MUTATION_RATE_LIMIT,
    toIdentityTuple(adminSession.issuer, adminSession.subject)
  );
  if (adminRateLimitResponse) {
    return adminRateLimitResponse;
  }

  const body = (await c.req.json().catch(() => null)) as unknown;
  const parsed = RevokeKeyRequestSchema.safeParse(body);
  if (!parsed.success) {
    return c.json(
      {
        ok: false,
        error: 'invalid_revoke_payload',
        issues: parsed.error.issues
      },
      400
    );
  }

  const credential = await c.env.DB.prepare(
    `
    SELECT credential_id, identity_issuer, identity_subject
    FROM webauthn_credentials
    WHERE credential_id = ?
  `
  )
    .bind(parsed.data.credential_id)
    .first<{ credential_id: string; identity_issuer: string; identity_subject: string }>();
  if (!credential) {
    return c.json({ ok: false, error: 'credential_not_found' }, 404);
  }

  const reason = normalizeOptionalText(parsed.data.reason);
  const now = new Date().toISOString();
  const revokeResult = await c.env.DB.prepare(
    `
    INSERT OR IGNORE INTO revoked_webauthn_keys (
      credential_id,
      identity_issuer,
      identity_subject,
      revoked_by_issuer,
      revoked_by_subject,
      reason,
      revoked_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?)
  `
  )
    .bind(
      credential.credential_id,
      credential.identity_issuer,
      credential.identity_subject,
      adminSession.issuer,
      adminSession.subject,
      reason,
      now
    )
    .run();

  const alreadyRevoked = (revokeResult.meta.changes ?? 0) === 0;
  await appendAdminAuditLog(c, {
    adminIssuer: adminSession.issuer,
    adminSubject: adminSession.subject,
    action: 'KEY_REVOKE',
    targetIssuer: credential.identity_issuer,
    targetSubject: credential.identity_subject,
    targetKeyId: credential.credential_id,
    reason,
    metadata: {
      already_revoked: alreadyRevoked
    }
  });

  return c.json({
    ok: true,
    credential_id: credential.credential_id,
    already_revoked: alreadyRevoked
  });
});

app.post('/admin/users/ban', async (c) => {
  const adminSession = await requireAdminSession(c);
  if (adminSession instanceof Response) {
    return adminSession;
  }

  const adminRateLimitResponse = await enforceRateLimit(
    c,
    'admin-users-ban',
    ADMIN_MUTATION_RATE_LIMIT,
    toIdentityTuple(adminSession.issuer, adminSession.subject)
  );
  if (adminRateLimitResponse) {
    return adminRateLimitResponse;
  }

  const body = (await c.req.json().catch(() => null)) as unknown;
  const parsed = BanUserRequestSchema.safeParse(body);
  if (!parsed.success) {
    return c.json(
      {
        ok: false,
        error: 'invalid_ban_payload',
        issues: parsed.error.issues
      },
      400
    );
  }

  const reason = normalizeOptionalText(parsed.data.reason);
  const now = new Date().toISOString();
  const banResult = await c.env.DB.prepare(
    `
    INSERT OR IGNORE INTO banned_identities (
      identity_issuer,
      identity_subject,
      banned_by_issuer,
      banned_by_subject,
      reason,
      banned_at
    ) VALUES (?, ?, ?, ?, ?, ?)
  `
  )
    .bind(
      parsed.data.issuer,
      parsed.data.subject,
      adminSession.issuer,
      adminSession.subject,
      reason,
      now
    )
    .run();

  const alreadyBanned = (banResult.meta.changes ?? 0) === 0;
  await appendAdminAuditLog(c, {
    adminIssuer: adminSession.issuer,
    adminSubject: adminSession.subject,
    action: 'USER_BAN',
    targetIssuer: parsed.data.issuer,
    targetSubject: parsed.data.subject,
    reason,
    metadata: {
      already_banned: alreadyBanned
    }
  });

  return c.json({
    ok: true,
    identity: {
      issuer: parsed.data.issuer,
      subject: parsed.data.subject
    },
    already_banned: alreadyBanned
  });
});

function resolveProviderConfigs(env: Env): Record<string, OidcProviderConfig> {
  const configs: Record<string, OidcProviderConfig> = {};

  if (env.OIDC_GOOGLE_CLIENT_ID && env.OIDC_GOOGLE_CLIENT_SECRET) {
    configs.google = {
      id: 'google',
      issuer: env.OIDC_GOOGLE_ISSUER ?? 'https://accounts.google.com',
      authorizationEndpoint:
        env.OIDC_GOOGLE_AUTHORIZATION_ENDPOINT ?? 'https://accounts.google.com/o/oauth2/v2/auth',
      tokenEndpoint: env.OIDC_GOOGLE_TOKEN_ENDPOINT ?? 'https://oauth2.googleapis.com/token',
      jwksUri: env.OIDC_GOOGLE_JWKS_URI ?? 'https://www.googleapis.com/oauth2/v3/certs',
      clientId: env.OIDC_GOOGLE_CLIENT_ID,
      clientSecret: env.OIDC_GOOGLE_CLIENT_SECRET,
      redirectUri: env.OIDC_GOOGLE_REDIRECT_URI ?? `${env.API_ORIGIN}/api/auth/callback/google`,
      scope: env.OIDC_GOOGLE_SCOPE ?? 'openid email profile'
    };
  }

  if (env.OIDC_GITHUB_CLIENT_ID && env.OIDC_GITHUB_CLIENT_SECRET) {
    configs.github = {
      id: 'github',
      issuer: env.OIDC_GITHUB_ISSUER ?? 'https://github.com',
      authorizationEndpoint:
        env.OIDC_GITHUB_AUTHORIZATION_ENDPOINT ?? 'https://github.com/login/oauth/authorize',
      tokenEndpoint: env.OIDC_GITHUB_TOKEN_ENDPOINT ?? 'https://github.com/login/oauth/access_token',
      jwksUri: env.OIDC_GITHUB_JWKS_URI ?? 'https://github.com/login/oauth/.well-known/jwks',
      clientId: env.OIDC_GITHUB_CLIENT_ID,
      clientSecret: env.OIDC_GITHUB_CLIENT_SECRET,
      redirectUri: env.OIDC_GITHUB_REDIRECT_URI ?? `${env.API_ORIGIN}/api/auth/callback/github`,
      scope: env.OIDC_GITHUB_SCOPE ?? 'openid'
    };
  }

  return configs;
}

async function exchangeAuthorizationCode(input: {
  code: string;
  codeVerifier: string;
  provider: OidcProviderConfig;
}): Promise<{ id_token?: string; access_token?: string }> {
  const body = new URLSearchParams();
  body.set('grant_type', 'authorization_code');
  body.set('code', input.code);
  body.set('redirect_uri', input.provider.redirectUri);
  body.set('client_id', input.provider.clientId);
  body.set('client_secret', input.provider.clientSecret);
  body.set('code_verifier', input.codeVerifier);

  const response = await fetch(input.provider.tokenEndpoint, {
    method: 'POST',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      accept: 'application/json'
    },
    body: body.toString()
  });

  if (!response.ok) {
    throw new Error(`token_exchange_failed:${response.status}`);
  }

  return (await response.json()) as { id_token?: string; access_token?: string };
}

async function verifyIdToken(input: {
  idToken: string;
  provider: OidcProviderConfig;
  nonce: string;
}): Promise<{ issuer: string; subject: string }> {
  let jwks = jwksCache.get(input.provider.jwksUri);
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(input.provider.jwksUri));
    jwksCache.set(input.provider.jwksUri, jwks);
  }

  const { payload } = await jwtVerify(input.idToken, jwks, {
    issuer: input.provider.issuer,
    audience: input.provider.clientId
  });

  return validateOidcIdTokenClaims({
    payload,
    expectedNonce: input.nonce,
    fallbackIssuer: input.provider.issuer
  });
}

async function verifyEventAssertion(input: {
  env: Env;
  assertion: WebAuthnAssertionProof;
  expectedChallenge: string;
  passkey: WebAuthnCredentialRow;
  webOrigin: string;
  rpId: string;
}): Promise<{ verified: boolean; newCounter?: number } | null> {
  if (isTestMode(input.env)) {
    if (input.assertion.id !== input.passkey.credential_id) {
      return null;
    }

    if (!matchesTestAssertionSignature(input.assertion.response.signature, input.expectedChallenge)) {
      return null;
    }

    return {
      verified: true,
      newCounter: input.passkey.counter + 1
    };
  }

  const parsedTransports = input.passkey.transports
    ? (JSON.parse(input.passkey.transports) as AuthenticatorTransport[])
    : undefined;
  const authenticator: PasskeyAuthenticatorRecord = {
    credentialId: input.passkey.credential_id,
    publicKeyCose: input.passkey.public_key_cose,
    counter: input.passkey.counter,
    transports: parsedTransports
  };

  try {
    return await verifyAuthenticationAssertion({
      response: coerceAuthenticationResponse(input.assertion),
      expectedChallenge: input.expectedChallenge,
      expectedOrigin: input.webOrigin,
      expectedRPID: input.rpId,
      authenticator
    });
  } catch {
    return null;
  }
}

async function enforceRateLimit(
  c: AppCtx,
  endpointKey: string,
  limit: number,
  actorKey?: string
): Promise<Response | null> {
  const ip = c.req.header('CF-Connecting-IP') ?? c.req.header('X-Forwarded-For') ?? 'unknown';
  const actor = actorKey && actorKey.length > 0 ? actorKey : ip;
  const key = `rl:${endpointKey}:${actor}`;
  const now = Date.now();
  const existingRaw = await c.env.CACHE.get(key);

  let state: RateLimitState;
  if (!existingRaw) {
    state = {
      count: 1,
      resetAt: now + RATE_LIMIT_WINDOW_SECONDS * 1000
    };
  } else {
    const parsed = JSON.parse(existingRaw) as RateLimitState;
    if (parsed.resetAt <= now) {
      state = {
        count: 1,
        resetAt: now + RATE_LIMIT_WINDOW_SECONDS * 1000
      };
    } else {
      state = {
        count: parsed.count + 1,
        resetAt: parsed.resetAt
      };
    }
  }

  const ttl = Math.max(1, Math.ceil((state.resetAt - now) / 1000));
  await c.env.CACHE.put(key, JSON.stringify(state), { expirationTtl: ttl });

  c.header('X-RateLimit-Limit', `${limit}`);
  c.header('X-RateLimit-Remaining', `${Math.max(0, limit - state.count)}`);
  c.header('X-RateLimit-Reset', `${Math.ceil(state.resetAt / 1000)}`);

  if (state.count <= limit) {
    return null;
  }

  c.header('Retry-After', `${ttl}`);
  return c.json({ ok: false, error: 'rate_limited' }, 429);
}

async function enforceEventWriteRateLimit(
  c: AppCtx,
  eventType: 'post' | 'comment' | 'reply' | 'reaction',
  identityKey: string
): Promise<Response | null> {
  if (eventType === 'post') {
    return enforceRateLimit(c, 'events-post', EVENT_POST_RATE_LIMIT, identityKey);
  }

  if (eventType === 'comment' || eventType === 'reply') {
    return enforceRateLimit(c, 'events-comment', EVENT_COMMENT_RATE_LIMIT, identityKey);
  }

  return enforceRateLimit(c, 'events-reaction', EVENT_REACTION_RATE_LIMIT, identityKey);
}

async function isCredentialRevoked(c: AppCtx, credentialId: string): Promise<boolean> {
  const revoked = await c.env.DB.prepare(
    `
    SELECT credential_id
    FROM revoked_webauthn_keys
    WHERE credential_id = ?
  `
  )
    .bind(credentialId)
    .first<{ credential_id: string }>();

  return Boolean(revoked);
}

async function isIdentityBanned(c: AppCtx, issuer: string, subject: string): Promise<boolean> {
  const banned = await c.env.DB.prepare(
    `
    SELECT identity_subject
    FROM banned_identities
    WHERE identity_issuer = ? AND identity_subject = ?
  `
  )
    .bind(issuer, subject)
    .first<{ identity_subject: string }>();

  return Boolean(banned);
}

async function requireAdminSession(c: AppCtx): Promise<OidcSession | Response> {
  const session = await getSessionFromCookie(c);
  if (!session) {
    return c.json({ ok: false, error: 'unauthorized' }, 401);
  }

  if (!isAdminIdentity(c.env, session.issuer, session.subject)) {
    return c.json({ ok: false, error: 'forbidden_admin_only' }, 403);
  }

  return session;
}

async function appendAdminAuditLog(
  c: AppCtx,
  entry: {
    adminIssuer: string;
    adminSubject: string;
    action: string;
    targetIssuer?: string;
    targetSubject?: string;
    targetKeyId?: string;
    reason?: string | null;
    metadata?: Record<string, unknown>;
  }
): Promise<void> {
  const auditId = crypto.randomUUID();
  const metadataJson = entry.metadata ? JSON.stringify(entry.metadata) : null;

  await c.env.DB.prepare(
    `
    INSERT INTO admin_audit_log (
      id,
      admin_issuer,
      admin_subject,
      action,
      target_issuer,
      target_subject,
      target_key_id,
      reason,
      metadata_json,
      created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `
  )
    .bind(
      auditId,
      entry.adminIssuer,
      entry.adminSubject,
      entry.action,
      entry.targetIssuer ?? null,
      entry.targetSubject ?? null,
      entry.targetKeyId ?? null,
      entry.reason ?? null,
      metadataJson,
      new Date().toISOString()
    )
    .run();
}

function isAdminIdentity(env: Env, issuer: string, subject: string): boolean {
  const raw = env.ADMIN_IDENTITIES ?? '';
  if (!raw) {
    return false;
  }

  const identity = toIdentityTuple(issuer, subject);
  for (const entry of raw.split(',')) {
    if (entry.trim() === identity) {
      return true;
    }
  }

  return false;
}

function toIdentityTuple(issuer: string, subject: string): string {
  return `${issuer}|${subject}`;
}

function normalizeOptionalText(value: string | undefined): string | null {
  if (!value) {
    return null;
  }

  const trimmed = value.trim();
  return trimmed.length === 0 ? null : trimmed;
}

function findProfanityMatch(env: Env, text: string): string | null {
  if (!isTruthyFlag(env.PROFANITY_FILTER_ENABLED)) {
    return null;
  }

  for (const word of getProfanityWordList(env)) {
    const escaped = escapeRegex(word);
    const expression = new RegExp(`\\b${escaped}\\b`, 'i');
    if (expression.test(text)) {
      return word;
    }
  }

  return null;
}

function getProfanityWordList(env: Env): string[] {
  if (env.PROFANITY_WORDS) {
    const configured = env.PROFANITY_WORDS.split(',')
      .map((word) => word.trim().toLowerCase())
      .filter((word) => word.length > 0);
    if (configured.length > 0) {
      return configured;
    }
  }

  return DEFAULT_PROFANITY_WORDS;
}

function isTruthyFlag(raw: string | undefined): boolean {
  if (!raw) {
    return false;
  }

  const value = raw.trim().toLowerCase();
  return value === '1' || value === 'true' || value === 'yes' || value === 'on';
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function isTestMode(env: Env): boolean {
  return isTruthyFlag(env.TEST_MODE);
}

function sanitizeReturnTo(returnTo: string | undefined, webOrigin: string): string {
  if (!returnTo) {
    return webOrigin;
  }

  try {
    const parsed = new URL(returnTo);
    if (parsed.origin !== new URL(webOrigin).origin) {
      return webOrigin;
    }
    return parsed.toString();
  } catch {
    return webOrigin;
  }
}

async function getSessionFromCookie(c: AppCtx): Promise<OidcSession | null> {
  const sessionId = getCookie(c, SESSION_COOKIE_NAME);
  if (!sessionId) {
    return null;
  }

  const sessionRaw = await c.env.CACHE.get(`sess:${sessionId}`);
  if (!sessionRaw) {
    return null;
  }

  const session = JSON.parse(sessionRaw) as OidcSession;
  if (!session.issuer || !session.subject || !session.verified) {
    return null;
  }

  return session;
}

function getWebAuthnRpId(env: Env): string {
  if (env.WEBAUTHN_RP_ID) {
    return env.WEBAUTHN_RP_ID;
  }

  return new URL(env.WEB_ORIGIN).hostname;
}

function getWebAuthnRpName(env: Env): string {
  return env.WEBAUTHN_RP_NAME ?? 'Tier3Net';
}

function toDisplayName(subject: string): string {
  return subject.length <= 18 ? subject : `${subject.slice(0, 8)}...${subject.slice(-6)}`;
}

function shouldUseSecureCookie(env: Env): boolean {
  return env.ENVIRONMENT === 'production' || env.API_ORIGIN.startsWith('https://');
}

function parseSessionTtl(raw: string | undefined): number {
  if (!raw) {
    return DEFAULT_SESSION_TTL_SECONDS;
  }

  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) {
    return DEFAULT_SESSION_TTL_SECONDS;
  }

  return Math.max(300, Math.min(3600, Math.floor(parsed)));
}

function randomBase64Url(size: number): string {
  const bytes = crypto.getRandomValues(new Uint8Array(size));
  return Buffer.from(bytes).toString('base64url');
}

export default app;
