# Architecture

## Components

- `apps/web`: Next.js UI for login, passkeys, signed event publishing, feed, reporting, and admin moderation forms.
- `apps/api`: Cloudflare Worker (Hono) implementing OIDC, session, WebAuthn, event verification, moderation APIs.
- `packages/shared`: Shared TypeScript types, zod schemas, canonical payload hashing helpers.
- `packages/crypto`: WebAuthn verification wrappers and signature utilities.
- `packages/db`: D1 schema + migrations.

## Runtime data flow

1. User authenticates via OIDC Authorization Code + PKCE.
2. API verifies ID token and stores short-lived opaque session in KV.
3. User registers WebAuthn credential; API verifies attestation and stores credential key material in D1.
4. User creates event payload; browser signs canonical payload challenge via WebAuthn assertion.
5. API verifies assertion, replay nonce, ban/revocation state, then stores event as `VERIFIED`.
6. Feed and event detail endpoints return verifier-friendly payload + assertion data.
7. Reports and admin actions are persisted with audit records.

## Data stores

- D1: credentials, signed events, revocations, bans, reports, admin audit log.
- KV: sessions, transient OIDC/WebAuthn challenges, rate limit windows, nonce replay cache.
