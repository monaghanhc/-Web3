# Tier3Net Monorepo

Repository scaffold for a free-first Tier3Net MVP.

```mermaid
flowchart TB
  U[User Browser] -->|1. OIDC Login| OIDC[OIDC Provider<br/>Google/GitHub now<br/>Keycloak later]
  OIDC -->|ID Token (JWT)| U

  U -->|2. Register Passkey (WebAuthn)| WA[WebAuthn Ceremony]
  WA --> U
  U -->|Store public key + attestation| API[Cloudflare Worker API]

  subgraph Data
    D1[(Cloudflare D1 DB)]
    KV[(Cloudflare KV)]
    R2[(Cloudflare R2 - optional)]
  end

  API --> D1
  API --> KV
  API --> R2

  U -->|3. Create Action (post/comment)| API
  API -->|Verify: OIDC token + key binding + signature| V[Verification Layer]
  V -->|valid| D1
  V -->|invalid| API

  API -->|4. Public feed includes<br/>payload + signature + signer id| U

  P[Public Verifier (anyone)] -->|Fetch event| API
  P -->|Verify signature w/ public key| P
```

## Structure

- `apps/web`: Next.js (TypeScript) + Tailwind + Vitest
- `apps/api`: Cloudflare Worker (TypeScript) + Hono + Vitest
- `packages/shared`: shared types, zod schemas, canonical signature helpers
- `packages/db`: D1 schema and migrations
- `packages/crypto`: signature and WebAuthn helper skeletons
- `tests/e2e`: Playwright tests

## Tooling

- Workspace: pnpm
- Linting: ESLint (flat config)
- Formatting: Prettier
- Type checking: TypeScript project references (`tsc -b`)
- Unit tests: Vitest
- E2E tests: Playwright
- CI: GitHub Actions (`lint`, `typecheck`, `test`)

## Quick Start

1. Install dependencies:
```bash
pnpm install
```

2. Copy API env file:
```bash
cp apps/api/.dev.vars.example apps/api/.dev.vars
```

Set provider credentials in `apps/api/.dev.vars`:

- `OIDC_GOOGLE_CLIENT_ID` / `OIDC_GOOGLE_CLIENT_SECRET`
- `OIDC_GITHUB_CLIENT_ID` / `OIDC_GITHUB_CLIENT_SECRET`
- `WEBAUTHN_RP_ID` / `WEBAUTHN_RP_NAME`
- `ADMIN_IDENTITIES` (comma-separated `issuer|subject` admin tuples)
- `PROFANITY_FILTER_ENABLED` (`true` or `false`)
- `PROFANITY_WORDS` (comma-separated word list)

3. Configure `apps/api/wrangler.toml` with your D1/KV IDs.

4. Apply local D1 migrations:
```bash
pnpm --filter @tier3net/api db:migrate:local
```

5. Run both apps:
```bash
pnpm dev
```

- Web: `http://localhost:3000`
- API: `http://localhost:8787`

Run individually if needed:

```bash
pnpm --filter @tier3net/api dev
pnpm --filter @tier3net/web dev
```

OIDC flow endpoints:

- `GET /api/auth/login/:provider` (`google` or `github`)
- `GET /api/auth/callback/:provider`
- `GET /api/me`
- `POST /api/logout`

WebAuthn flow endpoints:

- `POST /webauthn/register/options`
- `POST /webauthn/register/verify`
- `POST /webauthn/auth/options`
- `POST /webauthn/auth/verify`

Signed event endpoints:

- `POST /events`
- `GET /feed`
- `GET /events/:id`
- `POST /events/:id/report`

Admin moderation endpoints:

- `POST /admin/keys/revoke`
- `POST /admin/users/ban`

## Scripts

- `pnpm lint` - ESLint across repo
- `pnpm typecheck` - TypeScript references build/check
- `pnpm test` - Vitest unit tests in all packages/apps
- `pnpm test:e2e` - Playwright e2e tests
- `pnpm build` - package/app build scripts
- `pnpm format` - Prettier write

## Testing

Quality gate commands:

```bash
pnpm -r typecheck
pnpm -r lint
pnpm -r test
pnpm -r e2e
```

Notes:

- `pnpm -r e2e` runs Playwright from `apps/web` with deterministic API/WebAuthn mocks.
- CI-safe e2e does not depend on real OIDC providers or physical passkeys.
- Real flow verification should be run locally against configured OIDC credentials and a real browser passkey.

Real flow smoke test (manual):

1. Start API and web (`pnpm dev`).
2. Open `http://localhost:3000`.
3. Login with Google or GitHub via configured provider.
4. Register a passkey.
5. Create a signed event and confirm `Signed & Verified` in feed.

## Cloudflare Deployment

### API (Workers + D1 + KV)

1. Create resources:
```bash
cd apps/api
wrangler d1 create tier3net
wrangler kv:namespace create CACHE
wrangler kv:namespace create CACHE --preview
```

2. Update `apps/api/wrangler.toml` IDs.
   Set production values for:
   - `WEB_ORIGIN`
   - `API_ORIGIN`
   - OIDC client credentials and redirect URIs
   - `ADMIN_IDENTITIES`

3. Apply remote migration:
```bash
pnpm --filter @tier3net/api db:migrate:remote
```

4. Deploy:
```bash
pnpm --filter @tier3net/api build
wrangler deploy
```

### Web (Cloudflare Pages)

1. Create a Pages project pointing to this repository.
2. Set root directory to `apps/web`.
3. Build command:
```bash
pnpm install --frozen-lockfile && pnpm --filter @tier3net/web build
```
4. Set `NEXT_PUBLIC_API_BASE` to your Worker URL.
5. Ensure API cookies are secure by setting `ENVIRONMENT=production` and HTTPS origins.

## Notes

- D1 migrations are under `packages/db/migrations`.
- OIDC session cookie is opaque, `httpOnly`, `SameSite=Strict`, and secure in production; backing session data is stored in KV with short TTL.
- WebAuthn credentials are stored in `webauthn_credentials` with `credential_id` as base64url and `public_key_jwk` as JSON.
- Signed events are stored in `signed_events` with `verification_status=VERIFIED` after assertion verification and nonce replay checks.
- Key revocations, bans, reports, and admin actions are persisted in append-only moderation records.
- Tier 3 does not guarantee kindness; it guarantees accountability.
- Additional docs: `docs/threat-model.md`, `docs/architecture.md`, `docs/local-dev.md`, `docs/deployment-cloudflare.md`.
