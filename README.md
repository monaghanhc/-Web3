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
