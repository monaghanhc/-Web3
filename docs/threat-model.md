# Threat Model

Tier3Net prioritizes attributable, signed interactions over anonymity.

## Core assumptions

- Every user identity is an OIDC tuple `{ issuer, subject }`.
- Every user interaction is signed by a WebAuthn credential bound to that identity.
- Backend storage is append-only for signed events and admin audit actions.

## Main threats and controls

- Session theft: opaque `httpOnly` cookies, `SameSite=Strict`, short KV TTL, secure cookie in production.
- OIDC replay/substitution: PKCE, `state`, `nonce`, ID token signature and claims validation.
- Event replay: nonce uniqueness per identity enforced through KV + D1 uniqueness.
- Signature forgery: assertion verification with RP ID and origin checks against stored credential public keys.
- Abuse and spam: per-endpoint rate limits, report endpoint, optional profanity filter.
- Malicious key/device compromise: admin key revocation endpoint blocks credential reuse.
- Persistent abuse by identity: admin user ban endpoint blocks new signed event creation.

## Product stance

Tier 3 does not guarantee kindness; it guarantees accountability.
