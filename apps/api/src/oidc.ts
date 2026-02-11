import type { JWTPayload } from 'jose';

export interface ValidateOidcClaimsInput {
  payload: JWTPayload;
  expectedNonce: string;
  fallbackIssuer: string;
  nowEpochSeconds?: number;
}

export interface VerifiedOidcIdentity {
  issuer: string;
  subject: string;
}

export function validateOidcIdTokenClaims(input: ValidateOidcClaimsInput): VerifiedOidcIdentity {
  const now = input.nowEpochSeconds ?? Math.floor(Date.now() / 1000);
  const { payload } = input;

  if (typeof payload.exp !== 'number' || payload.exp <= now) {
    throw new Error('id_token_expired');
  }

  if (typeof payload.nonce !== 'string' || payload.nonce !== input.expectedNonce) {
    throw new Error('nonce_mismatch');
  }

  if (typeof payload.sub !== 'string' || payload.sub.length === 0) {
    throw new Error('subject_missing');
  }

  const issuer = typeof payload.iss === 'string' ? payload.iss : input.fallbackIssuer;
  return {
    issuer,
    subject: payload.sub
  };
}
