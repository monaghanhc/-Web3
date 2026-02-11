import { describe, expect, it } from 'vitest';
import { validateOidcIdTokenClaims } from '../src/oidc';

describe('oidc claim validation', () => {
  it('accepts valid claims and returns identity tuple', () => {
    const now = 1_700_000_000;
    const identity = validateOidcIdTokenClaims({
      payload: {
        iss: 'https://accounts.google.com',
        sub: 'subject-123',
        nonce: 'nonce-abc',
        exp: now + 300
      },
      expectedNonce: 'nonce-abc',
      fallbackIssuer: 'https://accounts.google.com',
      nowEpochSeconds: now
    });

    expect(identity).toEqual({
      issuer: 'https://accounts.google.com',
      subject: 'subject-123'
    });
  });

  it('rejects expired token', () => {
    const now = 1_700_000_000;
    expect(() =>
      validateOidcIdTokenClaims({
        payload: {
          iss: 'https://accounts.google.com',
          sub: 'subject-123',
          nonce: 'nonce-abc',
          exp: now - 1
        },
        expectedNonce: 'nonce-abc',
        fallbackIssuer: 'https://accounts.google.com',
        nowEpochSeconds: now
      })
    ).toThrowError('id_token_expired');
  });

  it('rejects nonce mismatch', () => {
    const now = 1_700_000_000;
    expect(() =>
      validateOidcIdTokenClaims({
        payload: {
          iss: 'https://accounts.google.com',
          sub: 'subject-123',
          nonce: 'nonce-actual',
          exp: now + 300
        },
        expectedNonce: 'nonce-expected',
        fallbackIssuer: 'https://accounts.google.com',
        nowEpochSeconds: now
      })
    ).toThrowError('nonce_mismatch');
  });

  it('rejects missing subject', () => {
    const now = 1_700_000_000;
    expect(() =>
      validateOidcIdTokenClaims({
        payload: {
          iss: 'https://accounts.google.com',
          nonce: 'nonce-abc',
          exp: now + 300
        },
        expectedNonce: 'nonce-abc',
        fallbackIssuer: 'https://accounts.google.com',
        nowEpochSeconds: now
      })
    ).toThrowError('subject_missing');
  });
});
