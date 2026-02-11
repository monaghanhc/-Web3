import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse
} from '@simplewebauthn/server';
import { convertCOSEtoPKCS } from '@simplewebauthn/server/helpers';

type RegistrationResponseLike = Parameters<typeof verifyRegistrationResponse>[0]['response'];
type AuthenticationResponseLike = Parameters<typeof verifyAuthenticationResponse>[0]['response'];
type RegistrationOptionsLike = Awaited<ReturnType<typeof generateRegistrationOptions>>;
type AuthenticationOptionsLike = Awaited<ReturnType<typeof generateAuthenticationOptions>>;

export interface RegistrationOptionsInput {
  rpID: string;
  rpName: string;
  userId: string;
  userName: string;
  userDisplayName: string;
  excludeCredentialIds: string[];
}

export interface RegistrationVerificationInput {
  response: RegistrationResponseLike;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRPID: string;
}

export interface AuthenticationOptionsInput {
  rpID: string;
  challenge: string;
  allowCredentialIds?: string[];
}

export interface PasskeyAuthenticatorRecord {
  credentialId: string;
  publicKeyCose: string;
  counter: number;
  transports?: AuthenticatorTransport[];
}

export interface AuthenticationVerificationInput {
  response: AuthenticationResponseLike;
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRPID: string;
  authenticator: PasskeyAuthenticatorRecord;
}

export interface RegistrationVerificationResult {
  verified: boolean;
  credentialId?: string;
  publicKeyCose?: string;
  publicKeyJwk?: JsonWebKey;
  counter?: number;
}

export interface AuthenticationVerificationResult {
  verified: boolean;
  newCounter?: number;
}

export async function createRegistrationOptions(
  input: RegistrationOptionsInput
): Promise<RegistrationOptionsLike> {
  return generateRegistrationOptions({
    rpID: input.rpID,
    rpName: input.rpName,
    userID: new TextEncoder().encode(input.userId),
    userName: input.userName,
    userDisplayName: input.userDisplayName,
    attestationType: 'none',
    timeout: 60_000,
    authenticatorSelection: {
      residentKey: 'preferred',
      userVerification: 'required'
    },
    excludeCredentials: input.excludeCredentialIds.map((id) => ({ id })),
    supportedAlgorithmIDs: [-7, -257]
  });
}

export async function verifyRegistrationAttestation(
  input: RegistrationVerificationInput
): Promise<RegistrationVerificationResult> {
  const verification = await verifyRegistrationResponse({
    response: input.response,
    expectedChallenge: input.expectedChallenge,
    expectedOrigin: input.expectedOrigin,
    expectedRPID: input.expectedRPID,
    requireUserVerification: true
  });

  if (!verification.verified || !verification.registrationInfo) {
    return { verified: false };
  }

  const credentialId =
    typeof verification.registrationInfo.credentialID === 'string'
      ? verification.registrationInfo.credentialID
      : input.response.id;
  const publicKeyCose = Buffer.from(verification.registrationInfo.credentialPublicKey).toString(
    'base64url'
  );
  const publicKeyJwk = await convertCOSEPublicKeyToJWK(publicKeyCose);

  return {
    verified: true,
    credentialId,
    publicKeyCose,
    publicKeyJwk,
    counter: verification.registrationInfo.counter
  };
}

export async function createAuthenticationOptions(
  input: AuthenticationOptionsInput
): Promise<AuthenticationOptionsLike> {
  return generateAuthenticationOptions({
    rpID: input.rpID,
    challenge: input.challenge,
    timeout: 60_000,
    userVerification: 'required',
    allowCredentials:
      input.allowCredentialIds && input.allowCredentialIds.length > 0
        ? input.allowCredentialIds.map((id) => ({ id }))
        : undefined
  });
}

export async function verifyAuthenticationAssertion(
  input: AuthenticationVerificationInput
): Promise<AuthenticationVerificationResult> {
  const verification = await verifyAuthenticationResponse({
    response: input.response,
    expectedChallenge: input.expectedChallenge,
    expectedOrigin: input.expectedOrigin,
    expectedRPID: input.expectedRPID,
    requireUserVerification: true,
    authenticator: {
      credentialID: input.authenticator.credentialId,
      credentialPublicKey: new Uint8Array(
        Buffer.from(input.authenticator.publicKeyCose, 'base64url')
      ),
      counter: input.authenticator.counter,
      transports: input.authenticator.transports
    }
  });

  if (!verification.verified) {
    return { verified: false };
  }

  return {
    verified: true,
    newCounter: verification.authenticationInfo.newCounter
  };
}

export function parseClientDataChallenge(clientDataJSONBase64Url: string): string {
  const raw = Buffer.from(clientDataJSONBase64Url, 'base64url');
  const payload = JSON.parse(raw.toString('utf8')) as { challenge?: string };
  if (!payload.challenge || typeof payload.challenge !== 'string') {
    throw new Error('client_data_challenge_missing');
  }
  return payload.challenge;
}

export function coerceRegistrationResponse(input: unknown): RegistrationResponseLike {
  return input as RegistrationResponseLike;
}

export function coerceAuthenticationResponse(input: unknown): AuthenticationResponseLike {
  return input as AuthenticationResponseLike;
}

export async function convertCOSEPublicKeyToJWK(coseBase64Url: string): Promise<JsonWebKey> {
  const cose = new Uint8Array(Buffer.from(coseBase64Url, 'base64url'));
  const pkcs = convertCOSEtoPKCS(cose);

  const asArrayBuffer = new Uint8Array(pkcs).buffer;
  const importAttempts: Array<{
    algorithm: EcKeyImportParams | RsaHashedImportParams;
  }> = [
    {
      algorithm: { name: 'ECDSA', namedCurve: 'P-256' }
    },
    {
      algorithm: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }
    }
  ];

  for (const attempt of importAttempts) {
    try {
      const key = await crypto.subtle.importKey('spki', asArrayBuffer, attempt.algorithm, true, [
        'verify'
      ]);
      return (await crypto.subtle.exportKey('jwk', key)) as JsonWebKey;
    } catch {
      // Try next algorithm.
    }
  }

  throw new Error('unsupported_webauthn_key_type');
}
