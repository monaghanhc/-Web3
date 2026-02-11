import { generateAuthenticationOptions, generateRegistrationOptions, verifyAuthenticationResponse, verifyRegistrationResponse } from '@simplewebauthn/server';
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
export declare function createRegistrationOptions(input: RegistrationOptionsInput): Promise<RegistrationOptionsLike>;
export declare function verifyRegistrationAttestation(input: RegistrationVerificationInput): Promise<RegistrationVerificationResult>;
export declare function createAuthenticationOptions(input: AuthenticationOptionsInput): Promise<AuthenticationOptionsLike>;
export declare function verifyAuthenticationAssertion(input: AuthenticationVerificationInput): Promise<AuthenticationVerificationResult>;
export declare function parseClientDataChallenge(clientDataJSONBase64Url: string): string;
export declare function coerceRegistrationResponse(input: unknown): RegistrationResponseLike;
export declare function coerceAuthenticationResponse(input: unknown): AuthenticationResponseLike;
export declare function convertCOSEPublicKeyToJWK(coseBase64Url: string): Promise<JsonWebKey>;
export {};
//# sourceMappingURL=webauthn.d.ts.map