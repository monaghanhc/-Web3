import { type SignedEvent } from '@tier3net/shared';
export interface SignatureVerificationResult {
    verified: boolean;
    reason?: string;
}
export declare function verifyDetachedSignature(input: {
    message: string;
    signatureBase64Url: string;
    spkiPublicKeyBase64Url: string;
}): Promise<boolean>;
export declare function validateSignedEvent(signedEvent: SignedEvent): Promise<SignatureVerificationResult>;
//# sourceMappingURL=signature.d.ts.map