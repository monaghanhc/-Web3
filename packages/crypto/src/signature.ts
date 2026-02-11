import { type SignedEvent, toCanonicalEventMessage } from '@tier3net/shared';

export interface SignatureVerificationResult {
  verified: boolean;
  reason?: string;
}

function fromBase64Url(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, 'base64url'));
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return new Uint8Array(bytes).buffer;
}

export async function verifyDetachedSignature(input: {
  message: string;
  signatureBase64Url: string;
  spkiPublicKeyBase64Url: string;
}): Promise<boolean> {
  const keyBuffer = fromBase64Url(input.spkiPublicKeyBase64Url);
  const signature = fromBase64Url(input.signatureBase64Url);
  const data = new TextEncoder().encode(input.message);

  const publicKey = await crypto.subtle.importKey(
    'spki',
    toArrayBuffer(keyBuffer),
    {
      name: 'ECDSA',
      namedCurve: 'P-256'
    },
    false,
    ['verify']
  );

  return crypto.subtle.verify(
    {
      name: 'ECDSA',
      hash: 'SHA-256'
    },
    publicKey,
    toArrayBuffer(signature),
    toArrayBuffer(data)
  );
}

export async function validateSignedEvent(
  signedEvent: SignedEvent
): Promise<SignatureVerificationResult> {
  try {
    const message = toCanonicalEventMessage(signedEvent.payload);
    const verified = await verifyDetachedSignature({
      message,
      signatureBase64Url: signedEvent.signature,
      spkiPublicKeyBase64Url: signedEvent.publicKey
    });
    return verified ? { verified: true } : { verified: false, reason: 'signature_mismatch' };
  } catch {
    return { verified: false, reason: 'invalid_crypto_material' };
  }
}
