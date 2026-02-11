import type { EventPayload, SignedEventPayloadV1 } from './types';

const textEncoder = new TextEncoder();

export function toCanonicalEventMessage(payload: EventPayload): string {
  return JSON.stringify({
    actorId: payload.actorId,
    actorHandle: payload.actorHandle,
    body: payload.body,
    createdAt: payload.createdAt
  });
}

export function toCanonicalSignedEventPayload(payload: SignedEventPayloadV1): string {
  return JSON.stringify({
    type: payload.type,
    body: payload.body,
    created_at: payload.created_at,
    issuer: payload.issuer,
    subject: payload.subject,
    key_id: payload.key_id,
    nonce: payload.nonce
  });
}

export async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', textEncoder.encode(input));
  return Buffer.from(digest).toString('base64url');
}
