import { z } from 'zod';
export const EventPayloadSchema = z.object({
    actorId: z.string().min(3).max(64),
    actorHandle: z
        .string()
        .min(3)
        .max(32)
        .regex(/^[a-zA-Z0-9_]+$/),
    body: z.string().min(1).max(500),
    createdAt: z.string().datetime()
});
export const SignedEventSchema = z.object({
    keyId: z.string().min(8).max(128),
    payload: EventPayloadSchema,
    signature: z.string().min(16),
    publicKey: z.string().min(32)
});
export const EventInsertSchema = z.object({
    event: SignedEventSchema
});
export const SignedEventPayloadV1Schema = z.object({
    type: z.enum(['post', 'comment', 'reply', 'reaction']),
    body: z.string().min(1).max(5000),
    created_at: z.string().datetime(),
    issuer: z.string().url(),
    subject: z.string().min(1).max(256),
    key_id: z.string().min(8).max(2048),
    nonce: z
        .string()
        .min(12)
        .max(128)
        .regex(/^[A-Za-z0-9_-]+$/)
});
export const WebAuthnAssertionProofSchema = z.object({
    id: z.string().min(8),
    rawId: z.string().optional(),
    type: z.literal('public-key'),
    response: z.object({
        clientDataJSON: z.string().min(16),
        authenticatorData: z.string().min(16),
        signature: z.string().min(16),
        userHandle: z.string().nullable().optional()
    })
});
export const CreateSignedEventRequestSchema = z.object({
    payload: SignedEventPayloadV1Schema,
    assertion: WebAuthnAssertionProofSchema
});
