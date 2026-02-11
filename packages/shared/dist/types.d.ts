export interface EventPayload {
    actorId: string;
    actorHandle: string;
    body: string;
    createdAt: string;
}
export interface SignedEvent {
    keyId: string;
    payload: EventPayload;
    signature: string;
    publicKey: string;
}
export interface EventInsertRequest {
    event: SignedEvent;
}
export type EventType = 'post' | 'comment' | 'reply' | 'reaction';
export interface SignedEventPayloadV1 {
    type: EventType;
    body: string;
    created_at: string;
    issuer: string;
    subject: string;
    key_id: string;
    nonce: string;
}
export interface WebAuthnAssertionProof {
    id: string;
    rawId?: string;
    type: 'public-key';
    response: {
        clientDataJSON: string;
        authenticatorData: string;
        signature: string;
        userHandle?: string | null;
    };
}
export interface CreateSignedEventRequest {
    payload: SignedEventPayloadV1;
    assertion: WebAuthnAssertionProof;
}
//# sourceMappingURL=types.d.ts.map