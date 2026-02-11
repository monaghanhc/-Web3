import type { EventPayload, SignedEventPayloadV1 } from './types';
export declare function toCanonicalEventMessage(payload: EventPayload): string;
export declare function toCanonicalSignedEventPayload(payload: SignedEventPayloadV1): string;
export declare function sha256Base64Url(input: string): Promise<string>;
//# sourceMappingURL=signature.d.ts.map