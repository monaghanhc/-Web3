import { z } from 'zod';
export declare const EventPayloadSchema: z.ZodObject<{
    actorId: z.ZodString;
    actorHandle: z.ZodString;
    body: z.ZodString;
    createdAt: z.ZodString;
}, "strip", z.ZodTypeAny, {
    actorId: string;
    actorHandle: string;
    body: string;
    createdAt: string;
}, {
    actorId: string;
    actorHandle: string;
    body: string;
    createdAt: string;
}>;
export declare const SignedEventSchema: z.ZodObject<{
    keyId: z.ZodString;
    payload: z.ZodObject<{
        actorId: z.ZodString;
        actorHandle: z.ZodString;
        body: z.ZodString;
        createdAt: z.ZodString;
    }, "strip", z.ZodTypeAny, {
        actorId: string;
        actorHandle: string;
        body: string;
        createdAt: string;
    }, {
        actorId: string;
        actorHandle: string;
        body: string;
        createdAt: string;
    }>;
    signature: z.ZodString;
    publicKey: z.ZodString;
}, "strip", z.ZodTypeAny, {
    keyId: string;
    payload: {
        actorId: string;
        actorHandle: string;
        body: string;
        createdAt: string;
    };
    signature: string;
    publicKey: string;
}, {
    keyId: string;
    payload: {
        actorId: string;
        actorHandle: string;
        body: string;
        createdAt: string;
    };
    signature: string;
    publicKey: string;
}>;
export declare const EventInsertSchema: z.ZodObject<{
    event: z.ZodObject<{
        keyId: z.ZodString;
        payload: z.ZodObject<{
            actorId: z.ZodString;
            actorHandle: z.ZodString;
            body: z.ZodString;
            createdAt: z.ZodString;
        }, "strip", z.ZodTypeAny, {
            actorId: string;
            actorHandle: string;
            body: string;
            createdAt: string;
        }, {
            actorId: string;
            actorHandle: string;
            body: string;
            createdAt: string;
        }>;
        signature: z.ZodString;
        publicKey: z.ZodString;
    }, "strip", z.ZodTypeAny, {
        keyId: string;
        payload: {
            actorId: string;
            actorHandle: string;
            body: string;
            createdAt: string;
        };
        signature: string;
        publicKey: string;
    }, {
        keyId: string;
        payload: {
            actorId: string;
            actorHandle: string;
            body: string;
            createdAt: string;
        };
        signature: string;
        publicKey: string;
    }>;
}, "strip", z.ZodTypeAny, {
    event: {
        keyId: string;
        payload: {
            actorId: string;
            actorHandle: string;
            body: string;
            createdAt: string;
        };
        signature: string;
        publicKey: string;
    };
}, {
    event: {
        keyId: string;
        payload: {
            actorId: string;
            actorHandle: string;
            body: string;
            createdAt: string;
        };
        signature: string;
        publicKey: string;
    };
}>;
export declare const SignedEventPayloadV1Schema: z.ZodObject<{
    type: z.ZodEnum<["post", "comment", "reply", "reaction"]>;
    body: z.ZodString;
    created_at: z.ZodString;
    issuer: z.ZodString;
    subject: z.ZodString;
    key_id: z.ZodString;
    nonce: z.ZodString;
}, "strip", z.ZodTypeAny, {
    body: string;
    type: "post" | "comment" | "reply" | "reaction";
    created_at: string;
    issuer: string;
    subject: string;
    key_id: string;
    nonce: string;
}, {
    body: string;
    type: "post" | "comment" | "reply" | "reaction";
    created_at: string;
    issuer: string;
    subject: string;
    key_id: string;
    nonce: string;
}>;
export declare const WebAuthnAssertionProofSchema: z.ZodObject<{
    id: z.ZodString;
    rawId: z.ZodOptional<z.ZodString>;
    type: z.ZodLiteral<"public-key">;
    response: z.ZodObject<{
        clientDataJSON: z.ZodString;
        authenticatorData: z.ZodString;
        signature: z.ZodString;
        userHandle: z.ZodOptional<z.ZodNullable<z.ZodString>>;
    }, "strip", z.ZodTypeAny, {
        signature: string;
        clientDataJSON: string;
        authenticatorData: string;
        userHandle?: string | null | undefined;
    }, {
        signature: string;
        clientDataJSON: string;
        authenticatorData: string;
        userHandle?: string | null | undefined;
    }>;
}, "strip", z.ZodTypeAny, {
    type: "public-key";
    id: string;
    response: {
        signature: string;
        clientDataJSON: string;
        authenticatorData: string;
        userHandle?: string | null | undefined;
    };
    rawId?: string | undefined;
}, {
    type: "public-key";
    id: string;
    response: {
        signature: string;
        clientDataJSON: string;
        authenticatorData: string;
        userHandle?: string | null | undefined;
    };
    rawId?: string | undefined;
}>;
export declare const CreateSignedEventRequestSchema: z.ZodObject<{
    payload: z.ZodObject<{
        type: z.ZodEnum<["post", "comment", "reply", "reaction"]>;
        body: z.ZodString;
        created_at: z.ZodString;
        issuer: z.ZodString;
        subject: z.ZodString;
        key_id: z.ZodString;
        nonce: z.ZodString;
    }, "strip", z.ZodTypeAny, {
        body: string;
        type: "post" | "comment" | "reply" | "reaction";
        created_at: string;
        issuer: string;
        subject: string;
        key_id: string;
        nonce: string;
    }, {
        body: string;
        type: "post" | "comment" | "reply" | "reaction";
        created_at: string;
        issuer: string;
        subject: string;
        key_id: string;
        nonce: string;
    }>;
    assertion: z.ZodObject<{
        id: z.ZodString;
        rawId: z.ZodOptional<z.ZodString>;
        type: z.ZodLiteral<"public-key">;
        response: z.ZodObject<{
            clientDataJSON: z.ZodString;
            authenticatorData: z.ZodString;
            signature: z.ZodString;
            userHandle: z.ZodOptional<z.ZodNullable<z.ZodString>>;
        }, "strip", z.ZodTypeAny, {
            signature: string;
            clientDataJSON: string;
            authenticatorData: string;
            userHandle?: string | null | undefined;
        }, {
            signature: string;
            clientDataJSON: string;
            authenticatorData: string;
            userHandle?: string | null | undefined;
        }>;
    }, "strip", z.ZodTypeAny, {
        type: "public-key";
        id: string;
        response: {
            signature: string;
            clientDataJSON: string;
            authenticatorData: string;
            userHandle?: string | null | undefined;
        };
        rawId?: string | undefined;
    }, {
        type: "public-key";
        id: string;
        response: {
            signature: string;
            clientDataJSON: string;
            authenticatorData: string;
            userHandle?: string | null | undefined;
        };
        rawId?: string | undefined;
    }>;
}, "strip", z.ZodTypeAny, {
    payload: {
        body: string;
        type: "post" | "comment" | "reply" | "reaction";
        created_at: string;
        issuer: string;
        subject: string;
        key_id: string;
        nonce: string;
    };
    assertion: {
        type: "public-key";
        id: string;
        response: {
            signature: string;
            clientDataJSON: string;
            authenticatorData: string;
            userHandle?: string | null | undefined;
        };
        rawId?: string | undefined;
    };
}, {
    payload: {
        body: string;
        type: "post" | "comment" | "reply" | "reaction";
        created_at: string;
        issuer: string;
        subject: string;
        key_id: string;
        nonce: string;
    };
    assertion: {
        type: "public-key";
        id: string;
        response: {
            signature: string;
            clientDataJSON: string;
            authenticatorData: string;
            userHandle?: string | null | undefined;
        };
        rawId?: string | undefined;
    };
}>;
//# sourceMappingURL=schemas.d.ts.map