export declare const TABLES: {
    readonly users: "users";
    readonly publicKeys: "public_keys";
    readonly events: "events";
    readonly signedEvents: "signed_events";
    readonly webauthnCredentials: "webauthn_credentials";
    readonly revokedWebauthnKeys: "revoked_webauthn_keys";
    readonly bannedIdentities: "banned_identities";
    readonly eventReports: "event_reports";
    readonly adminAuditLog: "admin_audit_log";
};
export type TableName = (typeof TABLES)[keyof typeof TABLES];
//# sourceMappingURL=index.d.ts.map