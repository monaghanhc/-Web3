import { describe, expect, it } from 'vitest';
import {
  CreateSignedEventRequestSchema,
  EventInsertSchema,
  toCanonicalEventMessage,
  toCanonicalSignedEventPayload
} from '../src';

describe('@tier3net/shared', () => {
  it('accepts valid event payload', () => {
    const parsed = EventInsertSchema.safeParse({
      event: {
        keyId: 'device-key-001',
        signature: 'example-signature',
        publicKey: 'example-public-key-xxxxxxxxxxxxxxxx',
        payload: {
          actorId: 'user_1',
          actorHandle: 'alice_01',
          body: 'hello tier3',
          createdAt: '2026-02-11T00:00:00.000Z'
        }
      }
    });

    expect(parsed.success).toBe(true);
  });

  it('canonical message is deterministic', () => {
    const payload = {
      actorId: 'user_1',
      actorHandle: 'alice_01',
      body: 'hello',
      createdAt: '2026-02-11T00:00:00.000Z'
    };

    const one = toCanonicalEventMessage(payload);
    const two = toCanonicalEventMessage(payload);

    expect(one).toBe(two);
  });

  it('accepts signed event payload v1', () => {
    const parsed = CreateSignedEventRequestSchema.safeParse({
      payload: {
        type: 'post',
        body: 'hello signed feed',
        created_at: '2026-02-11T00:00:00.000Z',
        issuer: 'https://accounts.google.com',
        subject: 'subject-123',
        key_id: 'credential-key-12345',
        nonce: 'nonce_1234567890'
      },
      assertion: {
        id: 'credential-key-12345',
        type: 'public-key',
        response: {
          clientDataJSON: 'client_data_json_value_123',
          authenticatorData: 'authenticator_data_value_123',
          signature: 'signature_value_123'
        }
      }
    });

    expect(parsed.success).toBe(true);
  });

  it('canonical signed payload is deterministic', () => {
    const payload = {
      type: 'post' as const,
      body: 'hello',
      created_at: '2026-02-11T00:00:00.000Z',
      issuer: 'https://accounts.google.com',
      subject: 'subject-123',
      key_id: 'credential-key-12345',
      nonce: 'nonce_1234567890'
    };

    const one = toCanonicalSignedEventPayload(payload);
    const two = toCanonicalSignedEventPayload(payload);
    expect(one).toBe(two);
  });
});
