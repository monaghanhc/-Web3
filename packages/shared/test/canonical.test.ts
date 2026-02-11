import { describe, expect, it } from 'vitest';
import { toCanonicalEventMessage, toCanonicalSignedEventPayload } from '../src';

describe('@tier3net/shared canonical serialization', () => {
  it('serializes signed payload with stable field order', () => {
    const shuffledPayload = {
      nonce: 'nonce_1234567890',
      subject: 'subject-123',
      type: 'post',
      body: 'hello signed feed',
      issuer: 'https://accounts.google.com',
      key_id: 'credential-key-12345',
      created_at: '2026-02-11T00:00:00.000Z'
    } as const;

    const canonical = toCanonicalSignedEventPayload(shuffledPayload);
    expect(canonical).toBe(
      '{"type":"post","body":"hello signed feed","created_at":"2026-02-11T00:00:00.000Z","issuer":"https://accounts.google.com","subject":"subject-123","key_id":"credential-key-12345","nonce":"nonce_1234567890"}'
    );
  });

  it('serializes legacy event payload with stable field order', () => {
    const shuffledPayload = {
      body: 'hello tier3',
      createdAt: '2026-02-11T00:00:00.000Z',
      actorHandle: 'alice_01',
      actorId: 'user_1'
    } as const;

    const canonical = toCanonicalEventMessage(shuffledPayload);
    expect(canonical).toBe(
      '{"actorId":"user_1","actorHandle":"alice_01","body":"hello tier3","createdAt":"2026-02-11T00:00:00.000Z"}'
    );
  });
});
