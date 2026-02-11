import { describe, expect, it } from 'vitest';
import { buildEventNonceKey, isReplayNonce, rememberNonce } from '../src/replay';

class InMemoryKv {
  private readonly store = new Map<string, string>();

  async get(key: string): Promise<string | null> {
    return this.store.get(key) ?? null;
  }

  async put(key: string, value: string): Promise<void> {
    this.store.set(key, value);
  }
}

describe('nonce replay helpers', () => {
  it('detects replay only after nonce is remembered', async () => {
    const kv = new InMemoryKv() as unknown as KVNamespace;
    const nonceKey = buildEventNonceKey({
      issuer: 'https://accounts.google.com',
      subject: 'subject-123',
      nonce: 'nonce_1234567890'
    });

    expect(await isReplayNonce(kv, nonceKey)).toBe(false);

    await rememberNonce(kv, {
      nonceKey,
      eventId: 'event-1',
      ttlSeconds: 60
    });

    expect(await isReplayNonce(kv, nonceKey)).toBe(true);
  });
});
