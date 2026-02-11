export function buildEventNonceKey(input: { issuer: string; subject: string; nonce: string }): string {
  return `event_nonce:${input.issuer}:${input.subject}:${input.nonce}`;
}

export async function isReplayNonce(cache: KVNamespace, nonceKey: string): Promise<boolean> {
  const existing = await cache.get(nonceKey);
  return Boolean(existing);
}

export async function rememberNonce(
  cache: KVNamespace,
  input: { nonceKey: string; eventId: string; ttlSeconds: number }
): Promise<void> {
  await cache.put(input.nonceKey, input.eventId, {
    expirationTtl: input.ttlSeconds
  });
}
