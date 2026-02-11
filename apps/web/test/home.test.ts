import { describe, expect, it } from 'vitest';
import { SignedEventSchema } from '@tier3net/shared';

describe('web package wiring', () => {
  it('can import shared schema', () => {
    expect(SignedEventSchema.shape.signature).toBeDefined();
  });
});
