import { describe, expect, it } from 'vitest';
import { validateSignedEvent, verifyDetachedSignature } from '../src/signature';

const encoder = new TextEncoder();

describe('@tier3net/crypto signature helpers', () => {
  it('verifies a valid detached signature', async () => {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: 'ECDSA',
        namedCurve: 'P-256'
      },
      true,
      ['sign', 'verify']
    );

    const message = 'tier3net-test-message';
    const messageBytes = encoder.encode(message);
    const rawSignature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      messageBytes
    );
    const exportedPublic = await crypto.subtle.exportKey('spki', keyPair.publicKey);

    const verified = await verifyDetachedSignature({
      message,
      signatureBase64Url: Buffer.from(rawSignature).toString('base64url'),
      spkiPublicKeyBase64Url: Buffer.from(exportedPublic).toString('base64url')
    });

    expect(verified).toBe(true);
  });

  it('rejects detached signature verification when message is tampered', async () => {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: 'ECDSA',
        namedCurve: 'P-256'
      },
      true,
      ['sign', 'verify']
    );

    const originalMessage = 'tier3net-original-message';
    const tamperedMessage = 'tier3net-tampered-message';
    const rawSignature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      encoder.encode(originalMessage)
    );
    const exportedPublic = await crypto.subtle.exportKey('spki', keyPair.publicKey);

    const verified = await verifyDetachedSignature({
      message: tamperedMessage,
      signatureBase64Url: Buffer.from(rawSignature).toString('base64url'),
      spkiPublicKeyBase64Url: Buffer.from(exportedPublic).toString('base64url')
    });

    expect(verified).toBe(false);
  });

  it('returns signature_mismatch from validateSignedEvent on invalid signature', async () => {
    const keyPair = await crypto.subtle.generateKey(
      {
        name: 'ECDSA',
        namedCurve: 'P-256'
      },
      true,
      ['sign', 'verify']
    );

    const validPayloadMessage =
      '{"actorId":"user_1","actorHandle":"alice_01","body":"hello","createdAt":"2026-02-11T00:00:00.000Z"}';
    const rawSignature = await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      encoder.encode(validPayloadMessage)
    );
    const exportedPublic = await crypto.subtle.exportKey('spki', keyPair.publicKey);

    const result = await validateSignedEvent({
      keyId: 'key-12345678',
      signature: Buffer.from(rawSignature).toString('base64url'),
      publicKey: Buffer.from(exportedPublic).toString('base64url'),
      payload: {
        actorId: 'user_1',
        actorHandle: 'alice_01',
        body: 'tampered-body',
        createdAt: '2026-02-11T00:00:00.000Z'
      }
    });

    expect(result.verified).toBe(false);
    expect(result.reason).toBe('signature_mismatch');
  });
});
