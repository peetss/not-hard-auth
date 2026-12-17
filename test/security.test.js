import assert from 'node:assert/strict';
import test from 'node:test';
import { createTokenSigner, hashPassword, hashResetToken, verifyPassword } from '../src/security.js';

const secret = 'a-random-secret-with-at-least-32-characters';

test('hashes and verifies passwords while rejecting incorrect passwords and encodings', async () => {
  const encoded = await hashPassword('a sufficiently long password');
  assert.equal(await verifyPassword('a sufficiently long password', encoded), true);
  assert.equal(await verifyPassword('another password', encoded), false);
  assert.equal(await verifyPassword('anything', 'invalid'), false);
});

test('hashes reset tokens consistently without returning the token', () => {
  assert.equal(hashResetToken('reset-token'), hashResetToken('reset-token'));
  assert.notEqual(hashResetToken('reset-token'), 'reset-token');
});

test('signs tokens with expiry and rejects invalid or tampered values', () => {
  const signer = createTokenSigner({ secret, issuer: 'test-issuer', expiresInSeconds: 60 });
  const issuedAt = 1_800_000_000_000;
  const token = signer.sign('user-123', issuedAt);
  assert.deepEqual(signer.verify(token, issuedAt + 1_000), {
    sub: 'user-123', iss: 'test-issuer', iat: 1_800_000_000, exp: 1_800_000_060,
  });
  assert.throws(() => signer.verify(token, issuedAt + 61_000), /expired/);
  assert.throws(() => signer.verify(`${token}x`, issuedAt), /Invalid token/);
  assert.throws(() => signer.verify('malformed', issuedAt), /Invalid token/);
  assert.throws(() => createTokenSigner({ secret: 'short' }), /at least 32 characters/);
});
