import assert from 'node:assert/strict';
import test from 'node:test';
import { createAuthService } from '../src/auth-service.js';
import { createTokenSigner } from '../src/security.js';

const tokens = createTokenSigner({ secret: 'a-random-secret-with-at-least-32-characters' });

test('requires the core adapters', () => {
  assert.throws(() => createAuthService({}), /users, tokens, and mailer/);
});

test('rejects a valid token when its user no longer exists', async () => {
  const auth = createAuthService({
    users: {
      async findById() { return null; },
    },
    tokens,
    mailer: { async sendPasswordReset() {} },
    resetUrl: (token) => token,
  });
  await assert.rejects(auth.authenticate(tokens.sign('deleted-user')), /invalid or expired/);
});
