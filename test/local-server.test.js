import assert from 'node:assert/strict';
import test from 'node:test';
import { createLocalRuntime, startLocalServerFromEnv } from '../src/local-server.js';

test('requires a sufficiently long token secret', () => {
  assert.throws(() => createLocalRuntime({ secret: 'short' }), /at least 32 characters/);
});

test('constructs a runnable local server and SQLite database', async () => {
  const runtime = createLocalRuntime({
    databasePath: ':memory:',
    secret: 'a-random-secret-with-at-least-32-characters',
    mailer: { async sendPasswordReset() {} },
  });
  try {
    await new Promise((resolve) => runtime.server.listen(0, '127.0.0.1', resolve));
    const response = await fetch(`http://127.0.0.1:${runtime.server.address().port}/missing`);
    assert.equal(response.status, 404);
  } finally {
    await new Promise((resolve, reject) => runtime.server.close((error) => error ? reject(error) : resolve()));
    runtime.database.close();
  }
});

test('starts from environment configuration and reports its local address', async () => {
  const messages = [];
  const runtime = startLocalServerFromEnv({
    AUTH_SQLITE_PATH: ':memory:',
    AUTH_TOKEN_SECRET: 'a-random-secret-with-at-least-32-characters',
    PORT: '0',
  }, (message) => messages.push(message));
  try {
    await new Promise((resolve) => runtime.server.once('listening', resolve));
    assert.equal(runtime.server.address().port > 0, true);
    assert.match(messages[0], /not-hard-auth listening/);
  } finally {
    await new Promise((resolve, reject) => runtime.server.close((error) => error ? reject(error) : resolve()));
    runtime.database.close();
  }
});
