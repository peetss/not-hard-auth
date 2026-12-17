import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { DatabaseSync } from 'node:sqlite';
import { createAuthService } from '../src/auth-service.js';
import { createHttpHandler } from '../src/http-handler.js';
import { createSqliteUserStore } from '../src/sqlite-user-store.js';
import { createTokenSigner } from '../src/security.js';
import { createLocalServer } from '../src/local-server.js';

const database = new DatabaseSync(':memory:');
const sentResetLinks = [];
let currentTime = Date.parse('2026-01-01T00:00:00.000Z');
const now = () => currentTime;
const auth = createAuthService({
  users: createSqliteUserStore(database),
  tokens: createTokenSigner({ secret: 'local-test-secret-at-least-32-chars', expiresInSeconds: 60 }),
  mailer: { async sendPasswordReset(message) { sentResetLinks.push(message); } },
  resetUrl: (token) => `http://localhost/reset?token=${token}`,
  now,
});
const handle = createHttpHandler(auth);
const server = createLocalServer(handle);
let baseUrl;

before(async () => {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve) => server.close(resolve));
  database.close();
});

async function request(path, { method = 'GET', token, body } = {}) {
  const response = await fetch(`${baseUrl}${path}`, {
    method,
    headers: {
      ...(token ? { authorization: `Bearer ${token}` } : {}),
      ...(body ? { 'content-type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  return { status: response.status, body: await response.json() };
}

test('registers, logs in, and authenticates through the HTTP boundary', async () => {
  const registration = await request('/auth/register', {
    method: 'POST',
    body: { username: 'Test_User', email: 'TEST@example.com', password: 'correct horse battery staple' },
  });
  assert.equal(registration.status, 201);
  assert.deepEqual(registration.body.user, {
    id: '1', username: 'test_user', email: 'test@example.com',
  });

  const login = await request('/auth/login', {
    method: 'POST',
    body: { email: 'test@example.com', password: 'correct horse battery staple' },
  });
  assert.equal(login.status, 200);
  assert.ok(login.body.token);

  const profile = await request('/auth/me', { token: login.body.token });
  assert.equal(profile.status, 200);
  assert.equal(profile.body.user.username, 'test_user');
});

test('returns useful client statuses for validation, duplicates, bad credentials, and missing tokens', async () => {
  const invalid = await request('/auth/register', {
    method: 'POST',
    body: { username: 'x', email: 'bad', password: 'short' },
  });
  assert.equal(invalid.status, 400);

  const duplicate = await request('/auth/register', {
    method: 'POST',
    body: { username: 'test_user', email: 'test@example.com', password: 'correct horse battery staple' },
  });
  assert.equal(duplicate.status, 409);

  const badLogin = await request('/auth/login', {
    method: 'POST',
    body: { email: 'test@example.com', password: 'incorrect password' },
  });
  assert.equal(badLogin.status, 401);

  const missingToken = await request('/auth/me');
  assert.equal(missingToken.status, 401);

  const invalidToken = await request('/auth/me', { token: 'not-a-valid-token' });
  assert.equal(invalidToken.status, 401);

  const unknown = await request('/missing');
  assert.equal(unknown.status, 404);
});

test('reset links change the password once and reject reuse', async () => {
  await request('/auth/password/reset-request', {
    method: 'POST',
    body: { email: 'test@example.com' },
  });
  const token = new URL(sentResetLinks[0].url).searchParams.get('token');
  assert.ok(token);

  const reset = await request('/auth/password/reset', {
    method: 'POST',
    body: { token, password: 'another secure password' },
  });
  assert.equal(reset.status, 200);

  const reused = await request('/auth/password/reset', {
    method: 'POST',
    body: { token, password: 'third secure password' },
  });
  assert.equal(reused.status, 400);

  const login = await request('/auth/login', {
    method: 'POST',
    body: { email: 'test@example.com', password: 'another secure password' },
  });
  assert.equal(login.status, 200);
});

test('rejects password reset tokens after their expiry', async () => {
  await request('/auth/register', {
    method: 'POST',
    body: { username: 'expired_user', email: 'expired@example.com', password: 'correct horse battery staple' },
  });
  await request('/auth/password/reset-request', {
    method: 'POST',
    body: { email: 'expired@example.com' },
  });
  const token = new URL(sentResetLinks.at(-1).url).searchParams.get('token');
  currentTime += 60 * 60 * 1000;
  const result = await request('/auth/password/reset', {
    method: 'POST',
    body: { token, password: 'another secure password' },
  });
  assert.equal(result.status, 400);
  currentTime -= 60 * 60 * 1000;
});

test('does not expose unexpected internal errors to HTTP callers', async () => {
  const handle = createHttpHandler({
    async login() {
      const error = new Error('database connection string leaked');
      error.code = 'ECONNREFUSED';
      throw error;
    },
  });
  const result = await handle({
    method: 'POST',
    url: '/auth/login',
    body: { email: 'user@example.com', password: 'not-a-real-password' },
  });
  assert.equal(result.status, 500);
  assert.deepEqual(result.body, { error: 'Internal server error' });
});

test('returns the same reset-request response for an unknown email and rejects weak reset passwords', async () => {
  const requestResult = await request('/auth/password/reset-request', {
    method: 'POST',
    body: { email: 'unknown@example.com' },
  });
  assert.equal(requestResult.status, 202);
  assert.equal(sentResetLinks.length, 2);

  const weakReset = await request('/auth/password/reset', {
    method: 'POST',
    body: { token: 'invalid', password: 'short' },
  });
  assert.equal(weakReset.status, 400);
});

test('local HTTP server rejects malformed JSON bodies', async () => {
  const response = await fetch(`${baseUrl}/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: '{',
  });
  assert.equal(response.status, 400);
  assert.deepEqual(await response.json(), { error: 'Request body must be valid JSON' });
});
