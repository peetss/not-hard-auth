import assert from 'node:assert/strict';
import test from 'node:test';
import { authorize, createApiGatewayHandler, createConfiguredRuntime, register } from '../src/lambda.js';
import { createTokenSigner } from '../src/security.js';

test('maps API Gateway v2 and v1 events to the common HTTP handler', async () => {
  const requests = [];
  const handler = createApiGatewayHandler(async (request) => {
    requests.push(request);
    return { status: 201, headers: {}, body: { ok: true } };
  });

  const v2 = await handler({
    requestContext: { http: { method: 'POST' } },
    rawPath: '/auth/register',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ username: 'demo' }),
  });
  const v1 = await handler({
    httpMethod: 'POST',
    path: '/auth/login',
    body: Buffer.from('{"email":"demo@example.com"}').toString('base64'),
    isBase64Encoded: true,
  });

  assert.equal(v2.statusCode, 201);
  assert.deepEqual(JSON.parse(v2.body), { ok: true });
  assert.equal(requests[0].method, 'POST');
  assert.deepEqual(requests[0].body, { username: 'demo' });
  assert.equal(requests[1].url, '/auth/login');
  assert.deepEqual(requests[1].body, { email: 'demo@example.com' });
});

test('returns a client error for malformed JSON without calling the handler', async () => {
  let called = false;
  const handler = createApiGatewayHandler(async () => { called = true; });
  const result = await handler({ httpMethod: 'POST', path: '/auth/login', body: '{' });
  assert.equal(result.statusCode, 400);
  assert.deepEqual(JSON.parse(result.body), { error: 'Request body must be valid JSON' });
  assert.equal(called, false);
});

test('builds configured Lambda handlers and authorizes only valid bearer tokens', async () => {
  let poolOptions;
  const runtime = createConfiguredRuntime({
    env: {
      DATABASE_URL: 'postgres://example/db',
      AUTH_TOKEN_SECRET: 'a-random-secret-with-at-least-32-characters',
      AUTH_RESET_URL: 'https://app.example/reset',
      AUTH_EMAIL_FROM: 'accounts@example.com',
    },
    poolFactory(options) {
      poolOptions = options;
      return { async query() { return { rows: [], rowCount: 0 }; } };
    },
    mailerFactory() {
      return { async sendPasswordReset() {} };
    },
  });

  assert.deepEqual(poolOptions, { connectionString: 'postgres://example/db', max: 2 });
  const token = runtime.tokens.sign('user-1');
  assert.deepEqual(await runtime.authorize({ headers: { authorization: `Bearer ${token}` } }), {
    isAuthorized: true,
  });
  assert.deepEqual(await runtime.authorize({ headers: { authorization: 'Bearer invalid' } }), {
    isAuthorized: false,
  });
  assert.deepEqual(await runtime.authorize({ headers: {} }), { isAuthorized: false });

  const login = await runtime.login({
    requestContext: { http: { method: 'POST' } },
    rawPath: '/auth/login',
    body: JSON.stringify({ email: 'nobody@example.com', password: 'some password' }),
  });
  assert.equal(login.statusCode, 401);
});

test('validates required deployment configuration before creating a pool', () => {
  let poolCreated = false;
  assert.throws(() => createConfiguredRuntime({
    env: {},
    poolFactory() { poolCreated = true; },
  }), /DATABASE_URL is required/);
  assert.equal(poolCreated, false);

  assert.throws(() => createConfiguredRuntime({
    env: { DATABASE_URL: 'postgres://example/db', AUTH_TOKEN_SECRET: 'short' },
  }), /AUTH_TOKEN_SECRET must be at least 32 characters/);
});

test('Lambda entry points load configuration once and handle signed or invalid authorizer tokens', async () => {
  const keys = [
    'DATABASE_URL', 'AUTH_TOKEN_SECRET', 'AUTH_RESET_URL', 'AUTH_EMAIL_FROM',
    'AUTH_TOKEN_ISSUER', 'AUTH_TOKEN_TTL_SECONDS',
  ];
  const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    for (const key of keys) delete process.env[key];
    await assert.rejects(register({ body: '{' }), /DATABASE_URL is required/);

    process.env.DATABASE_URL = 'postgres://example/db';
    process.env.AUTH_TOKEN_SECRET = 'a-random-secret-with-at-least-32-characters';
    process.env.AUTH_RESET_URL = 'https://app.example/reset';
    process.env.AUTH_EMAIL_FROM = 'accounts@example.com';
    const malformed = await register({ body: '{' });
    assert.equal(malformed.statusCode, 400);

    const signer = createTokenSigner({ secret: process.env.AUTH_TOKEN_SECRET });
    assert.deepEqual(await authorize({ headers: { authorization: `Bearer ${signer.sign('user')}` } }), {
      isAuthorized: true,
    });
    assert.deepEqual(await authorize({ headers: { authorization: 'Bearer invalid' } }), {
      isAuthorized: false,
    });
  } finally {
    for (const key of keys) {
      if (previous[key] === undefined) delete process.env[key];
      else process.env[key] = previous[key];
    }
  }
});
