import { Pool } from 'pg';
import { createAuthService } from './auth-service.js';
import { createSesMailer } from './aws-mailer.js';
import { createHttpHandler } from './http-handler.js';
import { createPostgresUserStore } from './postgres-user-store.js';
import { createTokenSigner } from './security.js';

let runtime;

function getRuntime() {
  if (runtime) return runtime;
  runtime = createConfiguredRuntime({ env: process.env });
  return runtime;
}

export function createConfiguredRuntime({
  env,
  poolFactory = (options) => new Pool(options),
  mailerFactory = (options) => createSesMailer(options),
}) {
  const { DATABASE_URL, AUTH_TOKEN_SECRET, AUTH_RESET_URL, AUTH_EMAIL_FROM } = env;
  if (!DATABASE_URL) throw new Error('DATABASE_URL is required');
  if (!AUTH_TOKEN_SECRET || AUTH_TOKEN_SECRET.length < 32) {
    throw new Error('AUTH_TOKEN_SECRET must be at least 32 characters');
  }
  if (!AUTH_RESET_URL) throw new Error('AUTH_RESET_URL is required');

  const pool = poolFactory({ connectionString: DATABASE_URL, max: 2 });
  return createLambdaRuntime({
    pool,
    secret: AUTH_TOKEN_SECRET,
    issuer: env.AUTH_TOKEN_ISSUER ?? 'not-hard-auth',
    expiresInSeconds: Number(env.AUTH_TOKEN_TTL_SECONDS ?? 3600),
    mailer: mailerFactory({ from: AUTH_EMAIL_FROM }),
    resetUrl: (token) => `${AUTH_RESET_URL}?token=${encodeURIComponent(token)}`,
  });
}

export function createLambdaRuntime({ pool, secret, issuer, expiresInSeconds, mailer, resetUrl }) {
  const tokens = createTokenSigner({ secret, issuer, expiresInSeconds });
  const auth = createAuthService({
    users: createPostgresUserStore(pool),
    tokens,
    mailer,
    resetUrl,
  });
  const route = createApiGatewayHandler(createHttpHandler(auth));
  const authorize = createTokenAuthorizer(tokens);
  return {
    register: route,
    login: route,
    me: route,
    requestPasswordReset: route,
    resetPassword: route,
    authorize,
    tokens,
  };
}

export function createApiGatewayHandler(handle) {
  return async function route(event) {
    let body = {};
    try {
      const rawBody = event.body
        ? (event.isBase64Encoded ? Buffer.from(event.body, 'base64').toString('utf8') : event.body)
        : '';
      if (rawBody) body = JSON.parse(rawBody);
    } catch {
      return response(400, { error: 'Request body must be valid JSON' });
    }

    const method = event.requestContext?.http?.method ?? event.httpMethod;
    const path = event.rawPath ?? event.path;
    const result = await handle({
      method,
      url: path,
      headers: event.headers ?? {},
      body,
    });
    return response(result.status, result.body);
  };
}

async function route(event) {
  return getRuntime().register(event);
}

function response(statusCode, body) {
  return {
    statusCode,
    headers: { 'content-type': 'application/json', 'access-control-allow-origin': '*' },
    body: JSON.stringify(body),
  };
}

export const register = route;
export const login = route;
export const me = route;
export const requestPasswordReset = route;
export const resetPassword = route;

export function createTokenAuthorizer(tokens) {
  return async function authorize(event) {
    try {
      const headers = event.headers ?? {};
      const authorization = headers.authorization ?? headers.Authorization ?? '';
      const token = /^Bearer\s+(.+)$/i.exec(authorization)?.[1];
      if (!token) return { isAuthorized: false };
      tokens.verify(token);
      return { isAuthorized: true };
    } catch {
      return { isAuthorized: false };
    }
  };
}

export async function authorize(event) {
  return getRuntime().authorize(event);
}
