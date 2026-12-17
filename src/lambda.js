import { Pool } from 'pg';
import { createAuthService } from './auth-service.js';
import { createSesMailer } from './aws-mailer.js';
import { createHttpHandler } from './http-handler.js';
import { createPostgresUserStore } from './postgres-user-store.js';
import { createTokenSigner } from './security.js';

let runtime;

function getRuntime() {
  if (runtime) return runtime;
  const { DATABASE_URL, AUTH_TOKEN_SECRET, AUTH_RESET_URL, AUTH_EMAIL_FROM } = process.env;
  if (!DATABASE_URL) throw new Error('DATABASE_URL is required');
  if (!AUTH_TOKEN_SECRET || AUTH_TOKEN_SECRET.length < 32) {
    throw new Error('AUTH_TOKEN_SECRET must be at least 32 characters');
  }
  if (!AUTH_RESET_URL) throw new Error('AUTH_RESET_URL is required');

  const pool = new Pool({ connectionString: DATABASE_URL, max: 2 });
  const tokens = createTokenSigner({
    secret: AUTH_TOKEN_SECRET,
    issuer: process.env.AUTH_TOKEN_ISSUER ?? 'not-hard-auth',
    expiresInSeconds: Number(process.env.AUTH_TOKEN_TTL_SECONDS ?? 3600),
  });
  const auth = createAuthService({
    users: createPostgresUserStore(pool),
    tokens,
    mailer: createSesMailer({ from: AUTH_EMAIL_FROM }),
    resetUrl: (token) => `${AUTH_RESET_URL}?token=${encodeURIComponent(token)}`,
  });
  runtime = { handle: createHttpHandler(auth), tokens };
  return runtime;
}

async function route(event) {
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
  const result = await getRuntime().handle({
    method,
    url: path,
    headers: event.headers ?? {},
    body,
  });
  return response(result.status, result.body);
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

export async function authorize(event) {
  try {
    const headers = event.headers ?? {};
    const authorization = headers.authorization ?? headers.Authorization ?? '';
    const token = /^Bearer\s+(.+)$/i.exec(authorization)?.[1];
    if (!token) return { isAuthorized: false };
    getRuntime().tokens.verify(token);
    return { isAuthorized: true };
  } catch {
    return { isAuthorized: false };
  }
}
