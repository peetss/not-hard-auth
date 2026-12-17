import { AuthError } from './auth-error.js';

export function createHttpHandler(auth) {
  return async function handle(request) {
    const url = new URL(request.url, 'http://localhost');
    const body = request.body ?? {};

    try {
      if (request.method === 'POST' && url.pathname === '/auth/register') {
        return json(201, { user: await auth.register(body) });
      }
      if (request.method === 'POST' && url.pathname === '/auth/login') {
        return json(200, await auth.login(body));
      }
      if (request.method === 'GET' && url.pathname === '/auth/me') {
        const token = bearer(request.headers?.authorization);
        return json(200, { user: await auth.authenticate(token) });
      }
      if (request.method === 'POST' && url.pathname === '/auth/password/reset-request') {
        await auth.requestPasswordReset(body);
        return json(202, { message: 'If that account exists, a reset link has been sent.' });
      }
      if (request.method === 'POST' && url.pathname === '/auth/password/reset') {
        await auth.resetPassword(body);
        return json(200, { message: 'Password updated.' });
      }
      return json(404, { error: 'Not found' });
    } catch (error) {
      if (error instanceof AuthError) return json(error.statusCode, { error: error.message });
      if (error.code === '23505') return json(409, { error: 'Email or username is already in use' });
      console.error('Authentication request failed:', error);
      return json(500, { error: 'Internal server error' });
    }
  };
}

function bearer(value = '') {
  const match = /^Bearer\s+(.+)$/i.exec(value);
  if (!match) throw new AuthError('Bearer token required', 401);
  return match[1];
}

function json(status, body) {
  return { status, headers: { 'content-type': 'application/json' }, body };
}
