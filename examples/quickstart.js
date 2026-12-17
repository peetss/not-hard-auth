import { randomBytes } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { createAuthService } from '../src/auth-service.js';
import { createHttpHandler } from '../src/http-handler.js';
import { createLocalServer } from '../src/local-server.js';
import { createSqliteUserStore } from '../src/sqlite-user-store.js';
import { createTokenSigner } from '../src/security.js';

const database = new DatabaseSync(':memory:');
const auth = createAuthService({
  users: createSqliteUserStore(database),
  tokens: createTokenSigner({ secret: randomBytes(48).toString('base64url') }),
  mailer: { async sendPasswordReset() {} },
  resetUrl: (token) => `http://localhost/reset?token=${encodeURIComponent(token)}`,
});
const server = createLocalServer(createHttpHandler(auth));
let baseUrl;

try {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  baseUrl = `http://127.0.0.1:${server.address().port}`;

  const registration = await request('/auth/register', {
    username: 'demo_user',
    email: 'demo@example.com',
    password: 'correct horse battery staple',
  });
  const login = await request('/auth/login', {
    email: 'demo@example.com',
    password: 'correct horse battery staple',
  });
  const profile = await fetch(`${baseUrl}/auth/me`, {
    headers: { authorization: `Bearer ${login.token}` },
  }).then((response) => response.json());

  console.log(`Registered: ${registration.user.username}`);
  console.log(`Logged in: ${Boolean(login.token)}`);
  console.log(`Authenticated profile: ${profile.user.username}`);
} finally {
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  database.close();
}

async function request(path, body) {
  const response = await fetch(`${baseUrl}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error ?? `Request failed (${response.status})`);
  return result;
}
