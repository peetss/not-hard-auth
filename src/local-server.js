import { createServer } from 'node:http';
import { DatabaseSync } from 'node:sqlite';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { createAuthService } from './auth-service.js';
import { createHttpHandler } from './http-handler.js';
import { createSqliteUserStore } from './sqlite-user-store.js';
import { createTokenSigner } from './security.js';

export function createLocalServer(handle) {
  return createServer(async (request, response) => {
    let body = {};
    try {
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      if (chunks.length) body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    } catch {
      response.writeHead(400, { 'content-type': 'application/json' });
      response.end(JSON.stringify({ error: 'Request body must be valid JSON' }));
      return;
    }

    const result = await handle({
      method: request.method,
      url: request.url,
      headers: request.headers,
      body,
    });
    response.writeHead(result.status, result.headers);
    response.end(JSON.stringify(result.body));
  });
}

export function createLocalRuntime({
  databasePath = './auth.sqlite',
  secret,
  resetBaseUrl = 'http://localhost:3000/reset-password',
  mailer = {
    async sendPasswordReset({ email, url }) {
      console.log(`Development reset link for ${email}: ${url}`);
    },
  },
}) {
  if (!secret || secret.length < 32) {
    throw new Error('Set AUTH_TOKEN_SECRET to a random value of at least 32 characters');
  }
  const database = new DatabaseSync(databasePath);
  const auth = createAuthService({
    users: createSqliteUserStore(database),
    tokens: createTokenSigner({ secret }),
    mailer,
    resetUrl: (token) => `${resetBaseUrl}?token=${encodeURIComponent(token)}`,
  });
  return { database, server: createLocalServer(createHttpHandler(auth)) };
}

export function startLocalServerFromEnv(env = process.env, log = console.log) {
  const runtime = createLocalRuntime({
    databasePath: env.AUTH_SQLITE_PATH ?? './auth.sqlite',
    secret: env.AUTH_TOKEN_SECRET,
    resetBaseUrl: env.AUTH_RESET_URL ?? 'http://localhost:3000/reset-password',
  });
  const port = Number(env.PORT ?? 3000);
  runtime.server.listen(port, () => {
    log(`not-hard-auth listening on http://localhost:${port}`);
  });
  return runtime;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  startLocalServerFromEnv();
}
