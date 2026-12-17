# not-hard-auth

[![CI](https://github.com/peetss/not-hard-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/peetss/not-hard-auth/actions/workflows/ci.yml)

`not-hard-auth` is a small, self-hosted auth API for applications that want to manage their own users and credentials. It provides registration, password login, signed bearer tokens, and password reset. The auth flows are separate from the database, HTTP runtime, and email provider, so those parts can be replaced.

Included examples are SQLite and a local HTTP server for development, plus PostgreSQL, AWS Lambda/API Gateway, and SES adapters for AWS.

## Use Locally

Requires Node.js 22.5 or newer.

Run the complete registration, login, and authenticated-profile example with one command:

```sh
npm install
npm run example
```

The example starts a temporary local HTTP server backed by in-memory SQLite and prints each successful step.

To start the API for manual use, initialize its local config, run the tests, and start the server:

```sh
npm run init
npm test
npm start
```

`npm run init` creates a git-ignored `.env` with a random token secret. It will not overwrite an existing file. The local server creates `auth.sqlite`; reset links are printed in the terminal.

Routes:

- `POST /auth/register` with `{ "username", "email", "password" }`
- `POST /auth/login` with `{ "email", "password" }`
- `GET /auth/me` with `Authorization: Bearer <token>`
- `POST /auth/password/reset-request` with `{ "email" }`
- `POST /auth/password/reset` with `{ "token", "password" }`

## Storage Backend Contract

The auth service in `src/auth-service.js` uses a storage adapter to read and write user records. To add a storage backend, implement this contract and pass the resulting object as `users` to `createAuthService`. This is a JavaScript contract rather than a compile-time TypeScript interface.

```ts
type UserId = string | number;

type AuthUser = {
  id: UserId;
  username: string;
  email: string;
  passwordHash: string;
};

interface UserStore {
  findByEmail(email: string): Promise<AuthUser | null>;
  findByUsername(username: string): Promise<AuthUser | null>;
  findById(id: UserId): Promise<AuthUser | null>;
  create(input: {
    username: string;
    email: string;
    passwordHash: string;
  }): Promise<AuthUser>;
  saveResetToken(userId: UserId, tokenHash: string, expiresAt: Date): Promise<void>;
  consumeResetToken(
    tokenHash: string,
    now: Date,
    newPasswordHash: string
  ): Promise<boolean>;
}
```

`consumeResetToken` must atomically match the token hash, check that it is still valid, update the password hash, clear the reset-token fields, and return whether one user was updated. This prevents expired or reused tokens from changing a password.

The included storage adapters are `src/sqlite-user-store.js` and `src/postgres-user-store.js`.

1. Implement every `UserStore` method above using your database.
2. Add a schema or migration for the user and reset-token fields.
3. Make `consumeResetToken` a single conditional update or transaction so expiry checking and token consumption cannot race.
4. Pass the adapter to `createAuthService`:

   ```js
   const auth = createAuthService({
     users: myUserStore,
     tokens,
     mailer,
     resetUrl,
   });
   ```

The rest of the auth workflows do not need database-specific changes. SQLite and PostgreSQL are examples of the same `UserStore` contract. Password hashing currently uses Node.js `scrypt`; token signing and reset email are configured separately from the storage adapter.

## Deploy to AWS

The AWS example uses Serverless Framework v4, Lambda, API Gateway HTTP API, PostgreSQL, and SES. You need AWS credentials, a reachable PostgreSQL database, a verified SES sender, and Serverless Framework sign-in or an access key.

1. Install dependencies and create the environment file:

   ```sh
   npm install
   npm run init
   ```

2. Apply `schema.postgres.sql` to the target database.
3. Edit `.env`: set `DATABASE_URL`, `AUTH_RESET_URL`, `AUTH_EMAIL_FROM`, and `AUTH_SES_IDENTITY_ARN`. The generated values for these settings are examples. Keep the generated `AUTH_TOKEN_SECRET` private and stable.
4. Sign in to Serverless and deploy:

   ```sh
   npx serverless login
   npm run deploy -- --region us-east-1
   ```

For CI, configure `SERVERLESS_ACCESS_KEY` or `SERVERLESS_LICENSE_KEY` and AWS credentials instead of interactive sign-in. If PostgreSQL is private RDS, add its VPC security groups and subnets under `provider.vpc` in `serverless.yml`. `npm run remove` removes the Serverless stack; it does not remove the database.

## License

MIT. See [LICENSE](LICENSE).
