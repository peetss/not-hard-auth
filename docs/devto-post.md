---
title: "A small auth API you can run yourself"
published: false
tags: javascript, node, opensource, webdev
---

I wanted an authentication setup that I could run with my own application and database, without making a hosted identity provider part of the architecture.

That idea became **not-hard-auth**: a small Node.js auth API for registration, password login, bearer tokens, and password reset. The point is not that authentication has no sharp edges. It is that the common flow can be small enough to understand, own, and adapt.

## Try the flow

You need Node.js 22.5 or newer. Clone the repo, install dependencies, and run:

```sh
npm install
npm run example
```

The example creates a temporary SQLite database, starts a local HTTP server, registers a user, logs in, and calls the authenticated profile endpoint. It prints the result of each step and needs no AWS account or database server.

## Keep the auth flow separate from its adapters

The auth service handles registration, login, token authentication, and password reset. Storage and email delivery sit behind small interfaces, so the same flow can use the included SQLite adapter locally or the PostgreSQL and SES adapters in the AWS example.

The included AWS deployment uses Serverless Framework, API Gateway, and Lambda. Apply the Postgres schema, configure the environment, and deploy when you are ready to try that path. You can also implement the storage contract for a database you already operate.

The current version is deliberately small. Password hashing uses Node's `scrypt`; JWTs use HS256; reset tokens are stored as hashes, expire, and can be used once. There is plenty left to add before I would call this a full identity platform, including rate limiting and email verification. It is a starting point for people who prefer to own the pieces and see how they fit together.

Repository: https://github.com/peetss/not-hard-auth

I would especially like feedback on whether the storage interface is small and clear enough to implement for another database.
