import { randomBytes } from 'node:crypto';
import { openSync, closeSync, writeSync } from 'node:fs';
import { resolve } from 'node:path';

const command = process.argv[2];

if (command === 'init') {
  const envPath = resolve(process.cwd(), '.env');
  const contents = [
    `AUTH_TOKEN_SECRET=${randomBytes(48).toString('base64url')}`,
    'AUTH_RESET_URL=http://localhost:3000/reset-password',
    'AUTH_EMAIL_FROM=accounts@example.com',
    'AUTH_SES_IDENTITY_ARN=arn:aws:ses:us-east-1:123456789012:identity/accounts@example.com',
    'DATABASE_URL=postgres://user:password@host:5432/database?sslmode=require',
    '',
  ].join('\n');

  let fd;
  try {
    fd = openSync(envPath, 'wx', 0o600);
    writeSync(fd, contents);
    console.log('Created .env with a new auth token secret. Keep this file private.');
  } catch (error) {
    if (error.code === 'EEXIST') {
      console.error('.env already exists; it was left unchanged.');
      process.exitCode = 1;
    } else {
      throw error;
    }
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
} else {
  console.log('Usage: npm run init');
}
