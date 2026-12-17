import assert from 'node:assert/strict';
import test from 'node:test';
import { SendEmailCommand } from '@aws-sdk/client-ses';
import { createSesMailer } from '../src/aws-mailer.js';

test('sends a password reset email with the configured sender and expiry', async () => {
  let command;
  const mailer = createSesMailer({
    from: 'accounts@example.com',
    client: { async send(value) { command = value; } },
  });
  const expiresAt = new Date('2026-01-01T01:00:00Z');

  await mailer.sendPasswordReset({
    email: 'user@example.com',
    url: 'https://app.example/reset?token=abc',
    expiresAt,
  });

  assert.ok(command instanceof SendEmailCommand);
  assert.deepEqual(command.input.Destination.ToAddresses, ['user@example.com']);
  assert.equal(command.input.Source, 'accounts@example.com');
  assert.match(command.input.Message.Body.Text.Data, /2026-01-01T01:00:00.000Z/);
});

test('requires a configured sender', () => {
  assert.throws(() => createSesMailer({}), /verified AUTH_EMAIL_FROM/);
});
