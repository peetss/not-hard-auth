import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import test from 'node:test';

const cliPath = resolve('src/cli.js');

test('init creates a random secret and leaves an existing env file untouched', () => {
  const cwd = mkdtempSync(join(tmpdir(), 'not-hard-auth-'));
  try {
    const first = spawnSync(process.execPath, [cliPath, 'init'], { cwd, encoding: 'utf8' });
    const envFile = join(cwd, '.env');
    const contents = readFileSync(envFile, 'utf8');
    const secret = /^AUTH_TOKEN_SECRET=(.+)$/m.exec(contents)?.[1];
    assert.equal(first.status, 0);
    assert.ok(secret);
    assert.ok(Buffer.from(secret, 'base64url').length >= 32);

    const second = spawnSync(process.execPath, [cliPath, 'init'], { cwd, encoding: 'utf8' });
    assert.equal(second.status, 1);
    assert.match(second.stderr, /already exists/);
    assert.equal(readFileSync(envFile, 'utf8'), contents);
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});

test('prints usage for an unsupported command', () => {
  const result = spawnSync(process.execPath, [cliPath, 'other'], { encoding: 'utf8' });
  assert.equal(result.status, 0);
  assert.match(result.stdout, /Usage: npm run init/);
});
