import assert from 'node:assert/strict';
import test from 'node:test';
import { createPostgresUserStore } from '../src/postgres-user-store.js';

test('maps Postgres rows and passes parameters for user lookups and creation', async () => {
  const calls = [];
  const pool = {
    async query(sql, values) {
      calls.push({ sql, values });
      if (sql.startsWith('INSERT')) {
        return { rows: [{ id: '7', username: 'demo', email: 'demo@example.com', password_hash: 'hash' }] };
      }
      return { rows: [{ id: '7', username: 'demo', email: 'demo@example.com', password_hash: 'hash' }] };
    },
  };
  const store = createPostgresUserStore(pool);

  assert.deepEqual(await store.findByEmail('demo@example.com'), {
    id: '7', username: 'demo', email: 'demo@example.com', passwordHash: 'hash',
  });
  assert.equal((await store.findByUsername('demo')).id, '7');
  assert.equal((await store.findById('7')).id, '7');
  assert.equal((await store.create({ username: 'demo', email: 'demo@example.com', passwordHash: 'hash' })).id, '7');
  assert.deepEqual(calls.slice(0, 3).map(({ values }) => values), [
    ['demo@example.com'], ['demo'], ['7'],
  ]);
  assert.deepEqual(calls[3].values, ['demo', 'demo@example.com', 'hash']);
});

test('persists reset tokens and consumes them with an expiry condition', async () => {
  const calls = [];
  const pool = {
    async query(sql, values) {
      calls.push({ sql, values });
      return { rowCount: sql.startsWith('UPDATE users\n         SET') ? 1 : undefined };
    },
  };
  const store = createPostgresUserStore(pool);
  const expiresAt = new Date('2026-01-01T01:00:00Z');
  const now = new Date('2026-01-01T00:30:00Z');

  await store.saveResetToken('7', 'token-hash', expiresAt);
  assert.equal(await store.consumeResetToken('token-hash', now, 'new-hash'), true);
  assert.match(calls[1].sql, /reset_expires_at > \$3/);
  assert.deepEqual(calls[0].values, ['token-hash', expiresAt, '7']);
  assert.deepEqual(calls[1].values, ['new-hash', 'token-hash', now]);
});

test('returns null for a missing user and false when no reset token matches', async () => {
  const store = createPostgresUserStore({
    async query(sql) {
      return sql.startsWith('UPDATE') ? { rowCount: 0 } : { rows: [] };
    },
  });
  assert.equal(await store.findById('missing'), null);
  assert.equal(await store.consumeResetToken('missing', new Date(), 'hash'), false);
});
