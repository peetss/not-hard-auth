export function createSqliteUserStore(database) {
  database.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY,
      username TEXT NOT NULL UNIQUE,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      reset_token_hash TEXT,
      reset_expires_at TEXT
    );
  `);

  const toUser = (row) => row && ({
    id: row.id,
    username: row.username,
    email: row.email,
    passwordHash: row.password_hash,
  });

  return {
    async findByEmail(email) {
      return toUser(database.prepare('SELECT * FROM users WHERE email = ?').get(email));
    },
    async findByUsername(username) {
      return toUser(database.prepare('SELECT * FROM users WHERE username = ?').get(username));
    },
    async findById(id) {
      return toUser(database.prepare('SELECT * FROM users WHERE id = ?').get(id));
    },
    async create({ username, email, passwordHash }) {
      const result = database.prepare(
        'INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)'
      ).run(username, email, passwordHash);
      return toUser(database.prepare('SELECT * FROM users WHERE id = ?').get(result.lastInsertRowid));
    },
    async saveResetToken(userId, tokenHash, expiresAt) {
      database.prepare(
        'UPDATE users SET reset_token_hash = ?, reset_expires_at = ? WHERE id = ?'
      ).run(tokenHash, expiresAt.toISOString(), userId);
    },
    async consumeResetToken(tokenHash, now, passwordHash) {
      const result = database.prepare(`
        UPDATE users
        SET password_hash = ?, reset_token_hash = NULL, reset_expires_at = NULL
        WHERE reset_token_hash = ? AND reset_expires_at > ?
      `).run(passwordHash, tokenHash, now.toISOString());
      return result.changes === 1;
    },
  };
}
