export function createPostgresUserStore(pool) {
  const toUser = (row) => row && ({
    id: row.id,
    username: row.username,
    email: row.email,
    passwordHash: row.password_hash,
  });

  return {
    async findByEmail(email) {
      const result = await pool.query('SELECT * FROM users WHERE email = $1', [email]);
      return toUser(result.rows[0]) ?? null;
    },
    async findByUsername(username) {
      const result = await pool.query('SELECT * FROM users WHERE username = $1', [username]);
      return toUser(result.rows[0]) ?? null;
    },
    async findById(id) {
      const result = await pool.query('SELECT * FROM users WHERE id = $1', [id]);
      return toUser(result.rows[0]) ?? null;
    },
    async create({ username, email, passwordHash }) {
      const result = await pool.query(
        `INSERT INTO users (username, email, password_hash)
         VALUES ($1, $2, $3)
         RETURNING id, username, email, password_hash`,
        [username, email, passwordHash],
      );
      return toUser(result.rows[0]);
    },
    async saveResetToken(userId, tokenHash, expiresAt) {
      await pool.query(
        'UPDATE users SET reset_token_hash = $1, reset_expires_at = $2 WHERE id = $3',
        [tokenHash, expiresAt, userId],
      );
    },
    async consumeResetToken(tokenHash, now, passwordHash) {
      const result = await pool.query(
        `UPDATE users
         SET password_hash = $1, reset_token_hash = NULL, reset_expires_at = NULL
         WHERE reset_token_hash = $2 AND reset_expires_at > $3`,
        [passwordHash, tokenHash, now],
      );
      return result.rowCount === 1;
    },
  };
}
