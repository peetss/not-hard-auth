import { randomBytes } from 'node:crypto';
import { AuthError } from './auth-error.js';
import { hashPassword, hashResetToken, verifyPassword } from './security.js';

export function createAuthService({ users, tokens, mailer, resetUrl, passwordMinLength = 8, now = Date.now }) {
  if (!users || !tokens || !mailer?.sendPasswordReset) {
    throw new Error('users, tokens, and mailer.sendPasswordReset are required');
  }

  return {
    async register({ username, email, password }) {
      const normalizedEmail = normalizeEmail(email);
      const normalizedUsername = normalizeUsername(username);
      validateCredentials(normalizedUsername, normalizedEmail, password, passwordMinLength);
      if (await users.findByEmail(normalizedEmail)) throw new AuthError('Email is already registered', 409);
      if (await users.findByUsername(normalizedUsername)) throw new AuthError('Username is already taken', 409);

      const user = await users.create({
        username: normalizedUsername,
        email: normalizedEmail,
        passwordHash: await hashPassword(password),
      });
      return publicUser(user);
    },

    async login({ email, password }) {
      const user = await users.findByEmail(normalizeEmail(email));
      if (!user || !(await verifyPassword(password ?? '', user.passwordHash))) {
        throw new AuthError('Email or password is incorrect', 401);
      }
      return { user: publicUser(user), token: tokens.sign(user.id, now()) };
    },

    async authenticate(token) {
      let claims;
      try {
        claims = tokens.verify(token, now());
      } catch {
        throw new AuthError('Bearer token is invalid or expired', 401);
      }
      const user = await users.findById(claims.sub);
      if (!user) throw new AuthError('Bearer token is invalid or expired', 401);
      return publicUser(user);
    },

    async requestPasswordReset({ email }) {
      const normalizedEmail = normalizeEmail(email);
      const user = await users.findByEmail(normalizedEmail);
      if (!user) return;

      const token = randomBytes(32).toString('base64url');
      const expiresAt = new Date(now() + 60 * 60 * 1000);
      await users.saveResetToken(user.id, hashResetToken(token), expiresAt);
      await mailer.sendPasswordReset({
        email: normalizedEmail,
        url: resetUrl(token),
        expiresAt,
      });
    },

    async resetPassword({ token, password }) {
      validatePassword(password, passwordMinLength);
      const result = await users.consumeResetToken(
        hashResetToken(token ?? ''),
        new Date(now()),
        await hashPassword(password),
      );
      if (!result) throw new AuthError('Reset token is invalid or expired', 400);
    },
  };
}

function validateCredentials(username, email, password, minLength) {
  if (!/^[a-z0-9_-]{4,20}$/.test(username)) throw new AuthError('Username must be 4-20 characters: letters, numbers, _ or -');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new AuthError('A valid email address is required');
  validatePassword(password, minLength);
}

function validatePassword(password, minLength) {
  if (typeof password !== 'string' || password.length < minLength) {
    throw new AuthError(`Password must be at least ${minLength} characters`);
  }
}

function normalizeEmail(email) {
  return typeof email === 'string' ? email.trim().toLowerCase() : '';
}

function normalizeUsername(username) {
  return typeof username === 'string' ? username.trim().toLowerCase() : '';
}

function publicUser({ id, username, email }) {
  return { id: String(id), username, email };
}
