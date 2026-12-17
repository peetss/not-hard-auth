import {
  createHash,
  createHmac,
  randomBytes,
  scrypt as scryptCallback,
  timingSafeEqual,
} from 'node:crypto';
import { promisify } from 'node:util';

const scrypt = promisify(scryptCallback);
const TOKEN_VERSION = 's1';

export async function hashPassword(password) {
  const salt = randomBytes(16);
  const derivedKey = await scrypt(password, salt, 64);
  return `${TOKEN_VERSION}$${salt.toString('base64url')}$${derivedKey.toString('base64url')}`;
}

export async function verifyPassword(password, encoded) {
  const [version, saltText, keyText] = encoded.split('$');
  if (version !== TOKEN_VERSION || !saltText || !keyText) return false;

  const expected = Buffer.from(keyText, 'base64url');
  const actual = await scrypt(password, Buffer.from(saltText, 'base64url'), expected.length);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export function hashResetToken(token) {
  return createHash('sha256').update(token).digest('hex');
}

export function createTokenSigner({ secret, issuer = 'not-hard-auth', expiresInSeconds = 3600 }) {
  if (!secret || secret.length < 32) throw new Error('Token secret must be at least 32 characters');

  return {
    sign(subject, now = Date.now()) {
      const header = encode({ alg: 'HS256', typ: 'JWT' });
      const payload = encode({
        sub: String(subject),
        iss: issuer,
        iat: Math.floor(now / 1000),
        exp: Math.floor(now / 1000) + expiresInSeconds,
      });
      const data = `${header}.${payload}`;
      return `${data}.${signature(data, secret)}`;
    },

    verify(token, now = Date.now()) {
      const [header, payload, suppliedSignature, extra] = token.split('.');
      if (!header || !payload || !suppliedSignature || extra) throw new Error('Invalid token');

      const data = `${header}.${payload}`;
      const expected = Buffer.from(signature(data, secret));
      const supplied = Buffer.from(suppliedSignature);
      if (expected.length !== supplied.length || !timingSafeEqual(expected, supplied)) {
        throw new Error('Invalid token');
      }

      const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
      if (claims.iss !== issuer || typeof claims.sub !== 'string' || claims.exp <= Math.floor(now / 1000)) {
        throw new Error('Invalid or expired token');
      }
      return claims;
    },
  };
}

function encode(value) {
  return Buffer.from(JSON.stringify(value)).toString('base64url');
}

function signature(data, secret) {
  return createHmac('sha256', secret).update(data).digest('base64url');
}
