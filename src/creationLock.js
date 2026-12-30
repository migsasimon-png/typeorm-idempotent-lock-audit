import crypto from 'node:crypto';

/**
 * Computes a keyed HMAC-SHA256 digest for a normalized identifier (e.g., username/email)
 * so lock tables never store raw PII while remaining deterministic per secret.
 */
export function computeLockDigest(identifier, secret) {
  if (!secret || typeof secret !== 'string' || secret.length < 32) {
    throw new Error('LOCK_SECRET_INVALID: secret must be at least 32 characters.');
  }
  const normalized = String(identifier || '').trim().toLowerCase();
  if (!normalized) {
    throw new Error('IDENTIFIER_REQUIRED');
  }
  return crypto.createHmac('sha256', secret).update(normalized).digest('hex');
}

export class CreationLockStore {
  constructor(secret) {
    this.secret = secret;
    this.locks = new Map();
  }

  claim(identifier, commandId) {
    const digest = computeLockDigest(identifier, this.secret);
    const existing = this.locks.get(digest);
    if (existing) {
      if (existing.commandId === commandId) {
        return { acquired: true, replayed: true, digest };
      }
      return { acquired: false, existingCommandId: existing.commandId, digest };
    }
    this.locks.set(digest, { commandId, createdAt: new Date().toISOString() });
    return { acquired: true, replayed: false, digest };
  }

  release(identifier, commandId) {
    const digest = computeLockDigest(identifier, this.secret);
    const existing = this.locks.get(digest);
    if (!existing || existing.commandId !== commandId) return false;
    return this.locks.delete(digest);
  }
}
