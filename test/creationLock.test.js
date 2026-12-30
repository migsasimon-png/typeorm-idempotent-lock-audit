import test from 'node:test';
import assert from 'node:assert/strict';
import { CreationLockStore, computeLockDigest } from '../src/creationLock.js';
import { verifyPasswordState } from '../src/authStateGuard.js';

const SECRET = 'a'.repeat(64);

test('permits one concurrent claim per case-insensitive identifier without storing PII', () => {
  const store = new CreationLockStore(SECRET);
  const first = store.claim('User@Example.com', 'cmd-1');
  const dup = store.claim('user@example.com', 'cmd-2');
  const replay = store.claim('user@example.com', 'cmd-1');

  assert.equal(first.acquired, true);
  assert.equal(first.replayed, false);
  assert.equal(dup.acquired, false);
  assert.equal(dup.existingCommandId, 'cmd-1');
  assert.equal(replay.acquired, true);
  assert.equal(replay.replayed, true);
  assert.equal(store.release('user@example.com', 'cmd-2'), false);
  assert.equal(store.release('user@example.com', 'cmd-1'), true);
});

test('refuses weak or missing lock secrets', () => {
  assert.throws(() => computeLockDigest('user@example.com', 'short'), /LOCK_SECRET_INVALID/);
});

test('verifyPasswordState fails closed on missing identity or lookup errors', async () => {
  const missingId = await verifyPasswordState({ localUserId: null, loadUser: async () => ({ mustChangePassword: false }) });
  assert.equal(missingId.ok, false);
  assert.equal(missingId.status, 503);

  const dbError = await verifyPasswordState({
    localUserId: 'u-1',
    loadUser: async () => { throw new Error('DB down'); },
  });
  assert.equal(dbError.ok, false);
  assert.equal(dbError.errorCode, 'PASSWORD_STATE_UNAVAILABLE');

  const valid = await verifyPasswordState({ localUserId: 'u-1', loadUser: async () => ({ mustChangePassword: true }) });
  assert.deepEqual(valid, { ok: true, mustChangePassword: true });
});
