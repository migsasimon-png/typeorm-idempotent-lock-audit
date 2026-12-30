# Idempotent Creation Lock & Fail-Closed Audit Pattern

A lightweight, runnable demonstration of three backend reliability patterns used in enterprise user-provisioning pipelines:

1. **HMAC-SHA256 Keyed Creation Locks (`src/creationLock.js`):** Prevents duplicate concurrent user creation requests without storing plaintext usernames/emails in the lock table, and refuses silent lock bypass if the HMAC secret is rotated or missing.
2. **Fail-Closed Auth State Guard (`src/authStateGuard.js`):** Ensures missing identity or unavailable password-state lookups return `503 PASSWORD_STATE_UNAVAILABLE` rather than allowing access by default.
3. **Immutable Audit Trail (`src/auditLog.js`):** Appends structured `CREATE` / `FAILED` / `RELEASE` records tied to `commandId` and `actorId`.

## Run Tests
```bash
node --test test/*.test.js
```
