/**
 * Fail-closed check for forced password-change enforcement.
 * Never defaults an unknown or unreachable state to "allowed".
 */
export async function verifyPasswordState({ localUserId, loadUser }) {
  if (!localUserId) {
    return { ok: false, status: 503, errorCode: 'PASSWORD_STATE_UNAVAILABLE' };
  }
  try {
    const user = await loadUser(localUserId);
    if (!user || typeof user.mustChangePassword !== 'boolean') {
      return { ok: false, status: 503, errorCode: 'PASSWORD_STATE_UNAVAILABLE' };
    }
    return { ok: true, mustChangePassword: user.mustChangePassword };
  } catch {
    return { ok: false, status: 503, errorCode: 'PASSWORD_STATE_UNAVAILABLE' };
  }
}
