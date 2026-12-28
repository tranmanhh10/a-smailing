import { sessionLife } from '../auth/sessions.mjs';
import { sha, token } from '../auth/secrets.mjs';

const accountQuery = 'SELECT a.*,m.role FROM accounts a JOIN memberships m ON m.user_id=a.id';

export { sessionLife };
export const find = (db, id) => id ?
  db.prepare(accountQuery + ' WHERE a.id=? OR a.email=?').bind(id, id).first() : null;
export const session = (db, key) => key ?
  db.prepare(accountQuery + ' JOIN sessions s ON s.account_id=a.id WHERE s.token_hash=? AND s.expires_at>?')
    .bind(key, Date.now()).first() : null;

export async function grant(tx, id) {
  const raw = token(), now = Date.now();
  await tx.prepare('DELETE FROM sessions WHERE expires_at<=?').bind(now).run();
  await tx.prepare('INSERT INTO sessions VALUES (?,?,?)').bind(sha(raw), id, now + sessionLife).run();
  await tx.prepare(`DELETE FROM sessions WHERE token_hash IN
    (SELECT token_hash FROM sessions WHERE account_id=? ORDER BY rowid DESC LIMIT -1 OFFSET 12)`).bind(id).run();
  return raw;
}

// The limit is committed before checking a credential, so a restart cannot restore attempts.
export async function allow(turso, scope, max, duration) {
  const now = Date.now();
  return turso.transaction(async tx => {
    await tx.prepare('DELETE FROM verification_limits WHERE expires_at<=?').bind(now).run();
    const row = await tx.prepare('SELECT attempts FROM verification_limits WHERE scope=?').bind(scope).first();
    if (row) {
      if (row.attempts >= max) return false;
      await tx.prepare('UPDATE verification_limits SET attempts=attempts+1 WHERE scope=?').bind(scope).run();
    } else {
      const count = await tx.prepare('SELECT COUNT(*) AS n FROM verification_limits').first('n');
      if (count >= 2048) return false;
      await tx.prepare('INSERT INTO verification_limits VALUES (?,?,?)').bind(scope, 1, now + duration).run();
    }
    return true;
  });
}
