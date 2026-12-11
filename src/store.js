// Everything the site keeps in D1: registered credentials and browser sessions.
// Times are milliseconds since 1970. Every query ignores rows that have expired.

const HOUR = 60 * 60 * 1000

/** How long a credential is kept after it was registered or last used. */
export const CREDENTIAL_LIFETIME = 24 * HOUR

/** How long a session lasts after it was created or signed in. */
export const SESSION_LIFETIME = 24 * HOUR

// The two kinds of unfinished ceremony a session can hold, and the columns each one lives in.
const PENDING_COLUMNS = {
  registration: { value: 'reg_pending', expires: 'reg_expires_at' },
  authentication: { value: 'auth_pending', expires: 'auth_expires_at' },
}

/** The signed-in username of a live session ({ username: null } if nobody is), or null if there is no such session. */
export function findSession(db, sessionKey, now) {
  return db
    .prepare('SELECT username FROM sessions WHERE id = ?1 AND expires_at > ?2')
    .bind(sessionKey, now)
    .first()
}

/** Remember an unfinished ceremony, creating the session if it does not exist yet. */
export async function savePending(db, sessionKey, kind, pending, pendingExpiresAt, now) {
  const column = PENDING_COLUMNS[kind]
  await db
    .prepare(
      `INSERT INTO sessions (id, ${column.value}, ${column.expires}, expires_at) VALUES (?1, ?2, ?3, ?4)
       ON CONFLICT (id) DO UPDATE SET ${column.value} = excluded.${column.value}, ${column.expires} = excluded.${column.expires}`
    )
    .bind(sessionKey, JSON.stringify(pending), pendingExpiresAt, now + SESSION_LIFETIME)
    .run()
}

/**
 * Fetch an unfinished ceremony and forget it in the same transaction, so that a challenge can be
 * answered once only. Returns null if there is none or it has expired.
 */
export async function takePending(db, sessionKey, kind, now) {
  const column = PENDING_COLUMNS[kind]
  const [read] = await db.batch([
    db
      .prepare(
        `SELECT ${column.value} AS pending, ${column.expires} AS pending_expires_at
         FROM sessions WHERE id = ?1 AND expires_at > ?2`
      )
      .bind(sessionKey, now),
    db
      .prepare(`UPDATE sessions SET ${column.value} = NULL, ${column.expires} = NULL WHERE id = ?1`)
      .bind(sessionKey),
  ])
  const row = read.results[0]
  if (!row || !row.pending || row.pending_expires_at <= now) return null
  return JSON.parse(row.pending)
}

export async function deleteSession(db, sessionKey) {
  await db.prepare('DELETE FROM sessions WHERE id = ?1').bind(sessionKey).run()
}

/** A user's live credentials on this hostname, oldest first. */
export async function listCredentials(db, rpId, username, now) {
  const { results } = await db
    .prepare(
      'SELECT * FROM credentials WHERE rp_id = ?1 AND username = ?2 AND expires_at > ?3 ORDER BY created_at, id'
    )
    .bind(rpId, username, now)
    .all()
  return results
}

export function findCredential(db, rpId, credentialId, now) {
  return db
    .prepare('SELECT * FROM credentials WHERE id = ?1 AND rp_id = ?2 AND expires_at > ?3')
    .bind(credentialId, rpId, now)
    .first()
}

/** Store a new credential. Returns false if that credential ID is already registered. */
export async function insertCredential(db, credential, now) {
  try {
    await db.batch([
      // An expired row that has not been cleaned up yet must not block the ID from being reused.
      db
        .prepare('DELETE FROM credentials WHERE id = ?1 AND expires_at <= ?2')
        .bind(credential.id, now),
      db
        .prepare(
          `INSERT INTO credentials (id, rp_id, username, public_key, key_type, algorithm, sign_count,
             transports, discoverable, device_type, backed_up, aaguid, format, created_at, expires_at)
           VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)`
        )
        .bind(
          credential.id,
          credential.rpId,
          credential.username,
          credential.publicKey,
          credential.keyType,
          credential.algorithm,
          credential.signCount,
          credential.transports ? JSON.stringify(credential.transports) : null,
          credential.discoverable === null ? null : credential.discoverable ? 1 : 0,
          credential.deviceType,
          credential.backedUp ? 1 : 0,
          credential.aaguid,
          credential.format,
          now,
          now + CREDENTIAL_LIFETIME
        ),
    ])
    return true
  } catch (err) {
    if (String(err && err.message).includes('UNIQUE constraint failed')) return false
    throw err
  }
}

/**
 * Record a successful sign-in: update the credential's counter, give it a fresh lifetime, and
 * replace the browser's session with a new, signed-in one.
 */
export async function recordSignIn(db, { credentialId, signCount, username, oldSessionKey, newSessionKey }, now) {
  await db.batch([
    db
      .prepare('UPDATE credentials SET sign_count = ?1, expires_at = ?2 WHERE id = ?3')
      .bind(signCount, now + CREDENTIAL_LIFETIME, credentialId),
    db.prepare('DELETE FROM sessions WHERE id = ?1').bind(oldSessionKey),
    db
      .prepare('INSERT INTO sessions (id, username, expires_at) VALUES (?1, ?2, ?3)')
      .bind(newSessionKey, username, now + SESSION_LIFETIME),
  ])
}

/** Delete one of a user's own credentials. Returns whether anything was deleted. */
export async function deleteCredential(db, rpId, username, credentialId) {
  const result = await db
    .prepare('DELETE FROM credentials WHERE id = ?1 AND rp_id = ?2 AND username = ?3')
    .bind(credentialId, rpId, username)
    .run()
  return result.meta.changes > 0
}

/** Remove everything that has expired. Run on a schedule; see wrangler.jsonc. */
export async function deleteExpired(db, now) {
  await db.batch([
    db.prepare('DELETE FROM credentials WHERE expires_at <= ?1').bind(now),
    db.prepare('DELETE FROM sessions WHERE expires_at <= ?1').bind(now),
  ])
}
