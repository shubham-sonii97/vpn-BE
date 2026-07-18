import { db } from '../db/pool.js';

// Upsert the user (by Google Play id) and their device, refreshing last_seen.
// Returns the internal user id.
export async function ensureUserAndDevice(googlePlayId, deviceId) {
  const [rows] = await db.query('SELECT id FROM users WHERE google_play_id=?', [googlePlayId]);
  let userId;
  if (rows.length === 0) {
    const [r] = await db.query('INSERT INTO users (google_play_id) VALUES (?)', [googlePlayId]);
    userId = r.insertId;
  } else {
    userId = rows[0].id;
  }

  await db.query(
    'INSERT IGNORE INTO devices (user_id, device_id, last_seen) VALUES (?,?,NOW())',
    [userId, deviceId]
  );
  await db.query(
    'UPDATE devices SET last_seen=NOW() WHERE user_id=? AND device_id=?',
    [userId, deviceId]
  );
  return userId;
}
