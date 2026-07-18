import { db } from '../db/pool.js';

// Simple allocator: 10.7.1.X, X advances using servers.next_ip_last_octet.
//
// Runs on a single dedicated connection inside one transaction so the
// SELECT ... FOR UPDATE row lock and the UPDATE share the same session —
// otherwise (on a pool) they could land on different connections and two
// concurrent starts could be handed the same IP.
export async function allocateIp(serverId) {
  const conn = await db.getConnection();
  try {
    await conn.beginTransaction();
    const [[srv]] = await conn.query(
      'SELECT next_ip_last_octet FROM servers WHERE id=? FOR UPDATE',
      [serverId]
    );
    let next = srv?.next_ip_last_octet || 10;
    if (next >= 250) next = 10; // wrap
    const ip = `10.7.1.${next}`;
    await conn.query('UPDATE servers SET next_ip_last_octet=? WHERE id=?', [next + 1, serverId]);
    await conn.commit();
    return ip;
  } catch (e) {
    await conn.rollback();
    throw e;
  } finally {
    conn.release();
  }
}
