import { db } from '../db/pool.js';

export async function healthz(_req, res) {
  try {
    await db.query('SELECT 1');
    res.json({ ok: true });
  } catch {
    res.status(500).json({ ok: false });
  }
}
