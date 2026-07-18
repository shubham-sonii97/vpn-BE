import { ensureServerRow } from '../services/serverService.js';

export async function ensureServer(_req, res, next) {
  try {
    await ensureServerRow();
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
}
