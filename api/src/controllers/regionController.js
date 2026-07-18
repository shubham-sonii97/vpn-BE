import { db } from '../db/pool.js';
import { config } from '../config/env.js';

export async function listRegions(_req, res, next) {
  try {
    const [rows] = await db.query('SELECT code,name FROM regions WHERE code=?', [config.regionCode]);
    res.json(rows);
  } catch (e) {
    next(e);
  }
}
