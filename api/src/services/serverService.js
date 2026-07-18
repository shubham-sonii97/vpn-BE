import { readFile } from 'fs/promises';
import { db } from '../db/pool.js';
import { config } from '../config/env.js';

// Insert or update the single server row for the configured region, reading the
// server public key from disk.
export async function ensureServerRow() {
  const [[region]] = await db.query('SELECT id FROM regions WHERE code=?', [config.regionCode]);
  if (!region || !region.id) {
    throw new Error(`Region ${config.regionCode} missing. Seed regions first.`);
  }

  const serverPublicKey = (await readFile(config.server.publicKeyFile, 'utf8')).trim();

  const [rows] = await db.query('SELECT id FROM servers WHERE region_id=? LIMIT 1', [region.id]);
  if (rows.length === 0) {
    await db.query(
      `INSERT INTO servers (region_id, public_ip, server_public_key, wg_interface, sidecar_base_url, sidecar_secret, next_ip_last_octet, is_active)
       VALUES (?,?,?,?,?,?,?,1)`,
      [
        region.id,
        config.server.publicIp,
        serverPublicKey,
        config.server.wgInterface,
        config.sidecar.baseUrl,
        config.sidecar.secret,
        10,
      ]
    );
  } else {
    await db.query(
      `UPDATE servers SET public_ip=?, server_public_key=?, wg_interface=?, sidecar_base_url=?, sidecar_secret=? WHERE id=?`,
      [
        config.server.publicIp,
        serverPublicKey,
        config.server.wgInterface,
        config.sidecar.baseUrl,
        config.sidecar.secret,
        rows[0].id,
      ]
    );
  }
}
