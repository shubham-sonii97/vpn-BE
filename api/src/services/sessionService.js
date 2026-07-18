import dayjs from 'dayjs';
import { db } from '../db/pool.js';
import { config } from '../config/env.js';
import { allocateIp } from './ipAllocator.js';
import { generateKeypair, addPeer, removePeer } from './sidecarClient.js';

function buildClientConfig({ clientPrivateKey, peerIp, server }) {
  return [
    '[Interface]',
    `PrivateKey = ${clientPrivateKey}`,
    `Address = ${peerIp}/32`,
    'DNS = 1.1.1.1, 8.8.8.8',
    '',
    '[Peer]',
    `PublicKey = ${server.server_public_key}`,
    'AllowedIPs = 0.0.0.0/0, ::/0',
    `Endpoint = ${server.public_ip}:${config.server.wgEndpointPort}`,
    'PersistentKeepalive = 25',
  ].join('\n');
}

// Create keys via the sidecar, add the peer, persist peer + session, and
// return the client-importable WireGuard config.
export async function startSession({ userId, deviceId }) {
  const [[server]] = await db.query(
    'SELECT * FROM servers WHERE is_active=1 ORDER BY id LIMIT 1'
  );
  if (!server) {
    const err = new Error('No server available');
    err.statusCode = 400;
    throw err;
  }

  const { privateKey: clientPrivateKey, publicKey: clientPublicKey } =
    await generateKeypair(server.sidecar_base_url, config.sidecar.secret);

  const peerIp = await allocateIp(server.id);

  await addPeer(server.sidecar_base_url, server.sidecar_secret, {
    peerPublicKey: clientPublicKey,
    peerIp,
  });

  const [r1] = await db.query(
    `INSERT INTO wg_peers (server_id,user_id,device_id,peer_private_key,peer_public_key,peer_ip)
     VALUES (?,?,?,?,?,?)`,
    [server.id, userId, deviceId, clientPrivateKey, clientPublicKey, peerIp]
  );
  const peerId = r1.insertId;

  const start = dayjs();
  const expires = start.add(config.sessionMinutes, 'minute');
  const [r2] = await db.query(
    `INSERT INTO sessions (user_id,device_id,server_id,peer_id,start_at,expires_at)
     VALUES (?,?,?,?,?,?)`,
    [userId, deviceId, server.id, peerId, start.toDate(), expires.toDate()]
  );

  return {
    sessionId: r2.insertId,
    expiresAt: expires.toISOString(),
    wireguardConfig: buildClientConfig({ clientPrivateKey, peerIp, server }),
  };
}

// Remove the peer from the interface and mark the session ended. Idempotent:
// a missing/already-ended session is treated as success.
export async function stopSession({ userId, deviceId, sessionId }) {
  const [[row]] = await db.query(
    `SELECT s.id, s.server_id, s.peer_id, p.peer_public_key
       FROM sessions s JOIN wg_peers p ON p.id = s.peer_id
      WHERE s.id=? AND s.user_id=? AND s.device_id=? AND s.ended_at IS NULL`,
    [sessionId, userId, deviceId]
  );
  if (!row) return; // already ended / not found

  const [[server]] = await db.query('SELECT * FROM servers WHERE id=?', [row.server_id]);
  try {
    await removePeer(server.sidecar_base_url, server.sidecar_secret, {
      peerPublicKey: row.peer_public_key,
    });
  } catch (e) {
    console.warn('remove peer warning:', e?.message || e);
  }

  await db.query(`UPDATE sessions SET ended_at=NOW(), reason='user_stop' WHERE id=?`, [sessionId]);
}
