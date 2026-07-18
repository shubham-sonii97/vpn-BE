import { ensureUserAndDevice } from '../services/userService.js';

// "Auth" by Google Play id + device id headers. NOTE: this is identity, not
// verified authentication — the headers are trusted as sent. Verify a Google
// Play token server-side before production. Mounted only on protected routers.
export async function authByHeaders(req, res, next) {
  const googlePlayId = parseInt(req.header('x-google-play-id'), 10);
  const deviceId = parseInt(req.header('x-device-id'), 10);

  if (!googlePlayId || !deviceId) {
    return res.status(400).json({ error: 'Missing x-google-play-id or x-device-id' });
  }

  try {
    req.userId = await ensureUserAndDevice(googlePlayId, deviceId);
    req.deviceId = deviceId;
    return next();
  } catch (e) {
    console.error(e);
    return res.status(500).json({ error: 'auth failed' });
  }
}
