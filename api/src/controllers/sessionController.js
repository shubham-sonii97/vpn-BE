import { startSession, stopSession } from '../services/sessionService.js';

export async function start(req, res, next) {
  try {
    const result = await startSession({ userId: req.userId, deviceId: req.deviceId });
    res.json(result);
  } catch (e) {
    next(e);
  }
}

export async function stop(req, res, next) {
  const { sessionId } = req.body || {};
  if (!sessionId) return res.status(400).json({ error: 'sessionId required' });

  try {
    await stopSession({ userId: req.userId, deviceId: req.deviceId, sessionId });
    res.json({ ok: true });
  } catch (e) {
    next(e);
  }
}
