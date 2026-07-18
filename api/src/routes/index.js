import { Router } from 'express';
import { authByHeaders } from '../middleware/auth.js';
import { healthz } from '../controllers/healthController.js';
import { ensureServer } from '../controllers/setupController.js';
import { listRegions } from '../controllers/regionController.js';
import * as sessions from '../controllers/sessionController.js';

export const router = Router();

// Public (no auth)
router.get('/healthz', healthz);
router.post('/setup/ensure-server', ensureServer);

// Protected v1 API — header auth applies to everything below.
const v1 = Router();
v1.use(authByHeaders);
v1.get('/regions', listRegions);
v1.post('/sessions/start', sessions.start);
v1.post('/sessions/stop', sessions.stop);

router.use('/v1', v1);
