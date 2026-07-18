import express from 'express';
import { router } from './routes/index.js';
import { notFound, errorHandler } from './middleware/errorHandler.js';

// Assembles the Express app (no network binding) so it can be imported in tests.
export function createApp() {
  const app = express();
  app.use(express.json());

  app.use(router);

  app.use(notFound);
  app.use(errorHandler);
  return app;
}
