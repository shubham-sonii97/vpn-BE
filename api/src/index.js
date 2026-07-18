import { createApp } from './app.js';
import { config } from './config/env.js';
import { assertDbConnection } from './db/pool.js';

const app = createApp();

// Bind to 0.0.0.0 so clients outside the container/WSL can reach the API.
app.listen(config.port, '0.0.0.0', async () => {
  console.log(`🚀 API running on http://0.0.0.0:${config.port}`);
  await assertDbConnection();
});
