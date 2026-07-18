import 'dotenv/config';

// Centralized configuration. Everything that reads process.env lives here so
// the rest of the app depends on a typed config object, not scattered env reads.
export const config = {
  port: Number(process.env.PORT || process.env.API_PORT || 4000),

  db: {
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASS,
    database: process.env.DB_NAME,
    port: Number(process.env.DB_PORT || 3306),
  },

  regionCode: process.env.REGION_CODE || 'sg',

  sidecar: {
    baseUrl: process.env.SIDECAR_BASE_URL,
    secret: process.env.SIDECAR_SECRET,
  },

  server: {
    publicIp: process.env.SERVER_PUBLIC_IP,
    wgInterface: process.env.WG_INTERFACE || 'wg0',
    wgEndpointPort: Number(process.env.WG_ENDPOINT_PORT || 51820),
    publicKeyFile: process.env.SERVER_PUBLIC_KEY_FILE || '/etc/wireguard/server_public.key',
  },

  sessionMinutes: Number(process.env.SESSION_MINUTES || 60),
};
