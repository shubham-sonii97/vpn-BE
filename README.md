# vpn-BE

Backend that provisions on-demand **WireGuard** VPN sessions for a mobile app.
It hands a client a ready-to-import WireGuard config, registering the peer on a
WireGuard server on the fly.

## Architecture

```
 mobile app ──HTTP──▶  API (Express)  ──HMAC HTTP──▶  Sidecar (host)  ──exec──▶  wg
                          │                                                      (wg0)
                          └──▶ MySQL (users, devices, servers, wg_peers, sessions)
```

| Service | Path | Role |
|---------|------|------|
| **api** | `api/src/` | Auth, session lifecycle, IP allocation, DB access; calls the sidecar. Layered into config / db / middleware / services / controllers / routes. |
| **sidecar** | `sidecar/app.js` | Runs on the host (`network_mode: host`, `NET_ADMIN`). Generates keypairs and adds/removes WireGuard peers. Every request is authenticated with an HMAC-SHA256 signature over the JSON body (`api/src/sign.js`). |

## How a session works

1. App calls `POST /v1/sessions/start` with its identity headers.
2. API asks the sidecar (`GET /keys/new`) to generate a WireGuard keypair.
3. API allocates a client IP (`10.7.1.X`) atomically from `servers.next_ip_last_octet`.
4. API tells the sidecar (`POST /peers/add`) to add the peer to the `wg0` interface.
5. API persists the peer + session and returns a WireGuard client config.
6. `POST /v1/sessions/stop` removes the peer (`POST /peers/remove`) and closes the session.

## API endpoints

| Method | Path | Auth | Description |
|--------|------|------|-------------|
| GET  | `/healthz` | none | DB connectivity check. |
| POST | `/setup/ensure-server` | none | Upsert the `servers` row from env + key file. |
| GET  | `/v1/regions` | headers | List the configured region. |
| POST | `/v1/sessions/start` | headers | Create keys/peer, return a WireGuard config. |
| POST | `/v1/sessions/stop` | headers | Remove the peer, end the session. Body: `{ "sessionId": <n> }`. |

**Auth headers:** `x-google-play-id` and `x-device-id` (both integers). See the
security note below — this is identity, not verified authentication.

## Setup

1. **Database** — create the schema and seed the region:
   ```bash
   mysql -u root -p < api/src/db/schema.sql
   ```
2. **Environment** — copy the example and fill it in:
   ```bash
   cp .env.example .env
   # then edit .env
   ```
   Generate a strong `SIDECAR_SECRET` (shared by API and sidecar), e.g.
   `openssl rand -hex 32`.
3. **Server public key** — place the WireGuard server public key at the path in
   `SERVER_PUBLIC_KEY_FILE` (default `/etc/wireguard/server_public.key`).
4. **Register the server row:**
   ```bash
   curl -X POST http://localhost:4000/setup/ensure-server
   ```

## Running

With Docker Compose (API in a container, sidecar on the host network):

```bash
docker compose up --build
```

Locally, without Docker:

```bash
# API
npm install && npm start

# Sidecar (needs wireguard-tools and NET_ADMIN on the host)
cd sidecar && npm install && npm start
```

## Security notes

- **Header auth is not real authentication.** The API trusts `x-google-play-id`
  / `x-device-id` as sent. Anyone can supply any integer and act as that user.
  Verify a Google Play purchase/identity token server-side before production.
- **Never commit keys or `.env`.** WireGuard keys and secrets belong outside git;
  `.gitignore` blocks `*.key`, `privatekey`, `publickey`, and `.env`.
- `/setup/ensure-server` is unauthenticated — restrict it (network/firewall or
  add auth) before exposing the API publicly.

## Repository layout

```
api/
  src/
    config/env.js            Centralized env/config
    db/pool.js               MySQL connection pool
    db/schema.sql            Database schema + region seed
    middleware/
      auth.js                Header-based auth (scoped to /v1)
      errorHandler.js        404 + centralized error handler
    services/                Business logic (no Express)
      userService.js         Upsert user/device
      serverService.js       Upsert the server row
      ipAllocator.js         Atomic client-IP allocation
      sidecarClient.js       HMAC-signed calls to the sidecar
      sessionService.js      Start/stop session orchestration
    controllers/             Thin HTTP handlers
    routes/index.js          Route wiring
    utils/hmac.js            HMAC request signing
    app.js                   Express app assembly
    index.js                 Server bootstrap
  Dockerfile
sidecar/app.js               Host sidecar (wg key gen + peer management)
docker-compose.yml           API + sidecar orchestration
.env.example                 Environment variable template
```
