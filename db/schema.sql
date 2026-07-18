-- vpn-BE database schema
-- Inferred from the queries in api/src/index.js. Adjust types/sizes to taste.
--
-- Usage:
--   mysql -u root -p vpnapp < db/schema.sql
--
-- After creating the schema, seed at least one region (see the bottom of this file)
-- and then call POST /setup/ensure-server to populate the `servers` row.

CREATE DATABASE IF NOT EXISTS vpnapp
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE vpnapp;

-- App users, identified by their Google Play id.
CREATE TABLE IF NOT EXISTS users (
  id             BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  google_play_id BIGINT UNSIGNED NOT NULL,
  created_at     TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  UNIQUE KEY uq_users_google_play_id (google_play_id)
) ENGINE=InnoDB;

-- Devices belonging to a user.
CREATE TABLE IF NOT EXISTS devices (
  id        BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id   BIGINT UNSIGNED NOT NULL,
  device_id BIGINT UNSIGNED NOT NULL,
  last_seen TIMESTAMP NULL DEFAULT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_devices_user_device (user_id, device_id),
  CONSTRAINT fk_devices_user FOREIGN KEY (user_id) REFERENCES users (id)
) ENGINE=InnoDB;

-- Regions (the app currently ships a single region, e.g. 'sg').
CREATE TABLE IF NOT EXISTS regions (
  id   BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  code VARCHAR(16)  NOT NULL,
  name VARCHAR(128) NOT NULL,
  PRIMARY KEY (id),
  UNIQUE KEY uq_regions_code (code)
) ENGINE=InnoDB;

-- WireGuard servers, one (or more) per region.
CREATE TABLE IF NOT EXISTS servers (
  id                 BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  region_id          BIGINT UNSIGNED NOT NULL,
  public_ip          VARCHAR(64)  NOT NULL,
  server_public_key  VARCHAR(128) NOT NULL,
  wg_interface       VARCHAR(32)  NOT NULL DEFAULT 'wg0',
  sidecar_base_url   VARCHAR(255) NOT NULL,
  sidecar_secret     VARCHAR(255) NOT NULL,
  next_ip_last_octet INT UNSIGNED NOT NULL DEFAULT 10,
  is_active          TINYINT(1)   NOT NULL DEFAULT 1,
  created_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_servers_region (region_id),
  KEY idx_servers_active (is_active),
  CONSTRAINT fk_servers_region FOREIGN KEY (region_id) REFERENCES regions (id)
) ENGINE=InnoDB;

-- One WireGuard peer per issued client config.
CREATE TABLE IF NOT EXISTS wg_peers (
  id               BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  server_id        BIGINT UNSIGNED NOT NULL,
  user_id          BIGINT UNSIGNED NOT NULL,
  device_id        BIGINT UNSIGNED NOT NULL,
  peer_private_key VARCHAR(128) NOT NULL,
  peer_public_key  VARCHAR(128) NOT NULL,
  peer_ip          VARCHAR(64)  NOT NULL,
  created_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (id),
  KEY idx_wg_peers_server (server_id),
  KEY idx_wg_peers_user (user_id),
  CONSTRAINT fk_wg_peers_server FOREIGN KEY (server_id) REFERENCES servers (id)
) ENGINE=InnoDB;

-- VPN sessions.
CREATE TABLE IF NOT EXISTS sessions (
  id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
  user_id    BIGINT UNSIGNED NOT NULL,
  device_id  BIGINT UNSIGNED NOT NULL,
  server_id  BIGINT UNSIGNED NOT NULL,
  peer_id    BIGINT UNSIGNED NOT NULL,
  start_at   DATETIME NOT NULL,
  expires_at DATETIME NOT NULL,
  ended_at   DATETIME NULL DEFAULT NULL,
  reason     VARCHAR(64) NULL DEFAULT NULL,
  PRIMARY KEY (id),
  KEY idx_sessions_user_device (user_id, device_id),
  KEY idx_sessions_peer (peer_id),
  CONSTRAINT fk_sessions_server FOREIGN KEY (server_id) REFERENCES servers (id),
  CONSTRAINT fk_sessions_peer   FOREIGN KEY (peer_id)   REFERENCES wg_peers (id)
) ENGINE=InnoDB;

-- Seed the single region the app expects (matches REGION_CODE, default 'sg').
INSERT INTO regions (code, name)
VALUES ('sg', 'Singapore')
ON DUPLICATE KEY UPDATE name = VALUES(name);
