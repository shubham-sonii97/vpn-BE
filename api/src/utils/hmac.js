import crypto from 'crypto';

// HMAC-SHA256 over the JSON-serialized body. Must match the sidecar's scheme.
export function signHmac(body, secret) {
  return crypto.createHmac('sha256', secret).update(JSON.stringify(body)).digest('hex');
}
