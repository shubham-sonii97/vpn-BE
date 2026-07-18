import axios from 'axios';
import { signHmac } from '../utils/hmac.js';

// Thin client for the host sidecar. Each call is HMAC-signed over its body.

export async function generateKeypair(baseUrl, secret) {
  const sig = signHmac({}, secret);
  const { data } = await axios.get(`${baseUrl}/keys/new`, {
    headers: { 'x-signature': sig },
  });
  return { privateKey: data.privateKey, publicKey: data.publicKey };
}

export async function addPeer(baseUrl, secret, { peerPublicKey, peerIp }) {
  const body = { peerPublicKey, peerIp };
  const sig = signHmac(body, secret);
  await axios.post(`${baseUrl}/peers/add`, body, { headers: { 'x-signature': sig } });
}

export async function removePeer(baseUrl, secret, { peerPublicKey }) {
  const body = { peerPublicKey };
  const sig = signHmac(body, secret);
  await axios.post(`${baseUrl}/peers/remove`, body, { headers: { 'x-signature': sig } });
}
