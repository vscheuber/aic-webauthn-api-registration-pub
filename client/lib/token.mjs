// Access token for the caller: a ready-made token, or an AIC service account (JWT-bearer grant).
import crypto from 'node:crypto';
import fs from 'node:fs';

const b64u = (value) => Buffer.from(value).toString('base64url');

export function buildServiceAccountAssertion({ serviceAccountId, jwk, host, now = Math.floor(Date.now() / 1000), lifetimeSeconds = 180, jti = crypto.randomUUID() }) {
  const header = { alg: 'RS256', typ: 'JWT', ...(jwk.kid ? { kid: jwk.kid } : {}) };
  const payload = { iss: serviceAccountId, sub: serviceAccountId, aud: `https://${host}:443/am/oauth2/access_token`, exp: now + lifetimeSeconds, jti };
  const signingInput = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  const signature = crypto.sign('sha256', Buffer.from(signingInput), crypto.createPrivateKey({ key: jwk, format: 'jwk' }));
  return `${signingInput}.${b64u(signature)}`;
}

function readJwk(value) {
  const text = value.startsWith('@') ? fs.readFileSync(value.slice(1), 'utf8') : value;
  return JSON.parse(text);
}

// Order: AIC_ACCESS_TOKEN, then AIC_SA_ID + AIC_SA_JWK (JSON text or @path to a file).
export async function getAccessToken({ host, env = process.env, fetchImpl = fetch }) {
  if (env.AIC_ACCESS_TOKEN) return env.AIC_ACCESS_TOKEN.replace(/^Bearer\s+/i, '');
  if (!env.AIC_SA_ID || !env.AIC_SA_JWK) {
    throw new Error('No credentials: set AIC_ACCESS_TOKEN, or AIC_SA_ID and AIC_SA_JWK (JSON or @file).');
  }
  const assertion = buildServiceAccountAssertion({ serviceAccountId: env.AIC_SA_ID, jwk: readJwk(env.AIC_SA_JWK), host });
  const body = new URLSearchParams({
    assertion,
    client_id: 'service-account',
    grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
    scope: env.AIC_SA_SCOPE || 'fr:idm:*',
  });
  const response = await fetchImpl(`https://${host}/am/oauth2/access_token`, { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body });
  const json = await response.json().catch(() => ({}));
  if (!response.ok || !json.access_token) {
    throw new Error(`Token request failed (HTTP ${response.status}${json.error ? `, ${json.error}` : ''}${json.error_description ? `: ${json.error_description}` : ''})`);
  }
  return json.access_token;
}
