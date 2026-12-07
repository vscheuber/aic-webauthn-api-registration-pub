#!/usr/bin/env node
// Shows what the tenant reports about the token you would give the journey, so you can fill in the
// Authorize API Caller node (Allowed Caller IDs, Required Scopes, Accepted Roles) with real values.
// It calls the same two endpoints as the node and prints the NON-SECRET answers. The token is never printed.
//
//   AIC_ACCESS_TOKEN=<token>  node tools/inspect-token.mjs --host <tenant host>
//   AIC_SA_ID=<id> AIC_SA_JWK=@key.json  node tools/inspect-token.mjs --host <tenant host>
import { getAccessToken } from '../lib/token.mjs';

const hostIndex = process.argv.indexOf('--host');
const host = hostIndex > 0 ? process.argv[hostIndex + 1] : undefined;
if (!host) {
  process.stderr.write('Usage: inspect-token.mjs --host <tenant host>   (credentials in AIC_ACCESS_TOKEN or AIC_SA_ID + AIC_SA_JWK)\n');
  process.exit(1);
}

async function get(url, token) {
  const response = await fetch(url, { headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' } });
  const body = await response.json().catch(() => null);
  return { status: response.status, body };
}

const pick = (object, keys) => Object.fromEntries(keys.filter((k) => object && k in object).map((k) => [k, object[k]]));

const token = await getAccessToken({ host });

const tokenInfo = await get(`https://${host}/am/oauth2/tokeninfo`, token);
console.log(`tokeninfo  (GET https://${host}/am/oauth2/tokeninfo) -> HTTP ${tokenInfo.status}`);
console.log(tokenInfo.status === 200
  ? JSON.stringify(pick(tokenInfo.body, ['sub', 'subname', 'iss', 'aud', 'realm', 'grant_type', 'scope', 'token_type', 'expires_in', 'exp', 'iat']), null, 2)
  : JSON.stringify(pick(tokenInfo.body, ['error', 'error_description'])));

const idm = await get(`https://${host}/openidm/info/login`, token);
console.log(`\ninfo/login (GET https://${host}/openidm/info/login) -> HTTP ${idm.status}`);
console.log(idm.status === 200
  ? JSON.stringify({ authenticationId: idm.body.authenticationId, roles: idm.body.authorization && idm.body.authorization.roles }, null, 2)
  : JSON.stringify(idm.body));

console.log('\nUse "sub" (Token Info) in Allowed Caller IDs; with Validation Mode Login Info (IDM) use authenticationId and one of the roles.');
