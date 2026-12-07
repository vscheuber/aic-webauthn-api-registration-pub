#!/usr/bin/env node
// Test helper: shows or removes the security keys stored on ONE user, so a test can be repeated.
//
//   node tools/devices.mjs show  --host <tenant host> --user <userName>
//   node tools/devices.mjs reset --host <tenant host> --user <userName>     removes ALL security keys of that user
//
// Credentials as for the client: AIC_ACCESS_TOKEN, or AIC_SA_ID + AIC_SA_JWK (JSON or @file).
// Options: --type <managed object type>   default alpha_user
//
// It reads and writes the attribute webauthnDeviceProfiles of the managed user through IDM. That attribute is
// internal to AIC, so use `reset` on test users only. `show` prints no key material (no public key, no recovery codes).
import { getAccessToken } from '../lib/token.mjs';

const USAGE = 'Usage: devices.mjs show|reset --host <tenant host> --user <userName> [--type alpha_user]';

function parseArgs(argv) {
  const [command, ...rest] = argv;
  const options = {};
  for (let i = 0; i < rest.length; i += 2) {
    const key = rest[i];
    if (!key || !key.startsWith('--') || rest[i + 1] === undefined) throw new Error(`Bad argument near "${key ?? ''}"`);
    options[key.slice(2)] = rest[i + 1];
  }
  return { command, options };
}

const quote = (value) => `"${String(value).replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`;

async function idm(host, token, path, init = {}) {
  const response = await fetch(`https://${host}/openidm/${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/json', ...(init.headers || {}) },
  });
  const body = await response.json().catch(() => null);
  if (!response.ok) throw new Error(`IDM answered HTTP ${response.status}${body && body.message ? `: ${body.message}` : ''}`);
  return body;
}

function describeProfile(text) {
  try {
    const p = JSON.parse(text);
    return {
      credentialId: p.credentialId,
      deviceName: p.deviceName,
      created: p.createdDate ? new Date(p.createdDate).toISOString() : undefined,
      signCount: p.signCount,
      algorithm: p.algorithm,
    };
  } catch {
    return { unreadable: 'not plain JSON (encrypted profile?)' };
  }
}

async function main() {
  const { command, options } = parseArgs(process.argv.slice(2));
  const { host, user } = options;
  const type = options.type || 'alpha_user';
  if (!['show', 'reset'].includes(command) || !host || !user) {
    process.stderr.write(`${USAGE}\n`);
    return 1;
  }

  const token = await getAccessToken({ host });
  const query = `managed/${type}?_queryFilter=${encodeURIComponent(`userName eq ${quote(user)}`)}&_fields=userName,webauthnDeviceProfiles`;
  const found = await idm(host, token, query);
  if (!found.result || found.result.length !== 1) {
    process.stderr.write(`Expected exactly one ${type} with userName ${user}, found ${found.result ? found.result.length : 0}.\n`);
    return 1;
  }
  const entry = found.result[0];
  const profiles = Array.isArray(entry.webauthnDeviceProfiles) ? entry.webauthnDeviceProfiles : [];

  if (command === 'show') {
    console.log(JSON.stringify({ user, id: entry._id, keys: profiles.length, devices: profiles.map(describeProfile) }, null, 2));
    return 0;
  }

  if (profiles.length === 0) {
    console.log(JSON.stringify({ user, id: entry._id, removed: 0 }));
    return 0;
  }
  await idm(host, token, `managed/${type}/${entry._id}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify([{ operation: 'replace', field: '/webauthnDeviceProfiles', value: [] }]),
  });
  console.log(JSON.stringify({ user, id: entry._id, removed: profiles.length }));
  return 0;
}

main().then((code) => process.exit(code), (error) => {
  process.stderr.write(`${error.message}\n`);
  process.exit(3);
});
