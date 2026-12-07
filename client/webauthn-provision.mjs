#!/usr/bin/env node
// Reference client: registers a WebAuthn security key for a user through the WebAuthnProvisioning journey.
//
//   register  one shot: start the journey, let an authenticator create the credential, finish
//   begin     start the journey and print the creation options (state is saved for "complete")
//   complete  finish a journey that "begin" started, with a registration response created elsewhere
//
// See ../README.md for the options, the credentials and the authenticator adapters.
import fs from 'node:fs';
import { spawn } from 'node:child_process';
import { getAccessToken } from './lib/token.mjs';
import { JourneyClient, JourneyError, findCallback, outputValue } from './lib/journey.mjs';
import { creationOptionsFromMetadata, outcomeFromRegistration } from './lib/convert.mjs';
import { createSoftwareAuthenticator } from './lib/software-authenticator.mjs';

const USAGE = `Usage:
  webauthn-provision.mjs register --host <tenant host> --user <username> [--authenticator software|exec:<command>]
  webauthn-provision.mjs begin    --host <tenant host> --user <username> --state-file <file>
  webauthn-provision.mjs complete --state-file <file> --response-file <file|->

Options:
  --host <fqdn>         tenant host name, for example my-tenant.example.com
  --realm <name>        realm (default alpha)
  --journey <name>      journey (default WebAuthnProvisioning)
  --user <username>     user to register the key for
  --authenticator <a>   REQUIRED for register: software (generated test key, no hardware; software:no-uv leaves out the
                        user-verified flag, for tests of journeys that require user verification) or exec:<command> (reads
                        {"publicKey": ..., "origin": ...} on stdin, writes RegistrationResponseJSON on stdout)
  --software-key-file   with the software authenticator: save the generated key here (for sign-in tests)
  --state-file <file>   begin writes it, complete reads it (it can finish the journey: keep it private)
  --response-file <f>   RegistrationResponseJSON, "-" reads stdin

Credentials (environment): AIC_ACCESS_TOKEN, or AIC_SA_ID and AIC_SA_JWK (JSON or @file), optional AIC_SA_SCOPE.
Exit codes: 0 done, 1 usage, 2 refused by the journey (401/403), 3 other failure.`;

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

const log = (message) => process.stderr.write(`${message}\n`);

function runAdapter(command, input) {
  return new Promise((resolve, reject) => {
    const [program, ...args] = command.trim().split(/\s+/);
    const child = spawn(program, args, { stdio: ['pipe', 'pipe', 'inherit'] });
    let out = '';
    child.stdout.on('data', (chunk) => { out += chunk; });
    child.on('error', reject);
    child.on('close', (code) => {
      if (code !== 0) return reject(new Error(`Authenticator adapter exited with code ${code}`));
      try { resolve(JSON.parse(out)); } catch { reject(new Error('Authenticator adapter did not print valid JSON')); }
    });
    child.stdin.end(JSON.stringify(input));
  });
}

async function authenticatorRegister(spec, options, origin, softwareKeyFile) {
  if (spec === 'software') return createSoftwareAuthenticator({ keyFile: softwareKeyFile }).register(options, { origin });
  if (spec === 'software:no-uv') return createSoftwareAuthenticator({ keyFile: softwareKeyFile, userVerified: false }).register(options, { origin });
  if (spec.startsWith('exec:')) return runAdapter(spec.slice(5), { publicKey: options, origin });
  throw new Error(`Unknown authenticator "${spec}"`);
}

// Runs the journey up to the point where the authenticator is needed.
async function startRegistration({ host, realm, journey, user }) {
  const client = new JourneyClient({ host, realm, journey });
  const token = await getAccessToken({ host });
  let step = await client.post({}, { token });
  const name = findCallback(step, 'NameCallback');
  if (!name) throw new Error('The journey did not ask for a user name (is this the WebAuthnProvisioning journey?)');
  name.input[0].value = user;
  step = await client.post(step);
  const metadata = findCallback(step, 'MetadataCallback', (c) => outputValue(c, 'data')?._action === 'webauthn_registration');
  const hidden = findCallback(step, 'HiddenValueCallback', (c) => outputValue(c, 'id') === 'webAuthnOutcome');
  if (!metadata || !hidden) throw new Error('The journey did not return a WebAuthn registration challenge');
  const data = outputValue(metadata, 'data');
  return { client, step, data, options: creationOptionsFromMetadata(data, { host }) };
}

async function finishRegistration({ client, step, data }, response) {
  const hidden = findCallback(step, 'HiddenValueCallback', (c) => outputValue(c, 'id') === 'webAuthnOutcome');
  hidden.input[0].value = outcomeFromRegistration(response, { supportsJsonResponse: Boolean(data.supportsJsonResponse) });
  const result = await client.post(step);
  if (result && result.callbacks) throw new Error('The journey asked for more input after the registration');
  return result;
}

async function main() {
  const { command, options } = parseArgs(process.argv.slice(2));
  const host = options.host;
  const realm = options.realm || 'alpha';
  const journey = options.journey || 'WebAuthnProvisioning';
  const origin = host ? `https://${host}` : undefined;

  if (command === 'register' || command === 'begin') {
    if (!host || !options.user) { log(USAGE); process.exit(1); }
    if (command === 'register' && !options.authenticator) {
      log('register needs --authenticator: "software" (a generated test key, not a real security key) or "exec:<command>" (a real key through an adapter).');
      process.exit(1);
    }
    const started = await startRegistration({ host, realm, journey, user: options.user });
    if (command === 'begin') {
      if (!options['state-file']) { log(USAGE); process.exit(1); }
      fs.writeFileSync(options['state-file'], JSON.stringify({ host, realm, journey, user: options.user, step: started.step, data: started.data }), { mode: 0o600 });
      process.stdout.write(`${JSON.stringify({ publicKey: started.options, origin }, null, 2)}\n`);
      log(`State saved to ${options['state-file']}. The challenge stays valid for the journey duration (default 5 minutes).`);
      return;
    }
    const response = await authenticatorRegister(options.authenticator, started.options, origin, options['software-key-file']);
    await finishRegistration(started, response);
    process.stdout.write(`${JSON.stringify({ status: 'registered', user: options.user, credentialId: response.id })}\n`);
    return;
  }

  if (command === 'complete') {
    if (!options['state-file'] || !options['response-file']) { log(USAGE); process.exit(1); }
    const saved = JSON.parse(fs.readFileSync(options['state-file'], 'utf8'));
    const response = JSON.parse(fs.readFileSync(options['response-file'] === '-' ? 0 : options['response-file'], 'utf8'));
    const client = new JourneyClient({ host: saved.host, realm: saved.realm, journey: saved.journey });
    await finishRegistration({ client, step: saved.step, data: saved.data }, response);
    fs.rmSync(options['state-file'], { force: true });
    process.stdout.write(`${JSON.stringify({ status: 'registered', user: saved.user, credentialId: response.id })}\n`);
    return;
  }

  log(USAGE);
  process.exit(1);
}

main().catch((error) => {
  if (error instanceof JourneyError) {
    log(`${error.message}${error.transactionId ? ` (transaction id ${error.transactionId})` : ''}`);
    log('Possible causes: the access token is missing, invalid or not authorized, the user does not exist, or the challenge expired. The AIC logs for the transaction id show the reason.');
    process.exit(error.status === 401 || error.status === 403 ? 2 : 3);
  }
  log(`Error: ${error.message}`);
  process.exit(3);
});
