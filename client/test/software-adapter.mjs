#!/usr/bin/env node
// Authenticator adapter that wraps the software authenticator, to exercise the "exec:" path without hardware.
// Usage: webauthn-provision.mjs register ... --authenticator "exec:node test/software-adapter.mjs"
import { createSoftwareAuthenticator } from '../lib/software-authenticator.mjs';

let input = '';
for await (const chunk of process.stdin) input += chunk;
const { publicKey, origin } = JSON.parse(input);
const response = await createSoftwareAuthenticator({ keyFile: process.env.SOFTWARE_KEY_FILE }).register(publicKey, { origin });
process.stdout.write(JSON.stringify(response));
