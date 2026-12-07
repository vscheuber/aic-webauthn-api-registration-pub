#!/usr/bin/env node
// Shows what a security key sent as attestation, so you can decide the attestation settings of the journey
// and which root certificate the trust store needs. Input: a RegistrationResponseJSON file, for example the
// response.json that authenticators/python-fido2.py prints. It prints no key material and needs no network.
//
//   node webauthn-provision.mjs begin --host <tenant host> --user <user> --state-file state.json > options.json
//   python3 authenticators/python-fido2.py < options.json > response.json      (touch the key)
//   node tools/inspect-attestation.mjs response.json
//   node webauthn-provision.mjs complete --state-file state.json --response-file response.json
// See docs/TESTING.md, "Attestation".
import fs from 'node:fs';
import { describeFromResponseJson } from '../lib/attestation.mjs';

const file = process.argv[2];
if (!file) {
  process.stderr.write('Usage: inspect-attestation.mjs <response.json>\n');
  process.exit(1);
}

try {
  console.log(JSON.stringify(describeFromResponseJson(fs.readFileSync(file, 'utf8')), null, 2));
} catch (error) {
  process.stderr.write(`${error.message}\n`);
  process.exit(3);
}
