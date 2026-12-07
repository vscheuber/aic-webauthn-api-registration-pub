#!/usr/bin/env node
// Copies the node script into the `script` field of the Node Designer JSON, so the two cannot drift.
// Usage: node tools/sync-custom-node.mjs [--check]
//   (no flag)  rewrite the JSON when the script changed
//   --check    only report; exit code 1 when the JSON is out of date (used by the tests)
// Nothing else in the JSON is touched: node identity (the GUID), properties and outcomes stay as authored.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const nodeDir = path.resolve(here, '../../AuthorizeApiCaller');
const scriptFile = path.join(nodeDir, 'scripts/AuthorizeApiCaller.js');
const jsonFile = path.join(nodeDir, 'custom_nodes/AuthorizeApiCaller.json');

const script = fs.readFileSync(scriptFile, 'utf8');
const data = JSON.parse(fs.readFileSync(jsonFile, 'utf8'));
const keys = Object.keys(data.nodeTypes);
if (keys.length !== 1) {
  throw new Error(`expected exactly one node type, found ${keys.length}`);
}
const nodeType = data.nodeTypes[keys[0]];

if (nodeType.script === script) {
  console.log('script field already in sync');
  process.exit(0);
}
if (process.argv.includes('--check')) {
  console.error('script field is out of date: run `node tools/sync-custom-node.mjs`');
  process.exit(1);
}
nodeType.script = script;
fs.writeFileSync(jsonFile, `${JSON.stringify(data, null, 2)}\n`);
console.log('script field updated');
