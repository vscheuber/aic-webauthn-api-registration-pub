// A software authenticator that produces standard WebAuthn registration data (attestation "none").
// For tests and demos without hardware. It is NOT a security key: the private key sits in a file.
import crypto from 'node:crypto';
import fs from 'node:fs';
import { b64uDecode, b64uEncode, sha256 } from './util.mjs';

function cborHead(major, n) {
  if (n < 24) return Buffer.from([(major << 5) | n]);
  if (n < 256) return Buffer.from([(major << 5) | 24, n]);
  if (n < 65536) { const b = Buffer.alloc(3); b[0] = (major << 5) | 25; b.writeUInt16BE(n, 1); return b; }
  const b = Buffer.alloc(5); b[0] = (major << 5) | 26; b.writeUInt32BE(n, 1); return b;
}

// Minimal CBOR encoder: byte strings, text strings, integers, arrays, maps.
export function cbor(value) {
  if (Buffer.isBuffer(value)) return Buffer.concat([cborHead(2, value.length), value]);
  if (Array.isArray(value)) return Buffer.concat([cborHead(4, value.length), ...value.map(cbor)]);
  if (typeof value === 'string') { const b = Buffer.from(value, 'utf8'); return Buffer.concat([cborHead(3, b.length), b]); }
  if (typeof value === 'number') return value >= 0 ? cborHead(0, value) : cborHead(1, -1 - value);
  if (value instanceof Map) return Buffer.concat([cborHead(5, value.size), ...[...value].flatMap(([k, v]) => [cbor(k), cbor(v)])]);
  throw new Error('unsupported CBOR value');
}

// userVerified false clears the user-verified flag in the authenticator data (flags 0x41 instead of 0x45), to
// test whether a journey that requires user verification really checks the flag.
export function createSoftwareAuthenticator({ keyFile, userVerified = true } = {}) {
  return {
    name: 'software',
    // options: PublicKeyCredentialCreationOptionsJSON, returns RegistrationResponseJSON
    async register(options, { origin }) {
      const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
      const jwk = publicKey.export({ format: 'jwk' });
      const credentialId = crypto.randomBytes(32);
      const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: options.challenge, origin, crossOrigin: false }));
      const coseKey = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, b64uDecode(jwk.x)], [-3, b64uDecode(jwk.y)]]));
      const idLength = Buffer.alloc(2); idLength.writeUInt16BE(credentialId.length);
      const flags = Buffer.from([userVerified ? 0x45 : 0x41]); // user present, (user verified), attested credential data
      const authData = Buffer.concat([sha256(options.rp.id), flags, Buffer.alloc(4), Buffer.alloc(16), idLength, credentialId, coseKey]);
      const attestationObject = cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
      if (keyFile) {
        fs.writeFileSync(keyFile, JSON.stringify({ credentialId: b64uEncode(credentialId), rpId: options.rp.id, privateKeyJwk: privateKey.export({ format: 'jwk' }) }, null, 2), { mode: 0o600 });
      }
      return {
        id: b64uEncode(credentialId),
        rawId: b64uEncode(credentialId),
        type: 'public-key',
        authenticatorAttachment: 'cross-platform',
        response: { clientDataJSON: b64uEncode(clientDataJSON), attestationObject: b64uEncode(attestationObject), transports: ['usb'] },
        clientExtensionResults: {},
      };
    },
  };
}

// Creates a sign-in assertion with a key saved by createSoftwareAuthenticator (development helper).
export function signAssertion({ keyFile, origin, challengeB64u, signCount }) {
  const saved = JSON.parse(fs.readFileSync(keyFile, 'utf8'));
  const privateKey = crypto.createPrivateKey({ key: saved.privateKeyJwk, format: 'jwk' });
  const clientDataJSON = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: challengeB64u, origin, crossOrigin: false }));
  const counter = Buffer.alloc(4); counter.writeUInt32BE(signCount);
  const authenticatorData = Buffer.concat([sha256(saved.rpId), Buffer.from([0x05]), counter]);
  const signature = crypto.sign('sha256', Buffer.concat([authenticatorData, sha256(clientDataJSON)]), privateKey);
  return { id: saved.credentialId, clientDataJSON, authenticatorData, signature };
}
