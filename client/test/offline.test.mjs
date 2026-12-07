// Offline tests: no network, no hardware.
import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { creationOptionsFromMetadata, outcomeFromRegistration, registrationFromOutcome } from '../lib/convert.mjs';
import { createSoftwareAuthenticator } from '../lib/software-authenticator.mjs';
import { buildServiceAccountAssertion } from '../lib/token.mjs';
import { b64uDecode, b64uEncode, sha256, int8List, fromInt8List } from '../lib/util.mjs';

// Shape of a MetadataCallback "data" value of the WebAuthn Registration node (values made up).
const metadata = {
  _action: 'webauthn_registration',
  challenge: Buffer.from('0123456789abcdef0123456789abcdef').toString('base64'),
  attestationPreference: 'none',
  userName: 'alice',
  userId: 'YWxpY2UtaWQtMTIzNDU2',
  relyingPartyName: 'Example Company',
  authenticatorSelection: '{"userVerification":"preferred","residentKey":"discouraged"}',
  _authenticatorSelection: { userVerification: 'preferred', residentKey: 'discouraged' },
  pubKeyCredParams: '[ { "type": "public-key", "alg": -7 }, { "type": "public-key", "alg": -257 } ]',
  _pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
  timeout: '60000',
  excludeCredentials: '',
  _excludeCredentials: [{ type: 'public-key', id: [-10, 123, 28, -1] }],
  displayName: 'alice',
  relyingPartyId: '',
  _relyingPartyId: '',
  extensions: {},
  _type: 'WebAuthn',
  supportsJsonResponse: true,
};

test('creation options are standard WebAuthn JSON', () => {
  const o = creationOptionsFromMetadata(metadata, { host: 'tenant.example.com' });
  assert.equal(o.rp.id, 'tenant.example.com'); // empty RP id means the tenant domain
  assert.equal(o.rp.name, 'Example Company');
  assert.equal(o.challenge, b64uEncode(Buffer.from('0123456789abcdef0123456789abcdef')));
  assert.equal(b64uDecode(o.user.id).toString('utf8'), 'YWxpY2UtaWQtMTIzNDU2');
  assert.equal(o.user.name, 'alice');
  assert.deepEqual(o.pubKeyCredParams.map((p) => p.alg), [-7, -257]);
  assert.equal(o.timeout, 60000);
  assert.equal(o.attestation, 'none');
  assert.equal(o.authenticatorSelection.userVerification, 'preferred');
  assert.deepEqual(o.excludeCredentials, [{ type: 'public-key', id: b64uEncode(Buffer.from([246, 123, 28, 255])) }]);
});

test('legacy string fields are used when the structured ones are missing', () => {
  const legacyOnly = { ...metadata };
  delete legacyOnly._authenticatorSelection; delete legacyOnly._pubKeyCredParams; delete legacyOnly._excludeCredentials;
  const o = creationOptionsFromMetadata(legacyOnly, { host: 'h.example.com' });
  assert.equal(o.authenticatorSelection.residentKey, 'discouraged');
  assert.equal(o.pubKeyCredParams.length, 2);
  assert.deepEqual(o.excludeCredentials, []);
});

test('software authenticator output converts to the journey outcome and back', async () => {
  const host = 'tenant.example.com';
  const options = creationOptionsFromMetadata(metadata, { host });
  const response = await createSoftwareAuthenticator().register(options, { origin: `https://${host}` });

  const clientData = JSON.parse(b64uDecode(response.response.clientDataJSON).toString('utf8'));
  assert.equal(clientData.type, 'webauthn.create');
  assert.equal(clientData.challenge, options.challenge);
  assert.equal(clientData.origin, `https://${host}`);

  const attestation = b64uDecode(response.response.attestationObject);
  assert.ok(attestation.includes(Buffer.from('none')), 'fmt none');
  assert.ok(attestation.includes(sha256(host)), 'authData starts with the RP id hash');
  assert.ok(attestation.includes(b64uDecode(response.id)), 'authData carries the credential id');

  const wrapped = outcomeFromRegistration(response, { supportsJsonResponse: true });
  const parsed = registrationFromOutcome(wrapped);
  assert.equal(parsed.attachment, 'cross-platform');
  assert.equal(parsed.id, response.id);
  assert.deepEqual(parsed.attestationObject, attestation);
  assert.equal(parsed.clientDataJSON, b64uDecode(response.response.clientDataJSON).toString('utf8'));

  const plain = outcomeFromRegistration(response, { supportsJsonResponse: false });
  assert.match(plain, /^\{.*\}::-?\d+(,-?\d+)*::[A-Za-z0-9_-]+$/s);
});

test('signed byte lists round trip', () => {
  const bytes = Buffer.from([0, 1, 127, 128, 200, 255]);
  assert.equal(int8List(bytes), '0,1,127,-128,-56,-1');
  assert.deepEqual(fromInt8List(int8List(bytes)), bytes);
});

test('service account assertion is a valid RS256 JWT with the expected claims', () => {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = { ...privateKey.export({ format: 'jwk' }), kid: 'test-key' };
  const jwt = buildServiceAccountAssertion({ serviceAccountId: 'sa-id', jwk, host: 'tenant.example.com', now: 1000, jti: 'fixed-jti' });
  const [h, p, s] = jwt.split('.');
  assert.deepEqual(JSON.parse(b64uDecode(h).toString()), { alg: 'RS256', typ: 'JWT', kid: 'test-key' });
  assert.deepEqual(JSON.parse(b64uDecode(p).toString()), { iss: 'sa-id', sub: 'sa-id', aud: 'https://tenant.example.com:443/am/oauth2/access_token', exp: 1180, jti: 'fixed-jti' });
  assert.ok(crypto.verify('sha256', Buffer.from(`${h}.${p}`), publicKey, b64uDecode(s)));
});

// Attestation inspection. The certificates are throwaway samples made for this test (an "Example" vendor).
import { describeAttestation, describeFromResponseJson } from '../lib/attestation.mjs';
import { cbor } from '../lib/software-authenticator.mjs';

const SAMPLE_ROOT = 'MIICLTCCAdSgAwIBAgIUR5TYW99OwR2js+jpdplitCGBSqUwCgYIKoZIzj0EAwIwfTELMAkGA1UEBhMCU0UxJTAjBgNVBAoMHEV4YW1wbGUgQXV0aGVudGljYXRvciBWZW5kb3IxIjAgBgNVBAsMGUF1dGhlbnRpY2F0b3IgQXR0ZXN0YXRpb24xIzAhBgNVBAMMGkV4YW1wbGUgQXR0ZXN0YXRpb24gUm9vdCAxMB4XDTI2MTIwNDE2NDYyNVoXDTM2MTIwMTE2NDYyNVowfTELMAkGA1UEBhMCU0UxJTAjBgNVBAoMHEV4YW1wbGUgQXV0aGVudGljYXRvciBWZW5kb3IxIjAgBgNVBAsMGUF1dGhlbnRpY2F0b3IgQXR0ZXN0YXRpb24xIzAhBgNVBAMMGkV4YW1wbGUgQXR0ZXN0YXRpb24gUm9vdCAxMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEo6Dzl4Nl1JX9YOtu34TnetGcAWSTsofpOfjwdxupQTw4JasPW1vvwnjVtn19g8hWXyzz7oUiWUsnAmrs/DouJKMyMDAwHQYDVR0OBBYEFIESyNJ7BGwmP2eYoqe7amGA7T0+MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgeiV7lVQKjt+bAfUDB15xMxt2URJziqYFaNd0DkxDfBQCIB2Lo/BDvL6GXn8swqzdrM/9vAMyoCDDUtowPJ4WHr5c';
const SAMPLE_LEAF = 'MIICRDCCAeugAwIBAgIUBoe+PcyLApBcJxdIn2LxH5lbWR4wCgYIKoZIzj0EAwIwfTELMAkGA1UEBhMCU0UxJTAjBgNVBAoMHEV4YW1wbGUgQXV0aGVudGljYXRvciBWZW5kb3IxIjAgBgNVBAsMGUF1dGhlbnRpY2F0b3IgQXR0ZXN0YXRpb24xIzAhBgNVBAMMGkV4YW1wbGUgQXR0ZXN0YXRpb24gUm9vdCAxMB4XDTI2MTIwNDE2NDYyNVoXDTM2MTIwMTE2NDYyNVowgYMxCzAJBgNVBAYTAlNFMSUwIwYDVQQKDBxFeGFtcGxlIEF1dGhlbnRpY2F0b3IgVmVuZG9yMSIwIAYDVQQLDBlBdXRoZW50aWNhdG9yIEF0dGVzdGF0aW9uMSkwJwYDVQQDDCBFeGFtcGxlIFNlY3VyaXR5IEtleSBBdHRlc3RhdGlvbjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKOg85eDZdSV/WDrbt+E53rRnAFkk7KH6Tn48HcbqUE8OCWrD1tb78J41bZ9fYPIVl8s8+6FIllLJwJq7Pw6LiSjQjBAMB0GA1UdDgQWBBSBEsjSewRsJj9nmKKnu2phgO09PjAfBgNVHSMEGDAWgBSBEsjSewRsJj9nmKKnu2phgO09PjAKBggqhkjOPQQDAgNHADBEAiA357G1HkCDj0Jnx06g3teglu/3CiQp9P6sOWTJi3xx6AIgI0BeFvmhmBODfQQZFEM78Me4pGd7hKfbK6Oh5zD8zNQ=';

function attestationObject(format, statement, aaguid = Buffer.alloc(16, 0xab)) {
  const credentialId = Buffer.alloc(32, 1);
  const idLength = Buffer.alloc(2); idLength.writeUInt16BE(credentialId.length);
  const authData = Buffer.concat([sha256('tenant.example.com'), Buffer.from([0x45]), Buffer.alloc(4), aaguid, idLength, credentialId, Buffer.alloc(8)]);
  return cbor(new Map([['fmt', format], ['attStmt', statement], ['authData', authData]]));
}

test('attestation format none is described and flagged', () => {
  const d = describeAttestation(attestationObject('none', new Map(), Buffer.alloc(16)));
  assert.equal(d.format, 'none');
  assert.equal(d.aaguid, '00000000-0000-0000-0000-000000000000');
  assert.equal(d.certificates.length, 0);
  assert.match(d.notes[0], /DIRECT setting will refuse/);
});

test('packed attestation with a certificate chain names the trust anchor', () => {
  const statement = new Map([['alg', -7], ['sig', Buffer.alloc(8)], ['x5c', [Buffer.from(SAMPLE_LEAF, 'base64'), Buffer.from(SAMPLE_ROOT, 'base64')]]]);
  const d = describeAttestation(attestationObject('packed', statement));
  assert.equal(d.format, 'packed');
  assert.equal(d.aaguid, 'abababab-abab-abab-abab-abababababab');
  assert.equal(d.signatureAlgorithm, -7);
  assert.equal(d.certificates.length, 2);
  assert.match(d.certificates[0].subject, /CN=Example Security Key Attestation/);
  assert.equal(d.certificates[0].selfSigned, false);
  assert.equal(d.certificates[1].selfSigned, true);
  assert.equal(d.chain.linked, true);
  assert.equal(d.chain.rootIncluded, true);
  assert.match(d.chain.trustAnchorNeeded, /CN=Example Attestation Root 1/);
});

test('a chain without the root names the issuer of the last certificate', () => {
  const statement = new Map([['alg', -7], ['sig', Buffer.alloc(8)], ['x5c', [Buffer.from(SAMPLE_LEAF, 'base64')]]]);
  const d = describeAttestation(attestationObject('packed', statement));
  assert.equal(d.chain.rootIncluded, false);
  assert.match(d.chain.trustAnchorNeeded, /CN=Example Attestation Root 1/);
});

test('the inspection reads a RegistrationResponseJSON and prints no public key', () => {
  const response = { id: 'x', rawId: 'x', type: 'public-key', response: { clientDataJSON: 'e30', attestationObject: b64uEncode(attestationObject('none', new Map())) } };
  const d = describeFromResponseJson(JSON.stringify(response));
  assert.equal(d.format, 'none');
  assert.equal(JSON.stringify(d).includes('publicKey'), false);
  assert.throws(() => describeFromResponseJson('{}'), /attestationObject/);
});

// Software authenticator without the user-verified flag, and revocation information in certificates.
import { decodeCbor } from '../lib/attestation.mjs';

test('software:no-uv clears the user-verified flag, the default sets it', async () => {
  const options = { challenge: b64uEncode(Buffer.alloc(32, 7)), rp: { id: 'tenant.example.com', name: 'x' } };
  const flagsOf = async (userVerified) => {
    const response = await createSoftwareAuthenticator({ userVerified }).register(options, { origin: 'https://tenant.example.com' });
    return decodeCbor(b64uDecode(response.response.attestationObject)).get('authData')[32];
  };
  assert.equal(await flagsOf(true), 0x45);
  assert.equal(await flagsOf(false), 0x41);
});

test('certificates without revocation extensions report none', () => {
  const statement = new Map([['alg', -7], ['sig', Buffer.alloc(8)], ['x5c', [Buffer.from(SAMPLE_LEAF, 'base64')]]]);
  const d = describeAttestation(attestationObject('packed', statement));
  assert.equal(d.certificates[0].crlDistributionPoints, false);
  assert.deepEqual(d.certificates[0].urlsInCertificate, []);
  assert.deepEqual(d.certificates[0].ocspOrIssuerInfo, []);
});

test('the inspection reports the flags byte of the authenticator data', () => {
  const d = describeAttestation(attestationObject('none', new Map()));
  assert.deepEqual(d.flags, { userPresent: true, userVerified: true, attestedCredentialData: true, extensionData: false });
});
