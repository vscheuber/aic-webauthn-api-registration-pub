// Reads the attestation a security key sent with a registration (attestationObject, CBOR) and describes it.
// Used by tools/inspect-attestation.mjs. It never returns the credential's public key.
import { X509Certificate } from 'node:crypto';
import { b64uDecode } from './util.mjs';

// Minimal CBOR decoder: unsigned/negative integers, byte and text strings, arrays, maps, tags (ignored),
// booleans and null. Maps come back as Map objects.
export function decodeCbor(buffer) {
  let offset = 0;
  const readLength = (info) => {
    if (info < 24) return info;
    if (info === 24) { offset += 1; return buffer[offset - 1]; }
    if (info === 25) { offset += 2; return buffer.readUInt16BE(offset - 2); }
    if (info === 26) { offset += 4; return buffer.readUInt32BE(offset - 4); }
    throw new Error('CBOR: unsupported length');
  };
  const readItem = () => {
    const head = buffer[offset++];
    const major = head >> 5;
    const info = head & 0x1f;
    if (major === 7) {
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22 || info === 23) return null;
      throw new Error('CBOR: unsupported simple value');
    }
    const n = readLength(info);
    switch (major) {
      case 0: return n;
      case 1: return -1 - n;
      case 2: { const v = buffer.subarray(offset, offset + n); offset += n; return Buffer.from(v); }
      case 3: { const v = buffer.subarray(offset, offset + n).toString('utf8'); offset += n; return v; }
      case 4: { const list = []; for (let i = 0; i < n; i++) list.push(readItem()); return list; }
      case 5: { const map = new Map(); for (let i = 0; i < n; i++) { const k = readItem(); map.set(k, readItem()); } return map; }
      case 6: return readItem();
      default: throw new Error('CBOR: unsupported item');
    }
  };
  return readItem();
}

const uuidFrom = (b) => {
  const h = b.toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
};

// URLs inside a certificate (CRL distribution points, OCSP responder, CA issuers), found by scanning the DER.
// crlDistributionPoints says whether the CRL distribution point extension (OID 2.5.29.31) is present at all.
function revocationInfo(cert) {
  const raw = cert.raw;
  const text = raw.toString('latin1');
  return {
    crlDistributionPoints: raw.includes(Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x1f])),
    ocspOrIssuerInfo: cert.infoAccess ? cert.infoAccess.split('\n').filter(Boolean) : [],
    urlsInCertificate: [...new Set(text.match(/https?:\/\/[A-Za-z0-9._~:\/?#@!$&'()*+,;=%-]+/g) || [])],
  };
}

function describeCertificate(der) {
  const cert = new X509Certificate(der);
  const key = cert.publicKey;
  return {
    ...revocationInfo(cert),
    subject: cert.subject.split('\n').join(', '),
    issuer: cert.issuer.split('\n').join(', '),
    notBefore: cert.validFrom,
    notAfter: cert.validTo,
    serialNumber: cert.serialNumber,
    sha256: cert.fingerprint256,
    keyType: key.asymmetricKeyType + (key.asymmetricKeyDetails && key.asymmetricKeyDetails.namedCurve ? ` ${key.asymmetricKeyDetails.namedCurve}` : ''),
    selfSigned: cert.checkIssued(cert),
    _cert: cert,
  };
}

// attestationObject: Buffer. Returns { format, aaguid, signatureAlgorithm, certificates[], chain, notes[] }.
export function describeAttestation(attestationObject) {
  const object = decodeCbor(attestationObject);
  const format = object.get('fmt');
  const statement = object.get('attStmt') || new Map();
  const authData = object.get('authData');
  const aaguid = authData && authData.length >= 53 ? uuidFrom(authData.subarray(37, 53)) : undefined;
  // The flags byte of the authenticator data: what the key itself says about this registration.
  const flagsByte = authData && authData.length > 32 ? authData[32] : undefined;
  const flags = flagsByte === undefined ? undefined : {
    userPresent: Boolean(flagsByte & 0x01),
    userVerified: Boolean(flagsByte & 0x04),
    attestedCredentialData: Boolean(flagsByte & 0x40),
    extensionData: Boolean(flagsByte & 0x80),
  };
  const result = { format, aaguid, flags, signatureAlgorithm: statement.get('alg'), certificates: [], chain: undefined, notes: [] };

  const x5c = statement.get('x5c');
  if (Array.isArray(x5c)) {
    const certs = x5c.map(describeCertificate);
    result.certificates = certs.map(({ _cert, ...visible }) => visible);
    const linked = certs.every((c, i) => i === certs.length - 1 || c._cert.checkIssued(certs[i + 1]._cert));
    const last = certs[certs.length - 1];
    result.chain = {
      length: certs.length,
      linked,
      rootIncluded: last ? last.selfSigned : false,
      trustAnchorNeeded: last ? (last.selfSigned ? last.subject : last.issuer) : undefined,
    };
    if (!linked) result.notes.push('The certificates in x5c do not link up (each should be issued by the next).');
  } else if (format === 'none') {
    result.notes.push('No attestation statement: the key (or the client) sent attestation "none". A DIRECT setting will refuse this.');
  } else if (format === 'packed' && !statement.has('x5c')) {
    result.notes.push('Packed self attestation: signed with the credential key itself, no certificate chain.');
  }
  return result;
}

// Accepts a RegistrationResponseJSON ({"response": {"attestationObject": "<base64url>"}}) as text.
export function describeFromResponseJson(text) {
  const parsed = JSON.parse(text);
  const encoded = parsed && parsed.response && parsed.response.attestationObject;
  if (!encoded) throw new Error('No response.attestationObject in the input: give a RegistrationResponseJSON file.');
  return describeAttestation(b64uDecode(encoded));
}
