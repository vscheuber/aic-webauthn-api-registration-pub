// Conversion between the journey's callbacks and standard WebAuthn JSON.
//   MetadataCallback data  ->  PublicKeyCredentialCreationOptionsJSON (what an authenticator needs)
//   RegistrationResponseJSON -> the string the journey expects in the webAuthnOutcome HiddenValueCallback
import { b64uDecode, b64uEncode, int8List, fromInt8List } from './util.mjs';

function parseJsonField(structured, legacy, fallback) {
  if (structured !== undefined && structured !== null && structured !== '') return structured;
  if (typeof legacy === 'string' && legacy.trim() !== '') {
    try { return JSON.parse(legacy); } catch { /* try the comma separated form */ }
    try { return JSON.parse(`[${legacy}]`); } catch { return fallback; }
  }
  return fallback;
}

// A credential descriptor id arrives as a list of signed bytes; WebAuthn JSON wants base64url.
function toDescriptor(entry) {
  const id = Array.isArray(entry.id) ? b64uEncode(Int8Array.from(entry.id)) : String(entry.id);
  return { type: entry.type || 'public-key', id };
}

export function creationOptionsFromMetadata(data, { host }) {
  const rpIdRaw = data._relyingPartyId !== undefined ? data._relyingPartyId : data.relyingPartyId;
  const rpId = typeof rpIdRaw === 'string' && rpIdRaw.length > 0 ? rpIdRaw : host; // empty = the tenant domain
  const name = data.displayName || data.userName;
  const selection = parseJsonField(data._authenticatorSelection, data.authenticatorSelection, {});
  const params = parseJsonField(data._pubKeyCredParams, data.pubKeyCredParams, [{ type: 'public-key', alg: -7 }]);
  const exclude = parseJsonField(data._excludeCredentials, data.excludeCredentials, []);
  return {
    rp: { id: rpId, name: data.relyingPartyName },
    // The browser SDK uses the characters of userId as the user handle bytes; do the same.
    user: { id: b64uEncode(Buffer.from(String(data.userId), 'utf8')), name, displayName: name },
    challenge: b64uEncode(Buffer.from(data.challenge, 'base64')),
    pubKeyCredParams: params,
    timeout: Number(data.timeout) || 60000,
    excludeCredentials: (Array.isArray(exclude) ? exclude : []).map(toDescriptor),
    authenticatorSelection: selection,
    attestation: data.attestationPreference || 'none',
    extensions: data.extensions || {},
  };
}

// response: RegistrationResponseJSON { id, rawId, type, authenticatorAttachment?, response: { clientDataJSON, attestationObject } }
export function outcomeFromRegistration(response, { supportsJsonResponse }) {
  const clientDataJSON = b64uDecode(response.response.clientDataJSON).toString('utf8');
  const attestationObject = b64uDecode(response.response.attestationObject);
  const credentialId = response.id || b64uEncode(b64uDecode(response.rawId));
  const legacy = `${clientDataJSON}::${int8List(attestationObject)}::${credentialId}`;
  if (!supportsJsonResponse) return legacy;
  return JSON.stringify({ authenticatorAttachment: response.authenticatorAttachment || 'cross-platform', legacyData: legacy });
}

// Reverse of outcomeFromRegistration, used by tests.
export function registrationFromOutcome(outcome) {
  let legacy = outcome;
  let attachment;
  try {
    const wrapper = JSON.parse(outcome);
    legacy = wrapper.legacyData;
    attachment = wrapper.authenticatorAttachment;
  } catch { /* plain string */ }
  const [clientDataJSON, attestation, id] = legacy.split('::');
  return { clientDataJSON, attestationObject: fromInt8List(attestation), id, attachment };
}
