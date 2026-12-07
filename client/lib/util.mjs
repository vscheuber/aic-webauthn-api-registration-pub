// Small encoding helpers shared by the client modules.
import crypto from 'node:crypto';

export const b64uEncode = (bytes) => Buffer.from(bytes).toString('base64url');
export const b64uDecode = (text) => Buffer.from(String(text), 'base64url');

// The journey's callback format carries binary data as a list of signed bytes: "1,2,-3,...".
export const int8List = (bytes) => Array.from(Int8Array.from(Buffer.from(bytes))).join(',');
export const fromInt8List = (text) => Buffer.from(Int8Array.from(String(text).split(',').map(Number)).buffer);

export const sha256 = (data) => crypto.createHash('sha256').update(data).digest();
