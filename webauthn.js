#!/usr/bin/env node
/*
 * Drexton Forge — Account Door: WebAuthn (passkey) verification module.
 * ---------------------------------------------------------------
 * Pure parse/verify only: no database access, no state. Node built-in
 * `crypto` is the only import, keeping the door's zero-dependency rule.
 *
 * What lives here:
 *   - base64url helpers (WebAuthn speaks base64url on the wire)
 *   - a minimal CBOR decoder (definite-length maps/arrays/byte strings/
 *     text/ints — all an attestation object and a COSE key ever carry)
 *   - an authenticatorData parser (rpIdHash, flags, sign count, and the
 *     attested credential data when the AT flag stands)
 *   - COSE -> JWK conversion for EC2 / P-256 keys (ES256 only)
 *   - ES256 assertion signature verification:
 *       SHA-256(clientDataJSON) appended to authenticatorData, verified
 *       against the stored public key.
 */
'use strict';

const crypto = require('crypto');

/* ------------------------------------------------------------------ */
/* base64url                                                           */
/* ------------------------------------------------------------------ */

function b64urlEncode(buf) {
  return Buffer.from(buf).toString('base64')
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(str) {
  let s = String(str == null ? '' : str).replace(/-/g, '+').replace(/_/g, '/');
  while (s.length % 4) s += '=';
  return Buffer.from(s, 'base64');
}

/* ------------------------------------------------------------------ */
/* Minimal CBOR decoder (definite lengths only)                        */
/* ------------------------------------------------------------------ */

function cborDecode(buf, offset) {
  let pos = offset || 0;
  if (pos >= buf.length) throw new Error('cbor: out of input');
  const first = buf[pos];
  const major = first >> 5;
  const info = first & 0x1f;
  pos += 1;
  let len;
  if (info < 24) { len = info; }
  else if (info === 24) { len = buf[pos]; pos += 1; }
  else if (info === 25 && major !== 7) { len = buf.readUInt16BE(pos); pos += 2; }
  else if (info === 26 && major !== 7) { len = buf.readUInt32BE(pos); pos += 4; }
  else if (info === 27 && major !== 7) { len = Number(buf.readBigUInt64BE(pos)); pos += 8; }
  else if (major === 7) {
    // Simple values and floats.
    if (info === 20) return { value: false, next: pos };
    if (info === 21) return { value: true, next: pos };
    if (info === 22 || info === 23) return { value: null, next: pos };
    if (info === 25) { const v = readHalfFloat(buf, pos); return { value: v, next: pos + 2 }; }
    if (info === 26) return { value: buf.readFloatBE(pos), next: pos + 4 };
    if (info === 27) return { value: buf.readDoubleBE(pos), next: pos + 8 };
    throw new Error('cbor: unsupported simple value');
  } else {
    throw new Error('cbor: indefinite length not supported');
  }
  switch (major) {
    case 0: return { value: len, next: pos };
    case 1: return { value: -1 - len, next: pos };
    case 2: {
      if (pos + len > buf.length) throw new Error('cbor: byte string overruns input');
      return { value: buf.subarray(pos, pos + len), next: pos + len };
    }
    case 3: {
      if (pos + len > buf.length) throw new Error('cbor: text string overruns input');
      return { value: buf.toString('utf8', pos, pos + len), next: pos + len };
    }
    case 4: {
      const arr = [];
      let p = pos;
      for (let i = 0; i < len; i++) { const r = cborDecode(buf, p); arr.push(r.value); p = r.next; }
      return { value: arr, next: p };
    }
    case 5: {
      const map = new Map();
      let p = pos;
      for (let i = 0; i < len; i++) {
        const k = cborDecode(buf, p);
        const v = cborDecode(buf, k.next);
        map.set(k.value, v.value);
        p = v.next;
      }
      return { value: map, next: p };
    }
    case 6: return cborDecode(buf, pos); // tag: the value follows the tag number
    default: throw new Error('cbor: bad major type');
  }
}
function readHalfFloat(buf, pos) {
  const h = buf.readUInt16BE(pos);
  const sign = (h & 0x8000) ? -1 : 1;
  const exp = (h >> 10) & 0x1f;
  const frac = h & 0x03ff;
  if (exp === 0) return sign * (frac / 1024) * Math.pow(2, -14);
  if (exp === 31) return frac ? NaN : sign * Infinity;
  return sign * (1 + frac / 1024) * Math.pow(2, exp - 15);
}

/* ------------------------------------------------------------------ */
/* authenticatorData                                                   */
/* ------------------------------------------------------------------ */

function parseAuthenticatorData(buf) {
  if (!Buffer.isBuffer(buf) || buf.length < 37) return null;
  const rpIdHash = buf.subarray(0, 32);
  const flagByte = buf[32];
  const flags = {
    up: !!(flagByte & 0x01), // user present
    uv: !!(flagByte & 0x04), // user verified (fingerprint / face / PIN)
    at: !!(flagByte & 0x40), // attested credential data included
    ed: !!(flagByte & 0x80), // extension data included
  };
  const signCount = buf.readUInt32BE(33);
  let pos = 37;
  let attestedCredentialData = null;
  if (flags.at) {
    if (buf.length < pos + 18) return null;
    const aaguid = buf.subarray(pos, pos + 16); pos += 16;
    const credLen = buf.readUInt16BE(pos); pos += 2;
    if (buf.length < pos + credLen) return null;
    const credentialId = buf.subarray(pos, pos + credLen); pos += credLen;
    let decoded;
    try { decoded = cborDecode(buf, pos); } catch { return null; }
    attestedCredentialData = {
      aaguid,
      credentialId,
      credentialPublicKey: buf.subarray(pos, decoded.next), // raw COSE bytes
      cose: decoded.value,                                  // decoded COSE map
    };
    pos = decoded.next;
  }
  return { rpIdHash, flags, signCount, attestedCredentialData, rest: buf.subarray(pos) };
}

/* ------------------------------------------------------------------ */
/* COSE -> JWK (EC2 / P-256 / ES256 only)                              */
/* ------------------------------------------------------------------ */

function coseToJwk(coseBytes) {
  const decoded = cborDecode(Buffer.isBuffer(coseBytes) ? coseBytes : b64urlDecode(coseBytes));
  const map = decoded.value;
  if (!(map instanceof Map)) throw new Error('cose: not a map');
  if (map.get(1) !== 2) throw new Error('cose: key type is not EC2');
  if (map.get(3) !== -7) throw new Error('cose: algorithm is not ES256');
  if (map.get(-1) !== 1) throw new Error('cose: curve is not P-256');
  const x = map.get(-2);
  const y = map.get(-3);
  if (!Buffer.isBuffer(x) || x.length !== 32 || !Buffer.isBuffer(y) || y.length !== 32) {
    throw new Error('cose: coordinates are not 32-byte strings');
  }
  return { kty: 'EC', crv: 'P-256', x: b64urlEncode(x), y: b64urlEncode(y) };
}

/* ------------------------------------------------------------------ */
/* Assertion signature verification (ES256)                            */
/* ------------------------------------------------------------------ */

function verifyAssertion({ publicKeyJwk, authenticatorData, clientDataJSON, signature }) {
  const key = crypto.createPublicKey({ key: publicKeyJwk, format: 'jwk' });
  const clientHash = crypto.createHash('sha256').update(clientDataJSON).digest();
  const signed = Buffer.concat([authenticatorData, clientHash]);
  // WebAuthn ES256 signatures arrive ASN.1 DER encoded; Node's default
  // dsaEncoding for EC keys is 'der', which is exactly that.
  return crypto.verify('sha256', signed, key, signature);
}

module.exports = {
  b64urlEncode,
  b64urlDecode,
  cborDecode,
  parseAuthenticatorData,
  coseToJwk,
  verifyAssertion,
};
