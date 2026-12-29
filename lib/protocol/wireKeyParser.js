'use strict';

const {
  isSupportedKeyType,
  parseDERKey,
} = require('./keyParser.js');

// Bound work independently of transport compression and the number of valid
// keys. Invalid/unsupported entries still count against the notification limit.
const MAX_HOSTKEYS_PAYLOAD_LEN = 256 * 1024;
const MAX_HOSTKEYS = 128;
const MAX_WIRE_PUBLIC_KEY_LEN = MAX_HOSTKEYS_PAYLOAD_LEN;
const MAX_KEY_TYPE_LEN = 64;
const FIELD_COUNTS = new Map([
  ['ssh-rsa', 2],
  ['ssh-dss', 4],
  ['ssh-ed25519', 1],
  ['ecdsa-sha2-nistp256', 2],
  ['ecdsa-sha2-nistp384', 2],
  ['ecdsa-sha2-nistp521', 2],
]);
const CURVES = new Map([
  ['ecdsa-sha2-nistp256', ['nistp256', 32]],
  ['ecdsa-sha2-nistp384', ['nistp384', 48]],
  ['ecdsa-sha2-nistp521', ['nistp521', 66]],
]);

function isPositiveMPInt(value) {
  if (value.length === 0 || (value[0] & 0x80) !== 0)
    return false;
  // RFC 4251 mpints use a leading zero only to preserve a positive sign.
  if (value[0] === 0)
    return (value.length > 1 && (value[1] & 0x80) !== 0);
  return true;
}

function parseWirePublicKey(blob) {
  if (!Buffer.isBuffer(blob)
      || blob.length < 4
      || blob.length > MAX_WIRE_PUBLIC_KEY_LEN) {
    return new Error('Malformed binary public key');
  }

  let pos = 0;
  const readField = () => {
    if (blob.length - pos < 4)
      return;
    const length = blob.readUInt32BE(pos);
    pos += 4;
    if (length > blob.length - pos)
      return;
    const value = blob.subarray(pos, pos + length);
    pos += length;
    return value;
  };

  const typeBytes = readField();
  if (typeBytes === undefined
      || typeBytes.length === 0
      || typeBytes.length > MAX_KEY_TYPE_LEN) {
    return new Error('Malformed binary public key type');
  }
  for (let i = 0; i < typeBytes.length; ++i) {
    if (typeBytes[i] < 0x21 || typeBytes[i] > 0x7e)
      return new Error('Malformed binary public key type');
  }
  const type = typeBytes.toString('latin1');
  const fieldCount = FIELD_COUNTS.get(type);
  if (fieldCount === undefined || !isSupportedKeyType(type))
    return new Error('Unsupported binary public key type');

  const bodyStart = pos;
  const fields = [];
  for (let i = 0; i < fieldCount; ++i) {
    const field = readField();
    if (field === undefined)
      return new Error('Truncated binary public key field');
    fields.push(field);
  }
  if (pos !== blob.length)
    return new Error('Unexpected trailing binary public key data');

  if (type === 'ssh-rsa' || type === 'ssh-dss') {
    for (let i = 0; i < fields.length; ++i) {
      if (!isPositiveMPInt(fields[i]))
        return new Error('Malformed binary public key integer');
    }
  } else if (type === 'ssh-ed25519') {
    if (fields[0].length !== 32)
      return new Error('Malformed binary public key data');
  } else {
    const [curve, coordinateLength] = CURVES.get(type);
    if (!fields[0].equals(Buffer.from(curve)))
      return new Error('Binary public key curve does not match its type');
    const point = fields[1];
    const validPointSize = (
      (point[0] === 4 && point.length === 1 + 2 * coordinateLength)
      || ((point[0] === 2 || point[0] === 3)
          && point.length === 1 + coordinateLength)
    );
    if (!validPointSize)
      return new Error('Malformed binary public key point');
  }

  // The binary decoder constructs the existing public-key representation.
  // A fresh view also prevents an inherited parser cursor on the caller's blob.
  // Never send wire data through the printable/private-key parseKey fallback.
  try {
    return parseDERKey(blob.subarray(bodyStart), type);
  } catch {
    return new Error('Malformed binary public key');
  }
}

module.exports = {
  MAX_HOSTKEYS_PAYLOAD_LEN,
  MAX_HOSTKEYS,
  MAX_WIRE_PUBLIC_KEY_LEN,
  parseWirePublicKey,
};
