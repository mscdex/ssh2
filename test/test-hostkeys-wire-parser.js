'use strict';

const assert = require('assert');
const { createPublicKey, generateKeyPairSync } = require('crypto');
const { readFileSync } = require('fs');
const { join } = require('path');
const {
  isSupportedKeyType,
  parseKey,
} = require('../lib/protocol/keyParser.js');
const {
  MAX_HOSTKEYS_PAYLOAD_LEN,
  MAX_HOSTKEYS,
  MAX_WIRE_PUBLIC_KEY_LEN,
  parseWirePublicKey,
} = require('../lib/protocol/wireKeyParser.js');
const handlers = require('../lib/protocol/handlers.misc.js');
const { MESSAGE } = require('../lib/protocol/constants.js');

function string(value) {
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(value);
  const result = Buffer.alloc(4 + bytes.length);
  result.writeUInt32BE(bytes.length, 0);
  bytes.copy(result, 4);
  return result;
}

function request(name, entries, wantReply = false) {
  return Buffer.concat([
    Buffer.from([MESSAGE.GLOBAL_REQUEST]),
    string(name),
    Buffer.from([wantReply ? 1 : 0]),
    ...entries.map(string),
  ]);
}

function keyBlob(...values) {
  return Buffer.concat(values.map(string));
}

const HOSTKEYS = 'hostkeys-00@openssh.com';
function protocol(server = false, authenticated = true) {
  const state = { deliveries: [], errors: [], disconnects: [], failures: 0 };
  const self = {
    _server: server,
    _authenticated: authenticated,
    _handlers: {
      GLOBAL_REQUEST: (p, name, wantReply, data) => {
        assert.strictEqual(p, self);
        state.deliveries.push({ name, wantReply, data });
      },
    },
    disconnect: (reason) => state.disconnects.push(reason),
    _destruct: () => { self._destruct = undefined; },
    _onError: (error) => state.errors.push(error),
    requestFailure: () => { ++state.failures; },
  };
  state.dispatch = (payload) => handlers[MESSAGE.GLOBAL_REQUEST](self, payload);
  return state;
}

const fixtureNames = [
  'openssh_old_rsa.pub',
  'openssh_old_dsa.pub',
  'openssh_old_ecdsa.pub',
];
if (isSupportedKeyType('ssh-ed25519'))
  fixtureNames.push('openssh_new_ed25519.pub');
const validKeys = [];
for (const name of fixtureNames) {
  const filename = join(__dirname, 'fixtures/keyParser', name);
  const parsed = parseKey(readFileSync(filename));
  assert(!(parsed instanceof Error));
  const blob = parsed.getPublicSSH();
  const wire = parseWirePublicKey(blob);
  assert(!(wire instanceof Error));
  assert.strictEqual(wire.type, parsed.type);
  assert.strictEqual(wire.isPrivateKey(), false);
  assert.strictEqual(wire.getPublicPEM(), parsed.getPublicPEM());
  assert.deepStrictEqual(wire.getPublicSSH(), blob);
  validKeys.push(blob);
}

// Check the remaining supported curves with ordinary generated public keys.
// Both compressed and uncompressed encodings must preserve their public point.
for (const [namedCurve, curve] of [
  ['secp384r1', 'nistp384'],
  ['secp521r1', 'nistp521'],
]) {
  const { publicKey } = generateKeyPairSync('ec', { namedCurve });
  const original = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(original.x, 'base64url');
  const y = Buffer.from(original.y, 'base64url');
  const points = [
    Buffer.concat([Buffer.from([4]), x, y]),
    Buffer.concat([Buffer.from([2 | (y[y.length - 1] & 1)]), x]),
  ];
  for (const point of points) {
    const blob = keyBlob(`ecdsa-sha2-${curve}`, curve, point);
    const wire = parseWirePublicKey(blob);
    assert(!(wire instanceof Error));
    assert.strictEqual(wire.isPrivateKey(), false);
    assert.deepStrictEqual(wire.getPublicSSH(), blob);
    const decoded = createPublicKey(wire.getPublicPEM());
    assert.deepStrictEqual(decoded.export({ format: 'jwk' }), original);
    validKeys.push(blob);
  }
}

// The real handler preserves valid notifications and empty lists.
{
  const state = protocol();
  state.dispatch(request(HOSTKEYS, validKeys, true));
  assert.strictEqual(state.errors.length, 0);
  assert.strictEqual(state.deliveries.length, 1);
  const delivery = state.deliveries[0];
  assert.strictEqual(delivery.name, HOSTKEYS);
  assert.strictEqual(delivery.wantReply, true);
  assert.strictEqual(delivery.data.length, validKeys.length);
  for (let i = 0; i < validKeys.length; ++i)
    assert.deepStrictEqual(delivery.data[i].getPublicSSH(), validKeys[i]);
}
{
  const state = protocol();
  state.dispatch(request(HOSTKEYS, []));
  assert.deepStrictEqual(state.deliveries[0].data, []);
  assert.strictEqual(state.errors.length, 0);
}

// Refuse an invalid role/phase before attempting any text-key interpretation.
const textKey = Buffer.from(
  '-----BEGIN RSA PRIVATE KEY-----\n'
  + 'a: a\n'.repeat(100)
  + 'BAD FOOTER'
);
for (const [server, authenticated] of [
  [true, false], [true, true], [false, false],
]) {
  const state = protocol(server, authenticated);
  assert.strictEqual(state.dispatch(request(HOSTKEYS, [textKey])), Infinity);
  assert.strictEqual(state.errors.length, 1);
  assert.strictEqual(state.deliveries.length, 0);
  assert.match(state.errors[0].message, /Unexpected hostkeys notification/);
}

function fields(blob) {
  const values = [];
  let pos = 0;
  while (pos < blob.length) {
    const length = blob.readUInt32BE(pos);
    pos += 4;
    values.push(blob.subarray(pos, pos + length));
    pos += length;
  }
  return values;
}
const rsa = fields(validKeys[0]);
const ecdsa = fields(validKeys[2]);
const edBlob = validKeys.find((blob) => fields(blob)[0].equals(
  Buffer.from('ssh-ed25519')
));
const highBitType = Buffer.from(rsa[0]);
highBitType[0] |= 0x80;
const invalidKeys = [
  textKey,
  Buffer.from('ssh-rsa not-a-binary-key'),
  Buffer.alloc(0),
  Buffer.from([0, 0, 0, 64, 1]),
  keyBlob('unknown-key', 'unsupported'),
  keyBlob(highBitType, ...rsa.slice(1)),
  Buffer.concat([validKeys[0], Buffer.from([0])]),
  validKeys[0].subarray(0, validKeys[0].length - 1),
  keyBlob('ssh-rsa', Buffer.alloc(0), rsa[2]),
  keyBlob('ssh-rsa', Buffer.from([0x80]), rsa[2]),
  keyBlob('ssh-rsa', Buffer.from([0, 1]), rsa[2]),
  keyBlob(ecdsa[0], 'nistp384', ecdsa[2]),
  keyBlob(ecdsa[0], ecdsa[1], ecdsa[2].subarray(1)),
];
if (edBlob) {
  const ed25519 = fields(edBlob);
  invalidKeys.push(
    keyBlob(ed25519[0], ed25519[1].subarray(1)),
    keyBlob(ed25519[0], Buffer.alloc(33))
  );
}
for (const blob of invalidKeys)
  assert(parseWirePublicKey(blob) instanceof Error);
const oversized = Buffer.alloc(MAX_WIRE_PUBLIC_KEY_LEN + 1);
assert(parseWirePublicKey(oversized) instanceof Error);

// Invalid/unknown entries are still skipped, and cannot hide valid later keys.
{
  const state = protocol();
  const entries = [validKeys[0], ...invalidKeys, validKeys[2]];
  state.dispatch(request(HOSTKEYS, entries));
  assert.strictEqual(state.errors.length, 0);
  assert.strictEqual(state.deliveries[0].data.length, 2);
  const keys = state.deliveries[0].data;
  assert.deepStrictEqual(keys[0].getPublicSSH(), validKeys[0]);
  assert.deepStrictEqual(keys[1].getPublicSSH(), validKeys[2]);
}

// Bounds apply to all entries, including empty or unsupported entries.
{
  const state = protocol();
  state.dispatch(request(HOSTKEYS, Array(MAX_HOSTKEYS).fill(Buffer.alloc(0))));
  assert.strictEqual(state.errors.length, 0);
  assert.deepStrictEqual(state.deliveries[0].data, []);
}
{
  const state = protocol();
  const entries = Array(MAX_HOSTKEYS + 1).fill(Buffer.alloc(0));
  state.dispatch(request(HOSTKEYS, entries));
  assert.strictEqual(state.errors.length, 1);
  assert.match(state.errors[0].message, /Hostkeys notification exceeds limits/);
  assert.strictEqual(state.deliveries.length, 0);
}
{
  const state = protocol();
  const payload = request(HOSTKEYS, [Buffer.alloc(MAX_HOSTKEYS_PAYLOAD_LEN)]);
  state.dispatch(payload);
  assert.strictEqual(state.errors.length, 1);
  assert.match(state.errors[0].message, /Hostkeys notification exceeds limits/);
}

// An invalid outer string frame remains a protocol error, not an ignored key.
{
  const state = protocol();
  const payload = request(HOSTKEYS, [validKeys[0]]);
  state.dispatch(payload.subarray(0, payload.length - 1));
  assert.strictEqual(state.errors.length, 1);
  assert.match(state.errors[0].message, /Malformed GLOBAL_REQUEST/);
}

// Shared parser state is clean after rejection, and other request types keep
// their original dispatch path, including proof requests and keepalives.
for (const name of ['hostkeys-prove-00@openssh.com', 'keepalive@openssh.com']) {
  const state = protocol(true, false);
  const payload = request(name, [Buffer.from('opaque request data')], true);
  state.dispatch(payload);
  assert.strictEqual(state.errors.length, 0);
  assert.strictEqual(state.deliveries[0].name, name);
  assert.strictEqual(state.deliveries[0].wantReply, true);
  const data = state.deliveries[0].data;
  assert.deepStrictEqual(data, string('opaque request data'));
}
