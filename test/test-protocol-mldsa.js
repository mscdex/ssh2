'use strict';

const assert = require('assert');
const { generateKeyPairSync, randomBytes } = require('crypto');

const { parseKey, isSupportedKeyType } = require('../lib/protocol/keyParser.js');

const KEY_TYPE = 'ssh-mldsa44-ed25519';
const MLDSA44_PUBKEY_SZ = 1312;
const ED25519_PUBKEY_SZ = 32;
const COMPOSITE_PUBKEY_SZ = MLDSA44_PUBKEY_SZ + ED25519_PUBKEY_SZ;
const COMPOSITE_PRIVKEY_SZ = 32 + 32;

function writeString(buf, val, pos) {
  buf.writeUInt32BE(val.length, pos);
  val.copy(buf, pos + 4);
  return pos + 4 + val.length;
}

// Builds the SSH "wire" format public key blob for a composite key
function makeWirePub(compPub) {
  const typeBuf = Buffer.from(KEY_TYPE);
  const buf = Buffer.allocUnsafe(4 + typeBuf.length + 4 + compPub.length);
  let p = writeString(buf, typeBuf, 0);
  p = writeString(buf, compPub, p);
  assert.strictEqual(p, buf.length);
  return buf;
}

// Builds an (unencrypted) "openssh-key-v1" private key PEM, independent of the
// code under test
function makePrivPEM(compPub, compPriv, comment) {
  const pubBlob = makeWirePub(compPub);
  const typeBuf = Buffer.from(KEY_TYPE);
  const commentBuf = Buffer.from(comment);
  const privLen = 8
                  + 4 + typeBuf.length
                  + 4 + compPub.length
                  + 4 + compPriv.length
                  + 4 + commentBuf.length;
  const paddingLen = (8 - (privLen % 8)) || 8;
  const privSection = Buffer.allocUnsafe(privLen + paddingLen);
  const check = randomBytes(4);
  let p = 0;
  check.copy(privSection, p);
  check.copy(privSection, p += 4);
  p = writeString(privSection, typeBuf, p += 4);
  p = writeString(privSection, compPub, p);
  p = writeString(privSection, compPriv, p);
  p = writeString(privSection, commentBuf, p);
  for (let i = 1; i <= paddingLen; ++i)
    privSection[p++] = i;

  const buf = Buffer.allocUnsafe(15 + (4 + 4) + (4 + 4) + 4 + 4 + 4
                                 + pubBlob.length + 4 + privSection.length);
  let q = 0;
  buf.write('openssh-key-v1\0', q, 'binary');
  q += 15;
  q = writeString(buf, Buffer.from('none'), q);
  q = writeString(buf, Buffer.from('none'), q);
  q = writeString(buf, Buffer.alloc(0), q);
  buf.writeUInt32BE(1, q);
  q += 4;
  q = writeString(buf, pubBlob, q);
  q = writeString(buf, privSection, q);
  assert.strictEqual(q, buf.length);

  const b64 = buf.toString('base64').replace(/(.{64})/g, '$1\n');
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n`
       + '-----END OPENSSH PRIVATE KEY-----';
}

function makeTestKey(comment) {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const edPub = publicKey.export({ type: 'spki', format: 'der' }).slice(-32);
  const edSeed = privateKey.export({ type: 'pkcs8', format: 'der' })
                             .slice(-32);
  const compPub = Buffer.concat([randomBytes(MLDSA44_PUBKEY_SZ), edPub]);
  const compPriv = Buffer.concat([randomBytes(32), edSeed]);
  return { compPub, compPriv, comment };
}

{
  console.log('[1] binary public key blob parsing + round-trip');
  const { compPub, comment } = makeTestKey('mldsa test key');
  const wire = makeWirePub(compPub);

  let key = parseKey(wire);
  assert(!(key instanceof Error), `unexpected error: ${key && key.message}`);
  assert.strictEqual(key.type, KEY_TYPE);
  assert.strictEqual(key.comment, '');
  assert.strictEqual(key.isPrivateKey(), false);
  assert.strictEqual(key.getPublicPEM(), null);
  assert(key.getPublicSSH().equals(wire), 'getPublicSSH() round-trip failed');
  assert(key.equals(wire), 'equals() failed with original blob');

  // Same, but via the single-line (authorized_keys-style) text format
  const text = `${KEY_TYPE} ${wire.toString('base64')} ${comment}`;
  key = parseKey(text);
  assert(!(key instanceof Error), `unexpected error: ${key && key.message}`);
  assert.strictEqual(key.type, KEY_TYPE);
  assert.strictEqual(key.comment, comment);
  assert(key.getPublicSSH().equals(wire));
  console.log('    ... OK');
}

{
  console.log('[2] malformed composite public keys are rejected');
  const { compPub } = makeTestKey('');
  const bad = Buffer.concat([compPub, Buffer.alloc(1)]); // wrong length
  let wire = makeWirePub(bad);
  let res = parseKey(wire);
  assert(res instanceof Error);
  // The binary parse path falls back to a generic error for invalid data
  assert(/Unsupported key format|Malformed OpenSSH public key/
           .test(res.message));
  // The text (authorized_keys-style) path surfaces the specific error
  res = parseKey(`${KEY_TYPE} ${wire.toString('base64')}`);
  assert(res instanceof Error);
  assert.strictEqual(res.message, 'Malformed OpenSSH public key');
  // empty composite public key
  wire = makeWirePub(Buffer.alloc(0));
  res = parseKey(wire);
  assert(res instanceof Error);
  console.log('    ... OK');
}

{
  console.log('[3] private key (openssh-key-v1) parsing');
  const { compPub, compPriv, comment } = makeTestKey('test@example.com');
  const pem = makePrivPEM(compPub, compPriv, comment);

  const key = parseKey(pem);
  assert(!(key instanceof Error), `unexpected error: ${key && key.message}`);
  assert.strictEqual(key.type, KEY_TYPE);
  assert.strictEqual(key.comment, comment);
  assert.strictEqual(key.isPrivateKey(), true);
  const wire = makeWirePub(compPub);
  assert(key.getPublicSSH().equals(wire), 'private key public part mismatch');
  assert.strictEqual(key.getPrivatePEM() !== null, true);
  console.log('    ... OK');
}

{
  console.log('[4] getPrivatePEM() output re-parses to an equal key');
  const { compPub, compPriv } = makeTestKey('round trip');
  const pem = makePrivPEM(compPub, compPriv, 'round trip');
  const key = parseKey(pem);
  const reparsed = parseKey(key.getPrivatePEM());
  assert(!(reparsed instanceof Error),
         `unexpected error: ${reparsed && reparsed.message}`);
  assert.strictEqual(reparsed.type, KEY_TYPE);
  assert.strictEqual(reparsed.isPrivateKey(), true);
  assert(key.equals(reparsed), 're-parsed key not equal');
  assert(key.getPublicSSH().equals(reparsed.getPublicSSH()));
  console.log('    ... OK');
}

{
  console.log('[5] sign()/verify() return clear errors (no ML-DSA backend)');
  const { compPub, compPriv } = makeTestKey('');
  const privKey = parseKey(makePrivPEM(compPub, compPriv, ''));
  const pubKey = parseKey(makeWirePub(compPub));
  const data = Buffer.from('hello world');

  let res = privKey.sign(data);
  assert(res instanceof Error);
  assert(/ML-DSA-44 support/.test(res.message),
         `unexpected sign() error message: ${res.message}`);

  res = pubKey.verify(data, Buffer.alloc(2484));
  assert(res instanceof Error);
  assert(/ML-DSA-44 support/.test(res.message),
         `unexpected verify() error message: ${res.message}`);

  // public keys have no private key material
  res = pubKey.sign(data);
  assert(res instanceof Error);
  assert.strictEqual(res.message, 'No private key available');
  console.log('    ... OK');
}

{
  console.log('[6] isSupportedKeyType()');
  assert.strictEqual(isSupportedKeyType(KEY_TYPE), true);
  assert.strictEqual(isSupportedKeyType('ssh-rsa'), true);
  assert.strictEqual(isSupportedKeyType('ssh-unknown'), false);
  console.log('    ... OK');
}

// The agent protocol path is what enables client authentication using these
// keys today (the agent performs the composite signing), so make sure the key
// survives an agent identity listing round-trip
{
  console.log('[7] agent protocol identity round-trip');
  const { AgentProtocol } = require('../lib/agent.js');

  const { compPub, compPriv } = makeTestKey('agent test');
  const parsed = parseKey(makePrivPEM(compPub, compPriv, 'agent test'));
  assert(!(parsed instanceof Error));

  const client = new AgentProtocol(true);
  const server = new AgentProtocol(false);

  server.on('identities', (req) => {
    server.getIdentitiesReply(req, [{ pubKey: parsed }]);
  });

  client.pipe(server).pipe(client);

  client.getIdentities((err, keys) => {
    assert(!err, `agent error: ${err && err.message}`);
    assert.strictEqual(keys.length, 1);
    const key = keys[0];
    assert.strictEqual(key.type, KEY_TYPE);
    assert.strictEqual(key.comment, 'agent test');
    assert(key.getPublicSSH().equals(makeWirePub(compPub)),
           'agent identity public key mismatch');
    assert(parsed.equals(key), 'agent identity not equal to original');
    console.log('    ... OK');
    console.log('All tests passed');
  });
}
