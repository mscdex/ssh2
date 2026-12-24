'use strict';

// RFC 8332 section 3: an RSA signature names the algorithm it was made with,
// which can differ from the one in the request. Some clients (libssh, e.g.
// TablePlus) request 'ssh-rsa' and sign with 'rsa-sha2-256'.

const assert = require('assert');
const handlers = require('../lib/protocol/handlers.misc.js');
const { MESSAGE } = require('../lib/protocol/constants.js');
const { fixtureKey, mustCall } = require('./common.js');

const HASH_ALGOS = {
  'ssh-rsa': 'sha1',
  'rsa-sha2-256': 'sha256',
  'rsa-sha2-512': 'sha512',
};

const sessionID = Buffer.from('fake session id');
const key = fixtureKey('openssh_new_rsa').key;

function sshString(value) {
  const buf = Buffer.from(value);
  const len = Buffer.alloc(4);
  len.writeUInt32BE(buf.length, 0);
  return Buffer.concat([ len, buf ]);
}

// Builds a USERAUTH_REQUEST whose request names `keyAlgo` and whose signature
// is made with, and names, `sigAlgo`
function userauthRequest(method, keyAlgo, sigAlgo, sigName = sigAlgo) {
  const fields = [
    Buffer.from([ MESSAGE.USERAUTH_REQUEST ]),
    sshString('user'),
    sshString('ssh-connection'),
    sshString(method),
  ];
  if (method === 'publickey')
    fields.push(Buffer.from([ 1 ]));
  fields.push(sshString(keyAlgo), sshString(key.getPublicSSH()));
  if (method === 'hostbased')
    fields.push(sshString('client.example.com'), sshString('clientuser'));
  const signed = Buffer.concat(fields);
  const data = Buffer.concat([ sshString(sessionID), signed ]);
  const signature = key.sign(data, HASH_ALGOS[sigAlgo]);
  assert(!(signature instanceof Error), `Could not sign: ${signature}`);
  return Buffer.concat([
    signed,
    sshString(Buffer.concat([ sshString(sigName), sshString(signature) ])),
  ]);
}

function parseRequest(payload, cb) {
  const protocol = {
    _kex: { sessionID },
    _authsQueue: [],
    _handlers: {
      USERAUTH_REQUEST: mustCall((self, user, service, method, data) => {
        cb(data);
      }),
    },
  };
  handlers[MESSAGE.USERAUTH_REQUEST](protocol, payload);
}

for (const method of [ 'publickey', 'hostbased' ]) {
  for (const [ keyAlgo, sigAlgo ] of [
    // The signature uses the algorithm requested
    [ 'ssh-rsa', 'ssh-rsa' ],
    [ 'rsa-sha2-256', 'rsa-sha2-256' ],
    [ 'rsa-sha2-512', 'rsa-sha2-512' ],
    // The signature uses another RSA signature algorithm
    [ 'ssh-rsa', 'rsa-sha2-256' ],
    [ 'ssh-rsa', 'rsa-sha2-512' ],
    [ 'rsa-sha2-256', 'rsa-sha2-512' ],
  ]) {
    const desc = `${method}: '${keyAlgo}' requested, signed with '${sigAlgo}'`;
    parseRequest(userauthRequest(method, keyAlgo, sigAlgo), (data) => {
      assert.strictEqual(data.keyAlgo, 'ssh-rsa', desc);
      assert.strictEqual(data.hashAlgo || 'sha1', HASH_ALGOS[sigAlgo], desc);
      assert(key.verify(data.blob, data.signature, data.hashAlgo),
             `${desc}: signature does not verify`);
    });
  }

  // A signature naming a non-RSA algorithm is left alone
  {
    const desc = `${method}: RSA signature named 'ssh-ed25519'`;
    const payload =
      userauthRequest(method, 'rsa-sha2-256', 'rsa-sha2-256', 'ssh-ed25519');
    parseRequest(payload, (data) => {
      assert.strictEqual(data.hashAlgo, 'sha256', desc);
      assert(!key.verify(data.blob, data.signature, data.hashAlgo),
             `${desc}: signature header was removed`);
    });
  }
}
