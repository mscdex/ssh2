'use strict';

// SSH certificate user authentication (OpenSSH PROTOCOL.certkeys).
//
// The ssh2 server does not implement certificate verification, so these tests
// check the USERAUTH_REQUEST the client sends the way OpenSSH's sshd does
// (auth2-pubkey.c): the public key algorithm must be the certificate variant of
// the signature algorithm, the public key blob must be the certificate, and the
// signature must name the plain signature algorithm and verify with the
// matching hash. For RSA this means rsa-sha2-256/512, never SHA-1 ssh-rsa,
// because the server advertises server-sig-algs.
//
// Fixtures: id_*-cert.pub were signed with a throwaway CA:
//   ssh-keygen -s ca -I test -n "Key User" id_<type>.pub

const assert = require('assert');

const Client = require('../lib/client.js');
const { readString } = require('../lib/protocol/utils.js');
const { sigSSHToASN1 } = require('../lib/protocol/utils.js');

const {
  fixture,
  fixtureKey,
  mustCall,
  setup,
} = require('./common.js');

const serverCfg = { hostKeys: [ fixtureKey('ssh_host_rsa_key').raw ] };

const debug = false;

const HASH_BY_SIG_ALGO = {
  'rsa-sha2-256': 'sha256',
  'rsa-sha2-512': 'sha512',
};

function certBlob(certFile) {
  return Buffer.from(fixture(certFile).toString().trim().split(/\s+/)[1],
                     'base64');
}

// Split an SSH signature blob (string algo, string sig) into its parts.
function parseSigBlob(blob) {
  const algo = readString(blob, 0, true);
  const sig = readString(blob, 4 + Buffer.byteLength(algo));
  assert(algo !== undefined && sig !== undefined, 'Malformed signature blob');
  return { algo, sig };
}

[
  { desc: 'RSA certificate',
    key: 'id_rsa', sigAlgo: 'rsa-sha2-256' },
  { desc: 'ECDSA certificate',
    key: 'id_ecdsa', sigAlgo: 'ecdsa-sha2-nistp256' },
  { desc: 'Ed25519 certificate',
    key: 'id_ed25519', sigAlgo: 'ssh-ed25519' },
].forEach(({ desc, key, sigAlgo }) => {
  const clientKey = fixtureKey(key);
  const certFile = `${key}-cert.pub`;
  const username = 'Key User';
  const { server } = setup(
    desc,
    {
      client: {
        username,
        privateKey: clientKey.raw,
        certificate: fixture(certFile).toString(),
      },
      server: serverCfg,

      debug,
    }
  );

  server.on('connection', mustCall((conn) => {
    let authAttempt = 0;
    conn.on('authentication', mustCall((ctx) => {
      switch (++authAttempt) {
        case 1:
          assert(ctx.method === 'none', `Wrong auth method: ${ctx.method}`);
          return ctx.reject();
        case 3:
          assert(ctx.signature, 'Missing publickey signature');
        // FALLTHROUGH
        case 2:
          assert(ctx.method === 'publickey',
                 `Wrong auth method: ${ctx.method}`);
          assert.strictEqual(ctx.key.algo,
                             `${sigAlgo}-cert-v01@openssh.com`,
                             'Wrong public key algorithm');
          assert.deepStrictEqual(ctx.key.data, certBlob(certFile),
                                 'Public key blob is not the certificate');
          break;
      }
      if (ctx.signature) {
        // The server leaves signatures for unknown (certificate) algorithms
        // untouched, so this is the raw SSH signature blob.
        const parsed = parseSigBlob(ctx.signature);
        assert.strictEqual(parsed.algo, sigAlgo, 'Wrong signature algorithm');
        const sig = sigSSHToASN1(parsed.sig, sigAlgo);
        assert(sig, 'Cannot convert signature');
        const result =
          clientKey.key.verify(ctx.blob, sig, HASH_BY_SIG_ALGO[sigAlgo]);
        assert(result === true, 'Could not verify publickey signature');
      }
      ctx.accept();
    }, 3)).on('ready', mustCall(() => {
      conn.end();
    }));
  }));
});

// A certificate for a different key type is refused before connecting.
{
  const client = new Client();
  assert.throws(() => {
    client.connect({
      host: '127.0.0.1',
      port: 1,
      username: 'Key User',
      privateKey: fixtureKey('id_rsa').raw,
      certificate: fixture('id_ecdsa-cert.pub').toString(),
    });
  }, /does not match private key type/);
}
