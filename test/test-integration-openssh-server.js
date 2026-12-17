'use strict';

const assert = require('assert');
const { spawn, spawnSync } = require('child_process');
const { chmodSync, readdirSync, realpathSync, statSync } = require('fs');
const { createServer } = require('net');
const { username } = require('os').userInfo();
const { dirname, join } = require('path');
const readline = require('readline');

const Client = require('../lib/client.js');

const {
  fixtureKey,
  FIXTURES_DIR,
  mustCall,
} = require('./common.js');

const SPAWN_OPTS = { windowsHide: true, env: process.env };
const SERVER_TIMEOUT = 5000;

const debug = (process.env.TESTS_DEBUG === '1') || false;
let opensshPath = process.env.OPENSSH_SERVER || 'sshd';
let sshdSessionPath;
let sshdAuthPath;
let opensshVer;

if (process.platform === 'win32') {
  // TODO: figure out why this test is failing on Windows
  console.log('Skipping OpenSSH integration tests on Windows');
  process.exit(0);
}
if (process.platform === 'darwin') {
  // Skip due to BSM audit issues with Apple's patched sshd
  console.log('Skipping OpenSSH integration tests on macOS');
  process.exit(0);
}

// Fix file modes to avoid OpenSSH complaints about keys' permissions
for (const file of readdirSync(FIXTURES_DIR, { withFileTypes: true })) {
  if (file.isFile())
    chmodSync(join(FIXTURES_DIR, file.name), 0o600);
}

{
  // Get OpenSSH version first
  const {
    error, stderr, stdout
  } = spawnSync(opensshPath, ['-V'], SPAWN_OPTS);

  if (error) {
    console.error('OpenSSH server is required for these tests');
    process.exitCode = 5;
    return;
  }

  const re = /^OpenSSH_([\d.]+)/;
  let m = re.exec(stdout.toString());
  if (!m || !m[1]) {
    m = re.exec(stderr.toString());
    if (!m || !m[1]) {
      console.error('OpenSSH server is required for these tests');
      process.exitCode = 5;
      return;
    }
  }

  let isPath = false;
  try {
    statSync(opensshPath);
    isPath = true;
  } catch (ex) {
    if (ex.code !== 'ENOENT')
      throw ex;
  }
  if (isPath) {
    // If the OpenSSH server is an absolute or relative path, look for
    // sshd-session/sshd-auth (9.8+) alongside the server binary. Otherwise just
    // have OpenSSH server look for them at their compile-time paths.
    opensshPath = realpathSync(opensshPath);
    sshdSessionPath = join(dirname(opensshPath), 'sshd-session');
    sshdAuthPath = join(dirname(opensshPath), 'sshd-auth');
  }

  opensshVer = m[1];
  console.log(`Testing with OpenSSH version: ${opensshVer}`);
  opensshVer = opensshVer.split('.').map((s) => (+s));
}

// OpenSSH 9.8 disabled DSA support at compile time, so let's not assume that
// the available binary was compiled with it explicitly re-added at compile
// time.
const openSSHSupportsDSA =
  (opensshVer[0] < 9 || (opensshVer[0] === 9 && opensshVer[1] <= 7));

// OpenSSH 9.9+
const openSSHSupportsMLKEM =
  (opensshVer[0] > 9 || (opensshVer[0] === 9 && opensshVer[1] >= 9));

[
  { desc: 'Connection host key is filtered out',
    clientKey: fixtureKey('id_ecdsa') },
].forEach((test) => {
  const { desc, clientKey } = test;
  const { client } = setup(
    desc,
    {
      server: {
        hostKey: fixtureKey('ssh_host_rsa_key').fullPath,
      },
      client: { privateKey: clientKey.key },
      debug,
    }
  );

  client.on('ready', mustCall(() => {}));
  client.on('hostkeys', mustCall((keys) => {
    assert.strictEqual(keys.length, 1);
    assert.deepStrictEqual(
      keys[0].getPublicSSH(),
      fixtureKey('ssh_host_rsa_key').key.getPublicSSH()
    );
    client.end();
  }));
});


function setup(title, configs) {
  const {
    client: clientCfg,
    server: serverCfg,
    timeout: timeout_,
    debug,
  } = configs;
  let clientClose = false;
  let serverClose = false;
  let server;
  const msg = (text) => {
    return `${title}: ${text}`;
  };

  const timeout = (typeof timeout_ === 'number'
                   ? timeout_
                   : SERVER_TIMEOUT);

  if (debug) {
    clientCfg.debug = (...args) => {
      console.log(`[${title}][CLIENT]`, ...args);
    };
  }

  const client = new Client();
  client.on('close', mustCall(onClose));
  client.on('error', onError);

  function onError(err) {
    const which = (arguments.length >= 3 ? 'server' : 'client');
    assert(false, msg(`Unexpected ${which} error: ${err}`));
  }

  function onClose() {
    if (arguments.length >= 3) {
      assert(!clientClose, msg('Received multiple close events for server'));
      clientClose = true;
    } else {
      assert(!serverClose, msg('Received multiple close events for client'));
      serverClose = true;
    }
  }

  process.nextTick(mustCall(() => {
    const hostKeys = (
      Array.isArray(serverCfg.hostKey) ? serverCfg.hostKey : [serverCfg.hostKey]
    );
    for (let i = 0; i < hostKeys.length; ++i) {
      if (typeof hostKeys[i].fullPath === 'string')
        hostKeys[i] = hostKeys[i].fullPath;
    }
    const clientPublicKey =
      clientCfg.privateKey.type
      + ' '
      + clientCfg.privateKey.getPublicSSH().toString('base64');
    const args = [
      '-i',
      '-D',
      '-e',
      '-f', '/dev/null',
      '-o', 'UsePAM=no',
      '-o', `AuthorizedKeysCommand=/usr/bin/printf '%%s' '${clientPublicKey}'`,
      '-o', `AuthorizedKeysCommandUser=${username}`,
      '-o', 'AuthorizedKeysFile=none',

      '-d',
      '-o', 'KbdInteractiveAuthentication=no',
      '-o', 'HostbasedAuthentication=no',
      '-o', 'PasswordAuthentication=no',
      '-o', 'PubkeyAuthentication=yes',
    ];
    for (const hostKeyPath of hostKeys)
      args.unshift('-h', hostKeyPath);

    if (sshdSessionPath !== undefined)
      args.push('-o', `SshdSessionPath=${sshdSessionPath}`);
    if (sshdAuthPath !== undefined)
      args.push('-o', `SshdAuthPath=${sshdAuthPath}`);

    if (openSSHSupportsDSA) {
      args.push('-o', 'HostKeyAlgorithms=+ssh-dss');
      args.push('-o', 'PubkeyAcceptedKeyTypes=+ssh-dss');
      args.push('-o', 'PubkeyAcceptedAlgorithms=+ssh-dss');
    }

    if (openSSHSupportsMLKEM)
      args.push('-o', 'KexAlgorithms=+mlkem768x25519-sha256');

    args.push('-o', 'HostKeyAlgorithms=+ssh-rsa');
    args.push('-o', 'PubkeyAcceptedKeyTypes=+ssh-rsa');
    args.push('-o', 'PubkeyAcceptedAlgorithms=+ssh-rsa');

    server = spawn(opensshPath, args, SPAWN_OPTS);
    server.on('spawn', () => {
      const proxy = createServer((socket) => {
        proxy.close();
        socket.pipe(server.stdin);
        server.stdout.pipe(socket);
      });
      proxy.listen(0, 'localhost', () => {
        clientCfg.host = proxy.address().address;
        clientCfg.port = proxy.address().port;
        clientCfg.user = username;
        clientCfg.privateKey = clientCfg.privateKey.getPrivatePEM();
        client.connect(clientCfg);
      });
    });

    if (debug) {
      readline.createInterface({
        input: server.stderr
      }).on('line', (line) => {
        console.error(`[${title}][SERVER][STDERR]`, line);
      });
    } else {
      server.stderr.resume();
    }

    server.on('error', (err) => {
      onError(err, null, null);
    }).on('close', (code) => {
      clearTimeout(server.timer);
      // For some reason, perhaps to do with running as non-root, OpenSSH server
      // will exit with code 255 upon successful, clean disconnect
      if (code !== 0 && code !== 255)
        return onError(new Error(`Non-zero exit code ${code}`), null, null);
      onClose(null, null, null);
    });

    server.timer = setTimeout(() => {
      assert(false, msg('Server timeout'));
    }, timeout);
  }));

  return { client };
}
