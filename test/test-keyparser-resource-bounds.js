'use strict';

const assert = require('assert');
const { spawnSync } = require('child_process');
const { readFileSync } = require('fs');
const { join } = require('path');
const { parseKey } = require('../lib/protocol/keyParser.js');

const FIXTURES = join(__dirname, 'fixtures/keyParser');
const fixture = (name) => readFileSync(join(FIXTURES, name), 'utf8').trim();

function parsed(input, name) {
  const result = parseKey(input);
  assert(!(result instanceof Error), `${name}: ${result.message}`);
  return Array.isArray(result) ? result[0] : result;
}

function expectError(input, name) {
  assert(parseKey(input) instanceof Error, name);
}

if (process.argv[2] === '--resource-child') {
  const kind = process.argv[3];
  const sizes = (kind === 'pem' ? [12000, 24000] : [6400, 12800]);
  const results = [];
  for (const rows of sizes) {
    let text;
    if (kind === 'pem') {
      text = '-----BEGIN RSA PRIVATE KEY-----\n'
        + 'a: a\n'.repeat(rows) + 'BAD FOOTER';
    } else if (kind === 'ppk') {
      text = 'PuTTY-User-Key-File-2: ssh-rsa\nEncryption: none\n'
        + 'Comment: x\nPublic-Lines: 1\n'
        + 'A\nPrivate-Lines: 1\n'.repeat(rows) + 'X';
    } else if (kind === 'rfc') {
      text = '---- BEGIN SSH2 PUBLIC KEY ----\n'
        + 'Comment: A\n'.repeat(rows)
        + 'AAAA\n---- END SSH2 PUBLIC KEY ----';
    } else {
      throw new Error('Unknown resource test');
    }
    const started = process.cpuUsage();
    expectError(text, kind);
    const cpu = process.cpuUsage(started);
    results.push({ bytes: Buffer.byteLength(text),
                   cpuMs: (cpu.user + cpu.system) / 1000 });
  }
  process.stdout.write(JSON.stringify(results));
} else {
  // Compare actual public representations, not recognition internals.
  for (const name of ['openssh_old_rsa', 'openssh_old_dsa',
                      'openssh_old_ecdsa', 'ppk_rsa']) {
    const text = fixture(name);
    const expected = parsed(text, name);
    for (const newline of ['\n', '\r\n']) {
      const result = parsed(text.replace(/\r?\n/g, newline), name);
      assert.strictEqual(result.type, expected.type);
      assert.strictEqual(result.comment, expected.comment);
      assert.deepStrictEqual(result.getPublicSSH(), expected.getPublicSSH());
    }
  }

  // Encrypted metadata still reaches the existing passphrase-required result.
  for (const name of ['openssh_old_rsa_enc', 'openssh_old_dsa_enc',
                      'openssh_old_ecdsa_enc', 'ppk_rsa_enc', 'ppk_dsa_enc']) {
    for (const newline of ['\n', '\r\n']) {
      const result = parseKey(fixture(name).replace(/\r?\n/g, newline));
      assert(result instanceof Error);
      assert(/no passphrase/i.test(result.message), name);
    }
  }

  for (let i = 1; i <= 6; ++i) {
    const name = `rfc4716_rsa${i === 1 ? '' : i}.pub`;
    const expected = JSON.parse(fixture(`${name}.result`));
    for (const newline of ['\n', '\r\n']) {
      const key = parsed(fixture(name).replace(/\r?\n/g, newline), name);
      assert.strictEqual(key.comment, expected.comment);
      assert.strictEqual(key.getPublicSSH().toString('base64'),
                         expected.publicSSH);
    }
  }

  const rsa = parsed(fixture('openssh_old_rsa'), 'RSA fixture');
  assert.strictEqual(parseKey(rsa), rsa, 'already-parsed identity');
  assert.deepStrictEqual(parsed(rsa.getPublicSSH(), 'binary fallback')
                          .getPublicSSH(), rsa.getPublicSSH());
  const pem = fixture('openssh_old_rsa');
  const firstNL = pem.indexOf('\n');
  const withHeaders = (headers) => {
    return pem.slice(0, firstNL + 1) + headers + pem.slice(firstNL + 1);
  };
  assert.deepStrictEqual(
    parsed(withHeaders('X-Comment: value\n'.repeat(600)), 'many PEM headers')
      .getPublicSSH(), rsa.getPublicSSH()
  );
  expectError(withHeaders('X: a\n'.repeat(1025)), 'PEM header count');
  expectError(withHeaders(`X: ${'a'.repeat(65536)}\n`), 'PEM header bytes');
  expectError(pem.replace('END RSA PRIVATE', 'END DSA PRIVATE'),
              'mismatched PEM footer');

  // PuTTY section counts and final boundaries are now authoritative.
  const ppk = fixture('ppk_rsa');
  for (const section of ['Public-Lines', 'Private-Lines']) {
    const count = Number(ppk.match(new RegExp(`${section}: ([0-9]+)`))[1]);
    expectError(ppk.replace(`${section}: ${count}`,
                            `${section}: ${count + 1}`), section);
    expectError(ppk.replace(`${section}: ${count}`,
                            `${section}: 4294967295`), `${section} huge count`);
  }
  expectError(`${ppk}\nUnexpected trailing data`, 'PPK trailing data');

  const encoded = rsa.getPublicSSH().toString('base64');
  const rfc = (headers, width) => {
    const body = encoded.match(new RegExp(`.{1,${width || 64}}`, 'g'))
                        .join('\n');
    return '---- BEGIN SSH2 PUBLIC KEY ----\n'
      + (headers ? `${headers}\n` : '') + body
      + '\n---- END SSH2 PUBLIC KEY ----';
  };
  const continuedComment = (value) => {
    const parts = value.match(/.{1,50}/g);
    return parts.map((part, i) => {
      return (i === 0 ? 'Comment: ' : '') + part
        + (i + 1 < parts.length ? String.fromCharCode(92) : '');
    }).join('\n');
  };
  const comment = 'z'.repeat(1022);
  assert.strictEqual(parsed(rfc(continuedComment(`"${comment}"`)),
                            'continued comment').comment, comment);
  expectError(rfc(continuedComment(`"${comment}z"`)), 'RFC value limit');
  assert.deepStrictEqual(parsed(rfc(`X: ${'a'.repeat(69)}`, 72),
                               '72-character lines').getPublicSSH(),
                         rsa.getPublicSSH());
  expectError(rfc(`X: ${'a'.repeat(70)}`), '73-character header line');
  expectError(rfc('', 73), '73-character data line');
  expectError(rfc('Comment: ' + String.fromCharCode(92)),
              'unterminated continuation');
  assert.deepStrictEqual(parsed(rfc('X: a\n'.repeat(600).trim()),
                               'many RFC headers').getPublicSSH(),
                         rsa.getPublicSSH());
  expectError(rfc('X: a\n'.repeat(1025).trim()), 'RFC header count');

  // Check raw budgets before UTF-8 copying or whitespace trimming.
  const huge = Buffer.alloc(1024 * 1024 + 1);
  huge.utf8Slice = () => {
    throw new Error('Unexpected UTF-8 conversion');
  };
  assert(/maximum size/.test(parseKey(huge).message));
  assert(/maximum size/.test(parseKey('\u20ac'.repeat(400000)).message));
  assert(/line count/.test(parseKey('\n'.repeat(32768)).message));

  // Subprocesses bound failures if synchronous regex work is reintroduced.
  // Every measured subject is below the 1 MiB input limit.
  for (const kind of ['pem', 'ppk', 'rfc']) {
    const child = spawnSync(process.execPath,
                            [__filename, '--resource-child', kind], {
                              encoding: 'utf8', timeout: 5000,
                            });
    assert.strictEqual(child.error, undefined, `${kind}: resource watchdog`);
    assert.strictEqual(child.status, 0, `${kind}: ${child.stderr}`);
    const results = JSON.parse(child.stdout);
    for (const result of results) {
      assert(result.bytes < 1024 * 1024);
      // Generous CPU budget, far above fixed linear parsing at these sizes.
      assert(result.cpuMs < 500, `${kind}: ${result.cpuMs}ms CPU`);
    }
  }
}
