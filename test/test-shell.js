'use strict';

const assert = require('assert');
const { inspect } = require('util');

const {
  mustCall,
  mustCallAtLeast,
  setupSimple,
} = require('./common.js');

const DEBUG = false;

const setup = setupSimple.bind(undefined, DEBUG);

{
  const { client, server } = setup('Simple shell()');

  const OUTPUT = 'shell output!\n';

  server.on('connection', mustCall((conn) => {
    conn.on('ready', mustCall(() => {
      conn.on('session', mustCall((accept, reject) => {
        const session = accept();
        session.on('pty', mustCall((accept, reject, info) => {
          accept();
          session.on('shell', mustCall((accept, reject) => {
            let input = '';
            const stream = accept();
            stream.write(OUTPUT);
            stream.on('data', mustCallAtLeast((data) => {
              input += data;
              if (input === 'exit\n') {
                stream.end();
                conn.end();
              }
            }));
          }));
        }));
      }));
    }));
  }));

  client.on('ready', mustCall(() => {
    let output = '';
    client.on('close', mustCall(() => {
      assert(output === OUTPUT, `Wrong shell output: ${inspect(output)}`);
    })).shell(mustCall((err, stream) => {
      assert(!err, `Unexpected shell error: ${err}`);
      stream.write('exit\n');
      stream.on('data', mustCallAtLeast((d) => {
        output += d;
      })).on('close', mustCall(() => {}));
    }));
  }));
}

{
  const { client, server } = setup('Shell with environment set');

  const OUTPUT = 'shell output!\n';
  const clientEnv = { SSH2NODETEST: 'foo' };

  server.on('connection', mustCall((conn) => {
    conn.on('ready', mustCall(() => {
      conn.on('session', mustCall((accept, reject) => {
        let pty = false;
        let env = false;
        accept().on('pty', mustCall((accept, reject, info) => {
          accept();
          pty = true;
        })).on('env', mustCall((accept, reject, info) => {
          accept && accept();
          env = true;
          assert(info.key === Object.keys(clientEnv)[0],
                 `Wrong env key: ${inspect(info.key)}`);
          assert(info.val === Object.values(clientEnv)[0],
                 `Wrong env value: ${inspect(info.val)}`);
        })).on('shell', mustCall((accept, reject) => {
          assert(pty, 'Expected pty before shell');
          assert(env, 'Expected env before shell');
          let input = '';
          const stream = accept();
          stream.write(OUTPUT);
          stream.on('data', mustCallAtLeast((data) => {
            input += data;
            if (input === 'exit\n') {
              stream.end();
              conn.end();
            }
          }));
        }));
      }));
    }));
  }));

  client.on('ready', mustCall(() => {
    let output = '';
    client.on('close', mustCall(() => {
      assert(output === OUTPUT, `Wrong shell output: ${inspect(output)}`);
    })).shell({ env: clientEnv }, mustCall((err, stream) => {
      assert(!err, `Unexpected shell error: ${err}`);
      stream.write('exit\n');
      stream.on('data', mustCallAtLeast((d) => {
        output += d;
      })).on('close', mustCall(() => {}));
    }));
  }));
}

{
  const { client, server } = setup('Shell with numeric x11 screen');

  server.on('connection', mustCall((conn) => {
    conn.on('ready', mustCall(() => {
      conn.on('session', mustCall((accept, reject) => {
        let sawX11 = false;
        accept().on('pty', mustCall((accept, reject) => {
          accept && accept();
        })).on('x11', mustCall((accept, reject, info) => {
          assert.strictEqual(info.screen,
                             1,
                             `Wrong x11 screen: ${info.screen}`);
          sawX11 = true;
          accept && accept();
        })).on('shell', mustCall((accept, reject) => {
          assert(sawX11, 'Expected x11-req before shell');
          const stream = accept();
          stream.end();
          conn.end();
        }));
      }));
    }));
  }));

  client.on('ready', mustCall(() => {
    client.shell({ x11: 1 }, mustCall((err, stream) => {
      assert(!err, `Unexpected shell error: ${err}`);
      stream.resume();
    }));
  }));
}

{
  const { client, server } = setup('exec() with empty environment');

  server.on('connection', mustCall((conn) => {
    conn.on('ready', mustCall(() => {
      conn.on('session', mustCall((accept, reject) => {
        accept().on('pty', mustCall((accept, reject) => {
          accept();
        })).on('env', () => {
          assert(false, 'Unexpected env request');
        }).on('exec', mustCall((accept, reject) => {
          const stream = accept();
          stream.exit(0);
          stream.end();
          conn.end();
        }));
      }));
    }));
  }));

  client.on('ready', mustCall(() => {
    client.exec('foo', { env: {}, pty: true }, mustCall((err, stream) => {
      assert(!err, `Unexpected exec error: ${err}`);
      stream.resume();
    }));
  }));
}

{
  const { client, server } = setup('shell() with empty environment');

  server.on('connection', mustCall((conn) => {
    conn.on('ready', mustCall(() => {
      conn.on('session', mustCall((accept, reject) => {
        accept().on('pty', mustCall((accept, reject) => {
          accept();
        })).on('env', () => {
          assert(false, 'Unexpected env request');
        }).on('shell', mustCall((accept, reject) => {
          const stream = accept();
          stream.exit(0);
          stream.end();
          conn.end();
        }));
      }));
    }));
  }));

  client.on('ready', mustCall(() => {
    client.shell({ env: {} }, mustCall((err, stream) => {
      assert(!err, `Unexpected shell error: ${err}`);
      stream.resume();
    }));
  }));
}

{
  const { client, server } = setup('Shell with a refused environment variable');

  const clientEnv = { LANG: 'C.UTF-8', SSH2NODETEST: 'foo' };

  server.on('connection', mustCall((conn) => {
    conn.on('ready', mustCall(() => {
      conn.on('session', mustCall((accept, reject) => {
        const seen = [];
        accept().on('env', mustCall((accept, reject, info) => {
          seen.push(info.key);
          if (info.key === 'LANG')
            accept();
          else
            reject();
        }, 2)).on('pty', mustCall((accept, reject) => {
          accept();
        })).on('shell', mustCall((accept, reject) => {
          assert.deepStrictEqual(seen, Object.keys(clientEnv));
          const stream = accept();
          stream.exit(0);
          stream.end();
          conn.end();
        }));
      }));
    }));
  }));

  client.on('ready', mustCall(() => {
    client.shell({ env: clientEnv }, mustCall((err, stream) => {
      assert(!err, `Unexpected shell error: ${err}`);
      stream.resume();
    }));
  }));
}
