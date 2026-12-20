'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { runBinary } = require('../lib/run');
const { tmpdir } = require('./helpers');

// Stand-in for the binary: node itself running a script that echoes its
// arguments and environment marker, then exits with a chosen code.
function fakeBinary() {
  const dir = tmpdir();
  const script = path.join(dir, 'fake agentguard.js');
  fs.writeFileSync(script, `
    const out = process.argv[3];
    require('fs').writeFileSync(out, JSON.stringify({ args: process.argv.slice(4), npm: process.env.AGENTGUARD_NPM_VERSION || null }));
    process.exit(Number(process.argv[2]));
  `);
  return { script, out: path.join(dir, 'out with space.json') };
}

test('forwards arguments verbatim without a shell', async () => {
  const { script, out } = fakeBinary();
  const args = ['scan', './my project', '--format', 'json', '$(touch pwned)', '`id`', 'a;b', 'a&b', 'a|b', '"quoted"', "it's", '%PATH%', ''];
  const res = await runBinary(process.execPath, [script, '0', out, ...args], { npmVersion: '1.2.3', stdio: 'ignore' });
  assert.deepStrictEqual(res, { code: 0, signal: null });
  const got = JSON.parse(fs.readFileSync(out, 'utf8'));
  assert.deepStrictEqual(got.args, args);
  assert.strictEqual(got.npm, '1.2.3');
  assert.ok(!fs.existsSync('pwned'));
});

test('forwards exit codes', async () => {
  const { script, out } = fakeBinary();
  for (const code of [0, 1, 2, 3]) {
    const res = await runBinary(process.execPath, [script, String(code), out], { stdio: 'ignore' });
    assert.strictEqual(res.code, code);
  }
});

test('a missing binary is an error, not a hang', async () => {
  await assert.rejects(runBinary(path.join(tmpdir(), 'does-not-exist'), [], { stdio: 'ignore' }), /ENOENT/);
});
