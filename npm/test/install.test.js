'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');
const { ensureBinary, InstallError } = require('../lib/install');
const { ChecksumError } = require('../lib/verify');
const { target } = require('../lib/platform');
const { tarGz, zip, sha, tmpdir } = require('./helpers');

const VERSION = '9.9.9';

// A release mirror on disk plus a package dir with matching checksums.json.
function fixture({ platform = 'linux', arch = 'x64', binary = 'REAL BINARY', tamper } = {}) {
  const root = tmpdir();
  const t = target(platform, arch);
  const mirror = path.join(root, 'release mirror');
  const pkg = path.join(root, 'pkg');
  const cache = path.join(root, 'user cache');
  fs.mkdirSync(mirror);
  fs.mkdirSync(pkg);
  const name = `agentguard_${VERSION}_${t.os}_${t.arch}${t.os === 'windows' ? '.zip' : '.tar.gz'}`;
  const archive = t.os === 'windows' ? zip([[t.exe, binary]]) : tarGz([[t.exe, binary]]);
  const manifest = {
    version: VERSION,
    assets: { [t.key]: { archive: name, sha256: sha(archive), binary: t.exe, binarySha256: sha(Buffer.from(binary)) } },
  };
  fs.writeFileSync(path.join(mirror, name), tamper ? tamper(archive) : archive);
  fs.writeFileSync(path.join(pkg, 'checksums.json'), JSON.stringify(manifest));
  const logs = [];
  const opts = {
    platform, arch, pkgDir: pkg, log: (m) => logs.push(m),
    env: { AGENTGUARD_CACHE_DIR: cache, AGENTGUARD_DOWNLOAD_BASE: pathToFileURL(mirror).href },
  };
  return { root, mirror, pkg, cache, name, t, manifest, opts, logs };
}

test('downloads, verifies and caches the binary, then reuses it', async () => {
  const f = fixture();
  const bin = await ensureBinary(f.opts);
  assert.strictEqual(bin, path.join(f.cache, VERSION, 'linux_amd64', 'agentguard'));
  // The cache path has spaces in it ("user cache") on every OS.
  assert.ok(bin.includes(' '));
  assert.strictEqual(fs.readFileSync(bin, 'utf8'), 'REAL BINARY');
  if (process.platform !== 'win32') assert.strictEqual(fs.statSync(bin).mode & 0o111, 0o111);
  assert.ok(f.logs.some((l) => l.includes('downloading')));

  // Second run: no download, even with the mirror gone.
  fs.rmSync(f.mirror, { recursive: true });
  f.logs.length = 0;
  assert.strictEqual(await ensureBinary(f.opts), bin);
  assert.deepStrictEqual(f.logs, []);
  assert.deepStrictEqual(fs.readdirSync(path.dirname(bin)), ['agentguard']); // no temp files left
});

test('Windows target from a zip, with spaces in every path', { skip: process.platform !== 'win32' && 'needs Windows' }, async () => {
  const f = fixture({ platform: 'win32', arch: process.arch === 'arm64' ? 'arm64' : 'x64', binary: 'MZ windows' });
  const bin = await ensureBinary(f.opts);
  assert.ok(bin.includes(' ') && bin.endsWith('agentguard.exe'));
  assert.strictEqual(fs.readFileSync(bin, 'utf8'), 'MZ windows');
});

test('a tampered archive is refused and nothing is cached', async () => {
  const f = fixture({ tamper: (a) => Buffer.concat([a, Buffer.from('x')]) });
  await assert.rejects(ensureBinary(f.opts), (err) => err instanceof ChecksumError && /not run/.test(err.message));
  assert.ok(!fs.existsSync(path.join(f.cache, VERSION)));
});

test('an archive whose binary does not match is refused', async () => {
  const f = fixture();
  const bad = tarGz([['agentguard', 'EVIL BINARY']]);
  fs.writeFileSync(path.join(f.mirror, f.name), bad);
  f.manifest.assets.linux_amd64.sha256 = sha(bad); // archive hash "matches", binary hash does not
  fs.writeFileSync(path.join(f.pkg, 'checksums.json'), JSON.stringify(f.manifest));
  await assert.rejects(ensureBinary(f.opts), ChecksumError);
  assert.ok(!fs.existsSync(path.join(f.cache, VERSION, 'linux_amd64', 'agentguard')));
});

test('a modified cached binary is replaced with a verified one', async () => {
  const f = fixture();
  const bin = await ensureBinary(f.opts);
  fs.writeFileSync(bin, 'MODIFIED');
  assert.strictEqual(await ensureBinary(f.opts), bin);
  assert.strictEqual(fs.readFileSync(bin, 'utf8'), 'REAL BINARY');
});

test('download failure gives guidance', async () => {
  const f = fixture();
  fs.rmSync(f.mirror, { recursive: true });
  await assert.rejects(ensureBinary(f.opts), (err) => err instanceof InstallError
    && err.message.includes(f.name) && err.message.includes('AGENTGUARD_DOWNLOAD_BASE'));
});

test('plain http mirrors are refused', async () => {
  const f = fixture();
  f.opts.env.AGENTGUARD_DOWNLOAD_BASE = 'http://example.invalid/';
  await assert.rejects(ensureBinary(f.opts), /only https/);
});

test('missing checksums.json or platform entry', async () => {
  const f = fixture();
  fs.rmSync(path.join(f.pkg, 'checksums.json'));
  await assert.rejects(ensureBinary(f.opts), /no checksums.json/);
  const g = fixture();
  g.opts.arch = 'arm64';
  await assert.rejects(ensureBinary(g.opts), /no build for linux\/arm64/);
});

test('AGENTGUARD_BINARY overrides the download', async () => {
  const f = fixture();
  const own = path.join(f.root, 'my agentguard');
  fs.writeFileSync(own, 'x');
  assert.strictEqual(await ensureBinary({ ...f.opts, env: { AGENTGUARD_BINARY: own } }), own);
  await assert.rejects(ensureBinary({ ...f.opts, env: { AGENTGUARD_BINARY: 'relative/agentguard' } }), /absolute/);
  await assert.rejects(ensureBinary({ ...f.opts, env: { AGENTGUARD_BINARY: path.join(f.root, 'nope') } }), /does not exist/);
});
