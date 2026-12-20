'use strict';

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { pathToFileURL } = require('url');
const { ensureBinary, findPackage, InstallError } = require('../lib/install');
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
    platform, arch, pkgDir: pkg, log: (m) => logs.push(m), findPackage: () => null,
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

// A platform package as npm would install it.
function platformPackage(f, binary = 'REAL BINARY', mode = 0o755) {
  const dir = path.join(f.root, 'node_modules', f.t.npmPackage);
  fs.mkdirSync(path.join(dir, 'bin'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: f.t.npmPackage, version: VERSION }));
  fs.writeFileSync(path.join(dir, 'bin', f.t.exe), binary, { mode });
  fs.chmodSync(path.join(dir, 'bin', f.t.exe), mode);
  return dir;
}

test('uses the binary from the installed platform package, with no download', async () => {
  const f = fixture({ platform: process.platform, arch: process.arch === 'arm64' ? 'arm64' : 'x64' });
  const dir = platformPackage(f);
  fs.rmSync(f.mirror, { recursive: true }); // any download would fail
  f.opts.findPackage = (name) => (name === f.t.npmPackage ? dir : null);
  const bin = await ensureBinary(f.opts);
  assert.strictEqual(bin, path.join(dir, 'bin', f.t.exe));
  assert.deepStrictEqual(f.logs, []);
  assert.ok(!fs.existsSync(f.cache), 'nothing written to the cache');
});

test('a modified platform package binary is refused, not run and not replaced by a download', async () => {
  const f = fixture({ platform: process.platform, arch: process.arch === 'arm64' ? 'arm64' : 'x64' });
  const dir = platformPackage(f, 'EVIL BINARY');
  f.opts.findPackage = () => dir;
  await assert.rejects(ensureBinary(f.opts), (err) => err instanceof ChecksumError
    && /does not match/.test(err.message) && /npm install -g agentguard@9.9.9/.test(err.message));
  assert.ok(!fs.existsSync(f.cache));
  assert.ok(!f.logs.some((l) => l.includes('downloading')));
});

test('a platform package binary without its executable bit runs from a verified cache copy',
  { skip: process.platform === 'win32' && 'no executable bit on Windows' }, async () => {
    const f = fixture({ platform: process.platform, arch: process.arch === 'arm64' ? 'arm64' : 'x64' });
    const dir = platformPackage(f, 'REAL BINARY', 0o644);
    f.opts.findPackage = () => dir;
    const bin = await ensureBinary(f.opts);
    assert.strictEqual(bin, path.join(f.cache, VERSION, f.t.key, f.t.exe));
    assert.strictEqual(fs.readFileSync(bin, 'utf8'), 'REAL BINARY');
    assert.strictEqual(fs.statSync(bin).mode & 0o111, 0o111);
  });

test('falls back to the download when the platform package is missing', async () => {
  const f = fixture();
  const bin = await ensureBinary(f.opts);
  assert.strictEqual(fs.readFileSync(bin, 'utf8'), 'REAL BINARY');
  assert.ok(f.logs.some((l) => l.includes('agentguard-linux-x64 is not installed')));
});

test('finds platform packages in nested and hoisted (global) layouts', () => {
  // Separate trees: Node caches require.resolve results per lookup.
  const layout = (nested) => {
    const root = tmpdir();
    const main = path.join(root, 'lib', 'node_modules', 'agentguard');
    fs.mkdirSync(main, { recursive: true });
    assert.strictEqual(findPackage('agentguard-linux-x64', main), null);
    const dir = nested
      ? path.join(main, 'node_modules', 'agentguard-linux-x64')
      : path.join(root, 'lib', 'node_modules', 'agentguard-linux-x64');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'package.json'), '{"name":"agentguard-linux-x64","version":"1.0.0"}');
    return [findPackage('agentguard-linux-x64', main), dir];
  };
  for (const nested of [false, true]) {
    const [found, dir] = layout(nested);
    assert.ok(found, `nested=${nested}: not found`);
    assert.strictEqual(fs.realpathSync(found), fs.realpathSync(dir));
  }
});
