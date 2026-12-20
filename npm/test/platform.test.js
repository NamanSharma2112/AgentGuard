'use strict';

const test = require('node:test');
const assert = require('node:assert');
const { target, UnsupportedPlatformError } = require('../lib/platform');
const { cacheDir, binaryPath } = require('../lib/paths');

test('maps every supported Node platform to a release target', () => {
  const cases = {
    'linux/x64': ['linux_amd64', 'agentguard'],
    'linux/arm64': ['linux_arm64', 'agentguard'],
    'darwin/x64': ['darwin_amd64', 'agentguard'],
    'darwin/arm64': ['darwin_arm64', 'agentguard'],
    'win32/x64': ['windows_amd64', 'agentguard.exe'],
    'win32/arm64': ['windows_arm64', 'agentguard.exe'],
  };
  for (const [k, [key, exe]] of Object.entries(cases)) {
    const [platform, arch] = k.split('/');
    const t = target(platform, arch);
    assert.strictEqual(t.key, key);
    assert.strictEqual(t.exe, exe);
    assert.strictEqual(t.npmPackage, `agentguard-${platform}-${arch}`);
  }
});

test('unsupported platforms get a clear error naming the alternatives', () => {
  for (const [p, a] of [['linux', 'ia32'], ['freebsd', 'x64'], ['aix', 'ppc64'], ['linux', 's390x']]) {
    assert.throws(() => target(p, a), (err) => err instanceof UnsupportedPlatformError
      && err.message.includes(`${p}/${a}`) && err.message.includes('AGENTGUARD_BINARY'));
  }
});

test('cache directory per OS', () => {
  assert.strictEqual(
    cacheDir({ env: { LOCALAPPDATA: 'C:\\Users\\Jane Doe\\AppData\\Local' }, platform: 'win32', home: 'C:\\Users\\Jane Doe' }),
    'C:\\Users\\Jane Doe\\AppData\\Local\\agentguard\\Cache');
  assert.strictEqual(
    cacheDir({ env: {}, platform: 'win32', home: 'C:\\Users\\Jane Doe' }),
    'C:\\Users\\Jane Doe\\AppData\\Local\\agentguard\\Cache');
  assert.strictEqual(cacheDir({ env: {}, platform: 'darwin', home: '/Users/jane' }), '/Users/jane/Library/Caches/agentguard');
  assert.strictEqual(cacheDir({ env: {}, platform: 'linux', home: '/home/jane' }), '/home/jane/.cache/agentguard');
  assert.strictEqual(cacheDir({ env: { XDG_CACHE_HOME: '/var/cache/jane' }, platform: 'linux', home: '/home/jane' }), '/var/cache/jane/agentguard');
  // A relative XDG_CACHE_HOME is ignored, as the XDG spec says.
  assert.strictEqual(cacheDir({ env: { XDG_CACHE_HOME: 'rel' }, platform: 'linux', home: '/home/jane' }), '/home/jane/.cache/agentguard');
});

test('AGENTGUARD_CACHE_DIR must be absolute', () => {
  assert.strictEqual(cacheDir({ env: { AGENTGUARD_CACHE_DIR: 'D:\\tools\\ag cache\\' }, platform: 'win32' }), 'D:\\tools\\ag cache\\');
  assert.throws(() => cacheDir({ env: { AGENTGUARD_CACHE_DIR: 'cache' }, platform: 'linux' }), /absolute/);
});

test('binary path includes version and target', () => {
  const t = target('win32', 'arm64');
  assert.strictEqual(binaryPath('C:\\My Cache', '1.2.0', t, 'win32'), 'C:\\My Cache\\1.2.0\\windows_arm64\\agentguard.exe');
  assert.strictEqual(binaryPath('/c', '1.2.0', target('linux', 'x64'), 'linux'), '/c/1.2.0/linux_amd64/agentguard');
});
