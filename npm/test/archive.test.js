'use strict';

const test = require('node:test');
const assert = require('node:assert');
const zlib = require('zlib');
const { extract, ArchiveError } = require('../lib/archive');
const { tarGz, zip } = require('./helpers');

test('extracts the named entry from tar.gz and zip', () => {
  const t = tarGz([['LICENSE', 'licence'], ['agentguard', 'BINARY'], ['README.md', 'readme']]);
  assert.strictEqual(extract(t, 'x.tar.gz', 'agentguard').toString(), 'BINARY');
  const z = zip([['LICENSE', 'licence'], ['agentguard.exe', 'WINBINARY'.repeat(1000)]]);
  assert.strictEqual(extract(z, 'x.zip', 'agentguard.exe').toString(), 'WINBINARY'.repeat(1000));
});

test('ignores look-alike entries in other folders and non-regular entries', () => {
  const t = tarGz([['../agentguard', 'EVIL'], ['sub/agentguard', 'EVIL'], ['agentguard', 'link', '2']]);
  assert.throws(() => extract(t, 'x.tar.gz', 'agentguard'), ArchiveError);
  const z = zip([['../agentguard.exe', 'EVIL'], ['dir/agentguard.exe', 'EVIL']]);
  assert.throws(() => extract(z, 'x.zip', 'agentguard.exe'), /not in the archive/);
});

test('malformed archives fail cleanly', () => {
  assert.throws(() => extract(Buffer.from('not gzip'), 'x.tar.gz', 'agentguard'), ArchiveError);
  assert.throws(() => extract(Buffer.from('not a zip at all, just text....'), 'x.zip', 'a'), ArchiveError);
  const t = tarGz([['agentguard', 'x'.repeat(2000)]]);
  const truncated = zlib.gzipSync(zlib.gunzipSync(t).subarray(0, 1024));
  assert.throws(() => extract(truncated, 'x.tar.gz', 'agentguard'), /truncated/);
});
