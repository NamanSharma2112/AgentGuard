'use strict';

const test = require('node:test');
const assert = require('node:assert');
const https = require('https');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');
const { fetchAsset, proxyFor, DownloadError } = require('../lib/download');
const { tmpdir } = require('./helpers');

// A throwaway self-signed certificate for 127.0.0.1, made with openssl.
function makeCert() {
  const dir = tmpdir();
  const key = path.join(dir, 'key.pem');
  const cert = path.join(dir, 'cert.pem');
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
      '-keyout', key, '-out', cert], { stdio: 'ignore' });
  } catch {
    return null;
  }
  return { key: fs.readFileSync(key), cert: fs.readFileSync(cert) };
}

const tls = makeCert();
const skip = tls ? false : 'openssl not available';

function serve(handler) {
  return new Promise((resolve) => {
    const server = https.createServer({ key: tls.key, cert: tls.cert }, handler);
    server.listen(0, '127.0.0.1', () => resolve({ server, base: `https://127.0.0.1:${server.address().port}` }));
  });
}

test('https download, redirects, errors and limits', { skip }, async (t) => {
  const { server, base } = await serve((req, res) => {
    switch (req.url) {
      case '/ok': res.end('payload'); break;
      case '/redirect': res.writeHead(302, { Location: '/ok' }); res.end(); break;
      case '/to-http': res.writeHead(302, { Location: 'http://127.0.0.1:1/ok' }); res.end(); break;
      case '/loop': res.writeHead(302, { Location: '/loop' }); res.end(); break;
      case '/big': res.writeHead(200, { 'Content-Length': 100 }); res.end('x'.repeat(100)); break;
      case '/big-chunked': res.write('x'.repeat(60)); res.end('x'.repeat(60)); break;
      default: res.writeHead(404); res.end();
    }
  });
  t.after(() => server.close());
  const opts = { ca: tls.cert, env: {} };

  assert.strictEqual((await fetchAsset(`${base}/ok`, opts)).toString(), 'payload');
  assert.strictEqual((await fetchAsset(`${base}/redirect`, opts)).toString(), 'payload');
  await assert.rejects(fetchAsset(`${base}/to-http`, opts), /only https/);
  await assert.rejects(fetchAsset(`${base}/loop`, opts), /redirects/);
  await assert.rejects(fetchAsset(`${base}/missing`, opts), /HTTP 404/);
  await assert.rejects(fetchAsset(`${base}/big`, { ...opts, maxBytes: 50 }), /larger than/);
  await assert.rejects(fetchAsset(`${base}/big-chunked`, { ...opts, maxBytes: 100 }), /larger than/);
  // Without the test CA the self-signed server is rejected.
  await assert.rejects(fetchAsset(`${base}/ok`, { env: {} }), DownloadError);
});

test('only https and file URLs are accepted', async () => {
  await assert.rejects(fetchAsset('http://example.invalid/x', { env: {} }), /only https/);
  await assert.rejects(fetchAsset('ftp://example.invalid/x', { env: {} }), /only https/);
  await assert.rejects(fetchAsset('not a url', { env: {} }), /invalid download URL/);
});

test('proxy settings and NO_PROXY', () => {
  const u = new URL('https://github.com/x');
  assert.strictEqual(proxyFor(u, {}), null);
  assert.strictEqual(proxyFor(u, { HTTPS_PROXY: 'http://proxy:3128' }).host, 'proxy:3128');
  assert.strictEqual(proxyFor(u, { https_proxy: 'proxy:8080' }).host, 'proxy:8080');
  assert.strictEqual(proxyFor(u, { HTTPS_PROXY: 'http://p:1', NO_PROXY: 'example.com,.github.com' }), null);
  assert.strictEqual(proxyFor(u, { HTTPS_PROXY: 'http://p:1', NO_PROXY: 'github.com' }), null);
  assert.strictEqual(proxyFor(u, { HTTPS_PROXY: 'http://p:1', NO_PROXY: '*' }), null);
  assert.ok(proxyFor(u, { HTTPS_PROXY: 'http://p:1', NO_PROXY: 'notgithub.com' }));
});
