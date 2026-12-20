'use strict';

// Fetches one release asset. Only https:// (and file:// for mirrors on disk)
// are accepted, redirects must stay on https, and the body is size-capped.
// Callers verify every byte against a pinned SHA-256 before using it.

const fs = require('fs');
const http = require('http');
const https = require('https');
const tls = require('tls');
const { fileURLToPath } = require('url');

const MAX_DOWNLOAD = 64 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const TIMEOUT_MS = 60 * 1000;

class DownloadError extends Error {}

function proxyFor(url, env) {
  const proxy = env.HTTPS_PROXY || env.https_proxy;
  if (!proxy) return null;
  const noProxy = (env.NO_PROXY || env.no_proxy || '')
    .split(',').map((s) => s.trim().toLowerCase()).filter(Boolean);
  const host = url.hostname.toLowerCase();
  for (const rule of noProxy) {
    if (rule === '*') return null;
    const bare = rule.replace(/^\*?\./, '').replace(/:\d+$/, '');
    if (host === bare || host.endsWith(`.${bare}`)) return null;
  }
  return new URL(proxy.includes('://') ? proxy : `http://${proxy}`);
}

// Opens a TLS socket to url through an HTTP CONNECT proxy.
function tunnel(url, proxy, options) {
  return new Promise((resolve, reject) => {
    const mod = proxy.protocol === 'https:' ? https : http;
    const headers = { Host: `${url.hostname}:${url.port || 443}` };
    if (proxy.username) {
      const auth = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`;
      headers['Proxy-Authorization'] = `Basic ${Buffer.from(auth).toString('base64')}`;
    }
    const req = mod.request({
      host: proxy.hostname, port: proxy.port || (proxy.protocol === 'https:' ? 443 : 80),
      method: 'CONNECT', path: headers.Host, headers, timeout: TIMEOUT_MS,
    });
    req.on('connect', (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new DownloadError(`proxy ${proxy.host} refused the connection (HTTP ${res.statusCode})`));
        return;
      }
      resolve(tls.connect({ socket, servername: url.hostname, ca: options.ca }));
    });
    req.on('timeout', () => req.destroy(new DownloadError(`proxy ${proxy.host} timed out`)));
    req.on('error', (err) => reject(err instanceof DownloadError ? err
      : new DownloadError(`cannot reach proxy ${proxy.host}: ${err.message}`)));
    req.end();
  });
}

function getOnce(url, options) {
  return new Promise((resolve, reject) => {
    const run = (socket) => {
      const req = https.get(url, {
        headers: { 'User-Agent': 'agentguard-npm', Accept: 'application/octet-stream' },
        timeout: TIMEOUT_MS,
        ca: options.ca,
        ...(socket ? { createConnection: () => socket } : {}),
      }, (res) => {
        if ([301, 302, 303, 307, 308].includes(res.statusCode)) {
          res.resume();
          resolve({ redirect: res.headers.location });
          return;
        }
        if (res.statusCode !== 200) {
          res.resume();
          reject(new DownloadError(`HTTP ${res.statusCode} from ${url.host}`));
          return;
        }
        const declared = Number(res.headers['content-length'] || 0);
        if (declared > options.maxBytes) {
          res.destroy();
          reject(new DownloadError(`the download is larger than ${options.maxBytes} bytes`));
          return;
        }
        const chunks = [];
        let size = 0;
        res.on('data', (c) => {
          size += c.length;
          if (size > options.maxBytes) {
            res.destroy(new DownloadError(`the download is larger than ${options.maxBytes} bytes`));
            return;
          }
          chunks.push(c);
        });
        res.on('end', () => resolve({ body: Buffer.concat(chunks) }));
        res.on('error', (err) => reject(err instanceof DownloadError ? err : new DownloadError(err.message)));
      });
      req.on('timeout', () => req.destroy(new DownloadError(`no response from ${url.host} in ${TIMEOUT_MS / 1000}s`)));
      req.on('error', (err) => reject(err instanceof DownloadError ? err : new DownloadError(err.message)));
    };
    const proxy = proxyFor(url, options.env);
    if (proxy) tunnel(url, proxy, options).then(run, reject);
    else run(null);
  });
}

/**
 * Returns the bytes at an https:// or file:// URL.
 * options: { env, ca, maxBytes }
 */
async function fetchAsset(location, options = {}) {
  const opts = { env: process.env, maxBytes: MAX_DOWNLOAD, ...options };
  let url;
  try {
    url = new URL(location);
  } catch {
    throw new DownloadError(`invalid download URL "${location}"`);
  }
  if (url.protocol === 'file:') {
    const file = fileURLToPath(url);
    let st;
    try {
      st = fs.statSync(file);
    } catch (err) {
      throw new DownloadError(`cannot read ${file}: ${err.code || err.message}`);
    }
    if (!st.isFile()) throw new DownloadError(`${file} is not a file`);
    if (st.size > opts.maxBytes) throw new DownloadError(`${file} is larger than ${opts.maxBytes} bytes`);
    return fs.readFileSync(file);
  }
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (url.protocol !== 'https:') {
      throw new DownloadError(`refusing to download over ${url.protocol} (${url.host}); only https is allowed`);
    }
    const res = await getOnce(url, opts);
    if (res.body) return res.body;
    if (!res.redirect) throw new DownloadError(`redirect from ${url.host} had no location`);
    url = new URL(res.redirect, url);
  }
  throw new DownloadError(`more than ${MAX_REDIRECTS} redirects`);
}

module.exports = { fetchAsset, proxyFor, DownloadError, MAX_DOWNLOAD };
