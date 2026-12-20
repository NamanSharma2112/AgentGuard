'use strict';

// Finds or installs the AgentGuard binary for this machine. The binary is
// downloaded once per version into the user cache, after its archive and the
// binary itself match the SHA-256 values that ship inside this npm package.

const fs = require('fs');
const path = require('path');
const { target } = require('./platform');
const { cacheDir, binaryPath } = require('./paths');
const { verify, fileMatches } = require('./verify');
const { fetchAsset, DownloadError } = require('./download');
const { extract } = require('./archive');

const REPO = 'https://github.com/NamanSharma2112/AgentGuard';

class InstallError extends Error {}

function loadManifest(dir) {
  const file = path.join(dir, 'checksums.json');
  let raw;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch {
    throw new InstallError(
      'this copy of the agentguard npm package has no checksums.json, so it cannot verify a download. ' +
        'Install a published version, or set AGENTGUARD_BINARY to the path of a binary you built.');
  }
  const m = JSON.parse(raw);
  if (!m || typeof m.version !== 'string' || typeof m.assets !== 'object') {
    throw new InstallError(`${file} is malformed`);
  }
  return m;
}

function downloadBase(env, version) {
  const base = env.AGENTGUARD_DOWNLOAD_BASE || `${REPO}/releases/download/v${version}/`;
  return base.endsWith('/') ? base : `${base}/`;
}

/**
 * Returns the path of a verified binary, downloading it on first use.
 * opts: { env, platform, arch, pkgDir, log, ca }. platform and arch choose
 * the release target; file paths always follow the machine this runs on.
 */
async function ensureBinary(opts = {}) {
  const env = opts.env || process.env;
  const log = opts.log || ((msg) => process.stderr.write(`agentguard: ${msg}\n`));
  const platform = opts.platform || process.platform;
  const host = process.platform;

  if (env.AGENTGUARD_BINARY) {
    if (!path.isAbsolute(env.AGENTGUARD_BINARY)) {
      throw new InstallError('AGENTGUARD_BINARY must be an absolute path');
    }
    if (!fs.existsSync(env.AGENTGUARD_BINARY)) {
      throw new InstallError(`AGENTGUARD_BINARY points to ${env.AGENTGUARD_BINARY}, which does not exist`);
    }
    return env.AGENTGUARD_BINARY;
  }

  const t = target(platform, opts.arch || process.arch);
  const pkgDir = opts.pkgDir || path.join(__dirname, '..');
  const manifest = loadManifest(pkgDir);
  const asset = manifest.assets[t.key];
  if (!asset) {
    throw new InstallError(`release v${manifest.version} has no build for ${t.os}/${t.arch}`);
  }
  if (asset.binary !== t.exe || !/^[\w.-]+$/.test(asset.archive)) {
    throw new InstallError('checksums.json is malformed');
  }

  const dir = cacheDir({ env, platform: host });
  const dest = binaryPath(dir, manifest.version, t, host);
  if (fileMatches(dest, asset.binarySha256)) return dest;

  const url = downloadBase(env, manifest.version) + asset.archive;
  log(`downloading AgentGuard v${manifest.version} for ${t.os}/${t.arch} (first run only)`);
  log(`from ${url}`);
  let archive;
  try {
    archive = await fetchAsset(url, { env, ca: opts.ca });
  } catch (err) {
    if (err instanceof DownloadError) {
      throw new InstallError(
        `could not download ${asset.archive}: ${err.message}\n` +
          'Check your connection or proxy (HTTPS_PROXY), or download the archive yourself and set ' +
          'AGENTGUARD_DOWNLOAD_BASE to the folder that holds it (file:///path/to/folder/). ' +
          'See https://github.com/NamanSharma2112/AgentGuard#install-with-npm');
    }
    throw err;
  }
  verify(archive, asset.sha256, asset.archive);
  const binary = extract(archive, asset.archive, asset.binary);
  verify(binary, asset.binarySha256, asset.binary);

  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = `${dest}.${process.pid}.${Date.now()}.tmp`;
  try {
    fs.writeFileSync(tmp, binary, { mode: 0o755 });
    try {
      fs.renameSync(tmp, dest);
    } catch (err) {
      // Another process may have installed it first (Windows cannot replace
      // a running executable). That copy is fine if it verifies.
      if (!fileMatches(dest, asset.binarySha256)) throw err;
    }
  } finally {
    fs.rmSync(tmp, { force: true });
  }
  log(`verified SHA-256 and saved to ${dest}`);
  return dest;
}

module.exports = { ensureBinary, loadManifest, downloadBase, InstallError };
