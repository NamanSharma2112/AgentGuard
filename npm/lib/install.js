'use strict';

// Finds the AgentGuard binary for this machine, in this order:
//
//   1. AGENTGUARD_BINARY, if set (the user's own binary, not checked);
//   2. the platform package npm installed with this one (for example
//      agentguard-linux-x64), whose binary must match checksums.json;
//   3. a copy in the user cache that matches checksums.json;
//   4. a download from the GitHub release, checked the same way, for when
//      npm skipped the optional dependency (--omit=optional, or a lockfile
//      made on another OS).

const fs = require('fs');
const path = require('path');
const { target } = require('./platform');
const { cacheDir, binaryPath } = require('./paths');
const { verify, fileMatches, ChecksumError } = require('./verify');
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
      'this copy of the agentguard npm package has no checksums.json, so it cannot verify a binary. ' +
        'Install a published version, or set AGENTGUARD_BINARY to the path of a binary you built.');
  }
  const m = JSON.parse(raw);
  if (!m || typeof m.version !== 'string' || typeof m.assets !== 'object') {
    throw new InstallError(`${file} is malformed`);
  }
  return m;
}

// Returns the directory of an installed package, or null.
function findPackage(name, fromDir) {
  try {
    return path.dirname(require.resolve(`${name}/package.json`, { paths: [fromDir] }));
  } catch {
    return null;
  }
}

function isExecutable(file) {
  if (process.platform === 'win32') return true;
  try {
    fs.accessSync(file, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

// Writes data to dest atomically with mode 0755.
function writeBinary(dest, data, expected) {
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  const tmp = `${dest}.${process.pid}.${Date.now()}.tmp`;
  try {
    fs.writeFileSync(tmp, data, { mode: 0o755 });
    try {
      fs.renameSync(tmp, dest);
    } catch (err) {
      // Another process may have installed it first (Windows cannot replace
      // a running executable). That copy is fine if it verifies.
      if (!fileMatches(dest, expected)) throw err;
    }
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

function downloadBase(env, version) {
  const base = env.AGENTGUARD_DOWNLOAD_BASE || `${REPO}/releases/download/v${version}/`;
  return base.endsWith('/') ? base : `${base}/`;
}

/**
 * Returns the path of a verified binary.
 * opts: { env, platform, arch, pkgDir, log, ca, findPackage }. platform and
 * arch choose the release target; file paths always follow the machine this
 * runs on.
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

  // 2. The binary npm installed as an optional dependency.
  const pkg = (opts.findPackage || findPackage)(t.npmPackage, pkgDir);
  if (pkg) {
    const bundled = path.join(pkg, 'bin', t.exe);
    if (!fileMatches(bundled, asset.binarySha256)) {
      throw new ChecksumError(
        `${bundled} does not match the SHA-256 recorded for AgentGuard v${manifest.version}, so it was not run. ` +
          `Reinstall with: npm install -g agentguard@${manifest.version}`);
    }
    if (isExecutable(bundled)) return bundled;
    // Installed without its executable bit (some package managers drop it):
    // run a verified copy from the cache instead.
    if (!fileMatches(dest, asset.binarySha256)) {
      writeBinary(dest, fs.readFileSync(bundled), asset.binarySha256);
    }
    return dest;
  }

  // 3. A verified copy from an earlier download.
  if (fileMatches(dest, asset.binarySha256)) return dest;

  // 4. Download.
  const url = downloadBase(env, manifest.version) + asset.archive;
  log(`${t.npmPackage} is not installed (npm may have skipped optional dependencies)`);
  log(`downloading AgentGuard v${manifest.version} for ${t.os}/${t.arch} instead (first run only)`);
  log(`from ${url}`);
  let archive;
  try {
    archive = await fetchAsset(url, { env, ca: opts.ca });
  } catch (err) {
    if (err instanceof DownloadError) {
      throw new InstallError(
        `could not download ${asset.archive}: ${err.message}\n` +
          'Reinstall without skipping optional dependencies (npm install -g agentguard), check your ' +
          'connection or proxy (HTTPS_PROXY), or download the archive yourself and set ' +
          'AGENTGUARD_DOWNLOAD_BASE to the folder that holds it (file:///path/to/folder/). ' +
          'See https://github.com/NamanSharma2112/AgentGuard#install-with-npm');
    }
    throw err;
  }
  verify(archive, asset.sha256, asset.archive);
  const binary = extract(archive, asset.archive, asset.binary);
  verify(binary, asset.binarySha256, asset.binary);
  writeBinary(dest, binary, asset.binarySha256);
  log(`verified SHA-256 and saved to ${dest}`);
  return dest;
}

module.exports = { ensureBinary, loadManifest, downloadBase, findPackage, InstallError };
