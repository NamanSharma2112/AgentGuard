'use strict';

const path = require('path');
const os = require('os');

/**
 * The directory where downloaded binaries are kept:
 *   AGENTGUARD_CACHE_DIR if set, else
 *   Windows: %LOCALAPPDATA%\agentguard\Cache
 *   macOS:   ~/Library/Caches/agentguard
 *   others:  $XDG_CACHE_HOME/agentguard or ~/.cache/agentguard
 */
function cacheDir({ env = process.env, platform = process.platform, home = os.homedir() } = {}) {
  const p = platform === 'win32' ? path.win32 : path.posix;
  if (env.AGENTGUARD_CACHE_DIR) {
    if (!p.isAbsolute(env.AGENTGUARD_CACHE_DIR)) {
      throw new Error(`AGENTGUARD_CACHE_DIR must be an absolute path, got "${env.AGENTGUARD_CACHE_DIR}"`);
    }
    return p.normalize(env.AGENTGUARD_CACHE_DIR);
  }
  if (platform === 'win32') {
    const local = env.LOCALAPPDATA && p.isAbsolute(env.LOCALAPPDATA) ? env.LOCALAPPDATA : p.join(home, 'AppData', 'Local');
    return p.join(local, 'agentguard', 'Cache');
  }
  if (platform === 'darwin') {
    return p.join(home, 'Library', 'Caches', 'agentguard');
  }
  const xdg = env.XDG_CACHE_HOME && p.isAbsolute(env.XDG_CACHE_HOME) ? env.XDG_CACHE_HOME : p.join(home, '.cache');
  return p.join(xdg, 'agentguard');
}

/** The cached binary for a version and target. */
function binaryPath(dir, version, t, platform = process.platform) {
  const p = platform === 'win32' ? path.win32 : path.posix;
  return p.join(dir, version, t.key, t.exe);
}

module.exports = { cacheDir, binaryPath };
