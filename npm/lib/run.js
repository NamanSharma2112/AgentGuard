'use strict';

const { spawn } = require('child_process');

const SIGNALS = ['SIGINT', 'SIGTERM', 'SIGHUP', 'SIGBREAK'];

/**
 * Runs the binary with args (no shell), passing stdio through. Resolves to
 * { code, signal } when it exits.
 */
function runBinary(binary, args, { env = process.env, npmVersion, stdio = 'inherit' } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(binary, args, {
      stdio,
      shell: false,
      windowsHide: true,
      env: npmVersion ? { ...env, AGENTGUARD_NPM_VERSION: npmVersion } : env,
    });
    // The terminal sends Ctrl-C to both processes; keep this one alive so the
    // binary's own exit code is what the caller sees.
    const forward = {};
    for (const sig of SIGNALS) {
      forward[sig] = () => { try { child.kill(sig); } catch { /* already gone */ } };
      try { process.on(sig, forward[sig]); } catch { /* not on this OS */ }
    }
    const cleanup = () => { for (const sig of SIGNALS) process.removeListener(sig, forward[sig]); };
    child.on('error', (err) => { cleanup(); reject(err); });
    child.on('exit', (code, signal) => { cleanup(); resolve({ code, signal }); });
  });
}

module.exports = { runBinary };
