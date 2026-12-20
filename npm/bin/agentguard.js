#!/usr/bin/env node
'use strict';

// npm entry point: finds (or downloads and verifies) the native AgentGuard
// binary, then runs it with the same arguments. All scanning is done by the
// binary; nothing here reads or executes the scanned project.

const { ensureBinary } = require('../lib/install');
const { runBinary } = require('../lib/run');
const { version } = require('../package.json');

const EXIT_ERROR = 3;

async function main() {
  let binary;
  try {
    binary = await ensureBinary();
  } catch (err) {
    process.stderr.write(`agentguard: ${err.message}\n`);
    return EXIT_ERROR;
  }
  try {
    const { code, signal } = await runBinary(binary, process.argv.slice(2), { npmVersion: version });
    if (signal) {
      process.kill(process.pid, signal);
      return 128 + 2;
    }
    return code === null ? EXIT_ERROR : code;
  } catch (err) {
    process.stderr.write(`agentguard: could not start ${binary}: ${err.message}\n`);
    return EXIT_ERROR;
  }
}

main().then((code) => { process.exitCode = code; });
