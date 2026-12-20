'use strict';

const crypto = require('crypto');
const fs = require('fs');

class ChecksumError extends Error {}

function sha256(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

/** Throws ChecksumError unless data hashes to the expected SHA-256. */
function verify(data, expected, what) {
  if (!/^[0-9a-f]{64}$/.test(expected || '')) {
    throw new ChecksumError(`no valid SHA-256 is recorded for ${what}`);
  }
  const actual = sha256(data);
  if (!crypto.timingSafeEqual(Buffer.from(actual), Buffer.from(expected))) {
    throw new ChecksumError(
      `${what} failed verification: SHA-256 ${actual}, expected ${expected}. ` +
        'It was not run. The download may be corrupt or tampered with.');
  }
}

/** Reports whether the file at file hashes to expected; false if unreadable. */
function fileMatches(file, expected) {
  try {
    return sha256(fs.readFileSync(file)) === expected;
  } catch {
    return false;
  }
}

module.exports = { sha256, verify, fileMatches, ChecksumError };
