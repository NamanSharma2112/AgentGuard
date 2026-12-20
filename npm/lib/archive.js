'use strict';

// Minimal readers for the two archive formats the release uses. They only
// look for one entry by exact name and never write anything to disk, so a
// hostile archive cannot place files outside the cache (no path handling at
// all). The extracted bytes are checked against a pinned SHA-256 afterwards.

const zlib = require('zlib');

const MAX_BINARY = 128 * 1024 * 1024; // far above the ~10 MB real binary

class ArchiveError extends Error {}

function octal(buf, start, len) {
  const s = buf.toString('latin1', start, start + len).replace(/\0.*$/, '').trim();
  if (s === '') return 0;
  if (!/^[0-7]+$/.test(s)) throw new ArchiveError('malformed tar header');
  return parseInt(s, 8);
}

/** Returns the bytes of the regular file `name` in a gzip'd USTAR tar. */
function extractTarGz(archive, name) {
  let tar;
  try {
    tar = zlib.gunzipSync(archive, { maxOutputLength: MAX_BINARY + 4 * 1024 * 1024 });
  } catch (err) {
    throw new ArchiveError(`cannot decompress the archive: ${err.message}`);
  }
  let off = 0;
  while (off + 512 <= tar.length) {
    const header = tar.subarray(off, off + 512);
    if (header.every((b) => b === 0)) break; // end of archive
    let entry = header.toString('latin1', 0, 100).replace(/\0.*$/s, '');
    const prefix = header.toString('latin1', 345, 500).replace(/\0.*$/s, '');
    if (prefix) entry = `${prefix}/${entry}`;
    const size = octal(header, 124, 12);
    const type = String.fromCharCode(header[156]);
    const start = off + 512;
    if (start + size > tar.length) throw new ArchiveError('truncated tar archive');
    if ((type === '0' || type === '\0') && entry.replace(/^\.\//, '') === name) {
      if (size > MAX_BINARY) throw new ArchiveError(`${name} is too large`);
      return Buffer.from(tar.subarray(start, start + size));
    }
    off = start + Math.ceil(size / 512) * 512;
  }
  throw new ArchiveError(`${name} is not in the archive`);
}

/** Returns the bytes of the file `name` in a zip (stored or deflated). */
function extractZip(archive, name) {
  // Find the end-of-central-directory record (within the last 64 KiB + 22).
  let eocd = -1;
  for (let i = archive.length - 22; i >= Math.max(0, archive.length - 65557); i--) {
    if (archive.readUInt32LE(i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new ArchiveError('not a zip archive');
  const count = archive.readUInt16LE(eocd + 10);
  let p = archive.readUInt32LE(eocd + 16);
  for (let n = 0; n < count; n++) {
    if (p + 46 > archive.length || archive.readUInt32LE(p) !== 0x02014b50) {
      throw new ArchiveError('malformed zip directory');
    }
    const method = archive.readUInt16LE(p + 10);
    const csize = archive.readUInt32LE(p + 20);
    const usize = archive.readUInt32LE(p + 24);
    const nameLen = archive.readUInt16LE(p + 28);
    const extraLen = archive.readUInt16LE(p + 30);
    const commentLen = archive.readUInt16LE(p + 32);
    const local = archive.readUInt32LE(p + 42);
    const entry = archive.toString('utf8', p + 46, p + 46 + nameLen);
    p += 46 + nameLen + extraLen + commentLen;
    if (entry !== name) continue;

    if (usize > MAX_BINARY) throw new ArchiveError(`${name} is too large`);
    if (local + 30 > archive.length || archive.readUInt32LE(local) !== 0x04034b50) {
      throw new ArchiveError('malformed zip entry');
    }
    const start = local + 30 + archive.readUInt16LE(local + 26) + archive.readUInt16LE(local + 28);
    if (start + csize > archive.length) throw new ArchiveError('truncated zip archive');
    const data = archive.subarray(start, start + csize);
    if (method === 0) return Buffer.from(data);
    if (method === 8) {
      try {
        return zlib.inflateRawSync(data, { maxOutputLength: MAX_BINARY });
      } catch (err) {
        throw new ArchiveError(`cannot decompress ${name}: ${err.message}`);
      }
    }
    throw new ArchiveError(`unsupported zip compression method ${method}`);
  }
  throw new ArchiveError(`${name} is not in the archive`);
}

function extract(archive, archiveName, entry) {
  return archiveName.endsWith('.zip') ? extractZip(archive, entry) : extractTarGz(archive, entry);
}

module.exports = { extract, extractTarGz, extractZip, ArchiveError, MAX_BINARY };
