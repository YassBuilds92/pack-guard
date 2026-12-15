// Reads an npm tarball entirely in memory. Nothing is executed or written to disk.
import zlib from 'node:zlib';
import { ToolError } from './errors.js';
import { MiB } from './text.js';

export const DEFAULT_LIMITS = Object.freeze({
  maxCompressed: 64 * MiB,
  maxUnpacked: 256 * MiB,
  maxEntries: 50_000,
});

const BLOCK = 512;
const bad = (msg) => new ToolError('ARCHIVE', `Unreadable archive: ${msg}`);

function readNumber(buf, start, end, label) {
  if (buf[start] & 0x80) {
    let v = buf[start] & 0x7f;
    for (let i = start + 1; i < end; i++) {
      v = v * 256 + buf[i];
      if (v > Number.MAX_SAFE_INTEGER) throw bad(`${label} too large`);
    }
    return v;
  }
  const s = buf.toString('latin1', start, end).replace(/\0.*$/s, '').trim();
  if (s === '') return 0;
  if (!/^[0-7]+$/.test(s)) throw bad(`invalid ${label} field`);
  return parseInt(s, 8);
}

function cString(buf, start, end) {
  let e = start;
  while (e < end && buf[e] !== 0) e++;
  return buf.toString('utf8', start, e);
}

function parsePax(data) {
  const out = {};
  let pos = 0;
  while (pos < data.length) {
    const sp = data.indexOf(0x20, pos);
    if (sp < 0) throw bad('malformed pax header');
    const len = parseInt(data.toString('latin1', pos, sp), 10);
    if (!Number.isInteger(len) || len <= sp - pos + 1 || pos + len > data.length) throw bad('malformed pax header');
    const rec = data.toString('utf8', sp + 1, pos + len - 1);
    const eq = rec.indexOf('=');
    if (eq > 0) out[rec.slice(0, eq)] = rec.slice(eq + 1);
    pos += len;
  }
  return out;
}

function isZero(block) {
  for (let i = 0; i < block.length; i++) if (block[i] !== 0) return false;
  return true;
}

/** Decompress a gzip buffer with a hard output limit. */
export function gunzip(buf, limits = DEFAULT_LIMITS) {
  if (buf.length > limits.maxCompressed) throw new ToolError('LIMIT', `Archive is larger than the ${limits.maxCompressed} byte limit`);
  if (buf.length < 2 || buf[0] !== 0x1f || buf[1] !== 0x8b) throw bad('not a gzip file');
  try {
    return zlib.gunzipSync(buf, { maxOutputLength: limits.maxUnpacked });
  } catch (e) {
    if (e && e.code === 'ERR_BUFFER_TOO_LARGE') {
      throw new ToolError('LIMIT', `Archive expands beyond the ${limits.maxUnpacked} byte limit`, { cause: e });
    }
    throw bad(`gzip stream is damaged (${e.code || e.message})`);
  }
}

/**
 * Parse tar bytes. Returns regular files (first path segment stripped, as npm
 * does with "package/") and the other kinds of entries separately.
 */
export function readTar(tar, limits = DEFAULT_LIMITS) {
  const files = new Map();
  const others = [];
  let off = 0;
  let count = 0;
  let unpackedSize = 0;
  let pax = null;
  let longName = null;
  let longLink = null;
  let zeroRun = 0;

  while (off < tar.length) {
    if (off + BLOCK > tar.length) throw bad('truncated header');
    const h = tar.subarray(off, off + BLOCK);
    // npm (node-tar) skips a single empty block and stops at two in a row. Do the same, and refuse
    // anything non-empty after the end marker, which npm would not extract.
    if (isZero(h)) {
      off += BLOCK;
      if (++zeroRun === 2) {
        if (!isZero(tar.subarray(off))) throw bad('data after the end-of-archive marker');
        break;
      }
      continue;
    }
    zeroRun = 0;

    let sum = 0;
    for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : h[i];
    if (readNumber(h, 148, 156, 'checksum') !== sum) throw bad('header checksum mismatch');

    const type = String.fromCharCode(h[156] || 0x30);
    let name = cString(h, 0, 100);
    if (h.toString('latin1', 257, 263) === 'ustar\0') {
      const prefix = cString(h, 345, 500);
      if (prefix) name = `${prefix}/${name}`;
    }
    let size = readNumber(h, 124, 136, 'size');
    const mode = readNumber(h, 100, 108, 'mode');
    let linkname = cString(h, 157, 257);

    if (pax) {
      if (pax.path) name = pax.path;
      if (pax.linkpath) linkname = pax.linkpath;
      if (pax.size !== undefined) {
        size = Number(pax.size);
        if (!Number.isSafeInteger(size) || size < 0) throw bad('invalid pax size');
      }
    }
    if (longName !== null) name = longName;
    if (longLink !== null) linkname = longLink;

    const dataStart = off + BLOCK;
    const dataEnd = dataStart + size;
    if (dataEnd > tar.length) throw bad('truncated entry data');
    const data = tar.subarray(dataStart, dataEnd);
    off = dataStart + Math.ceil(size / BLOCK) * BLOCK;

    if (type === 'x') { pax = parsePax(data); continue; }
    if (type === 'g') {
      const g = parsePax(data);
      if ('path' in g || 'linkpath' in g || 'size' in g) throw bad('global extended header that rewrites entries');
      continue;
    }
    if (type === 'L') { longName = cString(data, 0, data.length); continue; }
    if (type === 'K') { longLink = cString(data, 0, data.length); continue; }
    pax = null; longName = null; longLink = null;

    if (++count > limits.maxEntries) throw new ToolError('LIMIT', `Archive has more than ${limits.maxEntries} entries`);

    const rawPath = name;
    const idx = rawPath.indexOf('/');
    const path = idx >= 0 ? rawPath.slice(idx + 1) : '';

    if (path === '' && type !== '5') {
      // npm strips the first path component, so an entry without one is not extracted at all.
      others.push({ path: rawPath, rawPath, kind: 'outside-package', linkname, type });
    } else if (type === '0' || type === '7') {
      if (files.has(path)) throw bad('duplicate entry in archive');
      unpackedSize += size;
      files.set(path, { path, rawPath, size, mode, data });
    } else if (type === '5') {
      continue;
    } else {
      const kind = type === '1' ? 'hardlink' : type === '2' ? 'symlink' : ['3', '4', '6'].includes(type) ? 'device' : 'other';
      others.push({ path, rawPath, kind, linkname, type });
    }
  }
  const links = new Set(others.filter((o) => o.kind === 'symlink' || o.kind === 'hardlink').map((o) => o.path));
  if (links.size) {
    for (const f of files.values()) {
      const parts = f.path.split('/');
      for (let i = 1; i < parts.length; i++) {
        if (links.has(parts.slice(0, i).join('/'))) { others.push({ path: f.path, rawPath: f.rawPath, kind: 'through-link', linkname: '', type: '0' }); break; }
      }
    }
  }
  return { files, others, unpackedSize };
}

function unsafePath(raw) {
  return /^([/\\]|[A-Za-z]:)/.test(raw) || raw.split(/[/\\]/).includes('..');
}

/** Gunzip + untar + read package.json. */
export function buildSnapshot(gz, limits = DEFAULT_LIMITS) {
  const { files, others, unpackedSize } = readTar(gunzip(gz, limits), limits);
  const pj = files.get('package.json');
  if (!pj) throw bad('no package.json in the archive');
  let manifest;
  try {
    manifest = JSON.parse(pj.data.toString('utf8'));
  } catch {
    throw bad('package.json is not valid JSON');
  }
  if (manifest === null || typeof manifest !== 'object' || Array.isArray(manifest)) throw bad('package.json is not an object');
  if (typeof manifest.name !== 'string' || typeof manifest.version !== 'string') throw bad('package.json has no name or version');
  const unsafe = [...files.values()].filter((f) => unsafePath(f.rawPath)).map((f) => ({ path: f.path, rawPath: f.rawPath, kind: 'unsafe-path' }));
  return {
    name: manifest.name,
    version: manifest.version,
    manifest,
    files,
    others: [...others, ...unsafe, ...others.filter((o) => unsafePath(o.rawPath)).map((o) => ({ ...o, kind: 'unsafe-path' }))],
    unpackedSize,
  };
}
