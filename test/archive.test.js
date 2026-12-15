import test from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { buildSnapshot, readTar, gunzip } from '../src/archive.js';
import { pkg, base, rawTar, tarEntry } from '../testkit/tar.js';
import { sanitize } from '../src/text.js';

const code = (fn) => { try { fn(); } catch (e) { return e.code; } return null; };

test('reads files, modes and long names from a well-formed archive', () => {
  const long = 'a'.repeat(120) + '.js';
  const snap = buildSnapshot(pkg(base(), { 'index.js': 'x', [long]: 'y', 'bin/cli.js': { data: '#!/x', mode: 0o755 } }));
  assert.equal(snap.name, 'demo');
  assert.equal(snap.files.get('index.js').data.toString(), 'x');
  assert.equal(snap.files.get(long).data.toString(), 'y');
  assert.equal(snap.files.get('bin/cli.js').mode, 0o755);
});

test('rejects data that is not gzip', () => {
  assert.equal(code(() => buildSnapshot(Buffer.from('hello world'))), 'ARCHIVE');
});

test('rejects a truncated gzip stream', () => {
  const tgz = pkg(base(), { 'a.js': 'x'.repeat(5000) });
  assert.equal(code(() => buildSnapshot(tgz.subarray(0, tgz.length - 30))), 'ARCHIVE');
});

test('rejects a corrupted header checksum', () => {
  const tar = rawTar([{ name: 'package/package.json', data: JSON.stringify(base()) }]);
  tar[0] ^= 0xff;
  assert.equal(code(() => readTar(tar)), 'ARCHIVE');
});

test('rejects truncated entry data', () => {
  const tar = rawTar([{ name: 'package/package.json', data: 'x'.repeat(2000) }]).subarray(0, 700);
  assert.equal(code(() => readTar(tar)), 'ARCHIVE');
});

test('rejects an archive without package.json or with invalid JSON', () => {
  assert.equal(code(() => buildSnapshot(zlib.gzipSync(rawTar([{ name: 'package/a.js', data: 'x' }])))), 'ARCHIVE');
  assert.equal(code(() => buildSnapshot(zlib.gzipSync(rawTar([{ name: 'package/package.json', data: '{nope' }])))), 'ARCHIVE');
  assert.equal(code(() => buildSnapshot(zlib.gzipSync(rawTar([{ name: 'package/package.json', data: '{"name":"x"}' }])))), 'ARCHIVE');
});

test('rejects duplicate entries', () => {
  const tgz = zlib.gzipSync(rawTar([
    { name: 'package/package.json', data: JSON.stringify(base()) },
    { name: 'package/a.js', data: '1' }, { name: 'package/a.js', data: '2' },
  ]));
  assert.equal(code(() => buildSnapshot(tgz)), 'ARCHIVE');
});

test('enforces the decompression limit (gzip bomb)', () => {
  const bomb = zlib.gzipSync(rawTar([{ name: 'package/package.json', data: JSON.stringify(base()) }, { name: 'package/big', data: Buffer.alloc(3_000_000) }]));
  assert.ok(bomb.length < 20_000);
  assert.equal(code(() => gunzip(bomb, { maxCompressed: 1e6, maxUnpacked: 1_000_000 })), 'LIMIT');
});

test('enforces the compressed size and entry count limits', () => {
  assert.equal(code(() => gunzip(Buffer.alloc(100), { maxCompressed: 10, maxUnpacked: 10 })), 'LIMIT');
  const tar = rawTar([1, 2, 3].map((i) => ({ name: `package/f${i}`, data: 'x' })));
  assert.equal(code(() => readTar(tar, { maxEntries: 2 })), 'LIMIT');
});

test('hostile names are kept as data and neutralised for display', () => {
  const evil = 'dir/\x1b[31mred\x1b[0m\nfake: ok‮exe.txt';
  const snap = buildSnapshot(pkg(base(), { [evil]: 'x' }));
  const shown = sanitize([...snap.files.keys()].find((k) => k.includes('red')));
  assert.ok(!/[\x00-\x1f\x7f‮]/.test(shown));
  assert.match(shown, /\\u\{1b\}/);
  assert.match(shown, /\\u\{a\}/);
  assert.match(shown, /\\u\{202e\}/);
});

test('non-file entries and traversal paths are surfaced, not extracted', () => {
  const snap = buildSnapshot(zlib.gzipSync(rawTar([
    { name: 'package/package.json', data: JSON.stringify(base()) },
    { name: 'package/link', type: '2', linkname: '/etc/passwd' },
    { name: 'package/../../escape.txt', data: 'x' },
  ])));
  assert.ok(snap.others.some((o) => o.kind === 'symlink'));
  assert.ok(snap.others.some((o) => o.kind === 'unsafe-path'));
});

test('tarEntry helper pads to 512 bytes', () => {
  assert.equal(tarEntry({ name: 'x', data: 'abc' }).length, 1024);
});
