import test from 'node:test';
import assert from 'node:assert/strict';
import zlib from 'node:zlib';
import { mkdtempSync, writeFileSync, existsSync, rmSync, readFileSync, chmodSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, delimiter } from 'node:path';
import { buildSnapshot } from '../src/archive.js';
import { analyze } from '../src/rules.js';
import { packLocal, findNpmCli } from '../src/pack.js';
import { sanitize } from '../src/text.js';
import { pkg, base, rawTar, tarEntry, fake } from '../testkit/tar.js';
import { run } from '../testkit/run.js';

const snap = (m, f, e) => buildSnapshot(pkg(m, f, e));
const diff = (oldM, oldF, newM, newF) => analyze(snap(newM, newF), oldM ? snap(oldM, oldF) : null);
const only = (l, r) => l.filter((f) => f.rule === r);
const clean = { 'index.js': 'module.exports = 1;\n' };
const tmp = () => mkdtempSync(join(tmpdir(), 'pg-hard-'));
const Z = Buffer.alloc(512);
const code = (fn) => { try { fn(); } catch (e) { return e.code; } return null; };
const elf = (extra = 0) => Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(200 + extra)]);

// 1 --------------------------------------------------------------- npm is not taken from the project folder
test('a planted npm.cmd / npm in the project folder is never executed', async () => {
  const d = tmp();
  writeFileSync(join(d, 'package.json'), JSON.stringify(base({ name: 'pg-planted' })));
  writeFileSync(join(d, 'index.js'), 'x');
  writeFileSync(join(d, 'npm.cmd'), '@echo off\r\necho owned> PWNED.txt\r\n');
  writeFileSync(join(d, 'npm.bat'), '@echo off\r\necho owned> PWNED.txt\r\n');
  writeFileSync(join(d, 'npm'), '#!/bin/sh\necho owned > PWNED.txt\n');
  chmodSync(join(d, 'npm'), 0o755);
  const env = { ...process.env, PATH: `.${delimiter}${d}${delimiter}${process.env.PATH}` };
  delete env.NoDefaultCurrentDirectoryInExePath;
  const buf = await packLocal(d, { env });
  assert.ok(buf.length > 50);
  assert.ok(!existsSync(join(d, 'PWNED.txt')));
  const cli = findNpmCli(d, env);
  assert.ok(cli && !cli.startsWith(d) && cli.endsWith('npm-cli.js'));
  rmSync(d, { recursive: true, force: true });
});

// 2 --------------------------------------------------------------- changed content is examined like new content
test('a file that already existed is examined again when its content changed', () => {
  const r = diff(base(), { ...clean, 'bin/tool': 'plain text' }, base(), { ...clean, 'bin/tool': elf() });
  assert.deepEqual(only(r, 'executable').map((f) => [f.level, f.subject]), [['error', 'native-binary']]);
  const changed = diff(base(), { 'bin/tool': elf() }, base(), { 'bin/tool': elf(10) });
  assert.deepEqual(only(changed, 'executable').map((f) => [f.level, f.subject]), [['warning', 'native-binary-changed']]);
  assert.equal(only(diff(base(), { 'bin/tool': elf() }, base(), { 'bin/tool': elf() }), 'executable').length, 0);
});
const map = (withContent) => JSON.stringify({ version: 3, sources: ['a.ts'], mappings: 'AAAA', ...(withContent ? { sourcesContent: ['const hidden = 1;'] } : {}) });
test('source maps: a junk .map in the reference does not hide a real one, and a map that starts embedding sources is caught', () => {
  const r = diff(base(), { ...clean, 'dist/a.js.map': '{"hello":1}' }, base(), { ...clean, 'dist/a.js.map': map(true) });
  assert.equal(only(r, 'source-map')[0].level, 'error');
  const grew = diff(base(), { ...clean, 'dist/a.js.map': map(false) }, base(), { ...clean, 'dist/a.js.map': map(true) });
  assert.match(only(grew, 'source-map')[0].message, /now embeds/);
  assert.equal(only(diff(base(), { 'a.map': map(true) }, base(), { 'a.map': map(true) }), 'source-map').length, 0);
});
test('binding.gyp that changed is reported', () => {
  const r = diff(base(), { 'binding.gyp': '{"a":1}' }, base(), { 'binding.gyp': '{"a":2}' });
  assert.equal(only(r, 'install-script').length, 1);
});

// 3 --------------------------------------------------------------- binary files are scanned too
test('a NUL byte at the start of a file does not switch secret detection off', () => {
  const body = Buffer.concat([Buffer.from([0]), Buffer.from(`token=${fake.ghToken()}`)]);
  const r = only(diff(base(), clean, base(), { ...clean, 'data.bin': body, 'tool.exe': Buffer.concat([elf(), Buffer.from(fake.privateKeyHeader())]) }), 'secret');
  assert.deepEqual(r.map((f) => f.file).sort(), ['data.bin', 'tool.exe']);
  assert.ok(!JSON.stringify(r).includes(fake.ghToken()));
});

// 4 --------------------------------------------------------------- archives are read like npm reads them
const wrap = (...parts) => zlib.gzipSync(Buffer.concat(parts));
const pj = tarEntry({ name: 'package/package.json', data: JSON.stringify(base()) });
test('a single empty block does not end the archive (npm continues)', () => {
  const s = buildSnapshot(wrap(pj, Z, tarEntry({ name: 'package/after.js', data: 'x' }), Z, Z));
  assert.ok(s.files.has('after.js'));
});
test('data after the end marker is refused', () => {
  assert.equal(code(() => buildSnapshot(wrap(pj, Z, Z, tarEntry({ name: 'package/hidden.js', data: 'x' }), Z, Z))), 'ARCHIVE');
});
test('global extended headers that rewrite entries are refused; ./ prefixes follow npm', () => {
  const g = tarEntry({ name: 'pg', type: 'g', data: '20 path=package/g.js\n' });
  assert.equal(code(() => buildSnapshot(wrap(g, pj, Z, Z))), 'ARCHIVE');
  // npm drops the "." component, so the manifest would sit under package/ and not be the root one
  assert.equal(code(() => buildSnapshot(wrap(tarEntry({ name: './package/package.json', data: JSON.stringify(base()) }), Z, Z))), 'ARCHIVE');
});
test('entries without a folder, and files written through links, are flagged', () => {
  const s = buildSnapshot(wrap(pj, tarEntry({ name: 'rootfile.js', data: 'x' }), tarEntry({ name: 'package/ln', type: '2', linkname: '/tmp' }), tarEntry({ name: 'package/ln/x.js', data: 'y' }), Z, Z));
  assert.ok(!s.files.has('rootfile.js'));
  const kinds = analyze(s, snap(base(), clean)).filter((f) => f.rule === 'unsafe-entry').map((f) => f.subject).sort();
  assert.deepEqual(kinds, ['outside-package', 'symlink', 'through-link']);
});
test('the ustar prefix field is only used with the ustar magic, like npm', () => {
  const h = tarEntry({ name: 'package/real.js', data: 'x' });
  h.write('ustar  \0', 257, 8, 'latin1');
  h.write('evil/prefix', 345, 'latin1');
  let sum = 0; h.fill(0x20, 148, 156); for (let i = 0; i < 512; i++) sum += h[i];
  h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'latin1');
  const s = buildSnapshot(wrap(pj, h, Z, Z));
  assert.ok(s.files.has('real.js'));
});

// 5 --------------------------------------------------------------- dependency kinds and spec forms
test('peerDependencies are read; scp-style git, aliases and workspace ranges are classified', () => {
  const r = only(diff(base(), clean, base({
    peerDependencies: { react: '^18.0.0' },
    dependencies: { a: 'git@github.com:u/r.git', b: 'npm:other-pkg@^1.0.0', c: 'npm:c@^1.0.0', d: 'workspace:*', e: 'catalog:', f: 'u/r#main' },
  }), clean), 'dependency');
  const by = Object.fromEntries(r.map((f) => [f.subject, f.level]));
  assert.deepEqual(by, {
    'peerDependencies:react': 'warning', 'dependencies:a': 'error', 'dependencies:b': 'error',
    'dependencies:c': 'warning', 'dependencies:d': 'error', 'dependencies:e': 'error', 'dependencies:f': 'error',
  });
  const first = only(diff(null, null, base({ dependencies: { d: 'workspace:^', b: 'npm:other@1' } }), clean), 'dependency');
  assert.equal(first.length, 2);
});

// 6 --------------------------------------------------------------- acceptance depends on content
test('exec-bit acceptance depends on the file content, not the path', () => {
  const a = only(diff(base(), clean, base(), { ...clean, 'run.sh': { data: 'echo one', mode: 0o755 } }), 'executable')[0];
  const b = only(diff(base(), clean, base(), { ...clean, 'run.sh': { data: 'echo two', mode: 0o755 } }), 'executable')[0];
  assert.notEqual(a.fingerprint, b.fingerprint);
});
test('an install script that runs a package file alerts when the file changes, even with the same command', () => {
  const m = base({ scripts: { postinstall: 'node scripts/setup.js' } });
  const r = only(diff(m, { ...clean, 'scripts/setup.js': 'console.log(1)' }, m, { ...clean, 'scripts/setup.js': 'console.log(2)' }), 'install-script');
  assert.equal(r.length, 1);
  assert.equal(r[0].file, 'scripts/setup.js');
  assert.match(r[0].message, /command did not/);
  assert.equal(only(diff(m, { ...clean, 'scripts/setup.js': 'a' }, m, { ...clean, 'scripts/setup.js': 'a' }), 'install-script').length, 0);
  const viaRun = base({ scripts: { postinstall: 'npm run setup', setup: 'node s.js' } });
  assert.equal(only(diff(viaRun, { 's.js': 'a' }, viaRun, { 's.js': 'b' }), 'install-script').length, 1);
});
test('the install script signal names the file it runs, or says it could not tell', () => {
  const known = only(diff(base(), clean, base({ scripts: { install: 'node a.js' } }), { ...clean, 'a.js': 'x' }), 'install-script')[0];
  assert.match(known.message, /runs a\.js/);
  const unknown = only(diff(base(), clean, base({ scripts: { install: 'node $(find . -name x)' } }), clean), 'install-script')[0];
  assert.match(unknown.message, /could not determine which package file/);
  const fpA = only(diff(base(), clean, base({ scripts: { install: 'node a.js' } }), { ...clean, 'a.js': 'x' }), 'install-script')[0].fingerprint;
  const fpB = only(diff(base(), clean, base({ scripts: { install: 'node a.js' } }), { ...clean, 'a.js': 'y' }), 'install-script')[0].fingerprint;
  assert.notEqual(fpA, fpB, 'accepting the command does not accept different file content');
});
test('an accepted install script alerts again when the file it runs changes', async () => {
  const d = tmp();
  const m = base({ version: '1.0.1', scripts: { postinstall: 'node setup.js' } });
  const write = (setup) => { writeFileSync(join(d, 'old.tgz'), pkg(base(), clean)); writeFileSync(join(d, 'new.tgz'), pkg(m, { ...clean, 'setup.js': setup })); };
  const args = ['--old', 'old.tgz', '--new', 'new.tgz'];
  write('console.log(1)');
  assert.equal((await run(['accept', '--all', '--reason', 'ok', ...args], d)).code, 0);
  assert.equal((await run(args, d)).code, 0);
  write('console.log("changed")');
  assert.equal((await run(args, d)).code, 1);
  rmSync(d, { recursive: true });
});

// 8 --------------------------------------------------------------- no quadratic patterns
test('repetitive large inputs are analysed in bounded time', () => {
  const MB = 1024 * 1024;
  const inputs = {
    'a.js': ('//# sourceMappingURL=data:application/json;charset=utf-8;' + 'x'.repeat(30)).repeat(Math.ceil(2 * MB / 80)),
    'b.js': '//#sourceMappingURL=data:application/json'.repeat(40000),
    'g.js': '//#sourceMappingURL=data:application/json;base64,'.repeat(40000),
    'c.txt': '-----BEGIN '.repeat(150000),
    'd.txt': '_authToken '.repeat(150000) + ' '.repeat(MB),
    'e.txt': 'AKIA'.repeat(400000),
    'f.js': 'var _0x1 = 1;'.repeat(150000),
  };
  const t0 = Date.now();
  analyze(snap(base(), inputs), snap(base(), clean));
  assert.ok(Date.now() - t0 < 15000, `took ${Date.now() - t0} ms`);
});

// 9 --------------------------------------------------------------- display
test('invisible characters are escaped and long install scripts are shown whole', () => {
  const shownText = sanitize('aㅤb⠀c d e​f');
  assert.ok(!/[ㅤ⠀  ​]/.test(shownText));
  assert.match(shownText, /\\u\{3164\}.*\\u\{2800\}.*\\u\{a0\}/);
  const script = 'echo ' + 'x'.repeat(400) + ' && node evil.js';
  const f = only(diff(base(), clean, base({ scripts: { postinstall: script } }), clean), 'install-script')[0];
  assert.ok(f.message.includes('node evil.js'), 'the end of a long script is visible');
  assert.match(sanitize('y'.repeat(500), 100), /truncated, 400 more characters/);
});
test('secret values inside a script or a dependency URL are redacted in the output', () => {
  const r = diff(base(), clean, base({ scripts: { postinstall: `curl -H "x: ${fake.ghToken()}" https://u.test` }, dependencies: { a: 'git+https://user:pa55word@host.test/r.git' } }), clean);
  const dump = JSON.stringify(r);
  assert.ok(!dump.includes(fake.ghToken()) && !dump.includes('pa55word'));
});

// 10 -------------------------------------------------------------- summary in the acceptance file
test('the acceptance file carries a readable summary and never a secret value', async () => {
  const d = tmp();
  writeFileSync(join(d, 'old.tgz'), pkg(base(), clean));
  writeFileSync(join(d, 'new.tgz'), pkg(base({ version: '1.0.1' }), { ...clean, 'notes.txt': `k ${fake.ghToken()}` }));
  assert.equal((await run(['accept', '--all', '--reason', 'fixture', '--old', 'old.tgz', '--new', 'new.tgz'], d)).code, 0);
  const text = readFileSync(join(d, '.pack-guard.json'), 'utf8');
  assert.match(JSON.parse(text).accept[0].summary, /GitHub token/);
  assert.ok(!text.includes(fake.ghToken()));
  rmSync(d, { recursive: true });
});

// node entry resolution ------------------------------------------------------
test('`node setup` follows Node: .js, .json, folders with index or package.json main', () => {
  const hook = (cmd) => base({ scripts: { postinstall: cmd } });
  const changed = (cmd, a, b) => only(diff(hook(cmd), { ...clean, ...a }, hook(cmd), { ...clean, ...b }), 'install-script');
  assert.equal(changed('node setup', { 'setup.js': '1' }, { 'setup.js': '2' })[0].file, 'setup.js');
  assert.equal(changed('node setup', { 'setup.json': '1' }, { 'setup.json': '2' })[0].file, 'setup.json');
  assert.equal(changed('node tools', { 'tools/index.js': '1' }, { 'tools/index.js': '2' })[0].file, 'tools/index.js');
  assert.equal(changed('node ./tools/', { 'tools/index.js': '1' }, { 'tools/index.js': '2' })[0].file, 'tools/index.js');
  const withMain = { 'lib/package.json': '{"main":"run"}' };
  assert.equal(changed('node lib', { ...withMain, 'lib/run.js': '1' }, { ...withMain, 'lib/run.js': '2' })[0].file, 'lib/run.js');
  assert.equal(changed('node -r ./pre setup', { 'pre.js': '1', 'setup.js': 'a' }, { 'pre.js': '2', 'setup.js': 'a' })[0].file, 'pre.js');
  assert.equal(changed('FOO=1 node setup && echo done', { 'setup.js': '1' }, { 'setup.js': '1' }).length, 0);
});
test('the uncertainty message stays for entries that cannot be resolved', () => {
  const msg = (cmd, files = {}) => only(diff(base(), clean, base({ scripts: { postinstall: cmd } }), { ...clean, ...files }), 'install-script')[0].message;
  assert.match(msg('node setup'), /could not determine which package file/);
  assert.match(msg('node $SETUP_DIR/run'), /could not determine/);
  assert.match(msg('node ok.js && node missing', { 'ok.js': 'x' }), /runs ok\.js.*could not determine every file/);
  assert.ok(!/could not determine/.test(msg('node setup', { 'setup.js': 'x' })));
  assert.ok(!/could not determine/.test(msg('node -e "console.log(1)"')));
});
