import test from 'node:test';
import assert from 'node:assert/strict';
import { buildSnapshot } from '../src/archive.js';
import { analyze } from '../src/rules.js';
import { pkg, base, fake } from '../testkit/tar.js';

const snap = (m, f, e) => buildSnapshot(pkg(m, f, e));
const run = (oldM, oldF, newM, newF, { first = false } = {}) =>
  analyze(snap(newM, newF), first ? null : snap(oldM, oldF));
const only = (list, rule) => list.filter((f) => f.rule === rule);
const clean = (src = 'module.exports = 1;\n') => ({ 'index.js': src });

// ---- install scripts
test('install-script: added and modified hooks are errors', () => {
  const added = run(base(), clean(), base({ scripts: { postinstall: 'node setup.js' } }), clean());
  assert.deepEqual(only(added, 'install-script').map((f) => [f.level, f.subject]), [['error', 'postinstall']]);
  const modified = run(base({ scripts: { postinstall: 'node a.js' } }), clean(), base({ scripts: { postinstall: 'node b.js' } }), clean());
  assert.match(only(modified, 'install-script')[0].message, /modified/);
});
test('install-script: unchanged hook, non-install scripts and removals stay quiet', () => {
  const s = { postinstall: 'node a.js' };
  assert.equal(only(run(base({ scripts: s }), clean(), base({ scripts: s }), clean()), 'install-script').length, 0);
  assert.equal(only(run(base(), clean(), base({ scripts: { test: 'x', build: 'y', prepublishOnly: 'z' } }), clean()), 'install-script').length, 0);
  assert.equal(only(run(base({ scripts: s }), clean(), base(), clean()), 'install-script').length, 0);
});
test('install-script: new binding.gyp warns, existing one does not', () => {
  assert.equal(only(run(base(), clean(), base(), { ...clean(), 'binding.gyp': '{}' }), 'install-script')[0].level, 'warning');
  assert.equal(only(run(base(), { ...clean(), 'binding.gyp': '{}' }, base(), { ...clean(), 'binding.gyp': '{}' }), 'install-script').length, 0);
});
test('install-script: first publication is checked on content', () => {
  const r = run(null, null, base({ scripts: { install: 'node x.js' } }), clean(), { first: true });
  assert.equal(only(r, 'install-script').length, 1);
});

// ---- dependencies
test('dependency: added and changed ranges warn', () => {
  const r = run(base({ dependencies: { a: '^1.0.0' } }), clean(), base({ dependencies: { a: '^2.0.0', b: '^1.0.0' } }), clean());
  assert.deepEqual(only(r, 'dependency').map((f) => [f.level, f.subject]).sort(), [['warning', 'dependencies:a'], ['warning', 'dependencies:b']]);
});
test('dependency: same ranges, dev/peer changes and removals are quiet', () => {
  const d = { a: '^1.0.0' };
  assert.equal(only(run(base({ dependencies: d }), clean(), base({ dependencies: d }), clean()), 'dependency').length, 0);
  assert.equal(only(run(base(), clean(), base({ devDependencies: { x: '1' } }), clean()), 'dependency').length, 0);
  assert.equal(only(run(base({ dependencies: d }), clean(), base(), clean()), 'dependency').length, 0);
});
test('dependency: git and url specs are errors, also on first publication', () => {
  const r = run(null, null, base({ dependencies: { a: 'github:someone/lib', b: '^1.0.0', c: 'https://example.test/x.tgz' } }), clean(), { first: true });
  assert.deepEqual(only(r, 'dependency').map((f) => [f.level, f.subject]).sort(), [['error', 'dependencies:a'], ['error', 'dependencies:c']]);
});

// ---- executables
test('executable: new bin command and new exec bit warn', () => {
  const r = run(base(), clean(), base({ bin: { demo: 'cli.js' } }), { ...clean(), 'cli.js': { data: '#!/usr/bin/env node\n', mode: 0o755 }, 'tool.sh': { data: '#!/bin/sh\n', mode: 0o755 } });
  assert.deepEqual(only(r, 'executable').map((f) => f.subject).sort(), ['bin:demo', 'exec-bit']);
  assert.ok(only(r, 'executable').every((f) => f.level === 'warning'));
});
test('executable: existing bin and existing exec file are quiet', () => {
  const files = { ...clean(), 'cli.js': { data: '#!/usr/bin/env node\n', mode: 0o755 } };
  assert.equal(only(run(base({ bin: 'cli.js' }), files, base({ bin: 'cli.js' }), files), 'executable').length, 0);
});
test('executable: a new native binary is an error, a java class or text starting with MZ is not', () => {
  const elf = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(200)]);
  const javaClass = Buffer.concat([Buffer.from([0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0x34]), Buffer.alloc(50)]);
  const r = run(base(), clean(), base(), { ...clean(), 'bin/tool': elf, 'A.class': javaClass, 'notes.txt': 'MZ is a prefix in this text file, nothing more' });
  assert.deepEqual(only(r, 'executable').map((f) => [f.level, f.file]), [['error', 'bin/tool']]);
  assert.equal(only(run(base(), { ...clean(), 'bin/tool': elf }, base(), { ...clean(), 'bin/tool': elf }), 'executable').length, 0);
});

// ---- secrets
test('secret: private files and key material are errors and never echoed', () => {
  const r = run(base(), clean(), base(), {
    ...clean(), '.env': 'A=1', '.npmrc': 'x=1', 'keys/server.key': 'k',
    'notes.md': `token ${fake.npmToken()}`, 'conf.txt': `${fake.privateKeyHeader()}\nAAAA`, 'gh.txt': fake.ghToken(),
  });
  const s = only(r, 'secret');
  assert.deepEqual([...new Set(s.map((f) => f.file))].sort(), ['.env', '.npmrc', 'conf.txt', 'gh.txt', 'keys/server.key', 'notes.md']);
  assert.ok(s.every((f) => f.level === 'error'));
  const dump = JSON.stringify(r);
  assert.ok(!dump.includes(fake.npmToken()) && !dump.includes(fake.ghToken()));
});
test('secret: examples, short look-alikes and unchanged old files are quiet', () => {
  const old = { ...clean(), 'legacy.txt': fake.ghToken() };
  const r = run(base(), old, base(), {
    ...old, '.env.example': 'A=', '.env.sample': 'A=', 'docs.md': 'Use npm_ tokens and AKIA prefixes carefully, ghp_short', 'public.pem': '-----BEGIN CERTIFICATE-----\nAAA',
  });
  assert.equal(only(r, 'secret').length, 0);
});
test('secret: first publication scans everything', () => {
  assert.equal(only(run(null, null, base(), { ...clean(), '.env': 'A=1' }, { first: true }), 'secret').length, 1);
});

// ---- compact code
const readable = Array.from({ length: 200 }, (_, i) => `function f${i}(a, b) {\n  return a + b + ${i};\n}\n`).join('');
const dense = 'var a=1;' .repeat(1000) + '\n';
test('compact-code: readable file turning dense is an error, a new dense file warns', () => {
  const r = run(base(), { 'a.js': readable }, base(), { 'a.js': dense, 'b.js': dense });
  assert.deepEqual(only(r, 'compact-code').map((f) => [f.level, f.file, f.subject]), [['error', 'a.js', 'became-compact'], ['warning', 'b.js', 'compact']]);
});
test('compact-code: readable, .min and already-dense files are quiet', () => {
  assert.equal(only(run(base(), { 'a.js': readable }, base(), { 'a.js': readable + '// edit\n' }), 'compact-code').length, 0);
  assert.equal(only(run(base(), clean(), base(), { ...clean(), 'x.min.js': dense }), 'compact-code').length, 0);
  assert.equal(only(run(base(), { 'a.js': dense }, base(), { 'a.js': dense + 'var z=2;' }), 'compact-code').length, 0);
});
test('compact-code: generated identifiers mean obfuscation', () => {
  const obf = Array.from({ length: 40 }, (_, i) => `var _0x${(0x1000 + i).toString(16)} = ${i};\n`).join('') + readable;
  assert.equal(only(run(base(), clean(), base(), { 'o.js': obf }), 'compact-code')[0].subject, 'obfuscated');
});

// ---- source maps
const map = (withContent) => JSON.stringify({ version: 3, sources: ['../src/a.ts'], mappings: 'AAAA', ...(withContent ? { sourcesContent: ['const secretLogic = 1;'] } : {}) });
test('source-map: new map with original sources is an error, without sources a warning', () => {
  const a = run(base(), clean(), base(), { ...clean(), 'dist/a.js.map': map(true) });
  assert.deepEqual(only(a, 'source-map').map((f) => f.level), ['error']);
  const b = run(base(), clean(), base(), { ...clean(), 'dist/a.js.map': map(false) });
  assert.deepEqual(only(b, 'source-map').map((f) => f.level), ['warning']);
});
test('source-map: maps the reference already had, or other maps in the reference, are quiet', () => {
  const had = { ...clean(), 'dist/a.js.map': map(true) };
  assert.equal(only(run(base(), had, base(), { ...had, 'dist/a.js.map': map(true).replace('AAAA', 'AACA') }), 'source-map').length, 0);
  assert.equal(only(run(base(), had, base(), { ...had, 'dist/b.js.map': map(true) }), 'source-map').length, 0);
});
test('source-map: not-a-map .map files are ignored; first publication only warns; inline maps are caught', () => {
  assert.equal(only(run(base(), clean(), base(), { ...clean(), 'x.map': '{"hello":1}' }), 'source-map').length, 0);
  assert.equal(only(run(null, null, base(), { ...clean(), 'a.js.map': map(true) }, { first: true }), 'source-map')[0].level, 'warning');
  const inline = `var a=1;\n//# sourceMappingURL=data:application/json;base64,${Buffer.from(map(true)).toString('base64')}\n`;
  const r = only(run(base(), clean(), base(), { ...clean(), 'in.js': inline }), 'source-map');
  assert.equal(r[0].subject, 'inline-map');
});

// ---- size
test('size: strong growth warns or errors, small or modest growth is quiet', () => {
  const blob = (n) => ({ 'data.bin': Buffer.alloc(n, 'a') });
  assert.equal(only(run(base(), blob(50_000), base(), blob(300_000)), 'size')[0].level, 'warning');
  assert.equal(only(run(base(), blob(50_000), base(), blob(2_000_000)), 'size')[0].level, 'error');
  assert.equal(only(run(base(), blob(1_000), base(), blob(40_000)), 'size').length, 0);
  assert.equal(only(run(base(), blob(1_000_000), base(), blob(1_500_000)), 'size').length, 0);
});

// ---- odd entries
test('unsafe-entry: links warn, traversal errors, ordinary archives are quiet', () => {
  const r = run(base(), clean(), base(), clean(), {});
  assert.equal(only(r, 'unsafe-entry').length, 0);
  const odd = analyze(snap(base(), clean(), [{ name: 'package/ln', type: '2', linkname: 'index.js' }, { name: 'package/../x', data: 'x' }]), snap(base(), clean()));
  assert.deepEqual(only(odd, 'unsafe-entry').map((f) => f.level).sort(), ['error', 'warning']);
});

test('hostile file names are escaped in findings', () => {
  const r = run(base(), clean(), base(), { ...clean(), '.env.\x1b[2J': 'A=1' });
  const f = only(r, 'secret')[0];
  assert.ok(!/[\x00-\x1f\x7f]/.test(f.file));
  assert.match(f.file, /\\u\{1b\}/);
});

test('dependency: a family of many changes is grouped into one signal', () => {
  const mk = (v) => Object.fromEntries(Array.from({ length: 12 }, (_, i) => [`@fam/pkg-${i}`, v]));
  const r = only(run(base({ optionalDependencies: mk('1.0.0') }), clean(), base({ optionalDependencies: mk('1.1.0') }), clean()), 'dependency');
  assert.equal(r.length, 1);
  assert.match(r[0].message, /12 dependency entries/);
});

test('source-map: an incomplete map (no "mappings") that carries original sources is still reported', () => {
  const partial = JSON.stringify({ version: 3, sources: ['a.ts'], sourcesContent: ['const hidden = 1;'] });
  const r = only(run(base(), clean(), base(), { ...clean(), 'dist/a.js.map': partial }), 'source-map');
  assert.deepEqual(r.map((f) => f.level), ['error']);
  const onlyContent = JSON.stringify({ sourcesContent: ['x'] });
  assert.equal(only(run(base(), clean(), base(), { ...clean(), 'b.map': onlyContent }), 'source-map').length, 1);
  assert.equal(only(run(base(), clean(), base(), { ...clean(), 'c.map': '[1,2]' }), 'source-map').length, 0);
});
