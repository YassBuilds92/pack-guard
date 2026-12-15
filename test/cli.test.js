import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, existsSync, rmSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pkg, base } from '../testkit/tar.js';
import { startRegistry } from '../testkit/registry.js';
import { run } from '../testkit/run.js';

const tmp = () => mkdtempSync(join(tmpdir(), 'pg-test-'));
const files = { 'index.js': 'module.exports = 1;\n' };

function archives(dir, oldPkg, newPkg) {
  writeFileSync(join(dir, 'old.tgz'), oldPkg);
  writeFileSync(join(dir, 'new.tgz'), newPkg);
}
const archiveArgs = ['--old', 'old.tgz', '--new', 'new.tgz'];

test('clean pair of local archives passes with exit 0, no network', async () => {
  const d = tmp();
  archives(d, pkg(base(), files), pkg(base({ version: '1.0.1' }), { ...files, 'extra.js': 'x' }));
  const r = await run(archiveArgs, d);
  assert.equal(r.code, 0);
  assert.match(r.out, /PASS/);
  rmSync(d, { recursive: true });
});

test('blocking signal gives exit 1, JSON is parseable and documents the verdict', async () => {
  const d = tmp();
  archives(d, pkg(base(), files), pkg(base({ version: '1.0.1', scripts: { postinstall: 'node x.js' } }), files));
  const r = await run([...archiveArgs, '--json'], d);
  assert.equal(r.code, 1);
  const j = JSON.parse(r.out);
  assert.equal(j.status, 'fail');
  assert.equal(j.exitCode, 1);
  assert.equal(j.findings[0].rule, 'install-script');
  assert.equal(j.summary.errors, 1);
  const w = await run([...archiveArgs, '--fail-on', 'none'], d);
  assert.equal(w.code, 0);
  rmSync(d, { recursive: true });
});

test('accept flow: signal, accept, pass, then a later change to the same script alerts again', async () => {
  const d = tmp();
  const oldP = pkg(base(), files);
  const withScript = (cmd) => pkg(base({ version: '1.0.1', scripts: { postinstall: cmd } }), files);
  archives(d, oldP, withScript('node setup.js'));
  const first = await run(archiveArgs, d);
  assert.equal(first.code, 1);
  const id = /accept id: ([0-9a-f]{8})/.exec(first.out)[1];
  assert.match(first.out, new RegExp(`pack-guard accept ${id} --old old.tgz --new new.tgz --reason`));

  const noReason = await run(['accept', id, ...archiveArgs], d);
  assert.equal(noReason.code, 2);
  assert.ok(!existsSync(join(d, '.pack-guard.json')));
  const badId = await run(['accept', 'deadbeef', '--reason', 'x', ...archiveArgs], d);
  assert.equal(badId.code, 2);

  const acc = await run(['accept', id, '--reason', 'builds the native addon', ...archiveArgs], d);
  assert.equal(acc.code, 0);
  const cfg = JSON.parse(readFileSync(join(d, '.pack-guard.json'), 'utf8'));
  assert.equal(cfg.accept.length, 1);
  assert.equal(cfg.accept[0].reason, 'builds the native addon');
  assert.match(cfg.accept[0].summary, /postinstall/, 'reviewers get a readable summary of what was accepted');

  const second = await run(archiveArgs, d);
  assert.equal(second.code, 0);
  assert.match(second.out, /Accepted on purpose/);

  archives(d, oldP, withScript('node setup.js && curl example.test'));
  const third = await run(archiveArgs, d);
  assert.equal(third.code, 1, 'a changed script must not be covered by the old acceptance');
  assert.match(third.out, /Unused entry/);
  rmSync(d, { recursive: true });
});

test('accept --all, and invalid config files are a tool failure', async () => {
  const d = tmp();
  archives(d, pkg(base(), files), pkg(base({ version: '2.0.0', dependencies: { a: '^1.0.0' }, scripts: { install: 'x' } }), files));
  assert.equal((await run(['accept', '--all', '--reason', 'reviewed', ...archiveArgs], d)).code, 0);
  assert.equal((await run(archiveArgs, d)).code, 0);
  writeFileSync(join(d, '.pack-guard.json'), '{"version":1,"accept":[{"rule":"x"}]}');
  assert.equal((await run(archiveArgs, d)).code, 2);
  writeFileSync(join(d, '.pack-guard.json'), '{"version":1,"accept":[],"extra":1}');
  assert.equal((await run(archiveArgs, d)).code, 2);
  rmSync(d, { recursive: true });
});

test('usage errors and damaged local archives exit 2 with a message', async () => {
  const d = tmp();
  writeFileSync(join(d, 'old.tgz'), 'garbage');
  writeFileSync(join(d, 'new.tgz'), pkg(base(), files));
  assert.equal((await run(archiveArgs, d)).code, 2);
  assert.equal((await run(['--old', 'old.tgz'], d)).code, 2);
  assert.equal((await run(['--nope'], d)).code, 2);
  const j = JSON.parse((await run([...archiveArgs, '--json'], d)).out);
  assert.equal(j.status, 'error');
  assert.equal(j.exitCode, 2);
  rmSync(d, { recursive: true });
});

// ---- real directory + registry
function project(dir, manifest, extra = {}) {
  writeFileSync(join(dir, 'package.json'), JSON.stringify(manifest));
  for (const [k, v] of Object.entries({ 'index.js': 'module.exports = 1;\n', ...extra })) {
    mkdirSync(join(dir, k, '..'), { recursive: true });
    writeFileSync(join(dir, k), v);
  }
}

test('directory vs registry: pass, signal, first publication, unknown version', async () => {
  const reg = await startRegistry({ 'pg-demo': { versions: { '1.0.0': pkg(base({ name: 'pg-demo' }), files) }, tags: { latest: '1.0.0' } } });
  const d = tmp();
  try {
    project(d, base({ name: 'pg-demo', version: '1.1.0' }));
    const ok = await run(['--registry', reg.url], d);
    assert.equal(ok.code, 0, ok.out + ok.err);
    assert.match(ok.out, /1\.1\.0 \(this directory\) vs 1\.0\.0 \(npm latest\)/);

    project(d, base({ name: 'pg-demo', version: '1.1.0', scripts: { postinstall: 'node a.js' } }));
    assert.equal((await run(['--registry', reg.url], d)).code, 1);
    assert.equal((await run(['--registry', reg.url, '--against', '1.0.0'], d)).code, 1);
    assert.equal((await run(['--registry', reg.url, '--against', '9.9.9'], d)).code, 2);

    project(d, base({ name: 'pg-never-published', version: '1.0.0' }));
    const undeclared = await run(['--registry', reg.url], d);
    assert.equal(undeclared.code, 2, 'a registry 404 alone is not a first publication');
    assert.match(undeclared.err, /--first-publication/);
    const first = await run(['--registry', reg.url, '--first-publication'], d);
    assert.equal(first.code, 0);
    assert.match(first.out, /FIRST PUBLICATION/);
    assert.equal(JSON.parse((await run(['--registry', reg.url, '--first-publication', '--json'], d)).out).firstPublication, true);
    project(d, base({ name: 'pg-demo', version: '1.2.0' }));
    assert.equal((await run(['--registry', reg.url, '--first-publication'], d)).code, 2, 'declared first publication but the package exists');
  } finally { await reg.close(); rmSync(d, { recursive: true, force: true }); }
});

test('the printed accept command keeps --first-publication, so the journey works end to end', async () => {
  const reg = await startRegistry({});
  const d = tmp();
  try {
    project(d, base({ name: 'pg-journey', version: '1.0.0', scripts: { postinstall: 'node setup' } }), { 'setup.js': 'x' });
    const check = await run(['--registry', reg.url, '--first-publication'], d);
    assert.equal(check.code, 1);
    const line = check.out.split('\n').find((l) => l.trim().startsWith('pack-guard accept'));
    assert.match(line, /--registry http:\/\/127\.0\.0\.1:\d+ --first-publication --reason/);
    const args = line.trim().replace(/^pack-guard /, '').replace('--reason "why this is fine"', '--reason ok').split(' ');
    assert.equal((await run(args, d)).code, 0);
    assert.equal((await run(['--registry', reg.url, '--first-publication'], d)).code, 0);
  } finally { await reg.close(); rmSync(d, { recursive: true, force: true }); }
});

test('network failure and registry trouble never look like a pass', async () => {
  const d = tmp();
  project(d, base({ name: 'pg-demo', version: '1.1.0' }));
  const dead = await startRegistry({});
  const deadUrl = dead.url;
  await dead.close();
  const net = await run(['--registry', deadUrl], d);
  assert.equal(net.code, 2);
  assert.match(net.err, /Could not reach the registry/);
  const j = JSON.parse((await run(['--registry', deadUrl, '--json'], d)).out);
  assert.equal(j.status, 'error');

  const pk = { 'pg-demo': { versions: { '1.0.0': pkg(base({ name: 'pg-demo' }), files) }, tags: { latest: '1.0.0' } } };
  for (const opts of [{ status: 500 }, { status: 429 }, { badIntegrity: true }, { foreignTarball: true }, { truncate: true }]) {
    const reg = await startRegistry(pk, opts);
    try { assert.equal((await run(['--registry', reg.url], d)).code, 2, JSON.stringify(opts)); } finally { await reg.close(); }
  }
  rmSync(d, { recursive: true, force: true });
});

test('lifecycle scripts of the local project do not run unless asked', async () => {
  const reg = await startRegistry({});
  const d = tmp();
  try {
    project(d, base({ name: 'pg-scripty', scripts: { prepack: 'node prep.js' } }), { 'prep.js': 'require("fs").writeFileSync("ran.txt","x")' });
    assert.equal((await run(['--registry', reg.url, '--first-publication'], d)).code, 0);
    assert.ok(!existsSync(join(d, 'ran.txt')), 'prepack must not run by default');
    assert.equal((await run(['--registry', reg.url, '--allow-scripts', '--first-publication'], d)).code, 0);
    assert.ok(existsSync(join(d, 'ran.txt')), 'prepack runs with --allow-scripts');
  } finally { await reg.close(); rmSync(d, { recursive: true, force: true }); }
});

test('versions: older or equal local version is explained, never blocking; prereleases follow semver', async () => {
  const d = tmp();
  const at = async (oldV, newV) => {
    archives(d, pkg(base({ version: oldV }), files), pkg(base({ version: newV }), files));
    return JSON.parse((await run([...archiveArgs, '--json'], d)).out);
  };
  const older = await at('1.2.0', '1.1.0');
  assert.equal(older.exitCode, 0);
  assert.ok(older.notes.some((n) => /older than the reference/.test(n)));
  assert.ok((await at('1.2.0', '1.2.0')).notes.some((n) => /equals the reference/.test(n)));
  assert.ok((await at('1.0.0', '1.0.0-rc.1')).notes.some((n) => /older than/.test(n)), 'a prerelease is older than its release');
  assert.equal((await at('1.0.0-rc.1', '1.0.0')).notes.length, 0);
  assert.equal((await at('1.9.0', '1.10.0')).notes.length, 0);
  rmSync(d, { recursive: true });
});

test('accept explains an id that is already accepted and one that is unknown', async () => {
  const d = tmp();
  archives(d, pkg(base(), files), pkg(base({ version: '1.0.1', scripts: { postinstall: 'node x.js' } }), files));
  const id = /accept id: ([0-9a-f]{8})/.exec((await run(archiveArgs, d)).out)[1];
  assert.equal((await run(['accept', id, '--reason', 'ok', ...archiveArgs], d)).code, 0);
  const again = await run(['accept', id, '--reason', 'ok', ...archiveArgs], d);
  assert.equal(again.code, 2);
  assert.match(again.err, /already accepted/);
  const unknown = await run(['accept', 'deadbeef', '--reason', 'ok', ...archiveArgs], d);
  assert.equal(unknown.code, 2);
  assert.match(unknown.err, /matches no signal/);
  assert.match(unknown.err, /same options as the check/);
  const short = await run(['accept', 'ab', '--reason', 'ok', ...archiveArgs], d);
  assert.match(short.err, /too short/);
  rmSync(d, { recursive: true });
});

test('README journey: the accept command printed by the check works exactly as printed', async () => {
  const d = tmp();
  archives(d, pkg(base(), files), pkg(base({ version: '1.1.0', scripts: { postinstall: 'node s.js' }, dependencies: { helper: '^3.0.0' } }), files));
  const check = await run(archiveArgs, d);
  assert.equal(check.code, 1);
  const line = check.out.split('\n').find((l) => l.trim().startsWith('pack-guard accept'));
  assert.match(line, /--old old\.tgz --new new\.tgz --reason "why this is fine"/);
  const args = line.trim().replace(/^pack-guard /, '').replace('--reason "why this is fine"', '--reason reviewed').split(' ');
  const acc = await run(args, d);
  assert.equal(acc.code, 0, acc.err);
  const after = await run(archiveArgs, d);
  assert.equal(after.code, 0);
  assert.match(after.out, /Accepted on purpose/);
  rmSync(d, { recursive: true });
});
