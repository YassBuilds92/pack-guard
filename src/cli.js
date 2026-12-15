import { parseArgs } from 'node:util';
import { readFileSync } from 'node:fs';
import { resolve, join, basename } from 'node:path';
import { ToolError } from './errors.js';
import { buildSnapshot, DEFAULT_LIMITS } from './archive.js';
import { fetchReference, DEFAULT_REGISTRY } from './registry.js';
import { packLocal, readArchiveFile } from './pack.js';
import { analyze } from './rules.js';
import { loadConfig, applyConfig, writeAccepts, CONFIG_NAME } from './config.js';
import { buildResult, errorResult, renderText } from './report.js';
import { sanitize as s } from './text.js';
import { compareVersions } from './semver.js';

const VERSION = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).version;

export const HELP = `pack-guard ${VERSION}
Compare the package npm would publish with the last published version.

Usage
  pack-guard [dir] [options]                    check the package in dir (default: .)
  pack-guard accept <id...|--all> --reason "..." record an intended change in ${CONFIG_NAME}

Options
  --against <version|tag>   reference version (default: latest)
  --old <file.tgz> --new <file.tgz>   compare two local archives, no network
  --json                    machine-readable output
  --fail-on <error|warning|none>   what makes the exit code 1 (default: error)
  --config <file>           acceptance file (default: ${CONFIG_NAME} next to package.json)
  --first-publication       declare that this package was never published (a registry 404 is otherwise a failure)
  --allow-scripts           let npm run the project's prepack/prepare scripts
  --registry <url>          registry to compare against (default: ${DEFAULT_REGISTRY})
  --no-color  -h, --help  -v, --version

Exit codes: 0 no blocking signal, 1 blocking signal, 2 the tool could not finish.
`;

const OPTIONS = {
  against: { type: 'string' }, old: { type: 'string' }, new: { type: 'string' },
  json: { type: 'boolean' }, 'fail-on': { type: 'string' }, config: { type: 'string' },
  'first-publication': { type: 'boolean' }, 'allow-scripts': { type: 'boolean' },
  registry: { type: 'string' }, 'no-color': { type: 'boolean' }, reason: { type: 'string' },
  all: { type: 'boolean' }, help: { type: 'boolean', short: 'h' }, version: { type: 'boolean', short: 'v' },
};

function versionNote(local, ref, notes) {
  const c = compareVersions(local, ref);
  if (c === 0) notes.push('The local version equals the reference version; npm will refuse to publish it until the version is bumped.');
  else if (c === -1) notes.push(`The local version ${s(local, 40)} is older than the reference ${s(ref, 40)}. This is a downgrade or a backport: check the version number and the dist-tag you publish with.`);
}

function shellArg(x) { return /^[\w@%+=:,./-]+$/.test(x) ? x : JSON.stringify(x); }
function sameOptions(v, dir) {
  const out = [];
  if (dir) out.push(shellArg(dir));
  for (const k of ['old', 'new', 'against', 'registry', 'config']) if (v[k] !== undefined) out.push(`--${k} ${shellArg(v[k])}`);
  for (const k of ['first-publication', 'allow-scripts']) if (v[k]) out.push(`--${k}`);
  return out.join(' ');
}

async function gather(o, io) {
  const cwd = io.cwd;
  const limits = DEFAULT_LIMITS;
  if (o.old !== undefined && o['first-publication']) throw new ToolError('USAGE', '--first-publication cannot be combined with --old/--new.');
  if ((o.old === undefined) !== (o.new === undefined)) throw new ToolError('USAGE', '--old and --new go together.');
  if (o.old !== undefined) {
    if (o.against || o.dir) throw new ToolError('USAGE', '--old/--new cannot be combined with a directory or --against.');
    const local = buildSnapshot(readArchiveFile(resolve(cwd, o.new), limits), limits);
    const ref = buildSnapshot(readArchiveFile(resolve(cwd, o.old), limits), limits);
    const notes = [];
    versionNote(local.version, ref.version, notes);
    return {
      local, ref,
      localLabel: `archive ${s(basename(o.new), 60)}`, refLabel: `archive ${s(basename(o.old), 60)}`,
      configDir: cwd, notes,
    };
  }
  const dir = resolve(cwd, o.dir || '.');
  const local = buildSnapshot(await packLocal(dir, { allowScripts: o['allow-scripts'], env: io.env, limits }), limits);
  const spec = o.against || 'latest';
  const res = await fetchReference({ name: local.name, spec, registry: o.registry || DEFAULT_REGISTRY, fetchImpl: io.fetch, limits });
  const notes = [];
  let ref = null;
  if (!res.found) {
    if (o.against) throw new ToolError('REGISTRY', 'The registry answered "not found" for this package, so there is no version to compare with.');
    if (!o['first-publication']) {
      throw new ToolError('NO_REFERENCE', 'The registry answered "not found" for this package. That is what a first publication looks like, but also what a private package or a missing access token looks like, so nothing was checked. If this really is the first publication, run again with --first-publication.');
    }
  } else {
    if (o['first-publication']) throw new ToolError('REGISTRY', 'You declared a first publication, but the registry has a published version of this package. Remove --first-publication.');
    ref = buildSnapshot(res.buffer, limits);
    if (ref.name !== local.name) throw new ToolError('REGISTRY', 'The reference archive is for a different package name.');
  }
  if (ref) versionNote(local.version, ref.version, notes);
  return { local, ref, localLabel: 'this directory', refLabel: `npm ${s(spec, 40)}`, configDir: dir, notes };
}

export async function main(argv, io = {}) {
  io = {
    stdout: io.stdout || process.stdout, stderr: io.stderr || process.stderr, cwd: io.cwd || process.cwd(),
    env: io.env || process.env, fetch: io.fetch || globalThis.fetch,
    color: io.color ?? Boolean(process.stdout.isTTY && !process.env.NO_COLOR),
  };
  let json = argv.includes('--json');
  let tool = VERSION;
  try {
    let parsed;
    try { parsed = parseArgs({ args: argv, options: OPTIONS, allowPositionals: true, strict: true }); }
    catch (e) { throw new ToolError('USAGE', e.message); }
    const { values: v, positionals } = parsed;
    json = Boolean(v.json);
    if (v.help) { io.stdout.write(HELP); return 0; }
    if (v.version) { io.stdout.write(VERSION + '\n'); return 0; }
    const failOn = v['fail-on'] ?? 'error';
    if (!['error', 'warning', 'none'].includes(failOn)) throw new ToolError('USAGE', '--fail-on takes error, warning or none.');
    const accepting = positionals[0] === 'accept';
    const rest = accepting ? positionals.slice(1) : positionals;
    const o = { ...v, dir: accepting ? undefined : rest[0] };
    if (!accepting && rest.length > 1) throw new ToolError('USAGE', 'Only one directory can be checked at a time.');
    if (!accepting && v.reason) throw new ToolError('USAGE', '--reason is only used with the accept command.');

    const g = await gather(o, io);
    const cfgPath = v.config ? resolve(io.cwd, v.config) : join(g.configDir, CONFIG_NAME);
    const config = loadConfig(cfgPath);
    const findings = analyze(g.local, g.ref);
    g.notes = [...g.notes, ...findings.notes];
    const { active, accepted, unused } = applyConfig(findings, config);

    if (accepting) {
      if (!v.reason || !v.reason.trim()) throw new ToolError('USAGE', 'accept needs --reason "why this change is fine".');
      if (!v.all && rest.length === 0) throw new ToolError('USAGE', 'accept needs one or more ids (shown in the report) or --all.');
      let chosen;
      if (v.all) chosen = active;
      else {
        chosen = [];
        for (const id of rest) {
          const low = id.toLowerCase();
          const m = low.length >= 4 ? active.filter((f) => f.id.startsWith(low)) : [];
          if (m.length === 1) { chosen.push(m[0]); continue; }
          const open = active.map((f) => f.id).join(', ') || 'none';
          if (low.length < 4) throw new ToolError('USAGE', `"${s(id, 20)}" is too short: give at least 4 characters of an id from the report. Nothing was written.`);
          if (m.length > 1) throw new ToolError('USAGE', `"${s(id, 20)}" matches several open signals; give more characters. Nothing was written.`);
          if (accepted.some((f) => f.id.startsWith(low))) throw new ToolError('USAGE', `"${s(id, 20)}" is already accepted in ${CONFIG_NAME}; nothing to do. Remove it from the command. Open ids: ${open}. Nothing was written.`);
          throw new ToolError('USAGE', `"${s(id, 20)}" matches no signal of this comparison. Run accept with the same options as the check, and copy an id from its report (an id changes when the change itself changes). Open ids: ${open}. Nothing was written.`);
        }
      }
      const total = writeAccepts(cfgPath, config, chosen, v.reason.trim());
      const out = { schema: 1, tool, status: 'accepted', exitCode: 0, accepted: chosen.map((f) => ({ id: f.id, rule: f.rule, file: f.file, subject: f.subject })), entriesInFile: total };
      io.stdout.write(json ? JSON.stringify(out, null, 2) + '\n'
        : `Accepted ${chosen.length} signal(s) in ${CONFIG_NAME} (${total} entries). Commit this file: reviewers will see it in the pull request.\n`);
      return 0;
    }

    const result = buildResult({ tool, ...g, active, accepted, unused, failOn });
    result.acceptOptions = sameOptions(v, o.dir);
    io.stdout.write(json ? JSON.stringify(result, null, 2) + '\n' : renderText(result, { color: io.color && !v['no-color'] }));
    return result.exitCode;
  } catch (e) {
    const err = e instanceof ToolError ? e : Object.assign(new Error(`Unexpected failure: ${e && e.message}`), { code: 'INTERNAL' });
    if (json) io.stdout.write(JSON.stringify(errorResult(tool, err), null, 2) + '\n');
    else io.stderr.write(`pack-guard: error: ${s(err.message, 500)}\n`);
    return 2;
  }
}
