// Asks npm for the exact archive `npm pack` would produce. npm is started by node with an absolute
// path found outside the project folder, never through a shell, so a file planted in the project
// (npm.cmd, npm.bat, ...) cannot take its place. Lifecycle scripts are disabled by default.
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, statSync, existsSync, realpathSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, basename, dirname, delimiter, resolve, isAbsolute, relative, sep } from 'node:path';
import { ToolError } from './errors.js';
import { DEFAULT_LIMITS } from './archive.js';

export function readArchiveFile(path, limits = DEFAULT_LIMITS) {
  let st;
  try { st = statSync(path); } catch { throw new ToolError('USAGE', `Cannot read archive file: ${basename(path)}`); }
  if (!st.isFile()) throw new ToolError('USAGE', `Not a regular file: ${basename(path)}`);
  if (st.size > limits.maxCompressed) throw new ToolError('LIMIT', `${basename(path)} is larger than the ${limits.maxCompressed} byte limit`);
  return readFileSync(path);
}

const inside = (child, parent) => {
  const r = relative(parent, child);
  return r === '' || (!r.startsWith('..') && !isAbsolute(r));
};

/** Absolute path of npm-cli.js that does not live inside `projectDir`, or null. */
export function findNpmCli(projectDir, env = process.env) {
  const project = resolve(projectDir);
  const ok = (p) => {
    try { const real = realpathSync(p); return existsSync(real) && !inside(real, project) ? real : null; } catch { return null; }
  };
  const fromBin = (bin) => {
    const real = (() => { try { return realpathSync(bin); } catch { return null; } })();
    if (!real) return null;
    if (basename(real) === 'npm-cli.js') return ok(real);
    return ok(join(dirname(real), 'node_modules', 'npm', 'bin', 'npm-cli.js'));
  };
  const candidates = [];
  if (env.npm_execpath && isAbsolute(env.npm_execpath) && basename(env.npm_execpath) === 'npm-cli.js') candidates.push(env.npm_execpath);
  const nodeDir = dirname(process.execPath);
  candidates.push(join(nodeDir, 'node_modules', 'npm', 'bin', 'npm-cli.js'));
  candidates.push(join(nodeDir, '..', 'lib', 'node_modules', 'npm', 'bin', 'npm-cli.js'));
  for (const c of candidates) { const r = ok(c); if (r) return r; }
  const names = process.platform === 'win32' ? ['npm.cmd', 'npm'] : ['npm'];
  for (const entry of String(env.PATH || env.Path || '').split(delimiter)) {
    if (!entry || !isAbsolute(entry) || inside(resolve(entry), project)) continue;
    for (const n of names) { const r = fromBin(join(entry, n)); if (r) return r; }
  }
  return null;
}

export function packLocal(dir, { allowScripts = false, env = process.env, limits = DEFAULT_LIMITS } = {}) {
  if (!existsSync(join(dir, 'package.json'))) {
    throw new ToolError('USAGE', 'No package.json in this directory. Run pack-guard inside a package, or pass --old and --new.');
  }
  const cli = findNpmCli(dir, env);
  if (!cli) throw new ToolError('PACK', 'Could not find npm outside the project folder. Install npm next to node, or run pack-guard through npm/npx.');
  const tmp = mkdtempSync(join(tmpdir(), 'pack-guard-'));
  const childEnv = { ...env, npm_config_pack_destination: tmp, npm_config_loglevel: 'error', npm_config_update_notifier: 'false', npm_config_onload_script: '' };
  delete childEnv.NoDefaultCurrentDirectoryInExePath;
  if (!allowScripts) childEnv.npm_config_ignore_scripts = 'true';
  else delete childEnv.npm_config_ignore_scripts;
  return new Promise((resolvePromise, reject) => {
    execFile(process.execPath, [cli, 'pack', '--json'], { cwd: dir, env: childEnv, shell: false, maxBuffer: 16 * 1024 * 1024, timeout: 10 * 60_000, windowsHide: true }, (err, stdout, stderr) => {
      try {
        if (err) {
          const detail = String(stderr || err.message).split('\n').filter(Boolean).slice(0, 4).join(' | ').slice(0, 400);
          throw new ToolError('PACK', `npm pack failed: ${detail}`, { cause: err });
        }
        let out;
        try { out = JSON.parse(stdout); } catch { throw new ToolError('PACK', 'npm pack printed something unexpected.'); }
        const filename = Array.isArray(out) && out[0] && out[0].filename;
        if (typeof filename !== 'string' || filename !== basename(filename) || filename.includes('..')) {
          throw new ToolError('PACK', 'npm pack did not report a usable archive name.');
        }
        resolvePromise(readArchiveFile(join(tmp, filename), limits));
      } catch (e) {
        reject(e);
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    });
  });
}
