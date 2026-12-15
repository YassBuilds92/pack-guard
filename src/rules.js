// The rules. Each takes { local, ref, first, notes, budget } and returns findings.
// `ref` is null on a first publication. Every string that comes from the archive is passed through
// sanitize() before it lands in a finding, and never contains a secret value.
import { posix } from 'node:path';
import { sanitize as s, sha, formatBytes, KiB, MiB } from './text.js';

const SCAN_CAP = 8 * MiB;           // most bytes read from one file by a content scan
const SCAN_BUDGET = 96 * MiB;       // most bytes read by content scans in one run
const SCRIPT_SHOWN = 4000;          // install scripts are shown in full up to this many characters

function finding(rule, level, file, subject, fingerprint, message, why) {
  const f = s(file, 300);
  const sub = s(subject, 200);
  return {
    id: sha(`${rule}\0${f}\0${sub}\0${fingerprint}`).slice(0, 8),
    rule, level, file: f, subject: sub, fingerprint, message, why,
  };
}

const isBinary = (data) => data.subarray(0, 8000).includes(0);
const isNewOrChanged = (ref, file) => {
  const old = ref && ref.files.get(file.path);
  return !old || !old.data.equals(file.data);
};
const normPath = (p) => posix.normalize(String(p).replace(/\\/g, '/')).replace(/^\.\//, '');

/** Text view of a file (binary included) for pattern scans, within a per-file cap and a global budget. */
function scanText(ctx, f) {
  if (ctx.cache.has(f)) return ctx.cache.get(f);
  let text = '';
  const cost = Math.min(f.data.length, SCAN_CAP);
  if (ctx.budget.left < cost) {
    ctx.budget.skipped++;
  } else {
    ctx.budget.left -= cost;
    if (f.data.length <= SCAN_CAP) text = f.data.toString('latin1');
    else {
      ctx.budget.partial++;
      text = f.data.toString('latin1', 0, SCAN_CAP / 2) + '\n' + f.data.toString('latin1', f.data.length - SCAN_CAP / 2);
    }
  }
  ctx.cache.set(f, text);
  return text;
}

// ---------------------------------------------------------------- secret patterns (also used to redact output)
const SECRET_PATTERNS = [
  ['private-key', /-----BEGIN (?:[A-Z]+ )*PRIVATE KEY(?: BLOCK)?-----/],
  ['npm-token', /\bnpm_[A-Za-z0-9]{36}\b/],
  ['npm-auth-line', /_authToken\s*=\s*(?!\$\{)[^\s'"$]{8,}/],
  ['github-token', /\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/],
  ['aws-access-key', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/],
  ['slack-token', /\bxox[baprs]-[A-Za-z0-9-]{10,}/],
  ['slack-webhook', /hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/],
  ['stripe-live-key', /\b[sr]k_live_[A-Za-z0-9]{20,}\b/],
  ['google-api-key', /\bAIza[0-9A-Za-z_-]{35}\b/],
];
const REDACTORS = SECRET_PATTERNS.map(([, re]) => new RegExp(re.source, 'g'));

/** Remove secret-looking values and URL credentials from a string that is about to be shown. */
export function redact(text) {
  let out = String(text);
  for (const re of REDACTORS) out = out.replace(re, '[redacted]');
  return out.replace(/\/\/[^/\s:@]+:[^/\s@]+@/g, '//[redacted]@');
}
const shown = (text, max = 160) => s(redact(text), max);

// ---------------------------------------------------------------- install scripts
const INSTALL_HOOKS = ['preinstall', 'install', 'postinstall'];
const scriptsOf = (m) => (m.scripts && typeof m.scripts === 'object' && !Array.isArray(m.scripts) ? m.scripts : {});

/** The script text, plus the text of scripts it starts with `npm run x` (up to 3 levels). */
function resolveScript(manifest, hook) {
  const scripts = scriptsOf(manifest);
  const seen = new Set([hook]);
  const parts = [];
  const visit = (name, depth) => {
    const text = Object.hasOwn(scripts, name) && typeof scripts[name] === 'string' ? scripts[name] : undefined;
    if (text === undefined) return;
    parts.push(text);
    if (depth >= 3) return;
    for (const m of text.matchAll(/\b(?:npm|pnpm|yarn)\s+(?:run(?:-script)?\s+)?([\w:.-]+)/g)) {
      if (!seen.has(m[1])) { seen.add(m[1]); visit(m[1], depth + 1); }
    }
  };
  visit(hook, 0);
  return parts.length ? parts.join('\n') : undefined;
}

const NODE_EXT = ['', '.js', '.json', '.node'];
const NODE_PRELOAD = new Set(['-r', '--require', '--import', '--loader', '--experimental-loader']);

/** Where `node <arg>` would load its entry from, following Node's CommonJS lookup: the exact name,
 * then .js, .json, .node; then, for a folder, "main" from its package.json, then index.* */
function resolveNodeEntry(arg, files) {
  const base = normPath(arg).replace(/\/+$/, '');
  if (!base || base === '.' || base.startsWith('..')) return null;
  const asFile = (p) => NODE_EXT.map((e) => p + e).find((c) => files.has(c));
  const direct = arg.endsWith('/') ? undefined : asFile(base);
  if (direct) return direct;
  const pj = files.get(`${base}/package.json`);
  if (pj) {
    try {
      const main = JSON.parse(pj.data.toString('utf8')).main;
      if (typeof main === 'string' && main) {
        const m = normPath(posix.join(base, main));
        const hit = asFile(m) || asFile(`${m}/index`);
        if (hit) return hit;
      }
    } catch { /* fall through to index */ }
  }
  return asFile(`${base}/index`) || null;
}

/** Package files that a script mentions or that `node` would load from it. */
function launchedFiles(text, files) {
  const paths = new Set();
  let unresolved = false;
  for (const tok of text.split(/[\s;&|<>()`'"=]+/)) {
    if (!tok) continue;
    const p = normPath(tok);
    if (files.has(p)) paths.add(p);
  }
  for (const segment of text.split(/&&|\|\||[;|\n]/)) {
    const toks = segment.trim().split(/\s+/).map((x) => x.replace(/^['"]|['"]$/g, ''));
    while (toks.length && /^[A-Za-z_]\w*=/.test(toks[0])) toks.shift();
    if (!/^(?:node|nodejs)(?:\.exe)?$/.test(toks[0] || '')) continue;
    let entry = false;
    for (let i = 1; i < toks.length; i++) {
      const tk = toks[i];
      if (NODE_PRELOAD.has(tk) || /^--(?:require|import|loader)=/.test(tk)) {
        const target = tk.includes('=') ? tk.slice(tk.indexOf('=') + 1) : toks[++i];
        const hit = target && resolveNodeEntry(target, files);
        if (hit) paths.add(hit); else unresolved = true;
        continue;
      }
      if (tk === '-e' || tk === '-p' || tk === '--eval' || tk === '--print') { entry = true; break; }
      if (tk.startsWith('-')) continue;
      entry = true;
      if (/[$`*?]/.test(tk)) { unresolved = true; break; }
      const hit = resolveNodeEntry(tk, files);
      if (hit) paths.add(hit); else unresolved = true;
      break;
    }
  }
  const inline = /\bnode(?:js)?\s+(?:-[\w-]+\s+)*-[ep]\b/.test(text);
  const knownTool = /^\s*(?:node-gyp|prebuild-install|node-pre-gyp|cmake-js)\b/.test(text);
  return { paths: [...paths].sort(), undetermined: unresolved || (paths.size === 0 && !inline && !knownTool) };
}

function installScripts({ local, ref }) {
  const out = [];
  const now = scriptsOf(local.manifest);
  for (const hook of INSTALL_HOOKS) {
    if (!Object.hasOwn(now, hook) || typeof now[hook] !== 'string') continue;
    const text = resolveScript(local.manifest, hook);
    const prevText = ref ? resolveScript(ref.manifest, hook) : undefined;
    const run = launchedFiles(text, local.files);
    const hashes = run.paths.map((p) => `${p}:${sha(local.files.get(p).data)}`).join('\n');
    const changedFiles = run.paths.filter((p) => isNewOrChanged(ref, local.files.get(p)));
    const scriptChanged = prevText !== text;
    const prevScript = ref && Object.hasOwn(scriptsOf(ref.manifest), hook) ? scriptsOf(ref.manifest)[hook] : undefined;
    const showsFiles = run.paths.length
      ? ` (runs ${run.paths.map((p) => s(p, 100)).join(', ')})`
      : '';
    const uncertain = run.undetermined && run.paths.length ? ' (and could not determine every file it runs)' : run.undetermined ? ' (could not determine which package file this runs)' : '';
    if (scriptChanged) {
      const verb = prevScript === undefined ? 'added' : prevScript === now[hook] ? 'changed through a script it starts' : 'modified';
      out.push(finding('install-script', 'error', 'package.json', hook, sha(`${text}\0${hashes}`),
        `"${hook}" ${verb}: ${shown(now[hook], SCRIPT_SHOWN)}${showsFiles}${uncertain}`,
        'Runs automatically on every install, on every consumer machine, with their permissions.'));
    } else {
      for (const p of changedFiles) {
        out.push(finding('install-script', 'error', p, `${hook}:runs-file`, sha(`${hook}\0${local.files.get(p).data.toString('latin1')}`),
          `"${hook}" (${shown(now[hook], SCRIPT_SHOWN)}) runs this file, and the file changed although the command did not`,
          'The command line looks the same, but what runs on every install is different.'));
      }
    }
  }
  const gyp = local.files.get('binding.gyp');
  if (gyp && isNewOrChanged(ref, gyp) && !Object.hasOwn(now, 'install') && !Object.hasOwn(now, 'preinstall')) {
    out.push(finding('install-script', 'warning', 'binding.gyp', 'binding.gyp', sha(gyp.data),
      ref && ref.files.has('binding.gyp') ? 'binding.gyp changed: npm runs "node-gyp rebuild" on install' : 'binding.gyp added: npm will run "node-gyp rebuild" on install',
      'An implicit install step compiles native code on every consumer machine.'));
  }
  return out;
}

// ---------------------------------------------------------------- dependencies
const NON_REGISTRY = /^(?:git(?:\+[a-z]+)?:|github:|gitlab:|bitbucket:|gist:|https?:|ssh:|file:|link:|portal:|patch:|[\w.-]+@[\w.-]+:|[\w.-]+\/[\w.-]+(?:#.*)?$)/i;
const UNRESOLVED = /^(?:workspace|catalog):/i;
const ALIAS = /^npm:((?:@[^/@]+\/)?[^@/]+)(?:@(.*))?$/i;
const DEP_KINDS = ['dependencies', 'optionalDependencies', 'peerDependencies'];
const MAX_LISTED_DEPS = 5;

function depsOf(m, kind) {
  const o = m[kind];
  const map = new Map();
  if (o && typeof o === 'object' && !Array.isArray(o)) for (const [k, v] of Object.entries(o)) if (typeof v === 'string') map.set(k, v);
  return map;
}

function dependencies({ local, ref, first }) {
  const out = [];
  const plain = [];
  for (const kind of DEP_KINDS) {
    const now = depsOf(local.manifest, kind);
    const before = ref ? depsOf(ref.manifest, kind) : new Map();
    for (const [name, range] of now) {
      const prev = before.get(name);
      if (prev === range) continue;
      const subject = `${kind}:${name}`;
      const fp = sha(`${kind}\0${range}`);
      const r = range.trim();
      const alias = ALIAS.exec(r);
      const what = prev === undefined
        ? `${kind} entry added: ${s(name, 80)} ${shown(range, 200)}`
        : `${kind} range changed: ${s(name, 80)} ${shown(prev, 200)} -> ${shown(range, 200)}`;
      if (UNRESOLVED.test(r)) {
        out.push(finding('dependency', 'error', 'package.json', subject, fp, `${what} (workspace/catalog range left in the published manifest)`,
          'This range only means something inside your monorepo; consumers cannot install the package.'));
      } else if (NON_REGISTRY.test(r)) {
        out.push(finding('dependency', 'error', 'package.json', subject, fp, `${what} (not from the registry)`,
          'Code fetched from a git URL, link or file is outside the registry and can change without a new version.'));
      } else if (alias && alias[1] !== name) {
        out.push(finding('dependency', 'error', 'package.json', subject, fp, `${what} (installs the different package ${s(alias[1], 80)} under this name)`,
          'An alias hides which package is really installed behind the name you see.'));
      } else if (!first) {
        plain.push({ subject, fp, what });
      }
    }
  }
  if (plain.length <= MAX_LISTED_DEPS) {
    for (const p of plain) out.push(finding('dependency', 'warning', 'package.json', p.subject, p.fp, p.what, 'Every consumer installs this code as part of your package.'));
  } else {
    const names = plain.map((p) => s(p.subject.split(':').slice(1).join(':'), 40));
    out.push(finding('dependency', 'warning', 'package.json', 'many-dependencies', sha(plain.map((p) => `${p.subject}@${p.fp}`).sort().join('\n')),
      `${plain.length} dependency entries added or changed: ${names.slice(0, 4).join(', ')}, ...`,
      'Every consumer installs this code as part of your package. Grouped because there are many (usually a family of packages released together).'));
  }
  return out;
}

// ---------------------------------------------------------------- executables
function binMap(m) {
  const b = m.bin;
  if (typeof b === 'string') return new Map([[String(m.name).split('/').pop(), b]]);
  if (b && typeof b === 'object' && !Array.isArray(b)) {
    return new Map(Object.entries(b).filter(([, v]) => typeof v === 'string'));
  }
  return new Map();
}

function nativeKind(d) {
  if (d.length < 8) return null;
  if (d[0] === 0x7f && d[1] === 0x45 && d[2] === 0x4c && d[3] === 0x46) return 'ELF binary';
  const m = d.readUInt32BE(0);
  if ([0xfeedface, 0xfeedfacf, 0xcefaedfe, 0xcffaedfe].includes(m)) return 'Mach-O binary';
  if (m === 0xcafebabe && d.readUInt32BE(4) <= 30) return 'Mach-O universal binary';
  if (d[0] === 0x4d && d[1] === 0x5a && d.length > 0x40) {
    const pe = d.readUInt32LE(0x3c);
    if (pe + 4 <= d.length && d.toString('latin1', pe, pe + 4) === 'PE\0\0') return 'Windows executable';
  }
  return null;
}

function executables({ local, ref, first }) {
  const out = [];
  const now = binMap(local.manifest);
  const before = ref ? binMap(ref.manifest) : new Map();
  const declared = new Set([...now.values()].map(normPath));
  if (!first) {
    for (const [cmd, target] of now) {
      const prev = before.get(cmd);
      if (prev === target) continue;
      const tf = local.files.get(normPath(target));
      out.push(finding('executable', 'warning', normPath(target), `bin:${cmd}`, sha(`${target}\0${tf ? sha(tf.data) : 'missing'}`),
        prev === undefined ? `new command "${s(cmd, 60)}" in "bin"` : `command "${s(cmd, 60)}" now points to ${s(target, 80)}`,
        'Installing the package puts a new program on the user PATH.'));
    }
    for (const f of local.files.values()) {
      if (!(f.mode & 0o111) || declared.has(f.path)) continue;
      const old = ref.files.get(f.path);
      if (old && old.mode & 0o111) continue;
      out.push(finding('executable', 'warning', f.path, 'exec-bit', sha(`${f.mode}\0`) + sha(f.data),
        'file is marked executable and was not before', 'Executable files in a package can be launched directly by tools and scripts.'));
    }
  }
  for (const f of local.files.values()) {
    const kind = nativeKind(f.data);
    if (!kind) continue;
    const old = ref && ref.files.get(f.path);
    if (old && old.data.equals(f.data)) continue;
    const oldKind = old ? nativeKind(old.data) : null;
    const why = 'Compiled code cannot be reviewed in a diff and runs with the permissions of whoever loads it.';
    if (!old) out.push(finding('executable', 'error', f.path, 'native-binary', sha(f.data), `new ${kind} (${formatBytes(f.size)})`, why));
    else if (!oldKind) out.push(finding('executable', 'error', f.path, 'native-binary', sha(f.data), `file is now a ${kind} (${formatBytes(f.size)}); it was not one in the reference`, why));
    else out.push(finding('executable', 'warning', f.path, 'native-binary-changed', sha(f.data), `${kind} changed (${formatBytes(old.size)} -> ${formatBytes(f.size)})`, why));
  }
  return out;
}

// ---------------------------------------------------------------- secrets
const SECRET_NAMES = [
  [/^\.env(?:\..+)?$/i, (n) => !/\.(?:example|sample|template|dist|defaults?)$/i.test(n), 'environment file'],
  [/^\.(?:npmrc|netrc|pypirc|git-credentials|htpasswd|dockercfg)$/i, () => true, 'credentials file'],
  [/^id_(?:rsa|dsa|ecdsa|ed25519)$/i, () => true, 'private SSH key file'],
  [/\.(?:key|p12|pfx|jks|keystore|kdbx|ppk)$/i, () => true, 'key or keystore file'],
  [/^(?:secrets?|credentials?)\.(?:json|ya?ml|toml|ini)$/i, () => true, 'credentials file'],
  [/^(?:service-?account|serviceaccount)[\w.-]*\.json$/i, () => true, 'service account file'],
];
const SECRET_DIRS = new Set(['.git', '.ssh', '.aws', '.gnupg', '.docker']);
const SECRET_LABEL = {
  'private-key': 'a private key', 'npm-token': 'an npm token', 'npm-auth-line': 'an npm auth token line',
  'github-token': 'a GitHub token', 'aws-access-key': 'an AWS access key id', 'slack-token': 'a Slack token',
  'slack-webhook': 'a Slack webhook URL', 'stripe-live-key': 'a live Stripe key', 'google-api-key': 'a Google API key',
};

function secrets(ctx) {
  const { local, ref } = ctx;
  const out = [];
  const why = 'Published files are public and permanent; a leaked credential must be revoked, not deleted.';
  for (const f of local.files.values()) {
    if (!isNewOrChanged(ref, f)) continue;
    const fp = sha(f.data);
    const segs = f.path.split('/');
    const base = segs[segs.length - 1];
    let named = false;
    if (segs.slice(0, -1).some((d) => SECRET_DIRS.has(d.toLowerCase()))) {
      named = true;
      out.push(finding('secret', 'error', f.path, 'private-directory', fp, 'file inside a private config directory (.git, .ssh, .aws, ...)', why));
    }
    if (!named) {
      for (const [re, ok, label] of SECRET_NAMES) {
        if (re.test(base) && ok(base)) {
          out.push(finding('secret', 'error', f.path, 'file-name', fp, `${label}, its name suggests private content`, why));
          break;
        }
      }
    }
    const text = scanText(ctx, f);
    for (const [id, re] of SECRET_PATTERNS) {
      if (re.test(text)) {
        out.push(finding('secret', 'error', f.path, id, fp, `contains what looks like ${SECRET_LABEL[id]} (value not shown)`, why));
      }
    }
  }
  return out;
}

// ---------------------------------------------------------------- compact / obfuscated code
const JS_EXT = /\.(?:[cm]?js|jsx)$/i;
const textOf = (file) => file.data.toString('latin1', 0, Math.min(file.data.length, SCAN_CAP));

function lineStats(f) {
  const d = f.data.subarray(0, SCAN_CAP);
  let lines = 1, longest = 0, last = 0, pos = -1;
  while ((pos = d.indexOf(10, pos + 1)) !== -1) { lines++; longest = Math.max(longest, pos - last); last = pos + 1; }
  longest = Math.max(longest, d.length - last);
  return { avg: d.length / lines, longest, size: d.length };
}
function isCompact(f) {
  if (f.size < 4 * KiB || isBinary(f.data)) return false;
  const { avg, longest, size } = lineStats(f);
  return avg >= 200 || (longest >= 4000 && longest >= size * 0.6);
}
const hexNames = (f) => (textOf(f).match(/\b_0x[0-9a-f]{3,6}\b/g) || []).length;

function compactCode({ local, ref }) {
  const out = [];
  for (const f of local.files.values()) {
    if (!JS_EXT.test(f.path) || /\.min\./i.test(f.path) || f.size < 2 * KiB || isBinary(f.data)) continue;
    const old = ref && ref.files.get(f.path);
    if (old && old.data.equals(f.data)) continue;
    const fp = sha(f.data);
    if (hexNames(f) >= 20 && !(old && hexNames(old) >= 20)) {
      out.push(finding('compact-code', 'error', f.path, 'obfuscated', fp, 'looks obfuscated (many generated identifiers like _0x1a2b)',
        'Obfuscated code cannot be reviewed and is a common way to hide what a release does.'));
      continue;
    }
    if (!isCompact(f)) continue;
    if (old && isCompact(old)) continue;
    const st = lineStats(f);
    const detail = `${formatBytes(f.size)}, ${Math.round(st.avg)} characters per line on average`;
    if (old) {
      out.push(finding('compact-code', 'error', f.path, 'became-compact', fp, `was readable in the reference, now compact (${detail})`,
        'A readable file turning into one dense block makes the change impossible to review.'));
    } else {
      out.push(finding('compact-code', 'warning', f.path, 'compact', fp, `new file with very compact code (${detail})`,
        'Dense code is hard to review; fine for a build output, worth a look if you did not expect it.'));
    }
  }
  return out;
}

// ---------------------------------------------------------------- source maps
function mapInfo(text) {
  try {
    const j = JSON.parse(text);
    if (!j || typeof j !== 'object' || Array.isArray(j) || !['mappings', 'sections', 'sources', 'sourcesContent'].some((k) => k in j)) return null;
    const withContent = Array.isArray(j.sourcesContent) && j.sourcesContent.some((c) => typeof c === 'string' && c.length > 0);
    return { withContent };
  } catch { return null; }
}

const INLINE_MARK = 'sourceMappingURL=data:application/json';
const BASE64_RUN = /[A-Za-z0-9+/=]+/y;

/** Linear-time search for an embedded base64 source map (no backtracking pattern). */
function inlineMap(f) {
  if (!f.data.includes(INLINE_MARK)) return null;
  const text = f.data.toString('latin1', 0, Math.min(f.data.length, 64 * MiB));
  let from = 0;
  for (let n = 0; n < 8; n++) {
    const at = text.indexOf(INLINE_MARK, from);
    if (at < 0) return null;
    from = at + INLINE_MARK.length;
    const b64 = text.indexOf(';base64,', from);
    if (b64 < 0 || b64 - from > 100) continue;
    BASE64_RUN.lastIndex = b64 + 8;
    const m = BASE64_RUN.exec(text);
    if (!m) continue;
    const info = mapInfo(Buffer.from(m[0], 'base64').toString('utf8'));
    if (info) return info;
  }
  return null;
}

function mapsIn(snap) {
  const found = new Map();
  for (const f of snap.files.values()) {
    if (f.path.endsWith('.map') && f.size <= 32 * MiB) {
      const info = mapInfo(f.data.toString('utf8'));
      if (info) found.set(f.path, { f, info, kind: 'file' });
    } else if (JS_EXT.test(f.path) && !isBinary(f.data)) {
      const info = inlineMap(f);
      if (info) found.set(f.path, { f, info, kind: 'inline' });
    }
  }
  return found;
}

function sourceMaps({ local, ref, first }) {
  const now = mapsIn(local);
  if (!now.size) return [];
  const before = ref ? mapsIn(ref) : new Map();
  const out = [];
  for (const [path, { f, info, kind }] of now) {
    const prev = before.get(path);
    let msg;
    if (!before.size) {
      msg = info.withContent
        ? `${kind === 'inline' ? 'inline source map' : 'source map'} embeds the original source code${ref ? ', and the reference had no source maps' : ''}`
        : `${kind === 'inline' ? 'inline source map' : 'source map'} published${ref ? ', and the reference had none' : ''}`;
    } else if (prev && !prev.info.withContent && info.withContent && !prev.f.data.equals(f.data)) {
      msg = 'source map now embeds the original source code; the reference version of this map did not';
    } else continue;
    out.push(finding('source-map', info.withContent && !first ? 'error' : 'warning', path, kind === 'inline' ? 'inline-map' : 'map', sha(f.data), msg,
      info.withContent ? 'Source maps with embedded sources publish your unminified code and comments.' : 'Maps reveal file layout and make the shipped code easier to read; confirm this is intended.'));
  }
  return out;
}

// ---------------------------------------------------------------- size
function sizeGrowth({ local, ref }) {
  if (!ref) return [];
  const a = ref.unpackedSize, b = local.unpackedSize;
  const delta = b - a, ratio = b / Math.max(a, 1);
  let level = null;
  if (ratio >= 5 && delta >= MiB) level = 'error';
  else if (ratio >= 2 && delta >= 100 * KiB) level = 'warning';
  if (!level) return [];
  let top = null;
  for (const f of local.files.values()) {
    const g = f.size - (ref.files.get(f.path)?.size ?? 0);
    if (!top || g > top.g) top = { f, g };
  }
  const bucket = Math.ceil(Math.log2(Math.max(b, 2)));
  return [finding('size', level, top ? top.f.path : '(package)', 'unpacked-size', `size-2^${bucket}`,
    `unpacked size ${formatBytes(a)} -> ${formatBytes(b)} (x${ratio.toFixed(1)}); largest growth is this file`,
    'A sudden jump often means files were included by mistake (builds, data, caches, secrets).')];
}

// ---------------------------------------------------------------- odd archive entries
function unsafeEntries({ local, ref }) {
  const out = [];
  const known = new Set((ref ? ref.others : []).map((o) => `${o.kind}\0${o.rawPath}\0${o.linkname || ''}`));
  const MESSAGE = {
    'unsafe-path': 'entry path is absolute or climbs out of the package folder',
    'outside-package': 'entry has no folder in front of its name; npm skips it, so a tool that reads it differently sees other content',
    'through-link': 'file is written through a symbolic link of the archive',
  };
  for (const o of local.others) {
    if (known.has(`${o.kind}\0${o.rawPath}\0${o.linkname || ''}`)) continue;
    const fp = sha(`${o.rawPath}\0${o.kind}\0${o.linkname || ''}`);
    if (o.kind === 'symlink' || o.kind === 'hardlink') {
      out.push(finding('unsafe-entry', 'warning', o.path, o.kind, fp, `new ${o.kind} to ${s(o.linkname, 80)}`,
        'Links in an archive can point outside the package when extracted by some tools.'));
    } else {
      out.push(finding('unsafe-entry', 'error', o.path, o.kind, fp, MESSAGE[o.kind] || `unexpected ${o.kind} entry`,
        'npm never produces this; extraction tools may write outside the package folder or create special files.'));
    }
  }
  return out;
}

export const RULES = [installScripts, dependencies, executables, secrets, compactCode, sourceMaps, sizeGrowth, unsafeEntries];

export function analyze(local, ref) {
  const budget = { left: SCAN_BUDGET, skipped: 0, partial: 0 };
  const ctx = { local, ref, first: ref === null, budget, cache: new Map() };
  const seen = new Set();
  const all = RULES.flatMap((r) => r(ctx)).filter((f) => {
    const k = `${f.rule}\0${f.file}\0${f.subject}\0${f.fingerprint}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  const order = (f) => (f.level === 'error' ? 0 : 1);
  all.sort((x, y) => order(x) - order(y) || x.rule.localeCompare(y.rule) || x.file.localeCompare(y.file));
  const notes = [];
  if (budget.skipped) notes.push(`${budget.skipped} file(s) were not scanned for secrets because the scan budget (${formatBytes(SCAN_BUDGET)}) ran out.`);
  if (budget.partial) notes.push(`${budget.partial} file(s) larger than ${formatBytes(SCAN_CAP)} were scanned only at their start and end.`);
  Object.defineProperty(all, 'notes', { value: notes });
  return all;
}

export const SKIPPED_ON_FIRST_PUBLICATION = ['dependency additions and range changes', 'new commands and executable bits', 'size growth', 'readable-to-compact changes'];
