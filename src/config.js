// The versioned acceptance file. An entry only matches the exact finding it was written for.
import { readFileSync, writeFileSync, existsSync, statSync } from 'node:fs';
import { ToolError } from './errors.js';

export const CONFIG_NAME = '.pack-guard.json';
const KEYS = ['rule', 'file', 'subject', 'fingerprint', 'reason'];
const OPTIONAL = ['summary'];
const key = (e) => [e.rule, e.file, e.subject, e.fingerprint].join('\0');

export function loadConfig(path) {
  if (!existsSync(path)) return { version: 1, accept: [] };
  if (statSync(path).size > 1024 * 1024) throw new ToolError('CONFIG', `${CONFIG_NAME} is larger than 1 MiB.`);
  let j;
  try { j = JSON.parse(readFileSync(path, 'utf8')); } catch (e) { throw new ToolError('CONFIG', `${CONFIG_NAME} is not valid JSON: ${e.message}`); }
  const fail = (m) => { throw new ToolError('CONFIG', `${CONFIG_NAME}: ${m}`); };
  if (!j || typeof j !== 'object' || Array.isArray(j)) fail('must be an object');
  for (const k of Object.keys(j)) if (k !== 'version' && k !== 'accept') fail(`unknown key "${k}"`);
  if (j.version !== 1) fail('"version" must be 1');
  if (!Array.isArray(j.accept)) fail('"accept" must be an array');
  j.accept.forEach((e, i) => {
    if (!e || typeof e !== 'object' || Array.isArray(e)) fail(`accept[${i}] must be an object`);
    for (const k of Object.keys(e)) if (!KEYS.includes(k) && !OPTIONAL.includes(k)) fail(`accept[${i}]: unknown key "${k}"`);
    for (const k of KEYS) if (typeof e[k] !== 'string' || e[k].trim() === '') fail(`accept[${i}].${k} must be a non-empty string`);
  });
  return j;
}

/** Split findings into still-active and accepted; report entries that matched nothing. */
export function applyConfig(findings, config) {
  const entries = new Map(config.accept.map((e) => [key(e), e]));
  const used = new Set();
  const active = [], accepted = [];
  for (const f of findings) {
    const e = entries.get(key(f));
    if (e) { used.add(key(e)); accepted.push({ ...f, reason: e.reason }); } else active.push(f);
  }
  const unused = config.accept.filter((e) => !used.has(key(e)));
  return { active, accepted, unused };
}

export function writeAccepts(path, config, findings, reason) {
  const map = new Map(config.accept.map((e) => [key(e), e]));
  for (const f of findings) {
    map.set(key(f), { rule: f.rule, file: f.file, subject: f.subject, fingerprint: f.fingerprint, reason, summary: String(f.message).slice(0, 600) });
  }
  const accept = [...map.values()].sort((a, b) => key(a).localeCompare(key(b)));
  writeFileSync(path, JSON.stringify({ version: 1, accept }, null, 2) + '\n');
  return accept.length;
}
