import { sanitize as s } from './text.js';
import { SKIPPED_ON_FIRST_PUBLICATION } from './rules.js';

const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

export function buildResult({ tool, local, ref, refLabel, localLabel, active, accepted, unused, notes, failOn }) {
  const errors = active.filter((f) => f.level === 'error').length;
  const warnings = active.length - errors;
  const blocking = failOn === 'none' ? 0 : failOn === 'warning' ? active.length : errors;
  return {
    schema: 1,
    tool,
    status: blocking ? 'fail' : 'pass',
    exitCode: blocking ? 1 : 0,
    package: { name: s(local.name), version: s(local.version), source: localLabel },
    reference: ref ? { version: s(ref.version), source: refLabel } : null,
    firstPublication: !ref,
    summary: { errors, warnings, accepted: accepted.length },
    findings: active.map(({ id, rule, level, file, subject, message, why, fingerprint }) => ({ id, rule, level, file, subject, message, why, fingerprint })),
    accepted: accepted.map(({ id, rule, level, file, subject, message, reason }) => ({ id, rule, level, file, subject, message, reason })),
    notes: [...notes, ...unused.map((e) => `Unused entry in .pack-guard.json (nothing matches it any more): ${s(e.rule)} ${s(e.file)} ${s(e.subject)}`)],
    filesCompared: local.files.size,
  };
}

export function errorResult(tool, err) {
  return { schema: 1, tool, status: 'error', exitCode: 2, error: { code: err.code || 'INTERNAL', message: s(err.message, 500) } };
}

export function renderText(r, { color = false } = {}) {
  const c = (code, t) => (color ? `\x1b[${code}m${t}\x1b[0m` : t);
  const L = [];
  const ref = r.reference ? `${r.reference.version} (${r.reference.source})` : 'nothing published yet';
  L.push(`pack-guard ${r.tool}  ${r.package.name} ${r.package.version} (${r.package.source}) vs ${ref}`);
  L.push('');
  const { errors, warnings, accepted } = r.summary;
  const counts = [plural(errors, 'error'), plural(warnings, 'warning')];
  if (accepted) counts.push(`${accepted} accepted`);
  if (r.status === 'fail') L.push(c('1;31', 'FAIL') + '  ' + counts.join(', '));
  else if (errors + warnings) L.push(c('1;32', 'PASS') + '  ' + counts.join(', ') + ' (not blocking)');
  else L.push(c('1;32', 'PASS') + `  no signals${accepted ? `, ${accepted} accepted` : ''} (${plural(r.filesCompared, 'file')} checked)`);
  if (r.firstPublication) {
    L.push(c('33', 'FIRST PUBLICATION') + ': no earlier version on npm, so only the content is checked.');
    L.push(`  Skipped, they need a reference: ${SKIPPED_ON_FIRST_PUBLICATION.join('; ')}.`);
  }
  for (const f of r.findings) {
    L.push('');
    const tag = f.level === 'error' ? c('1;31', 'ERROR  ') : c('1;33', 'WARNING');
    L.push(`${tag} ${f.rule}  ${f.file}`);
    L.push(`        ${f.message}`);
    L.push(`        ${c('2', f.why)}`);
    L.push(`        ${c('2', 'accept id: ' + f.id)}`);
  }
  if (r.accepted.length) {
    L.push('');
    L.push('Accepted on purpose:');
    for (const a of r.accepted) L.push(`  ${a.rule}  ${a.file}  - ${s(a.reason, 100)}`);
  }
  if (r.notes.length) { L.push(''); for (const n of r.notes) L.push(`note: ${n}`); }
  if (r.findings.length) {
    L.push('');
    L.push('Intended change? Record it so reviewers see it in the pull request:');
    L.push(`  pack-guard accept ${r.findings.length > 6 ? '--all' : r.findings.map((f) => f.id).join(' ')}${r.acceptOptions ? ' ' + r.acceptOptions : ''} --reason "why this is fine"`);
  }
  return L.join('\n') + '\n';
}
