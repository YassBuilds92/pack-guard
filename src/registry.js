// Fetches the reference version from the npm registry and checks its integrity.
import { createHash } from 'node:crypto';
import { ToolError } from './errors.js';
import { DEFAULT_LIMITS } from './archive.js';

export const DEFAULT_REGISTRY = 'https://registry.npmjs.org';
const TIMEOUT_MS = 30_000;
const NAME_RE = /^(?:@[a-z0-9~-][a-z0-9._~-]*\/)?[a-z0-9~-][a-z0-9._~-]*$/;

export function isValidPackageName(name) {
  return typeof name === 'string' && name.length <= 214 && NAME_RE.test(name);
}

async function fetchBytes(url, { fetchImpl, maxBytes }) {
  let res;
  try {
    res = await fetchImpl(url, {
      redirect: 'error',
      signal: AbortSignal.timeout(TIMEOUT_MS),
      headers: { 'user-agent': 'pack-guard', accept: 'application/json, */*' },
    });
  } catch (e) {
    const why = e && e.cause && e.cause.code ? e.cause.code : e && e.name === 'TimeoutError' ? 'timeout' : e && e.message;
    throw new ToolError('NETWORK', `Could not reach the registry (${why}). No comparison was made.`, { cause: e });
  }
  const declared = Number(res.headers.get('content-length'));
  if (declared > maxBytes) throw new ToolError('LIMIT', `Registry response is larger than ${maxBytes} bytes`);
  const chunks = [];
  let total = 0;
  try {
    for await (const chunk of res.body ?? []) {
      total += chunk.length;
      if (total > maxBytes) throw new ToolError('LIMIT', `Registry response is larger than ${maxBytes} bytes`);
      chunks.push(chunk);
    }
  } catch (e) {
    if (e instanceof ToolError) throw e;
    throw new ToolError('NETWORK', 'The connection to the registry broke during the download. No comparison was made.', { cause: e });
  }
  return { status: res.status, ok: res.ok, body: Buffer.concat(chunks) };
}

export function verifyIntegrity(buf, dist) {
  const integrity = typeof dist.integrity === 'string' ? dist.integrity.trim().split(/\s+/) : [];
  const strong = ['sha512', 'sha384', 'sha256'];
  const candidates = integrity
    .map((t) => /^([a-z0-9]+)-([A-Za-z0-9+/=]+)$/.exec(t))
    .filter((m) => m && strong.includes(m[1]))
    .sort((a, b) => strong.indexOf(a[1]) - strong.indexOf(b[1]));
  if (candidates.length) {
    const [, alg, expected] = candidates[0];
    const actual = createHash(alg).update(buf).digest('base64');
    if (actual !== expected) throw new ToolError('INTEGRITY', `Downloaded archive does not match the integrity announced by the registry (${alg}).`);
    return alg;
  }
  if (typeof dist.shasum === 'string' && /^[0-9a-f]{40}$/i.test(dist.shasum)) {
    const actual = createHash('sha1').update(buf).digest('hex');
    if (actual !== dist.shasum.toLowerCase()) throw new ToolError('INTEGRITY', 'Downloaded archive does not match the sha1 announced by the registry.');
    return 'sha1';
  }
  throw new ToolError('INTEGRITY', 'The registry announced no usable integrity for this version; refusing to trust the download.');
}

/**
 * Returns { found:false } when the package was never published, otherwise the
 * verified tarball bytes of the requested version or dist-tag.
 */
export async function fetchReference({ name, spec = 'latest', registry = DEFAULT_REGISTRY, fetchImpl = globalThis.fetch, limits = DEFAULT_LIMITS }) {
  if (!isValidPackageName(name)) throw new ToolError('REGISTRY', 'The package name in package.json is not a valid npm name; cannot look it up.');
  const base = registry.replace(/\/+$/, '');
  let baseUrl;
  try { baseUrl = new URL(base); } catch { throw new ToolError('USAGE', 'The registry is not a valid URL.'); }
  if (baseUrl.protocol !== 'https:' && baseUrl.protocol !== 'http:') throw new ToolError('USAGE', 'The registry must be an http(s) URL.');

  const url = `${base}/${name.replace('/', '%2f')}/${encodeURIComponent(spec)}`;
  const meta = await fetchBytes(url, { fetchImpl, maxBytes: 8 * 1024 * 1024 });
  let doc = null;
  try { doc = JSON.parse(meta.body.toString('utf8')); } catch { /* handled below */ }

  if (meta.status === 404) {
    const msg = typeof doc === 'string' ? doc : doc && typeof doc.error === 'string' ? doc.error : '';
    if (/^not found$/i.test(msg.trim())) return { found: false };
    throw new ToolError('REGISTRY', `The registry has no version or tag "${spec}" for this package${msg ? ` (${msg.slice(0, 80)})` : ''}.`);
  }
  if (!meta.ok) throw new ToolError('REGISTRY', `The registry answered HTTP ${meta.status}. No comparison was made.`);
  if (!doc || typeof doc !== 'object' || typeof doc.version !== 'string' || !doc.dist || typeof doc.dist.tarball !== 'string') {
    throw new ToolError('REGISTRY', 'The registry answer was not a package version document.');
  }
  if (doc.name !== name) throw new ToolError('REGISTRY', 'The registry answered for a different package name.');

  let tarUrl;
  try { tarUrl = new URL(doc.dist.tarball); } catch { throw new ToolError('REGISTRY', 'The registry gave an invalid tarball URL.'); }
  if (tarUrl.origin !== baseUrl.origin) throw new ToolError('REGISTRY', 'The tarball is hosted outside the registry origin; refusing to download it.');

  const dl = await fetchBytes(tarUrl.href, { fetchImpl, maxBytes: limits.maxCompressed });
  if (!dl.ok) throw new ToolError('REGISTRY', `Downloading the reference archive failed (HTTP ${dl.status}).`);
  const algorithm = verifyIntegrity(dl.body, doc.dist);
  return { found: true, version: doc.version, buffer: dl.body, algorithm };
}
