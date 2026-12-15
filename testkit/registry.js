import http from 'node:http';
import { createHash } from 'node:crypto';

/**
 * Local fake registry. packages: { name: { versions: { '1.0.0': tgzBuffer }, tags: { latest: '1.0.0' } } }
 * opts.badIntegrity, opts.status (force status for metadata), opts.foreignTarball
 */
export async function startRegistry(packages, opts = {}) {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://x');
    const send = (code, body, type = 'application/json') => { res.writeHead(code, { 'content-type': type }); res.end(body); };
    if (opts.status) return send(opts.status, '{"error":"boom"}');
    const tar = /^\/_tar\/(.+)\/(.+)\.tgz$/.exec(url.pathname);
    if (tar) {
      const buf = packages[decodeURIComponent(tar[1])]?.versions[tar[2]];
      return buf ? send(200, opts.truncate ? buf.subarray(0, 40) : buf, 'application/octet-stream') : send(404, '{}');
    }
    const m = /^\/(.+?)\/([^/]+)$/.exec(url.pathname);
    if (!m) return send(404, '"Not Found"');
    const name = decodeURIComponent(m[1]);
    const p = packages[name];
    if (!p) return send(404, '"Not Found"');
    const spec = decodeURIComponent(m[2]);
    const version = p.tags?.[spec] ?? (p.versions[spec] ? spec : null);
    if (!version) return send(404, JSON.stringify(`version not found: ${spec}`));
    const buf = p.versions[version];
    const integrity = opts.badIntegrity ? 'sha512-' + createHash('sha512').update('other').digest('base64') : 'sha512-' + createHash('sha512').update(buf).digest('base64');
    const origin = opts.foreignTarball ? 'https://evil.example' : `http://127.0.0.1:${server.address().port}`;
    send(200, JSON.stringify({ name, version, dist: { integrity, tarball: `${origin}/_tar/${encodeURIComponent(name)}/${version}.tgz` } }));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { url: `http://127.0.0.1:${server.address().port}`, close: () => new Promise((r) => { server.closeAllConnections?.(); server.close(r); }) };
}
