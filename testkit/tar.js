// Builds test archives in memory. Nothing here is a real secret or a real package.
import zlib from 'node:zlib';

function field(buf, off, len, text) {
  buf.write(text, off, len, 'latin1');
}
function octal(n, len) {
  return n.toString(8).padStart(len - 1, '0') + '\0';
}

export function tarEntry({ name, data = '', mode = 0o644, type = '0', linkname = '' }) {
  const body = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const parts = [];
  let hdrName = name;
  if (Buffer.byteLength(name) > 100) {
    const rec = (k, v) => {
      let len = Buffer.byteLength(` ${k}=${v}\n`) + 1;
      while (String(len).length + Buffer.byteLength(` ${k}=${v}\n`) !== len) len++;
      return `${len} ${k}=${v}\n`;
    };
    parts.push(tarEntry({ name: 'PaxHeader', type: 'x', data: rec('path', name) }));
    hdrName = 'long';
  }
  const h = Buffer.alloc(512);
  Buffer.from(hdrName).copy(h, 0, 0, 100);
  field(h, 100, 8, octal(mode, 8));
  field(h, 108, 8, octal(0, 8));
  field(h, 116, 8, octal(0, 8));
  field(h, 124, 12, octal(body.length, 12));
  field(h, 136, 12, octal(0, 12));
  h.fill(0x20, 148, 156);
  h[156] = type.charCodeAt(0);
  field(h, 157, 100, linkname);
  field(h, 257, 6, 'ustar\0');
  field(h, 263, 2, '00');
  let sum = 0;
  for (const b of h) sum += b;
  field(h, 148, 8, sum.toString(8).padStart(6, '0') + '\0 ');
  parts.push(h, body, Buffer.alloc((512 - (body.length % 512)) % 512));
  return Buffer.concat(parts);
}

/** entries: [{name, data, mode, type, linkname}] with full names */
export function rawTar(entries) {
  return Buffer.concat([...entries.map(tarEntry), Buffer.alloc(1024)]);
}

/**
 * pkg(manifest, files): files is { 'path': 'text' | Buffer | { data, mode } }.
 * Returns the .tgz bytes, laid out like npm pack (everything under "package/").
 */
export function pkg(manifest, files = {}, extra = []) {
  const entries = [{ name: 'package/package.json', data: JSON.stringify(manifest) }];
  for (const [p, v] of Object.entries(files)) {
    const spec = Buffer.isBuffer(v) || typeof v === 'string' ? { data: v } : v;
    entries.push({ name: `package/${p}`, ...spec });
  }
  entries.push(...extra);
  return zlib.gzipSync(rawTar(entries));
}

export const base = (over = {}) => ({ name: 'demo', version: '1.0.0', ...over });

// Fake secret values are assembled at run time so no literal credential sits in the repository.
export const fake = {
  npmToken: () => 'npm_' + 'a1B2'.repeat(9),
  ghToken: () => 'ghp_' + 'x9Y8'.repeat(9),
  privateKeyHeader: () => '-----BEGIN ' + 'RSA PRIVATE KEY-----',
};
