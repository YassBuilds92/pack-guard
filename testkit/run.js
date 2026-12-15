import { main } from '../src/cli.js';

export async function run(args, cwd) {
  let out = '', err = '';
  const code = await main(args, {
    cwd, color: false,
    stdout: { write: (s) => { out += s; } }, stderr: { write: (s) => { err += s; } },
  });
  return { code, out, err };
}
