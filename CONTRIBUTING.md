# Contributing

Thanks for looking. The project is young and small on purpose.

## Setup

Node 22 or newer. There is no runtime dependency and no build step.

```sh
npm test          # node:test, no network needed
node bin/pack-guard.js --help
```

## Layout

- `src/archive.js` reads a tarball in memory (gzip, tar, pax), with limits.
- `src/rules.js` holds the rules. Each rule is a function that returns findings.
- `src/report.js` renders text and JSON. `src/config.js` handles `.pack-guard.json`.
- `src/registry.js` and `src/pack.js` get the reference and the local archive.
- `testkit/` builds archives and a fake registry for tests. Tests never need the real network.

## Adding or changing a rule

1. Say what a maintainer should look at, and why in one sentence (the `why` text).
2. Prefer comparing with the reference version over judging content alone. A rule that fires on every release gets ignored.
3. Add a test that triggers it and a close normal case that does not.
4. Never put a secret value in a message. Build fake credentials at run time in tests so no real-looking token is committed.
5. Every string that comes from an archive must go through `sanitize()` before it is shown.

Keep pull requests focused, and update `CHANGELOG.md` for user-visible changes.
