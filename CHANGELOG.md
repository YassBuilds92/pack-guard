# Changelog

All notable changes are listed here. The format follows Keep a Changelog; versions follow semver.

## 0.1.0 - unreleased

First version.

- Compares the archive `npm pack` would produce with the latest published version (or `--against`), or two local archives (`--old`, `--new`).
- Signals: install-time scripts, runtime dependencies, new executables and native binaries, secret-like files and content, compact or obfuscated code, new source maps, large size growth, odd archive entries.
- `pack-guard accept` records an intended change in `.pack-guard.json`, bound to the exact content of that change.
- Text and JSON output; exit codes 0 (no blocking signal), 1 (blocking signal), 2 (tool failure).
- Source maps with embedded sources are reported even when `mappings` is missing.
- `accept` reports unknown, already accepted and too short ids distinctly; the report prints the accept command with the same comparison options.
- A local version older than or equal to the reference is noted (semver, prereleases included), never blocking.
- Hardening after a security review: npm is started by node from an absolute path outside the project, without a shell; changed files are examined like new ones (native binaries, source maps, binding.gyp); secret patterns are searched in binary files too (with a cost budget); tar reading follows npm (empty blocks, end marker, ustar prefix, first path component, global headers, links); peerDependencies, scp-style git specs, `npm:` aliases and `workspace:`/`catalog:` ranges are classified; acceptance of executables depends on content; an install script that runs a package file alerts when that file changes; a registry "not found" is a failure unless `--first-publication` is given (this replaces `--require-reference`); the embedded source map search is linear; invisible characters are escaped and install scripts are shown in full; secret values and URL credentials are redacted from displayed text; acceptance entries carry a readable `summary`.
- In-memory archive reading with size limits; registry integrity check; `npm pack` runs with `--ignore-scripts` unless `--allow-scripts` is given.
