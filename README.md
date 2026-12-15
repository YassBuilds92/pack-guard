# pack-guard

Right before you publish an npm package, pack-guard compares the archive that `npm pack` produces from your folder (the same file selection `npm publish` uses) with the last published version and points at the few changes that deserve a human look. It reads in seconds, and it can fail a CI job.

> Young project (0.1.0). The rules are heuristics, not a security audit.

## The problem

A release is a tarball, and most of what is in it is never looked at: a `postinstall` that appeared in a merge, a `.env` that slipped past `files`, a dependency pointing at a git URL, a source map that publishes your unminified code, a bundle that became one unreadable line. These are easy to miss in a pull request, because the pull request shows source, not the archive.

## Try it

In a package folder (needs Node 22+ and npm on the PATH):

```sh
npx github:YassBuilds92/pack-guard
```

It runs `npm pack` for you, downloads the latest published version of the same name, checks its integrity, and compares. Here is a real run on two small test archives (`pack-guard --old my-lib-1.4.0.tgz --new my-lib-1.5.0.tgz`, no network):

```text
pack-guard 0.1.0  my-lib 1.5.0 (archive my-lib-1.5.0.tgz) vs 1.4.0 (archive my-lib-1.4.0.tgz)

FAIL  3 errors, 2 warnings

ERROR   install-script  package.json
        "postinstall" added: node scripts/setup.js (runs scripts/setup.js)
        Runs automatically on every install, on every consumer machine, with their permissions.
        accept id: f9761e78

ERROR   secret  .env
        environment file, its name suggests private content
        Published files are public and permanent; a leaked credential must be revoked, not deleted.
        accept id: 648f42b5

ERROR   source-map  dist/index.js.map
        source map embeds the original source code, and the reference had no source maps
        Source maps with embedded sources publish your unminified code and comments.
        accept id: 82a77d7a

WARNING dependency  package.json
        dependencies range changed: tiny ^1.0.0 -> ^2.0.0
        Every consumer installs this code as part of your package.
        accept id: acb361c2

WARNING dependency  package.json
        dependencies entry added: helper ^3.1.0
        Every consumer installs this code as part of your package.
        accept id: 254ade18

Intended change? Record it so reviewers see it in the pull request:
  pack-guard accept f9761e78 648f42b5 82a77d7a acb361c2 254ade18 --old my-lib-1.4.0.tgz --new my-lib-1.5.0.tgz --reason "why this is fine"
```

The first line of the verdict is `PASS` or `FAIL`. Errors block (exit code 1), warnings do not unless you ask.

## Accepting an intended change

Some signals are on purpose: your package really does build a native addon in `postinstall`. Accept it and the decision becomes a small versioned file that reviewers see in the pull request:

`accept` takes the same comparison options as the check (the report prints the exact line to copy, options included), so it sees the same signals:

```sh
pack-guard accept f9761e78 --old my-lib-1.4.0.tgz --new my-lib-1.5.0.tgz --reason "builds the native addon"
git add .pack-guard.json
```

In a package folder the options are usually empty: `pack-guard accept f9761e78 --reason "..."`. An id that is unknown or already accepted is refused with a message that says which, and nothing is written.

```json
{
  "version": 1,
  "accept": [
    {
      "rule": "install-script",
      "file": "package.json",
      "subject": "postinstall",
      "fingerprint": "5d1c0b6e2a9f4a31",
      "reason": "builds the native addon",
      "summary": "\"postinstall\" added: node scripts/setup.js (runs scripts/setup.js)"
    }
  ]
}
```

An entry is tied to the exact change: the rule, the file, the subject and a fingerprint of the content (for a script, the hash of its command line; for a dependency, the hash of its range; for a file, the hash of its content). If the `postinstall` command later changes, or the dependency moves to another range, the old entry no longer matches and the signal comes back. The `summary` is a readable description of what was accepted, so reviewers know what they are approving; it never contains a secret value (secret findings only say what kind of secret was found). When an install script starts a package file (`node scripts/setup.js`), the fingerprint also covers that file: changing the file alerts again, and so does changing it while the command line stays the same, even if the command was accepted earlier. Entries that match nothing any more are reported as notes so the file does not rot. `accept --all` exists, and shows up in review like any other line of the file.

Accepted changes stay visible in the output ("Accepted on purpose") and in the JSON.

## What it looks at

| Rule | Level | What triggers it |
| --- | --- | --- |
| `install-script` | error | `preinstall`, `install` or `postinstall` added or modified, shown in full. The package file it starts (`node x.js`, `./x.sh`, or through `npm run`) is named; when no file can be determined the signal says so. A change to that file alerts even if the command line did not change. A new or changed `binding.gyp` is a warning. |
| `dependency` | warning | Entry in `dependencies`, `optionalDependencies` or `peerDependencies` added or range changed. Many changes at once are grouped in one signal. |
| `dependency` | error | A range that comes from a git URL (also `git@host:user/repo`, `user/repo`), a link, a file or an http URL; an `npm:` alias that installs a different package than its name says; a `workspace:` or `catalog:` range left in the published manifest, which consumers cannot install. |
| `executable` | warning | New `bin` command, or a file that gained the executable bit. |
| `executable` | error / warning | A native binary (ELF, Mach-O, Windows executable) that is new, or that replaced a file which was not one (error); a native binary that changed (warning). |
| `secret` | error | New or changed files such as `.env`, `.npmrc`, SSH keys, keystores; or content such as private key blocks, npm or GitHub tokens, AWS key ids. The value is never printed. |
| `compact-code` | error / warning | A readable `.js` file that became one dense block (error); a new dense file (warning); code full of generated identifiers (error). `.min.` files are skipped. |
| `source-map` | error / warning | (a map counts even without `mappings`, as long as it looks like a source map) Source maps appear while the reference had none. With embedded original sources: error (warning on a first publication). Without: warning. Maps the reference already had never bother you. |
| `size` | warning / error | Unpacked size at least doubles and grows by 100 KiB (warning), or grows 5x and 1 MiB (error). |
| `unsafe-entry` | error / warning | Paths that climb out of the package, device entries (error); new links (warning). |

First publication: when the package name was never published, pack-guard says so and checks content only (secrets, install scripts, native binaries, git dependencies, source maps, dense code). Checks that need a reference are skipped and listed. A registry "not found" answer alone is not taken as a first publication, because a private package or a missing token gets the same answer: the run fails with exit code 2 and tells you to pass `--first-publication` if it really is the first publication. Declaring it for a package that does exist on the registry also fails.

## In CI

```yaml
# .github/workflows/pack-guard.yml
name: pack-guard
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 24
      - run: npm ci
      - run: npx --yes github:YassBuilds92/pack-guard#<commit-or-tag>
```

Run it on pull requests so a signal is seen before a release is cut, and again in your release job right before `npm publish`. Pin the reference you run (a commit or tag) as you would any tool in a pipeline.

## Options

```text
pack-guard [dir] [options]
pack-guard accept <id...|--all> --reason "..."

--against <version|tag>    reference version (default: latest)
--old <a.tgz> --new <b.tgz>   compare two local archives, no network
--json                     machine-readable output (schema 1)
--fail-on <error|warning|none>   what makes the exit code 1 (default: error)
--config <file>            acceptance file (default: .pack-guard.json next to package.json)
--first-publication        declare that the package was never published
--allow-scripts            let npm run prepack/prepare of your project
--registry <url>           another registry (the tarball must live on the same origin)
```

A local version older than or equal to the reference is reported as a note (semver order, prereleases included) and never blocks.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Check done, no blocking signal (warnings may be present). |
| 1 | At least one blocking signal that is not accepted. |
| 2 | The tool could not finish: network or registry failure, integrity mismatch, damaged archive, bad configuration, bad usage. A failed check is never reported as a pass. |

With `--json`, a failure prints `{"status":"error","exitCode":2,"error":{...}}` on stdout.

## Safety, and one consequence

Archives are untrusted data. They are read in memory, with limits (64 MiB compressed, 256 MiB expanded, 50,000 entries), nothing in them is executed, and none of their files are written to disk. The tar reader follows what npm itself extracts (a single empty block does not end the archive, data after the end marker and header tricks that npm would apply differently are refused, entries outside the package folder are flagged), and a damaged or odd archive is a tool failure (exit 2). Secret patterns are searched in every file, binary ones included, within a cost budget; files that exceed it are reported in a note. The registry archive is verified against the integrity (sha512) the registry announces before it is read, and it must be hosted on the registry's own origin. File names and other archive text are escaped before display, so a hostile name cannot repaint your terminal or forge a line of the report.

Getting the local archive means running `npm pack`, and that can run your project's own `prepack`, `prepare` and `postpack` scripts. By default pack-guard passes `--ignore-scripts`. The consequence: if your project builds its code in one of those scripts, the archive pack-guard sees is made without that build, so build output (for example `dist/`) can be missing from the comparison. Either run your build before pack-guard (recommended in CI), or pass `--allow-scripts` to let `prepack`, `prepare` and `postpack` run as `npm pack` runs them. Even then the result can differ from a real release: according to the npm documentation `npm publish` also runs `prepublishOnly`, `publish` and `postpublish`, and `npm pack` does not, so a file those scripts create or change is not in what pack-guard compares. npm itself is started with node from an absolute path outside your project folder and never through a shell, so a file named `npm.cmd` in the project is not run. The archive made by `npm pack` is written to a temporary folder for a moment, read, and deleted.

## Limits

- Heuristics. Secret detection is pattern based and will miss things and sometimes flag harmless files; compact-code detection looks at line lengths and generated names, not at behaviour.
- It does not analyse what code does. A malicious change written in plain, readable JavaScript is not flagged unless it also adds a script, a dependency, an executable, and so on.
- Only `preinstall`, `install`, `postinstall` and `binding.gyp` count as install-time (not `prepare`). The file an install script runs is found by looking for package file names in the command and in the scripts it starts with `npm run` (three levels); what that file loads in turn is not followed, and changes to the sources of a `binding.gyp` build are not tracked. `directories.bin` is not read.
- Inline source maps are only recognised in base64 form. Names that contain invisible characters are shown escaped but are not a signal on their own.
- Content scans read at most 8 MiB per file (start and end of larger files) and 96 MiB per run.
- It compares with one reference version; it does not check provenance, signatures or who published.
- Only the public npm registry is tested; `--registry` is a convenience, not a promise.
- Directory checks need npm installed next to node or on an absolute PATH entry outside the project. `--old/--new` needs only Node.

## Compared with other tools

**`npm diff`** prints a full textual diff between two versions (or your folder and the registry). It is complete and built in, and it is the right tool to read what changed line by line. It does not decide what matters and has no memory of what you already accepted. Checked by running it (npm 11): it exits 0 when versions differ, so it does not fail a job on a change by itself, and compared with a project folder it also ran that project's own `prepare` script. pack-guard is the short list in front of it: use it to know where to look, then `npm diff` to read.

**[stagecheck](https://github.com/daniel63194/stagecheck)** (MIT) is a larger tool, also young, built around reviewing releases before they go live: it analyses what the changed code does (credential access, contacts with exfiltration services, workflow planting, publish calls), supports npm staged publishing approval, and ships a GitHub Action, a `ci` command, Markdown output and a CLI `--ignore rule[:glob]` flag. Choose it if you want that code-behaviour analysis or the staged-publishing review loop. pack-guard is narrower: structural signals only, and an acceptance that lives in a versioned file and is bound to the exact change, so a later change to the same script or dependency alerts again. They can be used together. This comparison is based on stagecheck's public README at the time of writing and may go stale.

## License

MIT, see [LICENSE](LICENSE). Contributions: [CONTRIBUTING.md](CONTRIBUTING.md). Security reports: [SECURITY.md](SECURITY.md).
