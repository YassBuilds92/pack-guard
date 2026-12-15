# Security

## Reporting a vulnerability

Please report privately through GitHub: open the repository's Security tab and use "Report a vulnerability" (private advisory). Do not open a public issue for a security problem. Include the archive or steps that reproduce it.

This is a young project maintained by one person; expect an answer within a few days, not hours.

## What counts

pack-guard reads archives that must be treated as untrusted. Reports we care about include: code execution or file writes caused by an archive, a way to make a malicious archive pass silently, output that can be forged with file names or other archive text, a secret value appearing in output, and a failure that is reported as a successful check.

## Design notes

- Archives are read in memory with limits on compressed size, expanded size and entry count. Nothing from an archive is executed or written to disk.
- The registry archive is checked against the integrity the registry announces before it is read.
- `npm pack` runs with lifecycle scripts disabled unless `--allow-scripts` is passed. npm is started by node with an absolute path found outside the project folder, never through a shell, so a planted `npm.cmd` or `npm` in the project is not executed. Project configuration files can still influence npm; run pack-guard on code you are about to publish, not on untrusted checkouts, unless the job has no secrets.
- The tar reader mirrors how npm extracts (empty blocks, end marker, path stripping) and refuses what it cannot represent faithfully. Regular expressions run on archive content are checked for linear time on large repetitive inputs, and content scans have a per-file and a global byte budget.
- A registry "not found" is never treated as a pass: it needs an explicit `--first-publication`.
- Network failures, registry errors and integrity mismatches exit with code 2 and never look like a pass.
