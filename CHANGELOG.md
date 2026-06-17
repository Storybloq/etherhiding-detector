# Changelog

All notable changes to this project are documented here. Format loosely follows
[Keep a Changelog](https://keepachangelog.com/); this project uses semver.

## [0.1.0] — 2026-06-17

Initial release.

### Added
- Zero-dependency static scanner for EtherHiding / UNC5142 build-config loaders.
- Two detection layers: known IOCs (C2 IP, RPC hosts, on-chain dead drops, XOR
  keys, in-process marker in all `global.i`/`_V` dot/bracket/quote forms, the
  `_$_8dbe` obfuscation variable, exact dropper hash) and generic heuristics
  (`eval`/`Function`, hidden/detached child process, mega-lines, high-entropy
  blobs, ESM-shim injection, network-in-config, post-export code, marker cluster,
  and `package.json` install-hook abuse).
- `--history` (ref-reachable) and `--all-objects` (exhaustive, catches
  dangling/force-pushed payloads) git scanning, via batched `git cat-file`.
- PolinRider repo-side coverage (same technique, broader campaign): payload
  signatures, typosquatted `tailwind-*` deps (critical in `package.json`),
  `temp_*_push.bat` force-push scripts, `.vscode/tasks.json` folder-open auto-run
  and `allowAutomaticTasks`, fake-font (magic-byte mismatch) detection, and
  JSON-appended-loader detection. The in-process marker rule is generalized to also
  cover PolinRider's `global['!']="8-NNNN-N"` form, and a generic `_$_`+4-hex
  obfuscation-variable family rule catches mutated tables. Host-level PolinRider
  (browser/wallet/persistence forensics) is explicitly out of scope — see README.
- `--all`, `--signatures-only`, `--fail-on=<severities>`, `--json`, `--quiet`,
  and a `--` argv terminator.
- GitHub Action (`action.yml`), example workflow, pre-commit and prebuild recipes.
- Unit + integration test suites using inert synthetic fixtures.

### Safety
- Never executes, evals, requires, builds, or network-fetches inspected code; only
  file reads and read-only git. Ships no live malware.
