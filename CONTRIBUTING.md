# Contributing

Thanks for helping make build pipelines a little safer. This project is a small,
**zero-dependency** scanner — please keep it that way.

## Ground rules

- **No runtime dependencies.** The whole point is that a security tool shouldn't add
  supply-chain surface. Standard Node built-ins only.
- **Never execute scanned content.** No `eval`, `require()` of inspected files,
  builds, or network fetches of analyzed code. Only file reads and read-only git.
- **No live malware in the repo.** Test fixtures are inert synthetic stand-ins
  (`.txt`, never named `next.config.js`, no working payload). Add new fixtures the
  same way. Share IOCs/hashes, not samples.

## Dev loop

```bash
node scan.js --help        # CLI
npm test                   # unit (test/run.js) + integration (test/integration.js)
node scan.js --all-objects # exhaustive self-scan of this repo
```

## Adding detection

- **New known IOC** (IP, RPC host, address, key, hash, marker): add it to the
  relevant `KNOWN.*` array in `scan.js`. Keep severities honest — exact/unique
  indicators are `critical`/`high`; things that can mutate are `high` and labeled.
- **New heuristic:** add it in `analyze()`, scoped to build configs unless it's
  genuinely safe everywhere. Favor **low false positives** — a noisy guard gets
  turned off. Add a fixture assertion in `test/run.js` (and, for history/dangling
  behavior, `test/integration.js`).
- Update the README detection table and the IOC block if you add indicators.

## PRs

Keep changes focused, include a test, and run `npm test`. By contributing you agree
your work is licensed under the project's MIT license.
