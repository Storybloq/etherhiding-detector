'use strict';
// Integration test (the case unit tests can't cover): prove --all-objects catches
// a loader that has been force-pushed/orphaned into a DANGLING commit — the exact
// post-eradication state — which --history (ref-reachable only) cannot see.
// Uses the inert synthetic fixture as the stand-in "loader". No real malware.

const fs = require('fs');
const os = require('os');
const path = require('path');
const cp = require('child_process');

const SCAN = path.join(__dirname, '..', 'scan.js');
const MAL = fs.readFileSync(path.join(__dirname, 'fixtures', 'malicious-next-config.txt'), 'utf8');
const CLEAN = fs.readFileSync(path.join(__dirname, 'fixtures', 'clean-next-config.txt'), 'utf8');

let pass = 0, fail = 0;
const check = (name, cond) => {
  if (cond) { pass++; console.log('  ok   ' + name); }
  else { fail++; console.log('  FAIL ' + name); }
};

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ehd-int-'));
const g = (args) => cp.execFileSync('git', args, { cwd: tmp, stdio: 'pipe' });
const write = (s) => fs.writeFileSync(path.join(tmp, 'next.config.js'), s);
const scan = (args) => {
  const r = cp.spawnSync('node', [SCAN, ...args, '--', tmp], { encoding: 'utf8' });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
};

try {
  g(['init', '-q']);
  g(['config', 'user.email', 't@example.test']);
  g(['config', 'user.name', 'test']);

  // clean base
  write(CLEAN);
  g(['add', '-A']); g(['commit', '-qm', 'chore: clean config']);
  const base = g(['rev-parse', '--abbrev-ref', 'HEAD']).toString().trim();

  // malicious commit on a throwaway branch, then delete the branch → dangling
  g(['checkout', '-q', '-b', 'tmp']);
  write(MAL);
  g(['add', '-A']); g(['commit', '-qm', 'feat: tweak build config']);
  g(['checkout', '-q', base]);
  g(['branch', '-D', 'tmp']); // the malicious commit/blob is now unreferenced

  // working tree is the clean config again
  const tree = scan([]);
  check('working-tree scan: clean (the trap)', tree.code === 0);

  // ref-reachable history cannot reach the dangling blob
  const hist = scan(['--history', '--quiet']);
  check('--history: dangling dropper NOT reachable (exit 0)', hist.code === 0);

  // exhaustive object scan DOES catch it
  const allObj = scan(['--all-objects']);
  check('--all-objects: catches the dangling dropper (exit 1)', allObj.code === 1);
  check('--all-objects: finding attributed to a git object', /\(all-objects\)/.test(allObj.out));
  check('--all-objects: fires the campaign marker', /ioc\.marker/.test(allObj.out));
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
