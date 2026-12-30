import { test, describe, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, writeFileSync, chmodSync, existsSync, rmSync, symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const CLI = join(ROOT, 'bin', 'secretsweep.mjs');
const GITHUB = () => 'ghp_' + 'A'.repeat(36);
const AWS = () => 'AKIA' + '0'.repeat(16);
const dirs = [];
function tempDir() {
  const dir = mkdtempSync(join(tmpdir(), 'secretsweep-cli-'));
  dirs.push(dir);
  return dir;
}
after(() => { for (const dir of dirs) rmSync(dir, { recursive: true, force: true }); });

const chmodUnreadableTestOptions = { skip: process.platform === 'win32' };

function run(args, stdin) {
  return spawnSync(process.execPath, [CLI, ...args], {
    input: stdin === undefined ? '' : stdin,
    encoding: 'utf8',
  });
}

describe('CLI', () => {
  // npm installs a command as a link in node_modules/.bin. Windows needs no
  // special rights for a junction, so the link is on the folder there.
  test('runs when it is started through a link, as npm does', () => {
    const dir = tempDir();
    let command = join(dir, 'secretsweep');
    if (process.platform === 'win32') {
      symlinkSync(ROOT, command, 'junction');
      command = join(command, 'bin', 'secretsweep.mjs');
    } else {
      symlinkSync(CLI, command);
    }
    const file = join(dir, 'a.js');
    writeFileSync(file, `const token = '${GITHUB()}';\n`);
    const result = spawnSync(process.execPath, [command, file], { encoding: 'utf8' });
    assert.match(result.stdout, /1 potential secret found/);
    assert.equal(result.status, 1);
  });
  test('--version prints version', () => {
    const result = run(['--version']);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /^secretsweep 1\.2\.0\s*$/);
  });
  test('-v prints version', () => {
    assert.equal(run(['-v']).status, 0);
  });
  test('--help prints usage', () => {
    const result = run(['--help']);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /Usage:/);
  });
  test('-h prints usage', () => {
    assert.equal(run(['-h']).status, 0);
  });
  test('help documents exit codes', () => {
    assert.match(run(['--help']).stdout, /Exit codes:/);
  });
  test('--list-detectors prints many detectors', () => {
    const result = run(['--list-detectors']);
    assert.equal(result.status, 0);
    assert.ok(result.stdout.trim().split('\n').length >= 25);
  });
  test('unknown option exits 2', () => {
    assert.equal(run(['--bogus']).status, 2);
  });
  test('missing option value exits 2', () => {
    assert.equal(run(['--format']).status, 2);
  });
  test('invalid format exits 2', () => {
    assert.equal(run(['--format', 'xml']).status, 2);
  });
  test('invalid severity exits 2', () => {
    assert.equal(run(['--severity', 'urgent']).status, 2);
  });
  test('invalid max file bytes exits 2', () => {
    assert.equal(run(['--max-file-bytes', 'abc']).status, 2);
  });
  test('unknown detector id exits 2', () => {
    assert.equal(run(['--stdin', '--detectors', 'github-pat,not-a-detector'], GITHUB()).status, 2);
  });
  test('empty detector list exits 2', () => {
    assert.equal(run(['--stdin', '--detectors', ','], GITHUB()).status, 2);
  });
  test('conflicting input modes exit 2', () => {
    assert.equal(run(['--stdin', '--diff']).status, 2);
  });
  test('clean stdin exits 0', () => {
    const result = run(['--stdin'], 'const answer = 42;');
    assert.equal(result.status, 0);
    assert.match(result.stdout, /no secrets found/);
  });
  test('secret in stdin exits 1', () => {
    assert.equal(run(['--stdin'], GITHUB()).status, 1);
  });
  test('JSON output is valid', () => {
    const result = run(['--stdin', '--format', 'json'], GITHUB());
    assert.equal(result.status, 1);
    assert.equal(JSON.parse(result.stdout).count, 1);
  });
  test('SARIF output is valid', () => {
    const result = run(['--stdin', '--format', 'sarif'], GITHUB());
    assert.equal(result.status, 1);
    assert.equal(JSON.parse(result.stdout).version, '2.1.0');
  });
  test('SARIF directory output uses relative artifact URIs', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'a.js'), GITHUB());
    const result = run(['--format', 'sarif', dir]);
    assert.equal(result.status, 1);
    const sarif = JSON.parse(result.stdout);
    const uri = sarif.runs[0].results[0].locations[0].physicalLocation.artifactLocation.uri;
    assert.equal(uri, 'a.js');
    assert.ok(!result.stdout.includes(dir));
  });
  test('detector filter restricts findings', () => {
    const text = `${GITHUB()}\n${AWS()}`;
    const result = run(['--stdin', '--detectors', 'github-pat'], text);
    assert.equal(result.status, 1);
    assert.ok(!JSON.parse(run(['--stdin', '--detectors', 'github-pat', '--format', 'json'], text).stdout)
      .findings.some((f) => f.detector === 'aws-access-key-id'));
  });
  test('severity filter works', () => {
    assert.equal(run(['--stdin', '--severity', 'critical'], GITHUB()).status, 0);
  });
  test('--min-severity filters like --severity and the last threshold wins', () => {
    const scan = (...args) => run(['--stdin', ...args], GITHUB()).status;
    assert.equal(scan('--min-severity', 'critical'), 0);
    assert.equal(scan('--min-severity', 'high'), 1);
    assert.equal(scan('--severity', 'high', '--min-severity', 'critical'), 0);
    assert.equal(scan('--min-severity', 'critical', '--severity', 'high'), 1);
  });
  test('--min-severity reports invalid and missing values as usage errors', () => {
    const invalid = run(['--min-severity', 'urgent']);
    assert.equal(invalid.status, 2);
    assert.match(invalid.stderr, /unknown severity: urgent/);
    const missing = run(['--min-severity']);
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /--min-severity requires a value/);
  });
  test('diff mode finds added secrets', () => {
    const diff = [
      'diff --git a/x.js b/x.js',
      '--- a/x.js',
      '+++ b/x.js',
      '@@ -0,0 +1 @@',
      `+${GITHUB()}`,
    ].join('\n');
    assert.equal(run(['--diff'], diff).status, 1);
  });
  test('directory scan exits 1 when secrets found', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'a.js'), GITHUB());
    assert.equal(run([dir]).status, 1);
  });
  test('directory scan exits 0 when clean', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'a.js'), 'const answer = 42;');
    assert.equal(run([dir]).status, 0);
  });
  test('nonexistent path exits 2', () => {
    assert.equal(run([join(tempDir(), 'missing')]).status, 2);
  });
  test('baseline suppresses a known finding', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'a.js'), GITHUB());
    const baseline = join(dir, 'baseline.json');
    assert.equal(run(['--write-baseline', baseline, dir]).status, 0);
    assert.equal(run(['--baseline', baseline, dir]).status, 0);
  });
  test('baseline does not suppress new findings', () => {
    const dir = tempDir();
    const baseline = join(dir, 'baseline.json');
    writeFileSync(join(dir, 'a.js'), GITHUB());
    run(['--write-baseline', baseline, dir]);
    writeFileSync(join(dir, 'a.js'), AWS());
    assert.equal(run(['--baseline', baseline, dir]).status, 1);
  });
  test('invalid baseline exits 2', () => {
    const dir = tempDir();
    const baseline = join(dir, 'bad.json');
    writeFileSync(baseline, '{}');
    assert.equal(run(['--baseline', baseline, '--stdin'], GITHUB()).status, 2);
  });
  test('unwritable baseline output exits 2 without a stack trace', () => {
    const missingParent = join(tempDir(), 'missing', 'baseline.json');
    const result = run(['--write-baseline', missingParent, '--stdin'], '');
    assert.equal(result.status, 2);
    assert.ok(!result.stderr.includes('node:fs'));
  });
  test('exclude option works', () => {
    const dir = tempDir();
    const sub = join(dir, 'vendor');
    mkdirSync(sub, { recursive: true });
    writeFileSync(join(sub, 'a.js'), GITHUB());
    assert.equal(run(['--exclude', 'vendor', dir]).status, 0);
  });
  test('oversized text files exit nonzero by default', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'big.txt'), 'x'.repeat(80) + GITHUB());
    const result = run(['--max-file-bytes', '20', dir]);
    assert.equal(result.status, 3);
    assert.match(result.stdout, /skipped 1 file/);
    assert.match(result.stdout, /1 too-large/);
  });
  test('--show-skipped lists paths and reasons after the text summary', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'big.txt'), 'x'.repeat(80));
    writeFileSync(join(dir, 'data.bin'), Buffer.from([0]));
    const args = ['--max-file-bytes', '20', dir];
    const plain = run(args);
    const result = run(['--show-skipped', ...args]);
    assert.equal(result.status, 3);
    assert.match(plain.stdout, /skipped 2 files \(1 too-large\)\n$/);
    assert.ok(result.stdout.startsWith(plain.stdout));
    const lines = result.stdout.slice(plain.stdout.length).trim().split('\n');
    assert.deepEqual(lines.sort(), ['big.txt: too-large', 'data.bin: binary']);
  });
  test('--allow-skips permits oversized text files and reports their count', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'big.txt'), 'x'.repeat(80) + GITHUB());
    const result = run(['--allow-skips', '--max-file-bytes', '20', dir]);
    assert.equal(result.status, 0);
    assert.match(result.stdout, /skipped 1 file/);
    assert.match(result.stdout, /1 too-large/);
  });
  test('JSON output reports oversized skip counts', () => {
    const dir = tempDir();
    writeFileSync(join(dir, 'big.txt'), 'x'.repeat(80) + GITHUB());
    const result = run(['--allow-skips', '--max-file-bytes', '20', '--format', 'json', dir]);
    assert.equal(result.status, 0);
    const parsed = JSON.parse(result.stdout);
    assert.equal(parsed.skippedCount, 1);
    assert.equal(parsed.tooLargeCount, 1);
    assert.equal(parsed.incomplete, true);
  });
  test('oversized binary-looking prefixes exit nonzero by default', () => {
    const dir = tempDir();
    const prefix = Buffer.alloc(32, 1);
    writeFileSync(join(dir, 'big.txt'), Buffer.concat([prefix, Buffer.from('x'.repeat(96))]));
    const result = run(['--max-file-bytes', '32', dir]);
    assert.equal(result.status, 3);
    assert.match(result.stdout, /1 too-large/);
  });
  test('unreadable files exit nonzero by default', chmodUnreadableTestOptions, () => {
    const dir = tempDir();
    const file = join(dir, 'locked.txt');
    writeFileSync(file, 'const answer = 42;');
    chmodSync(file, 0);
    const result = run([dir]);
    assert.equal(result.status, 3);
    assert.match(result.stdout, /skipped 1 file/);
  });
  test('baseline creation refuses an oversized binary-looking prefix', () => {
    const dir = tempDir();
    const baseline = join(dir, 'baseline.json');
    const prefix = Buffer.alloc(32, 1);
    writeFileSync(join(dir, 'big.txt'), Buffer.concat([prefix, Buffer.from('x'.repeat(96))]));
    const result = run(['--write-baseline', baseline, '--max-file-bytes', '32', dir]);
    assert.equal(result.status, 3);
    assert.equal(existsSync(baseline), false);
  });
  test('baseline creation refuses unreadable coverage', chmodUnreadableTestOptions, () => {
    const dir = tempDir();
    const baseline = join(dir, 'baseline.json');
    const file = join(dir, 'locked.txt');
    writeFileSync(file, 'const answer = 42;');
    chmodSync(file, 0);
    const result = run(['--write-baseline', baseline, dir]);
    assert.equal(result.status, 3);
    assert.equal(existsSync(baseline), false);
  });
  test('CLI never prints raw secret values', () => {
    const value = GITHUB();
    assert.ok(!run(['--stdin', '--format', 'json'], value).stdout.includes(value));
  });
  test('inline ignore works via CLI', () => {
    assert.equal(run(['--stdin'], `${GITHUB()} # secretsweep:ignore`).status, 0);
  });
});
