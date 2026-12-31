import { test, describe, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { readBaseline, writeBaseline, applyBaseline, baselineKey } from '../src/baseline.mjs';
import { scanText } from '../src/finder.mjs';
import { fingerprint } from '../src/util.mjs';

const dirs = [];
function tempDir() {
  const dir = mkdtempSync(join(tmpdir(), 'secretsweep-baseline-'));
  dirs.push(dir);
  return dir;
}
after(() => { for (const dir of dirs) rmSync(dir, { recursive: true, force: true }); });

const finding = (file, detector, fingerprint) => ({
  file, detector, fingerprint, provider: 'x', name: 'x',
  severity: 'high', line: 1, column: 1, redacted: 'x',
});

describe('baseline', () => {
  test('baselineKey is deterministic', () => {
    assert.equal(baselineKey(finding('a.js', 'x', 'abc')), baselineKey(finding('a.js', 'x', 'abc')));
  });
  test('baselineKey includes the file', () => {
    assert.notEqual(baselineKey(finding('a.js', 'x', 'abc')), baselineKey(finding('b.js', 'x', 'abc')));
  });
  test('baselineKey includes the detector', () => {
    assert.notEqual(baselineKey(finding('a.js', 'x', 'abc')), baselineKey(finding('a.js', 'y', 'abc')));
  });
  test('an entry under the name of 1.1.0 covers the same secret, and nothing else', () => {
    const value = 'ghp' + '_' + 'aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5';
    const [named] = scanText(`GITHUB_TOKEN=${value}`);
    assert.equal(named.detector, 'github-pat');
    const old = new Set([baselineKey({ ...named, detector: 'generic-secret-assignment' })]);
    assert.deepEqual(applyBaseline([named], old), []);
    assert.deepEqual(applyBaseline([{ ...named, file: '' }], old), []);
    assert.equal(applyBaseline([{ ...named, file: 'b.js' }], old).length, 1);
    // Without its key the value was a github-pat before, too.
    assert.equal(applyBaseline(scanText(`GH=${value}`), old).length, 1);
    // An entry under a name that lost before never covered it.
    assert.equal(applyBaseline([named], new Set([baselineKey({ ...named, detector: 'high-entropy-generic' })])).length, 1);
    assert.doesNotMatch(JSON.stringify(named), /generic/);
  });
  test('a value behind a quoted key had the name of the other generic detector', () => {
    const value = 'xK9dE5fG7hJ9kL1m' + 'N3pQ5rS7tU9vW1xY3zA5';
    const entry = (detector) => new Set([baselineKey({ file: '', detector, fingerprint: found[0].fingerprint })]);
    let found = scanText(`"clientSecret": "${value}"`);
    assert.deepEqual(found.map((f) => f.detector), ['generic-secret-assignment']);
    assert.deepEqual(applyBaseline(found, entry('high-entropy-generic')), []);
    found = scanText(`clientSecret = "${value}"`);
    assert.equal(applyBaseline(found, entry('high-entropy-generic')).length, 1);
  });
  test('an entry under a generic name does not cover a provider that already won its name', () => {
    const [named] = scanText(`DO_TOKEN=${'dop' + '_v1_' + '0123456789abcdef'.repeat(4)}`);
    assert.equal(named.detector, 'digitalocean-pat');
    assert.equal(applyBaseline([named], new Set([baselineKey({ ...named, detector: 'generic-secret-assignment' })])).length, 1);
  });
  test('a baseline entry covers only the GitLab value it covered before', () => {
    const payload = Array.from({ length: 30 }, (_, index) =>
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'[(index * 17 + 3) % 62]).join('');
    const firstPart = 'gl' + 'dt-' + payload;
    const token = firstPart + '.01.' + '0r' + '1ajj2i3';
    const [named] = scanText(`GITLAB_TOKEN=${token}`);
    assert.equal(named.detector, 'gitlab-deploy-token');
    const whole = new Set([baselineKey({ ...named, detector: 'generic-secret-assignment' })]);
    assert.deepEqual(applyBaseline([named], whole), []);
    const partial = new Set([baselineKey({
      ...named,
      detector: 'high-entropy-generic',
      fingerprint: fingerprint(firstPart),
    })]);
    assert.equal(applyBaseline([named], partial).length, 1);
    assert.equal(JSON.stringify(named).includes(token), false);
  });
  test('writeBaseline returns entry count', () => {
    const path = join(tempDir(), 'baseline.json');
    assert.equal(writeBaseline(path, [finding('a.js', 'x', 'abc'), finding('b.js', 'y', 'def')]), 2);
  });
  test('writeBaseline deduplicates entries', () => {
    const path = join(tempDir(), 'baseline.json');
    assert.equal(writeBaseline(path, [finding('a.js', 'x', 'abc'), finding('a.js', 'x', 'abc')]), 1);
  });
  test('written baseline is valid JSON', () => {
    const path = join(tempDir(), 'baseline.json');
    writeBaseline(path, [finding('a.js', 'x', 'abc')]);
    const data = JSON.parse(readFileSync(path, 'utf8'));
    assert.equal(data.version, 1);
    assert.ok(Array.isArray(data.entries));
  });
  test('readBaseline returns a Set', () => {
    const path = join(tempDir(), 'baseline.json');
    writeBaseline(path, [finding('a.js', 'x', 'abc')]);
    assert.ok(readBaseline(path) instanceof Set);
  });
  test('readBaseline rejects invalid JSON', () => {
    const path = join(tempDir(), 'bad.json');
    writeFileSync(path, '{');
    assert.throws(() => readBaseline(path), /cannot read baseline/);
  });
  test('readBaseline rejects invalid format', () => {
    const path = join(tempDir(), 'bad.json');
    writeFileSync(path, '{}');
    assert.throws(() => readBaseline(path), /invalid baseline format/);
  });
  test('readBaseline accepts a plain array', () => {
    const path = join(tempDir(), 'array.json');
    writeFileSync(path, '["one","two"]');
    assert.equal(readBaseline(path).size, 2);
  });
  test('readBaseline rejects a null entry with a schema error', () => {
    const path = join(tempDir(), 'null-entry.json');
    writeFileSync(path, '[null]');
    assert.throws(() => readBaseline(path), /invalid baseline entry/);
  });
  test('readBaseline rejects non-string object keys', () => {
    const path = join(tempDir(), 'bad-key.json');
    writeFileSync(path, '[{"key":123}]');
    assert.throws(() => readBaseline(path), /invalid baseline entry/);
  });
  test('readBaseline rejects non-array entries objects', () => {
    const path = join(tempDir(), 'bad-entries.json');
    writeFileSync(path, '{"entries":{"key":"abc"}}');
    assert.throws(() => readBaseline(path), /invalid baseline format/);
  });
  test('malicious prototype keys do not pollute objects', () => {
    const path = join(tempDir(), 'proto.json');
    writeFileSync(path, '{"__proto__":{"polluted":true},"entries":[{"key":"abc"}],"constructor":null}');
    const keys = readBaseline(path);
    assert.deepEqual([...keys], ['abc']);
    assert.equal(({}).polluted, undefined);
  });
  test('applyBaseline suppresses matching findings', () => {
    const f = finding('a.js', 'x', 'abc');
    const keys = new Set([baselineKey(f)]);
    assert.equal(applyBaseline([f], keys).length, 0);
  });
  test('applyBaseline keeps new findings', () => {
    const f = finding('a.js', 'x', 'abc');
    const keys = new Set([baselineKey(finding('a.js', 'x', 'other'))]);
    assert.equal(applyBaseline([f], keys).length, 1);
  });
  test('applyBaseline with null keys keeps everything', () => {
    const f = finding('a.js', 'x', 'abc');
    assert.equal(applyBaseline([f], null).length, 1);
  });
  test('round trip suppresses findings from scanText', () => {
    const token = 'ghp_' + 'A'.repeat(36);
    const findings = scanText(token).map((f) => ({ ...f, file: 'a.js' }));
    const path = join(tempDir(), 'baseline.json');
    writeBaseline(path, findings);
    const remaining = applyBaseline(findings, readBaseline(path));
    assert.equal(remaining.length, 0);
  });
  test('new secret is not suppressed by old baseline', () => {
    const findings = scanText('ghp_' + 'A'.repeat(36)).map((f) => ({ ...f, file: 'a.js' }));
    const path = join(tempDir(), 'baseline.json');
    writeBaseline(path, findings);
    const next = scanText('AKIA' + '0'.repeat(16)).map((f) => ({ ...f, file: 'a.js' }));
    assert.ok(applyBaseline(next, readBaseline(path)).length >= 1);
  });
});
