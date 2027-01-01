import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { scanText } from '../src/finder.mjs';
import { registerDetector, listDetectors } from '../src/detectors/index.mjs';

const GITHUB = () => 'ghp_' + 'A'.repeat(36);
const AWS = () => 'AKIA' + '0'.repeat(16);

describe('scanText', () => {
  test('rejects non-string input', () => {
    assert.throws(() => scanText(123), /expects a string/);
  });
  test('returns an empty array for safe text', () => {
    assert.deepEqual(scanText('const answer = 42;'), []);
  });
  test('finds a GitHub token', () => {
    assert.equal(scanText(`token = "${GITHUB()}"`).length, 1);
  });
  test('finds an AWS key', () => {
    assert.equal(scanText(`key = "${AWS()}"`).length, 1);
  });
  test('detector filter restricts which detectors run', () => {
    const text = `a = "${GITHUB()}"\nb = "${AWS()}"`;
    const findings = scanText(text, { detectors: ['github-pat'] });
    assert.ok(findings.every((f) => f.detector === 'github-pat'));
  });
  test('empty detector list finds nothing', () => {
    assert.equal(scanText(GITHUB(), { detectors: [] }).length, 0);
  });
  test('unknown detector ids are ignored', () => {
    assert.equal(scanText(GITHUB(), { detectors: ['bogus'] }).length, 0);
  });
  test('severity filter works', () => {
    const findings = scanText(GITHUB(), { minSeverity: 'critical' });
    assert.equal(findings.length, 0);
  });
  test('severity filter includes matching severity', () => {
    const findings = scanText(GITHUB(), { minSeverity: 'high' });
    assert.ok(findings.length >= 1);
  });
  test('inline hash ignore suppresses a finding', () => {
    const text = `const token = "${GITHUB()}"; # secretsweep:ignore`;
    assert.equal(scanText(text).length, 0);
  });
  test('inline slash ignore suppresses a finding', () => {
    const text = `const token = "${GITHUB()}"; // secretsweep:ignore`;
    assert.equal(scanText(text).length, 0);
  });
  test('inline ignore does not suppress other lines', () => {
    const text = `# secretsweep:ignore\n${GITHUB()}`;
    assert.equal(scanText(text).length, 1);
  });
  test('rule-scoped ignore suppresses the named detector', () => {
    const text = `${GITHUB()} # secretsweep:ignore github-pat`;
    assert.equal(scanText(text, { detectors: ['github-pat'] }).length, 0);
  });
  test('rule-scoped ignore does not suppress a different detector', () => {
    const text = `${GITHUB()} # secretsweep:ignore aws-access-key-id`;
    assert.equal(scanText(text, { detectors: ['github-pat'] }).length, 1);
  });
  test('rule-scoped ignore accepts comma separated detector ids', () => {
    const text = `${GITHUB()} # secretsweep:ignore aws-access-key-id,github-pat`;
    assert.equal(scanText(text, { detectors: ['github-pat'] }).length, 0);
  });
  test('every detector id in an equals ignore comment gives no finding', () => {
    for (const id of listDetectors().map((detector) => detector.id)) {
      assert.deepEqual(scanText(`# secretsweep:ignore=${id}`), [], id);
    }
  });
  test('valid ignore comment words give no finding in common comment styles', () => {
    const ids = listDetectors().map((detector) => detector.id);
    const first = ids[0];
    const second = ids[1];
    const wraps = [
      (text) => `# ${text}`,
      (text) => `// ${text}`,
      (text) => `-- ${text}`,
      (text) => `/* ${text} */`,
      (text) => `<!-- ${text} -->`,
      (text) => `; ${text}`,
      (text) => `% ${text}`,
    ];
    const directives = [
      'secretsweep:ignore',
      `secretsweep:ignore ${first}`,
      `secretsweep:ignore ${first},${second}`,
      `secretsweep:ignore=${first}`,
      `secretsweep:ignore=${first},${second}`,
    ];
    for (const wrap of wraps) {
      for (const directive of directives) {
        assert.deepEqual(scanText(wrap(directive)), [], wrap(directive));
      }
    }
  });
  test('ignore words end at a block comment closer', () => {
    for (const text of [
      '{/* secretsweep:ignore=gitlab-pat */}',
      '/* secretsweep:ignore=gitlab-pat */ const x = 1;',
    ]) {
      assert.deepEqual(scanText(text), [], text);
    }
  });
  test('ignore words end at an HTML comment closer', () => {
    assert.deepEqual(scanText('<li><!-- secretsweep:ignore=gitlab-pat --></li>'), []);
  });
  test('real secrets after comment closers stay visible', () => {
    const token = GITHUB();
    for (const text of [
      `/* secretsweep:ignore=gitlab-pat */ ${token}`,
      `<li><!-- secretsweep:ignore=gitlab-pat -->${token}</li>`,
    ]) {
      const findings = scanText(text, { detectors: ['github-pat'] });
      assert.equal(findings.length, 1, text);
      assert.equal(findings[0].detector, 'github-pat');
    }
  });
  test('an invalid detector name in an ignore comment stays a finding', () => {
    const token = GITHUB();
    const findings = scanText(`// secretsweep:ignore=${token}`, { detectors: ['github-pat'] });
    assert.equal(findings.length, 1);
    assert.equal(findings[0].detector, 'github-pat');
  });
  test('ignore comment cleanup does not widen suppression', () => {
    const token = GITHUB();
    const unsupported = [
      (text) => `-- ${text}`,
      (text) => `<!-- ${text} -->`,
      (text) => `; ${text}`,
      (text) => `% ${text}`,
    ];
    for (const wrap of unsupported) {
      const findings = scanText(`${token} ${wrap('secretsweep:ignore=github-pat')}`, { detectors: ['github-pat'] });
      assert.equal(findings.length, 1);
      assert.equal(findings[0].detector, 'github-pat');
    }
  });
  test('real secrets before and after valid ignore words stay visible', () => {
    const token = GITHUB();
    for (const text of [
      `${token} // secretsweep:ignore=aws-access-key-id`,
      `// secretsweep:ignore=aws-access-key-id ${token}`,
      `/* secretsweep:ignore=aws-access-key-id */ ${token}`,
    ]) {
      const findings = scanText(text, { detectors: ['github-pat'] });
      assert.equal(findings.length, 1, text);
      assert.equal(findings[0].detector, 'github-pat');
    }
  });
  test('placeholder values are ignored by default', () => {
    assert.equal(scanText('api_key = "YOUR_API_KEY"').length, 0);
  });
  test('allowPlaceholder option surfaces placeholders', () => {
    assert.ok(scanText('api_key = "YOUR_API_KEY"', { allowPlaceholder: true }).length >= 1);
  });
  test('findings are sorted by position', () => {
    const text = `${AWS()}\n${GITHUB()}`;
    const findings = scanText(text);
    assert.ok(findings[0].line <= findings[1].line);
  });
  test('same secret found by overlapping detectors is deduplicated', () => {
    const text = `sk-ant-${'A'.repeat(40)}`;
    const findings = scanText(text, { detectors: ['anthropic-api-key', 'openai-api-key'] });
    assert.equal(new Set(findings.map((f) => f.fingerprint)).size, findings.length);
  });
  test('a named provider wins over the generic detectors', () => {
    const mixed = Array.from({ length: 36 }, (_, i) => ((i * 17 + 3) % 36).toString(36)).join('');
    const [finding, ...rest] = scanText(`GITHUB_TOKEN=ghp_${mixed}`);
    assert.equal(rest.length, 0);
    assert.equal(finding.detector, 'github-pat');
    assert.equal(finding.severity, 'high');
  });
  test('the first part of a longer named token is no second finding', () => {
    const token = 'glpat-' + 'aB3dE5gH7jK9mN1pQ2sT4uV6wX8yZ0cF' + '.01.0w1ajj2i3';
    const findings = scanText(`TOKEN=${token}`);
    assert.deepEqual(findings.map((f) => f.detector), ['gitlab-pat']);
    assert.ok(findings[0].redacted.endsWith('j2i3'));
    // Without the named detector the generic finding stays.
    assert.equal(scanText(`TOKEN=${token}`, { detectors: ['high-entropy-generic'] }).length, 1);
    assert.notEqual(scanText(`TOKEN=${token} # secretsweep:ignore gitlab-pat`).length, 0);
  });
  test('a general finding stays beside a named one that is weaker or holds another value', () => {
    const secret = 'aB3dE5gH7jK9mN1pQ2sT4uV6wX8yZ0cF';
    const text = `TOKEN="${secret}" more`;
    const find = (id) => scanText(text, { detectors: ['generic-secret-assignment', id] }).map((f) => f.detector).sort();
    const at = text.indexOf(secret);
    registerDetector({ id: 'weak-named', severity: 'low', check: (t) => (t === text ? [{ value: t.slice(at), index: at }] : []) });
    registerDetector({ id: 'other-value', severity: 'high', check: (t) => (t === text ? [{ value: 'cst' + secret + secret, index: at }] : []) });
    assert.deepEqual(find('weak-named'), ['generic-secret-assignment', 'weak-named']);
    assert.deepEqual(find('other-value'), ['generic-secret-assignment', 'other-value']);
  });
  test('findings have all required fields', () => {
    const finding = scanText(GITHUB())[0];
    for (const key of ['detector', 'provider', 'name', 'severity', 'line', 'column', 'redacted', 'fingerprint']) {
      assert.ok(key in finding, `missing ${key}`);
    }
  });
  test('handles CRLF line endings', () => {
    const finding = scanText(`a\r\nb\r\n${GITHUB()}`)[0];
    assert.equal(finding.line, 3);
  });
  test('handles very long lines', () => {
    const text = ' '.repeat(5000) + GITHUB();
    assert.equal(scanText(text).length, 1);
  });
  test('handles empty text', () => {
    assert.deepEqual(scanText(''), []);
  });
  test('redacted value never contains a long run of the secret', () => {
    const value = GITHUB();
    const finding = scanText(value)[0];
    assert.ok(!finding.redacted.includes(value.slice(4, 16)));
  });
  test('a late secret is not hidden behind a flood of duplicate matches', () => {
    const finalToken = 'ghp_' + 'B'.repeat(36);
    const input = Array.from({ length: 1000 }, () => GITHUB()).concat([finalToken]).join('\n');
    const findings = scanText(input, { detectors: ['github-pat'] });
    assert.ok(findings.some((finding) => finding.redacted.endsWith('BBBB')));
  });
});
