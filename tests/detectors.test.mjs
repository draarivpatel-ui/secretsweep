// Every fake credential below is constructed at runtime so scanners never
// mistake these fixtures for live credentials.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { listDetectors, getDetector, registerDetector, createPatternDetector } from '../src/detectors/index.mjs';
import { scanText, scanTextForPath } from '../src/finder.mjs';
import { scanDiff, scanPath } from '../src/scanner.mjs';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const A = (n) => 'A'.repeat(n);
const D = (n) => '0'.repeat(n);
const HEX = (n) => 'a'.repeat(n);
// Deterministic mixed-alphabet fixture with real entropy, built at runtime.
const R = (n) => Array.from({ length: n }, (_, i) =>
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'[(i * 17 + 3) % 62]).join('');

function detect(id, text, path = null) {
  return scanTextForPath(text, { detectors: [id] }, path);
}

describe('detector registry', () => {
  test('at least 25 detectors are registered', () => {
    assert.ok(listDetectors().length >= 25);
  });
  test('all detector ids are unique', () => {
    const ids = listDetectors().map((d) => d.id);
    assert.equal(new Set(ids).size, ids.length);
  });
  test('all detector ids are kebab-case', () => {
    for (const detector of listDetectors()) assert.match(detector.id, /^[a-z0-9][a-z0-9-]*$/);
  });
  test('getDetector returns a detector', () => {
    assert.ok(getDetector('github-pat'));
  });
  test('getDetector returns null for unknown id', () => {
    assert.equal(getDetector('not-a-detector'), null);
  });
  test('detector descriptors include severity', () => {
    for (const detector of listDetectors()) assert.ok(['low', 'medium', 'high', 'critical'].includes(detector.severity));
  });
  test('duplicate ids are rejected', () => {
    assert.throws(() => registerDetector({ id: 'github-pat', check: () => [] }), /duplicate/);
  });
  test('invalid ids are rejected', () => {
    assert.throws(() => registerDetector({ id: 'Bad ID', check: () => [] }), /invalid detector id/);
  });
  test('missing check function is rejected', () => {
    assert.throws(() => registerDetector({ id: 'no-check' }), /no check function/);
  });
  test('invalid severity is rejected', () => {
    assert.throws(() => registerDetector({ id: 'bad-severity', severity: '__proto__', check: () => [] }), /invalid severity/);
  });
  test('unsafe custom pattern is rejected', () => {
    assert.throws(() => createPatternDetector({ id: 'unsafe', pattern: /([a-z]+)+/ }), /not linear-time safe/);
  });
  test('custom detector can be registered and used', () => {
    const detector = createPatternDetector({ id: 'custom-provider', provider: 'Custom', pattern: /\bCUSTOM-[A-Z0-9]{8}\b/g });
    assert.equal(detector.id, 'custom-provider');
    const findings = detect('custom-provider', 'CUSTOM-12345678');
    assert.equal(findings.length, 1);
  });
});

describe('provider detectors', () => {
  const cases = [
    ['aws-access-key-id', 'AKIA' + A(16)],
    ['github-pat', 'ghp_' + A(36)],
    ['github-fine-grained-pat', 'github_pat_' + A(40)],
    ['gitlab-pat', 'glpat-' + A(18) + '_-'],
    ['github-oauth-token', 'gho_' + A(36)],
    ['stripe-secret-key', 'sk_live_' + A(24)],
    ['stripe-restricted-key', 'rk_live_' + A(24)],
    ['stripe-publishable-key', 'pk_test_' + A(24)],
    ['slack-webhook', 'https://hooks.slack.com/services/' + A(30)],
    ['slack-token', 'xoxb-' + A(24)],
    ['google-api-key', 'AIza' + A(35)],
    ['google-oauth-client-secret', 'GOCSPX-' + A(28)],
    ['google-refresh-token', '1//0' + A(40)],
    ['openai-api-key', 'sk-proj-' + A(30)],
    ['anthropic-api-key', 'sk-ant-' + A(30)],
    ['digitalocean-pat', 'dop_v1_' + HEX(32) + D(32)],
    ['huggingface-token', 'hf_' + A(32)],
    ['npm-token', 'npm_' + A(36)],
    ['pypi-token', 'pypi-' + A(40)],
    ['docker-token', 'dckr_pat_' + A(28)],
    ['twilio-api-key', 'SK' + HEX(32)],
    ['sendgrid-api-key', 'SG.' + A(20) + '.' + A(24)],
    ['mailgun-api-key', 'key-' + HEX(32)],
    ['mailchimp-api-key', HEX(32) + '-us12'],
    ['square-access-token', 'sq0atp-' + A(24)],
    ['sonarqube-token', 'squ_' + A(40)],
    ['jwt-in-config', 'eyJ' + A(20) + '.' + A(20) + '.' + A(20)],
    ['telegram-bot-token', '123456789:' + A(35)],
    ['discord-bot-token', A(24) + '.' + A(6) + '.' + A(30)],
  ];
  for (const [id, value] of cases) {
    test(`${id} detects a synthetic token`, () => {
      const findings = detect(id, `const token = '${value}';`);
      assert.equal(findings.length, 1, `expected a finding for ${id}`);
      assert.equal(findings[0].detector, id);
      assert.equal(findings[0].severity, getDetector(id).severity);
    });
  }

  test('classic GitLab token followed by one dot is reported once', () => {
    const value = 'gl' + 'pat-' + R(20);
    const findings = scanText(`gitlabToken = "${value}."`);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].detector, 'gitlab-pat');
  });

  test('a token of another provider followed by one dot is reported once', () => {
    const findings = scanText(`apiToken = "${'gh' + 'p_' + R(36)}."`);
    assert.deepEqual(findings.map((finding) => finding.detector), ['github-token']);
  });

  test('content after a dotted GitLab token keeps its general finding', () => {
    const value = 'gl' + 'pat-' + R(20);
    const findings = scanText(`gitlabToken = "${value}.${R(32)}"`);
    assert.ok(findings.some((finding) => finding.detector === 'gitlab-pat'));
    assert.ok(findings.some((finding) => finding.detector === 'generic-secret-assignment'));
  });

  test('aws secret access key is detected by assignment', () => {
    const value = R(40);
    const findings = detect('aws-secret-access-key', `aws_secret_access_key = "${value}"`);
    assert.equal(findings.length, 1);
  });
  test('aws secret assignment matching preserves the ignore-case regex flag', () => {
    const value = R(40);
    const findings = detect('aws-secret-access-key', `AWS_SECRET_ACCESS_KEY = "${value}"`);
    assert.equal(findings.length, 1);
  });
  test('database URI with password is detected', () => {
    const findings = detect('db-uri-password', 'postgres://admin:sup3rs3cr3t@db.example.internal:5432/app');
    assert.equal(findings.length, 1);
  });
  test('database URI without password is ignored', () => {
    assert.equal(detect('db-uri-password', 'postgres://db.example.internal:5432/app').length, 0);
  });
  test('database URIs on reserved documentation hosts are ignored', () => {
    const password = R(16);
    const lines = [
      `postgres://user:${password}@example.com/app`,
      `postgres://user:${password}@db.example.org/app`,
      `postgres://user:${password}@service.example.net/app`,
    ];
    for (const line of lines) assert.deepEqual(detect('db-uri-password', line), [], line);
  });
  test('datadog key is detected', () => {
    const findings = detect('datadog-api-key', 'ddapikey: ' + '0123456789abcdef'.repeat(2));
    assert.equal(findings.length, 1);
  });
  test('new relic license key is detected', () => {
    const findings = detect('new-relic-license-key', 'license_key: ' + R(32));
    assert.equal(findings.length, 1);
  });
  test('GitLab rejects short and overlong token bodies', () => {
    assert.equal(detect('gitlab-pat', 'glpat-' + A(19)).length, 0);
    assert.equal(detect('gitlab-pat', 'glpat-' + A(20) + '-').length, 0);
  });
  test('GitLab routable token with version is found whole', () => {
    // Format per GitLab design doc: <prefix><payload 27-300>.<version 2>.<length 2><crc32 7>
    // https://handbook.gitlab.com/handbook/engineering/architecture/design-documents/cells/routable_tokens/
    const payload = R(30);
    const token = 'glpat-' + payload + '.01.' + '0r' + '1ajj2i3';
    const findings = detect('gitlab-pat', token);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].detector, 'gitlab-pat');
    // The whole token is one finding, not only its first part.
    assert.equal(findings[0].redacted.endsWith('j2i3'), true);
  });
  test('GitLab routable token without version is found whole', () => {
    const payload = R(30);
    const token = 'glpat-' + payload + '.' + '0r1ajj2i3';
    const findings = detect('gitlab-pat', token);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].redacted.endsWith('j2i3'), true);
  });
  test('GitLab routable token at minimum and maximum payload length', () => {
    const min = 'glpat-' + R(27) + '.00.' + '000000000';
    const max = 'glpat-' + R(300) + '.zz.' + 'zzzzzzzzz';
    assert.equal(detect('gitlab-pat', min).length, 1);
    assert.equal(detect('gitlab-pat', max).length, 1);
  });
  test('GitLab routable token with malformed suffix is rejected', () => {
    const payload = R(30);
    // Wrong suffix length (8 instead of 9)
    assert.equal(detect('gitlab-pat', 'glpat-' + payload + '.01.' + '0r1ajj2').length, 0);
    // Uppercase in the base36 suffix
    assert.equal(detect('gitlab-pat', 'glpat-' + payload + '.01.' + '0R1AJJ2I3').length, 0);
    // Payload too short for routable (26, between classic 20 and routable 27)
    assert.equal(detect('gitlab-pat', 'glpat-' + R(26) + '.01.' + '0r1ajj2i3').length, 0);
    // Payload too long (301)
    assert.equal(detect('gitlab-pat', 'glpat-' + R(301) + '.01.' + '0r1ajj2i3').length, 0);
    // No dot suffix at all
    assert.equal(detect('gitlab-pat', 'glpat-' + R(27)).length, 0);
  });
  test('GitLab classic token before a dot still matches the 20 byte form', () => {
    const findings = detect('gitlab-pat', 'glpat-' + A(20) + '.txt');
    assert.equal(findings.length, 1);
  });
  test('GitLab deploy and runner routable tokens are found once whole', () => {
    const suffix = '.01.' + '0r' + '1ajj2i3';
    const cases = [
      ['gitlab-deploy-token', 'gl' + 'dt-' + R(30) + suffix],
      ['gitlab-deploy-token', 'acme-' + 'gl' + 'dt-' + R(30) + suffix],
      ['gitlab-runner-auth-token', 'gl' + 'rt-' + R(30) + suffix],
      ['gitlab-runner-auth-token', 'gl' + 'rtr-' + R(30) + suffix],
    ];
    for (const [id, token] of cases) {
      const findings = scanText(`GITLAB_TOKEN=${token}`);
      assert.equal(findings.length, 1, id);
      assert.equal(findings[0].detector, id);
      assert.equal(findings[0].redacted.endsWith('j2i3'), true);
    }
  });
  test('GitLab deploy and runner classic forms are found as GitLab tokens', () => {
    const cases = [
      ['gitlab-deploy-token', 'gl' + 'dt-' + R(20)],
      ['gitlab-deploy-token', 'acme-' + 'gl' + 'dt-' + R(20)],
      ['gitlab-runner-auth-token', 'gl' + 'rt-' + R(20)],
      ['gitlab-runner-auth-token', 'gl' + 'rt-' + 't1_' + R(20)],
      ['gitlab-runner-auth-token', 'gl' + 'rtr-' + R(20)],
    ];
    for (const [id, token] of cases) {
      const findings = scanText(`GITLAB_TOKEN=${token}`);
      assert.equal(findings.length, 1, id);
      assert.equal(findings[0].detector, id);
    }
  });
  test('GitLab deploy and runner routable forms reject malformed suffixes', () => {
    const payload = R(30);
    const suffix = '.01.' + '0r' + '1ajj2i3';
    for (const [id, prefix] of [
      ['gitlab-deploy-token', 'gl' + 'dt-'],
      ['gitlab-runner-auth-token', 'gl' + 'rt-'],
    ]) {
      assert.equal(detect(id, prefix + payload + '.01.' + '0r' + '1ajj2').length, 0);
      assert.equal(detect(id, prefix + payload + '.01.' + '0R' + '1AJJ2I3').length, 0);
      assert.equal(detect(id, prefix + R(26) + suffix).length, 0);
      assert.equal(detect(id, prefix + payload + '.' + '0r1ajj2i3').length, 0);
    }
  });
  test('PEM private key is detected', () => {
    const pem = '-----BEGIN RSA PRIVATE KEY-----\n' + A(64) + '\n-----END RSA PRIVATE KEY-----';
    const findings = detect('pem-private-key', pem);
    assert.equal(findings.length, 1);
  });
  test('PEM fingerprints ignore CRLF but distinguish different bodies', () => {
    const pem = '-----BEGIN PRIVATE KEY-----\n' + A(64) + '\n-----END PRIVATE KEY-----';
    const [lf] = detect('pem-private-key', pem);
    const [crlf] = detect('pem-private-key', 'header\r\n  ' + pem.replaceAll('\n', '\r\n'));
    const [other] = detect('pem-private-key', pem.replace(A(64), R(64)));
    assert.equal(crlf.fingerprint, lf.fingerprint);
    assert.notEqual(other.fingerprint, lf.fingerprint);
    assert.equal(crlf.line, 2);
    assert.equal(crlf.column, 3);
    assert.ok(!JSON.stringify(crlf).includes(A(64)));
  });
  test('DigitalOcean rejects other versions, uppercase and wrong lengths', () => {
    for (const value of ['dop_v2_' + HEX(64), 'dop_v1_' + A(64), 'dop_v1_' + HEX(63), 'dop_v1_' + HEX(65)]) {
      assert.equal(detect('digitalocean-pat', value).length, 0);
    }
  });
  test('PEM public key is not detected', () => {
    const pem = '-----BEGIN PUBLIC KEY-----\n' + A(64) + '\n-----END PUBLIC KEY-----';
    assert.equal(detect('pem-private-key', pem).length, 0);
  });
  test('unterminated PEM header does not hide a later private key', () => {
    const pem = '-----BEGIN RSA PRIVATE KEY-----\n' + A(64) + '\n-----END RSA PRIVATE KEY-----';
    const text = '-----BEGIN EC PRIVATE KEY-----\nunterminated\n' + pem;
    assert.equal(detect('pem-private-key', text).length, 1);
  });
  test('empty PEM body is not reported as a private key', () => {
    const pem = '-----BEGIN RSA PRIVATE KEY----------END RSA PRIVATE KEY-----';
    assert.equal(detect('pem-private-key', pem).length, 0);
  });
  test('high entropy generic assignment is detected', () => {
    const findings = detect('generic-secret-assignment', 'api_key = "' + R(36) + '"');
    assert.ok(findings.length >= 1);
  });
  test('low entropy assignment is ignored', () => {
    assert.equal(detect('generic-secret-assignment', 'api_key = "aaaaaaaaaaaaaaaa"').length, 0);
  });
  test('placeholder assignment is ignored', () => {
    assert.equal(detect('generic-secret-assignment', 'api_key = "YOUR_API_KEY"').length, 0);
  });
  test('generic entropy detector reports values next to assignments', () => {
    const findings = detect('high-entropy-generic', 'secret="' + R(36) + '"');
    assert.equal(findings.length, 1);
  });
  test('generic assignment ignores values that are references or expressions', () => {
    const lines = [
      `const token = ${R(18)}();`,
      `const token = process.env.API_TOKEN;`,
      `const token = config.secretValue;`,
      `const password = request[passwordValue];`,
      `const token = decodeURIComponent(urlPassword, encoding);`,
      `const password = request[config.passwordKey + suffix];`,
      `const token = CancellationToken::new();`,
      `const password = (proxy.auth.username || '') + ':';`,
      `authenticate(username, password=self.sensitive_password);`,
    ];
    for (const line of lines) assert.deepEqual(detect('generic-secret-assignment', line, 'app.js'), [], line);
  });
  test('generic assignment keeps a quoted dotted literal', () => {
    const value = `${R(12)}.${R(12)}.${R(12)}`;
    assert.equal(detect('generic-secret-assignment', `api_key = "${value}"`).length, 1);
  });
  test('generic assignment ignores names that only contain a secret word', () => {
    const value = R(36);
    for (const key of ['author', 'authority', 'tokenize', 'unauthorized', 'secretary', 'cancelToken', 'cancellationToken']) {
      assert.deepEqual(detect('generic-secret-assignment', `${key} = "${value}"`), [], key);
    }
  });
  test('generic assignment ignores prose continuations, scope paths and replacement markers', () => {
    const rustVariant = `Token::${'Variant' + R(18)} => 1,`;
    const prose = '- Encrypt a file with a prompt for the password:\n\n`ansible-vault create {{path/to/file}}`';
    const replacement = '<replace token="$next-version$" value="1.0" />';
    for (const line of [rustVariant, prose, replacement]) {
      assert.deepEqual(detect('generic-secret-assignment', line), [], line);
    }
    assert.equal(detect('generic-secret-assignment', `DB_PASSWORD=${'$MyPass' + '123xK$'}`).length, 1, 'dollar signs around a password');
  });
  test('generic assignment accepts common secret names from env examples', () => {
    const names = [
      'SECRET', 'SECRET_KEY', 'SECRET_VALUE', 'STRIPE_SECRET_KEY', 'DJANGO_SECRET_KEY',
      'JWT_SECRET_KEY', 'NEXTAUTH_SECRET', 'AUTH0_CLIENT_SECRET', 'CLIENT_SECRET', 'APP_SECRET',
      'SESSION_SECRET', 'SESSION_SECRET_1', 'MY_SECRET_KEY', 'API_SECRET_KEY', 'GITHUB_TOKEN',
      'GH_TOKEN', 'API_TOKEN', 'API_TOKEN_PROD', 'TOKEN_VALUE', 'ACCESS_TOKEN',
      'REFRESH_TOKEN', 'AUTH_TOKEN', 'SESSION_TOKEN', 'CSRF_TOKEN', 'XSRF_TOKEN',
      'SLACK_BOT_TOKEN', 'DISCORD_TOKEN', 'TELEGRAM_BOT_TOKEN', 'AUTH', 'AUTH_KEY',
      'AUTH_PASS', 'BASIC_AUTH', 'OAUTH_TOKEN', 'OAUTH_CLIENT_SECRET', 'PASSWORD',
      'DB_PASSWORD', 'DATABASE_PASSWORD', 'REDIS_PASSWORD', 'ADMIN_PASSWORD', 'PASSWD',
      'DB_PASSWD', 'API_KEY', 'OPENAI_API_KEY', 'SENDGRID_API_KEY', 'AWS_ACCESS_KEY',
      'PRIVATE_KEY', 'JWT_PRIVATE_KEY', 'AUTHORIZATION', 'AUTHORIZATION_TOKEN', 'AUTHENTICATION',
      'AUTHENTICATION_TOKEN',
    ];
    assert.ok(names.length >= 40);
    const value = R(40);
    for (const name of names) {
      assert.equal(detect('generic-secret-assignment', `${name} = "${value}"`).length, 1, name);
    }
  });
  test('generic assignment accepts compact and plural secret names', () => {
    const names = [
      'dbpassword', 'mysqlpassword', 'userpassword', 'accesstoken', 'authtoken',
      'clientsecret', 'jwtsecret', 'apisecret', 'appsecret', 'secretkey',
      'bottoken', 'refreshtoken', 'githubtoken', 'adminpasswd', 'password1',
      'secret2', 'passwords', 'secrets', 'tokens', 'DBPASSWORD',
      'CLIENTSECRET', 'AUTHTOKEN', 'dbPassword', 'db_password', 'DB-PASSWORD',
      'dbpassword2', 'dbsecrets2', 'apitokens2', 'dbauth1', 'myauthorization2',
      'authkey', 'TS_AUTHKEY', 'secretvalue', 'tokenvalue', 'secretstring', 'authorisation', 'authorpassword', 'authortoken',
      'authorkey', 'author_key', 'tokenizerkey', 'postauthorkey', 'secretarykey', 'authorvalue',
      'authentication3', 'dbapikey9', 'awsaccesskey2', 'sshprivatekey7', 'secretkey4',
    ];
    const value = R(16);
    for (const name of names) {
      assert.equal(detect('generic-secret-assignment', `${name}=${value}`).length, 1, name);
    }
  });
  test('generic assignment accepts quoted object keys', () => {
    const value = R(16);
    const lines = [
      `"dbpassword": "${value}",`,
      `'clientsecret': '${value}',`,
    ];
    for (const line of lines) assert.equal(detect('generic-secret-assignment', line).length, 1, line);
  });
  test('cancel names only suppress token-shaped secret names', () => {
    const value = R(16);
    for (const name of ['cancelToken', 'cancellationToken', 'cancel_token', 'cancelTokens']) {
      assert.deepEqual(detect('generic-secret-assignment', `${name}=${value}`), [], name);
    }
    for (const name of ['cancelled_user_password', 'cancelledUserPassword', 'cancel_secret', 'cancelauth']) {
      assert.equal(detect('generic-secret-assignment', `${name}=${value}`).length, 1, name);
    }
  });
  test('generic assignment rejects ordinary names that only resemble secret names', () => {
    const names = [
      'author', 'authority', 'authorship', 'authorizer', 'authorize', 'authorised',
      'unauthorized', 'tokenize', 'tokenizer', 'tokenization', 'tokenomics', 'authenticated',
      'cancelToken', 'cancellationToken', 'cancelTokenSource', 'requestCancellationToken', 'secretion',
      'secretary', 'secretive', 'postauthor', 'AUTHORS',
    ];
    assert.ok(names.length >= 15);
    const value = R(40);
    for (const name of names) {
      assert.deepEqual(detect('generic-secret-assignment', `${name} = "${value}"`), [], name);
    }
  });
  test('only program code can hold a reference in place of a value', () => {
    const lines = ['DB_PASSWORD=config.secretValue', `password: ${'Tr0ub' + '4dor(3xYz'}`, `export API_TOKEN=${'hunter' + '[2]Xy9z'}`];
    for (const line of lines) {
      for (const path of [null, '.env', '.env.local', 'app.properties', '.npmrc', 'deploy.yml', 'start.sh', 'Dockerfile', 'notes.md', 'conf.d/app']) {
        assert.equal(detect('generic-secret-assignment', line, path).length, 1, `${path}: ${line}`);
      }
      for (const path of ['app.js', 'lib/App.TSX', 'a.py', 'main.go', 'x.rs', '_mixins.scss', 'Page.astro']) {
        assert.deepEqual(detect('generic-secret-assignment', line, path), [], `${path}: ${line}`);
      }
    }
  });
  test('scanPath and scanDiff tell the detector the name of the file', () => {
    const root = mkdtempSync(join(tmpdir(), 'secretsweep-value-file-'));
    const line = 'DB_PASSWORD=config.secretValue';
    try {
      writeFileSync(join(root, 'app.js'), line + '\n');
      writeFileSync(join(root, '.env'), line + '\n');
      assert.deepEqual(scanPath(root).findings.map((f) => f.file), ['.env']);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
    const diff = (file) => `--- a/${file}\n+++ b/${file}\n@@ -0,0 +1 @@\n+${line}\n`;
    assert.equal(scanDiff(diff('.env')).length, 1);
    assert.equal(scanDiff(diff('app.js')).length, 0);
  });
  test('generic assignment keeps bracketed and dotted secret values', () => {
    const bracketed = 'Xk9' + '(vQ2' + ']mz';
    const leadingBracket = '(aB3' + 'x9Q' + ']mz';
    const discordLike = `${R(18)}.${R(6)}.${R(27)}`;
    const sendgridLike = `SG.${R(20)}.${R(24)}`;
    const lines = [
      `DB_PASSWORD=${bracketed}`,
      `DB_PASSWORD=${leadingBracket}`,
      `DISCORD_TOKEN=${discordLike}`,
      `SENDGRID_API_KEY=${sendgridLike}`,
    ];
    for (const line of lines) assert.equal(detect('generic-secret-assignment', line).length, 1, line);
  });
  test('a value alone on the next line counts, a sentence that goes on does not', () => {
    const value = R(18);
    for (const text of [`password:\n  ${value}\n`, `db:\n  password:\r\n    ${value}`, `PASSWORD=\n${value}`, `password:\n  ${value} # the test account\n`]) {
      for (const path of [null, 'app.yml', '.env', 'notes.md']) {
        assert.equal(detect('generic-secret-assignment', text, path).length, 1, `${path}: ${text}`);
      }
    }
    assert.deepEqual(detect('generic-secret-assignment', `password:\n  ${value} and more text\n`, 'notes.md'), []);
    assert.deepEqual(detect('generic-secret-assignment', `password:\n\n${value}\n`, 'notes.md'), []);
    assert.deepEqual(detect('generic-secret-assignment', `password:\n  ${value}\n`, 'app.ts'), []);
  });
  test('generic assignment allows a line break before a quoted value', () => {
    const value = R(40);
    const lines = [
      `const apiToken =
  "${value}";`,
      `apiToken:
  "${value}"`,
    ];
    for (const line of lines) assert.equal(detect('generic-secret-assignment', line).length, 1, line);
  });
  test('generic assignment keeps real secret key names', () => {
    const value = R(36);
    for (const key of ['token', 'accessToken', 'clientSecret', 'secretKey', 'auth', 'authorization', 'password', 'apiKey']) {
      assert.equal(detect('generic-secret-assignment', `${key} = "${value}"`).length, 1, key);
    }
  });
  test('checksums of lock files and pages are not tokens', () => {
    const lines = [
      `"integrity": "sha512-${R(86)}==",`,
      `integrity sha512-${R(86)}==`,
      `resolution: {integrity: sha512-${R(86)}==}`,
      `<script integrity="sha384-${R(64)}" src="/a.js">`,
      `hash = "sha256-${R(43)}=";`,
      `"integrity": "sha1-${R(27)}=",`,
      `github.com/a/b v1.0.0 h1:${R(43)}=`,
    ];
    for (const line of lines) assert.deepEqual(detect('high-entropy-generic', line), [], line);
  });
  test('something else behind the name of a hash is still reported', () => {
    const lines = [`"sha512-${R(40)}"`, `"sha512-${R(90)}"`, `"sha256-${R(43)}"`, `"h1:${R(40)}"`, `"${R(43)}="`];
    for (const line of lines) assert.equal(detect('high-entropy-generic', line).length, 1, line);
  });
  test('embedded base64 binary data is not a token', () => {
    const pngHead = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d]),
      Buffer.from('IHDR'),
      Buffer.alloc(64, 1),
    ]).toString('base64');
    const fontHead = Buffer.concat([Buffer.from('wOF2'), Buffer.alloc(64, 1)]).toString('base64');
    const lines = [
      `"image/png": "${pngHead}${R(360)}"`,
      `src: url("data:font/woff2;base64,${fontHead}${R(360)}") format("woff2")`,
    ];
    for (const line of lines) assert.deepEqual(detect('high-entropy-generic', line), [], line);
  });
  test('npm package names used as keys are not tokens', () => {
    const lower = (n) => Array.from({ length: n }, (_, i) => 'abcdefghijklmnopqrstuvwxyz0123456789'[(i * 11 + 5) % 36]).join('');
    const scope = lower(18);
    const name = lower(36);
    for (const line of [`"node_modules/@${scope}/${name}": {`, `"node_modules/${name}": {`]) {
      assert.deepEqual(detect('high-entropy-generic', line), [], line);
    }
    const files = {
      'package.json': `"${name}": "^1.0.0",`,
      'web/package-lock.json': `"@${scope}/${name}": "1.0.0",`,
      'pnpm-lock.yaml': `  '@${scope}/${name}@7.1.0':`,
    };
    for (const [path, line] of Object.entries(files)) assert.deepEqual(detect('high-entropy-generic', line, path), [], path);
    // Any other list can have tokens as its keys.
    for (const line of [`"${name}": { "user": 1 }`, `"${name}": "alice"`, `"${name}": "1.0.0"`, `"${name}": "latest"`]) {
      assert.equal(detect('high-entropy-generic', line, 'users.json').length, 1, line);
    }
  });
  test('detection is case sensitive for provider prefixes', () => {
    assert.equal(detect('github-pat', 'GHP_' + A(36)).length, 0);
  });
});

describe('detector output safety', () => {
  test('findings never include the raw value', () => {
    const value = 'ghp_' + A(36);
    const finding = detect('github-pat', value)[0];
    assert.ok(!JSON.stringify(finding).includes(value));
  });
  test('findings include a sha256 fingerprint', () => {
    const finding = detect('github-pat', 'ghp_' + A(36))[0];
    assert.match(finding.fingerprint, /^[0-9a-f]{64}$/);
  });
  test('findings include line and column', () => {
    const finding = detect('github-pat', '\n\n  ghp_' + A(36))[0];
    assert.equal(finding.line, 3);
    assert.ok(finding.column >= 3);
  });
  test('capture-group findings point at the secret value', () => {
    const value = R(40);
    const text = `aws_secret_access_key = "${value}"`;
    const finding = detect('aws-secret-access-key', text)[0];
    assert.equal(finding.column, text.indexOf(value) + 1);
  });
  test('multiple tokens are found in one text', () => {
    const value = 'ghp_' + A(36);
    assert.equal(detect('github-pat', `${value}\n${value}`).length, 2);
  });
});
