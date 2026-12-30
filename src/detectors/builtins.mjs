// Built-in detectors. All patterns are bounded, character-class based and
// validated by ensureLinear() at registration time. Detector values never
// leave the process in reports: only a masked preview and a SHA-256 fingerprint
// are emitted by the finder.

import { createPatternDetector, registerDetector } from './registry.mjs';
import { shannonEntropy, isPlaceholder } from '../util.mjs';

const high = 'high';
const critical = 'critical';
const medium = 'medium';

createPatternDetector({
  id: 'aws-access-key-id', provider: 'AWS', name: 'AWS access key ID', severity: high,
  pattern: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
});

createPatternDetector({
  id: 'aws-secret-access-key', provider: 'AWS', name: 'AWS secret access key', severity: critical,
  pattern: /\baws_secret_access_key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?/gi,
  value: (m) => m[1],
});

createPatternDetector({
  id: 'github-pat', provider: 'GitHub', name: 'GitHub classic personal access token', severity: high,
  pattern: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g,
});

createPatternDetector({
  id: 'github-fine-grained-pat', provider: 'GitHub', name: 'GitHub fine-grained personal access token', severity: high,
  pattern: /\bgithub_pat_[A-Za-z0-9_]{40,255}\b/g,
});

createPatternDetector({
  id: 'gitlab-pat', provider: 'GitLab', name: 'GitLab personal access token', severity: high,
  pattern: /\bglpat-[A-Za-z0-9_-]{20}(?![A-Za-z0-9_-])/g,
});

createPatternDetector({
  id: 'github-oauth-token', provider: 'GitHub', name: 'GitHub OAuth token', severity: high,
  pattern: /\bgho_[A-Za-z0-9]{36}\b/g,
});

createPatternDetector({
  id: 'stripe-secret-key', provider: 'Stripe', name: 'Stripe secret key', severity: critical,
  pattern: /\bsk_(?:live|test)_[A-Za-z0-9]{16,40}\b/g,
});

createPatternDetector({
  id: 'stripe-restricted-key', provider: 'Stripe', name: 'Stripe restricted key', severity: high,
  pattern: /\brk_(?:live|test)_[A-Za-z0-9]{16,40}\b/g,
});

createPatternDetector({
  id: 'stripe-publishable-key', provider: 'Stripe', name: 'Stripe publishable key', severity: medium,
  pattern: /\bpk_(?:live|test)_[A-Za-z0-9]{16,40}\b/g,
});

createPatternDetector({
  id: 'slack-webhook', provider: 'Slack', name: 'Slack incoming webhook URL', severity: high,
  pattern: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,}/g,
});

createPatternDetector({
  id: 'slack-token', provider: 'Slack', name: 'Slack bot or user token', severity: high,
  pattern: /\bxox[baprs]-[A-Za-z0-9-]{10,48}\b/g,
});

createPatternDetector({
  id: 'google-api-key', provider: 'Google', name: 'Google API key', severity: high,
  pattern: /\bAIza[A-Za-z0-9_-]{35}\b/g,
});

createPatternDetector({
  id: 'google-oauth-client-secret', provider: 'Google', name: 'Google OAuth client secret', severity: high,
  pattern: /\bGOCSPX-[A-Za-z0-9_-]{20,}\b/g,
});

createPatternDetector({
  id: 'google-refresh-token', provider: 'Google', name: 'Google OAuth refresh token', severity: high,
  pattern: /\b1\/\/0[A-Za-z0-9_-]{30,}\b/g,
});

createPatternDetector({
  id: 'openai-api-key', provider: 'OpenAI', name: 'OpenAI API key', severity: critical,
  pattern: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
});

createPatternDetector({
  id: 'anthropic-api-key', provider: 'Anthropic', name: 'Anthropic API key', severity: critical,
  pattern: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
});

createPatternDetector({
  id: 'digitalocean-pat', provider: 'DigitalOcean', name: 'DigitalOcean personal access token', severity: high,
  pattern: /\bdop_v1_[0-9a-f]{64}\b/g,
});

createPatternDetector({
  id: 'huggingface-token', provider: 'Hugging Face', name: 'Hugging Face access token', severity: high,
  pattern: /\bhf_[A-Za-z0-9]{30,}\b/g,
});

createPatternDetector({
  id: 'npm-token', provider: 'npm', name: 'npm access token', severity: high,
  pattern: /\bnpm_[A-Za-z0-9]{36}\b/g,
});

createPatternDetector({
  id: 'pypi-token', provider: 'PyPI', name: 'PyPI API token', severity: high,
  pattern: /\bpypi-[A-Za-z0-9_-]{40,}\b/g,
});

createPatternDetector({
  id: 'docker-token', provider: 'Docker', name: 'Docker Hub personal access token', severity: high,
  pattern: /\bdckr_pat_[A-Za-z0-9_-]{20,}\b/g,
});

createPatternDetector({
  id: 'twilio-api-key', provider: 'Twilio', name: 'Twilio API key', severity: high,
  pattern: /\bSK[0-9a-f]{32}\b/g,
});

createPatternDetector({
  id: 'sendgrid-api-key', provider: 'SendGrid', name: 'SendGrid API key', severity: high,
  pattern: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g,
});

createPatternDetector({
  id: 'discord-bot-token', provider: 'Discord', name: 'Discord bot token', severity: high,
  pattern: /\b[A-Za-z0-9_-]{23,28}\.[A-Za-z0-9_-]{6,7}\.[A-Za-z0-9_-]{27,}\b/g,
});

createPatternDetector({
  id: 'telegram-bot-token', provider: 'Telegram', name: 'Telegram bot token', severity: high,
  pattern: /\b\d{8,12}:[A-Za-z0-9_-]{30,}\b/g,
});

createPatternDetector({
  id: 'mailgun-api-key', provider: 'Mailgun', name: 'Mailgun API key', severity: high,
  pattern: /\bkey-[0-9a-fA-F]{32}\b/g,
});

createPatternDetector({
  id: 'mailchimp-api-key', provider: 'Mailchimp', name: 'Mailchimp API key', severity: high,
  pattern: /\b[0-9a-f]{32}-us[0-9]{1,2}\b/g,
});

createPatternDetector({
  id: 'square-access-token', provider: 'Square', name: 'Square access token', severity: high,
  pattern: /\bsq0atp-[A-Za-z0-9_-]{20,}\b/g,
});

createPatternDetector({
  id: 'datadog-api-key', provider: 'Datadog', name: 'Datadog API key', severity: high,
  pattern: /\b(?:dd|datadog)[A-Za-z0-9]{0,8}[:=]\s*["']?([0-9a-f]{32})["']?/gi,
  value: (m) => m[1],
});

createPatternDetector({
  id: 'new-relic-license-key', provider: 'New Relic', name: 'New Relic license key', severity: high,
  pattern: /\b(?:new_relic|newrelic|license_key)\s*[:=]\s*["']?([A-Za-z0-9]{32,40})["']?/gi,
  value: (m) => m[1],
});

createPatternDetector({
  id: 'sonarqube-token', provider: 'SonarQube', name: 'SonarQube user token', severity: high,
  pattern: /\bsqu_[A-Za-z0-9]{40}\b/g,
});

createPatternDetector({
  id: 'db-uri-password', provider: 'Database', name: 'Database URI with password', severity: high,
  pattern: /\b([a-z][a-z0-9+.-]{0,31}):\/\/([^:\s/@]{1,128}):([^@\s/]{3,512})@/gi,
  value: (m) => m[3],
});

// Running this pattern over the whole text rescans the rest of a long run from
// every "eyJ" in it. Reading each run of token characters once stays linear.
registerDetector({
  id: 'jwt-in-config', provider: 'JWT', name: 'JSON Web Token in configuration', severity: medium,
  pattern: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
  check(text) {
    const hits = [];
    const runs = /[A-Za-z0-9_-]+/g;
    let header = null;
    let payload = null;
    let run;
    while ((run = runs.exec(text)) !== null) {
      const joined = payload !== null && text[run.index - 1] === '.' &&
        payload.index + payload[0].length === run.index - 1;
      if (!joined) {
        header = null;
        payload = run;
        continue;
      }
      if (header !== null && payload[0].length >= 8) {
        const start = header[0].search(/\beyJ[A-Za-z0-9_-]{8,}$/);
        const signature = start === -1 ? null : /^[A-Za-z0-9_-]{8,}\b/.exec(run[0]);
        if (signature !== null) {
          const index = header.index + start;
          hits.push({ value: text.slice(index, run.index + signature[0].length), index });
          header = null;
          payload = null;
          continue;
        }
      }
      header = payload;
      payload = run;
    }
    return hits;
  },
});

// PEM private keys need a bounded body scan. indexOf is linear and avoids a
// potentially backtracking lazy repeat over large files.
registerDetector({
  id: 'pem-private-key', provider: 'PEM', name: 'PEM encoded private key', severity: critical,
  pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----[\s\S]{1,20000}?-----END/g,
  check(text) {
    const hits = [];
    // Each pair is (begin marker, matching end marker). End positions are
    // gathered once per marker type so a flood of unterminated BEGIN markers
    // cannot force repeated scans of the remaining input.
    const pairs = [
      ['-----BEGIN PRIVATE KEY-----', '-----END PRIVATE KEY-----'],
      ['-----BEGIN RSA PRIVATE KEY-----', '-----END RSA PRIVATE KEY-----'],
      ['-----BEGIN EC PRIVATE KEY-----', '-----END EC PRIVATE KEY-----'],
      ['-----BEGIN DSA PRIVATE KEY-----', '-----END DSA PRIVATE KEY-----'],
      ['-----BEGIN OPENSSH PRIVATE KEY-----', '-----END OPENSSH PRIVATE KEY-----'],
      ['-----BEGIN ENCRYPTED PRIVATE KEY-----', '-----END ENCRYPTED PRIVATE KEY-----'],
    ];
    const endPositions = pairs.map((pair) => {
      const positions = [];
      let at = 0;
      while ((at = text.indexOf(pair[1], at)) !== -1) {
        positions.push(at);
        at += pair[1].length;
      }
      return positions;
    });
    const endPointers = pairs.map(() => 0);
    const pairByBegin = new Map(pairs.map((pair, index) => [pair[0], index]));
    const beginPattern = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g;
    let cursor = 0;
    let match;
    while ((match = beginPattern.exec(text)) !== null) {
      const begin = match.index;
      if (begin < cursor) continue;
      const pairIndex = pairByBegin.get(match[0]);
      const pair = pairs[pairIndex];
      const bodyStart = begin + pair[0].length;
      const positions = endPositions[pairIndex];
      let pointer = endPointers[pairIndex];
      while (pointer < positions.length && positions[pointer] < bodyStart) pointer++;
      endPointers[pairIndex] = pointer;
      if (pointer >= positions.length) continue;
      const end = positions[pointer];
      const bodyLength = end - bodyStart;
      if (bodyLength < 1 || bodyLength > 20000) continue;
      const value = text.slice(begin, end + pair[1].length);
      hits.push({ value, index: begin });
      cursor = end + pair[1].length;
    }
    return hits;
  },
});

const ASSIGNMENT_PATTERN = /([A-Za-z0-9_.-]{0,40}(?:secret|token|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|auth)[A-Za-z0-9_.-]{0,40})\s*[:=]\s*["']?([^\s"',;]{8,200})["']?/gi;

registerDetector({
  id: 'generic-secret-assignment', provider: 'Generic', name: 'High-entropy secret assignment', severity: medium,
  pattern: ASSIGNMENT_PATTERN,
  check(text) {
    const hits = [];
    const re = new RegExp(ASSIGNMENT_PATTERN.source, 'gi');
    let match;
    while ((match = re.exec(text)) !== null) {
      const value = match[2];
      if (!value) continue;
      if (shannonEntropy(value) < 3.2) continue;
      hits.push({ value, index: match.index + match[0].indexOf(value) });
    }
    return hits;
  },
});

const WORD_RE = /[A-Za-z0-9+/_-]{32,200}/g;

// Checksums that every lock file and many pages are full of: "sha512-..." of npm, yarn, pnpm, bun, Nix and the
// integrity attribute in HTML, and "h1:..." in go.sum. Only the exact length of such a hash counts.
const CHECKSUM_RE = /^(?:(?:sha1-[A-Za-z0-9+/]{27}|sha256-[A-Za-z0-9+/]{43}|h1:[A-Za-z0-9+/]{43})=|sha384-[A-Za-z0-9+/]{64}|sha512-[A-Za-z0-9+/]{86}==)(?![A-Za-z0-9+/=_-])/;

function isChecksum(text, index) {
  const start = text.startsWith('h1:', index - 3) ? index - 3 : index;
  return CHECKSUM_RE.test(text.slice(start, start + 100));
}

registerDetector({
  id: 'high-entropy-generic', provider: 'Generic', name: 'High-entropy unlabelled token', severity: medium,
  pattern: WORD_RE,
  check(text) {
    const hits = [];
    const re = new RegExp(WORD_RE.source, 'g');
    let match;
    while ((match = re.exec(text)) !== null) {
      const value = match[0];
      if (shannonEntropy(value) < 4.3) continue;
      const before = text.slice(Math.max(0, match.index - 24), match.index);
      const after = text.slice(match.index + value.length, match.index + value.length + 2);
      const assigned = /(?:["'=:]|^)\s*$/.test(before) || /^["']/.test(after);
      if (!assigned || isChecksum(text, match.index)) continue;
      hits.push({ value, index: match.index });
    }
    return hits;
  },
});
