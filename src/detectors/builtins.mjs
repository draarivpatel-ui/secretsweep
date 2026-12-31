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

// Classic: 20 characters. Routable: a payload of 27 to 300, a dot, often a
// two character version and a dot, then length and checksum in 9 characters.
// https://handbook.gitlab.com/handbook/engineering/architecture/design-documents/cells/routable_tokens/
// Other scanners, such as gitleaks, also know the form without a version.
// The routable forms come first, so the whole token is hidden.
createPatternDetector({
  id: 'gitlab-pat', provider: 'GitLab', name: 'GitLab personal access token', severity: high,
  pattern: /\bglpat-(?:[A-Za-z0-9_-]{27,300}\.[0-9a-z]{2}\.[0-9a-z]{9}|[A-Za-z0-9_-]{27,300}\.[0-9a-z]{9}|[A-Za-z0-9_-]{20})(?![A-Za-z0-9_-])/g,
});

createPatternDetector({
  id: 'gitlab-deploy-token', provider: 'GitLab', name: 'GitLab deploy token', severity: high,
  pattern: /\b(?:[A-Za-z0-9]{1,20}-)?gldt-(?:[A-Za-z0-9_-]{27,300}\.[0-9a-z]{2}\.[0-9a-z]{9}|[A-Za-z0-9_-]{20})(?![A-Za-z0-9_-])/g,
});

createPatternDetector({
  id: 'gitlab-runner-auth-token', provider: 'GitLab', name: 'GitLab runner authentication token', severity: high,
  pattern: /\b(?:[A-Za-z0-9]{1,20}-)?glrtr?-(?:[A-Za-z0-9_-]{27,300}\.[0-9a-z]{2}\.[0-9a-z]{9}|(?:t[1-3]_)?[A-Za-z0-9_-]{20})(?![A-Za-z0-9_-])/g,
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

function isDocumentationHost(host) {
  const normalized = String(host).toLowerCase().replace(/\.$/, '');
  return normalized === 'example' || normalized.endsWith('.example') ||
    normalized === 'example.com' || normalized.endsWith('.example.com') ||
    normalized === 'example.org' || normalized.endsWith('.example.org') ||
    normalized === 'example.net' || normalized.endsWith('.example.net');
}

createPatternDetector({
  id: 'db-uri-password', provider: 'Database', name: 'Database URI with password', severity: high,
  pattern: /\b([a-z][a-z0-9+.-]{0,31}):\/\/([^:\s/@]{1,128}):([^@\s/]{3,512})@([A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)/gi,
  value: (m) => (isDocumentationHost(m[4]) ? null : m[3]),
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

const ASSIGNMENT_PATTERN = /["']?([A-Za-z0-9_.-]{0,40}(?:secret|token|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|auth)[A-Za-z0-9_.-]{0,40})["']?[ \t]*[:=](\s*)(["']?)([^\s"',;]{8,200})["']?/gi;

function keyWords(key) {
  return String(key)
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .filter(Boolean)
    .map((word) => word.toLowerCase());
}

// Every other name with a secret word in it counts, however it is written.
const STRONG_KEY_RE = /password|passwd|apikey|accesskey|privatekey|secretkey/;
const ORDINARY_END_RE = /(?:(?:un)?author(?:ity|ities|itative|ship|s|i[sz]e[drs]?|i[sz]ing)?|authenticat(?:e[ds]?|ors?|ing)|tokeni[sz](?:e[drs]?|ing|ation)|tokenomics|secret(?:ary|aries|ions?|ive))$/;

function isSecretKeyName(key) {
  const words = keyWords(key);
  const joined = words.join('');
  if (STRONG_KEY_RE.test(joined) || /keys?\d*$/.test(joined)) return true;
  const rest = words.map((word) => word.replace(ORDINARY_END_RE, '')).join(' ');
  if (/secret|auth/.test(rest)) return true;
  return rest.includes('token') && !words.some((word) => word.startsWith('cancel'));
}

const DOTTED_NAME_RE = /^[A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+$/;
const CODE_START_RE = /^([A-Za-z_$][A-Za-z0-9_$]*(?:(?:\.|::)[A-Za-z_$][A-Za-z0-9_$]*)*)[(\[]/;
const PARENTHESIZED_CODE_START_RE = /^\(([A-Za-z_$][A-Za-z0-9_$]*(?:(?:\.|::)[A-Za-z_$][A-Za-z0-9_$]*)*)/;

function looksLikeWordList(value) {
  return value.split('.').every((part) => part.length < 8 || !/[A-Za-z]/.test(part) || !/\d/.test(part));
}

function looksLikeCodeIdentifier(name) {
  return (name.match(/[A-Za-z]/g) || []).length >= 3;
}

function isRuntimeReference(value) {
  const codeStart = CODE_START_RE.exec(value);
  if (codeStart) return looksLikeCodeIdentifier(codeStart[1]);
  const parenthesized = PARENTHESIZED_CODE_START_RE.exec(value);
  if (parenthesized && (parenthesized[1].includes('.') || parenthesized[1].includes('::'))) {
    return looksLikeCodeIdentifier(parenthesized[1]);
  }
  if (DOTTED_NAME_RE.test(value) && looksLikeWordList(value)) return true;
  const withoutClosing = value.replace(/[)\]]+$/, '');
  return withoutClosing !== value && DOTTED_NAME_RE.test(withoutClosing) && looksLikeWordList(withoutClosing);
}

// Only in program code can an unquoted value be a variable or a call. Anywhere
// else, or when the file is not known, it is a value.
const CODE_FILE_RE = /\.(?:[cm]?[jt]sx?|vue|svelte|astro|css|s[ac]ss|less|pyi?|ipynb|go|rs|java|kts?|scala|groovy|cs|vb|swift|mm?|cc?|cpp|cxx|hh?|hpp|rb|php|p[lm]|lua|r|jl|dart|exs?|erl|hs|ml|clj|zig|nim)$/i;

function isReplacementMarker(value) {
  return /^\$[A-Za-z]+(?:[._-][A-Za-z]+)+\$$/.test(value) || /^\$\{[A-Za-z][A-Za-z0-9._-]*\}$/.test(value);
}

registerDetector({
  id: 'generic-secret-assignment', provider: 'Generic', name: 'High-entropy secret assignment', severity: medium,
  pattern: ASSIGNMENT_PATTERN,
  check(text, context = {}) {
    const hits = [];
    const re = new RegExp(ASSIGNMENT_PATTERN.source, 'gi');
    const inCode = CODE_FILE_RE.test(context.path || '');
    let match;
    while ((match = re.exec(text)) !== null) {
      const key = match[1];
      const gap = match[2];
      const quote = match[3];
      const value = match[4];
      const afterKey = match[0].slice(match[0].indexOf(key) + key.length);
      if (!value || !isSecretKeyName(key) || afterKey.startsWith('::') || isReplacementMarker(value)) continue;
      // Without quotes a value on the next line has to stand there alone, or before a comment: after a sentence comes more text.
      if (!quote && gap.includes('\n') && (inCode || !/^[ \t]*\r?\n[ \t]*$/.test(gap) ||
        !/^[ \t]*(?:\r?\n|$|[ \t]#)/.test(text.slice(re.lastIndex, re.lastIndex + 100)))) continue;
      if (shannonEntropy(value) < 3.2) continue;
      const quoted = quote === '"' || quote === "'";
      if (!quoted && inCode && isRuntimeReference(value)) continue;
      const hit = { value, index: match.index + match[0].lastIndexOf(value) };
      // Up to 1.1.0 only the other generic detector saw a value behind a quoted key.
      if (/^["']/.test(afterKey)) hit.oldName = 'high-entropy-generic';
      hits.push(hit);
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

function bytesStart(bytes, expected, offset = 0) {
  if (bytes.length < offset + expected.length) return false;
  return expected.every((byte, index) => bytes[offset + index] === byte);
}

function asciiAt(bytes, offset, text) {
  if (bytes.length < offset + text.length) return false;
  for (let index = 0; index < text.length; index++) {
    if (bytes[offset + index] !== text.charCodeAt(index)) return false;
  }
  return true;
}

function hasBinaryMagic(value) {
  const bytes = Buffer.from(value.slice(0, 64), 'base64');
  if (bytesStart(bytes, [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) && asciiAt(bytes, 12, 'IHDR')) return true;
  if (bytesStart(bytes, [0xff, 0xd8, 0xff])) return true;
  if (asciiAt(bytes, 0, 'GIF87a') || asciiAt(bytes, 0, 'GIF89a')) return true;
  if (asciiAt(bytes, 0, 'RIFF') && asciiAt(bytes, 8, 'WEBP')) return true;
  if (asciiAt(bytes, 0, 'wOFF') || asciiAt(bytes, 0, 'wOF2')) return true;
  if (asciiAt(bytes, 0, '%PDF-')) return true;
  return bytesStart(bytes, [0x50, 0x4b, 0x03, 0x04]);
}

function isEmbeddedBinaryData(value) {
  return hasBinaryMagic(value);
}

const BASE64_RUN_CHARS = new Set('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-');
const EMBEDDED_DATA_START = /(?:base64,|"image\/(?:png|jpe?g|gif|webp)"\s*:\s*")/gi;

function embeddedBinarySpans(text) {
  const spans = [];
  const re = new RegExp(EMBEDDED_DATA_START.source, 'gi');
  let match;
  while ((match = re.exec(text)) !== null) {
    const start = re.lastIndex;
    let end = start;
    while (end < text.length && BASE64_RUN_CHARS.has(text[end])) end++;
    if (end - start >= 32 && hasBinaryMagic(text.slice(start, start + 64))) spans.push([start, end]);
    if (end > start) re.lastIndex = end;
  }
  return spans;
}

const NPM_PACKAGE_PATH_RE = /^(?:node_modules\/)?[a-z0-9][a-z0-9._-]*(?:\/[a-z0-9][a-z0-9._-]*)*$/;

// Elsewhere a list can have tokens as its keys.
const DEPENDENCY_FILE_RE = /(?:^|[\\/])(?:package(?:-lock)?\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/i;

function isNpmPackageKey(text, index, value, path) {
  if (!NPM_PACKAGE_PATH_RE.test(value)) return false;
  if (!/^(?:@[^"'\s]{0,80})?["']?:/.test(text.slice(index + value.length, index + value.length + 84))) return false;
  const before = text.slice(Math.max(0, index - 15), index);
  return DEPENDENCY_FILE_RE.test(path || '') || before.endsWith('"node_modules/@') ||
    (before.endsWith('"') && value.startsWith('node_modules/'));
}

registerDetector({
  id: 'high-entropy-generic', provider: 'Generic', name: 'High-entropy unlabelled token', severity: medium,
  pattern: WORD_RE,
  check(text, context = {}) {
    const hits = [];
    const re = new RegExp(WORD_RE.source, 'g');
    const binarySpans = embeddedBinarySpans(text);
    let binarySpanIndex = 0;
    let match;
    while ((match = re.exec(text)) !== null) {
      const value = match[0];
      if (shannonEntropy(value) < 4.3) continue;
      const before = text.slice(Math.max(0, match.index - 24), match.index);
      const after = text.slice(match.index + value.length, match.index + value.length + 2);
      const assigned = /(?:["'=:]|^)\s*$/.test(before) || /^["']/.test(after);
      while (binarySpanIndex < binarySpans.length && match.index >= binarySpans[binarySpanIndex][1]) binarySpanIndex++;
      const inBinarySpan = binarySpanIndex < binarySpans.length &&
        match.index >= binarySpans[binarySpanIndex][0] && match.index < binarySpans[binarySpanIndex][1];
      if (!assigned || isChecksum(text, match.index) || isEmbeddedBinaryData(value) || inBinarySpan ||
        isNpmPackageKey(text, match.index, value, context.path)) continue;
      hits.push({ value, index: match.index });
    }
    return hits;
  },
});
