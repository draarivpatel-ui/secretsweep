// secretsweep utilities: deterministic fingerprinting, safe masking, entropy,
// placeholder detection and a small lint that keeps detector patterns linear.

import { createHash } from 'node:crypto';

export const VERSION = '1.0.0';

export function fingerprint(value) {
  return createHash('sha256').update(String(value), 'utf8').digest('hex');
}

export function maskValue(value) {
  const text = String(value);
  if (text.length <= 16) return '*'.repeat(text.length);
  if (text.length < 32) {
    return text.slice(0, 2) + '*'.repeat(Math.min(12, text.length - 4)) + text.slice(-2);
  }
  return text.slice(0, 4) + '*'.repeat(Math.min(12, text.length - 8)) + text.slice(-4);
}

export function shannonEntropy(value) {
  const text = String(value);
  if (text.length === 0) return 0;
  const counts = new Map();
  for (const char of text) counts.set(char, (counts.get(char) || 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / text.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

const PLACEHOLDER_WORDS = [
  'example', 'sample', 'placeholder', 'changeme', 'change_me', 'change-me',
  'yourapikey', 'yourapitoken', 'yourkey', 'yourtoken', 'yoursecret',
  'apikey', 'apitoken', 'accesskey', 'secretkey', 'dummy', 'fake', 'test',
  'testing', 'redacted', 'replace', 'replaceme', 'insert', 'here', 'none',
  'null', 'undefined', 'todo', 'tbd', 'xxxx', 'yyyy', 'zzzz', 'abcdef',
  'abc123', 'password', 'passwd', 'string', 'value', 'literal', 'notreal',
  'notarealkey', 'sanitized', 'masked', 'hidden', 'foo', 'bar', 'baz', 'qux',
];

function normalized(value) {
  return String(value).toLowerCase().replace(/[^a-z0-9]+/g, '');
}

export function isPlaceholder(value) {
  const text = String(value);
  if (text.length === 0) return true;
  // Long values are treated as real credentials without further scanning.
  // This also keeps assessment strictly linear and cheap on long inputs.
  if (text.length > 256) return false;

  const compact = normalized(text);
  if (compact.length === 0) return true;

  // Repeated single characters and simple sequences carry no information.
  if (/^(.)\1+$/.test(text)) return true;
  if (/^(?:0123456789|1234567890|abcdefghijklmnopqrstuvwxyz)+$/.test(compact)) return true;
  if (/^0+$/.test(compact)) return true;

  // Angle brackets, ellipses and template interpolation are documentation.
  if (/[<>{}]|\.\.\.|${{|\$\(/.test(text)) return true;

  for (const word of PLACEHOLDER_WORDS) {
    if (compact === word || compact.startsWith(word + 'key') || compact.endsWith('key' + word)) return true;
    if (compact.startsWith(word) && compact.length - word.length <= 4) return true;
  }

  // A value made only of short dictionary-like words is almost always prose.
  const words = text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
  if (words.length >= 3 && words.every((word) => PLACEHOLDER_WORDS.includes(word))) return true;

  return false;
}

export function positionAt(text, offset) {
  let line = 1;
  let column = 1;
  for (let i = 0; i < offset && i < text.length; i++) {
    if (text[i] === '\n') {
      line++;
      column = 1;
    } else if (text[i] !== '\r') {
      column++;
    }
  }
  return { line, column };
}

const REGEX_WHITESPACE = '\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff';

function isRegexWhitespace(character) {
  return REGEX_WHITESPACE.includes(character);
}

function isLineTerminator(character) {
  return character === '\n' || character === '\r' || character === '\u2028' || character === '\u2029';
}

function hasVariableLengthLookbehind(source) {
  const length = source.length;
  const nextClose = new Array(length + 1).fill(length);
  const nextQuantifier = new Array(length + 1).fill(length);
  let close = length;
  let quantifier = length;
  for (let index = length - 1; index >= 0; index -= 1) {
    const character = source[index];
    if (character === ')') close = index;
    if (character === '+' || character === '*' || character === '{') quantifier = index;
    nextClose[index] = close;
    nextQuantifier[index] = quantifier;
  }
  for (let index = 0; index + 4 <= length; index += 1) {
    if (source.startsWith('(?<=', index) || source.startsWith('(?<!', index)) {
      const bodyStart = index + 4;
      if (nextClose[bodyStart] < length && nextQuantifier[bodyStart] < nextClose[bodyStart]) return true;
    }
  }
  return false;
}

function hasStackedQuantifiers(source) {
  const length = source.length;
  const nextClosingBrace = new Array(length + 1).fill(length);
  const nextNonWhitespace = new Array(length + 1).fill(length);
  let closingBrace = length;
  let nonWhitespace = length;
  for (let index = length - 1; index >= 0; index -= 1) {
    if (source[index] === '}') closingBrace = index;
    if (!isRegexWhitespace(source[index])) nonWhitespace = index;
    nextClosingBrace[index] = closingBrace;
    nextNonWhitespace[index] = nonWhitespace;
  }

  const quantifierEnd = (index) => {
    const character = source[index];
    if (character === '*' || character === '+') return index + 1;
    if (character !== '{') return -1;
    const close = nextClosingBrace[index + 1];
    return close < length ? close + 1 : -1;
  };

  for (let index = 0; index < length; index += 1) {
    const end = quantifierEnd(index);
    if (end === -1) continue;
    const next = nextNonWhitespace[end];
    if (next < length && quantifierEnd(next) !== -1) return true;
  }
  return false;
}

function closeGroupStates(states) {
  if (states[0]) states[2] = true;
  if (states[2]) states[5] = true;
}

function hasRepeatedGroupWithRepeat(source) {
  const AFTER_OPEN = 0;
  const PREFIX_MARK = 1;
  const GROUP_BODY = 2;
  const CLASS_BODY = 3;
  const ESCAPED_CHARACTER = 4;
  const INNER_QUANTIFIER = 5;
  const AFTER_QUANTIFIER = 6;
  const AFTER_CLOSE = 7;
  const STATE_COUNT = 8;
  let active = new Array(STATE_COUNT).fill(false);
  let next = new Array(STATE_COUNT).fill(false);

  for (let index = 0; index < source.length; index += 1) {
    const character = source[index];
    next.fill(false);
    for (let state = 0; state < STATE_COUNT; state += 1) {
      if (!active[state]) continue;
      switch (state) {
        case AFTER_OPEN:
          if (character === '?') next[PREFIX_MARK] = true;
          break;
        case PREFIX_MARK:
          if (character === ':' || character === '=' || character === '!') next[GROUP_BODY] = true;
          break;
        case GROUP_BODY:
          if (character !== '(' && character !== ')') {
            next[GROUP_BODY] = true;
            if (character === '[') next[CLASS_BODY] = true;
            if (character === '\\') next[ESCAPED_CHARACTER] = true;
          }
          break;
        case CLASS_BODY:
          if (character === ']') next[INNER_QUANTIFIER] = true;
          else next[CLASS_BODY] = true;
          break;
        case ESCAPED_CHARACTER:
          if (!isLineTerminator(character)) next[INNER_QUANTIFIER] = true;
          break;
        case INNER_QUANTIFIER:
          if (character === '*' || character === '+') next[AFTER_QUANTIFIER] = true;
          break;
        case AFTER_QUANTIFIER:
          if (character === ')') next[AFTER_CLOSE] = true;
          else if (character !== '(') next[AFTER_QUANTIFIER] = true;
          break;
        case AFTER_CLOSE:
          if (character === '*' || character === '+' || character === '{') return true;
          break;
      }
    }
    if (character === '(') next[AFTER_OPEN] = true;
    closeGroupStates(next);
    const previous = active;
    active = next;
    next = previous;
  }
  return false;
}

function replaceCharacterClasses(source) {
  const length = source.length;
  const nextClosingBracket = new Array(length + 1).fill(length);
  let closingBracket = length;
  for (let index = length - 1; index >= 0; index -= 1) {
    if (source[index] === ']') closingBracket = index;
    nextClosingBracket[index] = closingBracket;
  }

  const output = [];
  let index = 0;
  while (index < length) {
    if (source[index] === '[') {
      const close = nextClosingBracket[index + 1];
      if (close < length) {
        output.push('A');
        index = close + 1;
        continue;
      }
    }
    output.push(source[index]);
    index += 1;
  }
  return output.join('');
}

function replaceEscapeSequences(source) {
  const output = [];
  let index = 0;
  while (index < source.length) {
    if (source[index] === '\\' && index + 1 < source.length && !isLineTerminator(source[index + 1])) {
      output.push('A');
      index += 2;
      continue;
    }
    output.push(source[index]);
    index += 1;
  }
  return output.join('');
}

// Reject detector patterns whose structure could backtrack superlinearly.
// Every shipped pattern uses bounded character classes and no nested repeats.
export function analyzePattern(pattern) {
  let source = pattern instanceof RegExp ? pattern.source : String(pattern);
  const reasons = [];

  if (/\\[1-9]/.test(source)) reasons.push('backreference');
  if (hasVariableLengthLookbehind(source)) reasons.push('variable-length lookbehind');
  if (hasStackedQuantifiers(source)) reasons.push('stacked quantifiers');

  // A group that contains a repeat and is itself repeated is the classic
  // quadratic pattern: ([A-Za-z0-9]+)+. Scan group bodies with a shallow check.
  if (hasRepeatedGroupWithRepeat(source)) reasons.push('repeated group containing a repeat');

  // Strip character classes and escapes before checking for any remaining
  // unbounded repeat that follows an unbounded repeat.
  source = replaceEscapeSequences(replaceCharacterClasses(source));
  if (/(?:A|[)\w])\+[*+]/.test(source)) reasons.push('stacked quantifiers');

  return { safe: reasons.length === 0, reasons: [...new Set(reasons)] };
}

export function ensureLinear(pattern, id) {
  const report = analyzePattern(pattern);
  if (!report.safe) {
    throw new Error(`detector ${id} is not linear-time safe: ${report.reasons.join(', ')}`);
  }
  return pattern;
}
