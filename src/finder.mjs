// Finding engine: applies detectors, removes duplicates and placeholder
// matches, honours inline suppression and produces safe, redacted reports.

import { detectors } from './detectors/index.mjs';
import { fingerprint, maskValue, isPlaceholder } from './util.mjs';

const INLINE_IGNORE = /(?:#|\/\/|\/\*)\s*secretsweep:ignore\b(.*)$/;
const INLINE_IGNORE_WORDS = /(?:#|\/\/|\/\*|<!--|--|;|%)\s*secretsweep:ignore\b(.*)$/;

// Build the newline index once per scan so line/column lookup and inline
// suppression are O(log n) per hit instead of O(offset) per hit.
function lineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '\n') starts.push(i + 1);
  }
  return starts;
}

function lineStartAt(starts, index) {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= index) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

// A hidden continuation inside a leading comment, e.g.
//   // secretsweep:ignore
//   const key = 'ghp_...'
// is deliberately NOT honoured: only a suppression on the same line applies.
function inlineSuppressions(text, starts) {
  const suppressions = new Map();
  const ignoreSpans = new Map();
  const knownDetectors = new Set(detectors.map((detector) => detector.id));
  for (let lineIndex = 0; lineIndex < starts.length; lineIndex++) {
    const lineStart = starts[lineIndex];
    let lineEnd = lineIndex + 1 < starts.length ? starts[lineIndex + 1] : text.length;
    if (lineEnd > lineStart && text[lineEnd - 1] === '\n') lineEnd--;
    if (lineEnd > lineStart && text[lineEnd - 1] === '\r') lineEnd--;
    const lineText = text.slice(lineStart, lineEnd);
    const match = INLINE_IGNORE.exec(lineText);
    if (match) {
      let suffix = (match[1] || '').replace(/\*\/\s*$/, '').trim();
      if (suffix.startsWith('=')) suffix = suffix.slice(1).trim();
      if (!suffix) {
        suppressions.set(lineIndex, true);
      } else {
        suppressions.set(lineIndex, new Set(suffix.split(/[\s,]+/).filter(Boolean)));
      }
    }
    const wordsMatch = INLINE_IGNORE_WORDS.exec(lineText);
    if (!wordsMatch) continue;
    const rawWords = wordsMatch[1] || '';
    const blockCloser = rawWords.indexOf('*/');
    const htmlCloser = rawWords.indexOf('-->');
    const firstCloser = blockCloser === -1 ? htmlCloser : (htmlCloser === -1 ? blockCloser : Math.min(blockCloser, htmlCloser));
    const words = firstCloser === -1 ? rawWords : rawWords.slice(0, firstCloser);
    let ignoreSuffix = words.trim();
    if (ignoreSuffix.startsWith('=')) ignoreSuffix = ignoreSuffix.slice(1).trim();
    const ignoreNames = ignoreSuffix ? ignoreSuffix.split(/[\s,]+/).filter(Boolean) : [];
    if (ignoreNames.every((name) => knownDetectors.has(name))) {
      const directiveOffset = wordsMatch[0].indexOf('secretsweep:ignore');
      ignoreSpans.set(lineIndex, {
        start: lineStart + wordsMatch.index + directiveOffset,
        end: lineStart + wordsMatch.index + directiveOffset + 'secretsweep:ignore'.length + words.length,
      });
    }
  }
  return { suppressions, ignoreSpans };
}

// They find a value by its key or its shape and cannot say whose secret it is.
const GENERIC_DETECTORS = new Set(['generic-secret-assignment', 'high-entropy-generic']);

// Up to 1.1.0 the first detector by name was kept. The baseline still needs
// that name, and a symbol keeps it out of every report.
export const OLD_NAME = Symbol('detector name up to 1.1.0');
const oldName = (finding) => finding[OLD_NAME] || finding.detector;

function scanTextImpl(text, options = {}, filePath = null) {
  if (typeof text !== 'string') throw new TypeError('scanText expects a string');
  const enabled = new Set(options.detectors || detectors.map((d) => d.id));
  const minSeverity = options.minSeverity || null;
  const severityRank = { low: 0, medium: 1, high: 2, critical: 3 };
  const allowPlaceholder = options.allowPlaceholder === true;
  const findings = [];
  const hitOf = new Map();
  const named = new Map();
  const starts = lineStarts(text);
  const { suppressions, ignoreSpans } = inlineSuppressions(text, starts);

  for (const detector of detectors) {
    if (!enabled.has(detector.id)) continue;
    if (minSeverity && severityRank[detector.severity] < severityRank[minSeverity]) continue;

    let hits = [];
    try {
      hits = filePath === null ? detector.check(text) || [] : detector.check(text, { path: filePath }) || [];
    } catch (error) {
      throw new Error(`detector ${detector.id} failed: ${error.message}`);
    }
    for (const hit of hits) {
      if (!hit || typeof hit.value !== 'string' || hit.value.length === 0) continue;
      const value = hit.value;
      const index = Number.isInteger(hit.index) ? hit.index : text.indexOf(value);
      if (index < 0) continue;
      if (!allowPlaceholder && isPlaceholder(value)) continue;
      const lineIndex = lineStartAt(starts, index);
      const ignoreSpan = ignoreSpans.get(lineIndex);
      if (ignoreSpan && index >= ignoreSpan.start && index + value.length <= ignoreSpan.end) continue;
      const suppression = suppressions.get(lineIndex);
      if (suppression === true || (suppression instanceof Set && suppression.has(detector.id))) continue;
      const line = lineIndex + 1;
      const column = index - starts[lineIndex] + 1;
      if (!GENERIC_DETECTORS.has(detector.id)) {
        if (!named.has(index)) named.set(index, []);
        named.get(index).push({ value, severity: detector.severity });
      }
      const finding = {
        detector: detector.id,
        provider: detector.provider,
        name: detector.name,
        severity: detector.severity,
        line,
        column,
        redacted: maskValue(value),
        fingerprint: fingerprint(detector.id === 'pem-private-key' ? value.replace(/\r\n/g, '\n') : value),
        ...(hit.oldName && { [OLD_NAME]: hit.oldName }),
      };
      hitOf.set(finding, { index, value });
      findings.push(finding);
    }
  }

  // Deterministic ordering and de-duplication of the same secret found by
  // multiple overlapping detectors on the same line. The first one is kept, so
  // a detector that names the provider goes before the two generic ones.
  findings.sort((a, b) => a.line - b.line || a.column - b.column ||
    GENERIC_DETECTORS.has(a.detector) - GENERIC_DETECTORS.has(b.detector) ||
    a.detector.localeCompare(b.detector) || a.fingerprint.localeCompare(b.fingerprint));
  const kept = new Map();
  for (const finding of findings) {
    // A generic detector can stop at a dot and see only the first part of a
    // token that a named detector found whole, or take the full stop behind it.
    const { index, value } = hitOf.get(finding);
    if (GENERIC_DETECTORS.has(finding.detector) && (named.get(index) || []).some((whole) => {
      const sameSecret = whole.value.length > value.length && whole.value.startsWith(value);
      const oneTrailingDot = value.length === whole.value.length + 1 && value.startsWith(whole.value) && value.endsWith('.');
      return (sameSecret || oneTrailingDot) && severityRank[whole.severity] >= severityRank[finding.severity];
    })) continue;
    const key = `${finding.line}:${finding.column}:${finding.fingerprint}`;
    const first = kept.get(key);
    if (!first) kept.set(key, finding);
    else if (oldName(finding).localeCompare(oldName(first)) < 0) first[OLD_NAME] = oldName(finding);
  }
  return [...kept.values()];
}

export function scanText(text, options = {}) {
  return scanTextImpl(text, options, null);
}

export function scanTextForPath(text, options = {}, filePath) {
  return scanTextImpl(text, options, filePath);
}
