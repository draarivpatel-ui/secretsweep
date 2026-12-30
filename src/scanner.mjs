// Directory and file scanner. Skips binary files, honours ignore files,
// guards symlink loops and enforces a maximum file size.

import { readdirSync, lstatSync, realpathSync, statSync, openSync, fstatSync, readSync, closeSync, constants } from 'node:fs';
import { join, resolve, extname, relative, isAbsolute, sep, basename } from 'node:path';
import { scanText, scanTextForPath } from './finder.mjs';
import { loadIgnoreFiles, isIgnored, isAlwaysIgnored } from './ignore.mjs';

export const DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024;
const BINARY_EXTENSIONS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.bmp', '.ico', '.webp', '.avif',
  '.pdf', '.zip', '.gz', '.tar', '.bz2', '.xz', '.7z', '.rar',
  '.exe', '.dll', '.so', '.dylib', '.o', '.a', '.class', '.jar',
  '.woff', '.woff2', '.ttf', '.eot', '.otf', '.mp3', '.mp4',
  '.mov', '.avi', '.wav', '.flac', '.webm', '.sqlite', '.db',
  '.p12', '.pfx', '.keystore', '.pyc', '.node', '.wasm', '.bin',
]);

export function looksBinary(buffer) {
  if (buffer.length === 0) return false;
  let controls = 0;
  for (let i = 0; i < buffer.length; i++) {
    const byte = buffer[i];
    if (byte === 0) return true;
    if ((byte < 9 || (byte > 13 && byte < 32) || byte === 127)) controls++;
  }
  return controls / buffer.length > 0.3;
}

export function isBinaryPath(path) {
  return BINARY_EXTENSIONS.has(extname(path).toLowerCase());
}

export function isTooLargeSkip(entry) {
  return Boolean(entry && (entry.reason === 'too-large' || entry.truncated === true));
}

export function isIncompleteSkip(entry) {
  return Boolean(entry && (
    isTooLargeSkip(entry) ||
    entry.reason === 'unreadable-file' ||
    entry.reason === 'unreadable-directory' ||
    entry.reason === 'non-regular-file' ||
    entry.reason === 'changed-during-read'
  ));
}

const NOFOLLOW_FLAG = typeof constants.O_NOFOLLOW === 'number' ? constants.O_NOFOLLOW : 0;
const NONBLOCK_FLAG = typeof constants.O_NONBLOCK === 'number' ? constants.O_NONBLOCK : 0;
const READONLY_NOFOLLOW = (typeof constants.O_RDONLY === 'number' ? constants.O_RDONLY : 0) | NOFOLLOW_FLAG | NONBLOCK_FLAG;

function readTextFile(path, maxBytes) {
  let fd;
  let observedSize;
  let observedTruncated = false;
  const observe = (stats) => {
    observedSize = observedSize === undefined ? stats.size : Math.max(observedSize, stats.size);
    observedTruncated = observedTruncated || stats.size > maxBytes;
  };
  try {
    fd = openSync(path, READONLY_NOFOLLOW);
    try {
      const openedStats = fstatSync(fd);
      observe(openedStats);
      if (!openedStats.isFile()) {
        return {
          nonRegular: true,
          truncated: observedTruncated,
          size: observedSize,
          scannedBytes: 0,
        };
      }
      const bytesToRead = Math.min(openedStats.size, maxBytes);
      let buffer = Buffer.alloc(bytesToRead);
      let offset = 0;
      while (offset < bytesToRead) {
        const count = readSync(fd, buffer, offset, bytesToRead - offset, offset);
        if (count === 0) break;
        offset += count;
      }
      buffer = buffer.subarray(0, offset);
      const probe = Buffer.alloc(1);
      const extraUnread = readSync(fd, probe, 0, 1, offset) > 0;
      if (extraUnread) {
        observedSize = Math.max(observedSize, offset + 1);
        observedTruncated = observedTruncated || offset + 1 > maxBytes;
      }
      const finalStats = fstatSync(fd);
      observe(finalStats);
      const shortRead = offset < bytesToRead;
      const sizeChanged = finalStats.size !== openedStats.size || finalStats.size !== offset;
      const changedDuringRead = extraUnread || shortRead || sizeChanged;
      if (!finalStats.isFile()) {
        return {
          nonRegular: true,
          truncated: observedTruncated,
          size: observedSize,
          scannedBytes: buffer.length,
        };
      }
      if (looksBinary(buffer)) {
        return {
          binary: true,
          truncated: observedTruncated,
          changed: changedDuringRead,
          size: observedSize,
          scannedBytes: buffer.length,
        };
      }
      return {
        binary: false,
        text: buffer.toString('utf8'),
        truncated: observedTruncated,
        changed: changedDuringRead,
        size: observedSize,
        scannedBytes: buffer.length,
      };
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    if (observedSize !== undefined && error && typeof error === 'object') {
      error.secretsweepFileInfo = {
        size: observedSize,
        truncated: observedTruncated,
      };
    }
    throw error;
  }
}

function insideRoot(rootReal, identity) {
  const rel = relative(rootReal, identity);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}

export function scanPath(target, options = {}) {
  const root = resolve(target);
  const maxBytes = options.maxFileBytes || DEFAULT_MAX_FILE_BYTES;
  const rules = options.ignoreRules || loadIgnoreFiles(root);
  const results = [];
  const skipped = [];
  const visited = new Set();
  const extraRules = options.exclude || [];

  let rootStat;
  try {
    rootStat = statSync(root);
  } catch (error) {
    throw new Error(`cannot read ${root}: ${error.message}`);
  }
  const rootIsDirectory = rootStat.isDirectory();
  let rootReal = root;
  try {
    rootReal = realpathSync(root);
  } catch {
    rootReal = root;
  }

  function visit(path, relPath) {
    if (relPath && isAlwaysIgnored(relPath.split('/').pop())) return;
    if (extraRules.some((pattern) => relPath === pattern || relPath.startsWith(pattern + '/'))) return;

    let stat;
    try {
      stat = lstatSync(path);
    } catch {
      skipped.push({ path: relPath, reason: 'unreadable-file' });
      return;
    }
    if (relPath && isIgnored(relPath, stat.isDirectory(), rules)) return;

    let identity;
    try {
      identity = realpathSync(path);
    } catch (error) {
      skipped.push({ path: relPath, reason: error && error.code === 'ELOOP' ? 'symlink-loop' : 'broken-symlink' });
      return;
    }

    if (stat.isSymbolicLink()) {
      if (rootIsDirectory && !insideRoot(rootReal, identity)) {
        skipped.push({ path: relPath, reason: 'path-escape' });
        return;
      }
      try {
        stat = statSync(path);
      } catch {
        skipped.push({ path: relPath, reason: 'broken-symlink' });
        return;
      }
    }
    if (visited.has(identity)) {
      skipped.push({ path: relPath, reason: 'symlink-loop' });
      return;
    }
    visited.add(identity);

    if (stat.isDirectory()) {
      let entries;
      try {
        entries = readdirSync(path);
      } catch {
        skipped.push({ path: relPath, reason: 'unreadable-directory' });
        return;
      }
      entries.sort().forEach((entry) => visit(join(path, entry), relPath ? `${relPath}/${entry}` : entry));
      return;
    }
    if (!stat.isFile()) return;

    let file;
    try {
      file = readTextFile(identity, maxBytes);
    } catch (error) {
      const observed = error && typeof error === 'object' ? error.secretsweepFileInfo : undefined;
      const observedSize = observed && Number.isFinite(observed.size) ? observed.size : 0;
      const size = Math.max(stat.size, observedSize);
      const entry = { path: relPath, reason: 'unreadable-file', size };
      if (size > maxBytes || (observed && observed.truncated === true)) entry.truncated = true;
      skipped.push(entry);
      return;
    }
    if (file.nonRegular) {
      const entry = { path: relPath, reason: 'non-regular-file', size: file.size };
      if (file.truncated) {
        entry.scannedBytes = file.scannedBytes;
        entry.truncated = true;
      }
      skipped.push(entry);
      return;
    }
    if (file.binary) {
      const reason = file.truncated ? 'too-large' : (file.changed ? 'changed-during-read' : 'binary');
      const entry = { path: relPath, reason };
      if (file.truncated || file.changed) {
        entry.size = file.size;
        entry.scannedBytes = file.scannedBytes;
      }
      if (file.truncated) entry.truncated = true;
      skipped.push(entry);
      return;
    }
    if (file.truncated) {
      skipped.push({
        path: relPath,
        reason: 'too-large',
        size: file.size,
        scannedBytes: file.scannedBytes,
        truncated: true,
      });
    } else if (file.changed) {
      skipped.push({
        path: relPath,
        reason: 'changed-during-read',
        size: file.size,
        scannedBytes: file.scannedBytes,
      });
    }
    const findings = scanTextForPath(file.text, options, relPath);
    for (const finding of findings) results.push({ ...finding, file: relPath });
  }

  if (rootIsDirectory) {
    visit(root, '');
  } else {
    visit(root, basename(root));
  }
  const tooLargeCount = skipped.filter(isTooLargeSkip).length;
  const truncated = tooLargeCount > 0;
  return {
    findings: results,
    skipped,
    root,
    skippedCount: skipped.length,
    tooLargeCount,
    truncated,
    incomplete: skipped.some(isIncompleteSkip),
  };
}

const OCTAL_RUN = /(?:\\[0-3][0-7]{2})+/y;

function unquoteGitPath(value) {
  if (value.length < 2 || value[0] !== '"' || value[value.length - 1] !== '"') return value;
  let output = '';
  for (let i = 1; i < value.length - 1; i++) {
    const char = value[i];
    if (char !== '\\') {
      output += char;
      continue;
    }
    if (i + 1 >= value.length - 1) {
      output += '\\';
      continue;
    }
    const next = value[++i];
    const escapes = { n: '\n', r: '\r', t: '\t', b: '\b', a: '\x07', f: '\f', v: '\v', '\\': '\\', '"': '"' };
    if (Object.prototype.hasOwnProperty.call(escapes, next)) {
      output += escapes[next];
    } else if (/[0-7]/.test(next)) {
      // Git escapes the UTF-8 bytes of a name, so a run of escapes is one text.
      OCTAL_RUN.lastIndex = i - 1;
      const run = OCTAL_RUN.exec(value);
      if (run) {
        output += Buffer.from(run[0].slice(1).split('\\').map((byte) => parseInt(byte, 8))).toString('utf8');
        i += run[0].length - 2;
        continue;
      }
      let octal = next;
      while (octal.length < 3 && i + 1 < value.length - 1 && /[0-7]/.test(value[i + 1])) {
        octal += value[++i];
      }
      output += String.fromCharCode(parseInt(octal, 8));
    } else {
      output += next;
    }
  }
  return output;
}

function parseNewFileHeader(line) {
  if (!line.startsWith('+++ ')) return null;
  const raw = line.slice(4).split('\t')[0];
  const path = unquoteGitPath(raw);
  if (path === '/dev/null') return { file: null };
  if (path.startsWith('b/') || path.startsWith('a/')) return { file: path.slice(2) };
  return { file: path };
}

// A merge is printed as a combined diff: "@@@ -1,2 -1,2 +1,3 @@@", with one
// marker column per parent in front of every line.
const HUNK_HEADER = /^@(@+)\s+(?:-\d+(?:,\d+)?\s+)+\+(\d+)(?:,\d+)?\s+@@/;

export function scanDiff(diff, options = {}) {
  if (typeof diff !== 'string') throw new TypeError('scanDiff expects a string');
  const findings = [];
  const lines = diff.split(/\r?\n/);
  let currentFile = '<stdin>';
  let inHunk = false;
  let newLine = 0;
  let markers = 1;
  let blockLines = [];
  let blockMap = [];

  function flushBlock() {
    if (blockLines.length === 0) return;
    const text = blockLines.join('\n');
    for (const finding of scanTextForPath(text, options, currentFile)) {
      const localLine = Math.max(1, Math.min(finding.line, blockMap.length));
      findings.push({ ...finding, file: currentFile, line: blockMap[localLine - 1] || newLine });
    }
    blockLines = [];
    blockMap = [];
  }

  for (let index = 0; index < lines.length; index++) {
    const line = lines[index];
    if (/^diff --(?:git|cc|combined) /.test(line)) {
      flushBlock();
      currentFile = '<stdin>';
      inHunk = false;
      newLine = 0;
      continue;
    }

    if (!inHunk) {
      const header = parseNewFileHeader(line);
      if (header) {
        currentFile = header.file;
        continue;
      }
      const hunk = HUNK_HEADER.exec(line);
      if (hunk) {
        inHunk = true;
        markers = hunk[1].length;
        newLine = Number(hunk[2]);
      }
      continue;
    }

    const nextHunk = HUNK_HEADER.exec(line);
    if (nextHunk) {
      flushBlock();
      markers = nextHunk[1].length;
      newLine = Number(nextHunk[2]);
      continue;
    }
    const prefix = /^[ +-]*$/.test(line.slice(0, markers)) ? line.slice(0, markers) : '';
    if (prefix.includes('-')) continue;
    if (prefix.includes('+')) {
      if (currentFile !== null) {
        blockLines.push(line.slice(markers));
        blockMap.push(newLine);
      }
      newLine++;
      continue;
    }
    if (prefix !== '' || line === '') {
      flushBlock();
      newLine++;
      continue;
    }
    if (line.startsWith('\\')) continue;

    flushBlock();
    inHunk = false;
    index--;
  }
  flushBlock();
  return findings;
}
