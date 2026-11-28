import test from 'node:test';
import assert from 'node:assert/strict';
import * as nodeModule from 'node:module';

const MOCK_FS_URL = 'secretsweep-test:mock-fs';
const MOCK_FS_SOURCE = `
const api = () => globalThis.__secretsweepFsToctouMock;
export const constants = { O_RDONLY: 1, O_NOFOLLOW: 4, O_NONBLOCK: 8 };
export function statSync(path) { return api().statSync(path); }
export function lstatSync(path) { return api().lstatSync(path); }
export function realpathSync(path) { return api().realpathSync(path); }
export function readdirSync(path) { return api().readdirSync(path); }
export function openSync(path, flags) { return api().openSync(path, flags); }
export function fstatSync(fd) { return api().fstatSync(fd); }
export function readSync(fd, buffer, offset, length, position) { return api().readSync(fd, buffer, offset, length, position); }
export function closeSync(fd) { return api().closeSync(fd); }
export function readFileSync(path) { return api().readFileSync(path); }
`;

const hookSupport = typeof nodeModule.registerHooks === 'function';
let scannerPromise;

function installHooks() {
  if (!hookSupport) return null;
  return nodeModule.registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier === 'node:fs') {
        return { url: MOCK_FS_URL, format: 'module', shortCircuit: true };
      }
      return nextResolve(specifier, context);
    },
    load(url, context, nextLoad) {
      if (url === MOCK_FS_URL) {
        return { format: 'module', source: MOCK_FS_SOURCE, shortCircuit: true };
      }
      return nextLoad(url, context);
    },
  });
}

async function mockedScanner() {
  if (!scannerPromise) {
    const hooks = installHooks();
    assert.ok(hooks, 'module hooks are required for the fd regression tests');
    scannerPromise = import('../src/scanner.mjs').finally(() => hooks.deregister());
  }
  return scannerPromise;
}

function statsFor({ size = 0, file = true, directory = false, symlink = false } = {}) {
  return {
    size,
    isFile: () => file,
    isDirectory: () => directory,
    isSymbolicLink: () => symlink,
  };
}

function makeFsMock({
  walkerSize = 3,
  walkerFile = true,
  observedSize = walkerSize,
  observedFile = walkerFile,
  content = 'ok\n',
  failRead = false,
  growTo = null,
  grownContent = null,
  shrinkTo = null,
  shrunkContent = null,
  readChunkSize = null,
} = {}) {
  const state = {
    calls: [],
    statCalls: 0,
    fdSize: observedSize,
    fdFile: observedFile,
    content: Buffer.from(content),
    reads: [],
    fstatSizes: [],
  };
  const regularWalker = statsFor({ size: walkerSize, file: walkerFile });
  const observed = statsFor({ size: observedSize, file: observedFile });

  function push(name) {
    state.calls.push(name);
  }

  const api = {
    statSync() {
      push('statSync');
      state.statCalls += 1;
      return state.statCalls === 1 ? regularWalker : observed;
    },
    lstatSync() {
      push('lstatSync');
      return regularWalker;
    },
    realpathSync(path) {
      push('realpathSync');
      return path;
    },
    readdirSync() {
      push('readdirSync');
      return [];
    },
    openSync(_path, flags) {
      push('openSync');
      state.openFlags = flags;
      return 7;
    },
    fstatSync() {
      push('fstatSync');
      state.fstatSizes.push(state.fdSize);
      return statsFor({ size: state.fdSize, file: state.fdFile });
    },
    readSync(_fd, buffer, offset, length, position) {
      push('readSync');
      if (failRead) {
        const error = new Error('simulated read failure');
        error.code = 'EIO';
        throw error;
      }
      const start = typeof position === 'number' ? position : 0;
      state.reads.push({ position: start, length });
      let count = Math.max(0, Math.min(length, state.content.length - start));
      if (readChunkSize !== null && count > 0) count = Math.min(count, readChunkSize);
      state.content.copy(buffer, offset, start, start + count);
      if (growTo !== null) {
        state.fdSize = growTo;
        if (grownContent !== null) state.content = Buffer.from(grownContent);
      }
      if (shrinkTo !== null) {
        state.fdSize = shrinkTo;
        if (shrunkContent !== null) state.content = Buffer.from(shrunkContent);
      }
      return count;
    },
    closeSync() {
      push('closeSync');
    },
    readFileSync() {
      push('readFileSync');
      if (failRead) {
        const error = new Error('simulated read failure');
        error.code = 'EIO';
        throw error;
      }
      if (growTo !== null) state.fdSize = growTo;
      return state.content;
    },
  };
  return { state, api };
}

function useFsMock(mock) {
  globalThis.__secretsweepFsToctouMock = mock.api;
}

function callCounts(state) {
  const counts = {};
  for (const name of state.calls) counts[name] = (counts[name] || 0) + 1;
  return counts;
}

const hookTestOptions = { skip: !hookSupport };

test('regular file verification, size measurement and reading use one opened descriptor', hookTestOptions, async () => {
  const { scanPath } = await mockedScanner();
  const mock = makeFsMock();
  useFsMock(mock);
  const result = scanPath('/virtual/target.txt', { maxFileBytes: 16, ignoreRules: [] });
  assert.equal(result.skippedCount, 0);
  const counts = callCounts(mock.state);
  assert.equal(counts.statSync, 1, 'only the root walker stat may use the path-based stat');
  assert.equal(counts.openSync, 1);
  assert.equal((mock.state.openFlags & 4) !== 0, true, 'the opened descriptor must use O_NOFOLLOW when the platform offers it');
  assert.equal((mock.state.openFlags & 8) !== 0, true, 'the open must not block on a type-changed FIFO when the platform offers O_NONBLOCK');
  assert.ok(counts.fstatSync >= 1, 'the open descriptor must be fstat-ed');
  assert.equal(counts.readFileSync || 0, 0, 'the file body must not be read through a second path-based open');
  assert.ok(counts.readSync >= 1, 'the file body must be read through the opened descriptor');
});

test('an oversized descriptor observation survives a read failure', hookTestOptions, async () => {
  const { scanPath } = await mockedScanner();
  const mock = makeFsMock({ walkerSize: 4, observedSize: 64, failRead: true });
  useFsMock(mock);
  const result = scanPath('/virtual/target.txt', { maxFileBytes: 10, ignoreRules: [] });
  const entry = result.skipped.find((item) => item.path === 'target.txt');
  assert.ok(entry, 'target.txt skip entry');
  assert.equal(entry.reason, 'unreadable-file');
  assert.equal(entry.size, 64);
  assert.equal(entry.truncated, true);
  assert.equal(result.tooLargeCount, 1);
  assert.equal(result.truncated, true);
  assert.equal(result.incomplete, true);
});

test('a descriptor that is not a regular file is never a benign binary skip', hookTestOptions, async () => {
  const { scanPath } = await mockedScanner();
  const mock = makeFsMock({ walkerSize: 4, observedFile: false });
  useFsMock(mock);
  const result = scanPath('/virtual/target.txt', { maxFileBytes: 10, ignoreRules: [] });
  const entry = result.skipped.find((item) => item.path === 'target.txt');
  assert.ok(entry, 'target.txt skip entry');
  assert.notEqual(entry.reason, 'binary');
  assert.equal(result.incomplete, true);
});

test('growth past maxFileBytes during the read keeps the size cutoff', hookTestOptions, async () => {
  const { scanPath } = await mockedScanner();
  const mock = makeFsMock({ walkerSize: 8, observedSize: 8, content: '12345678', growTo: 32 });
  useFsMock(mock);
  const result = scanPath('/virtual/target.txt', { maxFileBytes: 10, ignoreRules: [] });
  const entry = result.skipped.find((item) => item.path === 'target.txt');
  assert.ok(entry, 'target.txt skip entry');
  assert.equal(entry.reason, 'too-large');
  assert.equal(entry.truncated, true);
  assert.equal(entry.size, 32);
  assert.equal(result.tooLargeCount, 1);
  assert.equal(result.truncated, true);
  assert.equal(result.incomplete, true);
});

test('growth within maxFileBytes during the read is incomplete coverage', hookTestOptions, async () => {
  const { scanPath } = await mockedScanner();
  const mock = makeFsMock({
    walkerSize: 8,
    observedSize: 8,
    content: '12345678',
    growTo: 9,
    grownContent: '123456789',
  });
  useFsMock(mock);
  const result = scanPath('/virtual/target.txt', { maxFileBytes: 10, ignoreRules: [] });
  const entry = result.skipped.find((item) => item.path === 'target.txt');
  assert.ok(entry, 'target.txt skip entry');
  assert.equal(entry.reason, 'changed-during-read');
  assert.equal(entry.size, 9);
  assert.equal(entry.scannedBytes, 8);
  assert.equal(entry.truncated, undefined);
  assert.equal(result.tooLargeCount, 0);
  assert.equal(result.truncated, false);
  assert.equal(result.incomplete, true);
  assert.equal(mock.state.reads.at(-1).position, 8, 'the unread-byte probe stays on the opened descriptor');
});

function ignoreFilesMissing(mock) {
  const innerStatSync = mock.api.statSync;
  mock.api.statSync = (path) => {
    const text = String(path);
    if (text.endsWith('/.gitignore') || text.endsWith('/.secretsweepignore')) {
      const error = new Error('not found');
      error.code = 'ENOENT';
      throw error;
    }
    return innerStatSync(path);
  };
}

function captureStdout() {
  const originalWrite = process.stdout.write;
  const chunks = [];
  process.stdout.write = (chunk, encoding, callback) => {
    chunks.push(typeof chunk === 'string' ? chunk : chunk.toString());
    const done = typeof encoding === 'function' ? encoding : callback;
    if (done) done();
    return true;
  };
  return {
    text: () => chunks.join(''),
    restore: () => {
      process.stdout.write = originalWrite;
    },
  };
}

test('a file shrinking mid-read is incomplete coverage and CLI main returns exit code 3', hookTestOptions, async () => {
  const { scanPath } = await mockedScanner();
  const mock = makeFsMock({
    walkerSize: 8,
    observedSize: 8,
    content: '12345678',
    shrinkTo: 4,
    shrunkContent: '1234',
    readChunkSize: 4,
  });
  useFsMock(mock);
  const result = scanPath('/virtual/target.txt', { maxFileBytes: 10, ignoreRules: [] });
  const entry = result.skipped.find((item) => item.path === 'target.txt');
  assert.ok(entry, 'target.txt skip entry');
  assert.equal(entry.reason, 'changed-during-read');
  assert.equal(entry.scannedBytes, 4);
  assert.equal(result.incomplete, true);
  assert.deepEqual(mock.state.reads, [
    { position: 0, length: 8 },
    { position: 4, length: 4 },
    { position: 4, length: 1 },
  ]);
  assert.deepEqual(mock.state.fstatSizes, [8, 4]);
  assert.ok(mock.state.fstatSizes.at(-1) <= 4, 'the final size is at or below the short-read offset');

  const { main } = await import('../bin/secretsweep.mjs');
  const cliMock = makeFsMock({
    walkerSize: 8,
    observedSize: 8,
    content: '12345678',
    shrinkTo: 4,
    shrunkContent: '1234',
    readChunkSize: 4,
  });
  ignoreFilesMissing(cliMock);
  useFsMock(cliMock);
  const capture = captureStdout();
  let exitCode;
  try {
    exitCode = main(['/virtual/target.txt', '--max-file-bytes', '10']);
  } finally {
    capture.restore();
  }
  assert.equal(exitCode, 3);
  assert.match(capture.text(), /skipped 1 file/);

  const allowMock = makeFsMock({
    walkerSize: 8,
    observedSize: 8,
    content: '12345678',
    shrinkTo: 4,
    shrunkContent: '1234',
    readChunkSize: 4,
  });
  ignoreFilesMissing(allowMock);
  useFsMock(allowMock);
  const allowCapture = captureStdout();
  let allowExitCode;
  try {
    allowExitCode = main(['--allow-skips', '/virtual/target.txt', '--max-file-bytes', '10']);
  } finally {
    allowCapture.restore();
  }
  assert.equal(allowExitCode, 0);
});

test('a binary-looking file shrinking mid-read is still changed-during-read', hookTestOptions, async () => {
  const { scanPath } = await mockedScanner();
  const mock = makeFsMock({
    walkerSize: 8,
    observedSize: 8,
    content: Buffer.from([0, 50, 51, 52, 53, 54, 55, 56]),
    shrinkTo: 4,
    shrunkContent: Buffer.from([0, 50, 51, 52]),
    readChunkSize: 4,
  });
  useFsMock(mock);
  const result = scanPath('/virtual/target.txt', { maxFileBytes: 10, ignoreRules: [] });
  const entry = result.skipped.find((item) => item.path === 'target.txt');
  assert.ok(entry, 'target.txt skip entry');
  assert.equal(entry.reason, 'changed-during-read');
  assert.equal(entry.scannedBytes, 4);
  assert.equal(result.incomplete, true);
});
