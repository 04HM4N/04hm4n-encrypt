#!/usr/bin/env node
/*
  04HM4N — command line tool.

  seal    a file into a .04HM4N container (format v2, chunked)
  open    restore the original file (v2 and the old v1 containers)
  info    show the public part of a container, no passphrase
  verify  test a passphrase without writing the plaintext

  The passphrase is never taken from a normal argument. Use the hidden
  terminal prompt, --passphrase-stdin, or (open/verify only)
  the environment variable 04HM4N_PASSPHRASE.
*/

import { open, rename, rm, stat } from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';
import process from 'node:process';

import {
  AuthError,
  FormatError,
  KDF_ITERATIONS,
  MAX_CHUNK_SIZE,
  MIN_CHUNK_SIZE,
  DEFAULT_CHUNK_SIZE,
  V1,
  V2,
  V2_HEADER_BYTES,
  TAG_BYTES,
  isV2,
  openBuffer,
  openStream,
  sealStream,
  verify
} from '../public/lib/format.js';

const VERSION = '2.0.0';
const PROGRAM = '04hm4n';
const ENV_PASSPHRASE = '04HM4N_PASSPHRASE';

class UsageError extends Error {}

/* ------------------------------------------------------------------ *
 * Terminal helpers
 * ------------------------------------------------------------------ */

const stderr = process.stderr;
const stdout = process.stdout;

function writeOut(line) {
  stdout.write(line + '\n');
}

function fail(message) {
  stderr.write(PROGRAM + ': ' + message + '\n');
}

function humanBytes(n) {
  if (!Number.isFinite(n) || n < 0) return '-';
  if (n < 1024) return n + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = n / 1024;
  let index = 0;
  while (value >= 1024 && index < units.length - 1) {
    value /= 1024;
    index += 1;
  }
  return value.toFixed(value >= 10 ? 1 : 2) + ' ' + units[index];
}

async function readStdinLines() {
  if (process.stdin.isTTY) return [];
  const chunks = [];
  for await (const chunk of process.stdin) chunks.push(Buffer.from(chunk));
  const text = Buffer.concat(chunks).toString('utf8');
  const lines = text.split(/\r?\n/);
  while (lines.length && lines[lines.length - 1] === '') lines.pop();
  return lines;
}

function readHidden(question) {
  return new Promise((resolve, reject) => {
    const stdin = process.stdin;
    if (!stdin.isTTY) {
      reject(new UsageError('no terminal for the passphrase; use --passphrase-stdin'));
      return;
    }

    stderr.write(question);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding('utf8');

    let value = '';

    const cleanup = () => {
      stdin.removeListener('data', onData);
      if (stdin.isTTY && typeof stdin.setRawMode === 'function') stdin.setRawMode(false);
      stdin.pause();
    };

    const onData = (text) => {
      for (const char of text) {
        if (char === '\r' || char === '\n') {
          cleanup();
          stderr.write('\n');
          resolve(value);
          return;
        }
        if (char === '\u0003') {
          cleanup();
          stderr.write('\n');
          reject(new Error('cancelled'));
          return;
        }
        if (char === '\u007f' || char === '\b') {
          value = value.slice(0, -1);
          continue;
        }
        if (char >= ' ') value += char;
      }
    };

    stdin.on('data', onData);
  });
}

async function askPassphrase({ confirm, allowStdin = false, allowEnv = false }) {
  if (allowStdin) {
    const lines = await readStdinLines();
    if (!lines.length) throw new UsageError('no passphrase on stdin');
    const value = lines[0];
    if (confirm && lines.length > 1 && lines[1] !== value) {
      throw new UsageError('the two passphrases differ');
    }
    if (!value) throw new UsageError('empty passphrase');
    return value;
  }

  if (!process.stdin.isTTY && allowEnv) {
    const envValue = process.env[ENV_PASSPHRASE];
    if (envValue) return envValue;
    throw new UsageError('no terminal for the passphrase; use --passphrase-stdin or ' + ENV_PASSPHRASE);
  }

  const typed = await readHidden('Passphrase: ');
  if (!typed) throw new UsageError('empty passphrase');
  if (!confirm) return typed;

  const again = await readHidden('Passphrase again: ');
  if (again !== typed) throw new UsageError('the two passphrases differ');
  return typed;
}

/* ------------------------------------------------------------------ *
 * Arguments
 * ------------------------------------------------------------------ */

function parseChunkSize(raw) {
  const text = String(raw || '').trim();
  const match = /^(\d+(?:\.\d+)?)\s*([kmg]?)$/i.exec(text);
  if (!match) throw new UsageError('bad --chunk value: ' + raw);
  const factors = { '': 1, k: 1024, m: 1024 * 1024, g: 1024 * 1024 * 1024 };
  const value = Math.floor(Number(match[1]) * factors[match[2].toLowerCase()]);
  if (value < MIN_CHUNK_SIZE || value > MAX_CHUNK_SIZE) {
    throw new UsageError('--chunk must be between ' + humanBytes(MIN_CHUNK_SIZE) + ' and ' + humanBytes(MAX_CHUNK_SIZE));
  }
  return value;
}

const COMMANDS = {
  seal: { positional: 1, flags: ['out', 'name', 'type', 'chunk', 'nameless', 'force', 'passphrase-stdin'] },
  open: { positional: 1, flags: ['out', 'force', 'passphrase-stdin'] },
  info: { positional: 1, flags: [] },
  verify: { positional: 1, flags: ['passphrase-stdin'] }
};

function parseArgs(argv) {
  const result = { command: null, input: null, flags: {} };
  const args = argv.slice();
  if (!args.length) throw new UsageError('no command; try --help');
  result.command = args.shift();
  if (!COMMANDS[result.command]) throw new UsageError('unknown command: ' + result.command);

  const allowed = new Set(COMMANDS[result.command].flags);

  while (args.length) {
    const token = args.shift();
    if (token === '--') {
      while (args.length) {
        if (result.input) throw new UsageError('only one input file');
        result.input = args.shift();
      }
      break;
    }
    if (token.startsWith('--')) {
      const body = token.slice(2);
      const eq = body.indexOf('=');
      const key = eq === -1 ? body : body.slice(0, eq);
      if (!allowed.has(key) && !['help', 'version'].includes(key)) {
        throw new UsageError('unknown option for ' + result.command + ': --' + key);
      }
      if (['nameless', 'force', 'passphrase-stdin', 'help', 'version'].includes(key)) {
        if (eq !== -1) throw new UsageError('--' + key + ' takes no value');
        result.flags[key] = true;
        continue;
      }
      const value = eq === -1 ? args.shift() : body.slice(eq + 1);
      if (value === undefined || value === '') throw new UsageError('--' + key + ' needs a value');
      result.flags[key] = value;
      continue;
    }
    if (token.startsWith('-') && token !== '-') throw new UsageError('unknown option: ' + token);
    if (result.input) throw new UsageError('only one input file');
    result.input = token;
  }

  if (!result.input) throw new UsageError('missing input file');
  return result;
}

function helpText() {
  return [
    PROGRAM + ' ' + VERSION + ' — local file sealing, no server',
    '',
    'Usage:',
    '  ' + PROGRAM + ' seal <input> [options]',
    '  ' + PROGRAM + ' open <input.04HM4N> [options]',
    '  ' + PROGRAM + ' info <input.04HM4N>',
    '  ' + PROGRAM + ' verify <input.04HM4N>',
    '',
    'Seal options:',
    '  --out <file>       output path (default: <input>.04HM4N)',
    '  --name <name>      stored file name (default: input base name)',
    '  --type <mime>      stored MIME type',
    '  --chunk <size>     chunk size, e.g. 1M or 1048576 (default: ' + humanBytes(DEFAULT_CHUNK_SIZE) + ')',
    '  --nameless         store no name and no MIME type',
    '  --force            overwrite an existing output file',
    '',
    'Open options:',
    '  --out <file>       output path (default: the name inside the container)',
    '  --force            overwrite an existing output file',
    '',
    'Passphrase:',
    '  Interactive hidden prompt by default.',
    '  --passphrase-stdin read it from stdin (seal: a second line confirms).',
    '  ' + ENV_PASSPHRASE + '    environment variable, open and verify only.',
    '',
    'Exit codes: 0 ok, 1 error, 2 bad usage.'
  ].join('\n');
}

/* ------------------------------------------------------------------ *
 * File helpers
 * ------------------------------------------------------------------ */

async function readExactly(handle, position, length) {
  const buffer = Buffer.alloc(length);
  let offset = 0;
  while (offset < length) {
    const { bytesRead } = await handle.read(buffer, offset, length - offset, position + offset);
    if (!bytesRead) break;
    offset += bytesRead;
  }
  return buffer.subarray(0, offset);
}

function makeWriter(handle) {
  let position = 0;
  return async (chunk) => {
    let offset = 0;
    while (offset < chunk.length) {
      const { bytesWritten } = await handle.write(chunk, offset, chunk.length - offset, position + offset);
      offset += bytesWritten;
      position += bytesWritten;
    }
  };
}

function safeTargetName(raw) {
  const base = path.basename(String(raw || ''));
  const cleaned = base
    .replace(/[\u0000-\u001f<>:"|?*]/g, '_')
    .replace(/^\.+/, '')
    .trim()
    .slice(0, 180);
  if (!cleaned || cleaned === '.' || cleaned === '..') return 'restored.bin';
  return cleaned;
}

async function exists(file) {
  try {
    await stat(file);
    return true;
  } catch (err) {
    return false;
  }
}

function progressReporter(label) {
  let lastShown = -1;
  let lastTime = 0;
  const interactive = stderr.isTTY;
  return (event) => {
    if (!event || !event.total) return;
    const percent = Math.floor((event.done / event.total) * 100);
    const now = Date.now();
    const due = percent >= lastShown + 10 || now - lastTime > 500 || percent === 100;
    if (!due) return;
    lastShown = percent;
    lastTime = now;
    if (interactive) {
      stderr.write('\r' + label + ' ' + String(percent).padStart(3, ' ') + '%');
    } else {
      stderr.write(label + ' ' + percent + '%\n');
    }
  };
}

function finishProgress(interactive) {
  if (interactive) stderr.write('\r' + ' '.repeat(28) + '\r');
}

/* ------------------------------------------------------------------ *
 * Commands
 * ------------------------------------------------------------------ */

async function commandSeal(parsed) {
  const input = path.resolve(parsed.input);
  const info = await stat(input).catch(() => null);
  if (!info || !info.isFile()) throw new UsageError('not a file: ' + parsed.input);
  if (info.size > Number.MAX_SAFE_INTEGER) throw new UsageError('file too large');

  const chunkSize = parsed.flags.chunk ? parseChunkSize(parsed.flags.chunk) : DEFAULT_CHUNK_SIZE;
  const output = path.resolve(parsed.flags.out || input + '.04HM4N');
  if (output === input) throw new UsageError('output would overwrite the input');
  if (!parsed.flags.force && await exists(output)) throw new UsageError('output exists: ' + output + ' (use --force)');

  const passphrase = await askPassphrase({
    confirm: true,
    allowStdin: Boolean(parsed.flags['passphrase-stdin'])
  });
  const partFile = output + '.part';
  await rm(partFile, { force: true });

  const source = await open(input, 'r');
  let target = null;
  const onProgress = progressReporter('sealing');

  try {
    target = await open(partFile, 'w');
    const write = makeWriter(target);

    const result = await sealStream({
      passphrase,
      size: info.size,
      chunkSize,
      nameless: Boolean(parsed.flags.nameless),
      name: parsed.flags.name || path.basename(input),
      type: parsed.flags.type || '',
      read: (start, length) => readExactly(source, start, length),
      write,
      onProgress
    });

    await target.close();
    target = null;
    await rename(partFile, output);

    finishProgress(stderr.isTTY);
    writeOut('sealed ' + output);
    writeOut('  ' + humanBytes(info.size) + ' -> ' + humanBytes(result.bytes) +
      ' · ' + result.chunks + ' chunk' + (result.chunks === 1 ? '' : 's') +
      ' · chunk size ' + humanBytes(result.chunkSize));
    writeOut('  format v' + V2 + ' · PBKDF2-SHA-256 ' + KDF_ITERATIONS + ' · AES-256-GCM');
    return 0;
  } catch (err) {
    if (target) await target.close().catch(() => {});
    await rm(partFile, { force: true });
    throw err;
  } finally {
    await source.close().catch(() => {});
  }
}

async function commandOpen(parsed) {
  const input = path.resolve(parsed.input);
  const info = await stat(input).catch(() => null);
  if (!info || !info.isFile()) throw new UsageError('not a file: ' + parsed.input);
  if (info.size < 44) throw new FormatError();

  const passphrase = await askPassphrase({
    confirm: false,
    allowStdin: Boolean(parsed.flags['passphrase-stdin']),
    allowEnv: true
  });

  const handle = await open(input, 'r');
  const onProgress = progressReporter('opening');
  const hasOut = Boolean(parsed.flags.out);
  const outPath = hasOut ? path.resolve(parsed.flags.out) : null;

  try {
    const head = await readExactly(handle, 0, V2_HEADER_BYTES);
    let finalPath = null;

    if (isV2(head)) {
      const temporary = (outPath ? outPath : path.join(process.cwd(), '.04hm4n-open-' + process.pid)) + '.part';
      await rm(temporary, { force: true });
      const outHandle = await open(temporary, 'w');
      let meta;
      try {
        meta = await openStream({
          passphrase,
          size: info.size,
          read: (start, length) => readExactly(handle, start, length),
          write: makeWriter(outHandle),
          onProgress
        });
      } finally {
        await outHandle.close();
      }

      const directory = outPath ? path.dirname(outPath) : process.cwd();
      const name = outPath ? path.basename(outPath) : safeTargetName(meta.name || meta.type);
      const resolved = path.join(directory, name);
      if (!resolved.startsWith(directory + path.sep) && resolved !== directory) {
        throw new FormatError('unsafe file name in container');
      }
      finalPath = resolved;
      if (!parsed.flags.force && await exists(finalPath)) {
        throw new UsageError('output exists: ' + finalPath + ' (use --force)');
      }
      await rename(temporary, finalPath);
      finishProgress(stderr.isTTY);
      writeOut('opened ' + finalPath);
      writeOut('  ' + humanBytes(meta.size) + ' · format v' + V2 +
        (meta.nameless ? ' · nameless' : ' · ' + (meta.type || 'unknown type')));
      return 0;
    }

    // Legacy v1 container: one GCM message, so read it whole.
    const bytes = new Uint8Array(await readExactly(handle, 0, info.size));
    const opened = await openBuffer({ passphrase, bytes });
    const directory = outPath ? path.dirname(outPath) : process.cwd();
    const name = outPath ? path.basename(outPath) : safeTargetName(opened.name);
    finalPath = path.join(directory, name);
    if (!parsed.flags.force && await exists(finalPath)) {
      throw new UsageError('output exists: ' + finalPath + ' (use --force)');
    }
    const outHandle = await open(finalPath, 'w');
    try {
      await outHandle.write(opened.bytes);
    } finally {
      await outHandle.close();
    }
    finishProgress(stderr.isTTY);
    writeOut('opened ' + finalPath);
    writeOut('  ' + humanBytes(opened.size) + ' · format v' + V1 + ' · ' + (opened.type || 'unknown type'));
    return 0;
  } finally {
    await handle.close().catch(() => {});
  }
}

async function commandInfo(parsed) {
  const input = path.resolve(parsed.input);
  const info = await stat(input).catch(() => null);
  if (!info || !info.isFile()) throw new UsageError('not a file: ' + parsed.input);

  const handle = await open(input, 'r');
  try {
    const head = await readExactly(handle, 0, V2_HEADER_BYTES);
    if (!isV2(head)) {
      if (info.size < 44) throw new FormatError();
      writeOut('format    v' + V1 + ' (single message)');
      writeOut('bytes     ' + info.size + ' (' + humanBytes(info.size) + ')');
      writeOut('chunk     none');
      writeOut('nameless  no');
      return 0;
    }
    const view = new DataView(head.buffer, head.byteOffset, V2_HEADER_BYTES);
    const chunkSize = view.getUint32(6, false);
    if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) throw new FormatError('bad chunk size');
    const flags = head[5];
    const body = info.size - V2_HEADER_BYTES;
    const chunks = Math.max(1, Math.ceil(body / (chunkSize + TAG_BYTES)));
    writeOut('format    v' + V2 + ' (chunked, AES-256-GCM)');
    writeOut('bytes     ' + info.size + ' (' + humanBytes(info.size) + ')');
    writeOut('chunk     ' + chunkSize + ' (' + humanBytes(chunkSize) + ') × ' + chunks);
    writeOut('nameless  ' + (flags & 1 ? 'yes' : 'no'));
    writeOut('file name inside the container: encrypted');
    return 0;
  } finally {
    await handle.close().catch(() => {});
  }
}

async function commandVerify(parsed) {
  const input = path.resolve(parsed.input);
  const info = await stat(input).catch(() => null);
  if (!info || !info.isFile()) throw new UsageError('not a file: ' + parsed.input);

  const passphrase = await askPassphrase({
    confirm: false,
    allowStdin: Boolean(parsed.flags['passphrase-stdin']),
    allowEnv: true
  });
  const handle = await open(input, 'r');
  try {
    const head = await readExactly(handle, 0, V2_HEADER_BYTES);
    let result;
    if (isV2(head)) {
      result = await openStream({
        passphrase,
        size: info.size,
        read: (start, length) => readExactly(handle, start, length),
        write: () => {},
        onProgress: progressReporter('verifying')
      }).then((meta) => ({ ok: true, format: V2, name: meta.name, type: meta.type, size: meta.size, nameless: meta.nameless }));
    } else {
      const bytes = new Uint8Array(await readExactly(handle, 0, info.size));
      result = await verify({ passphrase, bytes });
    }
    finishProgress(stderr.isTTY);
    writeOut('ok  format v' + result.format + ' · ' + humanBytes(result.size) +
      (result.nameless ? ' · nameless' : ' · ' + (result.name || 'no name') + ' · ' + (result.type || 'unknown type')));
    writeOut('  the passphrase opens this container. Nothing was written.');
    return 0;
  } finally {
    await handle.close().catch(() => {});
  }
}

/* ------------------------------------------------------------------ *
 * Entry point
 * ------------------------------------------------------------------ */

async function main(argv) {
  if (argv.includes('--version') && argv.length === 1) {
    writeOut(PROGRAM + ' ' + VERSION);
    return 0;
  }
  if (!argv.length || argv[0] === '--help' || argv[0] === 'help') {
    writeOut(helpText());
    return 0;
  }

  const parsed = parseArgs(argv);
  if (parsed.flags.help) {
    writeOut(helpText());
    return 0;
  }

  switch (parsed.command) {
    case 'seal':
      return commandSeal(parsed);
    case 'open':
      return commandOpen(parsed);
    case 'info':
      return commandInfo(parsed);
    case 'verify':
      return commandVerify(parsed);
    default:
      throw new UsageError('unknown command: ' + parsed.command);
  }
}

process.on('SIGINT', () => {
  if (process.stdin.isTTY && typeof process.stdin.setRawMode === 'function') {
    try { process.stdin.setRawMode(false); } catch (err) { /* ignore */ }
  }
  stderr.write('\n');
  process.exit(130);
});

main(process.argv.slice(2))
  .then((code) => process.exit(code || 0))
  .catch((err) => {
    if (err instanceof UsageError) {
      fail(err.message);
      return process.exit(2);
    }
    if (err instanceof AuthError || (err && err.code === 'AUTH')) {
      fail('wrong passphrase or damaged container');
      return process.exit(1);
    }
    if (err instanceof FormatError || (err && err.code === 'FORMAT')) {
      fail('not a valid 04HM4N file');
      return process.exit(1);
    }
    fail(err && err.message ? err.message : 'failed');
    return process.exit(1);
  });
