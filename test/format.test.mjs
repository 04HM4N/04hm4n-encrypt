import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  AuthError,
  FormatError,
  KDF_ITERATIONS,
  MIN_CHUNK_SIZE,
  TAG_BYTES,
  V1,
  V2,
  V2_HEADER_BYTES,
  inspect,
  isV2,
  openBuffer,
  sealBuffer,
  verify
} from '../public/lib/format.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, '..', 'bin', '04hm4n.mjs');

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const PASSPHRASE = 'correct horse battery staple';
const CHUNK = MIN_CHUNK_SIZE; // 64 KiB keeps the tests fast

const subtle = globalThis.crypto.subtle;

function bytesOf(text) {
  return encoder.encode(text);
}

function sha256(buffer) {
  return createHash('sha256').update(buffer).digest('hex');
}

function patternedBytes(length) {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i += 1) out[i] = (i * 31 + 7) & 0xff;
  return out;
}

/** Build a container in the old v1 layout by hand. */
async function buildV1(passphrase, { name, type, bytes }) {
  const salt = globalThis.crypto.getRandomValues(new Uint8Array(16));
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const header = encoder.encode(JSON.stringify({ v: 1, name, type, size: bytes.length }));
  const plain = new Uint8Array(4 + header.length + bytes.length);
  new DataView(plain.buffer).setUint32(0, header.length, false);
  plain.set(header, 4);
  plain.set(bytes, 4 + header.length);

  const base = await subtle.importKey('raw', encoder.encode(passphrase), 'PBKDF2', false, ['deriveKey']);
  const key = await subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: KDF_ITERATIONS },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt']
  );
  const cipher = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, tagLength: 128 }, key, plain));

  const out = new Uint8Array(16 + 12 + cipher.length);
  out.set(salt, 0);
  out.set(iv, 16);
  out.set(cipher, 28);
  return out;
}

async function runCli(args, { input, env } = {}) {
  return new Promise((resolve) => {
    const child = execFile(
      process.execPath,
      [CLI, ...args],
      { env: { ...process.env, ...(env || {}) }, timeout: 60000 },
      (error, stdout, stderr) => {
        resolve({ code: error && typeof error.code === 'number' ? error.code : 0, stdout, stderr, signal: error ? error.signal : null });
      }
    );
    child.stdin.end(input !== undefined ? input : '');
  });
}

test('v2 roundtrip is byte identical and keeps the metadata', async () => {
  const source = bytesOf('hello from the command line tool');
  const container = await sealBuffer({
    passphrase: PASSPHRASE,
    bytes: source,
    name: 'note.md',
    type: 'text/markdown',
    chunkSize: CHUNK
  });

  assert.equal(isV2(container), true, 'starts with the 04H2 magic');
  assert.equal(decoder.decode(container.slice(0, 4)), '04H2');
  assert.equal(container[4], 2, 'version byte');

  const opened = await openBuffer({ passphrase: PASSPHRASE, bytes: container });
  assert.equal(opened.format, V2);
  assert.equal(opened.name, 'note.md');
  assert.equal(opened.type, 'text/markdown');
  assert.equal(opened.size, source.length);
  assert.equal(sha256(opened.bytes), sha256(source));
});

test('a hand built v1 container still opens', async () => {
  const source = bytesOf('legacy container payload');
  const container = await buildV1(PASSPHRASE, { name: 'legacy.txt', type: 'text/plain', bytes: source });

  assert.equal(isV2(container), false);

  const opened = await openBuffer({ passphrase: PASSPHRASE, bytes: container });
  assert.equal(opened.format, V1);
  assert.equal(opened.name, 'legacy.txt');
  assert.equal(opened.type, 'text/plain');
  assert.equal(opened.size, source.length);
  assert.equal(sha256(opened.bytes), sha256(source));

  const info = inspect(container);
  assert.equal(info.format, V1);
  assert.equal(info.bytes, container.length);
  assert.equal(info.chunkSize, null);
});

test('chunk boundaries: exactly one chunk, one chunk plus one byte, two and a half', async () => {
  const cases = [
    { size: CHUNK, chunks: 2 },       // metadata + file fill chunk 0, then a second chunk
    { size: CHUNK + 1, chunks: 2 },
    { size: Math.floor(CHUNK * 2.5), chunks: 4 }
  ];

  for (const item of cases) {
    const source = patternedBytes(item.size);
    const container = await sealBuffer({
      passphrase: PASSPHRASE,
      bytes: source,
      name: 'blob.bin',
      type: 'application/octet-stream',
      chunkSize: CHUNK
    });

    const info = inspect(container);
    assert.equal(info.chunkSize, CHUNK);
    assert.ok(info.chunks >= 2, 'more than one chunk for ' + item.size + ' bytes');

    const opened = await openBuffer({ passphrase: PASSPHRASE, bytes: container });
    assert.equal(opened.size, item.size);
    assert.equal(sha256(opened.bytes), sha256(source), 'bytes differ at size ' + item.size);
  }
});

test('an empty file roundtrips', async () => {
  const container = await sealBuffer({
    passphrase: PASSPHRASE,
    bytes: new Uint8Array(0),
    name: 'empty.txt',
    type: 'text/plain',
    chunkSize: CHUNK
  });

  const opened = await openBuffer({ passphrase: PASSPHRASE, bytes: container });
  assert.equal(opened.size, 0);
  assert.equal(opened.bytes.length, 0);
  assert.equal(opened.name, 'empty.txt');
});

test('a nameless container leaks neither name nor MIME type', async () => {
  const container = await sealBuffer({
    passphrase: PASSPHRASE,
    bytes: bytesOf('top secret'),
    name: 'bank-statement.pdf',
    type: 'application/pdf',
    nameless: true,
    chunkSize: CHUNK
  });

  const asText = Buffer.from(container).toString('latin1').toLowerCase();
  assert.equal(asText.includes('bank-statement'), false);
  assert.equal(asText.includes('pdf'), false);
  assert.equal(asText.includes('name'), false);

  const opened = await openBuffer({ passphrase: PASSPHRASE, bytes: container });
  assert.equal(opened.name, '');
  assert.equal(opened.type, '');
  assert.equal(opened.nameless, true);
  assert.equal(opened.size, 10);
});

test('wrong passphrase throws AuthError', async () => {
  const container = await sealBuffer({ passphrase: PASSPHRASE, bytes: bytesOf('data'), name: 'a.txt', chunkSize: CHUNK });
  await assert.rejects(
    () => openBuffer({ passphrase: 'wrong passphrase', bytes: container }),
    (err) => err instanceof AuthError && err.code === 'AUTH'
  );
});

test('one flipped byte in the ciphertext throws AuthError', async () => {
  const container = await sealBuffer({ passphrase: PASSPHRASE, bytes: bytesOf('tamper me'), name: 'a.txt', chunkSize: CHUNK });
  const damaged = container.slice();
  damaged[damaged.length - 1] ^= 0x01;

  await assert.rejects(
    () => openBuffer({ passphrase: PASSPHRASE, bytes: damaged }),
    (err) => err instanceof AuthError
  );
});

test('a flipped byte in the v2 header is rejected', async () => {
  const container = await sealBuffer({ passphrase: PASSPHRASE, bytes: bytesOf('header test'), name: 'a.txt', chunkSize: CHUNK });
  const damaged = container.slice();
  damaged[20] ^= 0x01; // inside the salt, covered by the AAD

  await assert.rejects(
    () => openBuffer({ passphrase: PASSPHRASE, bytes: damaged }),
    (err) => err instanceof AuthError || err instanceof FormatError
  );
});

test('truncated containers are rejected', async () => {
  const container = await sealBuffer({ passphrase: PASSPHRASE, bytes: patternedBytes(3000), name: 'a.bin', chunkSize: CHUNK });
  const cut = container.slice(0, container.length - 10);

  await assert.rejects(
    () => openBuffer({ passphrase: PASSPHRASE, bytes: cut }),
    (err) => err instanceof AuthError || err instanceof FormatError
  );

  await assert.rejects(
    () => openBuffer({ passphrase: PASSPHRASE, bytes: new Uint8Array(10) }),
    (err) => err instanceof FormatError
  );
});

test('inspect reports sensible numbers without a passphrase', async () => {
  const source = patternedBytes(CHUNK * 2);
  const container = await sealBuffer({ passphrase: PASSPHRASE, bytes: source, name: 'x.bin', chunkSize: CHUNK });
  const info = inspect(container);

  assert.equal(info.format, V2);
  assert.equal(info.encrypted, true);
  assert.equal(info.bytes, container.length);
  assert.equal(info.chunkSize, CHUNK);
  assert.ok(info.chunks >= 2);
  assert.equal(info.nameless, false);
  assert.ok(info.bytes > source.length, 'container carries header, metadata and tags');
  assert.equal(container.length, info.bytes);
  assert.ok(info.bytes >= V2_HEADER_BYTES + info.chunks * TAG_BYTES);
});

test('verify accepts the right passphrase and returns no plaintext', async () => {
  const container = await sealBuffer({ passphrase: PASSPHRASE, bytes: bytesOf('verify me'), name: 'v.txt', type: 'text/plain', chunkSize: CHUNK });
  const result = await verify({ passphrase: PASSPHRASE, bytes: container });

  assert.equal(result.ok, true);
  assert.equal(result.format, V2);
  assert.equal(result.name, 'v.txt');
  assert.equal(result.type, 'text/plain');
  assert.equal(result.size, 9);
  assert.equal('bytes' in result, false);

  await assert.rejects(
    () => verify({ passphrase: 'nope', bytes: container }),
    (err) => err instanceof AuthError
  );
});

test('CLI help exits 0 and prints usage', async () => {
  const help = await runCli(['--help']);
  assert.equal(help.code, 0);
  assert.match(help.stdout, /Usage:/);
  assert.match(help.stdout, /04hm4n seal/);

  const version = await runCli(['--version']);
  assert.equal(version.code, 0);
  assert.match(version.stdout.trim(), /^04hm4n \d+\.\d+\.\d+$/);
});

test('CLI rejects bad usage with exit code 2', async () => {
  const missing = await runCli(['seal']);
  assert.equal(missing.code, 2);

  const unknown = await runCli(['frobnicate', 'x']);
  assert.equal(unknown.code, 2);
});

test('CLI end to end: seal a 1.5 MB file, then open it', async () => {
  const dir = await mkdtemp(path.join(tmpdir(), '04hm4n-test-'));
  const source = path.join(dir, 'input.bin');
  const container = path.join(dir, 'input.bin.04HM4N');
  const restored = path.join(dir, 'restored.bin');

  try {
    const payload = patternedBytes(Math.floor(1.5 * 1024 * 1024));
    await writeFile(source, payload);

    const sealed = await runCli(
      ['seal', source, '--out', container, '--chunk', '1M', '--name', 'input.bin', '--type', 'application/octet-stream', '--passphrase-stdin'],
      { input: PASSPHRASE + '\n' + PASSPHRASE + '\n' }
    );
    assert.equal(sealed.code, 0, 'seal failed: ' + sealed.stderr);
    assert.match(sealed.stdout, /sealed /);

    const sealedStat = await stat(container);
    assert.ok(sealedStat.size > payload.length, 'container is larger than the payload');

    const onDisk = await readFile(container);
    assert.equal(isV2(onDisk), true);

    const opened = await runCli(['open', container, '--out', restored, '--passphrase-stdin'], { input: PASSPHRASE + '\n' });
    assert.equal(opened.code, 0, 'open failed: ' + opened.stderr);
    assert.match(opened.stdout, /opened /);

    const restoredBytes = await readFile(restored);
    assert.equal(sha256(restoredBytes), sha256(payload));

    // The same passphrase through the environment variable works for open.
    const info = await runCli(['info', container]);
    assert.equal(info.code, 0);
    assert.match(info.stdout, /format {4}v2/);

    const checked = await runCli(['verify', container], { env: { '04HM4N_PASSPHRASE': PASSPHRASE } });
    assert.equal(checked.code, 0, 'verify failed: ' + checked.stderr);
    assert.match(checked.stdout, /^ok/);

    const wrong = await runCli(['verify', container], { env: { '04HM4N_PASSPHRASE': 'wrong' } });
    assert.equal(wrong.code, 1);
    assert.match(wrong.stderr, /wrong passphrase or damaged container/);

    const refused = await runCli(['open', container, '--out', restored, '--passphrase-stdin'], { input: PASSPHRASE + '\n' });
    assert.equal(refused.code, 2, 'must refuse to overwrite without --force');

    const forced = await runCli(['open', container, '--out', restored, '--force', '--passphrase-stdin'], { input: PASSPHRASE + '\n' });
    assert.equal(forced.code, 0, 'open --force failed: ' + forced.stderr);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
