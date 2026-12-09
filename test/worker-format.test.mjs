import test from 'node:test';
import assert from 'node:assert/strict';

import worker, {
  encryptPayloadV2,
  decryptPayloadV2,
  decryptContainer,
  encryptPayload,
  isV2Container
} from '../worker.js';
import * as fmt from '../public/lib/format.js';

const PASS = 'correct horse battery staple';
const enc = new TextEncoder();
const dec = new TextDecoder();

function bytesOf(text) {
  return enc.encode(text);
}

test('worker v2 container opens with the shared module', async () => {
  const data = bytesOf('Discord container v2\n');
  const container = await encryptPayloadV2(PASS, data, { name: 'note.md', type: 'text/markdown', size: data.length, nameless: false });

  assert.equal(isV2Container(container), true);
  assert.equal(dec.decode(container.slice(0, 4)), '04H2');

  const opened = await fmt.openBuffer({ passphrase: PASS, bytes: container });
  assert.equal(opened.format, 2);
  assert.equal(opened.name, 'note.md');
  assert.equal(opened.type, 'text/markdown');
  assert.equal(dec.decode(opened.bytes), 'Discord container v2\n');
});

test('shared v2 container opens in the worker', async () => {
  const data = bytesOf('From the browser to Discord.\n');
  const container = await fmt.sealBuffer({ passphrase: PASS, bytes: data, name: 'foto.jpg', type: 'image/jpeg' });

  const opened = await decryptPayloadV2(PASS, container);
  assert.equal(opened.name, 'foto.jpg');
  assert.equal(opened.type, 'image/jpeg');
  assert.equal(opened.size, data.length);
  assert.equal(dec.decode(new Uint8Array(opened.buffer)), 'From the browser to Discord.\n');
});

test('worker still writes and reads the v1 container', async () => {
  const data = bytesOf('v1 stays valid\n');
  const container = await encryptPayload(PASS, data, { name: 'alt.txt', type: 'text/plain', size: data.length });

  assert.equal(isV2Container(container), false);

  const opened = await decryptContainer(PASS, container);
  assert.equal(opened.name, 'alt.txt');
  assert.equal(dec.decode(new Uint8Array(opened.buffer)), 'v1 stays valid\n');

  const shared = await fmt.openBuffer({ passphrase: PASS, bytes: container });
  assert.equal(shared.format, 1);
});

test('nameless v2 container from the worker has no stored name', async () => {
  const data = bytesOf('no name here\n');
  const container = await encryptPayloadV2(PASS, data, { name: 'secret.pdf', type: 'application/pdf', size: data.length, nameless: true });

  const text = dec.decode(container);
  assert.equal(text.includes('secret.pdf'), false);

  const opened = await decryptPayloadV2(PASS, container);
  assert.equal(opened.name, 'restored.bin');
  assert.equal(opened.type, 'application/octet-stream');
  assert.equal(dec.decode(new Uint8Array(opened.buffer)), 'no name here\n');
});

test('wrong passphrase and tampering fail in the worker', async () => {
  const data = bytesOf('auth check\n');
  const container = await encryptPayloadV2(PASS, data, { name: 'a.txt', type: 'text/plain', size: data.length, nameless: false });

  await assert.rejects(() => decryptPayloadV2('falsch', container), (err) => err.code === 'AUTH');

  const broken = container.slice();
  broken[broken.length - 3] ^= 1;
  await assert.rejects(() => decryptPayloadV2(PASS, broken), (err) => err.code === 'AUTH');
});

test('worker default export still serves fetch', () => {
  assert.equal(typeof worker.fetch, 'function');
});
