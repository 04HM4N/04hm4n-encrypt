/*
  Engine core — used by the module worker (/engine.js) and by the inline
  fallback in app.js. It keeps the page responsive by working in chunks:
  a File is read with File.slice(), so a 5 GB file never becomes one buffer.
*/

import * as fmt from './format.js';

function fileReader(file) {
  return async (start, length) => new Uint8Array(await file.slice(start, start + length).arrayBuffer());
}

function cancelError() {
  const error = new Error('cancelled');
  error.code = 'CANCELLED';
  return error;
}

function guard(signal) {
  if (signal && signal.cancelled) throw cancelError();
}

export async function sealFile(options) {
  const {
    file,
    passphrase,
    name,
    type,
    nameless = false,
    chunkSize = fmt.DEFAULT_CHUNK_SIZE,
    onProgress,
    signal
  } = options || {};

  const parts = [];
  let bytes = 0;

  const result = await fmt.sealStream({
    passphrase,
    size: file.size,
    name: name || file.name || 'file.bin',
    type: type || file.type || 'application/octet-stream',
    nameless,
    chunkSize,
    read: fileReader(file),
    onProgress: (progress) => {
      guard(signal);
      if (onProgress) onProgress(progress);
    },
    write: (chunk) => {
      guard(signal);
      parts.push(chunk);
      bytes += chunk.length;
    }
  });

  return {
    blob: new Blob(parts, { type: 'application/octet-stream' }),
    bytes,
    format: fmt.V2,
    meta: { name: result.meta.name, type: result.meta.type, size: result.meta.size, nameless: result.meta.name === '' }
  };
}

export async function openFile(options) {
  const { file, passphrase, onProgress, signal } = options || {};
  const head = new Uint8Array(await file.slice(0, fmt.V2_HEADER_BYTES).arrayBuffer());

  if (!fmt.isV2(head)) {
    guard(signal);
    const bytes = new Uint8Array(await file.arrayBuffer());
    const opened = await fmt.openBuffer({ passphrase, bytes });
    return {
      blob: new Blob([opened.bytes], { type: opened.type || 'application/octet-stream' }),
      format: opened.format,
      meta: { name: opened.name, type: opened.type, size: opened.size, nameless: false }
    };
  }

  const parts = [];
  let bytes = 0;
  const meta = await fmt.openStream({
    passphrase,
    size: file.size,
    read: fileReader(file),
    onProgress: (progress) => {
      guard(signal);
      if (onProgress) onProgress(progress);
    },
    write: (chunk) => {
      guard(signal);
      parts.push(chunk);
      bytes += chunk.length;
    }
  });

  return {
    blob: new Blob(parts, { type: meta.type || 'application/octet-stream' }),
    format: fmt.V2,
    meta: { name: meta.name, type: meta.type, size: bytes, nameless: meta.nameless }
  };
}

export async function verifyFile(options) {
  const { file, passphrase, onProgress, signal } = options || {};
  const head = new Uint8Array(await file.slice(0, fmt.V2_HEADER_BYTES).arrayBuffer());

  if (!fmt.isV2(head)) {
    guard(signal);
    const bytes = new Uint8Array(await file.arrayBuffer());
    const result = await fmt.verify({ passphrase, bytes });
    return { format: result.format, meta: { name: result.name, type: result.type, size: result.size, nameless: false } };
  }

  const meta = await fmt.openStream({
    passphrase,
    size: file.size,
    read: fileReader(file),
    write: () => {},
    onProgress: (progress) => {
      guard(signal);
      if (onProgress) onProgress(progress);
    }
  });

  return {
    format: fmt.V2,
    meta: { name: meta.name, type: meta.type, size: meta.size, nameless: meta.nameless }
  };
}

export { DEFAULT_CHUNK_SIZE, isV2, inspect, containerName } from './format.js';
