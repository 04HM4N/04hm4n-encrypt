/*
  04HM4N module worker.
  The page talks to this worker so the interface stays responsive while a
  large file is read, sealed or opened in chunks.
*/

import * as core from './lib/engine-core.js';

const tasks = new Map();

function post(id, data) {
  self.postMessage({ id, ...data });
}

function codeOf(err) {
  if (err && typeof err.code === 'string') return err.code;
  return 'INTERNAL';
}

self.onmessage = async (event) => {
  const message = event.data || {};

  if (message.cmd === 'cancel') {
    const signal = tasks.get(message.id);
    if (signal) signal.cancelled = true;
    return;
  }

  const { id, cmd, payload } = message;
  const signal = { cancelled: false };
  tasks.set(id, signal);

  const progress = (p) => post(id, { type: 'progress', progress: p });

  try {
    if (cmd === 'seal') {
      const result = await core.sealFile({ ...payload, signal, onProgress: progress });
      post(id, { type: 'done', blob: result.blob, bytes: result.bytes, meta: result.meta, format: result.format });
    } else if (cmd === 'open') {
      const result = await core.openFile({ ...payload, signal, onProgress: progress });
      post(id, { type: 'done', blob: result.blob, bytes: result.blob.size, meta: result.meta, format: result.format });
    } else if (cmd === 'verify') {
      const result = await core.verifyFile({ ...payload, signal, onProgress: progress });
      post(id, { type: 'done', meta: result.meta, format: result.format });
    } else {
      post(id, { type: 'error', code: 'INTERNAL' });
    }
  } catch (err) {
    post(id, { type: 'error', code: codeOf(err) });
  } finally {
    tasks.delete(id);
  }
};
