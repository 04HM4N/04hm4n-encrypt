/*
  04HM4N format v1 + v2 — one implementation for browser, CLI and desktop.

  v1 container:  [16 B salt][12 B IV][AES-256-GCM ciphertext + 16 B tag]
                 plaintext = [u32 headerLen BE][JSON {v,name,type,size}][file bytes]

  v2 container:  [34 B header][chunk 0][chunk 1]...
                 header = magic "04H2" | version 2 | flags | chunkSize u32 |
                          salt 16 | noncePrefix 8
                 header is the AAD of every chunk
                 chunk nonce = noncePrefix | counter u32 BE
                 plaintext stream = [u32 metaLen BE][JSON meta][file bytes]
                 meta.size = file bytes only

  Both use PBKDF2-HMAC-SHA-256, 300000 rounds, 32-byte key and AES-256-GCM
  with a 128-bit tag. No compression, no padding, no recovery path.
*/

export const V1 = 1;
export const V2 = 2;

export const KDF_ITERATIONS = 300000;
export const TAG_BYTES = 16;

export const V1_SALT_BYTES = 16;
export const V1_IV_BYTES = 12;
export const V1_HEAD_BYTES = V1_SALT_BYTES + V1_IV_BYTES;

export const V2_MAGIC = new Uint8Array([0x30, 0x34, 0x48, 0x32]); // "04H2"
export const V2_HEADER_BYTES = 34;
export const V2_FLAG_NAMELESS = 0x01;

export const MIN_CHUNK_SIZE = 64 * 1024;
export const MAX_CHUNK_SIZE = 16 * 1024 * 1024;
export const DEFAULT_CHUNK_SIZE = 4 * 1024 * 1024;
export const MAX_META_BYTES = 60 * 1024;
export const MAX_SAFE_SIZE = Number.MAX_SAFE_INTEGER;

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export class FormatError extends Error {
  constructor(message) {
    super(message || 'Not a 04HM4N container.');
    this.name = 'FormatError';
    this.code = 'FORMAT';
  }
}

export class AuthError extends Error {
  constructor(message) {
    super(message || 'Wrong passphrase or damaged container.');
    this.name = 'AuthError';
    this.code = 'AUTH';
  }
}

function subtle() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) throw new Error('Web Crypto is not available here.');
  return c.subtle;
}

function randomBytes(length) {
  const c = globalThis.crypto;
  if (!c || typeof c.getRandomValues !== 'function') throw new Error('No CSPRNG available.');
  return c.getRandomValues(new Uint8Array(length));
}

export function isV2(bytes) {
  if (!bytes || bytes.length < V2_HEADER_BYTES) return false;
  return bytes[0] === V2_MAGIC[0] && bytes[1] === V2_MAGIC[1] &&
    bytes[2] === V2_MAGIC[2] && bytes[3] === V2_MAGIC[3];
}

export async function deriveKey(passphrase, salt, usage) {
  const material = await subtle().importKey(
    'raw', encoder.encode(String(passphrase)), 'PBKDF2', false, ['deriveKey']
  );
  return subtle().deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: KDF_ITERATIONS },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    usage || ['encrypt', 'decrypt']
  );
}

function cleanName(raw) {
  let name = typeof raw === 'string' ? raw : '';
  name = name.replace(/[\\/]/g, '_').replace(/[\u0000-\u001f<>:"|?*]/g, '_').trim().slice(0, 180);
  if (!name || name === '.' || name === '..') return '';
  return name;
}

function buildMeta({ name, type, size, nameless }) {
  const meta = { v: V2, name: '', type: '', size: Number(size) || 0 };
  if (!nameless) {
    meta.name = cleanName(name);
    meta.type = typeof type === 'string' && type ? type.slice(0, 120) : 'application/octet-stream';
  }
  return meta;
}

function encodeMeta(meta) {
  const bytes = encoder.encode(JSON.stringify(meta));
  if (bytes.length > MAX_META_BYTES) throw new FormatError('Metadata too large.');
  return bytes;
}

function nonceFor(prefix, counter) {
  const nonce = new Uint8Array(12);
  nonce.set(prefix, 0);
  new DataView(nonce.buffer).setUint32(8, counter >>> 0, false);
  return nonce;
}

function clampChunkSize(value) {
  const size = Number(value) || DEFAULT_CHUNK_SIZE;
  if (size < MIN_CHUNK_SIZE) return MIN_CHUNK_SIZE;
  if (size > MAX_CHUNK_SIZE) return MAX_CHUNK_SIZE;
  return Math.floor(size);
}

/* ------------------------------------------------------------------ *
 * v2 writer
 * ------------------------------------------------------------------ */

/**
 * Seal a byte stream into a v2 container.
 * read(start, length) -> Promise<Uint8Array>   random access to the plaintext file
 * write(bytes)        -> Promise<void>|void    receives the header, then every chunk
 */
export async function sealStream(options) {
  const {
    passphrase,
    size: rawSize,
    read,
    write,
    name,
    type,
    nameless = false,
    chunkSize: rawChunkSize,
    onProgress
  } = options || {};

  const size = Number(rawSize);
  if (!Number.isSafeInteger(size) || size < 0) throw new FormatError('Bad input size.');
  if (typeof read !== 'function' || typeof write !== 'function') throw new FormatError('Missing reader or writer.');

  const chunkSize = clampChunkSize(rawChunkSize);
  const salt = randomBytes(V1_SALT_BYTES);
  const prefix = randomBytes(8);
  const meta = buildMeta({ name, type, size, nameless });
  const metaJson = encodeMeta(meta);

  const header = new Uint8Array(V2_HEADER_BYTES);
  header.set(V2_MAGIC, 0);
  header[4] = V2;
  header[5] = nameless ? V2_FLAG_NAMELESS : 0;
  new DataView(header.buffer).setUint32(6, chunkSize, false);
  header.set(salt, 10);
  header.set(prefix, 26);

  const key = await deriveKey(passphrase, salt, ['encrypt']);
  await write(header);

  const metaBlock = new Uint8Array(4 + metaJson.length);
  new DataView(metaBlock.buffer).setUint32(0, metaJson.length, false);
  metaBlock.set(metaJson, 4);

  const total = metaBlock.length + size;
  const chunkCount = Math.max(1, Math.ceil(total / chunkSize));
  let consumed = 0;
  let fileOffset = 0;
  let written = V2_HEADER_BYTES;

  for (let index = 0; index < chunkCount; index += 1) {
    const plainLength = Math.min(chunkSize, total - consumed);
    const plain = new Uint8Array(plainLength);

    const fromMeta = Math.min(metaBlock.length - consumed, plainLength);
    if (fromMeta > 0) {
      plain.set(metaBlock.subarray(consumed, consumed + fromMeta), 0);
    }
    const fromFile = plainLength - Math.max(fromMeta, 0);
    if (fromFile > 0) {
      const part = await read(fileOffset, fromFile);
      if (!part || part.length !== fromFile) throw new FormatError('Source ended early.');
      plain.set(part, fromMeta > 0 ? fromMeta : 0);
      fileOffset += fromFile;
    }

    const cipher = await subtle().encrypt(
      { name: 'AES-GCM', iv: nonceFor(prefix, index), additionalData: header, tagLength: 128 },
      key,
      plain
    );
    plain.fill(0);

    const chunk = new Uint8Array(cipher);
    await write(chunk);
    written += chunk.length;
    consumed += plainLength;

    if (onProgress) {
      onProgress({ phase: 'seal', done: Math.min(fileOffset, size), total: size, chunk: index + 1, chunks: chunkCount });
    }
  }

  return { format: V2, bytes: written, chunks: chunkCount, chunkSize, meta };
}

/* ------------------------------------------------------------------ *
 * v2 reader
 * ------------------------------------------------------------------ */

function parseV2Header(bytes) {
  if (!isV2(bytes)) throw new FormatError();
  if (bytes[4] !== V2) throw new FormatError('Unsupported container version.');
  const flags = bytes[5];
  if (flags & ~V2_FLAG_NAMELESS) throw new FormatError('Unsupported flags.');
  const view = new DataView(bytes.buffer, bytes.byteOffset, V2_HEADER_BYTES);
  const chunkSize = view.getUint32(6, false);
  if (chunkSize < MIN_CHUNK_SIZE || chunkSize > MAX_CHUNK_SIZE) throw new FormatError('Bad chunk size.');
  return {
    flags,
    chunkSize,
    salt: bytes.slice(10, 26),
    prefix: bytes.slice(26, 34),
    header: bytes.slice(0, V2_HEADER_BYTES)
  };
}

/**
 * Open a v2 container from a byte stream.
 * read(start, length) -> Promise<Uint8Array>
 * write(bytes)        -> Promise<void>|void   receives the plaintext file only
 */
export async function openStream(options) {
  const { passphrase, size: rawSize, read, write, onProgress } = options || {};
  const size = Number(rawSize);
  if (!Number.isSafeInteger(size) || size < V2_HEADER_BYTES + TAG_BYTES) throw new FormatError();
  if (typeof read !== 'function' || typeof write !== 'function') throw new FormatError('Missing reader or writer.');

  const head = await read(0, V2_HEADER_BYTES);
  const info = parseV2Header(head);
  const bodyBytes = size - V2_HEADER_BYTES;
  const chunkCount = Math.max(1, Math.ceil(bodyBytes / (info.chunkSize + TAG_BYTES)));
  const lastCipher = bodyBytes - (chunkCount - 1) * (info.chunkSize + TAG_BYTES);
  if (lastCipher < TAG_BYTES) throw new FormatError();

  const key = await deriveKey(passphrase, info.salt, ['decrypt']);
  let offset = V2_HEADER_BYTES;
  let meta = null;
  let written = 0;
  let pending = new Uint8Array(0);

  for (let index = 0; index < chunkCount; index += 1) {
    const cipherLength = index === chunkCount - 1 ? lastCipher : info.chunkSize + TAG_BYTES;
    const cipher = await read(offset, cipherLength);
    if (!cipher || cipher.length !== cipherLength) throw new FormatError('Container ended early.');
    offset += cipherLength;

    let plain;
    try {
      plain = new Uint8Array(await subtle().decrypt(
        { name: 'AES-GCM', iv: nonceFor(info.prefix, index), additionalData: info.header, tagLength: 128 },
        key,
        cipher
      ));
    } catch (err) {
      throw new AuthError();
    }

    let data = plain;
    if (index === 0) {
      if (data.length < 6) throw new FormatError();
      const metaLength = new DataView(data.buffer, data.byteOffset, 4).getUint32(0, false);
      if (metaLength < 2 || metaLength > data.length - 4 || metaLength > MAX_META_BYTES) throw new FormatError();
      let parsed;
      try {
        parsed = JSON.parse(decoder.decode(data.subarray(4, 4 + metaLength)));
      } catch (err) {
        throw new FormatError();
      }
      if (!parsed || typeof parsed !== 'object' || typeof parsed.size !== 'number') throw new FormatError();
      const nameless = (info.flags & V2_FLAG_NAMELESS) !== 0;
      meta = {
        v: V2,
        name: nameless ? '' : cleanName(parsed.name),
        type: nameless || typeof parsed.type !== 'string' ? '' : parsed.type.slice(0, 120),
        size: parsed.size,
        nameless
      };
      if (!Number.isSafeInteger(meta.size) || meta.size < 0) throw new FormatError();
      data = data.subarray(4 + metaLength);
    }

    if (data.length) {
      const copy = data.slice();
      await write(copy);
      written += copy.length;
    }

    if (onProgress) {
      onProgress({ phase: 'open', done: Math.min(written, meta ? meta.size : written), total: meta ? meta.size : written, chunk: index + 1, chunks: chunkCount });
    }
  }

  if (!meta) throw new FormatError();
  if (written !== meta.size) throw new FormatError('Size does not match the container.');
  return meta;
}

/* ------------------------------------------------------------------ *
 * v1 reader (unchanged format, byte compatible with the first release)
 * ------------------------------------------------------------------ */

function parseV1Header(bytes) {
  if (bytes.length < V1_HEAD_BYTES + TAG_BYTES) throw new FormatError();
  return {
    salt: bytes.slice(0, V1_SALT_BYTES),
    iv: bytes.slice(V1_SALT_BYTES, V1_HEAD_BYTES),
    cipher: bytes.slice(V1_HEAD_BYTES)
  };
}

async function openV1Buffer(passphrase, bytes) {
  const info = parseV1Header(bytes);
  const key = await deriveKey(passphrase, info.salt, ['decrypt']);
  let plain;
  try {
    plain = new Uint8Array(await subtle().decrypt(
      { name: 'AES-GCM', iv: info.iv, tagLength: 128 },
      key,
      info.cipher
    ));
  } catch (err) {
    throw new AuthError();
  }
  if (plain.length < 6) throw new FormatError();
  const headerLength = new DataView(plain.buffer, plain.byteOffset, 4).getUint32(0, false);
  if (headerLength < 2 || headerLength > plain.length - 4) throw new FormatError();
  let meta;
  try {
    meta = JSON.parse(decoder.decode(plain.subarray(4, 4 + headerLength)));
  } catch (err) {
    throw new FormatError();
  }
  if (!meta || typeof meta !== 'object' || typeof meta.name !== 'string') throw new FormatError();
  const data = plain.slice(4 + headerLength);
  return {
    meta: {
      v: V1,
      name: cleanName(meta.name),
      type: typeof meta.type === 'string' && meta.type ? meta.type : '',
      size: data.length,
      nameless: false
    },
    bytes: data
  };
}

/* ------------------------------------------------------------------ *
 * Buffer helpers (small and medium files, CLI fallback)
 * ------------------------------------------------------------------ */

export async function sealBuffer(options) {
  const { bytes, ...rest } = options || {};
  const source = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || new ArrayBuffer(0));
  const parts = [];
  const result = await sealStream({
    ...rest,
    size: source.length,
    read: async (start, length) => source.slice(start, start + length),
    write: (chunk) => { parts.push(chunk); }
  });
  const out = new Uint8Array(result.bytes);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export async function openBuffer(options) {
  const { bytes, passphrase } = options || {};
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || new ArrayBuffer(0));

  if (!isV2(data)) {
    const opened = await openV1Buffer(passphrase, data);
    return { ...opened.meta, bytes: opened.bytes, format: V1 };
  }

  const parts = [];
  let written = 0;
  const meta = await openStream({
    passphrase,
    size: data.length,
    read: async (start, length) => data.slice(start, start + length),
    write: (chunk) => { parts.push(chunk); written += chunk.length; }
  });
  const out = new Uint8Array(written);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return { ...meta, bytes: out, format: V2 };
}

/** Read the public part of a container without the passphrase. */
export function inspect(bytes) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || new ArrayBuffer(0));
  if (!isV2(data)) {
    return { format: V1, encrypted: true, bytes: data.length, chunkSize: null, nameless: false, chunks: null };
  }
  const info = parseV2Header(data);
  const body = data.length - V2_HEADER_BYTES;
  return {
    format: V2,
    encrypted: true,
    bytes: data.length,
    chunkSize: info.chunkSize,
    chunks: Math.max(1, Math.ceil(body / (info.chunkSize + TAG_BYTES))),
    nameless: (info.flags & V2_FLAG_NAMELESS) !== 0
  };
}

/** True when the passphrase opens the container. Does not keep the plaintext. */
export async function verify(options) {
  const { bytes, passphrase, onProgress } = options || {};
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || new ArrayBuffer(0));
  if (!isV2(data)) {
    const opened = await openV1Buffer(passphrase, data);
    return { ok: true, format: V1, name: opened.meta.name, type: opened.meta.type, size: opened.meta.size, nameless: false };
  }
  const meta = await openStream({
    passphrase,
    size: data.length,
    read: async (start, length) => data.slice(start, start + length),
    write: () => {},
    onProgress
  });
  return { ok: true, format: V2, name: meta.name, type: meta.type, size: meta.size, nameless: meta.nameless };
}

export function containerName(now) {
  const d = now ? new Date(now) : new Date();
  const p = (v) => String(v).padStart(2, '0');
  return 'locked_' + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) +
    '-' + p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds()) + '.04HM4N';
}
