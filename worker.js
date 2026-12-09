/*
  04HM4N Worker.

  - Serves the static app from /public.
  - Hosts a Discord slash-command bot on /api/discord/interactions.
    /encrypt + /decrypt + /uncrypt: attach a file, get a password modal,
    then the bot sends the result back as an ephemeral file.
    No channel ID is needed: results go to the interaction webhook.
  - /api/discord/register registers the commands and returns the invite link.

  Container formats (same as public/lib/format.js):
    v2  34-byte header "04H2", chunked AES-256-GCM, header as AAD
    v1  [16 B salt][12 B IV][ciphertext] — still read for old files

  Secrets (Sites -> Secrets):
    DISCORD_TOKEN   required
  Bindings:
    DB              D1 database for pending modal jobs
*/

const API = 'https://discord.com/api/v10';
const MAX_BYTES = 20 * 1024 * 1024;
const SALT_LEN = 16;
const IV_LEN = 12;
const ITERATIONS = 300000;
const BOT_PERMISSIONS = 1024 + 2048 + 32768; // view channel, send messages, attach files

const ED25519_ALGORITHMS = [{ name: 'Ed25519' }, { name: 'NODE-ED25519', namedCurve: 'NODE-ED25519' }];
// RFC 8032 test vector 1: empty message. Checks that Ed25519 works in this runtime.
const ED25519_TEST = {
  publicKey: 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a',
  signature: 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155' +
    '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'
};

let appCache = null;
let schemaReady = false;

function botToken(env) {
  let token = typeof env.DISCORD_TOKEN === 'string' ? env.DISCORD_TOKEN.trim() : '';
  token = token.replace(/^bot\s+/i, '').replace(/^["']+|["']+$/g, '').trim();
  return token;
}

/* ------------------------------------------------------------------ *
 * Generic helpers
 * ------------------------------------------------------------------ */

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }
  });
}

function ephemeral(content) {
  return jsonResponse({ type: 4, data: { flags: 64, content: String(content).slice(0, 1900) } });
}

function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0) throw new Error('Bad hex.');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function randomHex(bytes) {
  const data = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(data, (b) => b.toString(16).padStart(2, '0')).join('');
}

function formatBytes(n) {
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n < 1024) return n + ' B';
  const units = ['KB', 'MB', 'GB'];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return v.toFixed(v >= 10 ? 1 : 2) + ' ' + units[i];
}

function safeName(raw) {
  let name = typeof raw === 'string' ? raw : '';
  name = name.replace(/[\\/]/g, '_').replace(/[\u0000-\u001f<>:"|?*]/g, '_').trim().slice(0, 120);
  if (!name || name === '.' || name === '..') return 'restored.bin';
  return name;
}

function containerName() {
  const d = new Date();
  const p = (v) => String(v).padStart(2, '0');
  return 'locked_' + d.getUTCFullYear() + p(d.getUTCMonth() + 1) + p(d.getUTCDate()) +
    '-' + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + '.04HM4N';
}

/* ------------------------------------------------------------------ *
 * Discord app info and signatures
 * ------------------------------------------------------------------ */

async function getApp(env) {
  const token = botToken(env);
  if (!token) throw new Error('DISCORD_TOKEN fehlt.');
  const now = Date.now();
  if (appCache && appCache.token === token && now - appCache.at < 3600000) {
    return appCache;
  }
  const response = await fetch(API + '/applications/@me', {
    headers: { Authorization: 'Bot ' + token }
  });
  if (!response.ok) throw new Error('Discord App-Info fehlgeschlagen (' + response.status + ').');
  const data = await response.json();
  appCache = {
    id: String(data.id),
    verifyKey: String(data.verify_key || ''),
    token: token,
    at: now
  };
  return appCache;
}

async function verifySignature(request, env, rawBody) {
  const signature = request.headers.get('x-signature-ed25519');
  const timestamp = request.headers.get('x-signature-timestamp');
  if (!signature || !timestamp) return false;

  let app;
  try {
    app = await getApp(env);
  } catch (err) {
    return false;
  }
  if (!app.verifyKey) return false;

  const message = new TextEncoder().encode(timestamp + rawBody);
  const signatureBytes = hexToBytes(signature);
  const keyBytes = hexToBytes(app.verifyKey);

  for (const algorithm of ED25519_ALGORITHMS) {
    try {
      const key = await crypto.subtle.importKey('raw', keyBytes, algorithm, false, ['verify']);
      if (await crypto.subtle.verify(algorithm, key, signatureBytes, message)) return true;
    } catch (err) {
      /* try the next algorithm name */
    }
  }
  return false;
}

/* ------------------------------------------------------------------ *
 * Command registration
 * ------------------------------------------------------------------ */

function commandDefinitions() {
  return [
    {
      name: 'encrypt',
      description: 'Datei verschlüsseln (.04HM4N)',
      options: [{ type: 11, name: 'datei', description: 'Die Datei, die verschlüsselt wird', required: true }]
    },
    {
      name: 'decrypt',
      description: 'Container .04HM4N entschlüsseln',
      options: [{ type: 11, name: 'datei', description: 'Der .04HM4N-Container', required: true }]
    },
    {
      name: 'uncrypt',
      description: 'Container .04HM4N entschlüsseln',
      options: [{ type: 11, name: 'datei', description: 'Der .04HM4N-Container', required: true }]
    }
  ];
}

async function registerCommands(env) {
  const app = await getApp(env);
  const response = await fetch(API + '/applications/' + app.id + '/commands', {
    method: 'PUT',
    headers: {
      Authorization: 'Bot ' + botToken(env),
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(commandDefinitions())
  });
  if (!response.ok) throw new Error('Befehl-Registrierung fehlgeschlagen (' + response.status + ').');
  return response.json();
}

/* ------------------------------------------------------------------ *
 * Pending jobs (D1)
 * ------------------------------------------------------------------ */

async function ensureSchema(env) {
  if (!env.DB) throw new Error('Datenbank fehlt.');
  if (schemaReady) return;
  await env.DB.prepare(
    'CREATE TABLE IF NOT EXISTS pending (' +
    'job_key TEXT PRIMARY KEY, op TEXT NOT NULL, url TEXT NOT NULL, name TEXT NOT NULL, ' +
    'type TEXT NOT NULL, size INTEGER NOT NULL, user_id TEXT NOT NULL, created_at INTEGER NOT NULL)'
  ).run();
  schemaReady = true;
}

async function savePending(env, job) {
  await ensureSchema(env);
  await env.DB.prepare(
    'INSERT OR REPLACE INTO pending (job_key, op, url, name, type, size, user_id, created_at) ' +
    'VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
  ).bind(job.key, job.op, job.url, job.name, job.type, job.size, job.userId, job.createdAt).run();
  await env.DB.prepare('DELETE FROM pending WHERE created_at < ?').bind(Date.now() - 3600000).run();
}

async function getPending(env, key) {
  await ensureSchema(env);
  return env.DB.prepare('SELECT * FROM pending WHERE job_key = ?').bind(key).first();
}

async function deletePending(env, key) {
  await ensureSchema(env);
  await env.DB.prepare('DELETE FROM pending WHERE job_key = ?').bind(key).run();
}

/* ------------------------------------------------------------------ *
 * Crypto (same container format as the web app)
 * ------------------------------------------------------------------ */

function codedError(code, message) {
  const err = new Error(message);
  err.code = code;
  return err;
}

async function deriveKey(password, salt) {
  const base = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(password),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt: salt, iterations: ITERATIONS, hash: 'SHA-256' },
    base,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

export async function encryptPayload(password, fileBytes, meta) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const iv = crypto.getRandomValues(new Uint8Array(IV_LEN));

  const header = new TextEncoder().encode(JSON.stringify({
    v: 1,
    name: meta.name,
    type: meta.type,
    size: meta.size
  }));

  const plain = new Uint8Array(4 + header.length + fileBytes.length);
  new DataView(plain.buffer).setUint32(0, header.length, false);
  plain.set(header, 4);
  plain.set(fileBytes, 4 + header.length);

  const key = await deriveKey(password, salt);
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv, tagLength: 128 }, key, plain);

  const out = new Uint8Array(SALT_LEN + IV_LEN + cipher.byteLength);
  out.set(salt, 0);
  out.set(iv, SALT_LEN);
  out.set(new Uint8Array(cipher), SALT_LEN + IV_LEN);
  return out;
}

/* ---- v2 container (chunked) ---- */

const V2_MAGIC = new Uint8Array([0x30, 0x34, 0x48, 0x32]); // "04H2"
const V2_HEADER_BYTES = 34;
const V2_CHUNK = 4 * 1024 * 1024;
const V2_FLAG_NAMELESS = 0x01;
const V2_MAX_META = 60 * 1024;

export function isV2Container(bytes) {
  return bytes.length >= V2_HEADER_BYTES &&
    bytes[0] === V2_MAGIC[0] && bytes[1] === V2_MAGIC[1] &&
    bytes[2] === V2_MAGIC[2] && bytes[3] === V2_MAGIC[3];
}

function v2Nonce(prefix, counter) {
  const nonce = new Uint8Array(12);
  nonce.set(prefix, 0);
  new DataView(nonce.buffer).setUint32(8, counter >>> 0, false);
  return nonce;
}

export async function encryptPayloadV2(password, fileBytes, meta) {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const prefix = crypto.getRandomValues(new Uint8Array(8));
  const chunkSize = V2_CHUNK;

  const header = new Uint8Array(V2_HEADER_BYTES);
  header.set(V2_MAGIC, 0);
  header[4] = 2;
  header[5] = meta.nameless ? V2_FLAG_NAMELESS : 0;
  new DataView(header.buffer).setUint32(6, chunkSize, false);
  header.set(salt, 10);
  header.set(prefix, 26);

  const metaJson = new TextEncoder().encode(JSON.stringify({
    v: 2,
    name: meta.nameless ? '' : meta.name,
    type: meta.nameless ? '' : meta.type,
    size: meta.size
  }));
  if (metaJson.length > V2_MAX_META) throw codedError('FORMAT', 'Metadaten zu groß.');

  const metaBlock = new Uint8Array(4 + metaJson.length);
  new DataView(metaBlock.buffer).setUint32(0, metaJson.length, false);
  metaBlock.set(metaJson, 4);

  const key = await deriveKey(password, salt);
  const total = metaBlock.length + fileBytes.length;
  const chunkCount = Math.max(1, Math.ceil(total / chunkSize));

  const parts = [header];
  let offset = 0;
  let fileOffset = 0;

  for (let index = 0; index < chunkCount; index += 1) {
    const length = Math.min(chunkSize, total - offset);
    const plain = new Uint8Array(length);
    const fromMeta = Math.max(0, Math.min(metaBlock.length - offset, length));
    if (fromMeta > 0) {
      plain.set(metaBlock.subarray(offset, offset + fromMeta), 0);
      offset += fromMeta;
    }
    const fromFile = length - fromMeta;
    if (fromFile > 0) {
      plain.set(fileBytes.subarray(fileOffset, fileOffset + fromFile), fromMeta);
      fileOffset += fromFile;
      offset += fromFile;
    }

    const cipher = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: v2Nonce(prefix, index), additionalData: header, tagLength: 128 },
      key,
      plain
    ));
    parts.push(cipher);
  }

  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(length);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }
  return out;
}

export async function decryptPayloadV2(password, bytes) {
  if (bytes.length < V2_HEADER_BYTES + 16) throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');
  if (bytes[4] !== 2) throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');
  const flags = bytes[5];
  if (flags & ~V2_FLAG_NAMELESS) throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');

  const header = bytes.slice(0, V2_HEADER_BYTES);
  const view = new DataView(header.buffer, header.byteOffset, V2_HEADER_BYTES);
  const chunkSize = view.getUint32(6, false);
  if (chunkSize < 64 * 1024 || chunkSize > 16 * 1024 * 1024) throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');

  const salt = header.slice(10, 26);
  const prefix = header.slice(26, 34);
  const bodyBytes = bytes.length - V2_HEADER_BYTES;
  const chunkCount = Math.max(1, Math.ceil(bodyBytes / (chunkSize + 16)));
  const lastCipher = bodyBytes - (chunkCount - 1) * (chunkSize + 16);
  if (lastCipher < 16) throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');

  const key = await deriveKey(password, salt);
  const decoder = new TextDecoder();
  const parts = [];
  let offset = V2_HEADER_BYTES;
  let meta = null;
  let total = 0;

  for (let index = 0; index < chunkCount; index += 1) {
    const cipherLength = index === chunkCount - 1 ? lastCipher : chunkSize + 16;
    const cipher = bytes.subarray(offset, offset + cipherLength);
    offset += cipherLength;

    let plain;
    try {
      plain = new Uint8Array(await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: v2Nonce(prefix, index), additionalData: header, tagLength: 128 },
        key,
        cipher
      ));
    } catch (err) {
      throw codedError('AUTH', 'Falsches Passwort oder beschädigter Container.');
    }

    let data = plain;
    if (index === 0) {
      if (data.length < 6) throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');
      const metaLength = new DataView(data.buffer, data.byteOffset, 4).getUint32(0, false);
      if (metaLength < 2 || metaLength > data.length - 4 || metaLength > V2_MAX_META) {
        throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');
      }
      let parsed;
      try {
        parsed = JSON.parse(decoder.decode(data.subarray(4, 4 + metaLength)));
      } catch (err) {
        throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');
      }
      if (!parsed || typeof parsed !== 'object' || typeof parsed.size !== 'number') {
        throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');
      }
      const nameless = (flags & V2_FLAG_NAMELESS) !== 0;
      meta = {
        name: nameless ? 'restored.bin' : safeName(parsed.name),
        type: nameless || typeof parsed.type !== 'string' || !parsed.type
          ? 'application/octet-stream'
          : parsed.type,
        size: parsed.size,
        nameless: nameless
      };
      data = data.subarray(4 + metaLength);
    }

    if (data.length) {
      parts.push(data.slice());
      total += data.length;
    }
  }

  if (!meta || total !== meta.size) throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');

  const out = new Uint8Array(total);
  let at = 0;
  for (const part of parts) {
    out.set(part, at);
    at += part.length;
  }

  return { name: meta.name, type: meta.type, size: total, buffer: out.buffer };
}

/** Opens a v2 or a v1 container. */
export async function decryptContainer(password, bytes) {
  return isV2Container(bytes) ? decryptPayloadV2(password, bytes) : decryptPayload(password, bytes);
}

async function decryptPayload(password, bytes) {
  if (bytes.length < SALT_LEN + IV_LEN + 16) throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');

  const salt = bytes.slice(0, SALT_LEN);
  const iv = bytes.slice(SALT_LEN, SALT_LEN + IV_LEN);
  const cipher = bytes.slice(SALT_LEN + IV_LEN);

  const key = await deriveKey(password, salt);
  let plainBuffer;
  try {
    plainBuffer = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: iv, tagLength: 128 }, key, cipher);
  } catch (err) {
    throw codedError('AUTH', 'Falsches Passwort oder beschädigter Container.');
  }

  const plain = new Uint8Array(plainBuffer);
  if (plain.length < 6) throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');
  const headerLen = new DataView(plain.buffer, plain.byteOffset, 4).getUint32(0, false);
  if (headerLen < 2 || headerLen > plain.length - 4) throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');

  let meta;
  try {
    meta = JSON.parse(new TextDecoder().decode(plain.subarray(4, 4 + headerLen)));
  } catch (err) {
    throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');
  }
  if (!meta || typeof meta.name !== 'string') throw codedError('FORMAT', 'Keine gültige .04HM4N-Datei.');

  const data = plain.slice(4 + headerLen);
  return {
    name: safeName(meta.name),
    type: typeof meta.type === 'string' && meta.type ? meta.type : 'application/octet-stream',
    size: data.length,
    buffer: data.buffer
  };
}

/* ------------------------------------------------------------------ *
 * Interaction handling
 * ------------------------------------------------------------------ */

async function handleCommand(interaction, env) {
  const name = interaction.data && interaction.data.name;
  const op = name === 'encrypt' ? 'encrypt' : (name === 'decrypt' || name === 'uncrypt' ? 'decrypt' : null);
  if (!op) return ephemeral('Unbekannter Befehl.');

  const options = Array.isArray(interaction.data.options) ? interaction.data.options : [];
  const fileOption = options.find((option) => option.name === 'datei');
  const attachmentId = fileOption && fileOption.value;
  const attachments = interaction.data.resolved && interaction.data.resolved.attachments;
  const attachment = attachmentId && attachments ? attachments[attachmentId] : null;

  if (!attachment || !attachment.url) {
    return ephemeral('Bitte hänge eine Datei an.');
  }
  if (Number(attachment.size) > MAX_BYTES) {
    return ephemeral('Datei zu groß. Discord erlaubt 20 MB. Nutze die Website für größere Dateien.');
  }
  if (op === 'encrypt' && Number(attachment.size) > MAX_BYTES - 2048) {
    return ephemeral('Datei ist für Discord knapp zu groß. Nutze die Website für Dateien ab 20 MB.');
  }
  if (op === 'decrypt' && !/\.04hm4n$/i.test(String(attachment.filename || ''))) {
    return ephemeral('Bitte hänge eine .04HM4N-Datei an.');
  }

  const key = randomHex(12);
  try {
    await savePending(env, {
      key: key,
      op: op,
      url: attachment.url,
      name: safeName(attachment.filename),
      type: attachment.content_type || 'application/octet-stream',
      size: Number(attachment.size) || 0,
      userId: (interaction.member && interaction.member.user ? interaction.member.user.id : interaction.user && interaction.user.id) || '',
      createdAt: Date.now()
    });
  } catch (err) {
    return ephemeral('Speicher nicht verfügbar. Bitte später erneut versuchen.');
  }

  return jsonResponse({
    type: 9,
    data: {
      custom_id: 'job:' + key,
      title: op === 'encrypt' ? 'Passwort festlegen' : 'Passwort eingeben',
      components: [{
        type: 1,
        components: [{
          type: 4,
          custom_id: 'password',
          label: 'Passwort',
          style: 1,
          min_length: op === 'encrypt' ? 8 : 1,
          max_length: 100,
          required: true,
          placeholder: op === 'encrypt' ? 'Mindestens 8 Zeichen' : 'Passwort des Containers'
        }]
      }]
    }
  });
}

async function handleModal(interaction, env, ctx) {
  const customId = interaction.data && interaction.data.custom_id;
  if (!customId || !customId.startsWith('job:')) return ephemeral('Ungültiger Auftrag.');
  const key = customId.slice(4);
  const userId = (interaction.member && interaction.member.user ? interaction.member.user.id : interaction.user && interaction.user.id) || '';

  const password = interaction.data.components &&
    interaction.data.components[0] &&
    interaction.data.components[0].components &&
    interaction.data.components[0].components[0] &&
    interaction.data.components[0].components[0].value;

  if (!password) return ephemeral('Kein Passwort eingegeben.');

  let job;
  try {
    job = await getPending(env, key);
  } catch (err) {
    return ephemeral('Speicher nicht verfügbar. Bitte später erneut versuchen.');
  }
  if (!job || String(job.user_id) !== String(userId)) {
    return ephemeral('Auftrag abgelaufen. Nutze den Befehl erneut.');
  }

  try {
    await deletePending(env, key);
  } catch (err) {
    /* ignore, the job runs anyway */
  }

  ctx.waitUntil(processJob(env, job, password, interaction).catch(() => {}));

  return jsonResponse({
    type: 4,
    data: {
      flags: 64,
      content: job.op === 'encrypt' ? 'Verschlüssele Datei...' : 'Entschlüssele Datei...'
    }
  });
}

async function sendFollowupFile(env, interaction, filename, buffer, content, mimeType) {
  const app = await getApp(env);
  const form = new FormData();
  form.append('payload_json', JSON.stringify({
    flags: 64,
    content: content,
    allowed_mentions: { parse: [] },
    attachments: [{ id: 0, filename: filename }]
  }));
  form.append('files[0]', new Blob([buffer], { type: mimeType || 'application/octet-stream' }), filename);

  const response = await fetch(API + '/webhooks/' + app.id + '/' + interaction.token + '?wait=true', {
    method: 'POST',
    body: form
  });
  if (!response.ok) throw new Error('Discord-Upload fehlgeschlagen (' + response.status + ').');
}

async function sendFollowupText(env, interaction, content) {
  const app = await getApp(env);
  const response = await fetch(API + '/webhooks/' + app.id + '/' + interaction.token, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ flags: 64, content: String(content).slice(0, 1900) })
  });
  if (!response.ok) throw new Error('Discord-Nachricht fehlgeschlagen (' + response.status + ').');
}

async function processJob(env, job, password, interaction) {
  try {
    const response = await fetch(job.url);
    if (!response.ok) throw new Error('Datei konnte nicht geladen werden. Sende sie erneut.');
    const source = await response.arrayBuffer();
    if (source.byteLength > MAX_BYTES) throw new Error('Datei zu groß für Discord (max. 20 MB).');

    if (job.op === 'encrypt') {
      const container = await encryptPayloadV2(password, new Uint8Array(source), {
        name: job.name,
        type: job.type,
        size: source.byteLength,
        nameless: false
      });
      if (container.byteLength > MAX_BYTES) {
        throw new Error('Der Container ist über 20 MB. Nutze die Website für diese Datei.');
      }
      await sendFollowupFile(
        env,
        interaction,
        containerName(),
        container.buffer,
        'Verschlüsselt · ' + formatBytes(container.byteLength),
        'application/octet-stream'
      );
    } else {
      let restored;
      try {
        restored = await decryptContainer(password, new Uint8Array(source));
      } catch (err) {
        throw new Error(err && err.code === 'AUTH'
          ? 'Falsches Passwort oder beschädigter Container.'
          : 'Keine gültige .04HM4N-Datei.');
      }
      await sendFollowupFile(
        env,
        interaction,
        restored.name,
        restored.buffer,
        'Entschlüsselt · ' + formatBytes(restored.size),
        restored.type
      );
    }
  } catch (err) {
    try {
      await sendFollowupText(env, interaction, err && err.message ? err.message : 'Verarbeitung fehlgeschlagen.');
    } catch (fail) {
      /* interaction token expired or Discord error */
    }
  }
}

async function handleInteraction(request, env, ctx) {
  if (request.method !== 'POST') return jsonResponse({ error: 'Nur POST.' }, 405);
  if (!botToken(env)) {
    return jsonResponse({ error: 'DISCORD_TOKEN als Site-Secret speichern.' }, 503);
  }

  const rawBody = await request.text();
  let valid = false;
  try {
    valid = await verifySignature(request, env, rawBody);
  } catch (err) {
    valid = false;
  }
  if (!valid) return new Response('Bad request signature.', { status: 401 });

  let interaction;
  try {
    interaction = JSON.parse(rawBody);
  } catch (err) {
    return jsonResponse({ error: 'Ungültiges JSON.' }, 400);
  }

  if (interaction.type === 1) {
    ctx.waitUntil(registerCommands(env).catch(() => {}));
    return jsonResponse({ type: 1 });
  }
  if (interaction.type === 2) {
    return handleCommand(interaction, env);
  }
  if (interaction.type === 5) {
    return handleModal(interaction, env, ctx);
  }
  return ephemeral('Nicht unterstützte Interaktion.');
}

async function ed25519SelfTest() {
  try {
    const keyBytes = hexToBytes(ED25519_TEST.publicKey);
    const signature = hexToBytes(ED25519_TEST.signature);
    for (const algorithm of ED25519_ALGORITHMS) {
      try {
        const key = await crypto.subtle.importKey('raw', keyBytes, algorithm, false, ['verify']);
        if (await crypto.subtle.verify(algorithm, key, signature, new Uint8Array(0))) {
          return algorithm.name;
        }
      } catch (err) {
        /* try the next algorithm name */
      }
    }
  } catch (err) {
    /* fall through */
  }
  return null;
}

/* Diagnostic route. It never prints the token. */
async function handleStatus(env) {
  const token = botToken(env);
  const out = {
    endpoint: '/api/discord/interactions',
    tokenSet: Boolean(token),
    ed25519: await ed25519SelfTest()
  };
  if (!token) {
    out.error = 'DISCORD_TOKEN als Site-Secret speichern (Sites -> 04hm4n -> Secrets -> Production).';
    return jsonResponse(out, 503);
  }
  try {
    const app = await getApp(env);
    out.appId = app.id;
    out.verifyKeySet = Boolean(app.verifyKey);
    out.inviteUrl = 'https://discord.com/oauth2/authorize?client_id=' + app.id +
      '&scope=bot%20applications.commands&permissions=' + BOT_PERMISSIONS;
    out.ok = true;
    return jsonResponse(out);
  } catch (err) {
    out.ok = false;
    out.error = err && err.message ? err.message : 'Discord-Token ungültig.';
    return jsonResponse(out, 502);
  }
}

async function handleRegister(env) {
  if (!botToken(env)) {
    return jsonResponse({ ok: false, error: 'DISCORD_TOKEN als Site-Secret speichern.' }, 503);
  }
  try {
    const app = await getApp(env);
    const commands = await registerCommands(env);
    return jsonResponse({
      ok: true,
      appId: app.id,
      commands: Array.isArray(commands) ? commands.map((command) => '/' + command.name) : [],
      inviteUrl: 'https://discord.com/oauth2/authorize?client_id=' + app.id +
        '&scope=bot%20applications.commands&permissions=' + BOT_PERMISSIONS
    });
  } catch (err) {
    return jsonResponse({ ok: false, error: err && err.message ? err.message : 'Registrierung fehlgeschlagen.' }, 502);
  }
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (url.pathname === '/api/health') {
      return jsonResponse({
        ok: true,
        configured: Boolean(botToken(env)),
        maxBytes: MAX_BYTES
      });
    }

    if (url.pathname === '/api/discord/status') {
      return handleStatus(env);
    }

    if (url.pathname === '/api/discord/interactions') {
      return handleInteraction(request, env, ctx);
    }

    if (url.pathname === '/api/discord/register') {
      return handleRegister(env);
    }

    return env.ASSETS.fetch(request);
  }
};
