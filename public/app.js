'use strict';

/*
  04HM4N — local file vault (UI)

  Format v1: [16 B salt][12 B IV][AES-256-GCM ciphertext + tag]
  Format v2: 34-byte header ("04H2") + chunked AES-256-GCM, see lib/format.js

  All crypto runs in ./lib/format.js, normally inside the module worker
  ./engine.js. If the worker cannot start, the same module runs on the main
  thread so the app still works.
*/

const WORDS = (
  'apfel berg blume bruecke dach donau ecke eimer eisen elster erbse faden fahrrad falter ' +
  'feder feld fenster feuer fisch flasche fluss forst fuchs gabel garten geist glas glueck ' +
  'gold gras gurke hafen halle hammer hand harfe haus hebel heft heim hemd herd herz himmel ' +
  'hof holz huette huegel insel jacke jahr jaeger kabel kahn kalender kammer kanal kanne ' +
  'karte kasten keller kerze kette kiesel kind kirche kissen klee klinge knochen koch kohle ' +
  'kolben kompass koenig korb korn kraft kragen kranz kreis kresse kreuz krug kuchen kugel ' +
  'kupfer lampe land laterne laub lauch lauf leder lehm leine leiter licht lied lippe loch ' +
  'lohn luft luke lunge mager mahl mantel markt maske mast mauer maus meer mehl meile meister ' +
  'mensch messer milch mint mitte moos morgen motor muehle muenze mut nabel nacht nadel nagel ' +
  'name narbe natur nebel nest netz nichte norden note nudel nummer nut ofen ohr orden orgel ' +
  'osten paket palm papier park pelz pfeil pferd pflanze pflug pilz plan platz plombe post ' +
  'preis probe puppe quelle rad rahmen rand ranke rat rauch raum recht rede regen reis reihe ' +
  'rest riegel ring rinde robbe rock rohr rose rost saat salz sand schaf schale schein scherz ' +
  'schiff schirm schlaf schloss schnee schuh schule schutz seil seite sense silber sommer ' +
  'sonne spatz speck speer spiel sporn spur stab stadt stahl stand stein stern steuer stift ' +
  'stock stoff stolz strand stroh stube stufe stuhl sturm sumpf tag tal tanz tasse taube ' +
  'teller teppich tief tier tinte tisch tochter topf tor traum treppe truhe tulpe turm ufer ' +
  'uhr umweg vase vater vogel wachs wagen wald wand ware warm watte weg weide wein welle welt ' +
  'werk wert wesen wiese wind winter wirbel wissen wolke wort wunder wurf wurm zahn zange zaun ' +
  'zeit zelt ziegel ziel zimmer zinn zirkel zorn zucker zug zwerg'
).split(' ');

const I18N = {
  de: {
    'tab.encrypt': 'Verschlüsseln',
    'tab.decrypt': 'Entschlüsseln',
    'tab.verify': 'Prüfen',
    'dz.title': 'Datei hier ablegen',
    'dz.titleMore': 'Weitere Dateien ablegen',
    'dz.or': 'oder',
    'dz.browse': 'durchsuchen',
    'dz.noUpload': 'kein Upload',
    'dz.multi': 'Mehrere Dateien möglich',
    'hint.size': 'Keine Größenbegrenzung · große Dateien laufen in Blöcken, wenig RAM nötig',
    'pw.label': 'Passwort',
    'pw.show': 'ANZEIGEN',
    'pw.hide': 'VERBERGEN',
    'pw.placeholder': 'Passwort eingeben',
    'pw.genWords': 'Passphrase · 6 Wörter',
    'pw.genRandom': 'Zufall',
    'pw.copy': 'Kopieren',
    'pw.qr': 'QR',
    'nameless.label': 'Namenloser Container',
    'nameless.hint': 'Name und Typ bleiben draußen. Beim Öffnen fragt die App danach.',
    'out.label': 'Tarnname (optional)',
    'out.placeholder': 'locked_<timestamp>.04HM4N',
    'out.hint': 'Ohne Angabe wird ein neutraler Name erzeugt. Die Endung .04HM4N wird automatisch ergänzt.',
    'btn.encrypt': 'Verschlüsseln',
    'btn.decrypt': 'Entschlüsseln',
    'btn.verify': 'Container prüfen',
    'btn.cancel': 'Abbrechen',
    'btn.save': 'Speichern',
    'proc.title': 'Process',
    'log.start': 'Start',
    'log.file': 'Datei',
    'log.done': 'fertig',
    'log.saved': 'bereit zum Speichern',
    'log.verified': 'Passwort passt, Container ist lesbar',
    'log.nameless': 'Container ohne Namen — bitte beim Speichern einen Namen wählen',
    'err.noFile': 'Bitte wähle eine Datei.',
    'err.pwShort': 'Das Passwort braucht mindestens 8 Zeichen.',
    'err.pwEmpty': 'Bitte gib das Passwort ein.',
    'err.auth': 'Falsches Passwort oder beschädigter Container.',
    'err.format': 'Keine gültige .04HM4N-Datei.',
    'err.internal': 'Verarbeitung fehlgeschlagen.',
    'err.cancel': 'Abgebrochen.',
    'err.qr': 'QR-Code konnte nicht erzeugt werden.',
    'strength.0': '—',
    'strength.1': 'SCHWACH',
    'strength.2': 'MITTEL',
    'strength.3': 'GUT',
    'strength.4': 'STARK',
    'foot.docs': 'Whitepaper',
    'foot.brand': 'Brand',
    'foot.install': 'Installieren',
    'foot.reset': 'Reset / Speicher leeren',
    'foot.note': 'Kein Netzwerk · Kein Storage · Reset nullt RAM-Referenzen; JS-Strings sind nicht überschreibbar.',
    'qr.title': 'Passwort als QR',
    'qr.close': 'Schließen',
    'qr.hint': 'Scanne den Code mit dem Handy. Er enthält das Passwort im Klartext — zeig ihn niemandem.',
    'drop.label': 'Dateien wählen oder ablegen',
    'file.remove': 'Entfernen'
  },
  en: {
    'tab.encrypt': 'Encrypt',
    'tab.decrypt': 'Decrypt',
    'tab.verify': 'Check',
    'dz.title': 'Drop a file here',
    'dz.titleMore': 'Drop more files',
    'dz.or': 'or',
    'dz.browse': 'browse',
    'dz.noUpload': 'no upload',
    'dz.multi': 'Several files at once',
    'hint.size': 'No size limit · large files run in chunks, low RAM use',
    'pw.label': 'Passphrase',
    'pw.show': 'SHOW',
    'pw.hide': 'HIDE',
    'pw.placeholder': 'Enter the passphrase',
    'pw.genWords': 'Passphrase · 6 words',
    'pw.genRandom': 'Random',
    'pw.copy': 'Copy',
    'pw.qr': 'QR',
    'nameless.label': 'Nameless container',
    'nameless.hint': 'Name and type stay out. The app asks for a name when you open it.',
    'out.label': 'Cover name (optional)',
    'out.placeholder': 'locked_<timestamp>.04HM4N',
    'out.hint': 'Without a name a neutral one is created. The .04HM4N ending is added for you.',
    'btn.encrypt': 'Encrypt',
    'btn.decrypt': 'Decrypt',
    'btn.verify': 'Check container',
    'btn.cancel': 'Cancel',
    'btn.save': 'Save',
    'proc.title': 'Process',
    'log.start': 'Start',
    'log.file': 'File',
    'log.done': 'done',
    'log.saved': 'ready to save',
    'log.verified': 'Passphrase fits, the container opens',
    'log.nameless': 'Container has no name — choose a name when you save',
    'err.noFile': 'Choose a file first.',
    'err.pwShort': 'The passphrase needs at least 8 characters.',
    'err.pwEmpty': 'Enter the passphrase.',
    'err.auth': 'Wrong passphrase or damaged container.',
    'err.format': 'Not a valid .04HM4N file.',
    'err.internal': 'Processing failed.',
    'err.cancel': 'Cancelled.',
    'err.qr': 'Could not build the QR code.',
    'strength.0': '—',
    'strength.1': 'WEAK',
    'strength.2': 'FAIR',
    'strength.3': 'GOOD',
    'strength.4': 'STRONG',
    'foot.docs': 'Whitepaper',
    'foot.brand': 'Brand',
    'foot.install': 'Install',
    'foot.reset': 'Reset / clear memory',
    'foot.note': 'No network · No storage · Reset clears RAM references; JS strings cannot be overwritten.',
    'qr.title': 'Passphrase as QR',
    'qr.close': 'Close',
    'qr.hint': 'Scan the code with your phone. It holds the passphrase in clear text — show it to nobody.',
    'drop.label': 'Choose or drop files',
    'file.remove': 'Remove'
  }
};

const $ = (id) => document.getElementById(id);

const els = {
  tabs: $('tabs'),
  tabEncrypt: $('tab-encrypt'),
  tabDecrypt: $('tab-decrypt'),
  tabVerify: $('tab-verify'),
  panel: $('panel'),
  dropzone: $('dropzone'),
  fileInput: $('fileInput'),
  dzEmpty: $('dzEmpty'),
  dzTitle: $('dzTitle'),
  fileList: $('fileList'),
  password: $('password'),
  togglePw: $('togglePw'),
  strength: $('strength'),
  strengthLabel: $('strengthLabel'),
  genWords: $('genWords'),
  genRandom: $('genRandom'),
  copyPw: $('copyPw'),
  qrPw: $('qrPw'),
  namelessRow: $('namelessRow'),
  nameless: $('nameless'),
  outputField: $('outputField'),
  outputName: $('outputName'),
  process: $('process'),
  progressValue: $('progressValue'),
  progressBar: $('progressBar'),
  progressBarWrap: $('progressBarWrap'),
  log: $('log'),
  actionBtn: $('actionBtn'),
  cancelBtn: $('cancelBtn'),
  results: $('results'),
  resetBtn: $('resetBtn'),
  installBtn: $('installBtn'),
  qrPanel: $('qrPanel'),
  qrBody: $('qrBody'),
  qrClose: $('qrClose'),
  qrTitle: $('qrTitle')
};

const state = {
  mode: 'encrypt',
  files: [],
  lang: 'de',
  busy: false,
  worker: null,
  workerBroken: false,
  pending: new Map(),
  seq: 0,
  inlineSignal: null,
  generatedBits: 0,
  installEvent: null,
  qrOpen: false,
  lastFocus: null
};

function t(key, vars) {
  const table = I18N[state.lang] || I18N.de;
  let text = table[key] !== undefined ? table[key] : (I18N.de[key] !== undefined ? I18N.de[key] : key);
  if (vars) {
    Object.keys(vars).forEach((name) => {
      text = text.replace('{' + name + '}', vars[name]);
    });
  }
  return text;
}

/* ------------------------------------------------------------------ *
 * Language
 * ------------------------------------------------------------------ */

function initialLang() {
  const param = new URLSearchParams(location.search).get('lang');
  if (param === 'en' || param === 'de') return param;
  const nav = (navigator.language || 'de').slice(0, 2).toLowerCase();
  return nav === 'en' ? 'en' : 'de';
}

function applyLang(lang) {
  state.lang = lang === 'en' ? 'en' : 'de';
  document.documentElement.lang = state.lang;

  document.querySelectorAll('[data-i18n]').forEach((node) => {
    node.textContent = t(node.getAttribute('data-i18n'));
  });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((node) => {
    node.setAttribute('placeholder', t(node.getAttribute('data-i18n-placeholder')));
  });
  document.querySelectorAll('[data-i18n-aria]').forEach((node) => {
    node.setAttribute('aria-label', t(node.getAttribute('data-i18n-aria')));
  });

  document.querySelectorAll('.lang-btn').forEach((button) => {
    const active = button.getAttribute('data-lang') === state.lang;
    button.classList.toggle('is-active', active);
    button.setAttribute('aria-pressed', active ? 'true' : 'false');
  });

  els.dropzone.setAttribute('aria-label', t('drop.label'));
  els.dzTitle.textContent = state.files.length ? t('dz.titleMore') : t('dz.title');
  els.actionBtn.textContent = t('btn.' + state.mode);
  els.togglePw.textContent = els.password.type === 'password' ? t('pw.show') : t('pw.hide');

  updateStrength();
  renderFiles();
  renderResults();

  const url = new URL(location.href);
  if (state.lang === 'de') url.searchParams.delete('lang'); else url.searchParams.set('lang', 'en');
  history.replaceState(null, '', url.toString());
}

/* ------------------------------------------------------------------ *
 * Mode and files
 * ------------------------------------------------------------------ */

function setMode(mode) {
  state.mode = mode;
  els.tabs.setAttribute('data-mode', mode);
  [els.tabEncrypt, els.tabDecrypt, els.tabVerify].forEach((tab) => {
    const active = tab.id === 'tab-' + mode;
    tab.classList.toggle('is-active', active);
    tab.setAttribute('aria-selected', active ? 'true' : 'false');
    tab.tabIndex = active ? 0 : -1;
  });
  els.panel.setAttribute('aria-labelledby', 'tab-' + mode);

  const encrypt = mode === 'encrypt';
  els.outputField.hidden = !encrypt;
  els.namelessRow.hidden = !encrypt;
  els.fileInput.setAttribute('accept', encrypt ? '' : '.04hm4n,.04HM4N,application/octet-stream');
  els.actionBtn.textContent = t('btn.' + mode);
  els.fileInput.value = '';

  /* a container from the encrypt tab is not a valid input for itself */
  state.files = [];
  state.results = [];
  els.log.innerHTML = '';
  els.process.hidden = true;
  els.fileList.innerHTML = '';
  els.fileList.hidden = true;
  els.dzTitle.textContent = t('dz.title');
  clearResults();
  setProgress(0);
  syncActionState();
}

function formatBytes(n) {
  if (typeof n !== 'number' || !isFinite(n) || n < 0) return '—';
  if (n < 1024) return n + ' B';
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = n / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return value.toFixed(value >= 10 ? 1 : 2) + ' ' + units[i];
}

function addFiles(list) {
  const incoming = Array.from(list || []);
  let added = 0;
  incoming.forEach((file) => {
    const exists = state.files.some((entry) => entry.file.name === file.name &&
      entry.file.size === file.size && entry.file.lastModified === file.lastModified);
    if (!exists) {
      state.files.push({ file });
      added += 1;
    }
  });
  if (added) {
    renderFiles();
    syncActionState();
    logLine(t('log.start') + ' · ' + state.files.length + ' × ' + t('log.file'), 'run');
  }
}

function removeFile(index) {
  state.files.splice(index, 1);
  renderFiles();
  syncActionState();
}

function syncActionState() {
  els.actionBtn.disabled = state.busy || state.files.length === 0;
}

function renderFiles() {
  els.fileList.innerHTML = '';
  const many = state.files.length > 0;
  els.dropzone.classList.toggle('has-files', many);
  els.dzEmpty.hidden = false;
  els.dzTitle.textContent = many ? t('dz.titleMore') : t('dz.title');
  els.fileList.hidden = state.files.length === 0;

  state.files.forEach((entry, index) => {
    const item = document.createElement('li');
    item.className = 'file-item';

    const tag = document.createElement('span');
    tag.className = 'dz-tag';
    tag.textContent = String(index + 1).padStart(2, '0');

    const main = document.createElement('div');
    main.className = 'dz-file-main';
    const name = document.createElement('p');
    name.className = 'dz-name';
    name.textContent = entry.file.name;
    const meta = document.createElement('p');
    meta.className = 'dz-meta';
    meta.textContent = formatBytes(entry.file.size) + (entry.file.type ? ' · ' + entry.file.type : '');
    main.append(name, meta);

    const remove = document.createElement('button');
    remove.type = 'button';
    remove.className = 'icon-btn';
    remove.setAttribute('aria-label', t('file.remove') + ': ' + entry.file.name);
    remove.textContent = '×';
    remove.addEventListener('click', (event) => {
      event.stopPropagation();
      if (state.busy) return;
      removeFile(index);
    });

    item.append(tag, main, remove);
    els.fileList.append(item);
  });
}

/* ------------------------------------------------------------------ *
 * Passphrase helpers
 * ------------------------------------------------------------------ */

function randomInt(max) {
  const values = new Uint32Array(1);
  crypto.getRandomValues(values);
  return values[0] % max;
}

function generateWords() {
  const parts = [];
  for (let i = 0; i < 6; i += 1) parts.push(WORDS[randomInt(WORDS.length)]);
  const digits = String(randomInt(900) + 100);
  state.generatedBits = 6 * Math.log2(WORDS.length) + Math.log2(900);
  return parts.join('-') + '-' + digits;
}

function generateRandom() {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*+-=?';
  const out = [];
  for (let i = 0; i < 24; i += 1) out.push(alphabet[randomInt(alphabet.length)]);
  state.generatedBits = 24 * Math.log2(alphabet.length);
  return out.join('');
}

function looksGenerated(value) {
  if (!value || !state.generatedBits) return false;
  return /^[a-zä-ü]+(-[a-zä-ü]+){5}-\d{3}$/i.test(value) || value.length === 24;
}

function passwordBits(value) {
  if (!value) return 0;
  if (looksGenerated(value)) return state.generatedBits;
  let pool = 0;
  if (/[a-z]/.test(value)) pool += 26;
  if (/[A-Z]/.test(value)) pool += 26;
  if (/[0-9]/.test(value)) pool += 10;
  if (/[^A-Za-z0-9]/.test(value)) pool += 33;
  if (/[äöüßÄÖÜ]/.test(value)) pool += 7;
  if (!pool) pool = 26;
  return value.length * Math.log2(pool);
}

function updateStrength() {
  const value = els.password.value;
  const bits = passwordBits(value);
  let score = 0;
  if (bits >= 70) score = 4;
  else if (bits >= 50) score = 3;
  else if (bits >= 34) score = 2;
  else if (bits > 0) score = 1;

  els.strength.setAttribute('data-score', String(score));
  /* a guessed number of bits for a typed phrase would be misleading, so the
     number is shown only for passphrases this app generated itself */
  els.strengthLabel.textContent = value
    ? t('strength.' + score) + (looksGenerated(value) ? ' · ~' + Math.round(bits) + ' bit' : '')
    : t('strength.0');
  els.copyPw.disabled = !value;
  els.qrPw.disabled = !value;
}

async function copyPassphrase() {
  const value = els.password.value;
  if (!value) return;
  try {
    await navigator.clipboard.writeText(value);
    els.copyPw.textContent = 'OK';
    setTimeout(() => { els.copyPw.textContent = t('pw.copy'); }, 1200);
  } catch (err) {
    els.password.type = 'text';
    els.password.select();
  }
}

async function openQr() {
  const value = els.password.value;
  if (!value) return;
  try {
    const qr = await import('./lib/qr.js');
    const svg = qr.qrSvg(value, { ecc: 'M' });
    els.qrBody.innerHTML = svg;
    state.lastFocus = document.activeElement;
    els.qrPanel.hidden = false;
    state.qrOpen = true;
    els.qrClose.focus();
  } catch (err) {
    logLine(t('err.qr'), 'err');
  }
}

function closeQr() {
  if (!state.qrOpen) return;
  state.qrOpen = false;
  els.qrPanel.hidden = true;
  els.qrBody.innerHTML = '';
  if (state.lastFocus && state.lastFocus.focus) state.lastFocus.focus();
}

/* ------------------------------------------------------------------ *
 * Engine calls
 * ------------------------------------------------------------------ */

function onWorkerMessage(event) {
  const message = event.data || {};
  const entry = state.pending.get(message.id);
  if (!entry) return;

  if (message.type === 'progress') {
    entry.onProgress(message.progress);
    return;
  }
  state.pending.delete(message.id);
  if (message.type === 'done') {
    entry.resolve(message);
  } else {
    entry.reject(Object.assign(new Error(message.code || 'INTERNAL'), { code: message.code || 'INTERNAL' }));
  }
}

function getWorker() {
  if (state.worker || state.workerBroken) return state.worker;
  try {
    const worker = new Worker(new URL('engine.js', import.meta.url), { type: 'module' });
    worker.addEventListener('message', onWorkerMessage);
    worker.addEventListener('error', () => {
      state.workerBroken = true;
      state.pending.forEach((entry) => entry.reject(Object.assign(new Error('worker' ), { code: 'INTERNAL' })));
      state.pending.clear();
      state.worker = null;
    });
    state.worker = worker;
    return worker;
  } catch (err) {
    state.workerBroken = true;
    return null;
  }
}

async function callEngine(cmd, payload) {
  const worker = getWorker();
  if (worker) {
    return new Promise((resolve, reject) => {
      const id = ++state.seq;
      state.pending.set(id, { resolve, reject, onProgress: payload.onProgress });
      try {
        worker.postMessage({
          id,
          cmd,
          payload: { file: payload.file, passphrase: payload.passphrase, name: payload.name, type: payload.type, nameless: payload.nameless, chunkSize: payload.chunkSize }
        });
      } catch (err) {
        state.pending.delete(id);
        state.workerBroken = true;
        reject(Object.assign(new Error('worker'), { code: 'INTERNAL' }));
      }
    });
  }

  const core = await import('./lib/engine-core.js');
  const signal = { cancelled: false };
  state.inlineSignal = signal;
  const common = { file: payload.file, passphrase: payload.passphrase, signal, onProgress: payload.onProgress };

  if (cmd === 'seal') {
    const result = await core.sealFile({ ...common, name: payload.name, type: payload.type, nameless: payload.nameless });
    return { type: 'done', blob: result.blob, meta: result.meta, format: result.format };
  }
  if (cmd === 'open') {
    const result = await core.openFile(common);
    return { type: 'done', blob: result.blob, meta: result.meta, format: result.format };
  }
  const result = await core.verifyFile(common);
  return { type: 'done', meta: result.meta, format: result.format };
}

function cancelRun() {
  if (!state.busy) return;
  if (state.worker && state.pending.size) {
    state.pending.forEach((entry, id) => {
      try { state.worker.postMessage({ id, cmd: 'cancel' }); } catch (err) { /* ignore */ }
    });
  }
  if (state.inlineSignal) state.inlineSignal.cancelled = true;
}

/* ------------------------------------------------------------------ *
 * Log, progress, results
 * ------------------------------------------------------------------ */

function stamp() {
  const d = new Date();
  const p = (v) => String(v).padStart(2, '0');
  return p(d.getHours()) + ':' + p(d.getMinutes()) + ':' + p(d.getSeconds());
}

function logLine(message, kind) {
  const line = document.createElement('div');
  line.className = 'log-line' + (kind ? ' is-' + kind : '');
  const time = document.createElement('span');
  time.className = 'log-time';
  time.textContent = stamp();
  const text = document.createElement('span');
  text.className = 'log-msg';
  text.textContent = message;
  line.append(time, text);
  els.log.append(line);
  els.log.scrollTop = els.log.scrollHeight;
}

function setProgress(percent) {
  const value = Math.max(0, Math.min(100, Math.round(percent)));
  els.progressBar.style.width = value + '%';
  els.progressValue.textContent = value + '%';
  els.progressBarWrap.setAttribute('aria-valuenow', String(value));
}

function setBusy(busy) {
  state.busy = busy;
  els.actionBtn.disabled = busy || state.files.length === 0;
  els.cancelBtn.hidden = !busy;
  els.fileInput.disabled = busy;
  els.nameless.disabled = busy;
  if (!busy) state.inlineSignal = null;
}

function clearResults() {
  els.results.innerHTML = '';
  els.results.hidden = true;
}

function renderResults() {
  /* results are rebuilt on demand; language change must not drop blobs */
  if (!state.results || !state.results.length) {
    els.results.hidden = true;
    return;
  }
  els.results.hidden = false;
}

function addResult(entry) {
  els.results.hidden = false;
  const row = document.createElement('div');
  row.className = 'result-item';

  const dot = document.createElement('span');
  dot.className = 'result-dot';
  dot.setAttribute('aria-hidden', 'true');

  const main = document.createElement('div');
  main.className = 'result-main';
  const title = document.createElement('p');
  title.className = 'result-title';
  title.textContent = entry.label;
  const meta = document.createElement('p');
  meta.className = 'result-meta';
  meta.textContent = entry.meta;
  main.append(title, meta);

  row.append(dot, main);

  if (entry.blob) {
    const save = document.createElement('button');
    save.type = 'button';
    save.className = 'btn-ghost';
    save.textContent = t('btn.save');
    save.addEventListener('click', () => {
      const url = URL.createObjectURL(entry.blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = entry.name;
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
    });
    row.append(save);
    state.results.push({ entry, save });
  }

  els.results.append(row);
}

/* ------------------------------------------------------------------ *
 * Run
 * ------------------------------------------------------------------ */

function sanitizeName(raw, fallback) {
  let name = typeof raw === 'string' ? raw : '';
  name = name.replace(/[\\/]/g, '_').replace(/[\u0000-\u001f<>:"|?*]/g, '_').trim();
  if (!name || name === '.' || name === '..') return fallback;
  return name.slice(0, 180);
}

function isContainerName(name) {
  return /\.04hm4n$/i.test(String(name || ''));
}

function baseName(name) {
  return name.replace(/\.04hm4n$/i, '');
}

function localStamp(date) {
  const d = date || new Date();
  const p = (v) => String(v).padStart(2, '0');
  return '' + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + '-' +
    p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds());
}

function containerName(index, total) {
  const custom = sanitizeName(els.outputName.value, '');
  if (custom && total === 1) return isContainerName(custom) ? custom : custom + '.04HM4N';
  const stamp = localStamp();
  const suffix = total > 1 ? '-' + String(index + 1).padStart(2, '0') : '';
  return 'locked_' + stamp + suffix + '.04HM4N';
}

async function run() {
  if (state.busy) return;

  if (!state.files.length) {
    els.process.hidden = false;
    logLine(t('err.noFile'), 'err');
    return;
  }

  const passphrase = els.password.value;
  els.process.hidden = false;
  els.log.innerHTML = '';

  if (state.mode === 'encrypt' && passphrase.length < 8) {
    logLine(t('err.pwShort'), 'err');
    els.password.focus();
    return;
  }
  if (state.mode !== 'encrypt' && passphrase.length < 1) {
    logLine(t('err.pwEmpty'), 'err');
    els.password.focus();
    return;
  }

  clearResults();
  state.results = [];
  setBusy(true);
  setProgress(0);

  const total = state.files.length;
  const nameless = els.nameless.checked;
  let failures = 0;

  for (let index = 0; index < total; index += 1) {
    if (!state.busy) break;
    const file = state.files[index].file;
    logLine('[' + (index + 1) + '/' + total + '] ' + file.name, 'run');

    try {
      const result = await callEngine(state.mode === 'encrypt' ? 'seal' : (state.mode === 'decrypt' ? 'open' : 'verify'), {
        file,
        passphrase,
        name: file.name,
        type: file.type,
        nameless,
        onProgress: (progress) => {
          const fileShare = progress.total ? progress.done / progress.total : 0;
          setProgress(((index + fileShare) / total) * 100);
        }
      });

      if (state.mode === 'encrypt') {
        const name = containerName(index, total);
        const meta = result.meta || {};
        addResult({
          label: name,
          meta: formatBytes(result.blob ? result.blob.size : 0) + ' · AES-256-GCM' + (meta.nameless ? ' · ' + t('nameless.label') : ''),
          name,
          blob: result.blob
        });
        logLine(t('log.done') + ' · ' + formatBytes(result.blob ? result.blob.size : 0) + ' · ' + t('log.saved'), 'ok');
      } else if (state.mode === 'decrypt') {
        const meta = result.meta || {};
        const fallback = sanitizeName(els.outputName.value, 'restored.bin');
        const name = meta.nameless || !meta.name ? fallback : sanitizeName(meta.name, 'restored.bin');
        addResult({
          label: name,
          meta: formatBytes(result.blob ? result.blob.size : meta.size) + ' · ' + ((meta.type && !meta.nameless) ? meta.type : 'application/octet-stream'),
          name,
          blob: result.blob,
          type: meta.type
        });
        if (meta.nameless) logLine(t('log.nameless'), 'run');
        logLine(t('log.done') + ' · ' + formatBytes(result.blob ? result.blob.size : 0) + ' · ' + t('log.saved'), 'ok');
      } else {
        const meta = result.meta || {};
        addResult({
          label: (meta.nameless || !meta.name ? t('nameless.label') : meta.name),
          meta: formatBytes(meta.size) + ' · ' + ((meta.type && !meta.nameless) ? meta.type : 'application/octet-stream'),
          name: null,
          blob: null
        });
        logLine(t('log.verified'), 'ok');
      }
      setProgress(((index + 1) / total) * 100);
    } catch (err) {
      const code = err && err.code ? err.code : 'INTERNAL';
      if (code === 'CANCELLED') {
        logLine(t('err.cancel'), 'err');
        break;
      }
      failures += 1;
      const message = code === 'AUTH' ? t('err.auth') : (code === 'FORMAT' ? t('err.format') : t('err.internal'));
      logLine(message, 'err');
      if (!(err && err.code === 'AUTH')) console.warn('04HM4N:', err);
    }
  }

  setBusy(false);
  syncActionState();
  if (!failures && state.mode !== 'verify') setProgress(100);
}

/* ------------------------------------------------------------------ *
 * Wiring
 * ------------------------------------------------------------------ */

function bindTabs() {
  const tabs = [els.tabEncrypt, els.tabDecrypt, els.tabVerify];

  const activate = (tab) => {
    const mode = tab.id.replace('tab-', '');
    setMode(mode);
    tab.focus();
  };

  tabs.forEach((tab, index) => {
    tab.addEventListener('click', () => activate(tab));
    tab.addEventListener('keydown', (event) => {
      if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
        event.preventDefault();
        const step = event.key === 'ArrowRight' ? 1 : -1;
        const next = tabs[(index + step + tabs.length) % tabs.length];
        activate(next);
      } else if (event.key === 'Home') {
        event.preventDefault();
        activate(tabs[0]);
      } else if (event.key === 'End') {
        event.preventDefault();
        activate(tabs[tabs.length - 1]);
      }
    });
  });
}

function bindDropzone() {
  const openPicker = () => {
    if (!state.busy) els.fileInput.click();
  };

  els.dropzone.addEventListener('click', (event) => {
    if (event.target.closest('.icon-btn')) return;
    openPicker();
  });

  els.dropzone.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      openPicker();
    }
  });

  els.fileInput.addEventListener('change', (event) => {
    addFiles(event.target.files);
    els.fileInput.value = '';
  });

  ['dragenter', 'dragover'].forEach((name) => {
    els.dropzone.addEventListener(name, (event) => {
      event.preventDefault();
      els.dropzone.classList.add('is-drag');
    });
  });

  ['dragleave', 'dragend'].forEach((name) => {
    els.dropzone.addEventListener(name, () => els.dropzone.classList.remove('is-drag'));
  });

  els.dropzone.addEventListener('drop', (event) => {
    event.preventDefault();
    els.dropzone.classList.remove('is-drag');
    if (state.busy) return;
    if (event.dataTransfer && event.dataTransfer.files) addFiles(event.dataTransfer.files);
  });

  document.addEventListener('dragover', (event) => event.preventDefault());
  document.addEventListener('drop', (event) => {
    if (!els.dropzone.contains(event.target)) event.preventDefault();
  });
}

function bindFields() {
  els.password.addEventListener('input', () => {
    state.generatedBits = 0;
    updateStrength();
  });
  els.password.addEventListener('keydown', (event) => {
    if (event.key === 'Enter' && (event.metaKey || event.ctrlKey)) run();
  });

  els.togglePw.addEventListener('click', () => {
    const show = els.password.type === 'password';
    els.password.type = show ? 'text' : 'password';
    els.togglePw.textContent = show ? t('pw.hide') : t('pw.show');
    els.togglePw.setAttribute('aria-pressed', show ? 'true' : 'false');
    els.password.focus();
  });

  els.genWords.addEventListener('click', () => {
    els.password.value = generateWords();
    els.password.type = 'text';
    els.togglePw.textContent = t('pw.hide');
    els.togglePw.setAttribute('aria-pressed', 'true');
    updateStrength();
  });

  els.genRandom.addEventListener('click', () => {
    els.password.value = generateRandom();
    els.password.type = 'text';
    els.togglePw.textContent = t('pw.hide');
    els.togglePw.setAttribute('aria-pressed', 'true');
    updateStrength();
  });

  els.copyPw.addEventListener('click', copyPassphrase);
  els.qrPw.addEventListener('click', openQr);
  els.qrClose.addEventListener('click', closeQr);
  els.qrPanel.addEventListener('click', (event) => {
    if (event.target === els.qrPanel) closeQr();
  });

  els.actionBtn.addEventListener('click', run);
  els.cancelBtn.addEventListener('click', cancelRun);

  els.resetBtn.addEventListener('click', () => {
    if (state.busy) cancelRun();
    els.password.value = '';
    state.files = [];
    state.results = [];
    state.generatedBits = 0;
    els.log.innerHTML = '';
    els.process.hidden = true;
    els.nameless.checked = false;
    els.outputName.value = '';
    clearResults();
    setProgress(0);
    updateStrength();
    renderFiles();
    setBusy(false);
    els.actionBtn.disabled = true;
    els.password.focus();
  });

  document.querySelectorAll('.lang-btn').forEach((button) => {
    button.addEventListener('click', () => applyLang(button.getAttribute('data-lang')));
  });

  document.addEventListener('keydown', (event) => {
    if ((event.metaKey || event.ctrlKey) && event.key === 'Enter') {
      event.preventDefault();
      run();
    }
    if (event.key === 'Escape') closeQr();
  });
}

function registerServiceWorker() {
  if (!('serviceWorker' in navigator)) return;
  if (location.protocol !== 'https:' && location.hostname !== 'localhost') return;
  window.addEventListener('load', () => {
    navigator.serviceWorker.register('/sw.js').catch(() => {});
  });
  window.addEventListener('beforeinstallprompt', (event) => {
    event.preventDefault();
    state.installEvent = event;
    els.installBtn.hidden = false;
  });
  els.installBtn.addEventListener('click', async () => {
    if (!state.installEvent) return;
    state.installEvent.prompt();
    try { await state.installEvent.userChoice; } catch (err) { /* ignore */ }
    state.installEvent = null;
    els.installBtn.hidden = true;
  });
}

function init() {
  state.results = [];
  applyLang(initialLang());
  bindTabs();
  bindDropzone();
  bindFields();
  setMode('encrypt');
  setBusy(false);
  els.actionBtn.disabled = true;
  setProgress(0);
  registerServiceWorker();

  if (window.zero4desktop && typeof window.zero4desktop.onOpenPath === 'function') {
    window.zero4desktop.onOpenPath(() => {
      /* a native path cannot be read from the page; the desktop shell opens
         its own file dialog and hands over the bytes through the save flow */
    });
  }
}

init();
