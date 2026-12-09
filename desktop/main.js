'use strict';

/*
  04HM4N desktop shell (Electron).

  The renderer is exactly the website in ../public. It is served over a custom
  privileged scheme so that absolute paths such as /style.css and /lib/format.js
  work the same way they do on the real site, and so that ES module workers and
  Web Crypto keep working under a secure origin.

  This file owns: the window, the German menu, the save dialog for downloads,
  the single instance lock and the .04HM4N file association hand-off.
  It does not contain any crypto. All crypto stays in public/lib/format.js.
*/

const {
  app,
  BrowserWindow,
  Menu,
  dialog,
  ipcMain,
  protocol,
  session
} = require('electron');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');

const SCHEME = 'app';
const HOST = 'bundle';
const START_URL = `${SCHEME}://${HOST}/index.html`;
const DOCS_URL = `${SCHEME}://${HOST}/developer`;

// Must run before the app is ready.
protocol.registerSchemesAsPrivileged([
  {
    scheme: SCHEME,
    privileges: {
      standard: true,
      secure: true,
      supportFetchAPI: true,
      stream: true,
      corsEnabled: true
    }
  }
]);

/** @type {BrowserWindow | null} */
let mainWindow = null;
let pendingOpenPath = null;

/* ------------------------------------------------------------------ *
 * Static files
 * ------------------------------------------------------------------ */

/** Folder that holds the website, in development and when packaged. */
function publicDir() {
  // Packaged: electron-builder copies public/ through extraResources.
  return app.isPackaged
    ? path.join(process.resourcesPath, 'public')
    : path.join(__dirname, '..', 'public');
}

const CONTENT_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.md': 'text/markdown; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.woff2': 'font/woff2'
};

function contentTypeFor(filePath) {
  return CONTENT_TYPES[path.extname(filePath).toLowerCase()] || 'application/octet-stream';
}

async function isFile(candidate) {
  try {
    const stat = await fsp.stat(candidate);
    return stat.isFile();
  } catch {
    return false;
  }
}

async function resolveRequestPath(url) {
  const root = path.resolve(publicDir());
  let pathname;
  try {
    pathname = decodeURIComponent(url.pathname || '/');
  } catch {
    return null;
  }
  if (!pathname.startsWith('/')) pathname = '/' + pathname;
  if (pathname.endsWith('/')) pathname += 'index.html';

  const candidate = path.resolve(root, '.' + pathname);
  if (candidate !== root && !candidate.startsWith(root + path.sep)) return null;
  if (await isFile(candidate)) return candidate;

  // Clean URLs: /developer -> developer.html
  if (!path.extname(candidate) && (await isFile(candidate + '.html'))) return candidate + '.html';

  // Unknown path without an extension falls back to the tool page.
  if (!path.extname(candidate) && (await isFile(path.join(root, 'index.html')))) {
    return path.join(root, 'index.html');
  }
  return null;
}

async function serve(request) {
  let url;
  try {
    url = new URL(request.url);
  } catch {
    return new Response('Bad request', { status: 400 });
  }
  if (url.host !== HOST) return new Response('Not found', { status: 404 });

  const filePath = await resolveRequestPath(url);
  if (!filePath) return new Response('Not found', { status: 404 });

  try {
    const data = await fsp.readFile(filePath);
    return new Response(new Uint8Array(data), {
      status: 200,
      headers: {
        'content-type': contentTypeFor(filePath),
        'cache-control': 'no-cache'
      }
    });
  } catch {
    return new Response('Not found', { status: 404 });
  }
}

/* ------------------------------------------------------------------ *
 * Window
 * ------------------------------------------------------------------ */

function createWindow() {
  mainWindow = new BrowserWindow({
    width: 1040,
    height: 880,
    minWidth: 380,
    minHeight: 600,
    backgroundColor: '#070709',
    title: '04HM4N',
    autoHideMenuBar: false,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
      webSecurity: true
    }
  });

  mainWindow.once('ready-to-show', () => mainWindow.show());
  mainWindow.on('closed', () => { mainWindow = null; });
  mainWindow.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));

  mainWindow.loadURL(START_URL);

  if (pendingOpenPath) {
    const target = pendingOpenPath;
    pendingOpenPath = null;
    mainWindow.webContents.once('did-finish-load', () => sendOpenPath(target));
  }
}

function sendOpenPath(filePath) {
  if (!mainWindow || !filePath) return;
  if (mainWindow.webContents.isLoading()) {
    mainWindow.webContents.once('did-finish-load', () => {
      mainWindow.webContents.send('04hm4n:open-path', filePath);
    });
    return;
  }
  mainWindow.webContents.send('04hm4n:open-path', filePath);
}

function openDocsWindow() {
  const win = new BrowserWindow({
    width: 960,
    height: 820,
    minWidth: 380,
    minHeight: 500,
    backgroundColor: '#070709',
    title: '04HM4N — Whitepaper',
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false
    }
  });
  win.loadURL(DOCS_URL);
  return win;
}

/* ------------------------------------------------------------------ *
 * Menu
 * ------------------------------------------------------------------ */

function buildMenu() {
  const template = [
    {
      label: 'Datei',
      submenu: [
        {
          label: 'Öffnen…',
          accelerator: 'CmdOrCtrl+O',
          click: () => chooseFile()
        },
        {
          label: 'Speichern unter…',
          accelerator: 'CmdOrCtrl+S',
          click: () => {
            dialog.showMessageBox(mainWindow, {
              type: 'info',
              title: 'Speichern',
              message: 'Die App speichert über den normalen Speichern-Dialog.',
              detail: 'Verschlüssle oder entschlüssle eine Datei und klicke danach auf „Speichern“. Es erscheint dann ein Systemdialog.'
            });
          }
        },
        { type: 'separator' },
        { role: 'quit', label: 'Beenden' }
      ]
    },
    {
      label: 'Ansicht',
      submenu: [
        { role: 'reload', label: 'Neu laden' },
        { role: 'forceReload', label: 'Ohne Cache neu laden' },
        { type: 'separator' },
        { role: 'resetZoom', label: 'Zoom zurücksetzen' },
        { role: 'zoomIn', label: 'Größer' },
        { role: 'zoomOut', label: 'Kleiner' },
        { type: 'separator' },
        { role: 'togglefullscreen', label: 'Vollbild' },
        { role: 'toggleDevTools', label: 'Entwicklerwerkzeuge' }
      ]
    },
    {
      label: 'Hilfe',
      submenu: [
        {
          label: 'Whitepaper',
          click: () => openDocsWindow()
        },
        { type: 'separator' },
        {
          label: 'Über 04HM4N',
          click: () => {
            dialog.showMessageBox(mainWindow, {
              type: 'info',
              title: 'Über 04HM4N',
              message: '04HM4N ' + app.getVersion(),
              detail: 'Lokaler Dateitresor. AES-256-GCM, PBKDF2-SHA-256, kein Upload.\n\nElectron ' +
                process.versions.electron + ' · Chromium ' + process.versions.chrome
            });
          }
        }
      ]
    }
  ];

  Menu.setApplicationMenu(Menu.buildFromTemplate(template));
}

async function chooseFile() {
  if (!mainWindow) return;
  const result = await dialog.showOpenDialog(mainWindow, {
    title: 'Datei öffnen',
    properties: ['openFile'],
    filters: [
      { name: '04HM4N Container', extensions: ['04HM4N', '04hm4n'] },
      { name: 'Alle Dateien', extensions: ['*'] }
    ]
  });
  if (result.canceled || !result.filePaths.length) return;
  sendOpenPath(result.filePaths[0]);
}

/* ------------------------------------------------------------------ *
 * Downloads: one save dialog per file
 * ------------------------------------------------------------------ */

function saveDialogSync(options) {
  return mainWindow
    ? dialog.showSaveDialogSync(mainWindow, options)
    : dialog.showSaveDialogSync(options);
}

function registerDownloadHandler() {
  session.defaultSession.on('will-download', (event, item) => {
    const suggested = item.getFilename() || 'download.bin';
    const extension = path.extname(suggested).replace('.', '').toLowerCase();
    const filters = extension
      ? [{ name: extension.toUpperCase(), extensions: [extension] }, { name: 'Alle Dateien', extensions: ['*'] }]
      : [{ name: 'Alle Dateien', extensions: ['*'] }];

    const defaultPath = path.join(app.getPath('downloads'), suggested);
    const target = saveDialogSync({
      title: 'Datei speichern',
      buttonLabel: 'Speichern',
      defaultPath,
      filters
    });

    if (!target) {
      item.cancel();
      return;
    }

    item.setSavePath(target);

    item.once('done', (_doneEvent, state) => {
      if (!mainWindow) return;
      mainWindow.webContents.send('04hm4n:saved', {
        path: target,
        state: state === 'completed' ? 'completed' : 'failed'
      });
    });
  });
}

/* ------------------------------------------------------------------ *
 * File associations and single instance
 * ------------------------------------------------------------------ */

function containerPathFromArgv(argv) {
  if (!Array.isArray(argv)) return null;
  for (const arg of argv.slice(1)) {
    if (typeof arg !== 'string') continue;
    if (arg.startsWith('--')) continue;
    if (/\.04hm4n$/i.test(arg) && fs.existsSync(arg)) return path.resolve(arg);
  }
  return null;
}

function queuePath(filePath) {
  if (!filePath) return;
  if (!mainWindow) {
    pendingOpenPath = filePath;
    return;
  }
  sendOpenPath(filePath);
}

const hasLock = app.requestSingleInstanceLock();

if (!hasLock) {
  app.quit();
} else {
  app.on('second-instance', (_event, argv) => {
    if (mainWindow) {
      if (mainWindow.isMinimized()) mainWindow.restore();
      mainWindow.focus();
    } else {
      createWindow();
    }
    queuePath(containerPathFromArgv(argv));
  });

  // macOS: the OS delivers the file through this event.
  app.on('open-file', (event, filePath) => {
    event.preventDefault();
    queuePath(filePath);
  });

  app.whenReady().then(async () => {
    protocol.handle(SCHEME, serve);
    registerDownloadHandler();
    ipcMain.handle('04hm4n:save-dialog', async (_event, options) => {
      const suggested = (options && typeof options.suggestedName === 'string' && options.suggestedName)
        ? options.suggestedName
        : 'download.bin';
      const result = await dialog.showSaveDialog(mainWindow, {
        title: 'Datei speichern',
        defaultPath: path.join(app.getPath('downloads'), suggested)
      });
      return result.canceled ? null : result.filePath;
    });

    createWindow();
    buildMenu();
    queuePath(containerPathFromArgv(process.argv));

    app.on('activate', () => {
      if (BrowserWindow.getAllWindows().length === 0) createWindow();
    });
  });

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') app.quit();
  });
}
