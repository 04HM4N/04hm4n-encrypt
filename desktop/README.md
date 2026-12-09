# 04HM4N desktop

A thin Electron shell around the same website that runs at
<https://04hm4n.freebuff.site>. The window loads `../public` over a custom
`app://bundle/…` scheme, so absolute paths like `/style.css` and
`/lib/format.js` work exactly as they do on the web, and ES module workers and
Web Crypto run under a secure origin.

There is no crypto in this folder. All of it lives in `public/lib/format.js`
and is shared with the website, the CLI and the Discord bot.

## Run it

```bash
cd desktop
npm install        # electron + electron-builder
npm start
```

`npm start` opens the app in development mode and reads the website from
`../public`.

## Build it

```bash
cd desktop
npm run dist:linux   # Linux AppImage -> desktop/dist/
npm run dist:win     # Windows NSIS installer -> desktop/dist/
```

Electron Builder copies `../public` through `extraResources` to
`resources/public` inside the package. `main.js` picks the right folder with one
helper:

| Mode | Folder |
|---|---|
| development | `path.join(__dirname, '..', 'public')` |
| packaged | `path.join(process.resourcesPath, 'public')` |

## Windows and Linux through GitHub Actions

`.github/workflows/desktop.yml` builds both packages:

1. Open the repository on GitHub.
2. Tab **Actions** → **Build desktop apps** → **Run workflow**.
3. When the run is green, download `04hm4n-Linux` or `04hm4n-Windows` from
   the run summary. Artifacts are kept for 14 days.

The workflow also runs when you push a tag that starts with `v`. It never
publishes anything (`--publish never`) and uses no secrets.

## What the shell adds

- Native **save dialog** for every download (`will-download`).
- German menu: Datei → Öffnen…, Speichern unter…, Beenden; Ansicht; Hilfe.
- **File association** for `.04HM4N` (declared in the `build.fileAssociations`
  block). Double-clicking a container starts the app and hands the path to the
  renderer.
- **Single instance** lock: a second launch focuses the open window and forwards
  its file argument.
- Local **Whitepaper** window (`app://bundle/developer`).

## Preload API

`desktop/preload.js` exposes one object. The website works without it and uses
it only when present.

| Member | Type | Meaning |
|---|---|---|
| `platform` | `string` | `linux`, `win32` or `darwin` |
| `electronVersion` | `string` | Electron version |
| `onOpenPath(cb)` | `(filePath) => unsubscribe` | Fired on Öffnen… and on a double-clicked `.04HM4N` file |
| `onSaved(cb)` | `({ path, state }) => unsubscribe` | Fired after a download finished |
| `saveDialog({ suggestedName })` | `Promise<string \| null>` | Native save dialog, `null` when cancelled |

Names are stable. The page reads `window.zero4desktop` and must keep working
when the object is missing (plain browser, website).

## Security choices

- `contextIsolation: true`, `nodeIntegration: false`, `webSecurity: true`.
- No remote module, no `shell.openExternal` on any value that comes from the
  page.
- The `app://` handler rejects path traversal and serves only files inside
  `public/`.
- `setWindowOpenHandler` denies new windows; external pages are never loaded.

## Not tested here

- `npm install` and `npm start` were **not** run in this workspace: the
  dependencies are large and the machine is headless.
- There is no `desktop/build/` folder yet, so Electron Builder uses its default
  icon. Add `build/icon.png` (512 × 512) and, for Windows, `build/icon.ico` to
  use the 04HM4N mark.
- The Windows installer was not generated here. Run the workflow on GitHub for
  that.
