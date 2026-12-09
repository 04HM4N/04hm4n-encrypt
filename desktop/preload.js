'use strict';

/*
  The only bridge between the website and the shell.

  The website works without this object. When it exists, the page can react to
  "Öffnen…" and to a double-clicked .04HM4N file.

  window.zero4desktop
    platform                 "linux" | "win32" | "darwin"
    electronVersion          e.g. "33.2.0"
    onOpenPath(callback)     callback(filePath: string) -> unsubscribe()
    onSaved(callback)        callback({ path, state }) -> unsubscribe()
    saveDialog(options)      Promise<string | null>, options { suggestedName?: string }
*/

const { contextBridge, ipcRenderer } = require('electron');

function subscribe(channel, callback) {
  if (typeof callback !== 'function') return () => {};
  const listener = (_event, payload) => callback(payload);
  ipcRenderer.on(channel, listener);
  return () => ipcRenderer.removeListener(channel, listener);
}

contextBridge.exposeInMainWorld('zero4desktop', {
  platform: process.platform,
  electronVersion: process.versions.electron,
  onOpenPath: (callback) => subscribe('04hm4n:open-path', callback),
  onSaved: (callback) => subscribe('04hm4n:saved', callback),
  saveDialog: (options) => ipcRenderer.invoke('04hm4n:save-dialog', options || {})
});
