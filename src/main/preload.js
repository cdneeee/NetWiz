'use strict';
const { contextBridge, ipcRenderer } = require('electron');

// The page gets exactly two capabilities: call a named backend method, and
// listen to named event streams. No Node, no file system, no shell.
contextBridge.exposeInMainWorld('netwiz', {
  call: (method, args) => ipcRenderer.invoke('nw:call', String(method), args),
  onProgress: (cb) => ipcRenderer.on('nw:progress', (_e, payload) => cb(payload)),
  onNetChange: (cb) => ipcRenderer.on('nw:netchange', () => cb()),
  onUpdate: (cb) => ipcRenderer.on('nw:update', (_e, payload) => cb(payload)),
});
