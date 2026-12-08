const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("sampleApi", {
  compute: (value) => ipcRenderer.invoke("sample:compute", value),
});
