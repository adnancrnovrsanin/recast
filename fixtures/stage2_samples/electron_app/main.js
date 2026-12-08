const path = require("path");
const { app, BrowserWindow, ipcMain } = require("electron");

function createWindow() {
  const win = new BrowserWindow({
    width: 800,
    height: 600,
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
    },
  });
  win.loadFile("index.html");
}

ipcMain.handle("sample:compute", (_event, value) => {
  const num = Number(value) || 0;
  return num * 2 + 1;
});

app.whenReady().then(createWindow);
