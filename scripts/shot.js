'use strict';
// Developer tool: start the real app, drive the page, save screenshots.
//   npx electron scripts/shot.js <outDir> '<json steps>'
// Each step: { "js": "<code run in the page>", "wait": <ms>, "until": "<css selector>", "shot": "<name>.png" }
// Runs with its own settings folder, so it never touches your real pins or history.
const fs = require('node:fs');
const path = require('node:path');
const { app } = require('electron');

const [outDir, stepsJson] = process.argv.slice(2).filter((a) => !a.startsWith('--'));
app.setPath('userData', path.join(app.getPath('temp'), 'netwiz-shot-profile'));
// Keep painting even when the window is covered, or captures return a stale frame.
app.commandLine.appendSwitch('disable-features', 'CalculateNativeWinOcclusion');
app.commandLine.appendSwitch('disable-backgrounding-occluded-windows');
app.commandLine.appendSwitch('disable-renderer-backgrounding');
const { ready } = require('../src/main/main');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(win, selector, timeoutMs = 30000) {
  const t0 = Date.now();
  while (Date.now() - t0 < timeoutMs) {
    if (await win.webContents.executeJavaScript(`Boolean(document.querySelector(${JSON.stringify(selector)}))`)) return true;
    await sleep(150);
  }
  return false;
}

ready.then(async (win) => {
  const logs = [];
  win.webContents.on('console-message', (e) => logs.push(`[console] ${e.message}`));
  try {
    fs.mkdirSync(outDir, { recursive: true });
    if (!(await waitFor(win, '.net'))) throw new Error('The map never appeared');
    // Steps may be inline JSON or the path of a .json file (kinder to shell quoting).
    const stepsText = stepsJson && /\.json$/i.test(stepsJson) ? fs.readFileSync(stepsJson, 'utf8') : stepsJson;
    for (const step of JSON.parse(stepsText || '[{"shot":"map.png"}]')) {
      if (step.js) await win.webContents.executeJavaScript(step.js, true);
      if (step.until && !(await waitFor(win, step.until, step.timeout || 30000))) logs.push(`timeout waiting for ${step.until}`);
      if (step.wait) await sleep(step.wait);
      if (step.shot) {
        // A covered window may not have painted since the last change; force a frame.
        // If a capture still looks stale, bring the NetWiz window to the front and rerun.
        win.moveTop();
        win.webContents.invalidate();
        await sleep(150);
        const image = await win.webContents.capturePage();
        fs.writeFileSync(path.join(outDir, step.shot), image.toPNG());
        logs.push(`saved ${step.shot}`);
      }
    }
  } catch (err) {
    logs.push(`ERROR ${err.message}`);
  }
  console.log(logs.join('\n'));
  app.quit();
});
